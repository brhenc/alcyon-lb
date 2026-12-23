// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Concurrency, sharding, deferred expiry requeue, and eviction tests for `StickTable` (T661).

use alcyon_stick_table::{Gpc, GpcOp, KeyType, StickKey, StickTable, StickTableConfig};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{mpsc, Arc, Barrier};
use std::thread;
use std::time::Duration;

fn ip(last: u8) -> StickKey {
    StickKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
}

/// Red-first test for T661 Step 2:
/// An in-flight `update_entry` on one key must NOT hold a table-wide write lock that blocks
/// lookups or updates on other keys.
#[test]
fn other_key_lookup_and_update_do_not_block_behind_unrelated_entry_update() {
    let table = Arc::new(StickTable::new(StickTableConfig {
        key_type: KeyType::Ip,
        max_size: 1024,
        expire: Duration::from_secs(60),
        ..StickTableConfig::default()
    }));
    let k1 = ip(1);
    let k2 = ip(2);
    table.update_entry(&k1, |d| d.conn_cnt = 1).unwrap();
    table.update_entry(&k2, |d| d.conn_cnt = 1).unwrap();

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    let (tx_done, rx_done) = mpsc::channel();

    let t1 = Arc::clone(&table);
    let k1_clone = k1.clone();
    let h1 = thread::spawn(move || {
        t1.update_entry(&k1_clone, |d| {
            d.conn_cnt += 1;
            let _ = tx_entered.send(());
            let _ = rx_release.recv_timeout(Duration::from_millis(800));
        })
        .unwrap();
    });

    rx_entered.recv_timeout(Duration::from_secs(2)).expect("t1 entered closure");

    let t2 = Arc::clone(&table);
    let k2_clone = k2.clone();
    let h2 = thread::spawn(move || {
        let got = t2.get_entry(&k2_clone).unwrap().expect("k2 present");
        assert_eq!(got.conn_cnt, 1);
        t2.update_entry(&k2_clone, |d| d.conn_cnt += 1).unwrap();
        let g = t2.gpc_op(&k2_clone, true, Gpc::Zero, GpcOp::Inc);
        assert_eq!(g, Some(1));
        let _ = tx_done.send(());
    });

    let done = rx_done.recv_timeout(Duration::from_millis(200));
    let _ = tx_release.send(());
    h1.join().unwrap();
    h2.join().unwrap();

    done.expect("operations on k2 must not block on k1's entry update");
    assert_eq!(table.get_entry(&k1).unwrap().unwrap().conn_cnt, 2);
    assert_eq!(table.get_entry(&k2).unwrap().unwrap().conn_cnt, 2);
}

#[test]
fn concurrent_updates_and_deferred_expiry_requeue() {
    let table = Arc::new(StickTable::new(StickTableConfig {
        key_type: KeyType::Integer,
        max_size: 256,
        expire: Duration::from_millis(300),
        ..StickTableConfig::default()
    }));

    // Keep one entry alive by touching it past the initial expiry window,
    // while another entry expires and gets purged cleanly.
    let hot = StickKey::Integer(42);
    let cold = StickKey::Integer(99);
    table.update_entry(&hot, |d| d.gpc0 = 1).unwrap();
    table.update_entry(&cold, |d| d.gpc0 = 1).unwrap();

    thread::sleep(Duration::from_millis(180));
    // Touch `hot` (no shard write lock); its stale timer node must requeue on purge.
    assert_eq!(table.gpc_op(&hot, true, Gpc::Zero, GpcOp::Inc), Some(2));
    thread::sleep(Duration::from_millis(180));

    let purged = table.purge_expired().unwrap();
    assert_eq!(purged, 1, "cold expired while touched hot survived");
    assert_eq!(table.get_entry(&hot).unwrap().unwrap().gpc0, 2);
    assert!(table.get_entry(&cold).unwrap().is_none());

    // Racing inserters on identical fresh keys collapse onto a single slot cleanly.
    let start = Arc::new(Barrier::new(8));
    let mut race = Vec::new();
    for _ in 0..8 {
        let t = Arc::clone(&table);
        let b = Arc::clone(&start);
        race.push(thread::spawn(move || {
            for seq in 500..515u64 {
                b.wait();
                t.updt_conn_cnt(&StickKey::Integer(seq)).unwrap();
            }
        }));
    }
    for h in race {
        h.join().unwrap();
    }
    assert_eq!(table.get_entry(&StickKey::Integer(500)).unwrap().unwrap().conn_cnt, 8);

    // 8 threads hammering a tracked hot key + overflowing distinct keys + dump_from + purge_expired.
    let shared = StickKey::Integer(7);
    table.track_entry(&shared, false).unwrap();
    let mut handles = Vec::new();
    for tid in 0..8u64 {
        let t = Arc::clone(&table);
        let shared_k = shared.clone();
        handles.push(thread::spawn(move || {
            for i in 0..200u64 {
                let _ = t.gpc_op(&shared_k, true, Gpc::Zero, GpcOp::Inc);
                let k = StickKey::Integer(1000 + tid * 300 + i);
                let _ = t.update_entry(&k, |d| {
                    d.track(false);
                    d.count_request();
                    d.add_bytes(64, 128);
                    d.untrack();
                });
                if i % 50 == 0 {
                    let _ = t.dump_from(0, 16);
                    let _ = t.purge_expired();
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    table.untrack_entry(&shared).unwrap();
    assert!(table.len() <= 256);
    assert_eq!(table.get_entry(&shared).unwrap().unwrap().gpc0, 8 * 200);
}
