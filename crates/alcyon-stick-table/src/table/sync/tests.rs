// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;
use crate::table::tests::set_after_pending_cleared;
use crate::table::{shard_for, StickTableConfig, TrackFlags};
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

fn table_from(max_size: usize, expire: Duration, first: u64, window: u64) -> StickTable {
    let flags = TrackFlags { conn_cnt: true, conn_cur: true, ..Default::default() };
    StickTable::new(StickTableConfig { key_type: KeyType::Integer, max_size, expire, flags, ..Default::default() })
        .with_sync_from(first, window)
}

fn table(max_size: usize) -> StickTable {
    table_from(max_size, Duration::from_secs(3600), 0, WINDOW)
}

/// `n` keys of one shard.
fn same_shard(t: &StickTable, n: usize) -> Vec<u32> {
    let shard = |k: u32| shard_for(t.encode_key(&StickKey::Integer(k.into())).as_slice());
    (1..).filter(|&k| shard(k) == shard(1)).take(n).collect()
}

fn bump(t: &StickTable, k: u32) {
    t.updt_conn_cnt(&StickKey::Integer(k.into())).unwrap();
}

/// The key and the `conn_cnt` of an entry.
fn read(e: &SharedEntry<'_>) -> Option<(u32, u32)> {
    e.read(|key, _, values| {
        let Key::Integer(k) = key else { panic!("{key:?}") };
        let Some(Value::Unsigned(n)) = values.next() else { panic!("no conn_cnt") };
        (k, n)
    })
}

/// Where a peer is in each shard.
struct Peer([u64; SHARDS]);

impl Peer {
    fn new() -> Self {
        Self([0; SHARDS])
    }

    fn pull(&mut self, t: &StickTable) -> Vec<(u32, u32)> {
        t.heard();
        let mut got = Vec::new();
        for (shard, at) in self.0.iter_mut().enumerate() {
            t.collect(shard);
            while let Some((position, entry)) = t.next_change(shard, *at) {
                assert!(position > *at);
                *at = position;
                got.extend(read(&entry));
            }
        }
        got
    }
}

#[test]
fn a_change_is_offered_once_to_each_peer() {
    let t = table(100);
    let (mut a, mut b) = (Peer::new(), Peer::new());
    bump(&t, 1);
    bump(&t, 1);
    assert_eq!(a.pull(&t), [(1, 2)]);
    assert_eq!(a.pull(&t), []);
    bump(&t, 1);
    assert_eq!(a.pull(&t), [(1, 3)]);
    // The other peer was away: it gets the entry once, as it is now.
    assert_eq!(b.pull(&t), [(1, 3)]);
    assert_eq!(b.pull(&t), []);
}

#[test]
fn an_entry_not_sent_yet_keeps_its_place_and_one_sent_goes_last() {
    let t = table(100);
    let k = same_shard(&t, 3);
    let mut peer = Peer::new();
    for i in [0, 1, 0, 2] {
        bump(&t, k[i]);
        for shard in 0..SHARDS {
            t.collect(shard);
        }
    }
    assert_eq!(peer.pull(&t), [(k[0], 2), (k[1], 1), (k[2], 1)]);
    for i in [2, 0] {
        bump(&t, k[i]);
    }
    assert_eq!(peer.pull(&t), [(k[2], 2), (k[0], 3)]);
}

/// One slot for two keys of two shards: the slot's old entry is on a stack or in a log when the
/// new one takes it.
#[test]
fn a_deleted_entry_is_not_offered_and_its_slot_serves_another_shard() {
    for collected in [false, true] {
        let t = table(1);
        let shard = |k: u32| shard_for(t.encode_key(&StickKey::Integer(k.into())).as_slice());
        let other = (2..).find(|&k| shard(k) != shard(1)).unwrap();
        let mut peer = Peer::new();
        bump(&t, 1);
        if collected {
            t.collect(shard(1));
        }
        assert!(t.delete_entry(&StickKey::Integer(1)).unwrap());
        assert!(t.next_change(shard(1), 0).is_none());
        bump(&t, other);
        // The slot may be found on the first key's stack, and be passed on to a shard the pass
        // is done with: the wake that comes with it asks for another pass.
        let mut got = peer.pull(&t);
        got.extend(peer.pull(&t));
        assert_eq!(got, [(other, 1)], "collected: {collected}");
        assert!(t.delete_entry(&StickKey::Integer(other.into())).unwrap());
        assert_eq!(Peer::new().pull(&t), []);
    }
}

/// The entry changes after the sender took note of it, just before its values are read.
#[test]
fn a_change_during_a_send_is_offered_again() {
    let t: &'static StickTable = Box::leak(Box::new(table(10)));
    let mut peer = Peer::new();
    bump(t, 1);
    set_after_pending_cleared(|| bump(t, 1));
    let mut got = peer.pull(t);
    got.extend(peer.pull(t));
    assert_eq!(got, [(1, 2), (1, 2)]);
    assert_eq!(peer.pull(t), []);
}

/// A sender that collected an entry in the middle of its change could send it half changed, and
/// not know that there is more.
#[test]
fn an_entry_is_offered_when_its_change_is_over() {
    let t = table(10);
    let shard = shard_for(t.encode_key(&StickKey::Integer(1)).as_slice());
    t.update_entry(&StickKey::Integer(1), |e| {
        assert_eq!(t.collect(shard), 0);
        e.conn_cnt = 5;
    })
    .unwrap();
    assert_eq!(Peer::new().pull(&t), [(1, 5)]);
}

#[test]
fn the_sender_is_woken_once_until_it_listens() {
    let t = table(10);
    let woken = Arc::new(AtomicUsize::new(0));
    let w = Arc::clone(&woken);
    t.on_change(move || {
        w.fetch_add(1, Ordering::Relaxed);
    });
    bump(&t, 1);
    bump(&t, 2);
    assert_eq!(woken.load(Ordering::Relaxed), 1);
    let mut peer = Peer::new();
    assert_eq!(peer.pull(&t).len(), 2);
    bump(&t, 1);
    assert_eq!(woken.load(Ordering::Relaxed), 2);
}

#[test]
fn positions_pass_the_width_of_the_tree_keys() {
    let t = table_from(100, Duration::from_secs(3600), u64::from(u32::MAX) - 3, WINDOW);
    let k = same_shard(&t, 9);
    let mut peer = Peer::new();
    for round in 1..=3 {
        for &k in &k {
            bump(&t, k);
        }
        assert_eq!(peer.pull(&t), k.iter().map(|&k| (k, round)).collect::<Vec<_>>());
    }
    assert_eq!(Peer::new().pull(&t).len(), 9);
}

/// An entry that does not change while its shard counts further than the tree's keys can tell.
#[test]
fn an_entry_left_far_behind_is_offered_to_a_late_peer() {
    let t = table_from(100, Duration::from_secs(3600), 0, 16);
    let k = same_shard(&t, 2);
    let mut peer = Peer::new();
    let mut offered = 0;
    bump(&t, k[0]);
    for round in 1..=100 {
        bump(&t, k[1]);
        let got = peer.pull(&t);
        assert!(got.contains(&(k[1], round)), "{got:?}");
        offered += got.iter().filter(|e| e.0 == k[0]).count();
    }
    // Once as new, then once every time it is 17 positions behind.
    assert!((5..=8).contains(&offered), "{offered}");
    let mut late = Peer::new().pull(&t);
    late.sort_unstable();
    assert_eq!(late, [(k[0], 1), (k[1], 100)]);
}

/// Writers, deletions and a table too small for its keys, with a peer that follows: when all is
/// quiet, the peer knows every entry the table still has as it is. `max_size` 0 is no eviction.
fn follow(max_size: usize, keys: u32, window: u64) {
    let t = table_from(max_size, Duration::from_secs(3600), u64::from(u32::MAX) - 1000, window);
    let running = AtomicUsize::new(6);
    let mut mirror = HashMap::new();
    let mut peer = Peer::new();
    std::thread::scope(|s| {
        for tid in 0..6u32 {
            let (t, running) = (&t, &running);
            s.spawn(move || {
                let mut x = tid + 1;
                for _ in 0..60_000 {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    let k = StickKey::Integer(u64::from(x % keys));
                    if x >> 28 == 0 {
                        let _ = t.delete_entry(&k);
                    } else {
                        let _ = t.updt_conn_cnt(&k);
                    }
                }
                running.fetch_sub(1, Ordering::Release);
            });
        }
        while running.load(Ordering::Acquire) > 0 {
            mirror.extend(peer.pull(&t));
        }
    });
    // The second pass is for the slots the first one passed on to a shard it was done with.
    mirror.extend(peer.pull(&t));
    mirror.extend(peer.pull(&t));
    assert_eq!(peer.pull(&t), []);
    let entries = t.dump_entries().unwrap();
    assert!(!entries.is_empty());
    for (k, e) in &entries {
        let StickKey::Integer(k) = k else { panic!("{k:?}") };
        let k = u32::try_from(*k).unwrap();
        assert_eq!(mirror.get(&k).map(|&n| u64::from(n)), Some(e.conn_cnt), "key {k}");
    }
    // The logs hold the entries, no more: one that came back to the peer would be among them.
    let logged: usize = (0..SHARDS).map(|s| t.sync.as_ref().unwrap().log(s).order.iter().count()).sum();
    assert_eq!(logged, entries.len());
}

#[test]
fn a_peer_that_follows_misses_nothing() {
    follow(10_000, 500, WINDOW);
}

#[test]
fn a_peer_misses_nothing_when_entries_are_evicted() {
    follow(40, 200, WINDOW);
}

#[test]
fn a_peer_misses_nothing_when_positions_are_renewed() {
    follow(10_000, 500, 1000);
}
