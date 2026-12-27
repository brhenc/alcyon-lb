// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The table under every order two or three threads can take (T751), with the memory model of
//! the language and not only that of x86. A binary of its own: `loom` replaces the atomics and
//! locks of the whole build. Empty without `--cfg loom`; run by `tools/loom.sh`.
//!
//! The address of a server read without a lock and the cell of a server's key are here too; each
//! fails without any one of its fences, orderings and second looks.
//!
//! Seen to fail with each of these mistakes in the table: a `Relaxed` in `mark`, `SharedEntry::read`,
//! `unpin_slot` or the `told` of `push`; a `heard` that only writes; `PENDING` cleared after the values are read; no `UNFILED`;
//! no `FILING`; no second look at `trackers`. Not with a `Relaxed` compare-and-swap in `push`: `loom`
//! orders the writes of one atomic as they were run, so it cannot show what that `Release` is for.

#![cfg(loom)]

use alcyon_peers::data::Value;
use alcyon_peers::table::Key;
use alcyon_stick_table::server_key::{KeyCell, KeyId};
use alcyon_stick_table::table::TrackFlags;
use alcyon_stick_table::{KeyType, StickKey, StickTable, StickTableConfig};
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::sync::Arc;
use loom::thread;
use std::time::Duration;

#[path = "../../alcyon-rt/src/seq_addr.rs"]
mod seq_addr;
use seq_addr::SeqAddr;

const A: StickKey = StickKey::Integer(1);
const B: StickKey = StickKey::Integer(2);

/// `LOOM_MAX_PREEMPTIONS` sets how often a thread may be interrupted where it need not be; no
/// limit takes hours.
fn model(preemptions: usize, f: impl Fn() + Send + Sync + 'static) {
    let mut b = loom::model::Builder::new();
    b.preemption_bound = b.preemption_bound.or(Some(preemptions));
    b.max_branches = 20_000;
    let runs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n = runs.clone();
    b.check(move || {
        n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        f();
    });
    println!("{} orders", runs.load(std::sync::atomic::Ordering::Relaxed));
}

/// Without rates: a table that has some takes a lock for each request, which orders the threads
/// where the atomics alone have to.
fn table(max_size: usize) -> StickTable {
    StickTable::new(StickTableConfig {
        name: "t".into(),
        key_type: KeyType::Integer,
        max_size,
        expire: Duration::from_secs(600),
        flags: TrackFlags { http_req_cnt: true, ..Default::default() },
        track_conn_rate_ms: None,
        track_http_req_rate_ms: None,
        track_http_err_rate_ms: None,
        ..Default::default()
    })
    .with_sync()
}

/// A peer's sender: where it is in each shard, and the last count it was sent of each key.
#[derive(Default)]
struct Peer {
    at: [u64; StickTable::SYNC_SHARDS],
    sent: std::collections::BTreeMap<u32, u32>,
}

impl Peer {
    fn round(&mut self, t: &StickTable) {
        for shard in 0..StickTable::SYNC_SHARDS {
            t.heard(shard);
            let mut changes = Vec::new();
            let end = t.changes(shard, self.at[shard], usize::MAX, &mut changes).expect("all of them");
            for change in &changes {
                let Some(entry) = t.changed(change) else { continue };
                entry.read(|key, _, mut values| {
                    let Key::Integer(key) = key else { panic!("{key:?}") };
                    let count = Iterator::find_map(&mut values, |v| if let Value::Unsigned(n) = v { Some(n) } else { None });
                    self.sent.insert(key, count.expect("a counter"));
                });
            }
            self.at[shard] = end;
        }
    }
}

fn request(t: &StickTable, key: &StickKey) {
    t.record_request(key, 0, 0).expect("counted");
}

/// Two requests change an entry while the sender is at work. When it is not woken again, it has
/// sent the last value.
#[test]
fn a_sender_that_sleeps_has_sent_everything() {
    model(3, || {
        let woken = Arc::new(AtomicBool::new(false));
        let t = Arc::new(table(4));
        let w = woken.clone();
        t.on_change(move |_| w.store(true, Ordering::Release));
        request(&t, &A);
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let t = t.clone();
                thread::spawn(move || request(&t, &A))
            })
            .collect();
        let mut peer = Peer::default();
        woken.store(false, Ordering::Relaxed);
        peer.round(&t);
        for w in writers {
            w.join().expect("writer");
        }
        if woken.load(Ordering::Acquire) {
            peer.round(&t);
        }
        assert_eq!(peer.sent.get(&1), Some(&3));
    });
}

/// A key in the shard of `key`, which it returns too: found in a model of its own, as every run
/// of a model must do the same.
fn neighbour(key: &StickKey) -> (StickKey, usize) {
    let found = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (out, key) = (found.clone(), key.clone());
    model(0, move || {
        let shard = |k: &StickKey| {
            let t = table(1);
            request(&t, k);
            (0..StickTable::SYNC_SHARDS).find(|&s| t.collect(s) > 0).expect("a shard")
        };
        let here = shard(&key);
        let other = (2..100).map(StickKey::Integer).find(|k| shard(k) == here).expect("a key");
        *out.lock().unwrap() = Some((other, here));
    });
    let found = found.lock().unwrap().take();
    found.expect("a key")
}

/// Another peer's sender empties the list while this one looks at it: this one is not woken for
/// what the other found, nor for a change that came before it said that it was awake.
#[test]
fn a_sender_beside_another_misses_nothing() {
    let (b, shard) = neighbour(&A);
    model(3, move || {
        let woken = Arc::new(AtomicBool::new(false));
        let t = Arc::new(table(4));
        let w = woken.clone();
        t.on_change(move |_| w.store(true, Ordering::Release));
        request(&t, &A);
        request(&t, &b);
        // Both are awake now, for the change of `A`; that of `b` was sent.
        let mut peer = Peer::default();
        peer.round(&t);
        request(&t, &A);
        woken.store(false, Ordering::Relaxed);
        let other = {
            let t = t.clone();
            thread::spawn(move || t.collect(shard))
        };
        let writer = {
            let (t, b) = (t.clone(), b.clone());
            thread::spawn(move || request(&t, &b))
        };
        peer.round(&t);
        writer.join().expect("writer");
        other.join().expect("other");
        if woken.load(Ordering::Acquire) {
            peer.round(&t);
        }
        assert_eq!(peer.sent.values().copied().collect::<Vec<_>>(), [2, 2]);
    });
}

/// Two peers read the same entry, each at its own pace, while it changes.
#[test]
fn a_change_reaches_both_peers() {
    model(2, || {
        let t = Arc::new(table(4));
        request(&t, &A);
        let other = {
            let t = t.clone();
            thread::spawn(move || {
                let mut peer = Peer::default();
                peer.round(&t);
                peer
            })
        };
        let writer = {
            let t = t.clone();
            thread::spawn(move || request(&t, &A))
        };
        let mut peer = Peer::default();
        peer.round(&t);
        writer.join().expect("writer");
        for mut p in [peer, other.join().expect("peer")] {
            p.round(&t);
            assert_eq!(p.sent.get(&1), Some(&2));
        }
    });
}

/// An entry goes and its slot takes another key while the sender collects.
#[test]
fn a_reused_slot_is_sent_as_what_it_holds_now() {
    model(3, || {
        let t = Arc::new(table(1));
        request(&t, &A);
        let writer = {
            let t = t.clone();
            thread::spawn(move || {
                t.delete_entry(&A).expect("deleted");
                // Refused while the sender still holds the only slot.
                t.record_request(&B, 0, 0).is_ok()
            })
        };
        let mut peer = Peer::default();
        peer.round(&t);
        let there = writer.join().expect("writer");
        peer.round(&t);
        assert_eq!(peer.sent.get(&2), there.then_some(&1));
        assert!(peer.sent.get(&1).is_none_or(|&n| n == 1));
    });
}

/// `clear table` finds an entry unused while a session starts to track it.
#[test]
fn a_tracked_entry_is_never_removed() {
    model(3, || {
        let t = Arc::new(table(4));
        // The handle of a session that let go of the entry: it needs no lock.
        let mut handle = None;
        t.touch_h(&A, &mut handle).expect("made");
        let session = {
            let t = t.clone();
            thread::spawn(move || t.track_entry_h(&A, false, &mut handle).expect("tracked"))
        };
        let _ = t.remove_unused(&A);
        session.join().expect("session");
        assert_eq!(t.get_entry(&A).expect("table").map(|e| e.trackers), Some(1));
        assert_eq!(t.remove_unused(&A), Some(false));
    });
}

/// `set server addr` from two threads while a connection reads where to go.
#[test]
fn an_address_is_read_whole() {
    model(2, || {
        let [a, b, c] = ["[1:2:3:4:5:6:7:8]:9", "10.0.0.1:80", "[a:b:c:d:e:f:a:b]:99"].map(|x| x.parse().expect("address"));
        let cell = Arc::new(SeqAddr::new(a));
        let writers = [b, c].map(|x| {
            let cell = cell.clone();
            thread::spawn(move || cell.store(x))
        });
        let seen = cell.load();
        assert!([a, b, c].contains(&seen), "{seen}");
        for w in writers {
            w.join().expect("writer");
        }
        let left = cell.load();
        assert!([b, c].contains(&left), "{left}");
    });
}

/// A server's name changes while a worker writes down its key: the cell never keeps the old one.
/// The keys may not be made yet, and who changes the name does not make them (`srv_set.rs`,
/// `forget_key`): `there` stands for that.
#[test]
fn a_key_is_not_kept_of_an_old_name() {
    model(3, || {
        let s = Arc::new((AtomicUsize::new(0), AtomicBool::new(false), KeyCell::default()));
        let worker = {
            let s = s.clone();
            thread::spawn(move || {
                let (name, there, cell) = &*s;
                there.store(true, Ordering::Release);
                cell.fill(|| Some(["old", "new"][name.load(Ordering::Relaxed)].to_owned()));
            })
        };
        let (name, there, cell) = &*s;
        name.store(1, Ordering::Relaxed);
        KeyCell::before_forget();
        if there.load(Ordering::Acquire) {
            cell.forget();
        }
        worker.join().expect("worker");
        let kept = cell.load().and_then(KeyId::text);
        assert!(kept.as_deref().is_none_or(|k| k == "new"), "{kept:?}");
    });
}
