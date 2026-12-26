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

/// The first change of `shard` after `after`, and its entry.
fn next_change(t: &StickTable, shard: usize, after: u64) -> Option<(u64, SharedEntry<'_>)> {
    let mut one = Vec::new();
    t.changes(shard, after, 1, &mut one);
    let change = one.pop()?;
    Some((change.position, t.changed(&change)?))
}

/// Where a peer is in each shard.
struct Peer([u64; SHARDS]);

impl Peer {
    fn new() -> Self {
        Self([0; SHARDS])
    }

    fn pull(&mut self, t: &StickTable) -> Vec<(u32, u32)> {
        let mut got = Vec::new();
        for (shard, at) in self.0.iter_mut().enumerate() {
            t.heard(shard);
            t.collect(shard);
            while let Some((position, entry)) = next_change(t, shard, *at) {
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

/// One peer is sent an entry whose change has no position yet, in a lesson or for a change before:
/// that is not the end of it for the other one.
#[test]
fn a_change_one_peer_read_before_it_was_filed_is_offered_to_the_other() {
    let t = table(100);
    let mut a = Peer::new();
    bump(&t, 1);
    assert_eq!(a.pull(&t), [(1, 1)]);
    bump(&t, 1);
    let (_, entry) = t.next_entry(0).expect("a lesson for another peer");
    assert_eq!(read(&entry), Some((1, 2)));
    assert_eq!(a.pull(&t), [(1, 2)]);
    let shard = shard_for(t.encode_key(&StickKey::Integer(1)).as_slice());
    let mut late = Vec::new();
    t.changes(shard, 0, 1, &mut late);
    bump(&t, 1);
    assert_eq!(read(&t.changed(&late[0]).expect("entry")), Some((1, 3)));
    assert_eq!(a.pull(&t), [(1, 3)]);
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
        let other = (2..1000).find(|&k| shard(k) != shard(1)).unwrap();
        let mut peer = Peer::new();
        bump(&t, 1);
        if collected {
            t.collect(shard(1));
        }
        assert!(t.delete_entry(&StickKey::Integer(1)).unwrap());
        assert!(next_change(&t, shard(1), 0).is_none());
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
    t.on_change(move |_| {
        w.fetch_add(1, Ordering::Relaxed);
    });
    let k = same_shard(&t, 2);
    bump(&t, k[0]);
    bump(&t, k[1]);
    assert_eq!(woken.load(Ordering::Relaxed), 1);
    let mut peer = Peer::new();
    assert_eq!(peer.pull(&t).len(), 2);
    bump(&t, k[0]);
    assert_eq!(woken.load(Ordering::Relaxed), 2);
}

/// Each shard may have a sender of its own, which hears of its changes only.
#[test]
fn the_sender_is_told_which_shard_changed() {
    let t = table(100);
    let told = Arc::new(Mutex::new(Vec::new()));
    let to = Arc::clone(&told);
    t.on_change(move |shard| to.lock().unwrap().push(shard));
    let shard = |k: u32| shard_for(t.encode_key(&StickKey::Integer(k.into())).as_slice());
    let told = || std::mem::take(&mut *told.lock().unwrap());
    let one = same_shard(&t, 3);
    let other: Vec<_> = (1..).filter(|&k| shard(k) == (shard(1) + 1) % SHARDS).take(2).collect();
    bump(&t, one[0]);
    bump(&t, other[0]);
    assert_eq!(told(), [shard(one[0]), shard(other[0])]);
    t.heard(shard(one[0]));
    bump(&t, other[1]);
    assert_eq!(told(), [0; 0], "nobody has listened to that one");
    bump(&t, one[1]);
    bump(&t, one[2]);
    assert_eq!(told(), [shard(one[0])]);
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

/// Learns `conn_cnt` = `n` for key `k`.
fn learn(t: &StickTable, k: u32, expire_ms: Option<u32>, n: u32) {
    let values = [(DataType::ConnCur, 0, Value::Unsigned(77)), (DataType::ConnCnt, 0, Value::Unsigned(n))];
    t.learn(Key::Integer(k), expire_ms, values.map(Ok)).unwrap();
}

fn counts(t: &StickTable, k: u32) -> Option<(u64, u32)> {
    t.get_entry(&StickKey::Integer(k.into())).unwrap().map(|e| (e.conn_cnt, e.conn_cur))
}

#[test]
fn what_is_learned_replaces_the_values_and_is_not_offered() {
    let t = table(100);
    let mut peer = Peer::new();
    t.track_entry(&StickKey::Integer(1), false).unwrap();
    assert_eq!(peer.pull(&t), [(1, 1)]);
    learn(&t, 1, None, 5);
    learn(&t, 2, None, 6);
    assert_eq!((counts(&t, 1), counts(&t, 2)), (Some((5, 1)), Some((6, 0))), "the connections are this node's");
    assert_eq!(peer.pull(&t), []);
    bump(&t, 2);
    assert_eq!(peer.pull(&t), [(2, 7)], "it changed here since");
}

#[test]
fn a_change_not_sent_yet_is_still_offered_after_a_lesson() {
    let t = table(100);
    let mut peer = Peer::new();
    bump(&t, 1);
    learn(&t, 1, None, 5);
    assert_eq!(peer.pull(&t), [(1, 5)]);
}

#[test]
fn a_learned_entry_expires_when_the_peer_says() {
    let t = table(100);
    learn(&t, 1, Some(60), 5);
    learn(&t, 2, Some(u32::MAX), 5);
    let (_, entry) = t.next_entry(1).expect("the second");
    let left = entry.read(|_, left, _| left).expect("read");
    assert!((3_590_000..=3_600_000).contains(&left), "at most the table's own: {left}");
    assert!(counts(&t, 1).is_some());
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!((counts(&t, 1), counts(&t, 2)), (None, Some((5, 0))));
}

/// A node that restarted hears of a change from one peer, then learns the older copy of another.
#[test]
fn an_older_copy_does_not_make_an_entry_expire_sooner() {
    let t = table(100);
    learn(&t, 1, None, 5);
    learn(&t, 1, Some(40), 4);
    bump(&t, 2);
    learn(&t, 2, Some(40), 4);
    learn(&t, 3, Some(40), 4);
    learn(&t, 3, Some(3_600_000), 6);
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!([1, 2, 3].map(|k| counts(&t, k)), [Some((4, 0)), Some((4, 0)), Some((6, 0))]);
}

#[test]
fn what_cannot_be_learned_is_refused() {
    let t = table(1);
    let cut = [Ok((DataType::ConnCnt, 0, Value::Unsigned(3))), Err(Malformed)];
    assert!(matches!(t.learn(Key::Integer(1), None, cut), Err(LearnError::Malformed)));
    assert_eq!(counts(&t, 1), Some((3, 0)), "the values before are kept");
    assert!(matches!(t.learn(Key::Bytes(b"abc"), None, []), Err(LearnError::Key)));
}

#[test]
fn a_value_of_another_form_than_its_type_changes_nothing() {
    let flags = TrackFlags { conn_cnt: true, ..Default::default() };
    let config = StickTableConfig { key_type: KeyType::Integer, max_size: 10, expire: Duration::from_secs(60), flags, track_conn_rate_ms: Some(1000), ..Default::default() };
    let t = StickTable::new(config).with_sync();
    learn(&t, 1, None, 5);
    let values = [(DataType::ConnCnt, 0, Value::Signed(9)), (DataType::ConnRate, 0, Value::Unsigned(9))];
    t.learn(Key::Integer(1), None, values.map(Ok)).unwrap();
    let (_, entry) = t.next_entry(0).expect("the entry");
    let values = entry.read(|_, _, values| values.take(2).collect::<Vec<_>>()).expect("read");
    assert_eq!(values, [Value::Unsigned(5), Value::Rate(Rate::default())]);
}

#[test]
fn an_entry_that_expired_is_not_sent() {
    let t = table_from(10, Duration::from_millis(40), 0, WINDOW);
    bump(&t, 1);
    let shard = (0..SHARDS).find(|&s| t.collect(s) > 0).expect("a change");
    let (_, entry) = next_change(&t, shard, 0).expect("offered");
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(read(&entry), None);
}

#[test]
fn a_server_is_sent_without_its_name() {
    let t = table(10);
    bump(&t, 1);
    let (_, entry) = t.next_entry(0).expect("the entry");
    assert_eq!(load(entry.pin.slot(), None, Instant::now(), DataType::ServerKey, 0), Value::Dict(None));
    assert!(format!("{t:?}").contains("told"), "a table is shown with what peers have not heard of");
}

#[test]
fn changes_come_several_at_a_time() {
    let t = table(100);
    let keys = same_shard(&t, 5);
    let shard = shard_for(t.encode_key(&StickKey::Integer(keys[0].into())).as_slice());
    let mut changes = Vec::new();
    assert_eq!(t.changes(shard, 0, 3, &mut changes), Some(0));
    for &k in &keys {
        bump(&t, k);
    }
    let positions = |changes: &[Change]| changes.iter().map(|c| c.position).collect::<Vec<_>>();
    assert_eq!(t.changes(shard, 0, 3, &mut changes), None);
    assert_eq!(positions(&changes), [1, 2, 3]);
    let read = |c: &Change| read(&t.changed(c)?).map(|(k, _)| k);
    assert_eq!(changes.iter().filter_map(read).collect::<Vec<_>>(), keys[..3]);
    assert_eq!(t.changes(shard, 3, 2, &mut changes), Some(5), "exactly the rest");
    // Gone before it is read, and the log with it: a peer goes to the end all the same.
    assert!(t.delete_entry(&StickKey::Integer(keys[4].into())).unwrap());
    assert_eq!(changes.iter().filter_map(read).collect::<Vec<_>>(), [keys[3]]);
    assert_eq!(t.changes(shard, 4, 2, &mut changes), Some(5));
    assert!(changes.is_empty());
}

#[test]
fn a_shard_whose_changes_are_being_filed_is_not_taken_for_one_without() {
    let t = table(100);
    bump(&t, 1);
    let shard = (0..SHARDS).find(|&s| t.collect(s) > 0).expect("a change");
    // As another peer's thread leaves it between the stack and the log.
    t.sync.as_ref().unwrap().shards[shard].last.store(FILING, Ordering::Relaxed);
    let mut changes = Vec::new();
    assert_eq!(t.changes(shard, 0, 9, &mut changes), Some(1));
    assert_eq!(changes.len(), 1);
}

/// Entries that are new and entries that are there in turn: the guess about the next one is wrong
/// each time, and nothing but the order of the work depends on it.
#[test]
fn an_entry_learned_again_after_a_new_one_is_the_same_entry() {
    let t = table(64);
    let keys = same_shard(&t, 6);
    let count = |k: u32| t.get_entry(&StickKey::Integer(k.into())).unwrap().map(|e| e.conn_cnt);
    bump(&t, keys[0]);
    let mut tracked = None;
    t.track_entry_h(&StickKey::Integer(keys[0].into()), true, &mut tracked).unwrap();
    for (n, &new) in (10..).zip(&keys[1..]) {
        learn(&t, new, None, n);
        learn(&t, keys[0], None, n + 100);
        assert_eq!((count(new), count(keys[0])), (Some(n.into()), Some(u64::from(n) + 100)));
        assert!(t.slab.try_pin_handle(tracked.unwrap()).is_some(), "it is another entry now");
    }
    assert_eq!(t.len(), keys.len());
    // What was taken for an entry that was there is free again: all the table has can be used.
    (0..64).map(|k| 1_000_000 + k).for_each(|k| learn(&t, k, None, 1));
    assert_eq!(t.len(), 64);
}

/// The oldest entry makes room for a new one only.
#[test]
fn an_entry_learned_again_in_a_full_table_evicts_nothing() {
    let t = table(4);
    let keys = same_shard(&t, 5);
    keys[..4].iter().for_each(|&k| learn(&t, k, None, 1));
    learn(&t, keys[3], None, 2);
    learn(&t, keys[0], None, 2);
    let there = |t: &StickTable| keys.iter().filter(|&&k| t.get_entry(&StickKey::Integer(k.into())).unwrap().is_some()).count();
    assert_eq!((t.len(), there(&t)), (4, 4));
    learn(&t, keys[4], None, 2);
    assert!(t.get_entry(&StickKey::Integer(keys[4].into())).unwrap().is_some());
    assert_eq!(there(&t), t.len());
}

/// A panic while the order of the changes for peers is rewritten may leave a change out of it:
/// the table says so, and the process does not go on with it (T622).
#[test]
fn a_panic_inside_the_order_of_changes_leaves_the_table_poisoned() {
    let t = table(16);
    bump(&t, 1);
    assert!(!t.is_poisoned());
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _log = t.sync.as_ref().unwrap().log(3);
        panic!("half-updated");
    }));
    assert!(r.is_err());
    assert!(t.is_poisoned());
}
