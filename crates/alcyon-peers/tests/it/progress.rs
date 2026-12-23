// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a peer is sent again after its session ends (T681).

use alcyon_peers::progress::Progress;
use proptest::prelude::*;

/// Sends `n` changes of `shard`; the ids start at 1.
fn send(p: &mut Progress<4>, shard: usize, n: u64) {
    for _ in 0..n {
        p.sent(shard, p.position(shard) + 1);
    }
}

fn after_restart(p: &Progress<4>) -> [u64; 4] {
    let mut p = p.clone();
    p.restart();
    std::array::from_fn(|s| p.position(s))
}

#[test]
fn an_acknowledgement_moves_the_shards_whose_changes_it_covers() {
    let mut p = Progress::default();
    send(&mut p, 0, 3);
    send(&mut p, 2, 2);
    send(&mut p, 0, 1);
    assert_eq!([0, 1, 2, 3].map(|s| p.position(s)), [4, 0, 2, 0]);
    assert_eq!(after_restart(&p), [0; 4]);
    p.acknowledged(4);
    assert_eq!(after_restart(&p), [3, 0, 0, 0], "half of the second run");
    p.acknowledged(5);
    assert_eq!(after_restart(&p), [3, 0, 2, 0]);
    p.acknowledged(3);
    p.acknowledged(7);
    p.acknowledged(u32::MAX);
    assert_eq!(after_restart(&p), [3, 0, 2, 0], "an old id, and two never sent");
    p.acknowledged(6);
    assert_eq!(after_restart(&p), [4, 0, 2, 0]);
}

#[test]
fn every_session_counts_from_one() {
    let mut p = Progress::<4>::default();
    assert_eq!(p.next_id(), 1);
    send(&mut p, 0, 1);
    p.taught();
    assert_eq!(p.next_id(), 3);
    p.restart();
    assert_eq!(p.next_id(), 1);
}

#[test]
fn a_skipped_entry_is_covered_by_the_next_one() {
    let mut p = Progress::default();
    p.skipped(2, 7);
    assert_eq!((p.position(2), p.next_id()), (7, 1));
    assert_eq!(after_restart(&p), [0; 4]);
    p.sent(2, 8);
    p.acknowledged(1);
    assert_eq!(after_restart(&p), [0, 0, 8, 0]);
}

#[test]
fn a_hot_shard_is_acknowledged_while_it_goes_on() {
    let mut p = Progress::default();
    send(&mut p, 1, 1000);
    p.acknowledged(990);
    let kept = after_restart(&p)[1];
    assert!((900..=990).contains(&kept), "{kept}");
}

#[test]
fn a_peer_that_never_acknowledges_costs_no_more_and_can_start_to() {
    let mut p = Progress::default();
    for _ in 0..1000 {
        send(&mut p, 0, 1);
        send(&mut p, 1, 1);
    }
    p.acknowledged(1000);
    assert_eq!(after_restart(&p), [0; 4], "forgotten: sent again");
    p.acknowledged(2000);
    assert_eq!(after_restart(&p), [1000, 1000, 0, 0]);
}

#[test]
fn a_confirmed_lesson_is_where_the_changes_go_on_from() {
    let mut p = Progress::default();
    assert!(!p.lesson_confirmed());
    send(&mut p, 0, 2);
    p.lesson_begins([5, 6, 7, 8]);
    p.taught();
    p.acknowledged(3);
    assert_eq!(after_restart(&p), [2, 0, 0, 0], "not confirmed");
    assert!(p.lesson_confirmed());
    assert_eq!([0, 1, 2, 3].map(|s| p.position(s)), [5, 6, 7, 8]);
    assert_eq!(after_restart(&p), [5, 6, 7, 8]);
    send(&mut p, 3, 1);
    p.acknowledged(4);
    assert_eq!(after_restart(&p), [5, 6, 7, 9]);
    p.lesson_begins([0; 4]);
    p.restart();
    assert!(!p.lesson_confirmed(), "the session that asked is gone");
}

proptest! {
    /// Whatever is sent and acknowledged, what counts as received was, in every shard.
    #[test]
    fn nothing_unacknowledged_is_taken_as_received(steps in prop::collection::vec((0usize..4, 1u64..100, 0u32..4), 1..200)) {
        let mut p = Progress::default();
        let (mut id, mut acked, mut log) = (0u32, 0u32, Vec::new());
        for (shard, n, back) in steps {
            send(&mut p, shard, n);
            log.extend((0..n).map(|i| (shard, p.position(shard) - n + 1 + i)));
            id += u32::try_from(n).unwrap();
            if back > 0 {
                acked = acked.max(id - id.min(back * 20));
                p.acknowledged(acked);
            }
            let mut received = [0; 4];
            log[..acked as usize].iter().for_each(|&(s, at)| received[s] = at);
            let kept = after_restart(&p);
            prop_assert!((0..4).all(|s| kept[s] <= received[s]), "{kept:?} of {received:?}");
        }
        p.acknowledged(id);
        prop_assert_eq!(after_restart(&p), [0, 1, 2, 3].map(|s| p.position(s)));
    }
}
