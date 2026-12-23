// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Two ends of a session, without the sockets (T681).

use super::*;
use alcyon_stick_table::table::TrackFlags;
use alcyon_stick_table::{KeyType, StickKey, StickTableConfig};
use std::time::Duration;

const MAX: usize = 16384;

/// One node: its tables, and the other one as it follows them.
struct Node {
    shared: Vec<Shared>,
    link: Link,
    push: bool,
    complete: bool,
}

impl Node {
    fn new(names: &[&str]) -> Self {
        let table = |name: &&str| {
            let config = StickTableConfig {
                name: (*name).into(),
                key_type: KeyType::Integer,
                max_size: 10_000,
                expire: Duration::from_secs(60),
                flags: TrackFlags { http_req_cnt: true, ..TrackFlags::default() },
                ..Default::default()
            };
            Shared { table: Arc::new(StickTable::new(config).with_sync()), name: (*name).into() }
        };
        Self { shared: names.iter().map(table).collect(), link: Link::new(names.len()), push: true, complete: true }
    }

    fn count(&self, table: usize, keys: std::ops::Range<u64>) {
        for k in keys {
            self.shared[table].table.record_request(&StickKey::Integer(k), 0, 0).unwrap();
        }
    }

    fn sum(&self, table: usize) -> u64 {
        let t = &self.shared[table].table;
        (0..5000).filter_map(|k| t.get_entry(&StickKey::Integer(k)).ok()?).map(|e| e.http_req_cnt).sum()
    }

    /// One pass with a buffer of `size`.
    fn send(&mut self, size: usize) -> (Vec<u8>, Sent) {
        let mut buf = vec![0; size];
        let mut out = Writer::new(&mut buf);
        let sent = self.link.send(&self.shared, &mut out, self.push, self.complete, 200);
        (out.written().to_vec(), sent)
    }

    fn receive(&mut self, mut data: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some((used, event)) = self.link.receive(&self.shared, data, MAX).unwrap() {
            data = &data[used..];
            events.push(event);
        }
        assert!(data.is_empty());
        events.retain(|e| *e != Event::None);
        events
    }
}

/// Passes both ways until neither has anything to say; how many bytes went each way.
fn talk(a: &mut Node, b: &mut Node, size: usize) -> (usize, usize, Vec<Event>) {
    let (mut ab, mut ba, mut events) = (0, 0, Vec::new());
    loop {
        let (x, sx) = a.send(size);
        events.extend(b.receive(&x));
        let (y, sy) = b.send(size);
        events.extend(a.receive(&y));
        ab += x.len();
        ba += y.len();
        if x.is_empty() && y.is_empty() && sx == Sent::All && sy == Sent::All {
            return (ab, ba, events);
        }
    }
}

fn begin(a: &mut Node, b: &mut Node) {
    a.link.begin(false);
    b.link.begin(false);
}

#[test]
fn changes_go_both_ways_and_are_acknowledged_once() {
    let (mut a, mut b) = (Node::new(&["t", "u"]), Node::new(&["u", "t"]));
    begin(&mut a, &mut b);
    a.count(0, 0..1000);
    b.count(0, 0..10);
    talk(&mut a, &mut b, 500);
    assert_eq!((b.sum(1), a.sum(1)), (1000, 10));
    a.count(0, 5..6);
    let (ab, _, _) = talk(&mut a, &mut b, MAX);
    assert!(ab < 60, "one entry: {ab}");
    assert_eq!(b.sum(1), 1001);
    // Everything was acknowledged, but at most the end of a run.
    begin(&mut a, &mut b);
    let (ab, ba, _) = talk(&mut a, &mut b, MAX);
    assert_eq!((ab, ba), (0, 0));
}

#[test]
fn what_was_not_acknowledged_is_sent_again() {
    let (mut a, mut b) = (Node::new(&["t"]), Node::new(&["t"]));
    begin(&mut a, &mut b);
    a.count(0, 0..150);
    let (lost, _) = a.send(MAX);
    assert!(!lost.is_empty());
    begin(&mut a, &mut b);
    talk(&mut a, &mut b, MAX);
    assert_eq!(b.sum(0), 150);
}

#[test]
fn a_lesson_gives_all_there_is_and_the_changes_follow() {
    for (complete, size) in [(true, MAX), (false, 300)] {
        let (mut a, mut b) = (Node::new(&["t"]), Node::new(&["t"]));
        a.complete = complete;
        a.count(0, 0..2000);
        begin(&mut a, &mut b);
        // Nothing here is new to the peer; a lesson has it all the same.
        talk(&mut a, &mut b, MAX);
        let mut b = Node::new(&["t"]);
        begin(&mut a, &mut b);
        b.link.learn();
        assert!(b.link.is_learning());
        // It counts for itself meanwhile, and says so only once it has learned.
        b.count(0, 3000..3001);
        let (ask, _) = b.send(MAX);
        assert_eq!(ask, [0, 0], "the request and nothing else");
        a.receive(&ask);
        assert!(a.link.is_teaching());
        let (first, _) = a.send(size);
        b.receive(&first);
        a.count(0, 0..2000);
        let (_, _, events) = talk(&mut a, &mut b, size);
        assert_eq!(events, [Event::Learned { complete }, Event::Confirmed]);
        assert!(!a.link.is_teaching() && !b.link.is_learning());
        assert_eq!((b.sum(0), a.sum(0)), (4001, 4001), "complete {complete}");
        // The ids after a lesson are those the peer acknowledges.
        a.count(0, 0..100);
        talk(&mut a, &mut b, size);
        begin(&mut a, &mut b);
        assert_eq!(talk(&mut a, &mut b, MAX).0, 0);
    }
}

#[test]
fn nothing_is_pushed_until_it_may_be() {
    let (mut a, mut b) = (Node::new(&["t"]), Node::new(&["t"]));
    begin(&mut a, &mut b);
    a.count(0, 0..3);
    a.push = false;
    a.link.beat();
    let (_, _, events) = talk(&mut a, &mut b, MAX);
    assert_eq!((events.as_slice(), b.sum(0)), (&[Event::Heartbeat][..], 0));
    a.push = true;
    talk(&mut a, &mut b, MAX);
    assert_eq!(b.sum(0), 3);
}

#[test]
fn a_table_the_other_does_not_have_is_ignored() {
    let (mut a, mut b) = (Node::new(&["only-a", "t"]), Node::new(&["t"]));
    begin(&mut a, &mut b);
    a.count(0, 0..50);
    a.count(1, 0..5);
    talk(&mut a, &mut b, MAX);
    assert_eq!(b.sum(0), 5);
}

#[test]
fn a_malformed_or_long_message_ends_the_session() {
    let mut a = Node::new(&["t"]);
    a.link.begin(false);
    let mut take = |data: &[u8]| a.link.receive(&a.shared, data, 100);
    assert_eq!(take(&[255, 0]), Err(ErrorMessage::Protocol));
    assert_eq!(take(&[10, 0x82, 1, 1]), Err(ErrorMessage::Protocol));
    assert_eq!(take(&[10, 0x84, 1, 1]), Err(ErrorMessage::Protocol));
    assert_eq!(take(&[10, 0x83, 0]), Err(ErrorMessage::Protocol));
    assert_eq!(take(&[10, 0x80, 200]), Err(ErrorMessage::SizeLimit));
    assert_eq!(take(&[10, 0x80, 5, 0]), Ok(None));
    assert_eq!(take(&[10, 0x80, 1, 0]), Ok(Some((4, Event::None))), "an update for no table");
}
