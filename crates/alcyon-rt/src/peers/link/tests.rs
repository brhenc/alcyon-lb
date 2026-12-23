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
                track_conn_rate_ms: None,
                track_http_req_rate_ms: None,
                track_http_err_rate_ms: None,
                ..Default::default()
            };
            Shared { table: Arc::new(StickTable::new(config).with_sync()), name: (*name).into(), parts: Parts::default() }
        };
        Self { shared: names.iter().map(table).collect(), link: Link::new(names.len(), 0), push: true, complete: true }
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

/// After the last id comes 1, and a peer that counts for itself would come to 0.
#[test]
fn the_id_is_said_when_they_go_round() {
    let (mut a, mut b) = (Node::new(&["t"]), Node::new(&["t"]));
    begin(&mut a, &mut b);
    a.link.tables[0].progress.count_from(u32::MAX - 2);
    a.count(0, 0..5);
    let (sent, _) = a.send(MAX);
    let (mut rest, mut said) = (&sent[..], Vec::new());
    while let Some((message, used)) = frame::next(rest, MAX).unwrap() {
        if let Message::Update(update) = message {
            said.push(update.has_id);
        }
        rest = &rest[used..];
    }
    assert_eq!(said, [true, false, true, false, false], "the first, and 1");
    b.receive(&sent);
    talk(&mut a, &mut b, MAX);
    assert_eq!((b.sum(0), a.link.tables[0].progress.last_ids()), (5, (3, 3)));
    // All of it was acknowledged: a new session has nothing to send again.
    begin(&mut a, &mut b);
    assert_eq!(talk(&mut a, &mut b, MAX).0, 0);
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

/// The definition of the table of `of`, under another number, name or type of key.
fn definition(id: u32, name: &str, key_type: alcyon_peers::table::KeyType, of: &Node) -> Vec<u8> {
    let table = &of.shared[0].table;
    let mut buf = [0; 200];
    let mut out = Writer::new(&mut buf);
    let define = Define {
        id,
        name: name.as_bytes(),
        key_type,
        key_size: table.wire_key().1,
        stored: table.stored(),
        expire_ms: 1000,
        periods: &table.periods(),
    };
    assert!(write_define(&mut out, &define));
    out.written().to_vec()
}

fn an_update(id: u32, key: u32, count: u32) -> Vec<u8> {
    let mut buf = [0; 100];
    let mut out = Writer::new(&mut buf);
    assert!(write_update(&mut out, Some(id), None, alcyon_peers::table::KeyType::Integer, Key::Integer(key), [Value::Unsigned(count)]));
    out.written().to_vec()
}

#[test]
fn updates_are_for_the_table_defined_or_switched_to() {
    use alcyon_peers::table::KeyType::{Integer, String};
    let mut a = Node::new(&["t", "u"]);
    a.link.begin(false);
    let sums = |a: &Node| (a.sum(0), a.sum(1));
    a.receive(&definition(1, "t", Integer, &Node::new(&["t"])));
    a.receive(&an_update(1, 1, 10));
    a.receive(&definition(2, "u", Integer, &Node::new(&["u"])));
    a.receive(&an_update(1, 1, 20));
    assert_eq!(sums(&a), (10, 20));
    a.receive(&[10, 0x83, 1, 1]);
    a.receive(&an_update(2, 2, 1));
    assert_eq!(sums(&a), (11, 20));
    // A message of a type that does not exist here changes nothing.
    a.receive(&[10, 0xc0, 1, 0]);
    // The number 1 now stands for the other table.
    a.receive(&definition(1, "u", Integer, &Node::new(&["u"])));
    a.receive(&an_update(2, 2, 5));
    a.receive(&[10, 0x83, 1, 1]);
    a.receive(&an_update(3, 3, 5));
    assert_eq!(sums(&a), (11, 30));
    // Other keys: not the table there is here.
    a.receive(&definition(3, "t", String, &Node::new(&["t"])));
    a.receive(&an_update(1, 9, 100));
    assert_eq!(sums(&a), (11, 30));
    // One that ends too early, and a definition that does.
    a.receive(&definition(1, "t", Integer, &Node::new(&["t"])));
    let short = [10, 0x80, 8, 0, 0, 0, 1, 0, 0, 0, 1];
    assert_eq!(a.link.receive(&a.shared, &short, MAX), Err(ErrorMessage::Protocol));
    let mut cut = definition(1, "t", Integer, &Node::new(&["t"]));
    // In the name, and after it.
    for len in [4, 3] {
        cut.truncate(3 + len);
        cut[2] = u8::try_from(len).unwrap();
        assert_eq!(a.link.receive(&a.shared, &cut, MAX), Err(ErrorMessage::Protocol));
    }
}

/// A message for which there is no room is sent by the next pass that has some.
#[test]
fn no_message_is_lost_when_the_buffer_is_full() {
    let (mut a, mut b) = (Node::new(&["t"]), Node::new(&["t"]));
    begin(&mut a, &mut b);
    a.link.learn();
    a.link.beat();
    let mut events = Vec::new();
    let mut by_turns = |a: &mut Node, b: &mut Node| {
        // Two bytes: one control message. Each size here meets each size there.
        let sizes = [0, 1, 2, 100];
        for (to_a, to_b) in sizes.repeat(3).into_iter().flat_map(|x| sizes.map(|y| (x, y))) {
            let (x, _) = a.send(to_b);
            events.extend(b.receive(&x));
            let (y, _) = b.send(to_a);
            events.extend(a.receive(&y));
        }
    };
    by_turns(&mut a, &mut b);
    a.count(0, 0..20);
    assert_eq!(a.send(10), (vec![], Sent::Full), "no room for the definition");
    let (x, sent) = a.send(MAX);
    assert_eq!(sent, Sent::All);
    b.receive(&x);
    by_turns(&mut a, &mut b);
    assert_eq!(b.sum(0), 20);
    assert_eq!(a.link.numbers().next().map(|n| n.acknowledged), Some(20));
    assert_eq!(events, [Event::Heartbeat, Event::Learned { complete: true }, Event::Confirmed]);
}

#[test]
fn a_lesson_leaves_out_what_has_expired() {
    let (mut a, mut b) = (Node::new(&["t"]), Node::new(&["t"]));
    let config = StickTableConfig {
        name: "t".into(),
        key_type: KeyType::Integer,
        max_size: 100,
        expire: Duration::from_millis(30),
        flags: TrackFlags { http_req_cnt: true, ..TrackFlags::default() },
        ..Default::default()
    };
    a.shared[0].table = Arc::new(StickTable::new(config).with_sync());
    begin(&mut a, &mut b);
    a.count(0, 0..5);
    std::thread::sleep(Duration::from_millis(40));
    a.count(0, 5..7);
    b.link.learn();
    let (_, _, events) = talk(&mut a, &mut b, MAX);
    assert_eq!(b.sum(0), 2);
    assert!(events.contains(&Event::Learned { complete: true }), "{events:?}");
}

#[test]
fn a_number_is_in_the_part_of_its_bytes() {
    let parts = Parts::new("t", 5);
    for v in [0u32, 1, 77, u32::MAX] {
        let part = parts.of(Key::Integer(v));
        assert_eq!(part, parts.of(Key::Bytes(&v.to_ne_bytes())));
        assert!((1..=5).contains(&part));
        assert_eq!(Parts::default().of(Key::Integer(v)), 0);
    }
}
