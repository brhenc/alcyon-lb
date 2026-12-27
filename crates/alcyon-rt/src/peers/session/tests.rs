// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The passes of a session over a real connection, one at a time (T681).

use super::super::link::Parts;
use super::*;
use crate::peers::link::Shared;
use alcyon_stick_table::table::TrackFlags;
use alcyon_stick_table::{KeyType, StickKey, StickTable, StickTableConfig};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

const BUFSIZE: usize = 1024;
const AT_ONCE: usize = 200;

/// `a`, whose only peer is `b`, with a table of `entries`.
fn section(entries: u64) -> Section {
    section_with(entries, 1)
}

fn section_with(entries: u64, lanes: usize) -> Section {
    let config = StickTableConfig {
        name: "t".into(),
        key_type: KeyType::Integer,
        max_size: 100_000,
        expire: Duration::from_secs(60),
        flags: TrackFlags { http_req_cnt: true, ..TrackFlags::default() },
        ..Default::default()
    };
    let table = Arc::new(StickTable::new(config).with_sync());
    for k in 0..entries {
        table.record_request(&StickKey::Integer(k), 0, 0).unwrap();
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], 1));
    Section {
        name: "p".into(),
        local: crate::peers::Peer::new("a", addr, 1, 1).unwrap(),
        accept_proxy: false,
        tls: None,
        tables: vec![Shared { table, name: "t".into(), parts: Parts::default() }],
        remotes: vec![crate::peers::Peer::new("b", addr, lanes, 1).unwrap()],
        used: AtomicUsize::new(1),
        template: None,
        grown: crate::waker::Waker::new().unwrap(),
        resync: Mutex::new(resync::Resync::new(Instant::now(), false, 1)),
        updates_at_once: AT_ONCE,
        bufsize: BUFSIZE,
        stop: crate::waker::Waker::new().unwrap(),
        accepting: AtomicUsize::new(0),
    }
}

/// A session `b` asked for, with `rest` sent right after its hello, and the end `b` has.
fn session(section: &Section, rest: Vec<u8>) -> (Peer<'_>, TcpStream) {
    lane(section, 0, None, rest)
}

/// The same for one lane of several.
fn lane(section: &Section, lane: usize, lanes: Option<Lanes>, rest: Vec<u8>) -> (Peer<'_>, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (sock, _) = listener.accept().unwrap();
    sock.set_nonblocking(true).unwrap();
    rustix::net::sockopt::set_socket_send_buffer_size(&sock, 4096).unwrap();
    let now = Instant::now();
    let mut peer = Peer::new(section, 0, lane, now);
    peer.take(Incoming { sock: Stream::new(sock), caller: "b".into(), minor: MINOR, lanes, rest }, now);
    (peer, b)
}

fn runs(peer: &Peer<'_>) -> bool {
    matches!(peer.state, State::Running(_))
}

/// Passes until the connection takes no more.
fn fill_the_connection(peer: &mut Peer<'_>) {
    for _ in 0..100_000 {
        let next = peer.pass(Instant::now());
        assert!(runs(peer));
        if peer.sent < peer.filled {
            assert!(matches!(next, Next::Sleep), "no spin while the peer reads nothing");
            return;
        }
    }
    panic!("the connection took everything");
}

#[test]
fn what_came_before_the_end_counts() {
    let s = section(0);
    // More than one pass takes, in a buffer with room for nothing else.
    let beats = (BUFSIZE + HEADER) / 2;
    let (mut peer, b) = session(&s, [0, 4].repeat(beats));
    b.shutdown(std::net::Shutdown::Write).unwrap();
    let mut passes = 0;
    while runs(&peer) {
        passes += 1;
        assert!(passes < 100);
        let left = passes * AT_ONCE < beats;
        assert_eq!(matches!(peer.pass(Instant::now()), Next::Now), left, "pass {passes}");
    }
    assert_eq!(usize::try_from(peer.info.heartbeats_received), Ok(beats));
    assert_eq!(peer.info.protocol_errors, 0);
}

#[test]
fn a_connection_that_is_full_or_breaks_does_not_hold_the_thread() {
    let s = section(50_000);
    // It asks for all there is and reads none of it.
    let (mut peer, _b) = session(&s, vec![0, 0]);
    fill_the_connection(&mut peer);
    // Broken between the read and the write of a pass.
    let State::Running(sock) = &peer.state else { panic!("runs") };
    sock.sock.shutdown(std::net::Shutdown::Write).unwrap();
    let now = Instant::now();
    assert!(matches!(peer.pass(now), Next::Sleep));
    assert!(!runs(&peer) && !peer.info.connected);
    assert!(peer.at > now, "not tried again at once");
}

#[test]
fn the_process_that_takes_over_is_called_once_this_one_listens_no_more() {
    let s = section(0);
    s.accepting.store(1, Ordering::Release);
    let local = Peer::new(&s, s.remotes.len(), 0, Instant::now());
    std::thread::scope(|scope| {
        let waits = scope.spawn(|| accepts_no_more(&local));
        std::thread::sleep(Duration::from_millis(30));
        assert!(!waits.is_finished());
        s.accepting.store(0, Ordering::Release);
    });
}

/// The section asked the peer for a lesson, and another lane of the group was lost before the
/// group heard of it: nobody would teach, so the next peer may be asked.
#[test]
fn a_group_that_ended_meanwhile_is_not_waited_for() {
    let s = section(0);
    let (peer, _b) = session(&s, Vec::new());
    let now = Instant::now();
    assert!(s.resync().ask(0, now));
    peer.taught_by(peer.epoch);
    assert!(!s.resync().ask(0, now), "it teaches");
    peer.taught_by(peer.epoch.wrapping_add(1));
    assert!(s.resync().ask(0, now), "it left, and may be asked when it is back");
}

/// Passes until there is nothing to do.
fn sleeps(peer: &mut Peer<'_>) {
    for _ in 0..1000 {
        if matches!(peer.pass(Instant::now()), Next::Sleep) {
            assert!(runs(peer));
            let _ = rustix::io::read(&peer.own().wake, &mut [0u8; 8]);
            return;
        }
    }
    panic!("there is always something to do");
}

/// A change is one lane's to send. The others sleep on: with many lanes and few requests, waking
/// them all costs more than the sending.
#[test]
fn a_change_wakes_the_lane_that_sends_it() {
    let s = Arc::new(section_with(0, 4));
    s.resync().learned(0, true, Instant::now());
    let table = &s.tables[0].table;
    let section = Arc::downgrade(&s);
    table.on_change(move |shard| section.upgrade().unwrap().changed(shard));
    let mut key = 0;
    // The lanes there are, then another number of them in the next session.
    for count in [4, 2, 4] {
        let mut lanes: Vec<_> = (0..count)
            .map(|i| lane(&s, i, Some(Lanes { count, lane: i, epoch: 7 + u64::try_from(count).unwrap() }), Vec::new()))
            .collect();
        for _ in 0..40 {
            lanes.iter_mut().for_each(|(l, _)| sleeps(l));
            let ends = || (0..StickTable::SYNC_SHARDS).map(|shard| table.collect(shard)).collect::<Vec<_>>();
            let before = ends();
            table.record_request(&StickKey::Integer(key), 0, 0).unwrap();
            key += 1;
            let shard = ends().iter().zip(&before).position(|(now, then)| now != then).unwrap();
            let woken: Vec<_> = lanes.iter().map(|(l, _)| rustix::io::read(&l.own().wake, &mut [0u8; 8]).is_ok()).collect();
            assert_eq!(woken, (0..count).map(|i| i == shard % count).collect::<Vec<_>>(), "shard {shard} of {count} lanes");
        }
        lanes.iter_mut().for_each(|(l, _)| l.close(Instant::now()));
    }
}

/// The place of `b` goes to `c`, at the same address: the session with `b` ends, and what `b` had is
/// forgotten, but only once every lane has said what that was.
#[test]
fn nothing_of_the_peer_before_is_left_for_the_next_one() {
    let s = section_with(100, 2);
    s.resync().learned(0, true, Instant::now());
    let lanes = |i| Some(Lanes { count: 2, lane: i, epoch: 7 });
    let ((mut first, _b), (mut second, _b2)) = (lane(&s, 0, lanes(0), Vec::new()), lane(&s, 1, lanes(1), Vec::new()));
    *lock(&s.remotes[0].reached) = vec![[9; SHARDS]];
    let before = s.remotes[0].addr.get();
    *lock(&s.remotes[0].who) = Arc::new(Who { name: "c".into(), ..Who::default() });
    s.remotes[0].addr.set(None, 1);
    s.remotes[0].addr.set(before.map(|a| a.ip()), 1);
    let now = Instant::now();
    first.follow(now);
    assert!(!runs(&first) && runs(&second));
    first.meet();
    assert_eq!(first.whom.name, "b", "the other lane is still at work");
    assert!(lock(&s.remotes[0].reached)[0].contains(&9), "what the lane that works has is not told yet");
    second.close(now);
    first.meet();
    assert_eq!(first.whom.name, "c");
    assert_eq!(*lock(&s.remotes[0].reached), vec![[0; SHARDS]]);
}
