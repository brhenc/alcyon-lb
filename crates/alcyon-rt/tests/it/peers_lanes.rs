// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T681: `tune.alcyon.peers-lanes`. Two Alcyon share the tables over several connections at
//! once; with `HAProxy`, or an Alcyon that has no lanes, there is one session as ever.

use crate::common;
use crate::peers::{
    against_the_test, alcyon, both_ways_with, certificates, over_a_reload_with, until, Node, Played, RESYNC_CONFIRM, RESYNC_FINISHED, RESYNC_REQUEST,
};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

fn lanes(n: usize) -> impl Fn(&Node) {
    move |node| node.edit(&[("global\n", &format!("global\n  tune.alcyon.peers-lanes {n}\n"))])
}

/// The connections made to one of `addrs`.
fn connections(addrs: &[SocketAddr]) -> usize {
    let ports: Vec<String> = addrs.iter().map(|a| format!(":{:04X}", a.port())).collect();
    let table = std::fs::read_to_string("/proc/net/tcp").expect("tcp");
    let open = |l: &&str| {
        let mut words = l.split_whitespace().skip(1);
        let (local, state) = (words.next().unwrap_or(""), words.nth(1));
        state == Some("01") && ports.iter().any(|p| local.ends_with(p))
    };
    table.lines().filter(open).count()
}

/// Two nodes prepared each their way, and how many connections they keep; the tables of both
/// are the same, whoever counted.
fn pair(a: (&std::path::Path, &dyn Fn(&Node)), b: (&std::path::Path, &dyn Fn(&Node)), wanted: usize) {
    let addrs = [common::reserve_addr(), common::reserve_addr()];
    let peers = [("a", addrs[0]), ("b", addrs[1])];
    let [a, b] = [(a, "a"), (b, "b")].map(|((binary, prepare), me)| {
        let mut n = Node::new(binary, me, &peers);
        n.edit(&[("global\n", "global\n  nbthread 4\n")]);
        prepare(&n);
        n.start(&[]);
        (0..40).for_each(|i| n.count(&format!("{me}{i}")));
        n
    });
    for i in 0..40 {
        b.has(&format!("a{i}"), 1);
        a.has(&format!("b{i}"), 1);
    }
    // Wait until the expected number of lane connections is established before checking
    // that it stays steady across the 2 s window.
    assert!(until(|| connections(&addrs) == wanted), "{} connections, not {wanted}\n{}", connections(&addrs), a.cli("show peers"));
    // Two processes that connect at once try again, HAProxy half a second later.
    let stay = || (0..40).all(|i| {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        // (The kernel's table is not read in one step: a connection can be missed.)
        (0..3).any(|_| connections(&addrs) == wanted)
    });
    assert!(until(stay), "{} connections, not {wanted}\n{}", connections(&addrs), a.cli("show peers"));
    a.count("a1");
    b.has("a1", 2);
}

#[test]
fn two_processes_share_the_tables_over_four_connections() {
    pair((&alcyon(), &lanes(4)), (&alcyon(), &lanes(4)), 4);
}

#[test]
fn the_smaller_number_counts() {
    pair((&alcyon(), &lanes(7)), (&alcyon(), &lanes(3)), 3);
    pair((&alcyon(), &lanes(4)), (&alcyon(), &|_| {}), 1);
}

#[test]
fn haproxy_has_one_session() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        pair((&alcyon(), &lanes(4)), (&haproxy, &|_| {}), 1);
        pair((&haproxy, &|_| {}), (&alcyon(), &lanes(4)), 1);
    }
}

#[test]
fn a_process_that_restarts_learns_over_the_lanes() {
    both_ways_with(&alcyon(), &alcyon(), lanes(4));
}

#[test]
fn a_reload_teaches_over_the_lanes() {
    over_a_reload_with(&alcyon(), &alcyon(), lanes(4));
}

#[test]
fn lanes_in_tls() {
    let tls = certificates();
    pair((&alcyon(), &|n| { n.with_tls(&tls); lanes(3)(n) }), (&alcyon(), &|n| { n.with_tls(&tls); lanes(3)(n) }), 3);
}

/// `a` with two lanes, where it listens, and where its peer `b`, the test, is.
fn two_lanes_against_the_test() -> (Node, SocketAddr, TcpListener) {
    let (at, b) = (common::reserve_addr(), common::reserve_addr());
    let listener = TcpListener::bind(b).expect("bind");
    let mut a = Node::new(&alcyon(), "a", &[("a", at), ("b", b)]);
    a.edit(&[("global\n", "global\n  nbthread 4\n")]);
    lanes(2)(&a);
    a.start(&[]);
    (a, at, listener)
}

fn lane(to: SocketAddr, epoch: &str, lane: usize) -> (Played, String) {
    let mut p = Played::connect(to, &format!("HAProxyS 2.1\na\nb 1 1 alcyon-lanes=9 epoch={epoch} lane={lane}\n"));
    let status = p.line();
    (p, status)
}

#[test]
fn a_lesson_is_over_when_each_lane_has_ended_its_own() {
    let (a, at, _b) = two_lanes_against_the_test();
    let group = |epoch| [0, 1].map(|n| {
        let (mut p, status) = lane(at, epoch, n);
        assert_eq!(status, "200 alcyon-lanes=2");
        p.wait_for(&RESYNC_REQUEST);
        p
    });
    let [mut first, second] = group("1f");
    first.sock.write_all(&RESYNC_FINISHED).expect("finished");
    first.wait_for(&RESYNC_CONFIRM);
    a.shows(&["resync=FROMREMOTE", "learn_state=PROCESSING"]);
    // It is lost with what it was to teach, and the other one with it.
    drop(second);
    assert!(first.is_closed());
    a.shows(&["resync=FROMREMOTE", "id=b(remote,inactive)"]);
    let group = group("20");
    a.shows(&["lanes=2"]);
    for mut p in group.into_iter().rev() {
        a.shows(&["resync=FROMREMOTE"]);
        p.sock.write_all(&RESYNC_FINISHED).expect("finished");
        p.wait_for(&RESYNC_CONFIRM);
        std::mem::forget(p);
    }
    a.shows(&["resync=FINISHED"]);
}

#[test]
fn a_lesson_in_part_over_one_lane_is_one_in_part() {
    let (a, at, _b) = two_lanes_against_the_test();
    let mut group = [0, 1].map(|n| lane(at, "1", n).0);
    for (p, end) in group.iter_mut().zip([[0, 2], RESYNC_FINISHED]) {
        p.wait_for(&RESYNC_REQUEST);
        p.sock.write_all(&end).expect("end");
        p.wait_for(&RESYNC_CONFIRM);
    }
    a.shows(&["learn_state=NOTASSIGNED"]);
    assert!(a.cli("show peers").contains("resync=FROMREMOTE"));
}

#[test]
fn a_lane_belongs_to_its_group() {
    let (_a, at, _b) = two_lanes_against_the_test();
    assert_eq!(lane(at, "5", 1).1, "300", "there is no group");
    let (mut first, status) = lane(at, "5", 0);
    assert_eq!(status, "200 alcyon-lanes=2");
    assert_eq!(lane(at, "6", 1).1, "300", "another one");
    assert_eq!(lane(at, "5", 2).1, "300", "it has two");
    let (_second, status) = lane(at, "5", 1);
    assert_eq!(status, "200 alcyon-lanes=2");
    assert_eq!(lane(at, "5", 1).1, "300", "there already");
    // A session without lanes takes the place of all.
    let mut p = Played::connect(at, "HAProxyS 2.1\na\nb 1 1\n");
    assert_eq!(p.line(), "200");
    assert!(first.is_closed());
}

#[test]
fn a_group_that_stays_incomplete_ends() {
    let (_a, at, _b) = two_lanes_against_the_test();
    let (mut first, _) = lane(at, "5", 0);
    first.wait_for(&RESYNC_REQUEST);
    let since = std::time::Instant::now();
    // It is alive all the time.
    let mut sock = first.sock.try_clone().expect("clone");
    std::thread::spawn(move || while sock.write_all(&[0, 4]).is_ok() { std::thread::sleep(Duration::from_millis(300)) });
    assert!(first.is_closed());
    assert!((4..12).contains(&since.elapsed().as_secs()), "{:?}", since.elapsed());
}

/// What answers the second connection knows no lanes, refuses it, or says nothing: the next
/// time there is one session, and the time after it lanes again.
#[test]
fn a_peer_that_takes_no_second_connection_gets_one_session() {
    for answer in ["200\n", "501\n", "300\n", ""] {
        let (_a, _, b) = two_lanes_against_the_test();
        let (mut first, hello) = Played::accept(&b);
        assert!(hello.contains(" alcyon-lanes=2 epoch=") && hello.ends_with(" lane=0"), "{hello}");
        first.sock.write_all(b"200 alcyon-lanes=2\n").expect("status");
        let (mut second, other) = Played::accept(&b);
        assert_eq!(other, hello.replace(" lane=0", " lane=1"));
        if answer.is_empty() {
            drop(second);
        } else {
            second.sock.write_all(answer.as_bytes()).expect("status");
            assert!(second.is_closed());
        }
        assert!(first.is_closed());
        let (mut p, hello) = Played::accept(&b);
        // Refused for now, as when both sides connect at once: nothing is wrong with lanes.
        assert_eq!(hello.contains("alcyon-lanes"), answer == "300\n", "{answer:?}: {hello}");
        if answer == "200\n" {
            p.sock.write_all(b"200\n").expect("status");
            p.wait_for(&RESYNC_REQUEST);
            drop(p);
            assert!(Played::accept(&b).1.contains("alcyon-lanes=2"));
        }
    }
}

#[test]
fn without_the_setting_the_hello_is_haproxys() {
    let (_a, at, b) = against_the_test();
    let hello = Played::accept(&b).1;
    assert_eq!(hello.split(' ').count(), 4, "{hello}");
    assert_eq!(lane(at, "5", 0).1, "200");
}

/// Passes the connections to `to` on, and cuts the one that `cut` says.
fn relay(listener: TcpListener, to: SocketAddr) -> std::sync::Arc<std::sync::Mutex<Vec<TcpStream>>> {
    let open = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&open);
    std::thread::spawn(move || {
        for from in listener.incoming().map_while(Result::ok) {
            let Ok(to) = TcpStream::connect(to) else { continue };
            for (mut r, mut w) in [(from.try_clone(), to.try_clone()), (to.try_clone(), from.try_clone())].map(|(r, w)| (r.expect("clone"), w.expect("clone"))) {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut r, &mut w);
                    let _ = w.shutdown(std::net::Shutdown::Both);
                });
            }
            kept.lock().expect("open").push(from);
        }
    });
    open
}

#[test]
fn nothing_is_lost_when_a_lane_breaks() {
    let (b_at, between, gone) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let listener = TcpListener::bind(between).expect("bind");
    let mut b = Node::new(&alcyon(), "b", &[("a", gone), ("b", b_at)]);
    let mut a = Node::new(&alcyon(), "a", &[("a", common::reserve_addr()), ("b", between)]);
    for n in [&mut b, &mut a] {
        n.edit(&[("global\n", "global\n  nbthread 4\n")]);
        lanes(4)(n);
        n.start(&[]);
    }
    let open = relay(listener, b_at);
    // Before that each takes what the other has for better than its own.
    [&a, &b].iter().for_each(|n| n.shows(&["resync=FINISHED", "lanes=4"]));
    let mut cuts = 0;
    for round in 0..12 {
        a.shows(&["lanes=4"]);
        for key in 0..60 {
            a.count(&format!("k{key}"));
            if key == 20 + round {
                let mut open = open.lock().expect("open");
                // The newest four are the group.
                let which = open.len() - 1 - round % 4;
                let _ = open[which].shutdown(std::net::Shutdown::Both);
                open.clear();
                cuts += 1;
            }
        }
    }
    assert_eq!(cuts, 12);
    let same = until(|| (0..60).all(|k| b.counted(&format!("k{k}")).is_some_and(|c| c.0 == 12)));
    let counts = |n: &Node| (0..60).filter_map(|k| Some((k, n.counted(&format!("k{k}"))?.0)).filter(|c| c.1 != 12)).collect::<Vec<_>>();
    assert!(same, "a {:?}\nb {:?}\n{}\n{}", counts(&a), counts(&b), a.cli("show peers"), b.cli("show peers"));
}
