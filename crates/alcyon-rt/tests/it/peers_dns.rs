// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T684: `resolvers` on the line of a remote peer. Its address follows its name at run time, which
//! `HAProxy` does not do: it looks the name up once, at the start.

use crate::common;
use crate::fake_dns::{FakeDns, Zone};
use crate::peers::{alcyon, certificates, until, Node};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

const NAME: &str = "b.test";

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, last)
}

fn zone(last: &[u8]) -> Zone {
    Zone::A(last.iter().map(|n| ip(*n)).collect())
}

/// Where a pod is: another address than the one before, the same port.
fn pod(last: u8, port: u16) -> SocketAddr {
    (ip(last), port).into()
}

/// Has `a` know the peers of `names` by the name [`NAME`] and the port of `port`, with `options`.
fn by_name(a: &Node, dns: &FakeDns, names: &[&str], port: u16, options: &str) {
    for name in names {
        a.edit(&[(&format!("peer {name} 127.0.0.1:{port}\n"), &format!("peer {name} {NAME}:{port} resolvers dns {options}\n"))]);
    }
    let resolvers = format!(
        "resolvers dns\n  nameserver ns1 {}\n  timeout resolve 100ms\n  timeout retry 100ms\n  resolve_retries 1\n  \
         hold nx 300ms\n  hold timeout 300ms\n  hold refused 300ms\n  hold other 300ms\npeers mesh\n",
        dns.addr
    );
    a.edit(&[("peers mesh\n", &resolvers)]);
}

/// `a`, which knows `b` by its name, not started; and the port of `b`.
fn a_and_the_port_of_b(dns: &FakeDns, options: &str) -> (Node, u16) {
    a_at(common::reserve_addr(), dns, options)
}

fn a_at(at: SocketAddr, dns: &FakeDns, options: &str) -> (Node, u16) {
    let b = common::reserve_addr();
    let a = Node::new(&alcyon(), "a", &[("a", at), ("b", b)]);
    by_name(&a, dns, &["b"], b.port(), options);
    (a, b.port())
}

/// The peer `b` at `at`, started; it cannot reach `a` itself.
fn b_at(binary: &Path, at: SocketAddr, prepare: &dyn Fn(&Node)) -> Node {
    let mut b = Node::new(binary, "b", &[("a", common::reserve_addr()), ("b", at)]);
    prepare(&b);
    b.start(&[]);
    b
}

/// What `show peers` of `a` says of `b` after `word`.
fn of_b(a: &Node, word: &str) -> String {
    let shown = a.cli("show peers");
    let b = shown.split("id=b(").nth(1).expect("b");
    b.split_whitespace().find_map(|w| w.strip_prefix(word)).unwrap_or_else(|| panic!("no {word} in {b}")).to_owned()
}

/// `b` goes and comes back somewhere else, with nothing in its tables; then it goes there while
/// the one before is still at work.
fn moves(binary: &Path, prepare: &dyn Fn(&Node), lanes: &str) {
    let dns = FakeDns::start();
    dns.set(NAME, zone(&[2]));
    let (mut a, port) = a_and_the_port_of_b(&dns, "");
    prepare(&a);
    let mut b = b_at(binary, pod(2, port), prepare);
    a.start(&[]);
    a.shows(&["resync=FINISHED", "b(remote,active)", &format!("addr=127.0.0.2:{port}"), lanes]);
    a.count("one");
    b.has("one", 1);
    b.count("two");
    a.has("two", 1);

    b.process = None;
    a.count("meanwhile");
    a.shows(&["b(remote,inactive)"]);
    // A try or two later the next one is seconds away.
    assert!(until(|| of_b(&a, "reconnect=") == "4s" && of_b(&a, "new_conn=") != "1"), "{}", a.cli("show peers"));
    let b = b_at(binary, pod(3, port), prepare);
    let since = Instant::now();
    dns.set(NAME, zone(&[3]));
    a.shows(&["b(remote,active)", &format!("addr=127.0.0.3:{port}"), lanes]);
    assert!(since.elapsed() < Duration::from_millis(2500), "{:?}", since.elapsed());
    for (key, count) in [("one", 1), ("two", 1), ("meanwhile", 1)] {
        b.has(key, count);
    }

    let next = b_at(binary, pod(4, port), prepare);
    dns.set(NAME, zone(&[4]));
    a.shows(&["b(remote,active)", &format!("addr=127.0.0.4:{port}"), lanes]);
    next.has("meanwhile", 1);
    a.count("one");
    next.has("one", 2);
    next.count("two");
    a.has("two", 2);
    b.has("one", 1);
}

#[test]
fn a_peer_that_moves_is_followed_and_learns_all() {
    moves(&alcyon(), &|_| {}, "");
}

#[test]
fn all_lanes_follow_a_peer() {
    let lanes = |n: &Node| n.edit(&[("global\n", "global\n  tune.alcyon.peers-lanes 4\n")]);
    moves(&alcyon(), &lanes, "lanes=4");
}

#[test]
fn haproxy_is_followed() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        moves(&haproxy, &|_| {}, "");
    }
}

#[test]
fn a_peer_is_followed_in_tls() {
    let tls = certificates();
    moves(&alcyon(), &|n| n.with_tls(&tls), "");
}

/// In Kubernetes the other pods are often not there yet.
#[test]
fn a_name_nobody_has_yet_is_waited_for() {
    let dns = FakeDns::start();
    let (mut a, port) = a_and_the_port_of_b(&dns, "");
    a.start(&[]);
    a.count("early");
    a.shows(&[&format!("addr=-:{port}"), "b(remote,inactive)"]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!((of_b(&a, "new_conn="), of_b(&a, "reconnect=")), ("0".to_owned(), "<NEVER>".to_owned()));
    let b = b_at(&alcyon(), pod(2, port), &|_| {});
    dns.set(NAME, zone(&[2]));
    b.has("early", 1);
    a.shows(&[&format!("addr=127.0.0.2:{port}")]);
}

/// Whatever the nameserver says, or does not, the session goes on. Only when it says that there is
/// no such name nothing new is connected to the last address.
#[test]
fn a_session_outlives_the_nameserver() {
    let dns = FakeDns::start();
    dns.set(NAME, zone(&[2]));
    let (mut a, port) = a_and_the_port_of_b(&dns, "");
    let at = pod(2, port);
    let mut b = b_at(&alcyon(), at, &|_| {});
    a.start(&[]);
    a.shows(&["b(remote,active)", "resync=FINISHED"]);
    for (n, silence) in (1..).zip([Zone::Silent, Zone::Refused, Zone::ServFail, Zone::NoData]) {
        dns.set(NAME, silence);
        std::thread::sleep(Duration::from_millis(900));
        a.count("k");
        b.has("k", n);
    }
    assert_eq!((of_b(&a, "new_conn="), of_b(&a, "addr=")), ("1".to_owned(), at.to_string()));
    // It is connected to again where it last was.
    b.process = None;
    a.shows(&["b(remote,inactive)"]);
    b = b_at(&alcyon(), at, &|_| {});
    b.has("k", 4);
    let connections = of_b(&a, "new_conn=");
    dns.set(NAME, Zone::Nx);
    a.shows(&[&format!("addr=-:{port}")]);
    a.count("k");
    b.has("k", 5);
    // It is where it was.
    dns.set(NAME, zone(&[2]));
    a.shows(&[&format!("addr={at}")]);
    a.count("k");
    b.has("k", 6);
    assert_eq!(of_b(&a, "new_conn="), connections);
    dns.set(NAME, Zone::Nx);
    a.shows(&[&format!("addr=-:{port}")]);
    b.process = None;
    a.shows(&["b(remote,inactive)", "reconnect=<NEVER>"]);
}

/// A new pod may be quicker than the nameserver: the session it made is the right one.
#[test]
fn a_session_the_peer_made_stays_when_its_address_changes() {
    let dns = FakeDns::start();
    let at = common::reserve_addr();
    let (mut a, port) = a_at(at, &dns, "");
    a.start(&[]);
    let mut b = Node::new(&alcyon(), "b", &[("a", at), ("b", pod(2, port))]);
    b.start(&[]);
    a.shows(&["b(remote,active)", "resync=FINISHED"]);
    dns.set(NAME, zone(&[2]));
    a.shows(&[&format!("addr=127.0.0.2:{port}")]);
    a.count("k");
    b.has("k", 1);
    assert_eq!((of_b(&a, "new_conn="), of_b(&a, "coll=")), ("0".to_owned(), "0".to_owned()));
}

/// Peers with one name share out its addresses, as the servers of a backend do.
#[test]
fn peers_with_one_name_do_not_have_one_address() {
    let dns = FakeDns::start();
    dns.set(NAME, zone(&[2, 3]));
    let port = common::reserve_addr().port();
    let peers = [("a", common::reserve_addr()), ("b", pod(1, port)), ("c", pod(1, port))];
    let mut a = Node::new(&alcyon(), "a", &peers);
    by_name(&a, &dns, &["b", "c"], port, "init-addr none");
    a.start(&[]);
    a.shows(&[&format!("addr=127.0.0.2:{port}"), &format!("addr=127.0.0.3:{port}")]);
    dns.set(NAME, zone(&[3]));
    a.shows(&[&format!("addr=-:{port}"), &format!("addr=127.0.0.3:{port}")]);
}

#[test]
fn a_network_is_preferred_and_the_first_address_may_be_given() {
    let dns = FakeDns::start();
    dns.set(NAME, Zone::Silent);
    let (mut a, port) = a_and_the_port_of_b(&dns, "init-addr libc,127.0.0.9 resolve-net 127.0.0.6/31 resolve-prefer ipv4");
    a.start(&[]);
    a.shows(&[&format!("addr=127.0.0.9:{port}"), "last_status=CONN"]);
    dns.set(NAME, zone(&[2, 3, 4, 5, 6, 8]));
    a.shows(&[&format!("addr=127.0.0.6:{port}")]);
}
