// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T684: `peer-template`. The SRV records of a name are the peers of a section: processes with one
//! configuration find each other, come and go. `HAProxy` has nothing like it; it takes part as a
//! peer that has a line.

use crate::common;
use crate::fake_dns::{srv_zone, FakeDns, Zone};
use crate::peers::{alcyon, certificates, over_a_reload_with, until, Node};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

const NAME: &str = "_p._tcp.test";

/// `me` at `at`, not started, whose section has at most `max` peers by their records; `lines` go
/// into the section, `options` onto the line of the template.
fn pod_with(me: &str, at: SocketAddr, dns: &FakeDns, max: usize, lines: &str, options: &str) -> Node {
    let node = Node::new(&alcyon(), me, &[(me, at)]);
    by_records(&node, &format!("  peer {me} {at}\n"), at, dns, &format!("{lines}  peer-template {max} {NAME} resolvers dns {options}\n"));
    node
}

fn by_records(node: &Node, peers: &str, at: SocketAddr, dns: &FakeDns, lines: &str) {
    node.edit(&[
        (peers, &format!("  bind {at}\n{lines}")),
        ("peers mesh\n", &format!(
            "resolvers dns\n  nameserver ns1 {}\n  timeout resolve 100ms\n  timeout retry 100ms\n  resolve_retries 1\n  \
             hold nx 300ms\n  hold timeout 300ms\n  hold refused 300ms\n  hold other 300ms\npeers mesh\n",
            dns.addr
        )),
    ]);
}

fn pod(me: &str, at: SocketAddr, dns: &FakeDns, max: usize) -> Node {
    let mut node = pod_with(me, at, dns, max, "", "");
    node.start(&[]);
    node
}

/// The records of these pods, with their addresses.
fn records(pods: &[(&str, SocketAddr)]) -> Zone {
    let targets: Vec<String> = pods.iter().map(|(name, _)| format!("{name}.test")).collect();
    let all: Vec<_> = pods.iter().zip(&targets).map(|((_, at), target)| (1, at.port(), target.as_str(), Some([127, 0, 0, 1]))).collect();
    srv_zone(&all)
}

fn is_active(node: &Node, names: &[&str]) {
    let active: Vec<String> = names.iter().map(|n| format!("id={n}(remote,active)")).collect();
    node.shows(&active.iter().map(String::as_str).collect::<Vec<_>>());
}

fn mesh(edit: &dyn Fn(&Node)) {
    let dns = FakeDns::start();
    let start = |me: &str, at| {
        let mut node = pod_with(me, at, &dns, 4, "", "");
        edit(&node);
        node.start(&[]);
        node
    };
    let at: [SocketAddr; 4] = std::array::from_fn(|_| common::reserve_addr());
    // The first one is alone, and has nobody to learn from yet.
    dns.set(NAME, records(&[("a", at[0])]));
    let a = start("a", at[0]);
    a.count("early");
    let b = start("b", at[1]);
    let mut c = start("c", at[2]);
    std::thread::sleep(Duration::from_millis(300));
    assert!(!a.cli("show peers").contains("remote,"), "{}", a.cli("show peers"));

    dns.set(NAME, records(&[("a", at[0]), ("b", at[1]), ("c", at[2])]));
    is_active(&a, &["b", "c"]);
    is_active(&b, &["a", "c"]);
    is_active(&c, &["a", "b"]);
    assert!(!a.cli("show peers").contains("id=a(remote"), "{}", a.cli("show peers"));
    [&b, &c].iter().for_each(|n| n.has("early", 1));
    b.count("early");
    [&a, &c].iter().for_each(|n| n.has("early", 2));

    // Out of the records is not gone: only once the session is over nobody connects again.
    dns.set(NAME, records(&[("a", at[0]), ("b", at[1])]));
    a.shows(&["id=c(remote,active) addr=-:"]);
    a.count("later");
    c.has("later", 1);
    c.process = None;
    a.shows(&["id=c(remote,inactive) addr=-:"]);
    a.count("later");
    b.has("later", 2);

    // It is back somewhere else, with nothing in its tables; and there is one more.
    let c = start("c", at[3]);
    let d = start("d", at[2]);
    dns.set(NAME, records(&[("a", at[0]), ("d", at[2]), ("b", at[1]), ("c", at[3])]));
    is_active(&a, &["b", "c", "d"]);
    is_active(&d, &["a", "b", "c"]);
    for node in [&c, &d] {
        node.has("early", 2);
        node.has("later", 2);
        // A lesson that still goes on may bring an older value after a newer one, as in `HAProxy`.
        node.shows(&["resync=FINISHED"]);
    }
    d.count("early");
    [&a, &b, &c].iter().for_each(|n| n.has("early", 3));
}

#[test]
fn processes_with_one_configuration_find_each_other() {
    mesh(&|_| {});
}

#[test]
fn processes_with_one_configuration_find_each_other_with_lanes() {
    mesh(&|n| n.edit(&[("global\n", "global\n  tune.alcyon.peers-lanes 4\n")]));
}

/// Its sessions go on whatever the nameserver says, or does not.
#[test]
fn a_mesh_outlives_the_nameserver() {
    let dns = FakeDns::start();
    let at = [common::reserve_addr(), common::reserve_addr()];
    let pods = [("a", at[0]), ("b", at[1])];
    dns.set(NAME, records(&pods));
    let a = pod("a", at[0], &dns, 4);
    let mut b = pod("b", at[1], &dns, 4);
    is_active(&a, &["b"]);
    for (n, silence) in (1..).zip([Zone::Silent, Zone::Refused, Zone::ServFail, Zone::NoData, Zone::Nx]) {
        // Each time from records that are there.
        dns.set(NAME, records(&pods));
        std::thread::sleep(Duration::from_millis(400));
        dns.set(NAME, silence);
        std::thread::sleep(Duration::from_millis(900));
        a.count("k");
        b.has("k", n);
    }
    a.shows(&["id=b(remote,active) addr=-:"]);
    dns.set(NAME, records(&pods));
    a.shows(&[&format!("id=b(remote,active) addr={}", at[1])]);
    // While it is silent the last answer counts.
    dns.set(NAME, Zone::Silent);
    std::thread::sleep(Duration::from_millis(900));
    b.process = None;
    a.shows(&["id=b(remote,inactive)"]);
    assert!(a.cli("show peers").contains(&format!("addr={}", at[1])), "{}", a.cli("show peers"));
}

/// One place: the second peer waits until the first is gone, and then is not taken for it.
#[test]
fn a_place_goes_to_the_next_peer_when_the_one_before_is_gone() {
    let dns = FakeDns::start();
    let at = [common::reserve_addr(), common::reserve_addr(), common::reserve_addr()];
    dns.set(NAME, records(&[("a", at[0]), ("b", at[1])]));
    let a = pod("a", at[0], &dns, 1);
    let mut b = pod("b", at[1], &dns, 1);
    is_active(&a, &["b"]);
    for key in ["one", "two"] {
        a.count(key);
        b.has(key, 1);
    }
    dns.set(NAME, records(&[("a", at[0]), ("c", at[2]), ("b", at[1])]));
    let c = pod("c", at[2], &dns, 1);
    // It asks for no lesson any more: what it gets later are the changes it has not seen.
    c.shows(&["resync=FINISHED"]);
    // In its records, and still connected.
    dns.set(NAME, records(&[("a", at[0]), ("c", at[2])]));
    std::thread::sleep(Duration::from_millis(500));
    is_active(&a, &["b"]);
    assert!(!a.cli("show peers").contains("id=c("), "{}", a.cli("show peers"));
    b.process = None;
    is_active(&a, &["c"]);
    assert!(!a.cli("show peers").contains("id=b("), "{}", a.cli("show peers"));
    // What `b` had been sent is new to `c`.
    for key in ["one", "two"] {
        c.has(key, 1);
        c.count(key);
        a.has(key, 2);
    }
}

#[cfg(target_os = "linux")]
/// The process is at its limit of threads when a peer comes: it says so and goes on.
#[test]
fn a_peer_there_is_no_thread_for_is_reported() {
    use rustix::process::{getuid, prlimit, Pid, Resource, Rlimit};
    if getuid().is_root() {
        return; // The limit does not hold for root.
    }
    let dns = FakeDns::start();
    let at = [common::reserve_addr(), common::reserve_addr(), common::reserve_addr()];
    dns.set(NAME, records(&[("a", at[0]), ("b", at[1])]));
    let mut a = pod_with("a", at[0], &dns, 4, "", "");
    a.edit(&[("global\n", "global\n  nbthread 1\n")]);
    a.start(&[]);
    let b = pod("b", at[1], &dns, 4);
    // All the threads it needs so far are there.
    is_active(&a, &["b"]);
    let pid = Pid::from_child(&a.process.as_ref().expect("started").0);
    prlimit(Some(pid), Resource::Nproc, Rlimit { current: Some(1), maximum: None }).map(drop).or_else(|_| {
        // A hard limit there is can only be kept or lowered.
        prlimit(Some(pid), Resource::Nproc, Rlimit { current: Some(1), maximum: Some(1) }).map(drop)
    }).expect("limit");
    dns.set(NAME, records(&[("a", at[0]), ("b", at[1]), ("c", at[2])]));
    assert!(until(|| a.errors().contains("Peers mesh: cannot start a thread for a new peer: ")), "{}", a.errors());
    a.count("k");
    b.has("k", 1);
}

/// Some nameservers leave the addresses out.
#[test]
fn the_address_of_a_record_without_one_is_looked_up() {
    let dns = FakeDns::start();
    let at = [common::reserve_addr(), common::reserve_addr()];
    dns.set(NAME, srv_zone(&[(1, at[0].port(), "a.test", None), (1, at[1].port(), "b.test", None)]));
    dns.set("a.test", Zone::A(vec![Ipv4Addr::LOCALHOST]));
    let a = pod("a", at[0], &dns, 4);
    let b = pod("b", at[1], &dns, 4);
    a.shows(&[&format!("addr=-:{}", at[1].port())]);
    // `b` finds `a`.
    is_active(&a, &["b"]);
    dns.set("b.test", Zone::A(vec![Ipv4Addr::LOCALHOST]));
    a.shows(&[&format!("id=b(remote,active) addr={}", at[1])]);
    a.count("k");
    b.has("k", 1);
}

#[test]
fn haproxy_takes_part_with_a_line_of_its_own() {
    let Some(haproxy) = common::reference("haproxy/haproxy") else { return };
    let dns = FakeDns::start();
    let at = [common::reserve_addr(), common::reserve_addr(), common::reserve_addr()];
    // A record of its name changes nothing.
    dns.set(NAME, records(&[("a", at[0]), ("b", at[1]), ("h", common::reserve_addr())]));
    let mut h = Node::new(&haproxy, "h", &[("h", at[2]), ("a", at[0]), ("b", at[1])]);
    h.start(&[]);
    h.count("early");
    let [a, b] = [("a", at[0]), ("b", at[1])].map(|(me, own)| {
        let mut node = pod_with(me, own, &dns, 4, &format!("  server h {}\n", at[2]), "");
        node.start(&[]);
        node
    });
    a.shows(&[&format!("id=h(remote,active) addr={}", at[2]), "id=b(remote,active)"]);
    [&a, &b].iter().for_each(|n| n.has("early", 1));
    b.count("late");
    [&a, &h].iter().for_each(|n| n.has("late", 1));
}

/// The certificate has to be for the target of the record, unless the line has `verifyhost`.
#[test]
fn a_certificate_is_checked_against_the_record() {
    let tls = certificates();
    let dir = tls.path().display();
    let check = |other: &str, options: &str, good: bool| {
        let dns = FakeDns::start();
        let at = [common::reserve_addr(), common::reserve_addr()];
        dns.set(NAME, records(&[("a", at[0]), (other, at[1])]));
        let own = format!("ssl crt {dir}/1.pem ca-file {dir}/ca1.pem verify required");
        let [a, b] = [("a", at[0]), (other, at[1])].map(|(me, own_at)| {
            let mut node = pod_with(me, own_at, &dns, 4, "", &format!("{own} {options}"));
            node.edit(&[(&format!("  bind {own_at}\n"), &format!("  bind {own_at} {own}\n"))]);
            node.start(&[]);
            node
        });
        if good {
            is_active(&a, &[other]);
            a.count("k");
            b.has("k", 1);
        } else {
            // Both have tried it more than once, the second time with both listening.
            let tried = |n: &Node| n.cli("show peers").split("(remote").nth(1).is_some_and(|r| !r.contains("new_conn=0") && !r.contains("new_conn=1 "));
            assert!(until(|| tried(&a) && tried(&b)), "{}", a.cli("show peers"));
            [&a, &b].iter().for_each(|n| assert!(!n.cli("show peers").contains("(remote,active)"), "{}", n.cli("show peers")));
        }
    };
    // The certificate is one for `peer.test`.
    check("peer", "", true);
    check("b", "", false);
    check("b", "verifyhost peer.test", true);
}

/// The next process is another one of the same name.
#[test]
fn a_reload_keeps_the_tables_of_a_mesh() {
    let dns = FakeDns::start();
    let at = common::reserve_addr();
    dns.set(NAME, records(&[("a", at)]));
    over_a_reload_with(&alcyon(), &alcyon(), |n| {
        let peers = n.lines_with("  peer ");
        by_records(n, &peers, at, &dns, &format!("  peer-template 4 {NAME} resolvers dns\n"));
    });
}
