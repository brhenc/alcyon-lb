// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The test helpers themselves (`tests/common`): the port reservation. (The daemon guard,
//! `common::Alcyon`, has its own test: `spawned_alcyon_stopped_on_panic.rs`.)
//!
//! 2026-11-09: 24 alcyon daemons left behind by `h3_track_sc` tests that had failed (their
//! `common::stop` came after an assertion that panicked) held 24 UDP ports with
//! `SO_REUSEPORT`. `reserve_addr` probed a port with a TCP bind only, so it handed those ports
//! out again; a QUIC test's alcyon then joined the orphan's reuseport group and the kernel sent
//! it part of the test's datagrams. One QUIC test or another failed in the parallel run of
//! every gate that day.

use crate::common;

use std::net::SocketAddr;

/// A UDP socket bound the way alcyon binds a QUIC listener (`SO_REUSEPORT`), on a port from
/// [`common::reserve_addr`]: outside the ephemeral range and locked for this process. A port from
/// `bind(:0)` is ephemeral, and in the parallel run any other test's `connect()` could take it
/// between the drop and the check (`a_free_port_is_bindable` failed so, 2026-11-09).
fn hold_udp_reuseport() -> (rustix::fd::OwnedFd, SocketAddr) {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let addr = common::reserve_addr();
    let fd = rustix::net::socket_with(AddressFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC, None).unwrap();
    rustix::net::sockopt::set_socket_reuseport(&fd, true).unwrap();
    rustix::net::bind(&fd, &addr).unwrap();
    (fd, addr)
}

#[test]
fn a_port_a_quic_listener_holds_is_not_bindable() {
    let (_held, addr) = hold_udp_reuseport();
    assert!(!common::bindable(addr), "{addr} is held by a UDP SO_REUSEPORT socket, yet reported bindable");
}

#[test]
fn a_free_port_is_bindable() {
    let (held, addr) = hold_udp_reuseport();
    drop(held);
    // A child another test forked before the drop has a copy until it execs.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut free = common::bindable(addr);
    while !free && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
        free = common::bindable(addr);
    }
    assert!(free, "{addr} is free, yet reported not bindable");
}

/// Bound is not listening, for a port and for a socket file; and a socket renamed after its
/// bind, as `alcyon` and `HAProxy` do, is found by the name it has now.
/// A connection in the backlog is not taken, nor is one with bytes the other end has not read.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "netstat does not tell a connection in the backlog from an accepted one")]
fn wait_taken_returns_once_the_connection_is_accepted_and_read() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};
    let pause = Duration::from_millis(150);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut client = std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let began = Instant::now();
    let late = std::thread::spawn(move || {
        std::thread::sleep(pause);
        listener.accept().expect("accept").0
    });
    assert!(common::wait_taken(&client));
    assert!(began.elapsed() >= pause, "not before the accept: {:?}", began.elapsed());
    let mut taken = late.join().expect("join");
    client.write_all(b"x").expect("write");
    let began = Instant::now();
    let late = std::thread::spawn(move || {
        std::thread::sleep(pause);
        taken.read_exact(&mut [0u8; 1]).expect("read");
        taken
    });
    assert!(common::wait_taken(&client));
    assert!(began.elapsed() >= pause, "not before the read: {:?}", began.elapsed());
    drop(late.join().expect("join"));
    assert!(common::wait_taken(&client), "one the other end has closed was taken");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "netstat does not tell a bound UNIX socket from a listening one")]
fn wait_bound_tells_a_listening_socket_from_a_bound_one() {
    use rustix::net::{AddressFamily, SocketType};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cli");
    let bound = dir.path().join("cli.1.tmp");
    let unix = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    rustix::net::bind_unix(&unix, &rustix::net::SocketAddrUnix::new(&bound).unwrap()).unwrap();
    std::fs::rename(&bound, &path).unwrap();
    for (family, ip) in [(AddressFamily::INET, "127.0.0.1"), (AddressFamily::INET6, "::1")] {
        let addr = SocketAddr::new(ip.parse().unwrap(), common::reserve_port());
        let tcp = rustix::net::socket(family, SocketType::STREAM, None).unwrap();
        // As the reservation's probe: a connection of the test before may be in TIME_WAIT there.
        rustix::net::sockopt::set_socket_reuseaddr(&tcp, true).unwrap();
        rustix::net::bind(&tcp, &addr).unwrap();
        assert!(!common::tcp_listens(addr), "{addr} is bound only");
        rustix::net::listen(&tcp, 1).unwrap();
        assert!(common::wait_bound(&[addr], &[]), "{addr} listens");
    }
    assert!(!common::unix_listens(&path), "bound only");
    rustix::net::listen(&unix, 1).unwrap();
    assert!(common::wait_bound(&[], &[&path]), "listens");
}

/// T766: a whole run keeps about 11,400 ports until it exits and two runs happen at once. The
/// ports a process tries are all different, outside the ephemeral range, and enough for both.
#[test]
fn the_port_windows_hold_two_whole_runs() {
    let start = 12_345;
    let all: std::collections::HashSet<u16> = (0..common::CAPACITY).map(|i| common::candidate(start, i)).collect();
    assert_eq!(all.len(), common::CAPACITY as usize, "a port is tried twice");
    assert!(all.iter().all(|&p| common::in_window(p) && !(32768..=60999).contains(&p)));
    const { assert!(common::CAPACITY >= 2 * 12_500) };
}
