// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `bind ... maxconn <n>` limits the concurrent connections accepted on that listener to
//! `<n>` (`0` is unlimited). A full listener stops accepting until a connection it accepted
//! closes, without affecting the other binds of the same frontend. It is also the
//! `listener_backlog()` bind's `maxconn` (between the bind's `backlog` and the proxy's
//! `maxconn`).
//!
//! Expected values measured on HAProxy 3.5-dev11 (the oracle). Task file: tasks/T360.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

// `nbthread 1` gives exactly one worker thread, hence one listener per bind. Without it both
// HAProxy and Alcyon shard each bind into one listener per online CPU, so `maxconn 1` on a
// bind would only apply to one of the shards (a connection could be served by a different,
// non-full shard) and the scenario would not be deterministic.
const GLOBAL: &str = "global\n  nbthread 1\n";

const DEFS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n";

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
    s
}

fn send(s: &mut TcpStream, req: &str) {
    s.write_all(req.as_bytes()).expect("write");
}

fn read_all(s: &mut TcpStream) -> String {
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

/// Spawn the binary with `cfg`; returns whether it started listening on `addr` and the
/// combined stdout/stderr, after stopping the process (it exits on its own when the config is
/// invalid).
fn config_run(cfg: &str, addr: SocketAddr) -> (bool, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut listened = false;
    while Instant::now() < deadline {
        if common::wait_listening(addr) {
            listened = true;
            break;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    common::stop(&mut child);
    let mut out = String::new();
    if let Some(mut so) = child.stdout.take() {
        let _ = so.read_to_string(&mut out);
    }
    if let Some(mut se) = child.stderr.take() {
        let _ = se.read_to_string(&mut out);
    }
    (listened, out)
}

/// Rows 1-2: `maxconn 1` on `p1` stops `p1` from accepting a second connection while one is
/// open, without affecting `p2` (`maxconn 10`); when the open connection closes, `p1`
/// accepts the pending one.
#[test]
fn bind_maxconn_per_listener_and_release_on_close() {
    let (p1, p2) = (common::reserve_addr(), common::reserve_addr());
    let cfg = format!(
        "{GLOBAL}{DEFS}frontend f\n  bind {p1} maxconn 1\n  bind {p2} maxconn 10\n\
         \x20 http-request return status 200 content-type text/plain string ok\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    assert!(common::wait_listening(p1), "p1 never listened");
    assert!(common::wait_listening(p2), "p2 never listened");

    // c1 to p1 with an incomplete header: the connection stays open at 1/1.
    let mut c1 = connect(p1);
    send(&mut c1, "GET /1 ");
    // Let the proxy accept c1 and mark p1 full before c2 arrives: the accept happens in the
    // event loop, so without this the second connection can race it and be accepted anyway.
    thread::sleep(Duration::from_millis(300));

    // c2 to p1: p1 is full (1/1), so it is not accepted; no reply within 250 ms.
    let mut c2 = connect(p1);
    send(&mut c2, "GET /2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    c2.set_read_timeout(Some(Duration::from_millis(250))).expect("read timeout");
    let mut buf = [0u8; 1024];
    let r = c2.read(&mut buf);
    let n = match &r {
        Ok(n) => *n,
        Err(_) => 0,
    };
    assert!(r.is_err() || n == 0, "p1 should be full while c1 is open; got {n} bytes");

    // c3 to p2: p2 is not full (1/10), so it is accepted and answered immediately.
    let mut c3 = connect(p2);
    send(&mut c3, "GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let resp3 = read_all(&mut c3);
    assert!(resp3.starts_with("HTTP/1.1 200"), "p2 got: {resp3}");

    // c1 closes: p1 frees its slot and accepts the pending c2, which is then answered.
    drop(c1);
    c2.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
    let resp2 = read_all(&mut c2);
    assert!(resp2.starts_with("HTTP/1.1 200"), "p2 got: {resp2}");

    common::stop(&mut child);
    let _ = f;
}

/// Rows 3-7: `maxconn` is parsed with HAProxy's `atol` rules (missing value, negative, and
/// non-numeric words are 0/unlimited); valid values make the proxy listen.
#[test]
fn bind_maxconn_config_parsing() {
    let addr = common::reserve_addr();
    let cfg = |kw: &str| {
        format!(
            "{GLOBAL}{DEFS}frontend f\n  bind {addr} maxconn {kw}\n\
             \x20 http-request return status 200 content-type text/plain string ok\n",
            kw = kw
        )
    };

    // Row 3: `maxconn` without a value is refused.
    let (listened, out) = config_run(&cfg(""), addr);
    assert!(!listened, "empty maxconn should be refused, but the proxy listened");
    assert!(out.contains("'maxconn' : missing value"), "got: {out}");

    // Row 4: `maxconn 5` is valid.
    let (listened, _out) = config_run(&cfg("5"), addr);
    assert!(listened, "maxconn 5 should be accepted");

    // Row 5: `maxconn 0` (unlimited) is valid.
    let (listened, _out) = config_run(&cfg("0"), addr);
    assert!(listened, "maxconn 0 should be accepted");

    // Row 6: `maxconn -1` is refused.
    let (listened, out) = config_run(&cfg("-1"), addr);
    assert!(!listened, "maxconn -1 should be refused, but the proxy listened");
    assert!(out.contains("'maxconn' : invalid value -1, must be >= 0"), "got: {out}");

    // Row 7: `maxconn abc` is `atol` -> 0 (unlimited), valid.
    let (listened, _out) = config_run(&cfg("abc"), addr);
    assert!(listened, "maxconn abc (atol 0) should be accepted");
}

/// Review: the bind's `maxconn` counts the connections of the bind's listener, and under
/// `thread-groups 1` HAProxy has one listener per bind whatever `nbthread` is (measured: one
/// listening socket; with the default thread groups this host gets 8 sockets, one per
/// group, each counting on its own). So with all threads in one group, a `maxconn 1` bind
/// serves no second connection while one is open, though the kernel spreads connections
/// over every socket of the address. Two waiting connections, not more: the bind's
/// `maxconn 1` is also its `listen()` backlog, and the kernel drops the SYNs past it, so a
/// third `connect` stalls for a SYN retry (1 s) on HAProxy.
#[test]
fn bind_maxconn_counts_the_listener_of_a_thread_group() {
    let p1 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n{DEFS}frontend f\n  bind {p1} maxconn 1\n\
         \x20 http-request return status 200 content-type text/plain string ok\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    assert!(common::wait_listening(p1), "p1 never listened");
    // `wait_listening` may have taken the slot with its probe; let it close.
    thread::sleep(Duration::from_millis(300));

    let mut c1 = connect(p1);
    send(&mut c1, "GET /1 ");
    thread::sleep(Duration::from_millis(300));

    // macOS takes one waiting connection with a backlog of 1.
    let mut others: Vec<TcpStream> = (0..if cfg!(target_os = "macos") { 1 } else { 2 })
        .map(|_| {
            let mut c = connect(p1);
            send(&mut c, "GET /2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            c
        })
        .collect();
    thread::sleep(Duration::from_millis(250));
    let mut answered = 0;
    for c in &mut others {
        c.set_nonblocking(true).expect("nonblocking");
        let mut buf = [0u8; 64];
        if matches!(c.read(&mut buf), Ok(n) if n > 0) {
            answered += 1;
        }
    }
    assert_eq!(answered, 0, "{answered} of the waiting connections were served while c1 held the only slot");

    // c1 closes: the pending connections are then served one at a time.
    drop(c1);
    let c = &mut others[0];
    c.set_nonblocking(false).expect("blocking");
    c.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
    assert!(read_all(c).starts_with("HTTP/1.1 200"), "first pending connection not served after c1 closed");

    common::stop(&mut child);
    let _ = f;
}
