// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The backend's `tcp-response content` rules run on the connect, before any response byte.
//!
//! `HAProxy` starts the `AN_RES_INSPECT` analyser from `back_establish` (src/stream.c), the
//! moment the server connection is up: the first evaluation of `tcp_inspect_response`
//! (src/tcp_rules.c) sees an empty response channel, and only a condition that may still
//! change and does not hold yet makes the rules wait for more data. A rule without a
//! condition therefore runs on 0 bytes, and a non-matching condition without
//! `tcp-response inspect-delay` decides at once: whatever the server sends next is
//! forwarded without another evaluation.
//!
//! Alcyon armed the rules at the same point but evaluated them first only when the
//! server's data (or close) woke the stream, after its `advance` had already read the
//! response into the session's buffer: a rule that `HAProxy` runs on the empty buffer saw
//! the reply. This test runs the table measured on `HAProxy` 3.5-dev11, on both binaries;
//! set `T281_ORACLE=/path/to/haproxy` to run it against the oracle: it passes all.
//!
//! Scenario, as measured: the server sends the row's reply as soon as it accepts (no
//! reply: closes at once), so the reply sits in the kernel buffer the moment the server
//! connection is up -- the first evaluation that runs after the response was read sees the
//! whole reply, the first evaluation on the connect sees 0. The client connects, sends
//! `x\n`, and reads until close; the `wait_listening` connect probe makes a second stream
//! whose own stream is logged too, so each row logs two lines. Measured on the oracle:
//! both lines of every row carry the row's value, stable over repeated runs.

use crate::common;

use std::io::Read as _;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

/// One row of the table: the backend's rules, the reply (`None` = close without one),
/// and the `step=` the syslog lines carry.
const ROWS: [(&str, Option<&[u8]>, &str); 9] = [
    ("tcp-response content set-var(txn.step) res.len", Some(b"hello\n"), "0"),
    (
        "tcp-response inspect-delay 1s\ntcp-response content set-var(txn.step) res.len",
        Some(b"hello\n"),
        "0",
    ),
    (
        "tcp-response content set-var(txn.step) res.len if { res.len gt 0 }",
        Some(b"hello\n"),
        "-",
    ),
    (
        "tcp-response content set-var(txn.step) str(hit) if { res.len eq 0 }",
        Some(b"hello\n"),
        "hit",
    ),
    (
        "tcp-response inspect-delay 1s\ntcp-response content set-var(txn.step) str(a)\ntcp-response content set-var(txn.step) res.len if { res.len gt 0 }",
        Some(b"hello\n"),
        "6",
    ),
    (
        "tcp-response inspect-delay 1s\ntcp-response content set-var(txn.step) res.len if { res.payload(0,3) -m str hel }",
        Some(b"hello\n"),
        "6",
    ),
    (
        "tcp-response inspect-delay 1s\ntcp-response content set-var(txn.step) str(late) if WAIT_END",
        Some(b"hello\n"),
        "late",
    ),
    ("tcp-response content set-var(txn.step) str(ran)", None, "ran"),
    (
        "tcp-response inspect-delay 1s\ntcp-response content set-var(txn.step) str(ran) if { res.len gt 0 }",
        None,
        "-",
    ),
];

/// The server: sends the row's reply at once on the accept (no reply: closes at once),
/// then closes. It never reads: the reply is in the kernel buffer before the proxy can
/// read the server socket, so a first evaluation that runs only after reading it sees the
/// whole reply.
fn server(addr: SocketAddr, reply: Option<&'static [u8]>) {
    let Ok(l) = TcpListener::bind(addr) else {
        return;
    };
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let r = reply;
            thread::spawn(move || {
                if let Some(r) = r {
                    let _ = s.write_all(r);
                }
                // Drop closes.
            });
        }
    });
}

struct Case<'a> {
    child: Child,
    _cfg: NamedTempFile,
    fe: SocketAddr,
    udp: UdpSocket,
    _bin: &'a str,
}

impl Drop for Case<'_> {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn run_case(rules: &str, reply: Option<&'static [u8]>) -> Vec<String> {
    let fe = common::reserve_addr();
    let srv = common::reserve_addr();
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let udp_port = udp.local_addr().unwrap().port();
    udp.set_read_timeout(Some(Duration::from_millis(300))).expect("udp timeout");

    let mut cfg = NamedTempFile::new().expect("cfg");
    cfg.write_fmt(format_args!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nfrontend f\n  bind {}\n  log 127.0.0.1:{} local0 debug\n  log-format \"%b %ts step=%[var(txn.step)]\"\n  default_backend be\nbackend be\n{}\n  server s1 {}\n",
        fe, udp_port, rules, srv,
    ))
    .expect("write cfg");

    let bin =
        std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");

    let c = Case { child, _cfg: cfg, fe, udp, _bin: &bin };
    server(srv, reply);

    // The connect probe waits for the listen; its own stream is logged too (two lines per
    // row, both carrying the row's value -- measured on the oracle).
    assert!(common::wait_listening(fe), "frontend never listened");

    // The client: sends one line, reads until close.
    let mut cli = TcpStream::connect(c.fe).expect("connect");
    cli.set_read_timeout(Some(Duration::from_secs(8))).expect("cli timeout");
    cli.write_all(b"x\n").expect("send");
    let mut b = [0u8; 4096];
    loop {
        match cli.read(&mut b) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) => panic!("read: {e}"),
        }
    }
    drop(cli);

    // The syslog lines, once the streams are over (~300 ms of silence on the oracle).
    let mut steps = Vec::new();
    let mut d = [0u8; 65535];
    while let Ok(n) = c.udp.recv(&mut d) {
        let line = String::from_utf8_lossy(&d[..n]);
        if let Some(v) = line.split("step=").nth(1) {
            steps.push(v.trim().split_whitespace().next().unwrap_or("-").to_string());
        }
    }
    drop(c);
    steps
}

#[test]
fn first_evaluation_runs_on_the_connect() {
    for (i, (rules, reply, want)) in ROWS.iter().enumerate() {
        let got = run_case(rules, *reply);
        assert_eq!(
            got.len(),
            2,
            "row {i}: expected two syslog lines (the stream and the wait-listen probe), got {got:?}; rules = {rules:?}"
        );
        for v in &got {
            assert_eq!(
                v, *want,
                "row {i}: rules = {rules:?}, a step should be {want}, was {v} (lines: {got:?})"
            );
        }
    }
}
