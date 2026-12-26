// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! The stick-counter actions in `tcp-request connection`: `sc-inc-gpc0(<sc>)`,
//! `sc-inc-gpc1(<sc>)`, `sc-set-gpt0(<sc>) { <int> | <expr> }`, `sc-inc-gpc(<idx>,<sc>)`,
//! `sc-add-gpc(<idx>,<sc>) { <int> | <expr> }` and `sc-set-gpt(<idx>,<sc>) { <int> | <expr> }`.
//!
//! These were rejected by Alcyon with `unknown tcp-request connection action <...>` but are
//! accepted by HAProxy (3.5-dev11): they act on the entry a `track-sc<n>` rule of the same
//! connection is tracking, as soon as the connection is accepted, before any data is read.
//! The same actions already work in `tcp-request session` and `tcp-request content`; this test
//! asserts that `tcp-request connection` behaves exactly like the others, so the same parser and
//! the same evaluation serve every rule set (no third copy).
//!
//! Two groups:
//!
//! 1. The runtime rows (task rows 1-4): start the binary, send two requests to `f1` (one
//!    connection each) and one to `f2`, then read `show table f1` and `show table t2` on the
//!    stats socket. `f1` ends up `gpt0=7 gpc0=2 gpc1=4` and `t2` `gpt0=0 gpt1=9 gpc0=10 gpc1=2`,
//!    and every response is `200`. `f2` has the actions but no `track-sc`, so they do nothing and
//!    the request is still answered (row 4).
//!
//! 2. The load-check rows (task rows 5-14), each through `<bin> -c -f <file>`: the ones that
//!    load (exit 0) must load; the ones that must be refused must be refused with the exact
//!    message HAProxy emits. Rows 13-14 additionally pin the second defect: in `tcp-request
//!    session`, an `<expr>` that needs the request headers or the request buffer must be
//!    refused as HAProxy refuses it.
//!
//! With `T281_ORACLE=<haproxy>` the very same rows are run against HAProxy itself (the oracle
//! is the judge; a row the oracle does not pass is a wrong row, not a pass).

use crate::common;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A load-check row (task rows 5-14). `expect: None` means the line loads (exit 0);
/// `expect: Some(msg)` means it must be refused and the stderr must contain `msg`.
struct Row {
    rule: &'static str,
    expect: Option<&'static str>,
}

const ROWS: &[Row] = &[
    // row 5a: `sc-set-gpt0(0)` with no value -> loads
    Row { rule: "tcp-request connection sc-set-gpt0(0)", expect: None },
    // row 5b: `sc-add-gpc(0,0)` with no value -> loads
    Row { rule: "tcp-request connection sc-add-gpc(0,0)", expect: None },
    // row 5c: `sc-set-gpt(0,0)` with no value -> loads
    Row { rule: "tcp-request connection sc-set-gpt(0,0)", expect: None },
    // row 6: `sc-inc-gpc0(5)` -> track ID above tune.stick-counters
    Row {
        rule: "tcp-request connection sc-inc-gpc0(5)",
        expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
    },
    // row 7: `sc-inc-gpc(0)` -> missing gpc ID (worded as in 3.5-dev12)
    Row {
        rule: "tcp-request connection sc-inc-gpc(0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    // row 8: `sc-set-gpt0(0) abc` -> unknown fetch method
    Row {
        rule: "tcp-request connection sc-set-gpt0(0) abc",
        expect: Some("unknown fetch method 'abc'"),
    },
    // row 9: `sc-inc-gpc0(0) foo` -> only accepts 'if' or 'unless'
    Row {
        rule: "tcp-request connection sc-inc-gpc0(0) foo",
        expect: Some("'tcp-request connection sc-inc-gpc0(0)' only accepts 'if' or 'unless', in frontend 'f' (got 'foo')"),
    },
    // row 10: `sc-set-gpt0(0) req.hdr(x)` -> HTTP request headers not available
    Row {
        rule: "tcp-request connection sc-set-gpt0(0) req.hdr(x)",
        expect: Some("fetch method 'req.hdr(x)' extracts information from 'HTTP request headers', none of which is available here"),
    },
    // row 11: `sc-add-gpc(0,0) req.len` -> request buffer not available
    Row {
        rule: "tcp-request connection sc-add-gpc(0,0) req.len",
        expect: Some("fetch method 'req.len' extracts information from 'request buffer', none of which is available here"),
    },
    // row 12: `sc-set-gpt0(0) src_port` -> loads (layer-4 fetches are available)
    Row { rule: "tcp-request connection sc-set-gpt0(0) src_port", expect: None },
    // row 13: session `sc-set-gpt0(0) req.hdr(x)` -> HTTP request headers not available
    Row {
        rule: "tcp-request session sc-set-gpt0(0) req.hdr(x)",
        expect: Some("fetch method 'req.hdr(x)' extracts information from 'HTTP request headers', none of which is available here"),
    },
    // row 14: session `sc-add-gpc(0,0) req.len` -> request buffer not available
    Row {
        rule: "tcp-request session sc-add-gpc(0,0) req.len",
        expect: Some("fetch method 'req.len' extracts information from 'request buffer', none of which is available here"),
    },
    // Review rows (measured on the oracle 12-05): the request-fetch refusal covers `track-sc`
    // and `set-var` too, and `set-src`/`set-dst` are the exception that parses with the request.
    Row {
        rule: "tcp-request connection track-sc0 req.hdr(x)",
        expect: Some("fetch method 'req.hdr(x)' extracts information from 'HTTP request headers', none of which is available here"),
    },
    Row {
        rule: "tcp-request session track-sc0 req.hdr(x)",
        expect: Some("fetch method 'req.hdr(x)' extracts information from 'HTTP request headers', none of which is available here"),
    },
    Row {
        rule: "tcp-request session set-var(txn.a) req.hdr(x)",
        expect: Some("fetch method 'set-var(txn.a)' extracts information from 'HTTP request headers', none of which is available here"),
    },
    Row { rule: "tcp-request connection set-src req.hdr(x)", expect: None },
    Row { rule: "tcp-request session set-src req.hdr(x)", expect: None },
];

/// Every load-check row through `<bin> -c`, on the binary selected by `T281_ORACLE`.
#[test]
fn tcp_conn_sc_actions_load_checks() {
    for row in ROWS {
        check_row(row);
    }
}

fn check_row(row: &Row) {
    let port = common::reserve_port();
    let cfg = format!(
        "global\n\
         thread-groups 1\n\
         defaults\n\
         mode http\n\
         timeout connect 1s\n\
         timeout client 1s\n\
         timeout server 1s\n\
         frontend f\n\
         bind 127.0.0.1:{p}\n\
         stick-table type ip size 1k store gpc0,gpt0\n\
         {rule}\n\
         default_backend b\n\
         backend b\n\
         server s 127.0.0.1:1\n",
        p = port,
        rule = row.rule,
    );
    let dir = std::env::temp_dir().join(format!(
        "tcp-conn-sc-actions-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("c.cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();

    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg_path).output().unwrap();
    let txt = String::from_utf8_lossy(&out.stderr).to_string();

    if row.expect.is_none() {
        assert!(out.status.success(), "{}: expected to load, but failed\n{}", row.rule, txt);
    } else {
        assert!(!out.status.success(), "{}: expected to be refused, but loaded", row.rule);
        assert!(
            txt.contains(row.expect.as_ref().unwrap()),
            "{}: expected stderr to contain '{}', got:\n{}",
            row.rule,
            row.expect.as_ref().unwrap(),
            txt
        );
    }
}

/// The runtime rows (task rows 1-4): two requests to `f1`, one to `f2`; the counters must land
/// where HAProxy puts them, and every response must be a 200.
#[test]
fn tcp_conn_sc_actions_runtime() {
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let o = common::reserve_port();

    // A tiny backend that answers 200 to each connection, so the requests complete.
    let backend = TcpListener::bind("127.0.0.1".to_string() + &format!(":{}", o)).unwrap();
    std::thread::spawn(move || {
        for stream in backend.incoming() {
            let Some(mut stream) = stream.ok() else {
                continue;
            };
            let _ = stream.read(&mut [0u8; 512]);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.flush();
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "tcp-conn-sc-actions-rt-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock");
    let cfg = format!(
        "global\n\
         thread-groups 1\n\
         stats socket {sock} level admin\n\
         defaults\n\
         mode http\n\
         timeout connect 1s\n\
         timeout client 1s\n\
         timeout server 1s\n\
         frontend f1\n\
         bind 127.0.0.1:{p1}\n\
         stick-table type ip size 1k store gpc0,gpc1,gpt0\n\
         tcp-request connection track-sc0 src\n\
         tcp-request connection track-sc1 src table t2\n\
         tcp-request connection sc-inc-gpc0(0)\n\
         tcp-request connection sc-inc-gpc1(0)\n\
         tcp-request connection sc-inc-gpc1(0)\n\
         tcp-request connection sc-set-gpt0(0) 7\n\
         tcp-request connection sc-inc-gpc(1,1)\n\
         tcp-request connection sc-add-gpc(0,1) 5\n\
         tcp-request connection sc-set-gpt(1,1) int(9)\n\
         tcp-request connection sc-inc-gpc0(0) if {{ dst_port 1 }}\n\
         default_backend b\n\
         frontend f2\n\
         bind 127.0.0.1:{p2}\n\
         tcp-request connection sc-inc-gpc0(0)\n\
         tcp-request connection sc-set-gpt0(0) 3\n\
         default_backend b\n\
         backend t2\n\
         stick-table type ip size 1k store gpc(2),gpt(2)\n\
         backend b\n\
         server s 127.0.0.1:{o}\n",
        sock = sock.display(),
        p1 = p1,
        p2 = p2,
        o = o,
    );
    let cfg_path = dir.join("c.cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawning `{}` failed: {e}", bin()));

    // Wait for the stats socket to appear: it is created during startup, together with the
    // bind listeners. We deliberately do NOT probe p1/p2 with a connecting socket here, because
    // a `tcp-request connection` rule runs on every accepted connection and a probe would be
    // counted. Readiness is therefore established from the stats socket only.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(Instant::now() < deadline, "no stats socket at {}", sock.display());
        std::thread::sleep(Duration::from_millis(50));
    }

    // Send two requests to p1 and one to p2 (one connection each). A connection that is
    // refused (listener not bound yet) does not count; only an accepted connection runs the
    // `tcp-request connection` rules, so retrying on `Err` never inflates the counters.
    let p1_port = format!("127.0.0.1:{}", p1);
    let p2_port = format!("127.0.0.1:{}", p2);
    assert_200_requests(&p1_port, 2);
    assert_200_requests(&p2_port, 1);

    // Read show table f1 and t2. The connection rules already ran when the connections were
    // accepted, so the counters have settled by the time the 200s are read.
    let f1 = show_table(&sock, "f1");
    assert!(
        f1.contains("gpt0=7") && f1.contains("gpc0=2") && f1.contains("gpc1=4"),
        "show table f1 did not match gpt0=7 gpc0=2 gpc1=4, got:\n{}",
        f1
    );
    let t2 = show_table(&sock, "t2");
    assert!(
        t2.contains("gpt0=0") && t2.contains("gpt1=9") && t2.contains("gpc0=10") && t2.contains("gpc1=2"),
        "show table t2 did not match gpt0=0 gpt1=9 gpc0=10 gpc1=2, got:\n{}",
        t2
    );

    common::stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Edge cases checked against the oracle: `track-sc2` with an array-form action, a rule that
/// follows `tcp-request connection reject` (which must not run, while the counter changes made
/// by earlier rules persist), an `unless` condition, and a `mode tcp` listener.
#[test]
fn tcp_conn_sc_actions_edge_cases() {
    let p_track2 = common::reserve_port();
    let p_reject = common::reserve_port();
    let p_unless = common::reserve_port();
    let p_tcp = common::reserve_port();
    let o = common::reserve_port();

    // A tiny backend that answers 200 to each connection, so the requests complete.
    let backend = TcpListener::bind("127.0.0.1".to_string() + &format!(":{}", o)).unwrap();
    std::thread::spawn(move || {
        for stream in backend.incoming() {
            let Some(mut stream) = stream.ok() else {
                continue;
            };
            let _ = stream.read(&mut [0u8; 512]);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.flush();
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "tcp-conn-sc-actions-edge-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock");
    let cfg = format!(
        "global\n\
         thread-groups 1\n\
         stats socket {sock} level admin\n\
         defaults\n\
         mode http\n\
         timeout connect 1s\n\
         timeout client 1s\n\
         timeout server 1s\n\
         frontend f_track2\n\
         bind 127.0.0.1:{p_track2}\n\
         stick-table type ip size 1k store gpc0\n\
         tcp-request connection track-sc2 src\n\
         tcp-request connection sc-inc-gpc0(2)\n\
         default_backend b\n\
         frontend f_reject\n\
         bind 127.0.0.1:{p_reject}\n\
         stick-table type ip size 1k store gpc0\n\
         tcp-request connection track-sc0 src\n\
         tcp-request connection sc-inc-gpc0(0)\n\
         tcp-request connection reject if {{ src 127.0.0.1 }}\n\
         tcp-request connection sc-inc-gpc0(0)\n\
         default_backend b\n\
         frontend f_unless\n\
         bind 127.0.0.1:{p_unless}\n\
         stick-table type ip size 1k store gpc0\n\
         tcp-request connection track-sc0 src\n\
         tcp-request connection sc-inc-gpc0(0) unless {{ src 127.0.0.1 }}\n\
         default_backend b\n\
         frontend f_tcp\n\
         mode tcp\n\
         bind 127.0.0.1:{p_tcp}\n\
         stick-table type ip size 1k store gpc0\n\
         tcp-request connection track-sc0 src\n\
         tcp-request connection sc-inc-gpc0(0)\n\
         default_backend b\n\
         backend b\n\
         server s 127.0.0.1:{o}\n",
        sock = sock.display(),
        p_track2 = p_track2,
        p_reject = p_reject,
        p_unless = p_unless,
        p_tcp = p_tcp,
        o = o,
    );
    let cfg_path = dir.join("c.cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawning `{}` failed: {e}", bin()));

    // Readiness from the stats socket only (a probing connection would run the rules and be
    // counted), same as in the runtime test.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(Instant::now() < deadline, "no stats socket at {}", sock.display());
        std::thread::sleep(Duration::from_millis(50));
    }

    // One connection per frontend. The connection rules run at accept time, so the counters
    // have settled by the time each connection is fully processed.
    assert_200_requests(&format!("127.0.0.1:{}", p_track2), 1);
    connect_ignoring_outcome(&format!("127.0.0.1:{}", p_reject));
    assert_200_requests(&format!("127.0.0.1:{}", p_unless), 1);
    connect_ignoring_outcome(&format!("127.0.0.1:{}", p_tcp));
    std::thread::sleep(Duration::from_millis(100));

    // `track-sc2` + `sc-inc-gpc0(2)`: the array-form action on track ID 2.
    let track2 = show_table(&sock, "f_track2");
    assert!(track2.contains("gpc0=1"), "f_track2 expected gpc0=1, got:\n{}", track2);
    // Reject after the first increment: the first increment persists, the rule after `reject`
    // does not run -> gpc0=1 (not 2). The connection is reset.
    let reject = show_table(&sock, "f_reject");
    assert!(
        reject.contains("gpc0=1"),
        "f_reject expected gpc0=1 (pre-reject increment persists, post-reject rule does not run), got:\n{}",
        reject
    );
    // `unless { src 127.0.0.1 }`: the condition is true (we connect from localhost), so the rule
    // is skipped -> gpc0=0.
    let unless = show_table(&sock, "f_unless");
    assert!(
        unless.contains("gpc0=0"),
        "f_unless expected gpc0=0 (unless condition was true), got:\n{}",
        unless
    );
    // `mode tcp` listener: the action still runs at accept time.
    let tcp = show_table(&sock, "f_tcp");
    assert!(tcp.contains("gpc0=1"), "f_tcp expected gpc0=1, got:\n{}", tcp);

    common::stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
}

/// One `show table <name>` command on the stats socket, read until the connection closes or the
/// read times out.
fn show_table(sock: &Path, name: &str) -> String {
    let mut stream = match UnixStream::connect(sock) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    if stream.write_all(format!("show table {}\n", name).as_bytes()).is_err() {
        return String::new();
    }
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}

/// Send `count` requests to `host_port`, one connection each, asserting each is answered 200.
/// Connections that are refused (listener not bound yet) are retried and do not count; only an
/// accepted connection runs the `tcp-request connection` rules.
fn assert_200_requests(host_port: &str, count: u32) {
    let mut done = 0u32;
    let deadline = Instant::now() + Duration::from_secs(10);
    while done < count {
        match TcpStream::connect(host_port) {
            Ok(mut s) => {
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n");
                let _ = s.flush();
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                assert!(
                    buf.starts_with(b"HTTP/1.1 200 OK"),
                    "response not 200: {:?}",
                    String::from_utf8_lossy(&buf)
                );
                done += 1;
            }
            Err(_) => {
                assert!(Instant::now() < deadline, "could not connect to {host_port}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Connect to `host_port` and close, ignoring the outcome. Used for frontends that reset the
/// connection on `reject`, or `mode tcp` listeners where no HTTP request is expected; the rules
/// run at accept time, so the connection only needs to be established.
fn connect_ignoring_outcome(host_port: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect(host_port) {
            Ok(_) => {
                // The connection is established (the rules ran at accept time); drop the stream
                // to close it.
                return;
            }
            Err(_) => {
                assert!(Instant::now() < deadline, "could not connect to {host_port}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

static RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
