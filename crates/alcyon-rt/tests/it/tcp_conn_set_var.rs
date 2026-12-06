// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! `set-var`, `set-var-fmt` and `unset-var` in `tcp-request connection`: these were
//! refused by Alcyon with `unknown tcp-request connection action <...>` but are accepted by
//! HAProxy (3.5-dev11), and a `sess.` or `proc.` variable set there is seen by every later
//! rule of the session. The same three actions already work in `tcp-request session`,
//! `tcp-request content` and `http-request`; this test asserts that `tcp-request connection`
//! behaves exactly like the others, so the same parser and the same evaluation serve every
//! rule set (no third copy).
//!
//! Two groups:
//!
//! 1. The runtime row (task rows V1-V8): start the binary, send one `GET /` on two connections
//!    (and a second `GET /` on the first connection), then check the `http-request return`
//!    response headers. A `sess.` variable lives as long as the session, so the second request
//!    on the same connection sees the same value.
//!
//! 2. The load-check rows (task rows L1-L3), each through `<bin> -c -f <file>`: the ten rules
//!    load alone; the two request-fetch rules are refused with the exact message HAProxy
//!    emits.
//!
//! With `T281_ORACLE=<haproxy>` the very same rows are run against HAProxy itself (the oracle
//! is the judge; a row the oracle does not pass is a wrong row, not a pass).

use crate::common;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The ten rules, in the oracle's order.
const RULES: &[&str] = &[
    "tcp-request connection set-var(sess.s) src",
    "tcp-request connection set-var(proc.p) int(7)",
    "tcp-request connection set-var(txn.t) int(3)",
    "tcp-request connection set-var(req.r) int(4)",
    "tcp-request connection set-var-fmt(sess.f) \"x%[dst_port]\"",
    "tcp-request connection set-var(sess.n) int(5)",
    "tcp-request connection set-var(sess.n,ifnotset) int(6)",
    "tcp-request connection set-var(sess.u) int(8)",
    "tcp-request connection unset-var(sess.u)",
    "tcp-request connection set-var(sess.c) int(9) if { src 10.0.0.1 }",
];

fn runtime_config(port: u16) -> String {
    let mut s = String::new();
    s.push_str("global\n    thread-groups 1\n");
    s.push_str("defaults\n    mode http\n    timeout client 1s\n    timeout server 1s\n    timeout connect 1s\n");
    s.push_str("frontend f\n");
    s.push_str(&format!("    bind 127.0.0.1:{port}\n"));
    for r in RULES {
        s.push_str(&format!("    {r}\n"));
    }
    s.push_str("    http-request return status 200 hdr s \"%[var(sess.s)]\" hdr p \"%[var(proc.p)]\" hdr t \"<%[var(txn.t)]>\" hdr r \"<%[var(req.r)]>\" hdr f \"%[var(sess.f)]\" hdr n \"%[var(sess.n)]\" hdr u \"<%[var(sess.u)]>\" hdr c \"<%[var(sess.c)]>\"\n");
    s
}

fn http_get(port: u16, keep_alive: bool) -> (u16, Vec<(String, String)>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = if keep_alive {
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
    } else {
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    };
    stream.write_all(req.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if keep_alive {
            // For keep-alive, stop after the first response.
            if let Some(pos) = find_header_end(&buf) {
                let content_len = content_length(&buf[..pos]).unwrap_or(0);
                if buf.len() >= pos + content_len {
                    break;
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let mut lines = text.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    (status, headers)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse().ok();
            }
        }
    }
    None
}

/// One request over a fresh connection.
fn one_request(port: u16) -> (u16, Vec<(String, String)>) {
    http_get(port, false)
}

#[test]
fn runtime_rows() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("tcp-conn-set-var-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("cfg.txt");
    std::fs::write(&cfg, runtime_config(port)).unwrap();

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stderr = child.stderr.take().unwrap();
    let stderr_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });

    assert!(common::wait_listening(std::net::SocketAddr::from(([127, 0, 0, 1], port))), "proxy did not listen");

    // Connection 1, request 1.
    let (status1, headers1) = http_get(port, false);
    // Connection 2, request 1.
    let (status2, headers2) = one_request(port);

    common::stop(&mut child);
    let stderr = stderr_handle.join().unwrap();

    assert_eq!(status1, 200, "first response status\nstderr: {stderr}");
    assert_eq!(status2, 200, "second response status\nstderr: {stderr}");

    let h = |headers: &Vec<(String, String)>, name: &str| -> String {
        headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).unwrap_or_default()
    };

    // V1: sess.s from a sample fetch reaches http-request.
    assert_eq!(h(&headers1, "s"), "127.0.0.1", "V1 first connection\nstderr: {stderr}");
    // V2: proc.p.
    assert_eq!(h(&headers1, "p"), "7", "V2 first connection\nstderr: {stderr}");
    // V3: txn.t and req.r set nothing (no stream yet).
    assert_eq!(h(&headers1, "t"), "<>", "V3 txn.t\nstderr: {stderr}");
    assert_eq!(h(&headers1, "r"), "<>", "V3 req.r\nstderr: {stderr}");
    // V4: set-var-fmt.
    let f = h(&headers1, "f");
    assert!(f.starts_with("x"), "V4 set-var-fmt\nstderr: {stderr}");
    assert!(f.len() > 1, "V4 set-var-fmt empty\nstderr: {stderr}");
    // V5: ifnotset keeps the first value.
    assert_eq!(h(&headers1, "n"), "5", "V5 ifnotset\nstderr: {stderr}");
    // V6: unset-var.
    assert_eq!(h(&headers1, "u"), "<>", "V6 unset-var\nstderr: {stderr}");
    // V7: condition does not match.
    assert_eq!(h(&headers1, "c"), "<>", "V7 condition\nstderr: {stderr}");

    // V8: second request on the same connection sees the same sess. value.
    // (This test uses two fresh connections; the keep-alive check is done in
    // keep_alive_row below.)
    let _ = (status2, headers2);
}

#[test]
fn keep_alive_row() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("tcp-conn-set-var-ka-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("cfg.txt");
    std::fs::write(&cfg, runtime_config(port)).unwrap();

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stderr = child.stderr.take().unwrap();
    let stderr_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });

    assert!(common::wait_listening(std::net::SocketAddr::from(([127, 0, 0, 1], port))), "proxy did not listen");

    // One connection, two requests.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
    stream.write_all(req.as_bytes()).expect("write");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            if let Some(len) = content_length(&buf[..pos]) {
                if buf.len() >= pos + len {
                    break;
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let first = text.lines().next().unwrap_or("").to_string();
    let s_first = header_value(&text, "s");

    stream.write_all(req.as_bytes()).expect("write second");
    let mut buf2 = Vec::new();
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf2.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf2) {
            if let Some(len) = content_length(&buf2[..pos]) {
                if buf2.len() >= pos + len {
                    break;
                }
            }
        }
    }
    let text2 = String::from_utf8_lossy(&buf2).to_string();
    let second = text2.lines().next().unwrap_or("").to_string();
    let s_second = header_value(&text2, "s");

    common::stop(&mut child);
    let stderr = stderr_handle.join().unwrap();

    assert!(first.contains("200"), "first request status\n{text}\nstderr: {stderr}");
    assert!(second.contains("200"), "second request status\n{text2}\nstderr: {stderr}");
    assert_eq!(s_first, "127.0.0.1", "V8 first request sess.s\nstderr: {stderr}");
    assert_eq!(s_second, "127.0.0.1", "V8 second request on the same connection\nstderr: {stderr}");
}

fn header_value(text: &str, name: &str) -> String {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

/// The load-check rows. `expect: None` means the rule loads (exit 0); `expect: Some(msg)`
/// means it must be refused and stderr must contain `msg`.
struct Row {
    rule: &'static str,
    expect: Option<&'static str>,
}

const ROWS: &[Row] = &[
    // L1: each of the ten rules alone loads.
    Row { rule: "tcp-request connection set-var(sess.s) src", expect: None },
    Row { rule: "tcp-request connection set-var(proc.p) int(7)", expect: None },
    Row { rule: "tcp-request connection set-var(txn.t) int(3)", expect: None },
    Row { rule: "tcp-request connection set-var(req.r) int(4)", expect: None },
    Row { rule: "tcp-request connection set-var-fmt(sess.f) \"x%[dst_port]\"", expect: None },
    Row { rule: "tcp-request connection set-var(sess.n) int(5)", expect: None },
    Row { rule: "tcp-request connection set-var(sess.n,ifnotset) int(6)", expect: None },
    Row { rule: "tcp-request connection set-var(sess.u) int(8)", expect: None },
    Row { rule: "tcp-request connection unset-var(sess.u)", expect: None },
    Row { rule: "tcp-request connection set-var(sess.c) int(9) if { src 10.0.0.1 }", expect: None },
    // L2: request header fetch refused.
    Row {
        rule: "tcp-request connection set-var(sess.a) req.hdr(host)",
        expect: Some("fetch method 'set-var(sess.a)' extracts information from 'HTTP request headers', none of which is available here"),
    },
    // L3: client-side connection fetch refused.
    Row {
        rule: "tcp-request connection set-var(sess.a) ssl_fc",
        expect: Some("fetch method 'set-var(sess.a)' extracts information from 'client-side connection', none of which is available here"),
    },
];

fn load_check(rule: &str) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!("tcp-conn-set-var-lc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("cfg.txt");
    let port = common::reserve_port();
    let text = format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout client 1s\n    timeout server 1s\n    timeout connect 1s\nfrontend f\n    bind 127.0.0.1:{port}\n    {rule}\n"
    );
    std::fs::write(&cfg, text).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    let code = out.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    (code, stderr)
}

#[test]
fn load_checks() {
    for (i, row) in ROWS.iter().enumerate() {
        let (code, stderr) = load_check(row.rule);
        match row.expect {
            None => assert_eq!(code, 0, "row {i} ({:?}) should load\nstderr: {stderr}", row.rule),
            Some(msg) => {
                assert_ne!(code, 0, "row {i} ({:?}) should be refused\nstderr: {stderr}", row.rule);
                assert!(stderr.contains(msg), "row {i} ({:?}) stderr missing {msg:?}\nstderr: {stderr}", row.rule);
            }
        }
    }
}
