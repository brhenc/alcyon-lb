// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `set-log-level` in `tcp-request content` and `tcp-response content` rules, and
//! `do-log` in `tcp-response content` rules. Measured on the oracle (3.5-dev11): each
//! rule changes the level of the lines sent after it -- a later `do-log` line and the
//! final line -- and `silent` sends none of them. The datagrams are collected on a UDP
//! socket; each row asserts the severity (PRI modulo 8, so `<134>` is `info` = 6) and
//! the text after the header, with a second of quiet so a silenced line cannot appear
//! late.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

struct Case {
    child: Child,
    fe: SocketAddr,
    collector: UdpSocket,
    _cfg: (NamedTempFile, NamedTempFile),
}

impl Drop for Case {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The binary under test: Alcyon by default, the HAProxy oracle with `T281_ORACLE`.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A TCP backend answering one line with `hello\n`, then closing.
fn backend() -> SocketAddr {
    let l = TcpListener::bind(common::reserve_addr()).expect("backend listen");
    let a = l.local_addr().expect("backend addr");
    thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut s, _)) = l.accept() else { break };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 8];
            let mut n = 0;
            while n < buf.len() {
                match s.read(&mut buf[n..]) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => {
                        n += k;
                        if buf[..n].iter().any(|&b| b == b'\n') {
                            break;
                        }
                    }
                }
            }
            let _ = s.write_all(b"hello\n");
        }
    });
    a
}

/// An HTTP backend: reads to the end of the request head, answers an HTTP/1.1 200 with a
/// 2-byte body, then closes.
fn http_backend() -> SocketAddr {
    let l = TcpListener::bind(common::reserve_addr()).expect("backend listen");
    let a = l.local_addr().expect("backend addr");
    thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut head = Vec::new();
            let mut b = [0u8; 64];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => head.extend_from_slice(&b[..k]),
                }
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    a
}

/// `mode` is `tcp` or `http`; the backend answers accordingly.
fn start(mode: &str, fe_rules: &[&str], be_rules: &[&str]) -> Case {
    let fe = common::reserve_addr();
    let sentinel = common::reserve_addr();
    let be = if mode == "http" { http_backend() } else { backend() };
    let collector = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
    let log_addr = collector.local_addr().expect("udp addr");

    let mut cfg = String::from(
        "defaults\n  mode ",
    );
    cfg.push_str(mode);
    cfg.push_str("\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nfrontend f\n  bind ");
    cfg.push_str(&fe.to_string());
    cfg.push_str("\n  log ");
    cfg.push_str(&log_addr.to_string());
    cfg.push_str(" local0 debug\n  log-format \"%b %ts step=%[var(txn.step)]\"\n");
    for r in fe_rules {
        cfg.push_str("  ");
        cfg.push_str(r);
        cfg.push('\n');
    }
    cfg.push_str("  default_backend be\nfrontend s\n  bind ");
    cfg.push_str(&sentinel.to_string());
    cfg.push_str("\n  default_backend be\nbackend be\n");
    for r in be_rules {
        cfg.push_str("  ");
        cfg.push_str(r);
        cfg.push('\n');
    }
    cfg.push_str("  server s1 ");
    cfg.push_str(&be.to_string());
    cfg.push('\n');

    let cfg_file = NamedTempFile::new().expect("temp config");
    std::fs::write(&cfg_file, cfg.as_bytes()).expect("write config");
    let err_file = NamedTempFile::new().expect("temp stderr");
    let err = std::fs::File::create(err_file.path()).expect("open stderr file");
    let child = Command::new(bin())
        .args(["-db", "-W", "-f"])
        .arg(cfg_file.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn proxy");
    if !common::wait_listening(sentinel) {
        let mut child = child;
        common::stop(&mut child);
        let body = std::fs::read_to_string(err_file.path()).unwrap_or_default();
        panic!("proxy did not listen on {sentinel}:\n{body}");
    }
    Case { child, fe, collector, _cfg: (cfg_file, err_file) }
}

/// One syslog datagram: the severity (PRI modulo 8) and the text after the
/// `<timestamp> <daemon>[pid]: ` header.
fn parse_line(b: &[u8]) -> Option<(i32, String)> {
    let s = String::from_utf8_lossy(b);
    let rest = s.strip_prefix('<')?;
    let (pri, body) = rest.split_once('>')?;
    let code = pri.parse::<u32>().ok()? % 8;
    let (_, text) = body.split_once("]: ")?;
    Some((i32::try_from(code).unwrap(), text.trim_end_matches('\n').to_string()))
}

/// The request: send `x\n`, read until close; then the datagrams until `expected_n`
/// arrive and a second of quiet passes (an extra line, or a silenced line appearing
/// late, is a failure).
fn collect(case: &Case, expected_n: usize) -> Vec<(i32, String)> {
    let mut c = TcpStream::connect(case.fe).expect("client connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
    c.write_all(b"x\n").expect("client send");
    let mut resp = Vec::new();
    let mut b = [0u8; 64];
    loop {
        match c.read(&mut b) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&b[..n]),
            Err(e) => panic!("client read: {e}"),
        }
    }
    drop(c);
    assert_eq!(resp, b"hello\n");
    drain_datagrams(&case.collector, expected_n)
}

/// The datagrams, until `expected_n` arrive and a second of quiet passes.
fn drain_datagrams(collector: &UdpSocket, expected_n: usize) -> Vec<(i32, String)> {
    let mut lines: Vec<(i32, String)> = Vec::new();
    let mut b = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(15);
    'wait: loop {
        collector.set_read_timeout(Some(Duration::from_millis(200))).expect("udp timeout");
        if let Ok((n, _)) = collector.recv_from(&mut b) {
            if let Some(l) = parse_line(&b[..n]) {
                lines.push(l);
            }
        }
        if lines.len() >= expected_n {
            let until = Instant::now() + Duration::from_secs(1);
            collector.set_read_timeout(Some(Duration::from_millis(100))).expect("udp timeout");
            while Instant::now() < until {
                if let Ok((n, _)) = collector.recv_from(&mut b) {
                    if let Some(l) = parse_line(&b[..n]) {
                        lines.push(l);
                    }
                }
            }
            break 'wait;
        }
        if Instant::now() > deadline {
            break 'wait;
        }
    }
    lines
}

/// The HTTP-mode request: a real request and the 40-byte 200 answer, then the
/// datagrams. The final line is sent when the response ends, while the connection is
/// still open, so the client only reads the answer.
fn collect_http(case: &Case, expected_n: usize) -> Vec<(i32, String)> {
    let mut c = TcpStream::connect(case.fe).expect("client connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    c.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").expect("client send");
    let mut resp = Vec::new();
    let mut b = [0u8; 64];
    let deadline = Instant::now() + Duration::from_secs(5);
    while resp.len() < 40 {
        match c.read(&mut b) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&b[..n]),
            Err(e) => panic!("client read: {e}"),
        }
        if Instant::now() > deadline {
            break;
        }
    }
    drop(c);
    assert_eq!(resp.len(), 40, "response: {resp:?}");
    drain_datagrams(&case.collector, expected_n)
}

/// The measured rows: the rules in `frontend f` / `backend be`, and the datagrams
/// (severity, text) each one must send.
#[test]
fn tcp_rule_log_level_rows() {
    let rows: &[(&[&str], &[&str], &[(i32, &str)])] = &[
        (&[], &[], &[(6, "be -- step=-")]),
        (&[], &["tcp-response content set-log-level err"], &[(3, "be -- step=-")]),
        (&[], &["tcp-response content set-log-level silent"], &[]),
        (&[], &["tcp-response content do-log"], &[(6, "be -- step=-"), (6, "be -- step=-")]),
        (
            &[],
            &["tcp-response content do-log", "tcp-response content set-var(txn.step) str(after)"],
            &[(6, "be -- step=-"), (6, "be -- step=after")],
        ),
        (
            &[],
            &[
                "tcp-response content set-log-level err",
                "tcp-response content do-log",
                "tcp-response content set-log-level debug",
            ],
            &[(3, "be -- step=-"), (7, "be -- step=-")],
        ),
        (
            &[],
            &["tcp-response content set-log-level silent", "tcp-response content do-log"],
            &[],
        ),
        (
            &[],
            &[
                "tcp-response inspect-delay 1s",
                "tcp-response content set-log-level alert if { res.len gt 0 }",
            ],
            &[(1, "be -- step=-")],
        ),
        (
            &[],
            &[
                "tcp-response inspect-delay 1s",
                "tcp-response content set-log-level emerg if { res.len gt 3 }",
            ],
            &[(0, "be -- step=-")],
        ),
        (
            &[],
            &[
                "tcp-response content set-log-level notice",
                "tcp-response content accept",
                "tcp-response content set-log-level crit",
            ],
            &[(5, "be -- step=-")],
        ),
        (&["tcp-request content set-log-level err"], &[], &[(3, "be -- step=-")]),
    ];
    for (i, (fe_rules, be_rules, expected)) in rows.iter().enumerate() {
        let case = start("tcp", fe_rules, be_rules);
        let got = collect(&case, expected.len());
        let want: Vec<(i32, String)> = expected.iter().map(|(s, t)| (*s, (*t).to_string())).collect();
        assert_eq!(got, want, "row {i}: fe={fe_rules:?} be={be_rules:?}");
        drop(case);
    }
}

/// The load-time refusals, in HAProxy's own words.
#[test]
fn tcp_rule_log_level_load_time() {
    let rows: &[(&str, &str)] = &[
        (
            "tcp-response content set-log-level foo",
            "expects exactly 1 argument (log level name or 'silent')",
        ),
        ("tcp-response content set-log-level", "expects exactly 1 argument (log level name or 'silent')"),
        ("tcp-request content set-log-level foo", "expects exactly 1 argument (log level name or 'silent')"),
        (
            "tcp-request content set-log-level err x",
            "'tcp-request content set-log-level' only accepts 'if' or 'unless', in backend 'be' (got 'x')",
        ),
    ];
    for (i, (rule, msg)) in rows.iter().enumerate() {
        let bind = common::reserve_addr();
        let mut cfg = String::from(
            "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nfrontend f\n  bind ",
        );
        cfg.push_str(&bind.to_string());
        cfg.push_str("\n  default_backend be\nbackend be\n  ");
        cfg.push_str(rule);
        cfg.push_str("\n  server s1 127.0.0.1:1\n");
        let cfg_file = NamedTempFile::new().expect("temp config");
        std::fs::write(&cfg_file, cfg.as_bytes()).expect("write config");
        let r = Command::new(bin())
            .args(["-c", "-f"])
            .arg(cfg_file.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("run config check");
        assert_eq!(r.status.code(), Some(1), "row {i}: {rule:?}");
        let err = String::from_utf8_lossy(&r.stderr);
        let line = err.lines().find(|l| l.contains("parsing [")).unwrap_or("");
        assert!(
            line.contains(msg),
            "row {i}: {rule:?}\n  got:      {line}\n  expected: {msg}"
        );
    }
}

/// `mode http`: the same `tcp-response content` rules run in the HTTP response path,
/// where they set the stream's level for the `do-log` line and the final line.
/// `silent` sends neither.
#[test]
fn http_mode_response_rules_change_the_level() {
    let rows: &[(&[&str], &[(i32, &str)])] = &[
        (
            &["tcp-response content set-log-level err", "tcp-response content do-log"],
            &[(3, "be -- step=-"), (3, "be -- step=-")],
        ),
        (
            &["tcp-response content set-log-level err", "http-response set-log-level debug if { status 500 }"],
            &[(3, "be -- step=-")],
        ),
        (
            &["tcp-response content set-log-level silent", "tcp-response content do-log"],
            &[],
        ),
    ];
    for (i, (be_rules, expected)) in rows.iter().enumerate() {
        let case = start("http", &[], be_rules);
        let got = collect_http(&case, expected.len());
        let want: Vec<(i32, String)> = expected.iter().map(|(s, t)| (*s, (*t).to_string())).collect();
        assert_eq!(got, want, "row {i}: be={be_rules:?}");
        drop(case);
    }
}
