// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `%HV` logs the HTTP version the client actually sent, for a request whose version
//! string is relaxed: `GET / HTTP/1.2` is a 400 without help, but with
//! `acceptable-http-request-violations +invalid-version-string` (global) and
//! `option accept-unsafe-violations-in-http-request` (frontend) it is accepted and the
//! log line carries `HTTP/1.2`, not `HTTP/1.1` (`doc/configuration.txt`,
//! `acceptable-http-request-violations`).
//!
//! Every expected value was measured on the HAProxy 3.6-dev1 oracle; run with
//! `T281_ORACLE=/var/tmp/ibex-oracles/dev36-1/haproxy` to re-verify. Against Alcyon the
//! global keyword is refused as unknown, so the proxy never starts.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn config(fe: SocketAddr) -> String {
    format!(
        "global\n  thread-groups 1\n  log stdout format raw local0\n  acceptable-http-request-violations +invalid-version-string\n\
         defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  log-format \"%HV\"\n  option accept-unsafe-violations-in-http-request\n  http-request return status 200 content-type text/plain string ok\n"
    )
}

#[test]
fn l1_invalid_version_string_loads() {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(cfg, "{}", config(fe)).expect("write");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(cfg.path()).output().expect("run -c");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn v1_hv_logs_http_1_2_when_version_violation_relaxed() {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(cfg, "{}", config(fe)).expect("write");
    let mut child: Child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let (tx, rx) = mpsc::channel();
    let out = child.stdout.take().expect("stdout piped");
    thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            if tx.send(line.unwrap_or_default()).is_err() {
                break;
            }
        }
    });
    assert!(common::wait_listening(fe), "proxy never listened");

    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(b"GET / HTTP/1.2\r\nHost: h\r\nConnection: close\r\n\r\n").expect("send");
    let mut reply = Vec::new();
    let _ = s.read_to_end(&mut reply);
    assert!(
        String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 200"),
        "HTTP/1.2 with the relaxed version violation: {reply:?}"
    );
    drop(s);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut lines = Vec::new();
    loop {
        while let Ok(l) = rx.try_recv() {
            if l == "HTTP/1.2" {
                common::stop(&mut child);
                return;
            }
            lines.push(l);
        }
        assert!(
            Instant::now() < deadline,
            "%HV never logged HTTP/1.2; saw {lines:?}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

/// `%r` logs the request line as the client sent it, even when an `http-request` rule
/// rewrote the path before the head was forwarded (measured on 3.6-dev1).
#[test]
fn r1_request_line_logged_as_received_after_set_path() {
    let fe = common::reserve_addr();
    let be = std::net::TcpListener::bind("127.0.0.1:0").expect("be");
    let be_addr = be.local_addr().unwrap();
    thread::spawn(move || {
        for c in be.incoming() {
            let Ok(mut c) = c else { break };
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  thread-groups 1\n  log stdout format raw local0\n\
         defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  log-format \"R=%r\"\n  http-request set-path /rewritten\n  http-request set-header x-a b\n  default_backend b\nbackend b\n  server s {be_addr}\n"
    )
    .expect("write");
    let mut child: Child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let (tx, rx) = mpsc::channel();
    let out = child.stdout.take().expect("stdout piped");
    thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            if tx.send(line.unwrap_or_default()).is_err() {
                break;
            }
        }
    });
    assert!(common::wait_listening(fe), "proxy never listened");
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(b"GET /orig?q=1 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").expect("send");
    let mut reply = Vec::new();
    let _ = s.read_to_end(&mut reply);
    drop(s);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut lines = Vec::new();
    loop {
        while let Ok(l) = rx.try_recv() {
            if l.starts_with("R=") && l != "R=<BADREQ>" {
                common::stop(&mut child);
                assert_eq!(l, "R=GET /orig?q=1 HTTP/1.1");
                return;
            }
            lines.push(l);
        }
        assert!(Instant::now() < deadline, "no %r line; saw {lines:?}");
        thread::sleep(Duration::from_millis(25));
    }
}
