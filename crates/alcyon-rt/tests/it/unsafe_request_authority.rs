// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `option accept-unsafe-violations-in-http-request`: the authority checks (T281).
//!
//! `HAProxy` checks the authority of an absolute-form or authority-form request target
//! (`GET http://a/`, `CONNECT a:80`) against the `Host` header and the RFC forms. With the
//! option on the frontend, it forwards those requests instead of answering `400`.
//!
//! The backend reads the request head and answers `200` with the head it received as its body
//! (up to the blank line), then closes. Each request is sent on a new connection.
//!
//! The three violations, one check each (so a later case can add a global directive that
//! chooses which of them the option relaxes):
//! * `empty-authority-host` (A1, A2): an http(s) target whose host, port removed, is empty.
//! * `mismatch-authority-host` (A3, A4): a `Host` that differs from the authority.
//! * `invalid-connect-authority` (A5, A6, A7): a CONNECT authority that is not exactly
//!   `host:port` matching `Host`.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (2026-11-30). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

const OPT: &str = "option accept-unsafe-violations-in-http-request\n";

struct Proxy {
    child: Child,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The backend: reads the request head (up to the blank line), answers `200` with the head it
/// received as its body, then closes. Records what it received in `seen`.
fn server(seen: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = Vec::new();
                let mut b = [0u8; 65536];
                let head: &[u8] = loop {
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => return,
                        Ok(n) => {
                            req.extend_from_slice(&b[..n]);
                            if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                break &req[..i];
                            }
                        }
                    }
                };
                seen.lock().unwrap().extend_from_slice(head);
                let rsp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    head.len(),
                    String::from_utf8_lossy(head)
                );
                let _ = s.write_all(rsp.as_bytes());
            });
        }
    });
    addr
}

fn start(option: &str, seen: &Arc<Mutex<Vec<u8>>>) -> Proxy {
    let fe = common::reserve_addr();
    let be = server(Arc::clone(seen));
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend f\n  bind {fe}\n{option}  default_backend b\n\
         backend b\n  server s {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-f").arg(cfg.path()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn");
    let out = child.stdout.take().expect("stdout");
    thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = line;
        }
    });
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, fe, _cfg: cfg }
}

/// Sends the request (lower-case `host:` so both `HAProxy`, which lowercases names, and
/// Alcyon, which preserves them, forward the same bytes), reads until the proxy closes.
/// Returns the status line and the head the backend received.
fn exchange(p: &Proxy, req_line: &str, host: &str) -> (String, String) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let req = format!("{req_line}\r\nhost: {host}\r\nConnection: close\r\n\r\n");
    c.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    let s = String::from_utf8_lossy(&got);
    let (head, body) = s.split_once("\r\n\r\n").expect("response has a head");
    // A CONNECT response has no headers: the head is just the status line.
    let status = head.split_once("\r\n").map(|(line, _)| line).unwrap_or(head);
    (status.to_owned(), body.to_owned())
}

/// Runs one row: with the option (when `option` is set) the request is forwarded and the
/// backend must receive exactly `want`; without it the proxy answers `400` and nothing reaches
/// the backend.
fn run_case(option: &str, req_line: &str, host: &str, want: Option<&str>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start(option, &seen);
    let (status, body) = exchange(&p, req_line, host);
    match want {
        Some(want) => {
            assert_eq!(status, "HTTP/1.1 200 OK", "{req_line} host={host}: status");
            assert_eq!(body, want, "{req_line} host={host}: head the backend received");
        }
        None => {
            assert!(
                status.starts_with("HTTP/1.1 400"),
                "{req_line} host={host}: expected 400, got {status}"
            );
            assert!(
                seen.lock().unwrap().is_empty(),
                "{req_line} host={host}: the backend must receive nothing"
            );
        }
    }
}

// With the option: the authority checks are relaxed, the request is forwarded.

#[test]
fn a1_empty_authority_host_is_forwarded() {
    // `GET http:///` : empty host (port removed). Violation: empty-authority-host.
    run_case(OPT, "GET http:/// HTTP/1.1", "x", Some("GET http:/// HTTP/1.1\r\nhost: x"));
}

#[test]
fn a2_empty_authority_host_default_port_is_forwarded() {
    // `GET http://:80/` : empty host, default port. The authority (`:80`, port removed)
    // replaces the `Host` value, so the backend gets an empty `host:`.
    run_case(OPT, "GET http://:80/ HTTP/1.1", "x", Some("GET http:/// HTTP/1.1\r\nhost: "));
}

#[test]
fn a3_mismatch_authority_host_is_forwarded() {
    // `GET http://a/` with `Host: b`: the host differs from the authority.
    run_case(OPT, "GET http://a/ HTTP/1.1", "b", Some("GET http://a/ HTTP/1.1\r\nhost: b"));
}

#[test]
fn a4_mismatch_authority_host_non_default_port_is_forwarded() {
    // `GET http://a:81/` with `Host: a`: non-default port, host differs as text.
    run_case(OPT, "GET http://a:81/ HTTP/1.1", "a", Some("GET http://a:81/ HTTP/1.1\r\nhost: a"));
}

#[test]
fn a5_connect_authority_without_port_is_forwarded() {
    // `CONNECT a`: no port. Violation: invalid-connect-authority.
    run_case(OPT, "CONNECT a HTTP/1.1", "a", Some("CONNECT a HTTP/1.1\r\nhost: a"));
}

#[test]
fn a6_connect_authority_mismatch_is_forwarded() {
    // `CONNECT a:80` with `Host: b:80`: the host differs from the authority.
    run_case(OPT, "CONNECT a:80 HTTP/1.1", "b:80", Some("CONNECT a:80 HTTP/1.1\r\nhost: b:80"));
}

#[test]
fn a7_connect_authority_with_path_is_forwarded() {
    // `CONNECT a:80/x`: the target is not exactly the authority, so the authority is
    // `a:80`; `Host: a:80` matches and the default port is stripped from the header.
    run_case(OPT, "CONNECT a:80/x HTTP/1.1", "a:80", Some("CONNECT a:80/x HTTP/1.1\r\nhost: a"));
}

#[test]
fn a8_connect_authority_is_forwarded() {
    // `CONNECT a:80` with `Host: a:80`: matches, default port stripped (works with or
    // without the option).
    run_case(OPT, "CONNECT a:80 HTTP/1.1", "a:80", Some("CONNECT a:80 HTTP/1.1\r\nhost: a"));
}

// Without the option: the violations are answered `400`, nothing reaches the backend.

#[test]
fn n1_empty_authority_host_is_refused() {
    run_case("", "GET http:/// HTTP/1.1", "x", None);
}

#[test]
fn n2_empty_authority_host_default_port_is_refused() {
    run_case("", "GET http://:80/ HTTP/1.1", "x", None);
}

#[test]
fn n3_mismatch_authority_host_is_refused() {
    run_case("", "GET http://a/ HTTP/1.1", "b", None);
}

#[test]
fn n4_mismatch_authority_host_non_default_port_is_refused() {
    run_case("", "GET http://a:81/ HTTP/1.1", "a", None);
}

#[test]
fn n5_connect_authority_without_port_is_refused() {
    run_case("", "CONNECT a HTTP/1.1", "a", None);
}

#[test]
fn n6_connect_authority_mismatch_is_refused() {
    run_case("", "CONNECT a:80 HTTP/1.1", "b:80", None);
}

#[test]
fn n7_connect_authority_with_path_is_refused() {
    run_case("", "CONNECT a:80/x HTTP/1.1", "a:80", None);
}

#[test]
fn n8_connect_authority_is_accepted() {
    run_case("", "CONNECT a:80 HTTP/1.1", "a:80", Some("CONNECT a:80 HTTP/1.1\r\nhost: a"));
}

// Extra rows that exercise the `invalid-connect-authority` branches the A rows do not
// reach: the authority carries a non-default port but the `Host` has no port (A9), and the
// authority has no host at all (A10). Measured on the oracle.

#[test]
fn a9_connect_authority_non_default_port_host_without_port_is_forwarded() {
    // `CONNECT a:81` with `Host: a`: authority has a non-default port, host header none.
    run_case(OPT, "CONNECT a:81 HTTP/1.1", "a", Some("CONNECT a:81 HTTP/1.1\r\nhost: a"));
}

#[test]
fn a10_connect_authority_without_host_is_forwarded() {
    // `CONNECT :80`: authority has a port but no host.
    run_case(OPT, "CONNECT :80 HTTP/1.1", "x", Some("CONNECT :80 HTTP/1.1\r\nhost: x"));
}

#[test]
fn n9_connect_authority_non_default_port_host_without_port_is_refused() {
    run_case("", "CONNECT a:81 HTTP/1.1", "a", None);
}

#[test]
fn n10_connect_authority_without_host_is_refused() {
    run_case("", "CONNECT :80 HTTP/1.1", "x", None);
}
