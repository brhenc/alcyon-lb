// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `timeout http-request` after `tcp-request content switch-mode http` (T149b).
//!
//! Measured on HAProxy 3.5-dev8-885761-29: a `mode tcp` frontend with `timeout http-request
//! 700ms`, `timeout client 4s` and `tcp-request content switch-mode http`; a client that
//! sends `GET / HTT` and stops gets the 408 after 0.7 s, not after the client timeout.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

#[test]
fn the_first_request_after_switch_mode_has_the_http_request_timeout() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  timeout client 4s\n  timeout connect 1s\n  timeout server 5s\n  timeout http-request 700ms\n\
         frontend f\n  mode tcp\n  bind {fe}\n  tcp-request inspect-delay 1s\n  tcp-request content switch-mode http\n  default_backend b\n\
         backend b\n  mode http\n  server s1 {be}\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map(common::Alcyon).expect("spawn alcyon");
    assert!(common::wait_listening(fe), "alcyon never listened");
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(6))).expect("timeout");
    let start = Instant::now();
    c.write_all(b"GET / HTT").expect("send");
    let mut buf = [0u8; 256];
    let n = c.read(&mut buf).unwrap_or(0);
    let took = start.elapsed();
    common::stop(&mut child);
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.starts_with("HTTP/1.1 408"), "{text:?}");
    assert!(took < Duration::from_millis(2500), "the 408 came after {took:?}, not at timeout http-request");
}

/// What a client gets for `req`, sent in one write on a frontend in `mode tcp` whose content
/// rules are `rules`. `T690_ORACLE=` names another binary to run instead of Alcyon.
fn whole_request(rules: &str, req: &[u8]) -> (String, Duration) {
    let fe = common::reserve_addr();
    let server = std::net::TcpListener::bind("127.0.0.1:0").expect("server");
    let be = server.local_addr().expect("addr");
    std::thread::spawn(move || {
        for c in server.incoming() {
            let Ok(mut c) = c else { return };
            std::thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let path = String::from_utf8_lossy(&got).split(' ').nth(1).unwrap_or("").to_string();
                let _ = write!(c, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{path}", path.len());
            });
        }
    });
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  timeout client 3s\n  timeout connect 1s\n  timeout server 3s\n  timeout http-request 3s\n\
         frontend f\n  mode tcp\n  bind {fe}\n  tcp-request inspect-delay 1s\n{rules}  default_backend b\n\
         backend b\n  mode http\n  server s1 {be}\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let bin = std::env::var("T690_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").into());
    let mut child = Command::new(bin).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map(common::Alcyon).expect("spawn");
    assert!(common::wait_listening(fe), "the proxy never listened");
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(6))).expect("timeout");
    let start = Instant::now();
    c.write_all(req).expect("send");
    let (mut out, mut buf) = (Vec::new(), [0u8; 4096]);
    while let Ok(n) = c.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    let took = start.elapsed();
    common::stop(&mut child);
    (String::from_utf8_lossy(&out).into_owned(), took)
}

const SWITCH: &str = "  tcp-request content switch-mode http\n";
/// The rules that wait for the request before they switch.
const SWITCH_IF_HTTP: &str = "  tcp-request content switch-mode http if HTTP\n";

/// T690: a request that is all there when the rules switch the mode is served at once. It was
/// looked at only when more data came, so a whole request waited for `timeout http-request`.
#[test]
fn a_request_that_came_whole_is_served_when_the_mode_switches() {
    for rules in [SWITCH, SWITCH_IF_HTTP] {
        for req in [
            &b"GET /a HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n"[..],
            b"POST /a HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 3\r\n\r\nabc",
            b"POST /a HTTP/1.1\r\nhost: x\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ] {
            let what = String::from_utf8_lossy(req);
            let (got, took) = whole_request(rules, req);
            assert!(got.starts_with("HTTP/1.1 200 ") && got.ends_with("\r\n\r\n/a"), "{rules}{what}: {got:?} after {took:?}");
            assert!(took < Duration::from_secs(2), "{rules}{what}: after {took:?}");
        }
    }
}

/// Two requests in one write are both served (the second got no answer: its rules switched
/// the mode again, and its parsed head was forgotten), and a head that is not HTTP is refused at once.
#[test]
fn pipelined_and_invalid_requests_are_handled_when_the_mode_switches() {
    let (got, took) = whole_request(SWITCH, b"GET /a HTTP/1.1\r\nhost: x\r\n\r\nGET /b HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert!(got.matches("HTTP/1.1 200 ").count() == 2 && got.contains("\r\n\r\n/aHTTP/1.1") && got.ends_with("/b"), "{got:?} after {took:?}");
    assert!(took < Duration::from_secs(2), "after {took:?}");
    let (got, took) = whole_request(SWITCH, b"GET /a HTTP/1.1\r\nhost : x\r\n\r\n");
    assert!(got.starts_with("HTTP/1.1 400 "), "{got:?} after {took:?}");
    assert!(took < Duration::from_secs(2), "after {took:?}");
}
