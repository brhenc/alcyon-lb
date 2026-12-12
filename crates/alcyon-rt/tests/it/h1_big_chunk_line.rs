// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A chunked request whose chunk-size line does not fit in `tune.bufsize` (T281-style,
//! `reg-tests/http-messaging/h1_big_chunk_size_line.vtc`).
//!
//! `HAProxy` rejects a chunk-size line that fills the request buffer before it is complete
//! with `400 Bad request` and logs `400 ... PR-- ... "<BADREQ>"` (`h1_parse_chunk_size`
//! returning 0 with no room to grow). The proxy keeps serving later requests.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

struct Proxy {
    child: Child,
    logs: mpsc::Receiver<String>,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The origin: answers every request with `200 OK` and records what it receives.
fn server(seen: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                let mut b = [0u8; 65536];
                loop {
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => break,
                        Ok(n) => {
                            seen.lock().unwrap().extend_from_slice(&b[..n]);
                            req.extend_from_slice(&b[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            });
        }
    });
    addr
}

fn start(seen: Arc<Mutex<Vec<u8>>>) -> Proxy {
    let (fe, sentinel) = (common::reserve_addr(), common::reserve_addr());
    let be = server(seen);
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  log stdout format raw local0\n  tune.bufsize 1024\n\
         defaults\n  mode http\n  log global\n  option httplog\n  option dontlog-normal\n  \
         timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n  timeout http-request 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         frontend s\n  bind {sentinel}\n  http-request return status 200\n\
         backend b\n  server s {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-f").arg(cfg.path()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let (tx, logs) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    assert!(common::wait_listening(sentinel), "never listened");
    Proxy { child, logs, fe, _cfg: cfg }
}

/// Sends `bytes` and reads until the proxy closes (or the read times out): what came back.
fn exchange(p: &Proxy, bytes: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let _ = c.write_all(bytes);
    let mut got = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    got
}

/// The line naming the request, or the `<BADREQ>` of a request refused before it was one.
/// The `wait_listening` sentinel connect leaves its own `<BADREQ>` line on the `s`
/// frontend; it is not a request of this test and is never returned. The log's prefix
/// (the listening proxy) is the third field.
fn log_of(p: &Proxy, want: &str) -> String {
    while let Ok(l) = p.logs.recv_timeout(Duration::from_secs(5)) {
        let on_fe = l.split_whitespace().nth(2) == Some("f");
        if l.contains(want) && on_fe {
            return l;
        }
    }
    String::new()
}

/// The 60-byte request head of V1/V4: `POST /big HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n`.
fn head(path: &str) -> Vec<u8> {
    format!("POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes()
}

#[test]
fn v1_oversized_chunk_size_line_is_rejected() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start(Arc::clone(&seen));
    let mut req = head("/big");
    req.extend_from_slice(&vec![b'0'; 984]);
    req.extend_from_slice(b"\r\n");
    let got = exchange(&p, &req);
    let log = log_of(&p, "<BADREQ>");
    assert!(
        got.starts_with(b"HTTP/1.1 400"),
        "V1: expected 400, got {} / log {log}",
        String::from_utf8_lossy(&got)
    );
    assert!(log.contains("400"), "V1: log line missing 400: {log}");
    assert!(log.contains("PR--"), "V1: log line missing PR--: {log}");
    assert!(log.contains("<BADREQ>"), "V1: log line missing <BADREQ>: {log}");
    assert!(seen.lock().unwrap().is_empty(), "V1: the server got the request: {}", String::from_utf8_lossy(&seen.lock().unwrap()));
}

#[test]
fn v2_proxy_stays_healthy_after_v1() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start(Arc::clone(&seen));
    let mut req = head("/big");
    req.extend_from_slice(&vec![b'0'; 984]);
    req.extend_from_slice(b"\r\n");
    let _ = exchange(&p, &req);
    let _ = log_of(&p, "<BADREQ>");
    // A new connection, a valid request: the proxy must serve it.
    let got = exchange(&p, b"GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(
        got.starts_with(b"HTTP/1.1 200"),
        "V2: expected 200 after the oversized chunk-size line, got {}",
        String::from_utf8_lossy(&got)
    );
}

#[test]
fn v3_normal_chunked_request_succeeds() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start(Arc::clone(&seen));
    let got = exchange(&p, b"POST /small HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    assert!(
        got.starts_with(b"HTTP/1.1 200"),
        "V3: expected 200, got {}",
        String::from_utf8_lossy(&got)
    );
}

#[test]
fn v4_incomplete_chunk_size_line_filling_the_buffer_is_rejected() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start(Arc::clone(&seen));
    let mut req = head("/big2");
    req.extend_from_slice(&vec![b'0'; 1100]);
    // No CRLF, and the client holds the connection open: the proxy must reject at once.
    let t0 = Instant::now();
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let _ = c.write_all(&req);
    let mut got = Vec::new();
    let mut b = [0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if Instant::now() > deadline {
            break;
        }
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    let took = t0.elapsed();
    let log = log_of(&p, "<BADREQ>");
    assert!(
        got.starts_with(b"HTTP/1.1 400"),
        "V4: expected 400 without waiting for timeout client, got {} (took {took:?}) / log {log}",
        String::from_utf8_lossy(&got)
    );
    assert!(took < Duration::from_secs(4), "V4: took {took:?}, expected a fast reject");
    assert!(log.contains("400"), "V4: log line missing 400: {log}");
    assert!(log.contains("PR--"), "V4: log line missing PR--: {log}");
    assert!(log.contains("<BADREQ>"), "V4: log line missing <BADREQ>: {log}");
}
