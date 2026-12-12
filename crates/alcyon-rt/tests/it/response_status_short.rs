// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A server response whose status code has fewer than three digits (`HTTP/1.1 20 OK`,
//! `HTTP/1.1 2 OK`) is refused with a 502 (`PH--`) unless the backend has
//! `option accept-unsafe-violations-in-http-response`, in which case the response is
//! forwarded as `HAProxy` writes it.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use tempfile::{NamedTempFile, TempDir};

struct Proxy {
    child: Child,
    logs: mpsc::Receiver<String>,
    fe: SocketAddr,
    _cfg: NamedTempFile,
    _dir: TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The server: answers `GET /two` with `HTTP/1.1 20 OK` and `GET /one` with `HTTP/1.1 2 OK`,
/// both with `content-length: 2` and body `ok`, then closes.
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = Vec::new();
                let mut b = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                let resp: &[u8] = if req.windows(4).any(|w| w == b"/two") {
                    b"HTTP/1.1 20 OK\r\ncontent-length: 2\r\n\r\nok"
                } else {
                    b"HTTP/1.1 2 OK\r\ncontent-length: 2\r\n\r\nok"
                };
                let _ = s.write_all(resp);
                thread::sleep(Duration::from_millis(100));
            });
        }
    });
    addr
}

/// A proxy with `backend` in the backend section and `defaults` in defaults.
fn start(defaults: &str, backend: &str) -> Proxy {
    let dir = TempDir::new().expect("dir");
    let (fe, sentinel) = (common::reserve_addr(), common::reserve_addr());
    let be = server();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  log stdout format raw local0\n\
         defaults\n  mode http\n  log global\n  option httplog\n  {defaults}\n  timeout connect 2s\n  \
         timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         frontend s\n  bind {sentinel}\n  http-request return status 200\n\
         backend b\n  {backend}\n  server s {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-f").arg(cfg.path()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let err = child.stderr.take().expect("stderr");
    let (tx, logs) = mpsc::channel();
    let tx1 = tx.clone();
    thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx1.send(line);
        }
    });
    thread::spawn(move || {
        for line in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    assert!(common::wait_listening(sentinel), "never listened");
    Proxy { child, logs, fe, _cfg: cfg, _dir: dir }
}

/// Sends `GET /{path}` and reads until the proxy closes: the whole response.
fn get(p: &Proxy, path: &str) -> Vec<u8> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    got
}

/// The status line of a response (the first line, CRLF excluded).
fn status_line(got: &[u8]) -> String {
    let end = got.windows(2).position(|w| w == b"\r\n").map(|i| i).unwrap_or(got.len());
    String::from_utf8_lossy(&got[..end]).into_owned()
}

/// The log line of `GET {path}` (`path` already carries the leading slash).
fn log_of(p: &Proxy, path: &str) -> String {
    let want = format!("{path} HTTP/");
    while let Ok(l) = p.logs.recv_timeout(Duration::from_secs(3)) {
        if l.contains(&want) {
            return l;
        }
    }
    String::new()
}

/// R1: without the option, a status of fewer than three digits is refused with a 502 (`PH--`),
/// for both a two-digit and a one-digit status.
#[test]
fn no_option_refuses_short_status() {
    let p = start("", "");
    for (path, want) in [("/two", "HTTP/1.1 502 Bad Gateway"), ("/one", "HTTP/1.1 502 Bad Gateway")] {
        let got = get(&p, path);
        let log = log_of(&p, path);
        assert_eq!(status_line(&got), want, "{path}: got {got:?} / log {log}");
        assert!(log.contains(" 502 0 - - PH-- "), "{path}: log {log}");
    }
}

/// R2: with the option, a short status is forwarded as `HAProxy` writes it.
#[test]
fn option_forwards_short_status() {
    let p = start("", "option accept-unsafe-violations-in-http-response");
    for (path, want) in [("/two", "HTTP/1.1 20 OK"), ("/one", "HTTP/1.1 2 OK")] {
        let got = get(&p, path);
        let log = log_of(&p, path);
        assert_eq!(status_line(&got), want, "{path}: got {got:?} / log {log}");
        assert!(log.contains(" - - ---- "), "{path}: log {log}");
    }
}
