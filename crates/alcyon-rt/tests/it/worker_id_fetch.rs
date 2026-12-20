// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `worker_id` sample fetch (0 arguments): a 36-character lowercase UUIDv7 generated once
//! when the worker process starts, identical across all requests handled by that worker
//! process, and fresh on a new process.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (2026-12-06). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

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

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn start() -> Proxy {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    let text = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {fe}\n\
         \x20 http-request return status 200 content-type text/plain lf-string \"%[worker_id]\"\n"
    );
    cfg.write_all(text.as_bytes()).expect("write");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let logs: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let sink = Arc::clone(&logs);
    thread::spawn(move || {
        let mut r = BufReader::new(out);
        let mut line = Vec::new();
        while r.read_until(b'\n', &mut line).map_or(0, |n| n) > 0 {
            sink.lock().unwrap().push(std::mem::take(&mut line));
        }
    });
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, fe, _cfg: cfg }
}

/// A `GET /` on a fresh connection; the body of the 200 response.
fn get(p: &Proxy) -> (u16, String) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").unwrap();
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(got.len());
    let head = String::from_utf8_lossy(&got[..head_end]).into_owned();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = String::from_utf8_lossy(&got[head_end + 4..]).into_owned();
    // The body is the lf-string; strip the trailing newline HAProxy/Alcyon emit.
    let body = body.strip_suffix('\n').unwrap_or(&body).to_string();
    (status, body)
}

/// A 36-character lowercase UUIDv7: `8-4-4-4-12` hex, version nibble `7` at index 14,
/// variant nibble in `89ab` at index 19.
fn valid_uuidv7(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    let hex = |i: usize| b[i].is_ascii_hexdigit() && !b[i].is_ascii_uppercase();
    if !(hex(0) && hex(1) && hex(2) && hex(3) && hex(4) && hex(5) && hex(6) && hex(7)) {
        return false;
    }
    if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return false;
    }
    for i in 9..13 {
        if !hex(i) {
            return false;
        }
    }
    if b[14] != b'7' {
        return false;
    }
    for i in 15..18 {
        if !hex(i) {
            return false;
        }
    }
    if !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
        return false;
    }
    for i in 20..23 {
        if !hex(i) {
            return false;
        }
    }
    for i in 24..36 {
        if !hex(i) {
            return false;
        }
    }
    true
}

#[test]
fn worker_id_is_a_valid_uuidv7() {
    let p = start();
    let (status, body) = get(&p);
    assert_eq!(status, 200, "status");
    assert!(valid_uuidv7(&body), "not a valid UUIDv7: {body:?}");
}

#[test]
fn worker_id_is_constant_for_the_process() {
    let p = start();
    let (_, first) = get(&p);
    let (_, second) = get(&p);
    assert_eq!(first, second, "worker_id changed between requests on the same process");
}

#[test]
fn worker_id_is_fresh_after_restart() {
    let first;
    {
        let p = start();
        let (_, body) = get(&p);
        first = body;
    }
    let p = start();
    let (_, second) = get(&p);
    assert!(valid_uuidv7(&second), "not a valid UUIDv7 after restart: {second:?}");
    assert_ne!(first, second, "worker_id did not change across a restart");
}

#[test]
fn worker_id_with_an_argument_is_refused() {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    let text = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {fe}\n\
         \x20 http-request return status 200 content-type text/plain lf-string \"%[worker_id(1)]\"\n"
    );
    cfg.write_all(text.as_bytes()).expect("write");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .output()
        .expect("run alcyon -c");
    assert!(!out.status.success(), "worker_id(1) must be refused; rc={:?}", out.status.code());
}

#[test]
fn worker_id_config_is_valid() {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    let text = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {fe}\n\
         \x20 http-request return status 200 content-type text/plain lf-string \"%[worker_id]\"\n"
    );
    cfg.write_all(text.as_bytes()).expect("write");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .output()
        .expect("run alcyon -c");
    assert!(out.status.success(), "worker_id config must be valid; rc={:?}\n{}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}
