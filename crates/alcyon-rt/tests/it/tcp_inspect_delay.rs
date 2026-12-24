// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-request inspect-delay` waits on partial data: while the delay has not
//! expired, a condition whose fetch may still change (`req.len`, `req.payload`,
//! `req.proto_http` on an unfinished head, the raw-buffer fetches) is a MISS
//! and the rules decide only when the delay expires or the client closes
//! (`tcp_inspect_request`, `src/tcp_rules.c`; `acl.c` ORs `ACL_TEST_MISS` in
//! for any `SMP_F_MAY_CHANGE` fetch when not final). Measured on 3.5-dev11
//! (2026-12-20): a slow client sending `GET`, then the rest before the delay,
//! is served 200 as soon as the head is complete; a short request rejected by
//! `req.len gt 100` is FINed at the delay, not at once.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A backend that reads a head and answers `200 OK`.
fn spawn_backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                c.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
            });
        }
    });
    addr
}

fn spawn_frontend_with_proc(cfg: &str) -> (Proc, SocketAddr) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("haproxy.cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .args(["-f", path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let fe = cfg
        .lines()
        .find_map(|l| l.trim().strip_prefix("bind 127.0.0.1:"))
        .map(|p| p.parse::<u16>().unwrap())
        .expect("frontend bind in cfg");
    let addr = SocketAddr::from(([127, 0, 0, 1], fe));
    assert!(common::wait_listening_for(addr, Duration::from_secs(5)), "frontend never listened");
    std::mem::forget(dir);
    (Proc(child), addr)
}

fn cfg(fe: u16, be: SocketAddr, rule: &str) -> String {
    format!(
        "global\n    nbthread 1\ndefaults\n    mode tcp\n    timeout connect 2s\n    timeout client 5s\n    timeout server 5s\nfrontend fe\n    bind 127.0.0.1:{fe}\n    tcp-request inspect-delay 1s\n    {rule}\n    default_backend be\nbackend be\n    server s1 {be}\n"
    )
}

/// Reads until EOF or timeout, returning (bytes, elapsed).
fn read_to_end(s: &mut TcpStream) -> (Vec<u8>, Duration) {
    let t0 = Instant::now();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    (out, t0.elapsed())
}

#[test]
fn slow_client_is_served_once_the_head_completes() {
    let be = spawn_backend();
    let fe_addr = common::reserve_addr();
    let (_p, fe) = spawn_frontend_with_proc(&cfg(fe_addr.port(), be, "tcp-request content accept if { req.proto_http }\n    tcp-request content reject"));
    let mut c = TcpStream::connect(fe).expect("connect");
    let t0 = Instant::now();
    c.write_all(b"GET").unwrap();
    thread::sleep(Duration::from_millis(400));
    c.write_all(b" / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let (out, elapsed) = read_to_end(&mut c);
    assert!(out.starts_with(b"HTTP/1.1 200"), "expected 200, got {out:?}");
    assert!(elapsed < Duration::from_millis(1500), "answer took {elapsed:?}");
}

#[test]
fn req_len_reject_waits_for_the_inspect_delay() {
    let be = spawn_backend();
    let fe_addr = common::reserve_addr();
    let (_p, fe) = spawn_frontend_with_proc(&cfg(fe_addr.port(), be, "tcp-request content accept if { req.len gt 100 }\n    tcp-request content reject"));
    let mut c = TcpStream::connect(fe).expect("connect");
    let t0 = Instant::now();
    c.write_all(b"SHORT").unwrap();
    let (out, _) = read_to_end(&mut c);
    assert!(out.is_empty(), "expected EOF, got {out:?}");
    let elapsed = t0.elapsed();
    assert!(elapsed >= Duration::from_millis(800), "rejected at once ({elapsed:?}) instead of at the inspect-delay");
    assert!(elapsed < Duration::from_millis(2500), "rejected late ({elapsed:?})");
}

#[test]
fn partial_head_rejected_only_after_the_delay_expires() {
    let be = spawn_backend();
    let fe_addr = common::reserve_addr();
    let (_p, fe) = spawn_frontend_with_proc(&cfg(fe_addr.port(), be, "tcp-request content reject if !{ req.proto_http }"));
    let mut c = TcpStream::connect(fe).expect("connect");
    let t0 = Instant::now();
    c.write_all(b"GET").unwrap();
    let (out, _) = read_to_end(&mut c);
    assert!(out.is_empty(), "expected EOF, got {out:?}");
    let elapsed = t0.elapsed();
    assert!(elapsed >= Duration::from_millis(800), "rejected at once ({elapsed:?}) instead of at the inspect-delay");
}

/// Bytes that can never become a request head leave nothing to wait for (`smp_prefetch_htx`
/// clears `SMP_F_MAY_CHANGE`): 3.6-dev1 rejects at once.
#[test]
fn garbage_is_rejected_at_once() {
    let be = spawn_backend();
    let fe_addr = common::reserve_addr();
    let (_p, fe) = spawn_frontend_with_proc(&cfg(fe_addr.port(), be, "tcp-request content reject if !{ req.proto_http }"));
    let mut c = TcpStream::connect(fe).expect("connect");
    let t0 = Instant::now();
    c.write_all(b"garbage\r\n\r\n").unwrap();
    let (out, _) = read_to_end(&mut c);
    assert!(out.is_empty(), "expected EOF, got {out:?}");
    let elapsed = t0.elapsed();
    assert!(elapsed < Duration::from_millis(800), "rejected at the inspect-delay ({elapsed:?}) instead of at once");
}

/// `acl_exec_cond` (`src/acl.c`) stops at the first PASS before it ORs in the
/// `SMP_F_MAY_CHANGE` miss, so a `req.len` condition that already matches is
/// final: dev36-1 forwards `ping` under `accept if { req.len gt 0 }` in 1 ms.
#[test]
fn a_matching_req_len_accepts_at_once() {
    let be = spawn_backend();
    let fe_addr = common::reserve_addr();
    let (_p, fe) = spawn_frontend_with_proc(&cfg(fe_addr.port(), be, "tcp-request content accept if { req.len gt 0 }\n    tcp-request content reject"));
    let mut c = TcpStream::connect(fe).expect("connect");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let (out, elapsed) = read_to_end(&mut c);
    assert!(out.starts_with(b"HTTP/1.1 200"), "expected 200, got {out:?}");
    assert!(elapsed < Duration::from_millis(500), "waited {elapsed:?} for a condition that already matched");
}
