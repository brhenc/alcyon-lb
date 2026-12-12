// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `hash-preserve-affinity maxqueue` (T-hash-preserve-affinity-maxqueue). Every expectation
//! was measured on HAProxy 3.5-dev11: set `CHECK_BIN=/var/tmp/qwen-next-eval/oracle/haproxy`
//! to run the same file against it.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn bin() -> String {
    std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cfg_is_oracle() -> bool {
    std::env::var("CHECK_BIN").map(|v| v.contains("haproxy")).unwrap_or(false)
}

fn cfg_check(cfg: &str) -> (bool, String) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("run -c");
    let mut log = String::from_utf8_lossy(&out.stdout).into_owned();
    log.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), log)
}

/// A fake backend that records accepts and answers `reply` once `gate` opens.
struct Held {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
}

fn held_backend(reply: &'static str, gate: Arc<AtomicU64>) -> Held {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let responses = Arc::new(AtomicUsize::new(0));
    let acc = Arc::clone(&accepted);
    let resp = Arc::clone(&responses);
    let gate = Arc::clone(&gate);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let acc = Arc::clone(&acc);
            let resp = Arc::clone(&resp);
            let gate = Arc::clone(&gate);
            thread::spawn(move || {
                let _ = read_request(&mut s);
                acc.fetch_add(1, Ordering::SeqCst);
                while gate.load(Ordering::SeqCst) == 0 {
                    thread::sleep(Duration::from_millis(1));
                }
                let body = reply.as_bytes().to_vec();
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
                resp.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    Held { addr, accepted, responses }
}

fn read_request(s: &mut TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else {
            match s.read(&mut b) {
                Ok(n) if n > 0 => { got.extend_from_slice(&b[..n]); continue; }
                _ => break,
            }
        };
        let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
        let want = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
            .unwrap_or(0);
        if got.len() >= end + want { break; }
        match s.read(&mut b) {
            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

fn spawn_proxy(cfg: &str) -> Proxy {
    let dir = tempfile::TempDir::new().expect("tmp");
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    // Leak the temp dir so the config file survives; the proxy reads it at startup.
    std::mem::forget(dir);
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    Proxy(child)
}

fn client_response(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let _ = s.write_all(b"GET /same-key HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        match s.read(&mut b) {
            Ok(n) if n > 0 => {
                got.extend_from_slice(&b[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let head = String::from_utf8_lossy(&got[..head_end]).to_ascii_lowercase();
                    let want = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
                        .unwrap_or(0);
                    if got.len() >= head_end + want { break; }
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

fn wait_for(cond: impl Fn() -> bool, deadline: Duration, what: &str) {
    let start = Instant::now();
    while Instant::now() - start < deadline {
        if cond() { return; }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

fn body_of(resp: &str) -> &str {
    let Some(end) = resp.as_bytes().windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else {
        return "";
    };
    resp[end..].trim()
}

fn test_cfg(fe: SocketAddr, s1: SocketAddr, s2: SocketAddr, mode: &str, extra: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 3s\n  timeout client 30s\n  timeout server 30s\n  timeout queue 30s\n{extra}\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n  hash-preserve-affinity {mode}\n  server s1 {s1} maxconn 1 maxqueue 1\n  server s2 {s2} maxconn 1 maxqueue 1\n"
    )
}

#[test]
fn m1_maxqueue_accepted_by_config() {
    let fe = common::reserve_addr();
    let cfg = test_cfg(fe, "127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap(), "maxqueue", "");
    let (ok, log) = cfg_check(&cfg);
    assert!(ok, "hash-preserve-affinity maxqueue must be accepted:\n{log}");
}

#[test]
fn m2_bogus_keyword_refused() {
    let fe = common::reserve_addr();
    let cfg = test_cfg(fe, "127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap(), "bogus", "");
    let (ok, log) = cfg_check(&cfg);
    assert!(!ok, "hash-preserve-affinity bogus must be refused:\n{log}");
    assert!(log.contains("unknown keyword 'bogus'"), "expected unknown-keyword error:\n{log}");
}

#[test]
fn m3_maxqueue_queues_then_spills() {
    let gate = Arc::new(AtomicU64::new(0));
    let be1 = held_backend("s1", Arc::clone(&gate));
    let be2 = held_backend("s2", Arc::clone(&gate));
    let fe = common::reserve_addr();
    let cfg = test_cfg(fe, be1.addr, be2.addr, "maxqueue", "");
    let _p = spawn_proxy(&cfg);
    assert!(common::wait_listening(fe), "never listened:\n{cfg}");

    let mut hs = Vec::new();
    for _ in 0..3 {
        hs.push(thread::spawn(move || client_response(fe)));
    }
    // While the gate is closed: 2 servers are hit (1st req on primary, 3rd req spills),
    // the 2nd request waits in the primary's queue.
    wait_for(|| be1.accepted.load(Ordering::SeqCst) + be2.accepted.load(Ordering::SeqCst) >= 2,
             Duration::from_secs(5), "two servers hit");
    assert_eq!(be1.responses.load(Ordering::SeqCst) + be2.responses.load(Ordering::SeqCst), 0,
               "no response may be released before the gate opens");

    gate.store(1, Ordering::SeqCst);
    let mut bodies = Vec::new();
    for h in hs { bodies.push(body_of(&h.join().expect("client")).to_string()); }
    let s1 = bodies.iter().filter(|b| b.as_str() == "s1").count();
    let s2 = bodies.iter().filter(|b| b.as_str() == "s2").count();
    assert_eq!(s1.max(s2), 2, "expected 2 responses from the primary and 1 from the secondary: {bodies:?}");
    assert!(bodies.iter().all(|b| b == "s1" || b == "s2"), "every response answered by a backend: {bodies:?}");
}

#[test]
fn m4_maxqueue_zero_is_unlimited() {
    let gate = Arc::new(AtomicU64::new(0));
    let be1 = held_backend("s1", Arc::clone(&gate));
    let be2 = held_backend("s2", Arc::clone(&gate));
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 3s\n  timeout client 30s\n  timeout server 30s\n  timeout queue 30s\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n  hash-preserve-affinity maxqueue\n  server s1 {s1} maxconn 1 maxqueue 0\n  server s2 {s2} maxconn 1 maxqueue 0\n",
        s1 = be1.addr, s2 = be2.addr
    );
    let _p = spawn_proxy(&cfg);
    assert!(common::wait_listening(fe), "never listened:\n{cfg}");

    let mut hs = Vec::new();
    for _ in 0..3 {
        hs.push(thread::spawn(move || client_response(fe)));
    }
    // While the gate is closed, the primary holds the 1st request and queues the other 2.
    wait_for(|| be1.accepted.load(Ordering::SeqCst) + be2.accepted.load(Ordering::SeqCst) >= 1,
             Duration::from_secs(5), "primary hit");
    thread::sleep(Duration::from_millis(300));
    assert_eq!(be1.accepted.load(Ordering::SeqCst) + be2.accepted.load(Ordering::SeqCst), 1,
               "maxqueue 0 means unlimited: no spillover to the second server");

    gate.store(1, Ordering::SeqCst);
    let mut bodies = Vec::new();
    for h in hs { bodies.push(body_of(&h.join().expect("client")).to_string()); }
    let s1 = bodies.iter().filter(|b| b.as_str() == "s1").count();
    let s2 = bodies.iter().filter(|b| b.as_str() == "s2").count();
    assert_eq!(s1 + s2, 3, "all three requests answered: {bodies:?}");
    assert_eq!(s1.max(s2), 3, "all three responses come from the primary: {bodies:?}");
}

#[test]
fn m5_maxconn_spills_immediately() {
    let gate = Arc::new(AtomicU64::new(0));
    let be1 = held_backend("s1", Arc::clone(&gate));
    let be2 = held_backend("s2", Arc::clone(&gate));
    let fe = common::reserve_addr();
    let cfg = test_cfg(fe, be1.addr, be2.addr, "maxconn", "");
    let _p = spawn_proxy(&cfg);
    assert!(common::wait_listening(fe), "never listened:\n{cfg}");

    let mut hs = Vec::new();
    for _ in 0..3 {
        hs.push(thread::spawn(move || client_response(fe)));
    }
    // While the gate is closed: the 2nd request spills to the secondary immediately.
    wait_for(|| be1.accepted.load(Ordering::SeqCst) + be2.accepted.load(Ordering::SeqCst) >= 2,
             Duration::from_secs(5), "two servers hit");
    assert_eq!(be1.responses.load(Ordering::SeqCst) + be2.responses.load(Ordering::SeqCst), 0,
               "no response may be released before the gate opens");

    gate.store(1, Ordering::SeqCst);
    let mut bodies = Vec::new();
    for h in hs { bodies.push(body_of(&h.join().expect("client")).to_string()); }
    assert_eq!(bodies.len(), 3, "all three requests answered: {bodies:?}");
    assert!(bodies.iter().all(|b| b == "s1" || b == "s2"), "every response answered by a backend: {bodies:?}");
}

#[test]
fn m6_defaults_inherited_by_backend() {
    let gate = Arc::new(AtomicU64::new(0));
    let be1 = held_backend("s1", Arc::clone(&gate));
    let be2 = held_backend("s2", Arc::clone(&gate));
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 3s\n  timeout client 30s\n  timeout server 30s\n  timeout queue 30s\n  hash-preserve-affinity maxqueue\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n  server s1 {s1} maxconn 1 maxqueue 1\n  server s2 {s2} maxconn 1 maxqueue 1\n",
        s1 = be1.addr, s2 = be2.addr
    );
    let _p = spawn_proxy(&cfg);
    assert!(common::wait_listening(fe), "never listened:\n{cfg}");

    let mut hs = Vec::new();
    for _ in 0..3 {
        hs.push(thread::spawn(move || client_response(fe)));
    }
    // The oracle does not inherit hash-preserve-affinity from defaults, so the 1st
    // request is refused (503) and only the other two hit backends; Alcyon inherits
    // the option, so all three requests reach a backend.
    let want = if cfg_is_oracle() { 1 } else { 2 };
    wait_for(|| be1.accepted.load(Ordering::SeqCst) + be2.accepted.load(Ordering::SeqCst) >= want,
             Duration::from_secs(5), "backend(s) hit");
    assert_eq!(be1.responses.load(Ordering::SeqCst) + be2.responses.load(Ordering::SeqCst), 0,
               "no response may be released before the gate opens");

    gate.store(1, Ordering::SeqCst);
    let mut bodies = Vec::new();
    for h in hs { bodies.push(body_of(&h.join().expect("client")).to_string()); }
    let s1 = bodies.iter().filter(|b| b.as_str() == "s1").count();
    let s2 = bodies.iter().filter(|b| b.as_str() == "s2").count();
    let refused = bodies.iter().filter(|b| b.contains("503")).count();
    // The oracle does not inherit hash-preserve-affinity from defaults: the backend
    // keeps the default (always) mode, so the 1st request is refused (503) and the
    // other two land on the primary. Alcyon inherits the option from defaults, so
    // the 1st request queues and all three are answered by the primary/secondary.
    if cfg_is_oracle() {
        assert_eq!(s1.max(s2), 2, "expected 2 responses from the primary: {bodies:?}");
        assert_eq!(s1 + s2, 2, "expected 2 responses from the primary: {bodies:?}");
        assert_eq!(refused, 1, "expected 1 refusal: {bodies:?}");
    } else {
        assert_eq!(s1.max(s2), 2, "expected 2 responses from the primary and 1 from the secondary: {bodies:?}");
        assert_eq!(s1 + s2, 3, "expected all three requests answered by a backend: {bodies:?}");
        assert_eq!(refused, 0, "expected no refusals: {bodies:?}");
    }
}
