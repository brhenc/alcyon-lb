// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `bs.id`: the backend stream ID sample fetch. Measured on HAProxy 3.5-dev11: zero
//! arguments, the backend connection's request count as a signed integer (`0` on the
//! first request over a backend HTTP/1.1 connection, `1`, `2`, ... on reused ones).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A keep-alive server on `127.0.0.1:0`: answers every request of every connection with a
/// 2-byte 200.
fn backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            std::thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let (mut pending, mut b) = (Vec::new(), [0u8; 4096]);
                loop {
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        pending.drain(..end + 4);
                        if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                            return;
                        }
                    }
                    match c.read(&mut b) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => pending.extend_from_slice(&b[..n]),
                    }
                }
            });
        }
    });
    addr
}

struct Proxy(Child, std::path::PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn start(tag: &str, cfg: &str, addrs: &[SocketAddr]) -> Proxy {
    let dir = std::env::temp_dir().join(format!("bs-id-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(binary()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let proxy = Proxy(child, dir);
    for a in addrs {
        assert!(common::wait_listening(*a), "proxy did not listen on {a}");
    }
    proxy
}

fn connect(a: SocketAddr) -> TcpStream {
    let c = TcpStream::connect_timeout(&a, Duration::from_secs(2)).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c
}

/// Sends one request on `c` and returns the `x-bsid` header of its answer.
fn bsid(c: &mut TcpStream) -> String {
    c.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let (mut got, mut b) = (Vec::new(), [0u8; 4096]);
    let head = loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            if got.len() >= end + 4 + 2 {
                break String::from_utf8_lossy(&got[..end]).into_owned();
            }
        }
        let n = c.read(&mut b).unwrap_or(0);
        assert!(n > 0, "the answer stopped short: {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&b[..n]);
    };
    head.lines()
        .find_map(|l| l.split_once(':').filter(|(n, _)| n.eq_ignore_ascii_case("x-bsid")).map(|(_, v)| v.trim().to_string()))
        .unwrap_or_else(|| panic!("no x-bsid header in the answer: {head:?}"))
}

const CFG: &str = "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nfrontend fe_bs\n  bind {fe}\n  default_backend be_ka\nbackend be_ka\n  http-reuse always\n  http-response set-header X-BsId %[bs.id]\n  server s1 {be}\n";

/// V1: the first request on a backend HTTP/1.1 connection has `bs.id` = 0.
#[test]
fn fresh_backend_connection_has_bs_id_zero() {
    let be = backend();
    let fe = common::reserve_addr();
    let _proxy = start("v1", &CFG.replace("{fe}", &fe.to_string()).replace("{be}", &be.to_string()), &[fe]);
    let mut c = connect(fe);
    assert_eq!(bsid(&mut c), "0");
}

/// V2: the second request on the same backend connection has `bs.id` = 1.
#[test]
fn reused_backend_connection_increments_bs_id() {
    let be = backend();
    let fe = common::reserve_addr();
    let _proxy = start("v2", &CFG.replace("{fe}", &fe.to_string()).replace("{be}", &be.to_string()), &[fe]);
    let mut c = connect(fe);
    assert_eq!(bsid(&mut c), "0");
    assert_eq!(bsid(&mut c), "1");
}

/// V3: a backend with `option http-server-close` does not reuse connections, so `bs.id`
/// starts at 0 on every request.
#[test]
fn closed_backend_connection_restarts_bs_id_at_zero() {
    let be = backend();
    let fe = common::reserve_addr();
    let cfg = CFG.replace("http-reuse always", "option http-server-close")
        .replace("{fe}", &fe.to_string()).replace("{be}", &be.to_string());
    let _proxy = start("v3", &cfg, &[fe]);
    let mut c = connect(fe);
    assert_eq!(bsid(&mut c), "0");
    assert_eq!(bsid(&mut c), "0");
}

/// L1: `bs.id` loads with zero arguments.
#[test]
fn bs_id_loads_with_zero_arguments() {
    let dir = std::env::temp_dir().join(format!("bs-id-l1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    std::fs::write(&path, "defaults\n  mode http\nfrontend fe\n  bind 127.0.0.1:1\n  http-response set-header X-BsId %[bs.id]\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n").unwrap();
    let out = Command::new(binary()).arg("-c").arg("-f").arg(&path).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "load refused: {}", String::from_utf8_lossy(&out.stderr));
}

/// L2: `bs.id` refuses one argument: `expected ')' before '1)]'`.
#[test]
fn bs_id_refuses_one_argument() {
    let dir = std::env::temp_dir().join(format!("bs-id-l2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    std::fs::write(&path, "defaults\n  mode http\nfrontend fe\n  bind 127.0.0.1:1\n  http-response set-header X-BsId %[bs.id(1)]\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n").unwrap();
    let out = Command::new(binary()).arg("-c").arg("-f").arg(&path).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success(), "load accepted a one-argument bs.id");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("expected ')' before '1"), "stderr: {stderr}");
}
