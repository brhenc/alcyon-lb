// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `socks4` server keyword with a hostname: `HAProxy` resolves the proxy's name at
//! config load (`srv_parse_socks4` -> `str2sa_range` with `PA_O_RESOLVE`), so
//! `socks4 localhost:<port>` and `socks4 ipv4@localhost:<port>` load and connect through
//! the SOCKS4 proxy, while a missing port is refused. Measured on `HAProxy 3.5-dev11`
//! 2026-12-06 (see the task rows): V1/V2 are 200 OK with body `socks4-ok`, L1/L2 are
//! `rc=0`, L3 is `rc=1`. Set `T281_ORACLE=/path/to/haproxy` to run these tests against
//! `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

const SOCKS4_OK: [u8; 8] = [0x00, 0x5a, 0, 0, 0, 0, 0, 0];

/// The SOCKS4 proxy: answers the 16-byte CONNECT request with `reply` and, when it grants,
/// pipes the traffic to `target`.
fn socks4_proxy(target: SocketAddr) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the socks4 proxy");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
            thread::spawn(move || {
                let mut req = [0u8; 16];
                if s.read_exact(&mut req).is_err() {
                    return;
                }
                if s.write_all(&SOCKS4_OK).is_err() {
                    return;
                }
                let Ok(mut be) = TcpStream::connect(target) else { return };
                let _ = be.set_read_timeout(Some(Duration::from_secs(8)));
                let mut s2 = s.try_clone().unwrap();
                let mut be2 = be.try_clone().unwrap();
                let to_be = thread::spawn(move || {
                    let mut b = [0u8; 65536];
                    loop {
                        match s2.read(&mut b) {
                            Ok(0) => {
                                let _ = be2.shutdown(Shutdown::Write);
                                return;
                            }
                            Ok(n) => {
                                if be2.write_all(&b[..n]).is_err() {
                                    return;
                                }
                            }
                            Err(_) => return,
                        }
                    }
                });
                let mut b = [0u8; 65536];
                loop {
                    match be.read(&mut b) {
                        Ok(0) => {
                            let _ = s.shutdown(Shutdown::Write);
                            break;
                        }
                        Ok(n) => {
                            if s.write_all(&b[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = s.flush();
                let _ = to_be.join();
            });
        }
    });
    addr
}

/// The HTTP backend behind the tunnel: answers `200 OK` with body `socks4-ok`.
fn backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the backend");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 65536];
                loop {
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&b[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nsocks4-ok");
                let _ = s.flush();
            });
        }
    });
    addr
}

struct Proxy {
    child: Child,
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

/// Starts the proxy with `server s1 {be} {socks_arg}` in backend `b` and returns it.
fn start(be: SocketAddr, socks_arg: &str) -> (Proxy, SocketAddr) {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    writeln!(
        cfg,
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  server s1 {be} socks4 {socks_arg}\n"
    )
    .expect("write the config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "the proxy never listened");
    (Proxy { child, _cfg: cfg }, fe)
}

/// Runs `bin -c -f` on the config and returns its exit status.
fn config_check(be: SocketAddr, socks_arg: &str) -> Option<std::process::ExitStatus> {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    writeln!(
        cfg,
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  server s1 {be} socks4 {socks_arg}\n"
    )
    .expect("write the config");
    Command::new(bin()).arg("-c").arg("-f").arg(cfg.path()).output().ok().map(|o| o.status)
}

/// One HTTP request through the proxy's frontend: what came back.
fn get(fe: SocketAddr) -> String {
    let mut c = TcpStream::connect(fe).expect("connect the frontend");
    let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    String::from_utf8_lossy(&got).into_owned()
}

/// V1: `ipv4@localhost` resolves to 127.0.0.1 and connects through the SOCKS4 proxy.
#[test]
fn a_ipv4_prefixed_localhost_resolves_and_connects() {
    let be = backend();
    let sx = socks4_proxy(be);
    let (p, fe) = start(be, &format!("ipv4@localhost:{}", sx.port()));
    let body = get(fe);
    assert!(body.starts_with("HTTP/1.1 200"), "the server's answer came back through the tunnel: {body:?}");
    assert!(body.contains("socks4-ok"), "the body: {body:?}");
    drop(p);
}

/// V2: a literal IPv4 socks4 proxy still works (regression guard).
#[test]
fn a_literal_ipv4_proxy_connects() {
    let be = backend();
    let sx = socks4_proxy(be);
    let (p, fe) = start(be, &format!("127.0.0.1:{}", sx.port()));
    let body = get(fe);
    assert!(body.starts_with("HTTP/1.1 200"), "the server's answer came back through the tunnel: {body:?}");
    assert!(body.contains("socks4-ok"), "the body: {body:?}");
    drop(p);
}

/// L1: a bare `localhost` proxy loads.
#[test]
fn a_bare_localhost_proxy_loads() {
    let be = backend();
    let sx = socks4_proxy(be);
    let status = config_check(be, &format!("localhost:{}", sx.port())).unwrap_or_else(|| panic!("no exit status for -c"));
    assert!(status.success(), "a bare localhost socks4 proxy must load: {status:?}");
}

/// L2: `ipv4@localhost` loads.
#[test]
fn an_ipv4_prefixed_localhost_proxy_loads() {
    let be = backend();
    let sx = socks4_proxy(be);
    let status = config_check(be, &format!("ipv4@localhost:{}", sx.port())).unwrap_or_else(|| panic!("no exit status for -c"));
    assert!(status.success(), "an ipv4@localhost socks4 proxy must load: {status:?}");
}

/// L3: `socks4 localhost` with no port is refused.
#[test]
fn a_missing_port_is_refused() {
    let be = backend();
    let status = config_check(be, "localhost").unwrap_or_else(|| panic!("no exit status for -c"));
    assert!(!status.success(), "a socks4 proxy without a port must not load: {status:?}");
}
