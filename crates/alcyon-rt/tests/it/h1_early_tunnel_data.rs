// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What an HTTP/1 client sends behind a `CONNECT` or an upgrade request, before the answer,
//! is tunnel data (`h1s_is_tunnel_attempt`, T690). When the answer refuses the tunnel those
//! bytes are not a request: the client connection closes, with `connection: close`. Read as
//! the next request, they would be a request the client never meant to send (an attacker who
//! writes into a tunnel would choose it).
//!
//! Measured on `HAProxy` 3.6-dev1 (`T690_ORACLE=/path/to/haproxy` runs these tests on it):
//! one answer and the close in every case of [`behind_a_refused_tunnel`], whoever answers;
//! two answers when the request asks for no tunnel, or nothing came before the answer.
//! `reg-tests/http-messaging/h1_upgrade_early_data.vtc` is the same with a scripted server.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const NEXT: &str = "GET /next HTTP/1.1\r\nhost: a\r\n\r\n";
const UPGRADE: &str = "GET /up HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: webtransport\r\n\r\n";
const CONNECT: &str = "CONNECT a:1 HTTP/1.1\r\nhost: a:1\r\n\r\n";

/// A server that answers each request head `403` after `delay`, or accepts the tunnel
/// (`101`) and echoes; the requests' first lines, and how many connections it had.
fn server(delay: Duration, accept: bool) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::clone(&seen);
    thread::spawn(move || {
        for c in l.incoming() {
            let (Ok(mut c), seen) = (c, Arc::clone(&s2)) else { continue };
            thread::spawn(move || {
                let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
                while let Ok(n @ 1..) = c.read(&mut tmp) {
                    buf.extend_from_slice(&tmp[..n]);
                    while let Some(e) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: Vec<u8> = buf.drain(..e + 4).collect();
                        let line = String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_string();
                        seen.lock().expect("seen").push(line);
                        thread::sleep(delay);
                        if accept {
                            let _ = c.write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: webtransport\r\n\r\n");
                            while buf.len() < 10 {
                                let Ok(n @ 1..) = c.read(&mut tmp) else { return };
                                buf.extend_from_slice(&tmp[..n]);
                            }
                            let _ = c.write_all(&buf);
                            return;
                        }
                        let _ = c.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 6\r\n\r\ndenied");
                    }
                }
            });
        }
    });
    (addr, seen)
}

struct Proxy {
    child: Child,
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn proxy(srv: SocketAddr, rule: &str) -> Proxy {
    let bin = std::env::var("T690_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let addr = common::reserve_addr();
    let dir = tempfile::tempdir().expect("dir");
    let cfg = dir.path().join("a.cfg");
    std::fs::write(
        &cfg,
        format!("defaults\n  mode http\n  timeout connect 5s\n  timeout client 1s\n  timeout server 5s\nlisten f\n  bind {addr}\n  {rule}\n  server s {srv}\n"),
    )
    .expect("cfg");
    let child = Command::new(bin).args(["-db", "-f"]).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proxy { child, addr, _dir: dir };
    common::wait_listening(addr);
    p
}

/// All the client reads until the close (or its 408), for `parts` sent 100 ms apart.
fn exchange(p: &Proxy, parts: &[&str]) -> String {
    let mut c = TcpStream::connect(p.addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).ok();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            thread::sleep(Duration::from_millis(100));
        }
        c.write_all(part.as_bytes()).expect("write");
    }
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// All the client reads for `first`, and for `next` sent once `first` is answered in full.
fn exchange_after_the_answer(p: &Proxy, first: &str, next: &str) -> String {
    let mut c = TcpStream::connect(p.addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).ok();
    c.write_all(first.as_bytes()).expect("write");
    let (mut out, mut tmp) = (Vec::new(), [0u8; 4096]);
    while !out.ends_with(b"\r\n\r\ndenied") {
        match c.read(&mut tmp) {
            Ok(n @ 1..) => out.extend_from_slice(&tmp[..n]),
            end => panic!("no whole answer ({end:?}): {}", String::from_utf8_lossy(&out)),
        }
    }
    c.write_all(next.as_bytes()).expect("write");
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// One answer with `status`, which says it closes.
fn one_answer(name: &str, out: &str, status: u16) {
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{name}: {out}");
    assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{name}: {out}");
    assert!(out.contains("connection: close\r\n"), "{name}: {out}");
}

#[test]
fn behind_a_refused_tunnel() {
    let post = "POST /up HTTP/1.1\r\nhost: a\r\ncontent-length: 2\r\nconnection: upgrade\r\nupgrade: webtransport\r\n\r\nab";
    let list = "GET /up HTTP/1.1\r\nhost: a\r\nConnection: keep-alive, Upgrade\r\nUpgrade: h2c, webtransport\r\n\r\n";
    // The request is what the client sent, whatever a rule made of it.
    let removed = "http-request del-header upgrade";
    for (name, rule, req) in [("upgrade", "", UPGRADE), ("CONNECT", "", CONNECT), ("with a body", "", post), ("a token among others", "", list), ("removed by a rule", removed, UPGRADE)] {
        let (srv, seen) = server(Duration::ZERO, false);
        let p = proxy(srv, rule);
        one_answer(name, &exchange(&p, &[&format!("{req}{NEXT}")]), 403);
        assert_eq!(seen.lock().unwrap().len(), 1, "{name}: {seen:?}");
    }
}

#[test]
fn behind_a_tunnel_the_proxy_refuses() {
    let (srv, seen) = server(Duration::ZERO, false);
    for (rule, req, status) in [("http-request deny", UPGRADE, 403), ("http-request deny", CONNECT, 403), ("http-request return status 200", UPGRADE, 200)] {
        let p = proxy(srv, rule);
        one_answer(rule, &exchange(&p, &[&format!("{req}{NEXT}")]), status);
    }
    assert!(seen.lock().unwrap().is_empty(), "{seen:?}");
}

/// The data comes while the server works on its answer.
#[test]
fn sent_before_the_answer_in_a_packet_of_its_own() {
    for req in [UPGRADE, CONNECT] {
        let (srv, seen) = server(Duration::from_millis(500), false);
        let p = proxy(srv, "");
        one_answer(req, &exchange(&p, &[req, NEXT]), 403);
        assert_eq!(seen.lock().unwrap().len(), 1, "{seen:?}");
    }
}

/// The server connection is not the client's: the next client gets it.
#[test]
fn the_server_connection_is_kept() {
    let (srv, seen) = server(Duration::ZERO, false);
    let p = proxy(srv, "http-reuse always");
    one_answer("first", &exchange(&p, &[&format!("{UPGRADE}{NEXT}")]), 403);
    assert!(exchange(&p, &[NEXT]).starts_with("HTTP/1.1 403 "));
    assert_eq!(*seen.lock().unwrap(), ["GET /up HTTP/1.1", "GET /next HTTP/1.1"]);
}

/// No tunnel asked for, or nothing sent before the answer: the next request is one.
#[test]
fn a_request_behind_an_ordinary_one_is_answered() {
    let no_conn = "GET / HTTP/1.1\r\nhost: a\r\nupgrade: webtransport\r\n\r\n";
    let no_upgrade = "GET / HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\n\r\n";
    let h2c = "GET / HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: h2c\r\n\r\n";
    let two_answers = |name: &str, exchange: &dyn Fn(&Proxy) -> String| {
        let (srv, seen) = server(Duration::ZERO, false);
        let p = proxy(srv, "");
        let out = exchange(&p);
        assert_eq!(out.matches("HTTP/1.1 403 ").count(), 2, "{name:?}: {out}");
        assert_eq!(seen.lock().unwrap().len(), 2, "{name:?}");
    };
    for first in [no_conn, no_upgrade, h2c] {
        two_answers(first, &|p| exchange(p, &[&format!("{first}{NEXT}")]));
    }
    for first in [UPGRADE, CONNECT] {
        two_answers(first, &|p| exchange_after_the_answer(p, first, NEXT));
    }
}

/// Accepted, the early data reaches the server.
#[test]
fn an_accepted_tunnel_carries_the_early_data() {
    let (srv, _) = server(Duration::ZERO, true);
    let p = proxy(srv, "");
    let out = exchange(&p, &[&format!("{UPGRADE}0123456789")]);
    assert!(out.starts_with("HTTP/1.1 101 ") && out.ends_with("\r\n\r\n0123456789"), "{out}");
}
