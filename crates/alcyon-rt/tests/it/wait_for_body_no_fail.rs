// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-request|http-response wait-for-body ... no-fail`: the wait ends at the time limit
//! without failing the stream (no 408/504) and the remaining body streams normally.
//!
//! Measured on the reference binary, `HAProxy 3.5-dev11`, on 2026-12-06, with the same
//! configurations and a raw-socket client and server.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n";

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A server that reads the whole request body (for up to 5 s of silence) and replies
/// `200 OK` with `x-len: <bytes_received>`.
fn body_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut head_end = None;
                // Read the head, then the body its framing announces.
                loop {
                    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    match c.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if head_end.is_none() {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    head_end = Some(p + 4);
                                }
                            }
                            // Judged on the read that completed the head too: a loaded proxy
                            // forwards head and body in one write (T660: a 504 after 5 s).
                            if head_end.is_some() {
                                let head = String::from_utf8_lossy(&buf[..head_end.unwrap()]).into_owned();
                                let lower = head.to_ascii_lowercase();
                                let want = lower
                                    .split("\r\n")
                                    .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()));
                                if let Some(n) = want {
                                    if buf.len() - head_end.unwrap() >= n {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
                let head_end = head_end.unwrap_or(0);
                let body = &buf[head_end..];
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let _ = head;
                let _ = c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Len: {}\r\n\r\nok", body.len()).as_bytes());
            });
        }
    });
    addr
}

/// A server that sends a head promising 1000 bytes of body, waits 150 ms, then sends the body.
fn slow_body_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut tmp = [0u8; 4096];
                let _ = c.read(&mut tmp);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
                thread::sleep(Duration::from_millis(150));
                let body = vec![b'x'; 1000];
                let _ = c.write_all(&body);
            });
        }
    });
    addr
}

struct Server2 {
    addr: SocketAddr,
}

impl Server2 {
    fn body(&self) -> SocketAddr {
        self.addr
    }
}

fn start(cfg: &str) -> (Proxy, SocketAddr) {
    let fe = common::reserve_addr();
    let dir = tempfile::TempDir::new().expect("dir");
    let path = dir.path().join("c.cfg");
    let text = cfg.replace("{fe}", &fe.to_string());
    std::fs::write(&path, &text).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let proxy = Proxy { child, dir };
    assert!(common::wait_listening(fe), "proxy never listened on {fe} with:\n{text}");
    (proxy, fe)
}

fn cfg(rule: &str, srv: SocketAddr, be: &str) -> String {
    format!(
        "{DEFAULTS}frontend fe_nofail\n  bind {{fe}}\n  {rule}\n  default_backend be1\n\nbackend be1\n  {be}\n  server s1 127.0.0.1:{port}\n",
        port = srv.port()
    )
}

/// V1: `http-request wait-for-body ... no-fail`: the wait ends at 50 ms, the request is
/// forwarded and the remaining body streams to the backend.
#[test]
fn request_wait_for_body_no_fail_continues_after_the_timeout() {
    let srv = body_server();
    let (_p, fe) = start(&cfg("http-request wait-for-body time 50ms no-fail", srv, ""));
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
    c.write_all(b"POST /req HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n").expect("head");
    c.write_all(&vec![b'a'; 100]).expect("first bytes");
    thread::sleep(Duration::from_millis(150));
    c.write_all(&vec![b'b'; 900]).expect("remaining bytes");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    let x_len = text
        .split("\r\n")
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("x-len:").map(|v| v.trim().to_string()));
    assert_eq!(x_len.as_deref(), Some("1000"), "{text}");
}

/// V2: the same without `no-fail`: the wait ends with a 408.
#[test]
fn request_wait_for_body_without_no_fail_is_a_408() {
    let srv = body_server();
    let (_p, fe) = start(&cfg("http-request wait-for-body time 50ms", srv, ""));
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
    c.write_all(b"POST /req HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n").expect("head");
    c.write_all(&vec![b'a'; 100]).expect("first bytes");
    thread::sleep(Duration::from_millis(150));
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got).into_owned();
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
}

/// V3: `http-response wait-for-body ... no-fail`: the wait ends at 50 ms, the response
/// streams to the client.
#[test]
fn response_wait_for_body_no_fail_continues_after_the_timeout() {
    let srv = slow_body_server();
    let (_p, fe) = start(&cfg("http-response wait-for-body time 50ms no-fail", srv, ""));
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
    c.write_all(b"GET /res HTTP/1.1\r\nHost: a\r\n\r\n").expect("get");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    let body_start = text.find("\r\n\r\n").map(|p| p + 4).unwrap_or(0);
    let body = &got[body_start..];
    assert_eq!(body.len(), 1000, "{text:?}");
}

/// L1-L5: the load checks.
fn load_check(line: &str) -> (bool, String) {
    let dir = tempfile::TempDir::new().expect("dir");
    let path = dir.path().join("c.cfg");
    let text = format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:{port}\n  {line}\n  default_backend be\n\nbackend be\n  server s 127.0.0.1:9\n",
        port = common::reserve_port()
    );
    std::fs::write(&path, &text).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("run -c");
    let mut err = String::from_utf8_lossy(&out.stderr).into_owned();
    err.push_str(&String::from_utf8_lossy(&out.stdout));
    (out.status.success(), err)
}

#[test]
fn load_check_request_no_fail_in_any_order() {
    for line in [
        "http-request wait-for-body time 50ms no-fail",
        "http-request wait-for-body no-fail time 50ms",
        "http-request wait-for-body time 50ms at-least 10 no-fail",
        "http-response wait-for-body time 50ms no-fail",
    ] {
        let (ok, err) = load_check(line);
        assert!(ok, "{line}: {err}");
    }
}

#[test]
fn load_check_refuses_a_bogus_argument() {
    let (ok, err) = load_check("http-request wait-for-body time 50ms bogus");
    assert!(!ok, "accepted: {err}");
    assert!(
        err.contains("'http-request wait-for-body' expects either 'if' or 'unless' followed by a condition but found 'bogus'."),
        "{err}"
    );
}
