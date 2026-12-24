// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `dst_conn` sample fetch: the number of active connections on the listener
//! (`bind`) that accepted the client connection.
//!
//! Measured on the oracle (`{ORACLE_VER}`) with the configuration below, one test per row:
//!
//! ```
//! global
//!   nbthread 1
//! defaults
//!   mode http
//!   timeout connect 2s
//!   timeout client  5s
//!   timeout server  5s
//! frontend fe
//!   bind 127.0.0.1:<fe1> name b1
//!   bind 127.0.0.1:<fe2> name b2
//!   http-response set-header x-dstconn "%[dst_conn]"
//!   http-request  set-header x-req-dstconn "%[dst_conn]"
//!   default_backend be
//! backend be
//!   server s1 127.0.0.1:<be>
//! ```
//!
//! The backend echoes the request's `x-req-dstconn` header back in a response header
//! `x-echo-req-dstconn`, so a row can check both the `http-response` stage (`x-dstconn`)
//! and the `http-request` stage (`x-echo-req-dstconn`).
//!
//! | # | traffic | oracle |
//! |---|---|---|
//! | V1 | single connection to `<fe1>`, `GET /` | `x-dstconn: 1`, `x-echo-req-dstconn: 1` |
//! | V2 | one idle keep-alive connection on `<fe1>`, then `GET /` on a second connection to `<fe1>` | second connection: `x-dstconn: 2` |
//! | V3 | while the two `<fe1>` connections are open, `GET /` on one connection to `<fe2>` | `<fe2>` connection: `x-dstconn: 1` |
//! | V4 | close the keep-alive connection on `<fe1>`, wait, then `GET /` on a new connection to `<fe1>` | `x-dstconn: 1` |
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they pass.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A minimal HTTP backend: answers every request with `x-echo-req-dstconn` set to the
/// request's `x-req-dstconn` header, keeping the connection alive.
struct EchoBackend {
    port: u16,
}

impl EchoBackend {
    fn start() -> Self {
        let port = common::reserve_port();
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind the echo backend");
        thread::spawn(move || {
            for stream in listener.incoming() {
                if let Ok(s) = stream {
                    thread::spawn(move || serve(s));
                }
            }
        });
        Self { port }
    }
}

fn serve(mut s: TcpStream) {
    loop {
        let mut reader = BufReader::new(&mut s);
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => return,
                Ok(_) => {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    headers.push_str(&line);
                }
                Err(_) => return,
            }
        }
        let mut val = String::new();
        for line in headers.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("x-req-dstconn") {
                    val = v.trim().to_string();
                }
            }
        }
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nX-Echo-Req-Dstconn: {val}\r\nConnection: keep-alive\r\n\r\n");
        if s.write_all(resp.as_bytes()).is_err() {
            return;
        }
    }
}

struct Proxy {
    child: Child,
    fe1: u16,
    fe2: u16,
    cfg: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

impl Proxy {
    /// Stops the proxy and returns its stderr, for the assertion message. The proxy is
    /// stopped first so the pipe reaches EOF and the read cannot block.
    fn fail_msg(&mut self, msg: &str) -> String {
        common::stop(&mut self.child);
        let mut out = String::new();
        if let Some(mut err) = self.child.stderr.take() {
            let _ = err.read_to_string(&mut out);
        }
        format!("{msg}\nproxy stderr: {out}")
    }
}

fn start() -> (Proxy, EchoBackend) {
    let be = EchoBackend::start();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();
    let dir = std::env::temp_dir();
    let id = format!("alcyon_dst_conn_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let cfg = dir.join(format!("{id}.cfg"));
    let cfg_text = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\nfrontend fe\n  bind 127.0.0.1:{fe1} name b1\n  bind 127.0.0.1:{fe2} name b2\n  http-response set-header x-dstconn \"%[dst_conn]\"\n  http-request  set-header x-req-dstconn \"%[dst_conn]\"\n  default_backend be\nbackend be\n  server s1 127.0.0.1:{be_port}\n",
        be_port = be.port,
    );
    std::fs::write(&cfg, &cfg_text).expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, fe1, fe2, cfg };
    // Check `/proc/net/tcp` without opening a probe connection that `dst_conn` would count.
    assert!(common::wait_config(&cfg_text), "fe1/fe2 never listened");
    (p, be)
}

/// One keep-alive connection: holds the socket open between `get`s.
struct Conn {
    stream: TcpStream,
}

impl Conn {
    fn connect(port: u16) -> Self {
        let mut stream = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        stream.set_nodelay(true).ok();
        Self { stream }
    }

    /// `GET /` with a keep-alive hint; returns the response headers (the body is empty).
    fn get(&mut self) -> String {
        self.stream
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
            .expect("send");
        let mut reader = BufReader::new(&mut self.stream);
        let mut out = String::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    out.push_str(&line);
                }
                Err(e) => panic!("read the response: {e}"),
            }
        }
        out
    }
}

fn header(resp: &str, name: &str) -> Option<String> {
    for line in resp.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[test]
fn v1_single_connection_reports_one() {
    let (mut p, _be) = start();
    let mut c = Conn::connect(p.fe1);
    let resp = c.get();
    assert_eq!(header(&resp, "x-dstconn").as_deref(), Some("1"), "x-dstconn on the response: {resp:?}\n{:?}", p.fail_msg("assertion failed"));
    assert_eq!(header(&resp, "x-echo-req-dstconn").as_deref(), Some("1"), "x-echo-req-dstconn on the response: {resp:?}\n{:?}", p.fail_msg("assertion failed"));
}

#[test]
fn v2_two_connections_on_same_listener_report_two() {
    let (mut p, _be) = start();
    let mut c1 = Conn::connect(p.fe1);
    let r1 = c1.get();
    assert_eq!(header(&r1, "x-dstconn").as_deref(), Some("1"), "the first connection: {r1:?}\n{:?}", p.fail_msg("assertion failed"));
    let mut c2 = Conn::connect(p.fe1);
    let r2 = c2.get();
    assert_eq!(header(&r2, "x-dstconn").as_deref(), Some("2"), "the second connection: {r2:?}\n{:?}", p.fail_msg("assertion failed"));
    assert_eq!(header(&r2, "x-echo-req-dstconn").as_deref(), Some("2"), "the second connection's request header: {r2:?}\n{:?}", p.fail_msg("assertion failed"));
}

#[test]
fn v3_per_listener_not_global() {
    let (mut p, _be) = start();
    let mut c1 = Conn::connect(p.fe1);
    c1.get();
    let mut c2 = Conn::connect(p.fe1);
    c2.get();
    let mut c3 = Conn::connect(p.fe2);
    let r3 = c3.get();
    assert_eq!(header(&r3, "x-dstconn").as_deref(), Some("1"), "the fe2 connection: {r3:?}\n{:?}", p.fail_msg("assertion failed"));
    assert_eq!(header(&r3, "x-echo-req-dstconn").as_deref(), Some("1"), "the fe2 connection's request header: {r3:?}\n{:?}", p.fail_msg("assertion failed"));
}

#[test]
fn v4_close_decrements() {
    let (mut p, _be) = start();
    let mut c1 = Conn::connect(p.fe1);
    let r1 = c1.get();
    assert_eq!(header(&r1, "x-dstconn").as_deref(), Some("1"), "the first connection: {r1:?}\n{:?}", p.fail_msg("assertion failed"));
    drop(c1);
    // Poll until the proxy has processed `c1`'s FIN rather than assuming a fixed sleep.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut r2 = String::new();
    while std::time::Instant::now() < deadline {
        let mut c2 = Conn::connect(p.fe1);
        r2 = c2.get();
        if header(&r2, "x-dstconn").as_deref() == Some("1") {
            break;
        }
        drop(c2);
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(header(&r2, "x-dstconn").as_deref(), Some("1"), "the new connection: {r2:?}\n{:?}", p.fail_msg("assertion failed"));
}
