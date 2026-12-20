// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.
//! `option http-pretend-keepalive` (`PR_O2_FAKE_KA`, `src/mux_h1.c:1743`).
//!
//! When a backend closes server connections after each transaction (`option http-server-close`,
//! `option httpclose`, or a client sending `Connection: close`), HAProxy normally sends
//! `Connection: close` to the backend server. With `option http-pretend-keepalive` on the
//! backend (or inherited from `defaults`), HAProxy instead omits `Connection: close` (pretends
//! keep-alive) on the outgoing request to the server, waits for the response, and still closes
//! the server connection after the response completes.
//!
//! Every expected value was measured on HAProxy 3.5-dev11 (the oracle). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    logs: mpsc::Receiver<String>,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

impl Proxy {
    fn output(&mut self) -> String {
        let mut out = String::new();
        while let Ok(line) = self.logs.try_recv() {
            out.push_str(&line);
        }
        out
    }
}

/// Whether something is `LISTEN`ing on `addr`'s port, from `/proc/net/tcp`.
fn wait_listened(fe: SocketAddr) -> bool {
    let want = format!(":{:04x}", fe.port());
    if let Ok(s) = std::fs::read_to_string("/proc/net/tcp") {
        for line in s.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() > 3 && f[1].to_ascii_lowercase().ends_with(&want) && f[3] == "0A" {
                return true;
            }
        }
    }
    false
}

/// Spawn the binary with `cfg`; returns the proxy and its captured stderr.
fn spawn_proxy(cfg: &str, fe: SocketAddr) -> Proxy {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let (tx, rx) = mpsc::channel();
    if let Some(mut se) = child.stderr.take() {
        thread::spawn(move || {
            let mut buf = String::new();
            let mut b = [0u8; 4096];
            loop {
                match se.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.push_str(&String::from_utf8_lossy(&b[..n]));
                        let _ = tx.send(buf.clone());
                        buf.clear();
                    }
                    Err(_) => break,
                }
            }
        });
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut listened = false;
    while Instant::now() < deadline {
        if wait_listened(fe) {
            listened = true;
            break;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(listened, "proxy never listened");
    Proxy { child, logs: rx, _cfg: f }
}

/// Run `alcyon -c -f <cfg>` (check-only) and return the exit code and stderr.
fn check_only(cfg: &str) -> (i32, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn");
    let code = out.status.code().unwrap_or(-1);
    (code, String::from_utf8_lossy(&out.stderr).to_string())
}

fn base_config(fe_extra: &str, be_extra: &str, port: u16, be_port: u16) -> String {
    format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\nfrontend f\n    bind 127.0.0.1:{port}\n{fe_extra}    default_backend b\nbackend b\n{be_extra}    server s 127.0.0.1:{be_port}\n"
    )
}

// P1: `backend` with `option http-pretend-keepalive` -> rc=0, no warning.
#[test]
fn p1_backend_option_accepted_silently() {
    let port = common::reserve_port();
    let cfg = base_config("", "    option http-pretend-keepalive\n", port, 1);
    let (code, stderr) = check_only(&cfg);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains("http-pretend-keepalive"), "stderr: {stderr}");
}

// P2: `frontend` with `option http-pretend-keepalive` -> rc=1.
#[test]
fn p2_frontend_option_refused() {
    let port = common::reserve_port();
    let cfg = base_config("    option http-pretend-keepalive\n", "", port, 1);
    let (code, stderr) = check_only(&cfg);
    assert_eq!(code, 1, "stderr: {stderr}");
}

// P3: `mode tcp` backend with `option http-pretend-keepalive` -> rc=0, HTTP-mode warning.
#[test]
fn p3_tcp_backend_warns() {
    let port = common::reserve_port();
    let cfg = format!(
        "global\n    thread-groups 1\ndefaults\n    mode tcp\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\nfrontend f\n    bind 127.0.0.1:{port}\n    default_backend b\nbackend b\n    option http-pretend-keepalive\n    server s 127.0.0.1:1\n"
    );
    let (code, stderr) = check_only(&cfg);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stderr.contains("'option http-pretend-keepalive' ignored for backend 'b' as it requires HTTP mode"),
        "stderr: {stderr}"
    );
}

/// A recording backend: accepts connections one at a time, records each connection's request
/// head (lower-cased), answers `200 OK` with `Connection: keep-alive` (or `close` if the
/// client asked), and closes the connection after the response.
struct Backend {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Vec<String>>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Backend {
    fn spawn(addr: SocketAddr) -> Backend {
        let l = TcpListener::bind(addr).expect("bind");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let handle = thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut s) = stream else { break };
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                let mut done = false;
                while !done {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            head.extend_from_slice(&buf[..n]);
                            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                                done = true;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let head_str = String::from_utf8_lossy(&head).to_string();
                let lines: Vec<String> = head_str
                    .lines()
                    .map(|l| l.trim().to_ascii_lowercase())
                    .filter(|l| !l.is_empty())
                    .collect();
                seen2.lock().unwrap().push(lines);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok");
                let _ = s.flush();
                // Close after the response, as the proxy would.
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        });
        Backend { addr, seen, handle: Some(handle) }
    }

    fn seen(&self) -> Vec<Vec<String>> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        // Detached: the thread loops on `incoming()` forever; the test process exits
        // and the kernel reaps it.
        let _ = self.handle.take();
    }
}

/// Read a full HTTP response head + body from a stream. Returns `(head, body)`.
fn read_response(s: &mut TcpStream) -> (String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut head_end = None;
    loop {
        if head_end.is_none() {
            match s.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = find_subslice(&buf, b"\r\n\r\n") {
                        head_end = Some(p + 4);
                    }
                }
                Err(_) => break,
            }
        } else {
            match s.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        if let Some(he) = head_end {
            let head = String::from_utf8_lossy(&buf[..he]).to_string();
            let body = String::from_utf8_lossy(&buf[he..]).to_string();
            let cl: usize = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                .unwrap_or(0);
            if body.len() >= cl {
                return (head, body[..cl].to_string());
            }
        }
    }
    let head_end = head_end.unwrap_or(buf.len());
    (
        String::from_utf8_lossy(&buf[..head_end]).to_string(),
        String::from_utf8_lossy(&buf[head_end..]).to_string(),
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Send one HTTP/1.1 request with the given extra headers and read the response.
fn send_request(s: &mut TcpStream, extra: &str) -> (String, String) {
    let req = format!("GET / HTTP/1.1\r\nHost: example.com\r\n{extra}\r\n");
    s.write_all(req.as_bytes()).expect("write");
    s.flush().expect("flush");
    read_response(s)
}

fn request_lines(head: &str) -> Vec<String> {
    head.lines().map(|l| l.trim().to_ascii_lowercase()).filter(|l| !l.is_empty()).collect()
}

// P4: http-server-close + pretend-keepalive; client sends 2 requests on one keep-alive conn.
#[test]
fn p4_server_close_pretend_keepalive_two_requests() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let be_addr = SocketAddr::new(be.ip(), be.port());
    let backend = Backend::spawn(be_addr);
    let cfg = base_config(
        "",
        "    option http-server-close\n    option http-pretend-keepalive\n",
        fe.port(),
        be.port(),
    );
    let mut proxy = spawn_proxy(&cfg, fe);
    let mut s = TcpStream::connect(fe).expect("connect");
    let (h1, b1) = send_request(&mut s, "");
    assert!(h1.starts_with("HTTP/1.1 200"), "h1: {h1}");
    assert_eq!(b1, "ok", "b1: {b1:?}");
    let (h2, b2) = send_request(&mut s, "");
    assert!(h2.starts_with("HTTP/1.1 200"), "h2: {h2}");
    assert_eq!(b2, "ok", "b2: {b2:?}");
    thread::sleep(Duration::from_millis(300));
    let seen = backend.seen();
    assert_eq!(seen.len(), 2, "backend saw {seen:?}");
    for (i, req) in seen.iter().enumerate() {
        let conn = req.iter().find(|l| l.starts_with("connection:"));
        assert!(conn.is_none() || !conn.unwrap().contains("close"), "request {i}: {req:?}");
    }
    let _ = proxy.output();
}

// P5: httpclose + pretend-keepalive; backend receives no Connection: close.
#[test]
fn p5_httpclose_pretend_keepalive() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let be_addr = SocketAddr::new(be.ip(), be.port());
    let backend = Backend::spawn(be_addr);
    let cfg = base_config(
        "",
        "    option httpclose\n    option http-pretend-keepalive\n",
        fe.port(),
        be.port(),
    );
    let mut proxy = spawn_proxy(&cfg, fe);
    let mut s = TcpStream::connect(fe).expect("connect");
    let (h, _b) = send_request(&mut s, "");
    assert!(h.starts_with("HTTP/1.1 200"), "h: {h}");
    thread::sleep(Duration::from_millis(300));
    let seen = backend.seen();
    assert_eq!(seen.len(), 1, "backend saw {seen:?}");
    let conn = seen[0].iter().find(|l| l.starts_with("connection:"));
    assert!(conn.is_none() || !conn.unwrap().contains("close"), "request: {:?}", seen[0]);
    let _ = proxy.output();
}

// P6: http-server-close + pretend-keepalive; client sends Connection: close.
#[test]
fn p6_server_close_pretend_keepalive_client_close() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let be_addr = SocketAddr::new(be.ip(), be.port());
    let backend = Backend::spawn(be_addr);
    let cfg = base_config(
        "",
        "    option http-server-close\n    option http-pretend-keepalive\n",
        fe.port(),
        be.port(),
    );
    let mut proxy = spawn_proxy(&cfg, fe);
    let mut s = TcpStream::connect(fe).expect("connect");
    let (h, _b) = send_request(&mut s, "Connection: close\r\n");
    assert!(h.starts_with("HTTP/1.1 200"), "h: {h}");
    assert!(h.to_ascii_lowercase().contains("connection: close"), "h: {h}");
    thread::sleep(Duration::from_millis(300));
    let seen = backend.seen();
    assert_eq!(seen.len(), 1, "backend saw {seen:?}");
    let conn = seen[0].iter().find(|l| l.starts_with("connection:"));
    assert!(conn.is_none() || !conn.unwrap().contains("close"), "request: {:?}", seen[0]);
    let _ = proxy.output();
}

// P7: defaults has both; backend overrides with `no option http-pretend-keepalive`.
#[test]
fn p7_defaults_override_keeps_close() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let be_addr = SocketAddr::new(be.ip(), be.port());
    let backend = Backend::spawn(be_addr);
    let cfg = format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n    option http-server-close\n    option http-pretend-keepalive\nfrontend f\n    bind 127.0.0.1:{fe}\n    default_backend b\nbackend b\n    no option http-pretend-keepalive\n    server s 127.0.0.1:{be}\n",
        fe = fe.port(),
        be = be.port(),
    );
    let mut proxy = spawn_proxy(&cfg, fe);
    let mut s = TcpStream::connect(fe).expect("connect");
    let (h, _b) = send_request(&mut s, "");
    assert!(h.starts_with("HTTP/1.1 200"), "h: {h}");
    thread::sleep(Duration::from_millis(300));
    let seen = backend.seen();
    assert_eq!(seen.len(), 1, "backend saw {seen:?}");
    let conn = seen[0].iter().find(|l| l.starts_with("connection:"));
    assert!(conn.is_some_and(|c| c.contains("close")), "request: {:?}", seen[0]);
    let _ = proxy.output();
}

// P8: defaults has both; backend inherits.
#[test]
fn p8_defaults_inherited() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let be_addr = SocketAddr::new(be.ip(), be.port());
    let backend = Backend::spawn(be_addr);
    let cfg = format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n    option http-server-close\n    option http-pretend-keepalive\nfrontend f\n    bind 127.0.0.1:{fe}\n    default_backend b\nbackend b\n    server s 127.0.0.1:{be}\n",
        fe = fe.port(),
        be = be.port(),
    );
    let mut proxy = spawn_proxy(&cfg, fe);
    let mut s = TcpStream::connect(fe).expect("connect");
    let (h1, b1) = send_request(&mut s, "");
    assert!(h1.starts_with("HTTP/1.1 200"), "h1: {h1}");
    assert_eq!(b1, "ok", "b1: {b1:?}");
    let (h2, b2) = send_request(&mut s, "");
    assert!(h2.starts_with("HTTP/1.1 200"), "h2: {h2}");
    assert_eq!(b2, "ok", "b2: {b2:?}");
    thread::sleep(Duration::from_millis(300));
    let seen = backend.seen();
    assert_eq!(seen.len(), 2, "backend saw {seen:?}");
    for (i, req) in seen.iter().enumerate() {
        let conn = req.iter().find(|l| l.starts_with("connection:"));
        assert!(conn.is_none() || !conn.unwrap().contains("close"), "request {i}: {req:?}");
    }
    let _ = proxy.output();
}

/// P1b: `listen` with `option http-pretend-keepalive` is accepted silently.
#[test]
fn p1b_listen_option_accepted_silently() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\nlisten l\n    bind {fe}\n    option http-pretend-keepalive\n    default_backend b\nbackend b\n    server s {be}\n"
    );
    let (code, stderr) = check_only(&cfg);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains("http-pretend-keepalive"), "stderr: {stderr}");
}

/// P9: `defaults` with `option http-pretend-keepalive`, backend with
/// `no option http-pretend-keepalive` (defaults-level `no option`): accepted, no warning.
#[test]
fn p9_defaults_no_option_accepted_silently() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n    option http-pretend-keepalive\nfrontend f\n    bind {fe}\n    default_backend b\nbackend b\n    no option http-pretend-keepalive\n    server s {be}\n"
    );
    let (code, stderr) = check_only(&cfg);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains("http-pretend-keepalive"), "stderr: {stderr}");
}

/// P10: `listen` with `no option http-pretend-keepalive` (defaults-level `option`, listen-level
/// `no option`): accepted, no warning.
#[test]
fn p10_listen_no_option_accepted_silently() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n    option http-pretend-keepalive\nlisten l\n    bind {fe}\n    no option http-pretend-keepalive\n    default_backend b\nbackend b\n    server s {be}\n"
    );
    let (code, stderr) = check_only(&cfg);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains("http-pretend-keepalive"), "stderr: {stderr}");
}

/// P11: `defaults` with `option http-pretend-keepalive` followed by
/// `no option http-pretend-keepalive` (defaults-level `no option`): accepted, no warning.
#[test]
fn p11_defaults_option_then_no_option_accepted_silently() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n    option http-pretend-keepalive\n    no option http-pretend-keepalive\nfrontend f\n    bind {fe}\n    default_backend b\nbackend b\n    server s {be}\n"
    );
    let (code, stderr) = check_only(&cfg);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains("http-pretend-keepalive"), "stderr: {stderr}");
}
