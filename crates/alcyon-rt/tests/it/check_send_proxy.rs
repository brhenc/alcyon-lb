// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `check-send-proxy` / `no-check-send-proxy` on `server` and `default-server`: the health
//! check prepends a PROXY protocol v1 header (`PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>\r\n`)
//! before any check payload, even when the server's traffic does not use `send-proxy`;
//! `no-check-send-proxy` clears an inherited `default-server` setting. Measured on `HAProxy`
//! 3.5-dev11 (2026-11-26):
//!
//! ```text
//! server ... check-send-proxy                 UP L4OK   PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>\r\n
//! option httpchk + check-send-proxy           UP L7OK   PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>\r\nGET /health HTTP/1.0\r\n\r\n
//! default-server check-send-proxy             UP L4OK   PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>\r\n
//! default-server check-send-proxy + server no-check-send-proxy   UP L4OK   (no header)
//! server ... check-send-proxy check-send-proxy (no check)        valid (exit 0)
//! ```
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Alcyon(std::process::Child);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A listener that records the first bytes of every connection and replies `200 OK` to HTTP
/// requests. Returns the shared `seen` buffer.
fn spawn_capture_server(port: u16) -> Arc<Mutex<Vec<String>>> {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let rec = Arc::clone(&seen);
    thread::spawn(move || {
        for c in listener.incoming() {
            let Ok(mut c) = c else { continue };
            let rec = Arc::clone(&rec);
            thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_millis(300)));
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if data.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !data.is_empty() {
                    rec.lock().unwrap().push(String::from_utf8_lossy(&data).into_owned());
                }
                if data.windows(4).any(|w| w == b"\r\n\r\n") {
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            });
        }
    });
    seen
}

/// Whether the first line of `data` is a PROXY v1 header for `port`
/// (`PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>\r\n`). The source port is a wildcard because
/// `HAProxy` uses the real source port and Alcyon uses `0`.
fn has_proxy_v1_header(port: u16, data: &str) -> bool {
    let line = data.split('\r').next().unwrap_or("");
    let rest = match line.strip_prefix("PROXY TCP4 127.0.0.1 127.0.0.1 ") {
        Some(r) => r,
        None => return false,
    };
    let mut parts = rest.split(' ');
    let sport = parts.next().unwrap_or("");
    let dport = parts.next().unwrap_or("");
    parts.next().is_none()
        && !sport.is_empty()
        && sport.chars().all(|c| c.is_ascii_digit())
        && dport == port.to_string()
}

/// `(status, check_status)` of server `s1` once its first check has finished, plus the
/// packets the capture listener recorded.
fn verdict(backend_lines: &str, port: u16) -> (String, String, Vec<String>) {
    let seen = spawn_capture_server(port);
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let front = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  \
         timeout server 1s\n  timeout check 1s\nbackend b\n{}\n",
        sock.display(),
        backend_lines
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut child = child;
    let start = Instant::now();
    while !sock.exists() {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("proxy exited early with {status}: {err}");
        }
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never appeared");
        thread::sleep(Duration::from_millis(20));
    }
    while UnixStream::connect(&sock).is_err() {
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never accepted");
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(900));
    let mut s = UnixStream::connect(&sock).expect("connect stats");
    s.write_all(b"show stat\n").expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    drop(s);
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let row: Vec<&str> = lines
        .find(|l| l.split(',').nth(1) == Some("s1"))
        .expect("server row")
        .split(',')
        .collect();
    let col = |n: &str| row[header.iter().position(|h| *h == n).expect(n)].to_string();
    let status = col("status");
    let check_status = col("check_status");
    let packets = seen.lock().unwrap().clone();
    // Wrap the child so it is stopped (soft-stop) when this function returns.
    let _alcyon = Alcyon(child);
    (status, check_status, packets)
}

#[test]
fn server_check_send_proxy_sends_proxy_header_on_plain_check() {
    let port = common::reserve_port();
    let (status, check_status, packets) =
        verdict(&format!("  server s1 127.0.0.1:{port} check inter 150 rise 1 fall 1 check-send-proxy"), port);
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert_eq!(check_status.as_str(), "L4OK", "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| has_proxy_v1_header(port, p)),
        "expected a PROXY v1 header on the check connection, got {packets:?}"
    );
}

#[test]
fn server_check_send_proxy_sends_proxy_header_before_httpchk() {
    let port = common::reserve_port();
    let (status, check_status, packets) =
        verdict(&format!("  option httpchk GET /health\n  server s1 127.0.0.1:{port} check inter 150 rise 1 fall 1 check-send-proxy"), port);
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert_eq!(check_status.as_str(), "L7OK", "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| has_proxy_v1_header(port, p) && p.contains("GET /health HTTP/1.0")),
        "expected PROXY v1 header before the httpchk request, got {packets:?}"
    );
}

#[test]
fn default_server_check_send_proxy_is_inherited() {
    let port = common::reserve_port();
    let (status, check_status, packets) =
        verdict(&format!("  default-server check-send-proxy\n  server s1 127.0.0.1:{port} check inter 150 rise 1 fall 1"), port);
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert_eq!(check_status.as_str(), "L4OK", "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| has_proxy_v1_header(port, p)),
        "expected a PROXY v1 header on the check connection, got {packets:?}"
    );
}

#[test]
fn server_no_check_send_proxy_clears_default_server() {
    let port = common::reserve_port();
    let (status, check_status, packets) =
        verdict(&format!("  default-server check-send-proxy\n  server s1 127.0.0.1:{port} no-check-send-proxy check inter 150 rise 1 fall 1"), port);
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert_eq!(check_status.as_str(), "L4OK", "check_status: {check_status}");
    assert!(
        !packets.iter().any(|p| has_proxy_v1_header(port, p)),
        "expected no PROXY v1 header on the check connection, got {packets:?}"
    );
}

#[test]
fn check_send_proxy_without_check_is_accepted() {
    let port = common::reserve_port();
    let (status, check_status, packets) =
        verdict(&format!("  server s1 127.0.0.1:{port} check-send-proxy check-send-proxy"), port);
    // No `check`: no checks run, the server is not in a checked state. The config must load
    // and the proxy must stay alive (it does not refuse the keyword).
    assert_eq!(status.as_str(), "no check", "status: {status}");
    assert_eq!(check_status.as_str(), "", "check_status: {check_status}");
    assert!(packets.is_empty(), "no checks should run, got {packets:?}");
}
