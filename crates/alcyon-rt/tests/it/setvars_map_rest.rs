// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `set-vars-from-map(<scope>,<file>[,<type>])` in `http-after-response` and in
//! `tcp-request connection`, observed through `log-format` on the syslog wire
//! (case C0390-SETVARSMAPREST, measured on HAProxy 3.6-dev1-c28e778eb and
//! 3.5-dev11): map `m.map` holds `a str1`; A1 logs `v=str1`, A2 logs `v=-`,
//! C1 logs `v=str1`, C2 logs `v=-`.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against HAProxy: it
//! passes them all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn echo_backend(port: u16) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = vec![0u8; 4096];
            let mut total = 0usize;
            loop {
                let n = match s.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    });
    addr
}

struct Proxy {
    child: std::process::Child,
    fe: SocketAddr,
    _dir: TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Spawns the proxy with `rule` (an empty string for the controls), a syslog
/// collector bound to an ephemeral port, and returns both. The collector is
/// drained once after startup so a `wait_listening` probe connection cannot
/// pollute the assertions.
fn start_collecting(mode: &str, option: &str, rule: &str, fmt: &str) -> (Proxy, UdpSocket) {
    let dir = TempDir::new().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "a str1\n").expect("write map");
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let _be = echo_backend(be.port());
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind syslog collector");
    let log_port = udp.local_addr().expect("syslog addr").port();
    let rule = rule.replace("{map}", &map.display().to_string());
    let text = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode {mode}\n  {option}\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  log 127.0.0.1:{log_port} local0\n  log-format \"{fmt}\"\n  {rule}\n  default_backend b\n\
         backend b\n  server s {be}\n",
        fe = fe,
        be = be,
    );
    let cfg = dir.path().join("cfg");
    std::fs::write(&cfg, &text).expect("write cfg");
    let child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let mut p = Proxy { child, fe, _dir: dir };
    assert!(common::wait_listening(p.fe), "proxy never listened (config:\n{text})");
    let _ = udp.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buf = [0u8; 4096];
    while udp.recv(&mut buf).is_ok() {}
    (p, udp)
}

/// Collects `v=` tokens from the syslog collector for up to `secs` seconds.
fn collect_v_lines(udp: &UdpSocket, secs: u64) -> Vec<String> {
    let _ = udp.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 4096];
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        match udp.recv(&mut buf) {
            Ok(n) => {
                let line = String::from_utf8_lossy(&buf[..n]).into_owned();
                if let Some(pos) = line.find("v=") {
                    out.push(line[pos..].split_whitespace().next().unwrap_or("").to_string());
                }
            }
            Err(_) => break,
        }
    }
    out
}

fn http_hit(p: &Proxy) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let mut got = Vec::new();
    c.read_to_end(&mut got).expect("read");
    assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200"), "expected 200: {:?}", String::from_utf8_lossy(&got));
}

#[test]
fn a1_http_after_response_sets_txn_var() {
    let (p, udp) = start_collecting("http", "option httplog", "http-after-response set-vars-from-map(txn,{map})", "v=%[var(txn.a)]");
    http_hit(&p);
    let lines = collect_v_lines(&udp, 4);
    assert!(lines.iter().any(|l| l == "v=str1"), "A1: expected a v=str1 log line, got {lines:?}");
}

#[test]
fn a2_http_after_response_control_no_action() {
    let (p, udp) = start_collecting("http", "option httplog", "", "v=%[var(txn.a)]");
    http_hit(&p);
    let lines = collect_v_lines(&udp, 4);
    assert!(!lines.is_empty(), "A2: expected at least one log line");
    assert!(lines.iter().all(|l| l == "v=-"), "A2: control must log only v=-, got {lines:?}");
}

#[test]
fn c1_tcp_request_connection_sets_sess_var() {
    let (p, udp) = start_collecting("tcp", "option tcplog", "tcp-request connection set-vars-from-map(sess,{map})", "v=%[var(sess.a)]");
    let c = TcpStream::connect(p.fe).expect("connect");
    thread::sleep(Duration::from_millis(300));
    drop(c);
    let lines = collect_v_lines(&udp, 4);
    assert!(lines.iter().any(|l| l == "v=str1"), "C1: expected a v=str1 log line, got {lines:?}");
}

#[test]
fn c2_tcp_request_connection_control_no_action() {
    let (p, udp) = start_collecting("tcp", "option tcplog", "", "v=%[var(sess.a)]");
    let c = TcpStream::connect(p.fe).expect("connect");
    thread::sleep(Duration::from_millis(300));
    drop(c);
    let lines = collect_v_lines(&udp, 4);
    assert!(!lines.is_empty(), "C2: expected at least one log line");
    assert!(lines.iter().all(|l| l == "v=-"), "C2: control must log only v=-, got {lines:?}");
}
