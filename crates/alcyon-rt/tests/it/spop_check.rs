// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `option spop-check` live behaviour — C0377, measured on HAProxy
//! 3.6-dev1-c28e778eb (backend `b`, server `s1 ... check inter 500ms`,
//! `timeout check 1s`, `option log-health-checks`):
//!
//! ```text
//! S3 spop-check vs an SPOP agent:  succeeded, reason: Layer7 check passed, code: 0, info: "SPOA server is ok"
//! S4 spop-check vs a plain HTTP server: failed, reason: Layer7 invalid response, info: "invalid frame received"
//! S5 plain check vs the HTTP server:    succeeded, reason: Layer4 check passed
//! S6 spop-check vs an agent that never answers (`timeout check 300ms`):
//!    Server b/h is DOWN, reason: Layer7 timeout, check duration: 300ms
//! ```
//!
//! The AGENT-HELLO responder is in-process (no Python dependency): it reads
//! the HAPROXY-HELLO frame and answers with a valid AGENT-HELLO, mirroring
//! `~/reference/haproxy/reg-tests/spoe/spoa_mock.py`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: `T281_ORACLE` names an HAProxy binary, else Alcyon.
fn bin() -> std::path::PathBuf {
    std::env::var_os("T281_ORACLE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into())
}

/// SPOP varint, mirroring `encode_varint()` in `include/haproxy/intops.h`.
fn enc_varint(mut v: u64) -> Vec<u8> {
    if v < 240 {
        return vec![u8::try_from(v).expect("fits")];
    }
    let mut out = vec![0xF0 | u8::try_from(v & 0x0F).expect("fits")];
    v = (v - 240) >> 4;
    while v >= 128 {
        out.push(0x80 | u8::try_from(v & 0x7F).expect("fits"));
        v = (v - 128) >> 7;
    }
    out.push(u8::try_from(v).expect("fits"));
    out
}

fn enc_str(s: &str) -> Vec<u8> {
    let mut out = enc_varint(s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out
}

fn send_frame(stream: &mut TcpStream, payload: &[u8]) {
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(payload);
    let _ = stream.write_all(&frame);
}

/// Reads one SPOP frame's body, or `None` on EOF.
fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).ok()?;
    let len = u32::from_be_bytes(hdr) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).ok()?;
    Some(body)
}

/// Answers a HAPROXY-HELLO with a valid AGENT-HELLO (version 2.0,
/// max-frame-size 16380, empty capabilities), as `spoa_mock.py` does.
fn spop_agent(mut stream: TcpStream) {
    let Some(body) = read_frame(&mut stream) else { return };
    if body.first() != Some(&1) {
        return;
    }
    let mut payload = vec![101u8];
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(&enc_varint(0));
    payload.extend_from_slice(&enc_varint(0));
    payload.extend_from_slice(&enc_str("version"));
    payload.push(8); // T_STR
    payload.extend_from_slice(&enc_str("2.0"));
    payload.extend_from_slice(&enc_str("max-frame-size"));
    payload.push(3); // T_UINT32
    payload.extend_from_slice(&enc_varint(16380));
    payload.extend_from_slice(&enc_str("capabilities"));
    payload.push(8); // T_STR
    payload.extend_from_slice(&enc_str(""));
    send_frame(&mut stream, &payload);
}

/// A plain HTTP server: answers anything with an HTTP response, no SPOP frame.
fn http_server(mut stream: TcpStream) {
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
}

/// Reads the HAPROXY-HELLO and never answers.
fn silent_agent(mut stream: TcpStream) {
    let _ = read_frame(&mut stream);
    thread::sleep(Duration::from_secs(3));
}

/// A fake server: `handler` runs per connection.
fn fake(handler: fn(TcpStream)) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { break };
            thread::spawn(move || handler(s));
        }
    });
    addr
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// Starts the binary on one backend with `check_lines` and a `server` line,
/// logging checks to a UDP socket; returns the first health-check log line.
fn check_line(check_lines: &str, server_line: &str) -> String {
    let dir = tempfile::TempDir::new().expect("tmp");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode tcp\n  log 127.0.0.1:{} local0\n  option log-health-checks\n  timeout connect 1s\n  \
         timeout client 2s\n  timeout server 2s\n  timeout check 1s\nfrontend f\n  bind {front}\n  default_backend b\n\
         backend b\n{check_lines}\n  server s {server_line} check inter 200ms fall 1 rise 1\n",
        syslog.local_addr().unwrap().port()
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn binary");
    let _proc = Proc(child);
    assert!(common::wait_listening(front), "binary never listened");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if line.contains("Health check for server b/s") {
                return line;
            }
        }
    }
    panic!("no health-check log line within 5s for:\n{cfg}");
}

fn assert_line(line: &str, expected: &[&str]) {
    for e in expected {
        assert!(line.contains(e), "expected `{e}` in:\n{line}");
    }
}

#[test]
fn spop_check_passes_on_a_valid_agent_hello() {
    let line = check_line("  option spop-check", &fake(spop_agent).to_string());
    assert_line(
        &line,
        &["succeeded, reason: Layer7 check passed", "info: \"SPOA server is ok\""],
    );
}

#[test]
fn spop_check_fails_on_a_plain_http_answer() {
    let line = check_line("  option spop-check", &fake(http_server).to_string());
    assert_line(
        &line,
        &[
            "failed, reason: Layer7 invalid response",
            "info: \"invalid frame received\"",
        ],
    );
}

#[test]
fn plain_check_passes_on_the_same_http_server() {
    let line = check_line("", &fake(http_server).to_string());
    assert_line(&line, &["succeeded, reason: Layer4 check passed"]);
}

#[test]
fn spop_check_times_out_on_an_agent_that_never_answers() {
    let line = check_line("  option spop-check", &fake(silent_agent).to_string());
    assert_line(&line, &["failed, reason: Layer7 timeout"]);
}
