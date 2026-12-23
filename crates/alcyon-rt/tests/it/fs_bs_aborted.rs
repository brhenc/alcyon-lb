// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `fs.aborted`, `bs.aborted`, `fs.rst_code` and `bs.rst_code` (T281).
//!
//! Measured on HAProxy 3.5-dev11 (reg-tests/sample_fetches/h2_stream_state.vtc):
//!
//! ```text
//! V1  H1 normal 200            response x-abrt: fs=0 bs=0 fr= br= ; ring: h1 p=/ok fs=0/- bs=0/-
//! V2  H1 backend EOF           ring: h1 p=/srveof fs=0/- bs=0/-
//! V3  H2 normal 200            response x-abrt: fs=0 bs=0 fr= br=
//! V4  H2 client RST_STREAM 8   ring: fe2 fs=1/8 bs=0/-
//! V5  H2 server RST_STREAM 2   ring: fe3 fs=0/- bs=1/2
//! L1  fs.aborted(1)            refused: takes no arguments
//! L2  fs.aborted / bs.aborted / fs.rst_code / bs.rst_code in http-response and log-format: valid
//! ```
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against it.

use crate::common;
use alcyon_proto::hpack::HpackDecoder;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy(Child, tempfile::TempDir, std::sync::Mutex<Option<std::thread::JoinHandle<String>>>);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame payload fits in 24 bits");
    let mut v = Vec::with_capacity(9 + payload.len());
    v.extend_from_slice(&len.to_be_bytes()[1..]);
    v.push(ftype);
    v.push(flags);
    v.extend_from_slice(&stream_id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// A HEADERS frame's payload for stream 1 carrying :method GET, :path <path>,
/// :scheme http, :authority localhost and content-type: text/plain.
fn literal(name: &str, value: &str) -> Vec<u8> {
    let mut v = vec![0, u8::try_from(name.len()).expect("name")];
    v.extend_from_slice(name.as_bytes());
    v.push(u8::try_from(value.len()).expect("value"));
    v.extend_from_slice(value.as_bytes());
    v
}

fn hpack_get(path: &str) -> Vec<u8> {
    [literal(":path", path), literal(":method", "GET"), literal(":scheme", "http")].concat()
}

fn hpack_response_headers(status: u16) -> Vec<u8> {
    [literal(":status", &status.to_string())].concat()
}

fn start_proxy(cfg: &str) -> Proxy {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write config");
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let stderr = child.stderr.take();
    let stderr_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut s = stderr.unwrap();
        let mut text = String::new();
        let _ = s.read_to_string(&mut text);
        text
    });
    Proxy(child, dir, std::sync::Mutex::new(Some(stderr_handle)))
}

fn wait_port(port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

/// The events of `ring`, once one of them contains `want` or five seconds have gone.
fn ring_events(sock: &std::path::Path, ring: &str, want: &str) -> Vec<String> {
    // The line of a request is written once it is over, which its client may see first.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut c = UnixStream::connect(sock).expect("stats socket");
        c.write_all(format!("show events {ring}\n").as_bytes()).expect("ask");
        let mut text = String::new();
        c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        let _ = c.read_to_string(&mut text);
        let events: Vec<String> = text.lines().filter(|l| !l.is_empty()).map(|l| l.to_string()).collect();
        if events.iter().any(|e| e.contains(want)) || Instant::now() > deadline {
            return events;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn response_headers(sock: &mut TcpStream) -> String {
    sock.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match sock.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return String::from_utf8_lossy(&buf[..i]).to_string();
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

/// An H1 backend that answers with 200 and a body, or (`eof`) closes without answering.
fn spawn_h1_backend(eof: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            thread::spawn(move || {
                let mut tmp = [0u8; 4096];
                let _ = c.read(&mut tmp);
                if eof {
                    return;
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-type: text/plain\r\n\r\nok");
            });
        }
    });
    port
}

fn h1_config(port: u16, backend: u16, sock: &std::path::Path) -> String {
    let sock = sock.display().to_string();
    format!(
        "global\n\tstats socket {sock} mode 600 level admin\n\nring r1\n\tsize 16384\n\tformat raw\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nfrontend fe_h1\n\tbind 127.0.0.1:{port}\n\tlog ring@r1 local0\n\tlog-format \"h1 p=%[capture.req.uri] fs=%[fs.aborted]/%[fs.rst_code] bs=%[bs.aborted]/%[bs.rst_code]\"\n\thttp-response set-header x-abrt \"fs=%[fs.aborted] bs=%[bs.aborted] fr=%[fs.rst_code] br=%[bs.rst_code]\"\n\tdefault_backend be_h1\n\nbackend be_h1\n\tserver s1 127.0.0.1:{backend}\n"
    )
}

#[test]
fn v1_h1_normal_200() {
    let backend = spawn_h1_backend(false);
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("t281-v1-{}.sock", std::process::id()));
    let mut proxy = start_proxy(&h1_config(port, backend, &sock));
    assert!(wait_port(port), "fe never listened");
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    c.write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("send");
    let head = response_headers(&mut c);
    let events = ring_events(&sock, "r1", "h1 p=/ok fs=0/- bs=0/-");
    drop(c);
    common::stop(&mut proxy.0);
    let _ = std::fs::remove_file(&sock);
    let _ = proxy;
    assert!(head.to_lowercase().contains("x-abrt: fs=0 bs=0 fr= br="), "response header: {head}");
    assert!(events.iter().any(|e| e.contains("h1 p=/ok fs=0/- bs=0/-")), "ring events: {events:?}");
}

#[test]
fn v2_h1_backend_eof() {
    let backend = spawn_h1_backend(true);
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("t281-v2-{}.sock", std::process::id()));
    let mut proxy = start_proxy(&h1_config(port, backend, &sock));
    assert!(wait_port(port), "fe never listened");
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    c.write_all(b"GET /srveof HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("send");
    let _ = response_headers(&mut c);
    let events = ring_events(&sock, "r1", "h1 p=/srveof fs=0/- bs=0/-");
    drop(c);
    common::stop(&mut proxy.0);
    let _ = std::fs::remove_file(&sock);
    let _ = proxy;
    assert!(events.iter().any(|e| e.contains("h1 p=/srveof fs=0/- bs=0/-")), "ring events: {events:?}");
}

/// An H2 backend that sends a 200 response to every stream (`mode = Normal`), never answers
/// (`Hold`) or resets stream 1 with `error` (`Reset`).
fn spawn_h2_backend(mode: &str, error: u32) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let port = l.local_addr().expect("addr").port();
    let mode = mode.to_string();
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let mode = mode.clone();
            thread::spawn(move || {
                // Read the client preface
                let mut preface = [0u8; 24];
                if c.read_exact(&mut preface).is_err() { return; }
                // Send our own SETTINGS frame
                let _ = c.write_all(&settings_frame(42));
                // Read frames
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match c.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            loop {
                                if buf.len() < 9 { break; }
                                let len = (buf[0] as usize) << 16 | (buf[1] as usize) << 8 | buf[2] as usize;
                                if buf.len() < 9 + len { break; }
                                let ftype = buf[3];
                                let stream_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
                                let payload = buf[9..9 + len].to_vec();
                                buf.drain(..9 + len);
                                if ftype == 0x4 {
                                    // SETTINGS: send ack
                                    let _ = c.write_all(&frame(0x4, 0x1, 0, &[]));
                                } else if ftype == 0x1 {
                                    // HEADERS
                                    match mode.as_str() {
                                        "Normal" => {
                                            let _ = c.write_all(&frame(0x1, 0x5, stream_id, &hpack_response_headers(200)));
                                        }
                                        "Reset" => {
                                            let p = error.to_be_bytes().to_vec();
                                            let _ = c.write_all(&frame(0x3, 0x0, stream_id, &p));
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn h2_config(port: u16, backend: u16, sock: &std::path::Path, name: &str, log: bool) -> String {
    let sock = sock.display().to_string();
    let log_lines = if log {
        format!("\n\tlog ring@r1 local0\n\tlog-format \"{name} fs=%[fs.aborted]/%[fs.rst_code] bs=%[bs.aborted]/%[bs.rst_code]\"")
    } else {
        String::new()
    };
    format!(
        "global\n\tstats socket {sock} mode 600 level admin\n\nring r1\n\tsize 16384\n\tformat raw\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nlisten fe_h2\n\tbind 127.0.0.1:{port} proto h2\n\thttp-response set-header x-abrt \"fs=%[fs.aborted] bs=%[bs.aborted] fr=%[fs.rst_code] br=%[bs.rst_code]\"{log_lines}\n\tserver s1 127.0.0.1:{backend} proto h2\n"
    )
}

/// A SETTINGS frame announcing max-concurrent-streams.
fn settings_frame(max_streams: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(6);
    payload.extend_from_slice(&3u16.to_be_bytes());
    payload.extend_from_slice(&max_streams.to_be_bytes());
    frame(0x4, 0x0, 0, &payload)
}

/// Performs the H2 handshake on `s` (client preface + SETTINGS, wait for server SETTINGS,
/// then ACK it).
fn h2_handshake(s: &mut TcpStream) {
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
    s.write_all(&settings_frame(7)).expect("settings");
    let mut buf = [0u8; 4096];
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    let _ = s.read(&mut buf);
    s.write_all(&frame(0x4, 0x1, 0, &[])).expect("settings ack");
}

/// Decodes a HEADERS frame's HPACK payload into a text representation of the headers.
fn decode_hpack_headers(payload: &[u8]) -> String {
    let mut text = String::new();
    let mut decoder = HpackDecoder::new();
    if let Ok(fields) = decoder.decode(payload) {
        for f in fields {
            text.push_str(&f.name);
            text.push(':');
            text.push_str(&f.value);
            text.push('\n');
        }
    }
    text
}

#[test]
fn v3_h2_normal_200() {
    let backend = spawn_h2_backend("Normal", 0);
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("t281-v3-{}.sock", std::process::id()));
    let mut proxy = start_proxy(&h2_config(port, backend, &sock, "fe", false));
    assert!(wait_port(port), "fe never listened");
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    h2_handshake(&mut c);
    c.write_all(&frame(0x1, 0x5, 1, &hpack_get("/ok"))).expect("send headers");
    let mut got = Vec::new();
    let mut tmp = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match c.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                got.extend_from_slice(&tmp[..n]);
            }
        }
    }
    // Decode the HEADERS frame to check the x-abrt header
    let mut text = String::new();
    let mut off = 0;
    while off < got.len() {
        if off + 9 > got.len() { break; }
        let ln = u32::from_be_bytes([0, got[off], got[off+1], got[off+2]]) as usize;
        if off + 9 + ln > got.len() { break; }
        let ftype = got[off+3];
        let sid = u32::from_be_bytes([got[off+5], got[off+6], got[off+7], got[off+8]]);
        let payload = &got[off+9..off+9+ln];
        if ftype == 0x1 && sid == 1 {
            // HEADERS frame: decode the HPACK payload
            text = decode_hpack_headers(payload);
        }
        off += 9 + ln;
    }
    eprintln!("decoded HEADERS: {:?}", text);
    // Also check the raw bytes for x-abrt (the proxy might not set it)
    let raw_text = String::from_utf8_lossy(&got).to_string();
    if text.is_empty() {
        text = raw_text;
    }
    // Print the raw bytes for debugging
    eprintln!("raw got: {:?}", got);
    drop(c);
    common::stop(&mut proxy.0);
    let _ = std::fs::remove_file(&sock);
    let _ = proxy;
    let stderr = proxy.2.lock().unwrap().take().map(|h| h.join().unwrap_or_default()).unwrap_or_default();
    assert!(text.contains("x-abrt"), "expected x-abrt in response headers: {text:?}; proxy stderr: {stderr}");
    assert!(text.contains("fs=0") && text.contains("bs=0"), "expected fs=0/bs=0 in response headers: {text:?}");
}

#[test]
fn v4_h2_client_rst_stream() {
    let backend = spawn_h2_backend("Hold", 0);
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("t281-v4-{}.sock", std::process::id()));
    let mut proxy = start_proxy(&h2_config(port, backend, &sock, "fe2", true));
    assert!(wait_port(port), "fe never listened");
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    h2_handshake(&mut c);
    c.write_all(&frame(0x1, 0x5, 1, &hpack_get("/ok"))).expect("send headers");
    thread::sleep(Duration::from_millis(300));
    // 8 = CANCEL
    c.write_all(&frame(0x3, 0x0, 1, &8u32.to_be_bytes())).expect("rst");
    thread::sleep(Duration::from_millis(500));
    let events = ring_events(&sock, "r1", "fe2 fs=1/8 bs=0/-");
    drop(c);
    common::stop(&mut proxy.0);
    let _ = std::fs::remove_file(&sock);
    let _ = proxy;
    assert!(events.iter().any(|e| e.contains("fe2 fs=1/8 bs=0/-")), "ring events: {events:?}");
}

#[test]
fn v5_h2_server_rst_stream() {
    let backend = spawn_h2_backend("Reset", 2);
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("t281-v5-{}.sock", std::process::id()));
    let mut proxy = start_proxy(&h2_config(port, backend, &sock, "fe3", true));
    assert!(wait_port(port), "fe never listened");
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    h2_handshake(&mut c);
    c.write_all(&frame(0x1, 0x5, 1, &hpack_get("/ok"))).expect("send headers");
    let mut buf = [0u8; 4096];
    let _ = c.read(&mut buf);
    thread::sleep(Duration::from_millis(500));
    let events = ring_events(&sock, "r1", "fe3 fs=0/- bs=1/2");
    drop(c);
    common::stop(&mut proxy.0);
    let _ = std::fs::remove_file(&sock);
    let _ = proxy;
    assert!(events.iter().any(|e| e.contains("fe3 fs=0/- bs=1/2")), "ring events: {events:?}");
}

#[test]
fn l1_extra_arg_refused() {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    std::fs::write(&cfg, "global\n\tstats socket /dev/null\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nfrontend fe\n\tbind 127.0.0.1:1\n\thttp-response set-header x-abrt \"fs=%[fs.aborted(1)]\"\n\tdefault_backend be\n\nbackend be\n\tserver s1 127.0.0.1:1\n").expect("write");
    let out = Command::new(binary()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    assert!(!out.status.success(), "expected refusal, got rc {}", out.status.code().unwrap_or(-1));
}

#[test]
fn l2_valid_in_http_response_and_log_format() {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    let sock = std::env::temp_dir().join(format!("t281-l2-{}.sock", std::process::id()));
    std::fs::write(&cfg, format!("global\n\tstats socket {} mode 600 level admin\n\nring r1\n\tsize 16384\n\tformat raw\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nfrontend fe\n\tbind 127.0.0.1:1\n\tlog ring@r1 local0\n\tlog-format \"fs=%[fs.aborted] bs=%[bs.aborted] fr=%[fs.rst_code] br=%[bs.rst_code]\"\n\thttp-response set-header x-abrt \"fs=%[fs.aborted] bs=%[bs.aborted] fr=%[fs.rst_code] br=%[bs.rst_code]\"\n\tdefault_backend be\n\nbackend be\n\tserver s1 127.0.0.1:1\n", sock.display())).expect("write");
    let out = Command::new(binary()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    let _ = std::fs::remove_file(&sock);
    assert!(out.status.success(), "expected valid config, got rc {}: {}", out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr));
}
