// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `fs.debug_str` and `bs.debug_str` (T281-style).
//!
//! Measured on HAProxy 3.5-dev11:
//!
//! ```text
//! D1  http-request set-header X-D "%[fs.debug_str]"        rc=0
//! D2  http-request set-header X-D "%[fs.debug_str(1)]"      rc=0
//! D3  http-request set-header X-D "%[bs.debug_str]"         rc=1, "sample fetch <bs.debug_str> may not be reliably used here because it needs 'server-side connection' which is not available here."
//! R1  log-format "%[fs.debug_str]"                          non-empty log field
//! R2  http-response set-header X-D "%[bs.debug_str]"        non-empty header
//! R3  fs.debug_str(1) vs fs.debug_str(2)                    different outputs
//! ```
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against it.

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start_proxy(cfg: &str) -> Proxy {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write config");
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    // The config is read at startup only; keep the temp dir alive by leaking it.
    std::mem::forget(dir);
    Proxy(child)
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

fn spawn_h1_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            thread::spawn(move || {
                let mut tmp = [0u8; 4096];
                let _ = c.read(&mut tmp);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-type: text/plain\r\n\r\nok");
            });
        }
    });
    port
}

fn ring_events(sock: &std::path::Path, ring: &str) -> Vec<String> {
    let mut c = std::os::unix::net::UnixStream::connect(sock).expect("stats socket");
    c.write_all(format!("show events {ring}\n").as_bytes()).expect("ask");
    let mut text = String::new();
    c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    let _ = c.read_to_string(&mut text);
    text.lines().filter(|l| !l.is_empty()).map(|l| l.to_string()).collect()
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

fn http_get(port: u16) -> String {
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    c.write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("send");
    response_headers(&mut c)
}

fn load_config(body: &str) -> std::process::Output {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    std::fs::write(&cfg, body).expect("write");
    Command::new(binary()).arg("-c").arg("-f").arg(&cfg).output().expect("run")
}

fn base_cfg(port: u16, backend: u16, sock: &std::path::Path, extra: &str) -> String {
    let sock = sock.display().to_string();
    format!(
        "global\n\tstats socket {sock} mode 600 level admin\n\nring r1\n\tsize 16384\n\tformat raw\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nfrontend fe\n\tbind 127.0.0.1:{port}\n{extra}\n\tdefault_backend be\n\nbackend be\n\tserver s1 127.0.0.1:{backend}\n"
    )
}

#[test]
fn d1_fs_debug_str_loads() {
    let out = load_config("global\n\tstats socket /dev/null\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nfrontend fe\n\tbind 127.0.0.1:1\n\thttp-request set-header X-D \"%[fs.debug_str]\"\n\tdefault_backend be\n\nbackend be\n\tserver s1 127.0.0.1:1\n");
    assert!(out.status.success(), "expected valid config, got rc {}: {}", out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn d2_fs_debug_str_with_bitmap_loads() {
    let out = load_config("global\n\tstats socket /dev/null\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nfrontend fe\n\tbind 127.0.0.1:1\n\thttp-request set-header X-D \"%[fs.debug_str(1)]\"\n\tdefault_backend be\n\nbackend be\n\tserver s1 127.0.0.1:1\n");
    assert!(out.status.success(), "expected valid config, got rc {}: {}", out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn d3_bs_debug_str_refused_in_frontend() {
    let out = load_config("global\n\tstats socket /dev/null\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nfrontend fe\n\tbind 127.0.0.1:1\n\thttp-request set-header X-D \"%[bs.debug_str]\"\n\tdefault_backend be\n\nbackend be\n\tserver s1 127.0.0.1:1\n");
    assert!(!out.status.success(), "expected refusal, got rc {}", out.status.code().unwrap_or(-1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("sample fetch <bs.debug_str> may not be reliably used here because it needs 'server-side connection' which is not available here"),
        "expected the oracle's refusal text, got: {err}"
    );
}

#[test]
fn r1_fs_debug_str_log_format() {
    let backend = spawn_h1_backend();
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("fs-debug-r1-{}.sock", std::process::id()));
    let cfg = base_cfg(port, backend, &sock, "\tlog ring@r1 local0\n\tlog-format \"fs=%[fs.debug_str]\"");
    let mut proxy = start_proxy(&cfg);
    assert!(wait_port(port), "fe never listened");
    let _ = http_get(port);
    thread::sleep(Duration::from_millis(300));
    let events = ring_events(&sock, "r1");
    drop(proxy);
    let _ = std::fs::remove_file(&sock);
    let line = events.iter().find(|e| e.contains("fs=")).cloned().unwrap_or_default();
    assert!(line.contains("fs=") && line.split("fs=").nth(1).unwrap_or("").trim() != "", "expected a non-empty fs.debug_str log field, got: {events:?}");
}

#[test]
fn r2_bs_debug_str_header() {
    let backend = spawn_h1_backend();
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("fs-debug-r2-{}.sock", std::process::id()));
    let cfg = base_cfg(port, backend, &sock, "\thttp-response set-header x-d \"%[bs.debug_str]\"");
    let mut proxy = start_proxy(&cfg);
    assert!(wait_port(port), "fe never listened");
    let headers = http_get(port);
    drop(proxy);
    let _ = std::fs::remove_file(&sock);
    let value = headers.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("x-d:").map(str::trim).map(|s| s.to_string())).unwrap_or_default();
    assert!(!value.is_empty(), "expected a non-empty bs.debug_str header, got: {headers:?}");
}

#[test]
fn r3_bitmap_selects_bits() {
    let backend = spawn_h1_backend();
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("fs-debug-r3-{}.sock", std::process::id()));
    let cfg1 = base_cfg(port, backend, &sock, "\thttp-response set-header x-d \"%[fs.debug_str(1)]\"");
    let cfg2 = base_cfg(port, backend, &sock, "\thttp-response set-header x-d \"%[fs.debug_str(2)]\"");
    let mut proxy1 = start_proxy(&cfg1);
    assert!(wait_port(port), "fe never listened");
    let h1 = http_get(port);
    drop(proxy1);
    let mut proxy2 = start_proxy(&cfg2);
    assert!(wait_port(port), "fe never listened");
    let h2 = http_get(port);
    drop(proxy2);
    let _ = std::fs::remove_file(&sock);
    let v1 = h1.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("x-d:").map(str::trim).map(|s| s.to_string())).unwrap_or_default();
    let v2 = h2.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("x-d:").map(str::trim).map(|s| s.to_string())).unwrap_or_default();
    assert!(!v1.is_empty() && !v2.is_empty(), "expected non-empty outputs, got {v1:?} and {v2:?}");
    assert_ne!(v1, v2, "fs.debug_str(1) and fs.debug_str(2) must differ");
}

// ---- H2 coverage: the rst_code-present branches of `fs.debug_str` / `bs.debug_str`.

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

fn settings_frame(max_streams: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(6);
    payload.extend_from_slice(&3u16.to_be_bytes());
    payload.extend_from_slice(&max_streams.to_be_bytes());
    frame(0x4, 0x0, 0, &payload)
}

fn h2_handshake(s: &mut TcpStream) {
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
    s.write_all(&settings_frame(7)).expect("settings");
    let mut buf = [0u8; 4096];
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    let _ = s.read(&mut buf);
    s.write_all(&frame(0x4, 0x1, 0, &[])).expect("settings ack");
}

/// An H2 backend that sends a 200 response to every stream (`Normal`), never answers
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
                let mut preface = [0u8; 24];
                if c.read_exact(&mut preface).is_err() { return; }
                let _ = c.write_all(&settings_frame(42));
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
                                    let _ = c.write_all(&frame(0x4, 0x1, 0, &[]));
                                } else if ftype == 0x1 {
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

fn h2_config(port: u16, backend: u16, sock: &std::path::Path, name: &str) -> String {
    let sock = sock.display().to_string();
    format!(
        "global\n\tstats socket {sock} mode 600 level admin\n\nring r1\n\tsize 16384\n\tformat raw\n\ndefaults\n\tmode http\n\ttimeout connect 5s\n\ttimeout client 5s\n\ttimeout server 5s\n\nlisten fe_h2\n\tbind 127.0.0.1:{port} proto h2\n\tlog ring@r1 local0\n\tlog-format \"{name} fs=%[fs.aborted]/%[fs.rst_code] bs=%[bs.aborted]/%[bs.rst_code] fdbg=%[fs.debug_str] bdbg=%[bs.debug_str]\"\n\tserver s1 127.0.0.1:{backend} proto h2\n"
    )
}

#[test]
fn r4_h2_client_rst_stream_renders_rst_code() {
    let backend = spawn_h2_backend("Hold", 0);
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("fs-debug-r4-{}.sock", std::process::id()));
    let mut proxy = start_proxy(&h2_config(port, backend, &sock, "fe2"));
    assert!(wait_port(port), "fe never listened");
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    h2_handshake(&mut c);
    c.write_all(&frame(0x1, 0x5, 1, &hpack_get("/ok"))).expect("send headers");
    thread::sleep(Duration::from_millis(300));
    // 8 = CANCEL
    c.write_all(&frame(0x3, 0x0, 1, &8u32.to_be_bytes())).expect("rst");
    thread::sleep(Duration::from_millis(500));
    let events = ring_events(&sock, "r1");
    drop(c);
    common::stop(&mut proxy.0);
    let _ = std::fs::remove_file(&sock);
    let line = events.iter().find(|e| e.contains("fe2") && e.contains("fs=1/8")).cloned().unwrap_or_default();
    assert!(!line.is_empty(), "ring events: {events:?}");
    assert!(line.contains("fdbg="), "ring events: {events:?}");
    assert!(line.split("fdbg=").nth(1).map(|s| s.split(" bdbg=").next().unwrap_or("").trim()).unwrap_or("") != "", "expected non-empty fs.debug_str, got: {line:?}");
}

#[test]
fn r5_h2_server_rst_stream_renders_rst_code() {
    let backend = spawn_h2_backend("Reset", 2);
    let port = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("fs-debug-r5-{}.sock", std::process::id()));
    let mut proxy = start_proxy(&h2_config(port, backend, &sock, "fe3"));
    assert!(wait_port(port), "fe never listened");
    let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    h2_handshake(&mut c);
    c.write_all(&frame(0x1, 0x5, 1, &hpack_get("/ok"))).expect("send headers");
    let mut buf = [0u8; 4096];
    let _ = c.read(&mut buf);
    thread::sleep(Duration::from_millis(500));
    let events = ring_events(&sock, "r1");
    drop(c);
    common::stop(&mut proxy.0);
    let _ = std::fs::remove_file(&sock);
    let line = events.iter().find(|e| e.contains("fe3") && e.contains("bs=1/2")).cloned().unwrap_or_default();
    assert!(!line.is_empty(), "ring events: {events:?}");
    assert!(line.contains("bdbg="), "ring events: {events:?}");
    assert!(line.split("bdbg=").nth(1).map(|s| s.trim()).unwrap_or("") != "", "expected non-empty bs.debug_str, got: {line:?}");
}
