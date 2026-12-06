// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The global `h2-workaround-bogus-websocket-clients`: `HAProxy` then does not advertise
//! `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441) in its first `SETTINGS` frame, and refuses
//! an extended `CONNECT` from the client with a stream `PROTOCOL_ERROR` (measured on
//! 3.5-dev11; the keyword is a boolean option, so an argument is refused with `cannot handle
//! unexpected argument`).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they all pass.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

/// A frame: 3-byte length, type, flags, stream id, payload.
fn frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("short");
    let mut v = Vec::new();
    v.extend_from_slice(&len.to_be_bytes()[1..]);
    v.push(ftype);
    v.push(flags);
    v.extend_from_slice(&stream_id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// A literal header field, no index, no Huffman: `0x00`, name length, name, value length, value.
fn lit(name: &str, value: &str) -> Vec<u8> {
    let mut v = vec![0x00, u8::try_from(name.len()).expect("short")];
    v.extend_from_slice(name.as_bytes());
    v.push(u8::try_from(value.len()).expect("short"));
    v.extend_from_slice(value.as_bytes());
    v
}

/// The header block of an extended CONNECT (RFC 8441): `:method CONNECT`, `:protocol websocket`,
/// `:scheme http`, `:path /`, `:authority x`, `sec-websocket-version: 13` (the exact bytes a
/// client sends, measured against the oracle).
fn connect_headers() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"\x02\x07CONNECT");
    v.extend_from_slice(&lit(":protocol", "websocket"));
    v.extend_from_slice(b"\x86\x84\x41\x01x");
    v.extend_from_slice(&lit("sec-websocket-version", "13"));
    v
}

/// The client's connection preface and its empty SETTINGS frame.
fn preface() -> Vec<u8> {
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec()
}

/// The complete frames in `data` (type, stream id, payload).
fn frames(data: &[u8]) -> Vec<(u8, u32, &[u8])> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 9 <= data.len() {
        let len = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        let ftype = data[i + 3];
        let sid = u32::from_be_bytes([data[i + 5], data[i + 6], data[i + 7], data[i + 8]]);
        if i + 9 + len as usize > data.len() {
            break; // incomplete frame
        }
        out.push((ftype, sid, &data[i + 9..i + 9 + len as usize]));
        i += 9 + len as usize;
    }
    out
}

/// The `SETTINGS` pairs (id, value) of the server's first SETTINGS frame, if any.
fn server_settings(data: &[u8]) -> Option<Vec<(u16, u32)>> {
    let (_ftype, _sid, payload) = frames(data).into_iter().find(|(t, s, _)| *t == 4 && *s == 0)?;
    let mut out = Vec::new();
    let mut i = 0;
    while i + 6 <= payload.len() {
        let id = u16::from_be_bytes([payload[i], payload[i + 1]]);
        let value = u32::from_be_bytes([payload[i + 2], payload[i + 3], payload[i + 4], payload[i + 5]]);
        out.push((id, value));
        i += 6;
    }
    Some(out)
}

/// An HTTP/1.1 WebSocket server: reads the request head, records it in `seen`, answers 101
/// with `upgrade: websocket` / `connection: upgrade`, then holds the connection.
fn ws_backend(addr: SocketAddr, seen: Arc<Mutex<Vec<Vec<u8>>>>) -> SocketAddr {
    let l = TcpListener::bind(addr).expect("bind");
    let addr = l.local_addr().expect("addr");
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let p = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p;
                    }
                    match c.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let head = buf[..p].to_vec();
                let _ = seen.lock().unwrap().push(head.clone());
                let _ = c.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n");
                // Hold the connection until it is closed by the other side.
                loop {
                    match c.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = c.write_all(&tmp[..n]);
                        }
                    }
                }
            });
        }
    });
    addr
}

struct Proxy {
    child: std::process::Child,
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The proxy with `global_kw` (empty, or the keyword line) in the `global` section.
fn proxy(global_kw: &str, backend: SocketAddr, seen: Arc<Mutex<Vec<Vec<u8>>>>) -> Proxy {
    let fe = common::reserve_addr();
    let dir = tempfile::tempdir().expect("dir");
    let cfg = dir.path().join("alcyon.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  {global_kw}\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n  timeout tunnel 2s\nfrontend f\n  bind {fe} proto h2\n  default_backend b\nbackend b\n  server s {backend}\n"
        ),
    )
    .expect("cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let _ = child.stdout.take();
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, addr: fe, _dir: dir }
}

/// The client: sends the preface, an empty SETTINGS, then (when `connect`) the extended
/// CONNECT HEADERS; reads until `stop` holds or the connection ends.
fn client(fe: SocketAddr, connect: bool, stop: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(&preface()).expect("preface");
    c.write_all(&frame(4, 0, 0, b"")).expect("settings");
    if connect {
        c.write_all(&frame(1, 4, 1, &connect_headers())).expect("headers");
    }
    let mut got = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        if stop(&got) {
            break;
        }
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    c.shutdown(std::net::Shutdown::Both).ok();
    got
}

/// What the backend recorded, as one string.
fn seen_str(seen: &Arc<Mutex<Vec<Vec<u8>>>>) -> String {
    seen.lock().unwrap().iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect::<Vec<_>>().join("\n")
}

/// `S1`: with no keyword, the first SETTINGS frame advertises
/// `ENABLE_CONNECT_PROTOCOL=1` (id 8), `INITIAL_WINDOW_SIZE=16384`, `MAX_CONCURRENT_STREAMS=100`.
#[test]
fn s1_settings_announces_connect() {
    let be = common::reserve_addr();
    let seen = Arc::new(Mutex::new(Vec::new()));
    ws_backend(be, seen.clone());
    let p = proxy("", be, seen);
    let got = client(p.addr, false, |got| server_settings(got).is_some());
    let settings = server_settings(&got).expect("no SETTINGS frame");
    assert_eq!(settings, vec![(8, 1), (4, 16384), (3, 100)], "{:?}", settings);
}

/// `S2`: with the keyword, the first SETTINGS frame has no id 8.
#[test]
fn s2_keyword_hides_connect() {
    let be = common::reserve_addr();
    let seen = Arc::new(Mutex::new(Vec::new()));
    ws_backend(be, seen.clone());
    let p = proxy("h2-workaround-bogus-websocket-clients", be, seen);
    let got = client(p.addr, false, |got| server_settings(got).is_some());
    let settings = server_settings(&got).expect("no SETTINGS frame");
    assert_eq!(settings, vec![(4, 16384), (3, 100)], "{:?}", settings);
}

/// `X1`: with no keyword, an extended CONNECT reaches the server as `GET / HTTP/1.1` with
/// `upgrade: websocket`, `connection: upgrade` and a `sec-websocket-key`, and the client is
/// answered `:status 200` (the first byte of the HEADERS payload is `0x48`).
#[test]
fn x1_ext_connect_accepted() {
    let be = common::reserve_addr();
    let seen = Arc::new(Mutex::new(Vec::new()));
    ws_backend(be, seen.clone());
    let p = proxy("", be, seen.clone());
    let got = client(
        p.addr,
        true,
        |got| frames(got).iter().any(|(t, s, _)| *t == 1 && *s == 1),
    );
    let headers = frames(&got).into_iter().find(|(t, s, _)| *t == 1 && *s == 1).expect("no HEADERS frame");
    assert_eq!(headers.2.first().unwrap_or(&0), &0x48, "{:?}", headers.2);
    let seen = seen_str(&seen);
    assert!(seen.contains("GET / HTTP/1.1"), "{seen}");
    assert!(seen.contains("upgrade: websocket"), "{seen}");
    assert!(seen.contains("connection: upgrade"), "{seen}");
    assert!(seen.contains("sec-websocket-key"), "{seen}");
}

/// `X2`: with the keyword, an extended CONNECT is refused with `RST_STREAM` `PROTOCOL_ERROR`
/// (1) on stream 1, and nothing reaches the server.
#[test]
fn x2_ext_connect_refused() {
    let be = common::reserve_addr();
    let seen = Arc::new(Mutex::new(Vec::new()));
    ws_backend(be, seen.clone());
    let p = proxy("h2-workaround-bogus-websocket-clients", be, seen.clone());
    let got = client(
        p.addr,
        true,
        |got| frames(got).iter().any(|(t, s, p)| *t == 3 && *s == 1 && p.len() >= 4 && u32::from_be_bytes([p[0], p[1], p[2], p[3]]) == 1),
    );
    let rst = frames(&got)
        .into_iter()
        .find(|(t, s, p)| *t == 3 && *s == 1)
        .expect("no RST_STREAM frame");
    assert_eq!(u32::from_be_bytes([rst.2[0], rst.2[1], rst.2[2], rst.2[3]]), 1, "{:?}", rst.2);
    assert!(seen_str(&seen).is_empty(), "the server should not have been contacted");
}

/// `L1`: the keyword takes no argument; one is refused with `cannot handle unexpected argument`.
#[test]
fn l1_keyword_refuses_argument() {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut f = tempfile::NamedTempFile::new().expect("tmp");
    f.write_all(
        b"global\n  thread-groups 1\n  h2-workaround-bogus-websocket-clients x\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n  timeout tunnel 2s\nfrontend f\n  bind 127.0.0.1:1 proto h2\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
    )
    .expect("write");
    let out = Command::new(bin)
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("check");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains("'h2-workaround-bogus-websocket-clients' cannot handle unexpected argument 'x'."),
        "{text}"
    );
}
