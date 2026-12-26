// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `server ... redir /`: a self-path redirect must not emit a network-path reference
//! (`//host` or `/\host`) in `Location`, matching HAProxy's `http_perform_server_redirect`
//! + `http_redirect_protect_self_path` (`src/http_ana.c`).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run against HAProxy 3.6-dev1: every test passes
//! there too.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

struct ProxyProc {
    child: Child,
    _cfg: NamedTempFile,
}

impl Drop for ProxyProc {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn start_cfg(cfg: &str, listen_addrs: &[SocketAddr]) -> ProxyProc {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let proc = ProxyProc { child, _cfg: f };
    for &addr in listen_addrs {
        assert!(common::wait_listening(addr), "never listened on {addr} with:\n{cfg}");
    }
    proc
}

fn h1_location(fe: SocketAddr, method: &str, target: &str, host: &str) -> (String, String) {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c.write_all(format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .expect("send");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&got).into_owned();
    let status = text.lines().next().unwrap_or("").to_string();
    let loc = text
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| panic!("no Location header in response:\n{text}"));
    (status, loc)
}

fn h2_write_frame(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    s.write_all(&hdr).expect("write h2 hdr");
    s.write_all(payload).expect("write h2 payload");
}

fn h2_read_frame(s: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).expect("read h2 hdr");
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let sid = (((hdr[5] as u32) & 0x7f) << 24)
        | ((hdr[6] as u32) << 16)
        | ((hdr[7] as u32) << 8)
        | (hdr[8] as u32);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload).expect("read h2 payload");
    }
    (hdr[3], hdr[4], sid, payload)
}

fn hpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    assert!(name.len() < 127 && value.len() < 127);
    out.push(0x00); // literal without indexing, new name
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
}

fn h2_location(fe: SocketAddr, path: &str) -> (String, String) {
    let mut c = TcpStream::connect(fe).expect("connect h2");
    c.set_read_timeout(Some(Duration::from_secs(3))).ok();
    c.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
    h2_write_frame(&mut c, 0x4, 0x0, 0, &[]); // client SETTINGS
    let mut block = Vec::new();
    hpack_literal(&mut block, b":method", b"GET");
    hpack_literal(&mut block, b":scheme", b"http");
    hpack_literal(&mut block, b":authority", b"h1");
    hpack_literal(&mut block, b":path", path.as_bytes());
    // HEADERS (0x1), END_STREAM | END_HEADERS (0x5), stream 1
    h2_write_frame(&mut c, 0x1, 0x5, 1, &block);

    let mut dec = alcyon_proto::hpack::HpackDecoder::new();
    loop {
        let (ftype, flags, sid, payload) = h2_read_frame(&mut c);
        if ftype == 0x4 && (flags & 0x1) == 0 {
            h2_write_frame(&mut c, 0x4, 0x1, 0, &[]); // SETTINGS ACK
            continue;
        }
        if ftype == 0x1 && sid == 1 {
            let hdrs = dec.decode(&payload).expect("hpack decode");
            let status = hdrs
                .iter()
                .find(|f| f.name == ":status")
                .map(|f| f.value.clone())
                .unwrap_or_default();
            let loc = hdrs
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case("location"))
                .map(|f| f.value.clone())
                .unwrap_or_else(|| panic!("no location header in h2 response: {hdrs:?}"));
            return (status, loc);
        }
    }
}

#[test]
fn server_redir_slash_protects_self_path_h1_and_h2() {
    let fe_h1 = common::reserve_addr();
    let fe_cdn = common::reserve_addr();
    let fe_h2 = common::reserve_addr();
    let dummy = common::reserve_addr();
    let cfg = format!(
        "defaults\n\
         \tmode http\n\
         \ttimeout connect 5s\n\
         \ttimeout client 5s\n\
         \ttimeout server 5s\n\
         \n\
         frontend fe_h1\n\
         \tbind {fe_h1}\n\
         \tdefault_backend be_slash\n\
         \n\
         frontend fe_cdn\n\
         \tbind {fe_cdn}\n\
         \tdefault_backend be_cdn\n\
         \n\
         frontend fe_h2\n\
         \tbind {fe_h2} proto h2\n\
         \tdefault_backend be_slash\n\
         \n\
         backend be_slash\n\
         \tserver s1 {dummy} redir /\n\
         \n\
         backend be_cdn\n\
         \tserver s1 {dummy} redir //cdn.example\n"
    );
    let _p = start_cfg(&cfg, &[fe_h1, fe_cdn, fe_h2]);

    // H1: server redir / protects // and /\ (both origin-form and absolute-form, GET and HEAD)
    assert_eq!(h1_location(fe_h1, "GET", "//evil.example/x", "h1"), ("HTTP/1.1 302 Found".into(), "/.//evil.example/x".into()));
    assert_eq!(h1_location(fe_h1, "GET", "/\\evil.example/x", "h1"), ("HTTP/1.1 302 Found".into(), "/./\\evil.example/x".into()));
    assert_eq!(h1_location(fe_h1, "GET", "http://h1//evil.example/x", "h1"), ("HTTP/1.1 302 Found".into(), "/.//evil.example/x".into()));
    assert_eq!(h1_location(fe_h1, "GET", "http://h1/\\evil.example/x", "h1"), ("HTTP/1.1 302 Found".into(), "/./\\evil.example/x".into()));
    assert_eq!(h1_location(fe_h1, "HEAD", "//evil.example/x", "h1"), ("HTTP/1.1 302 Found".into(), "/.//evil.example/x".into()));
    assert_eq!(h1_location(fe_h1, "GET", "/ok/x?q=1", "h1"), ("HTTP/1.1 302 Found".into(), "/ok/x?q=1".into()));

    // H1: non-'/' redir prefix is untouched (no '/.' inserted)
    assert_eq!(h1_location(fe_cdn, "GET", "//x", "h1"), ("HTTP/1.1 302 Found".into(), "//cdn.example//x".into()));

    // H2: same server redir / protection over HTTP/2
    assert_eq!(h2_location(fe_h2, "//evil.example/x"), ("302".into(), "/.//evil.example/x".into()));
    assert_eq!(h2_location(fe_h2, "/\\evil.example/x"), ("302".into(), "/./\\evil.example/x".into()));
    assert_eq!(h2_location(fe_h2, "/ok"), ("302".into(), "/ok".into()));
}
