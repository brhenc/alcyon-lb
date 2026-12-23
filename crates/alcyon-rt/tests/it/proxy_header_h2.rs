// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A PROXY header and the HTTP/2 preface behind it: `accept-proxy` with and without `proto h2`,
//! the two in one segment and apart. Found through a flaky test (`e3_3_h2child`): the bytes come
//! in one read whenever the worker is late. Measured on `HAProxy` 3.6-dev1-c28e778eb: every
//! combination is served.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

/// v2, PROXY, TCP over IPv4, 198.51.100.9:55111 to 127.0.0.1:443.
const PP2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc6\x33\x64\x09\x7f\0\0\x01\xd7\x47\x01\xbb";

/// The preface, an empty SETTINGS and a `GET /` (HPACK static entries and `:authority: h`).
const H2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\0\0\x06\x01\x05\0\0\0\x01\x82\x86\x84\x41\x01h";

struct Proxy(std::process::Child, SocketAddr, #[allow(dead_code)] tempfile::TempDir);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(bind: &str, rules: &str) -> Proxy {
    let dir = tempfile::tempdir().expect("dir");
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 5s\n  timeout connect 1s\n  timeout server 5s\n\
         frontend f\n  bind {fe} {bind}\n{rules}  http-request return status 200 hdr x-src %[src]\n"
    );
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, &cfg).expect("cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proxy(child, fe, dir);
    assert!(common::wait_config(&cfg), "never listened");
    p
}

/// What comes back for `parts`, each written apart: the types and streams of the frames, up to
/// the response's HEADERS or the close.
fn frames(p: &Proxy, parts: &[&[u8]]) -> Vec<(u8, u8)> {
    let mut s = TcpStream::connect(p.1).expect("connect");
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(100));
        }
        s.write_all(part).expect("write");
    }
    let mut got = Vec::new();
    let mut head = [0u8; 9];
    while s.read_exact(&mut head).is_ok() {
        got.push((head[3], head[8]));
        let mut body = vec![0; usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2])];
        if head[3] == 1 || s.read_exact(&mut body).is_err() {
            break;
        }
    }
    got
}

fn served(bind: &str) {
    let p = start(bind, "");
    let one = [PP2, H2].concat();
    for (what, parts) in [("one segment", vec![one.as_slice()]), ("two segments", vec![PP2, H2])] {
        let got = frames(&p, &parts);
        assert!(got.contains(&(1, 1)), "bind {bind}, {what}: no HEADERS on stream 1 in {got:?}");
    }
}

#[test]
fn accept_proxy_detects_the_preface_behind_the_header() {
    served("accept-proxy");
}

#[test]
fn accept_proxy_with_proto_h2_reads_the_header_first() {
    served("accept-proxy proto h2");
}

/// The header is still required: a preface without one is refused, not taken for HTTP/2.
#[test]
fn a_preface_without_the_header_is_refused() {
    for bind in ["accept-proxy", "accept-proxy proto h2"] {
        let p = start(bind, "");
        assert_eq!(frames(&p, &[H2]), [], "bind {bind}");
    }
}

/// `tcp-request session` rules run before the request is served, in one segment too. `HAProxy`
/// sends nothing at all; Alcyon's mux may have its SETTINGS out before the rules run.
#[test]
fn a_session_rule_refuses_before_the_request_is_served() {
    let p = start("accept-proxy", "  tcp-request session reject if { src 198.51.100.9 }\n");
    let got = frames(&p, &[&[PP2, H2].concat()]);
    assert!(got.iter().all(|f| f.0 == 4), "only SETTINGS before the close: {got:?}");
}

/// A NetScaler Client IP header likewise (magic 0x77777777, 2004318071; 192.168.0.1:1234 to 10.0.0.2:81).
#[test]
fn a_netscaler_header_and_the_preface_in_one_segment() {
    let mut cip = b"\x77\x77\x77\x77\0\0\0\x2c\0\0\0\x28".to_vec();
    cip.extend_from_slice(b"\x45\0\0\x28\0\x01\0\0\x40\x06\0\0\xc0\xa8\0\x01\x0a\0\0\x02");
    cip.extend_from_slice(b"\x04\xd2\0\x51\0\0\0\0\0\0\0\0\x50\x02\x20\0\0\0\0\0");
    cip.extend_from_slice(H2);
    for bind in ["accept-netscaler-cip 2004318071", "accept-netscaler-cip 2004318071 proto h2"] {
        let got = frames(&start(bind, ""), &[&cip]);
        assert!(got.contains(&(1, 1)), "bind {bind}: no HEADERS on stream 1 in {got:?}");
    }
}
