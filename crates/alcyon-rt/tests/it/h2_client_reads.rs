// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T708: the reads of an HTTP/2 client connection that bring no frame: nothing there yet, a TLS
//! record not whole yet, and a connection the client has reset. `ALCYON_IT_ORACLE=<haproxy>` runs the file on `HAProxy`
//! (3.6-dev1: the same).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
/// `GET http://a/` on stream 1, `END_STREAM | END_HEADERS`.
const GET: &[u8] = b"\0\0\x06\x01\x05\0\0\0\x01\x82\x86\x84\x41\x01a";

/// The proxy on a `proto h2` bind in front of a server that takes requests and never answers.
/// `tls` is a second bind, with TLS and ALPN `h2`.
fn start_with(silent: SocketAddr, tls: SocketAddr) -> (common::Alcyon, SocketAddr, UdpSocket, tempfile::TempDir) {
    let addr = common::reserve_addr();
    let logs = UdpSocket::bind("127.0.0.1:0").expect("logs");
    logs.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let dir = tempfile::TempDir::new().expect("dir");
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let pem = dir.path().join("a.pem");
    std::fs::write(&pem, format!("{}{}", c.cert.pem(), c.key_pair.serialize_pem())).expect("pem");
    let cfg = dir.path().join("c.cfg");
    let text = format!(
        "global\n  nbthread 1\n  log {log} format raw local0\ndefaults\n  mode http\n  log global\n\
         \x20 timeout connect 5s\n  timeout client 8s\n  timeout server 8s\n\
         \x20 log-format \"%HP %ST %ts\"\n\
         frontend f\n  bind {addr} proto h2\n  bind {tls} ssl crt {pem} alpn h2\n  http-request return status 200 if {{ path /now }}\n  default_backend b\n\
         backend b\n  server s {silent}\n",
        log = logs.local_addr().expect("log address"),
        pem = pem.display(),
    );
    std::fs::write(&cfg, text).expect("write");
    let bin = std::env::var("ALCYON_IT_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let child = common::Alcyon(child);
    assert!(common::wait_listening(addr), "never listened on {addr}");
    (child, addr, logs, dir)
}

fn start(silent: SocketAddr) -> (common::Alcyon, SocketAddr, UdpSocket, tempfile::TempDir) {
    start_with(silent, common::reserve_addr())
}

/// The log line of the request `path`; the readiness probe's line is passed over.
fn line_of(logs: &UdpSocket, path: &str) -> String {
    let mut buf = [0u8; 2048];
    loop {
        let n = logs.recv(&mut buf).expect("no log line");
        let l = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        if l.contains(path) {
            return l;
        }
    }
}

/// What the client sends fills the 16 kB read buffer to the last byte, so the proxy cannot tell
/// that the socket is empty: the read after it finds nothing, and the connection goes on.
#[test]
fn a_read_that_fills_the_buffer_is_followed_by_one_that_finds_nothing() {
    let silent = TcpListener::bind("127.0.0.1:0").expect("server");
    let (mut p, addr, logs, _cfg) = start(silent.local_addr().expect("addr"));
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.set_nodelay(true).expect("nodelay");
    // The preface, a frame of an unknown type (ignored) and a `PING`: 16384 bytes.
    let pad = 16384 - PREFACE.len() - 9 - 17;
    let mut first = PREFACE.to_vec();
    first.extend_from_slice(&[0, (pad >> 8) as u8, (pad & 255) as u8, 0xb0, 0, 0, 0, 0, 0]);
    first.resize(first.len() + pad, 0);
    for (send, data) in [(first, b"pingpong"), (Vec::new(), b"PINGPONG")] {
        c.write_all(&[&send[..], b"\0\0\x08\x06\0\0\0\0\0", data].concat()).expect("send");
        let (mut got, mut b) = (Vec::new(), [0u8; 1024]);
        while !got.windows(8).any(|w| w == data) {
            let n = c.read(&mut b).expect("the PING is answered");
            assert!(n > 0, "closed: {got:?}");
            got.extend_from_slice(&b[..n]);
        }
    }
    drop((c, logs));
    common::stop(&mut p);
}

/// A client that resets its connection while its request waits for the server.
#[test]
fn a_reset_connection_ends_its_request() {
    let silent = TcpListener::bind("127.0.0.1:0").expect("server");
    let (mut p, addr, logs, _cfg) = start(silent.local_addr().expect("addr"));
    let mut c = TcpStream::connect(addr).expect("connect");
    c.write_all(&[PREFACE, GET].concat()).expect("request");
    let (mut s, _) = silent.accept().expect("the request reaches the server");
    let mut b = [0u8; 1024];
    assert!(s.read(&mut b).expect("request") > 0);
    rustix::net::sockopt::set_socket_linger(&c, Some(Duration::ZERO)).expect("linger");
    drop(c);
    let l = line_of(&logs, "/ ");
    assert!(l.ends_with("/ 400 CH"), "{l}");
    drop(s);
    common::stop(&mut p);
}

/// TLS records that arrive in pieces: a read of the socket that completes no record brings no
/// frame, and the connection waits for the rest.
#[test]
fn a_tls_record_in_pieces_is_waited_for() {
    let silent = TcpListener::bind("127.0.0.1:0").expect("server");
    let tls = common::reserve_addr();
    let (mut p, _, logs, _cfg) = start_with(silent.local_addr().expect("addr"), tls);
    let relay = TcpListener::bind("127.0.0.1:0").expect("relay");
    let port = relay.local_addr().expect("addr").port();
    let cutter = std::thread::spawn(move || {
        let (mut client, _) = relay.accept().expect("curl connects");
        let mut proxy = TcpStream::connect(tls).expect("connect");
        proxy.set_nodelay(true).expect("nodelay");
        let (mut from, mut to) = (proxy.try_clone().expect("clone"), client.try_clone().expect("clone"));
        let back = std::thread::spawn(move || std::io::copy(&mut from, &mut to).map(|_| to.shutdown(std::net::Shutdown::Both)));
        let mut b = [0u8; 4096];
        while let Ok(n @ 1..) = client.read(&mut b) {
            for piece in b[..n].chunks(n.div_ceil(6).max(3)) {
                if proxy.write_all(piece).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(3));
            }
        }
        let _ = proxy.shutdown(std::net::Shutdown::Both);
        let _ = back.join();
    });
    let out = Command::new("curl")
        .args(["-sk", "--http2", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code} %{http_version}"])
        .arg(format!("https://127.0.0.1:{port}/now"))
        .output()
        .expect("curl");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "200 2", "{out:?}");
    cutter.join().expect("relay");
    drop(logs);
    common::stop(&mut p);
}
