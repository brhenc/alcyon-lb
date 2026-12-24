// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! What `http-response` rules read about both streams of a request: `fs.id`, `bs.id`,
//! `fs.aborted`, `bs.aborted` and the stream limits of the two connections, over HTTP/1 and
//! HTTP/2 (`smp_fetch_sid`, `smp_fetch_strm_aborted`, `smp_fetch_fc_streams_limit`; the
//! reg-test `sample_fetches/h2_stream_state.vtc`).
//!
//! One proxy, two `listen` sections: an HTTP/1 client asks `outer`, whose server is `inner`
//! over HTTP/2, whose server is an HTTP/1 one.
//!
//! Every value was measured on HAProxy 3.6-dev1; `T697_ORACLE=/path/to/haproxy` runs the
//! tests on it.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

struct Proxy(Child, NamedTempFile);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                while read_head(&mut c, &mut buf) {
                    if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Reads one head without a body; `false` when the connection ends first.
fn read_head(c: &mut TcpStream, buf: &mut Vec<u8>) -> bool {
    buf.clear();
    let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match c.read(&mut b) {
            Ok(1) => buf.push(b[0]),
            _ => return false,
        }
    }
    true
}

/// The `x-outer` and `x-inner` values of each answer to `n` requests of one client.
fn ask(limit: u32, n: usize) -> Vec<String> {
    let (outer, inner, be) = (common::reserve_addr(), common::reserve_addr(), server());
    let show = "fs=%[fs.id]/%[fs.aborted]/%[fs.rst_code]/%[fc_settings_streams_limit] bs=%[bs.id]/%[bs.aborted]/%[bs.rst_code]/%[bc_settings_streams_limit]";
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  nbthread 1\n  tune.h2.fe.max-concurrent-streams {limit}\n\
         defaults\n  mode http\n  http-reuse always\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         listen outer\n  bind {outer}\n  http-response set-header x-outer \"{show}\"\n  server s {inner} proto h2\n\
         listen inner\n  bind {inner} proto h2\n  http-response set-header x-inner \"{show}\"\n  server s {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T697_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let _p = Proxy(child, cfg);
    assert!(common::wait_listening(outer) && common::wait_listening(inner), "the proxy did not start");
    let mut c = TcpStream::connect(outer).expect("connect");
    let mut buf = Vec::new();
    (0..n)
        .map(|_| {
            c.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").expect("send");
            assert!(read_head(&mut c, &mut buf), "no answer");
            let head = String::from_utf8_lossy(&buf).into_owned();
            let value = |name: &str| head.lines().find_map(|l| l.strip_prefix(name)).unwrap_or("none").to_string();
            format!("outer {} | inner {}", value("x-outer: "), value("x-inner: "))
        })
        .collect()
}

#[test]
fn both_streams_of_a_response() {
    assert_eq!(
        ask(30, 3),
        [
            "outer fs=0/0//1 bs=1/0//30 | inner fs=1/0//30 bs=0/0//1",
            "outer fs=1/0//1 bs=3/0//30 | inner fs=3/0//30 bs=1/0//1",
            "outer fs=2/0//1 bs=5/0//30 | inner fs=5/0//30 bs=2/0//1",
        ]
    );
}

/// The server's limit counts up to our own (`tune.h2.be.max-concurrent-streams`, 100).
#[test]
fn a_limit_above_our_own() {
    assert_eq!(ask(5000, 1), ["outer fs=0/0//1 bs=1/0//100 | inner fs=1/0//5000 bs=0/0//1"]);
}
