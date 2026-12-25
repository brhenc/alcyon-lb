// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! An HTTP/2 connection that sits idle for `timeout client` (T146 item 8).
//!
//! Measured on `HAProxy 3.5-dev8-885761-29` on 2026-10-04 with a raw-socket client, `proto
//! h2` and `timeout client` of 1 s and 2 s: nothing happens to the connection but a GOAWAY
//! (`NO_ERROR`, last stream = the highest one the client opened, 0 when it opened none) at
//! the end of the first timeout, a second identical GOAWAY at the end of the next one, and
//! the close right after it. Without a GOAWAY a client cannot tell a timeout from a crash.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

const TIMEOUT_MS: u64 = 400;

/// The frames after the server's SETTINGS exchange: `(type, flags, stream, payload)`, and
/// the instant each one was complete.
fn run(send_request: bool) -> Vec<(u8, u8, u32, Vec<u8>, Duration)> {
    let fe = common::reserve_addr();
    let text = format!(
        "defaults\n  mode http\n  timeout client {TIMEOUT_MS}ms\n  timeout connect 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe} proto h2\n  default_backend b\nbackend b\n  http-request return status 200\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let _alcyon = Alcyon { child, _cfg: f };
    assert!(common::wait_listening(fe), "alcyon never listened");

    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    if send_request {
        // HEADERS, END_STREAM|END_HEADERS, stream 1: GET http h:/ .
        let blk = [0x82, 0x86, 0x84, 0x41, 0x01, 0x68];
        hello.extend_from_slice(&[0, 0, blk.len() as u8, 1, 5, 0, 0, 0, 1]);
        hello.extend_from_slice(&blk);
    }
    let t0 = Instant::now();
    c.write_all(&hello).expect("send");
    let mut buf: Vec<u8> = Vec::new();
    let mut frames = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match c.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        while buf.len() >= 9 {
            let len = (usize::from(buf[0]) << 16) | (usize::from(buf[1]) << 8) | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let sid = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
            frames.push((buf[3], buf[4], sid, buf[9..9 + len].to_vec(), t0.elapsed()));
            buf.drain(..9 + len);
        }
    }
    frames.push((255, 0, 0, Vec::new(), t0.elapsed())); // the close
    frames
}

fn goaway(last: u32) -> Vec<u8> {
    let mut p = last.to_be_bytes().to_vec();
    p.extend_from_slice(&0u32.to_be_bytes());
    p
}

fn check(send_request: bool, last: u32) {
    let frames = run(send_request);
    let types: Vec<u8> = frames.iter().map(|f| f.0).collect();
    let tail: Vec<&(u8, u8, u32, Vec<u8>, Duration)> = frames.iter().filter(|f| f.0 == 7 || f.0 == 255).collect();
    assert_eq!(
        tail.iter().map(|f| (f.0, f.1, f.2, f.3.clone())).collect::<Vec<_>>(),
        vec![(7, 0, 0, goaway(last)), (7, 0, 0, goaway(last)), (255, 0, 0, Vec::new())],
        "frames: {types:?}"
    );
    let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    assert!(ms(tail[0].4) >= TIMEOUT_MS - 50 && ms(tail[0].4) < TIMEOUT_MS + 2000, "first GOAWAY at {:?}", tail[0].4);
    assert!(ms(tail[1].4) >= 2 * TIMEOUT_MS - 50 && ms(tail[1].4) < 2 * TIMEOUT_MS + 2000, "second GOAWAY at {:?}", tail[1].4);
}

#[test]
fn an_idle_h2_connection_gets_two_goaways_then_closes() {
    check(false, 0);
}

#[test]
fn the_goaway_names_the_last_stream_the_client_opened() {
    check(true, 1);
}

/// What a connection that stops after `bytes` gets: each GOAWAY, then `end`, with the time in
/// tenths of a second. `timeout http-request` is 0.5 s, `timeout client` 1 s.
fn stops_after(fe: std::net::SocketAddr, bytes: &[u8]) -> Vec<(&'static str, u128)> {
    let t = Instant::now();
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(bytes).expect("send");
    let mut seen = Vec::new();
    let mut h = [0u8; 9];
    while c.read_exact(&mut h).is_ok() {
        let mut p = vec![0; usize::from(h[1]) << 8 | usize::from(h[2])];
        c.read_exact(&mut p).expect("payload");
        if h[3] == 7 {
            seen.push(("goaway", (t.elapsed().as_millis() + 50) / 100));
        }
    }
    seen.push(("end", (t.elapsed().as_millis() + 50) / 100));
    seen
}

/// Set `T281_ORACLE=/path/to/haproxy` to run this against the HAProxy oracle (3.6-dev1).
#[test]
fn a_part_of_a_preface_or_of_a_head_ends_the_connection_sooner() {
    let fe = common::reserve_addr();
    let mut f = NamedTempFile::new().expect("tmp");
    write!(f, "defaults\n  mode http\n  timeout client 1s\n  timeout http-request 500ms\n  timeout connect 5s\n  timeout server 5s\nfrontend f\n  bind {fe} proto h2\n  http-request return status 200\n")
        .expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let _alcyon = Alcyon { child, _cfg: f };
    assert!(common::wait_listening(fe), "never listened");
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    let near = |got: &[(&str, u128)], want: &[(&str, u128)]| got.len() == want.len() && got.iter().zip(want).all(|(g, w)| g.0 == w.0 && (w.1..=w.1 + 8).contains(&g.1));
    std::thread::scope(|t| {
        for (name, bytes, want) in [
            ("nothing more", preface.clone(), &[("goaway", 5), ("goaway", 15), ("end", 15)][..]),
            ("half a preface", preface[..9].to_vec(), &[("end", 15)]),
            ("a head to be continued", [&preface[..], b"\0\0\x02\x01\x01\0\0\0\x01\x82\x86"].concat(), &[("goaway", 5), ("end", 5)]),
            ("a frame in part", [&preface[..], b"\0\0\x06\x01\x05\0\0\0\x01\x82\x86"].concat(), &[("goaway", 5), ("end", 5)]),
            ("a frame header in part", [&preface[..], b"\0\0\x06"].concat(), &[("goaway", 5), ("end", 5)]),
        ] {
            t.spawn(move || {
                let got = stops_after(fe, &bytes);
                assert!(near(&got, want), "{name}: {got:?}, not {want:?}");
            });
        }
    });
}
