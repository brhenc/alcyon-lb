// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global tune.h2.fe.max-rst-at-once` (T281): the HTTP/2 demux yields after N RST_STREAM
//! frames and resumes on its own, without new input from the client.
//!
//! Measured on `HAProxy 3.5-dev11` (`T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy`
//! runs these against it): with `tune.h2.fe.max-rst-at-once <N>`, a client that sends one
//! TCP connection with everything in one write -- the preface and an empty SETTINGS frame,
//! `n` HEADERS frames (streams 1, 3, 5, ...) with END_HEADERS and no END_STREAM, one
//! RST_STREAM (CANCEL, code 8) for each of those streams, and a final HEADERS with
//! END_HEADERS|END_STREAM -- is answered on the final stream (`:status 200`).
//! Load checks: `5` and `0` are accepted; `-1`, `abc`, no argument and `4294967296` are
//! refused with `'tune.h2.fe.max-rst-at-once' expects a positive numeric value.`
//! (`str2uirc`); `5 extra` is refused. The remaining rows (leading zeros, `u32::MAX`,
//! `1k`, `+5`) are in `tune_h2_numeric.rs`.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn config(rst_at_once: Option<&str>) -> String {
    let global = match rst_at_once {
        Some(v) => format!("global\n\ttune.h2.fe.max-rst-at-once {v}\n"),
        None => String::new(),
    };
    format!(
        "{global}defaults\n\tmode http\n\ttimeout client 5s\n\ttimeout server 5s\n\ttimeout connect 5s\n\nfrontend fe\n\tbind 127.0.0.1:PORT proto h2\n\thttp-request return status 200 content-type text/plain string ok\n"
    )
}

fn load_check(rst_at_once: Option<&str>) -> std::process::Output {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    let port = common::reserve_port();
    let text = config(rst_at_once).replace("PORT", &port.to_string());
    std::fs::write(&cfg, text).expect("write config");
    Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run")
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

const HEADERS_BLOCK: [u8; 6] = [0x82, 0x86, 0x84, 0x41, 0x01, 0x61];

fn rst_stream(stream_id: u32, code: u32) -> Vec<u8> {
    frame(0x03, 0, stream_id, &code.to_be_bytes())
}

fn headers(stream_id: u32, flags: u8) -> Vec<u8> {
    frame(0x01, flags, stream_id, &HEADERS_BLOCK)
}

struct Proxy {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(rst_at_once: Option<&str>) -> Proxy {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    let port = common::reserve_port();
    let text = config(rst_at_once).replace("PORT", &port.to_string());
    std::fs::write(&cfg, text).expect("write config");
    let child = Command::new(bin()).arg("-f").arg(&cfg).arg("-db").stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("spawn");
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(10), "the proxy never listened on {port}");
        std::thread::sleep(Duration::from_millis(50));
    }
    Proxy { child, port, _dir: dir }
}

/// The client's one write: preface + empty SETTINGS, n HEADERS (no END_STREAM), n RST_STREAM,
/// one final HEADERS with END_STREAM.
fn send_all(s: &mut TcpStream, n: u32) {
    let mut burst = Vec::new();
    burst.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    burst.extend_from_slice(&frame(0x04, 0, 0, &[]));
    for i in 0..n {
        burst.extend_from_slice(&headers(1 + 2 * i, 0x04));
    }
    for i in 0..n {
        burst.extend_from_slice(&rst_stream(1 + 2 * i, 8));
    }
    burst.extend_from_slice(&headers(1 + 2 * n, 0x05));
    s.write_all(&burst).expect("write");
}

/// Reads frames until `done` or the limit; returns the frames.
fn read_until(s: &mut TcpStream, limit: Duration, done: impl Fn(&[(u8, u8, u32, Vec<u8>)]) -> bool) -> Vec<(u8, u8, u32, Vec<u8>)> {
    s.set_read_timeout(Some(Duration::from_millis(50))).ok();
    let t0 = Instant::now();
    let (mut buf, mut tmp, mut out) = (Vec::new(), [0u8; 16384], Vec::new());
    while t0.elapsed() < limit && !done(&out) {
        while buf.len() >= 9 {
            let len = (usize::from(buf[0]) << 16) | (usize::from(buf[1]) << 8) | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let sid = u32::from_be_bytes([buf[5] & 0x7f, buf[6], buf[7], buf[8]]);
            out.push((buf[3], buf[4], sid, buf[9..9 + len].to_vec()));
            buf.drain(..9 + len);
        }
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => {}
        }
    }
    out
}

fn final_stream_status(frames: &[(u8, u8, u32, Vec<u8>)], sid: u32) -> Option<u8> {
    frames.iter().find(|(t, _, s, _)| *t == 0x01 && *s == sid).map(|(_, _, _, p)| p.first().copied().unwrap_or(0))
}

fn run_case(rst_at_once: Option<&str>, n: u32, final_sid: u32) {
    let mut p = start(rst_at_once);
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).expect("connect");
    send_all(&mut s, n);
    let seen = read_until(&mut s, Duration::from_secs(3), |f| final_stream_status(f, final_sid).is_some());
    let status = final_stream_status(&seen, final_sid);
    if status != Some(0x88) {
        eprintln!("SEEN: {seen:?}");
        let err = stderr_of(&mut p);
        panic!("final stream {final_sid}: {seen:?}\nproxy stderr: {err}");
    }
}

fn stderr_of(p: &mut Proxy) -> String {
    let _ = p.child.kill();
    let _ = p.child.wait();
    let mut err = String::new();
    if let Some(mut e) = p.child.stderr.take() {
        use std::io::Read;
        let _ = e.read_to_string(&mut err);
    }
    err
}

#[test]
fn v1_budget_one_ten_resets() {
    run_case(Some("1"), 10, 21);
}

#[test]
fn v2_budget_one_ninety_nine_resets() {
    run_case(Some("1"), 99, 199);
}

#[test]
fn v3_budget_three_fifty_resets() {
    run_case(Some("3"), 50, 101);
}

#[test]
fn v4_zero_means_no_limit() {
    run_case(Some("0"), 99, 199);
}

#[test]
fn v5_keyword_omitted() {
    run_case(None, 50, 101);
}

#[test]
fn l1_five_is_valid() {
    let out = load_check(Some("5"));
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l2_zero_is_valid() {
    let out = load_check(Some("0"));
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l3_negative_is_refused() {
    let out = load_check(Some("-1"));
    assert!(!out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("'tune.h2.fe.max-rst-at-once' expects a positive numeric value."),
        "stderr: {err}"
    );
}

#[test]
fn l4_garbage_is_refused() {
    let out = load_check(Some("abc"));
    assert!(!out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("'tune.h2.fe.max-rst-at-once' expects a positive numeric value."),
        "stderr: {err}"
    );
}

#[test]
fn l5_no_argument_is_refused() {
    let out = load_check(Some(""));
    assert!(!out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("'tune.h2.fe.max-rst-at-once' expects a positive numeric value."),
        "stderr: {err}"
    );
}

#[test]
fn l6_unexpected_argument_is_refused() {
    let out = load_check(Some("5 extra"));
    assert!(!out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("'tune.h2.fe.max-rst-at-once' cannot handle unexpected argument 'extra'."),
        "stderr: {err}"
    );
}

#[test]
fn l7_u32_max_plus_one_is_refused() {
    let out = load_check(Some("4294967296"));
    assert!(!out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("'tune.h2.fe.max-rst-at-once' expects a positive numeric value."),
        "stderr: {err}"
    );
}
