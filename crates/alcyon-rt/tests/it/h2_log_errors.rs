// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `tune.h2.log-errors` (T281): `none | connection | stream` (default `stream`) selects which
//! HTTP/2 decoding errors log a line, and an H2 stream error logs the line `HAProxy` logs:
//! status `0` and termination `PR--`, although both binaries send the same `RST_STREAM`.
//!
//! Measured on `HAProxy` 3.5-dev11, 2026-11-29:
//!
//! | <global>                     | client | log line                                |
//! |------------------------------|--------|-----------------------------------------|
//! | (default)                    | conn   | `127.0.0.1 <BADREQ> <BADREQ> 0 PR--`    |
//! | (default)                    | strm   | `127.0.0.1 <BADREQ> <BADREQ> 0 PR--`    |
//! | (default)                    | ok     | `127.0.0.1 GET http://x/ 200 LR--`      |
//! | tune.h2.log-errors stream    | conn   | as (default) conn                       |
//! | tune.h2.log-errors stream    | strm   | as (default) strm                       |
//! | tune.h2.log-errors connection | conn | as (default) conn                       |
//! | tune.h2.log-errors connection | strm | none                                  |
//! | tune.h2.log-errors none      | conn   | none                                    |
//! | tune.h2.log-errors none      | strm   | none                                    |
//! | tune.h2.log-errors none      | ok     | as (default) ok                         |
//!
//! The client speaks cleartext HTTP/2 with hand-made frames: the preface, then an empty
//! `SETTINGS` (or one with `SETTINGS_ENABLE_PUSH` set to 2, a connection error), then a
//! `HEADERS` block on stream 1; with `connection: close` added (literal, no indexing, new
//! name), that head is a stream error.
//!
//! A bare connect-and-close to a `proto h2` frontend logs `0 PR--`, so the test waits for
//! the frontend through `/proc/net/tcp` instead of connecting to it.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// `:method GET`, `:scheme http`, `:path /`, `:authority x` (RFC 7540 9.1 static prefixes).
const GOOD_HEADERS: &[u8] = b"\x82\x86\x84\x41\x01x";
/// The `connection: close` header, literal without indexing, new name (RFC 7540 11.3).
const CLOSE_HEADER: &[u8] = b"\x00\x0aconnection\x05close";

/// One H2 frame of type `t` and flags `f` on stream `sid`.
fn frame(t: u8, f: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(10 + payload.len());
    v.extend_from_slice(&((payload.len() as u32).to_be_bytes()[1..]));
    v.push(t);
    v.push(f);
    v.extend_from_slice(&sid.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// An empty `SETTINGS` frame, or one with `SETTINGS_ENABLE_PUSH` set to 2 (the maximum is
/// 1): a connection error.
fn settings(enable_push: bool) -> Vec<u8> {
    frame(4, 0, 0, if enable_push { &b"\x00\x00\x00\x02\x00\x00\x00\x02"[..] } else { b"" })
}

/// A `HEADERS` frame on stream 1, `END_STREAM|END_HEADERS`; `close` appends the
/// `connection: close` header, a stream error.
fn headers(close: bool) -> Vec<u8> {
    let mut h = Vec::with_capacity(GOOD_HEADERS.len() + CLOSE_HEADER.len());
    h.extend_from_slice(GOOD_HEADERS);
    if close {
        h.extend_from_slice(CLOSE_HEADER);
    }
    frame(1, 5, 1, &h)
}

struct Proxy {
    child: Child,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Starts a proxy with the given `global` section (the extra line, or none) on the
/// frontend `fe`, logging to the UDP collector; returns the proxy and the collector.
fn start(global_extra: Option<&str>) -> (Proxy, UdpSocket) {
    let fe = common::reserve_addr();
    // Bind the UDP collector, retrying on a fresh port if the reserved one raced with
    // another test (the shared port range is contended by the whole suite).
    let collector = loop {
        let udp = common::reserve_addr();
        match UdpSocket::bind(udp) {
            Ok(c) => break c,
            Err(_) => {}
        }
    };
    let udp = collector.local_addr().unwrap();
    let cfg_str = format!(
        "global\n    log stdout format raw local0\n{}\n\
         defaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n\
         frontend f\n    bind {fe} proto h2\n    log {udp} local0\n    log-format \"%ci %HM %HU %ST %tsc\"\n\
         http-request return status 200\n",
        global_extra.map(|l| format!("    {l}\n")).unwrap_or_default(),
    );
    let cfg = NamedTempFile::new().expect("config");
    std::fs::write(cfg.path(), &cfg_str).expect("write config");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin).arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn proxy");
    let proxy = Proxy { child, fe, _cfg: cfg };
    assert!(wait_listening(&proxy.fe), "frontend not listening");
    (proxy, collector)
}

/// Waits up to five seconds for the frontend to listen, without connecting: a bare
/// connect-and-close to a `proto h2` frontend logs `0 PR--` and would pollute the counts.
fn wait_listening(addr: &SocketAddr) -> bool {
    let target = format!("{:04X}", addr.port());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(data) = std::fs::read_to_string("/proc/net/tcp") {
            for line in data.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() > 3 && parts[1].ends_with(&target) && parts[3] == "0A" {
                    return true;
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

/// The measuring client: preface, then the frames for `kind`, and read for 1.5 s.
fn drive_client(fe: SocketAddr, kind: &str) {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(1500))).expect("timeout");
    s.write_all(PREFACE).expect("preface");
    match kind {
        "conn" => s.write_all(&settings(true)).expect("settings"),
        "strm" => {
            s.write_all(&settings(false)).expect("settings");
            s.write_all(&headers(true)).expect("headers");
        }
        "ok" => {
            s.write_all(&settings(false)).expect("settings");
            s.write_all(&headers(false)).expect("headers");
        }
        other => panic!("bad kind {other}"),
    }
    let mut buf = [0u8; 65535];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break, // read timeout: the connection stays open (strm)
        }
    }
    // The connection closes when the client goes away; `strm` keeps the proxy alive.
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// Collects the log lines sent to `collector` for up to `secs`.
fn collect(collector: &UdpSocket, secs: u32) -> Vec<String> {
    collector.set_read_timeout(Some(Duration::from_secs(secs as u64))).expect("timeout");
    let mut buf = [0u8; 65535];
    let mut lines = Vec::new();
    loop {
        match collector.recv(&mut buf) {
            Ok(n) => lines.push(String::from_utf8_lossy(&buf[..n]).into_owned()),
            Err(_) => break,
        }
    }
    lines
}

/// The body of a log line, after the syslog header.
fn body(line: &str) -> &str {
    line.split_once("]: ").map_or("", |(_, b)| b.trim_end())
}

/// Runs one row: starts the proxy, drives the client, collects the log lines.
fn run_case(global_extra: Option<&str>, kind: &str) -> Vec<String> {
    let (proxy, collector) = start(global_extra);
    drive_client(proxy.fe, kind);
    let lines = collect(&collector, 2);
    drop(proxy);
    lines
}

/// Runs the binary with `-c` and returns its exit status and stderr.
fn check_config(global_extra: &str) -> (Option<i32>, String) {
    let cfg_str = format!("global\n    {global_extra}\n");
    let cfg = NamedTempFile::new().expect("config");
    std::fs::write(cfg.path(), &cfg_str).expect("write config");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(&bin).arg("-c").arg("-f").arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let status = child.wait().expect("wait");
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).expect("read stderr");
    (status.code(), err)
}

fn run_case_lines(global_extra: Option<&str>, kind: &str) -> Vec<String> {
    run_case(global_extra, kind).into_iter().map(|l| body(&l).to_string()).collect()
}

#[test]
fn e1_conn_error_logs_one_line() {
    let lines = run_case_lines(None, "conn");
    assert_eq!(lines, vec!["127.0.0.1 <BADREQ> <BADREQ> 0 PR--"], "E1: {lines:?}");
}

#[test]
fn e2_stream_error_logs_like_haproxy() {
    let lines = run_case_lines(None, "strm");
    assert_eq!(lines, vec!["127.0.0.1 <BADREQ> <BADREQ> 0 PR--"], "E2: {lines:?}");
}

#[test]
fn e3_ok_request_logs_one_line() {
    let lines = run_case_lines(None, "ok");
    assert_eq!(lines, vec!["127.0.0.1 GET http://x/ 200 LR--"], "E3: {lines:?}");
}

#[test]
fn e4_stream_logs_conn_and_stream_errors() {
    let conn = run_case_lines(Some("tune.h2.log-errors stream"), "conn");
    assert_eq!(conn, vec!["127.0.0.1 <BADREQ> <BADREQ> 0 PR--"], "E4 conn: {conn:?}");
    let strm = run_case_lines(Some("tune.h2.log-errors stream"), "strm");
    assert_eq!(strm, vec!["127.0.0.1 <BADREQ> <BADREQ> 0 PR--"], "E4 strm: {strm:?}");
}

#[test]
fn e5_connection_logs_conn_errors() {
    let lines = run_case_lines(Some("tune.h2.log-errors connection"), "conn");
    assert_eq!(lines, vec!["127.0.0.1 <BADREQ> <BADREQ> 0 PR--"], "E5: {lines:?}");
}

#[test]
fn e6_connection_skips_stream_errors() {
    let lines = run_case_lines(Some("tune.h2.log-errors connection"), "strm");
    assert!(lines.is_empty(), "E6: {lines:?}");
}

#[test]
fn e7_none_skips_conn_errors() {
    let lines = run_case_lines(Some("tune.h2.log-errors none"), "conn");
    assert!(lines.is_empty(), "E7: {lines:?}");
}

#[test]
fn e8_none_skips_stream_errors() {
    let lines = run_case_lines(Some("tune.h2.log-errors none"), "strm");
    assert!(lines.is_empty(), "E8: {lines:?}");
}

#[test]
fn e9_none_logs_ok_requests() {
    let lines = run_case_lines(Some("tune.h2.log-errors none"), "ok");
    assert_eq!(lines, vec!["127.0.0.1 GET http://x/ 200 LR--"], "E9: {lines:?}");
}

#[test]
fn l1_missing_argument() {
    let (code, err) = check_config("tune.h2.log-errors");
    assert_eq!(code, Some(1), "L1 code: {code:?} stderr: {err:?}");
    assert!(err.contains("'tune.h2.log-errors' expects 'none', 'connection', or 'stream'"), "L1: {err:?}");
}

#[test]
fn l2_bad_value() {
    let (code, err) = check_config("tune.h2.log-errors foo");
    assert_eq!(code, Some(1), "L2 code: {code:?} stderr: {err:?}");
    assert!(err.contains("'tune.h2.log-errors' expects 'none', 'connection', or 'stream'"), "L2: {err:?}");
}

#[test]
fn l3_unexpected_argument() {
    let (code, err) = check_config("tune.h2.log-errors none x");
    assert_eq!(code, Some(1), "L3 code: {code:?} stderr: {err:?}");
    assert!(err.contains("'tune.h2.log-errors' cannot handle unexpected argument 'x'."), "L3: {err:?}");
}
