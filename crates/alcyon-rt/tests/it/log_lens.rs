// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.http.logurilen` and `tune.http.cookielen`: how much of the request is kept for the
//! log. Measured 2026-11-29 on the oracle, HAProxy 3.5-dev11, one request per row, the text
//! after the syslog header compared:
//!
//! ```text
//! U0 %r                          -> 1023 bytes of the request line, cut, no `HTTP/1.1`
//! U1 logurilen 2000, %r          -> the whole line, 1114 bytes
//! U2 logurilen 20, %r            -> GET /abcdefghij/klmn
//! U3 logurilen 20, %HU|%HP|%HQ|%HM|%HV -> /abcdefghij/klmn|/abcdefghij/klmn||GET|HTTP/0.9
//! U4 logurilen 20, capture.req.* -> /abcdefghij/klmn|GET|HTTP/1.1
//! U5 logurilen 8, %r|%HU|%HM     -> GET /abc|/abc|GET
//! U6 logurilen 20, %r|%HV        -> GET /ab HTTP/1.1|HTTP/1.1
//! U7 logurilen 20, set-var path  -> /abcdefghij/klmnopqrst/uvwxyz0123456789
//! C1 capture cookie sid len 50   -> sid=0123456789abcdefghij|sid=ABCDEFGHIJKLMNOPQRST
//! C2 cookielen 10, len 50        -> sid=012345|sid=ABCDEF (warning at load)
//! C3 cookielen 30, len 8         -> sid=0123|sid=ABCD (no warning)
//! C4 len 80                      -> 63 bytes (warning at load)
//! C5 cookielen 100, len 80       -> 80 bytes (no warning)
//! L1-L4 the two keywords' argument handling at load
//! C6 the same cookie truncation in a `listen` section
//! ```
//!
//! Run against the oracle with `T281_ORACLE=/path/to/haproxy`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

const U: &str = "/abcdefghij/klmnopqrst/uvwxyz0123456789?q=1";

/// The binary under test: `alcyon` by default, the `HAProxy` oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A backend answering `HTTP/1.1 200 OK`, `content-length: 2`, `ok`, with a `Set-Cookie` header
/// for the C rows.
fn server(cook: bool) -> SocketAddr {
    let response: &[u8] = if cook {
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nSet-Cookie: sid=ABCDEFGHIJKLMNOPQRST\r\n\r\nok"
    } else {
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 65536];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let _ = c.write_all(response);
        }
    });
    addr
}

/// The request, `GET <path> HTTP/1.1`, with an optional `Cookie` header.
fn request(path: &str, cookie: Option<&str>) -> String {
    let mut s = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    if let Some(c) = cookie {
        s.push_str(&format!("Cookie: {c}\r\n"));
    }
    s.push_str("Connection: close\r\n\r\n");
    s
}

/// Builds the config for one row: `global_opts` is the tune line (or empty), `capture` the
/// `capture cookie` line (or empty), `extra` other frontend lines (e.g. `set-var`), and
/// `format` the log-format.
fn config(global_opts: &str, capture: &str, extra: &str, format: &str, fe: SocketAddr, be: SocketAddr, udp: SocketAddr) -> String {
    format!(
        "global\n  thread-groups 1\n  {global_opts}\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend f\n  bind {fe}\n  log {udp} len 8192 local0\n  log-format \"{format}\"\n\
         {capture}\n  {extra}\n  default_backend b\n\
         backend b\n  server s {be}\n"
    )
}

/// A temp config file for one test, unique per test.
fn cfg_file(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("alcyon_loglens_{}_{}.cfg", std::process::id(), name))
}

/// Runs one row: sends one request, reads the one UDP log line, returns the text after the
/// syslog header (`]: `).
fn run_row(
    name: &str,
    global_opts: &str,
    capture: &str,
    extra: &str,
    format: &str,
    path: &str,
    cookie: Option<&str>,
) -> Vec<String> {
    let cook_response = cookie.is_some();
    let fe = common::reserve_addr();
    let be = server(cook_response);
    // Bind the collector first so the log line is never lost.
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector");
    let udp = collector.local_addr().expect("udp");
    let cfg = config(global_opts, capture, extra, format, fe, be, udp);
    let cfg_path = cfg_file(name);
    std::fs::write(&cfg_path, &cfg).expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    // The readiness probe's connection (a bare connect) logs its own line on close;
    // drain what it sent before the real request.
    collector.set_read_timeout(Some(Duration::from_millis(300))).expect("timeout");
    thread::sleep(Duration::from_millis(300));
    let mut buf = [0u8; 8192];
    while collector.recv(&mut buf).is_ok() {}
    // Send the request and read the response to the end, so the transaction completes.
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(request(path, cookie).as_bytes()).expect("send");
    let _ = c.read_to_end(&mut Vec::new());
    // Poll for the log line(s) until a timeout.
    let mut logs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match collector.recv(&mut buf) {
            Ok(n) => {
                let l = String::from_utf8_lossy(&buf[..n]).into_owned();
                if let Some(body) = l.split_once("]: ") {
                    logs.push(body.1.trim_end().to_string());
                }
            }
            Err(_) => break,
        }
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&cfg_path);
    logs
}

/// What the binary's `-c` says about a config: (exit code, combined output).
fn check_load(name: &str, global_opts: &str) -> (Option<i32>, String) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n  {global_opts}\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  server s 127.0.0.1:1\n"
    );
    let cfg_path = cfg_file(name);
    std::fs::write(&cfg_path, &cfg).expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg_path).output().expect("-c");
    let _ = std::fs::remove_file(&cfg_path);
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

/// A `listen`-section load check: the cookie length is carried to the `capture` lines in a
/// `listen` section too, so an over-long `len` is cut to the (tunable) limit there with the same
/// warning.
fn check_load_listen(name: &str, global_opts: &str, capture: &str) -> (Option<i32>, String) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n  {global_opts}\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         listen l\n  bind {fe}\n  {capture}\n  default_backend b\n\
         backend b\n  server s 127.0.0.1:1\n"
    );
    let cfg_path = cfg_file(name);
    std::fs::write(&cfg_path, &cfg).expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg_path).output().expect("-c");
    let _ = std::fs::remove_file(&cfg_path);
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

/// Assert the last log line equals `want`. The reference `HAProxy` (3.5-dev11) logs the request
/// line more than once and Alcyon once, always with the same content; Alcyon is the one under
/// test, so only the content of the request's line matters, not how many copies are sent.
fn assert_log(name: &str, got: Vec<String>, want: &str) {
    assert!(!got.is_empty(), "[{name}] no log lines");
    assert_eq!(
        got.last().unwrap().as_str(),
        want,
        "[{name}] the last log line was {:?}, expected {:?}",
        got,
        want,
    );
}

#[test]
fn u0_default_keeps_1023_bytes() {
    let got = run_row("u0", "", "", "", "%r", &format!("/{}", "a".repeat(1100)), None);
    assert_log("u0", got, &format!("GET /{}", "a".repeat(1018)));
}

#[test]
fn u1_logurilen_2000_keeps_the_whole_line() {
    let got = run_row("u1", "tune.http.logurilen 2000", "", "", "%r", &format!("/{}", "a".repeat(1100)), None);
    assert_log("u1", got, &format!("GET /{} HTTP/1.1", "a".repeat(1100)));
}

#[test]
fn u2_logurilen_20_cuts_the_request_line() {
    let got = run_row("u2", "tune.http.logurilen 20", "", "", "%r", U, None);
    assert_log("u2", got, "GET /abcdefghij/klmn");
}

#[test]
fn u3_logurilen_20_fetches_from_the_cut_line() {
    let got = run_row("u3", "tune.http.logurilen 20", "", "", "%HU|%HP|%HQ|%HM|%HV", U, None);
    assert_log("u3", got, "/abcdefghij/klmn|/abcdefghij/klmn||GET|HTTP/0.9");
}

#[test]
fn u4_logurilen_20_capture_fetches_are_not_cut() {
    let got = run_row(
        "u4",
        "tune.http.logurilen 20",
        "",
        "",
        "%[capture.req.uri]|%[capture.req.method]|%[capture.req.ver]",
        U,
        None,
    );
    assert_log("u4", got, "/abcdefghij/klmn|GET|HTTP/1.1");
}

#[test]
fn u5_logurilen_8_cuts_to_eight_bytes() {
    let got = run_row("u5", "tune.http.logurilen 8", "", "", "%r|%HU|%HM", U, None);
    assert_log("u5", got, "GET /abc|/abc|GET");
}

#[test]
fn u6_logurilen_20_short_line_unchanged() {
    let got = run_row("u6", "tune.http.logurilen 20", "", "", "%r|%HV", "/ab", None);
    assert_log("u6", got, "GET /ab HTTP/1.1|HTTP/1.1");
}

#[test]
fn u7_logurilen_20_traffic_fetches_are_not_cut() {
    let got = run_row(
        "u7",
        "tune.http.logurilen 20",
        "",
        "http-request set-var(txn.p) path",
        "%[var(txn.p)]",
        U,
        None,
    );
    assert_log("u7", got, "/abcdefghij/klmnopqrst/uvwxyz0123456789");
}

#[test]
fn c1_capture_cookie_len_50_default() {
    let got = run_row("c1", "", "capture cookie sid len 50", "", "%CC|%CS", "/", Some("sid=0123456789abcdefghij"));
    assert_log("c1", got, "sid=0123456789abcdefghij|sid=ABCDEFGHIJKLMNOPQRST");
}

#[test]
fn c2_cookielen_10_truncates_to_10() {
    let got = run_row("c2", "tune.http.cookielen 10", "capture cookie sid len 50", "", "%CC|%CS", "/", Some("sid=0123456789abcdefghij"));
    assert_log("c2", got, "sid=012345|sid=ABCDEF");
}

#[test]
fn c3_cookielen_30_len_8_no_truncation() {
    let got = run_row("c3", "tune.http.cookielen 30", "capture cookie sid len 8", "", "%CC|%CS", "/", Some("sid=0123456789abcdefghij"));
    assert_log("c3", got, "sid=0123|sid=ABCD");
}

#[test]
fn c4_len_80_cut_to_default_63() {
    let got = run_row("c4", "", "capture cookie sid len 80", "", "%CC", "/", Some(&format!("sid={}", "x".repeat(90))));
    assert_log("c4", got, &format!("sid={}", "x".repeat(59)));
}

#[test]
fn c5_cookielen_100_len_80_no_truncation() {
    let got = run_row("c5", "tune.http.cookielen 100", "capture cookie sid len 80", "", "%CC", "/", Some(&format!("sid={}", "x".repeat(90))));
    assert_log("c5", got, &format!("sid={}", "x".repeat(76)));
}

#[test]
fn l1_logurilen_without_a_value() {
    let (code, out) = check_load("l1", "tune.http.logurilen");
    assert_eq!(code, Some(1), "exit code: {out}");
    assert!(out.contains("'tune.http.logurilen' expects an integer argument."), "output: {out}");
}

#[test]
fn l2_logurilen_unexpected_argument() {
    let (code, out) = check_load("l2", "tune.http.logurilen 20 x");
    assert_eq!(code, Some(1), "exit code: {out}");
    assert!(out.contains("'tune.http.logurilen' cannot handle unexpected argument 'x'."), "output: {out}");
}

#[test]
fn l3_cookielen_without_a_value() {
    let (code, out) = check_load("l3", "tune.http.cookielen");
    assert_eq!(code, Some(1), "exit code: {out}");
    assert!(out.contains("'tune.http.cookielen' expects an integer argument."), "output: {out}");
}

#[test]
fn l4_cookielen_unexpected_argument() {
    let (code, out) = check_load("l4", "tune.http.cookielen 10 x");
    assert_eq!(code, Some(1), "exit code: {out}");
    assert!(out.contains("'tune.http.cookielen' cannot handle unexpected argument 'x'."), "output: {out}");
}

#[test]
fn c6_listen_section_cookie_capture_truncates() {
    let (code, out) = check_load_listen("c6", "tune.http.cookielen 50", "capture cookie sid len 100");
    assert_eq!(code, Some(0), "exit code: {out}");
    assert!(out.contains("truncating capture length to 50 bytes"), "output: {out}");
}
