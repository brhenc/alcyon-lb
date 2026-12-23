// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `filter bwlim-out` and `set-bandwidth-limit` (C0383): a 6000-byte response takes
//! under a second unlimited, and about 5.9 s at 1 KB per 1 s once a `set-bandwidth-limit`
//! rule arms the filter. Measured on `HAProxy` 3.6-dev1 (`T281_ORACLE=`, 2026-12-20) and
//! on Alcyon; the limit only takes effect through the action.

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const BODY: usize = 6000;
const FILTER: &str = "  filter bwlim-out lim default-limit 1k default-period 1s\n";

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A backend answering every request with a `BODY`-byte body, closing after each one.
fn serve_backend() -> std::net::SocketAddr {
    let be = TcpListener::bind("127.0.0.1:0").expect("backend");
    let addr = be.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in be.incoming().flatten() {
            std::thread::spawn(move || {
                let mut sink = s.try_clone().expect("clone");
                let mut s = s;
                let mut buf = [0u8; 1024];
                loop {
                    match sink.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) if buf.windows(4).any(|w| w == b"\r\n\r\n") => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY}\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&vec![b'x'; BODY]);
                let _ = s.flush();
            });
        }
    });
    addr
}

/// Starts the proxy on `body` (frontend lines after the filter), and returns it with
/// the frontend address.
fn start(body: &str, be: std::net::SocketAddr) -> (std::process::Child, std::net::SocketAddr) {
    start_with(body, "", be)
}

/// [`start`] with `be_body`, the backend's lines before its server.
fn start_with(body: &str, be_body: &str, be: std::net::SocketAddr) -> (std::process::Child, std::net::SocketAddr) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f\n  bind {fe}\n{FILTER}{body}  default_backend b\nbackend b\n{be_body}  server s {be}\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin()).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "proxy never listened");
    (child, fe)
}

/// The backend's head, as [`serve_backend`] writes it.
const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Length: 6000\r\nConnection: close\r\n\r\n";

/// Fetches `/` once and returns `(elapsed, body bytes)`.
fn fetch(fe: std::net::SocketAddr) -> (Duration, usize) {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let t0 = Instant::now();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = s.read(&mut buf) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    // The proxy may rewrite the `Connection` header's case; check the head case-insensitively.
    let head_len = HEAD.len();
    assert_eq!(got.len(), head_len + BODY, "total: {got:?}");
    assert!(
        got[..head_len].iter().zip(HEAD.as_bytes()).all(|(a, b)| a.eq_ignore_ascii_case(b)),
        "head: {:?}", String::from_utf8_lossy(&got[..got.len().min(80)])
    );
    assert_eq!(&got[head_len..], &vec![b'x'; BODY], "body");
    (t0.elapsed(), got.len())
}

#[test]
fn a_response_without_a_limit_is_not_delayed() {
    let be = serve_backend();
    let (mut child, fe) = start("", be);
    let (elapsed, bytes) = fetch(fe);
    common::stop(&mut child);
    assert_eq!(bytes, HEAD.len() + BODY, "head + body: {bytes}");
    assert!(elapsed < Duration::from_secs(2), "unlimited control took {elapsed:?}");
}

#[test]
fn a_filter_without_the_action_does_not_limit() {
    let be = serve_backend();
    let (mut child, fe) = start("", be);
    let (elapsed, bytes) = fetch(fe);
    common::stop(&mut child);
    assert_eq!(bytes, HEAD.len() + BODY, "head + body: {bytes}");
    assert!(elapsed < Duration::from_secs(2), "filter-only took {elapsed:?}");
}

#[test]
fn set_bandwidth_limit_in_http_response_throttles() {
    let be = serve_backend();
    let (mut child, fe) = start("  http-response set-bandwidth-limit lim limit 1k period 1s\n", be);
    let (elapsed, bytes) = fetch(fe);
    common::stop(&mut child);
    assert_eq!(bytes, HEAD.len() + BODY, "head + body: {bytes}");
    assert!(elapsed >= Duration::from_secs(4), "limited response took {elapsed:?}");
}

#[test]
fn set_bandwidth_limit_in_tcp_request_content_throttles() {
    let be = serve_backend();
    let (mut child, fe) = start("  tcp-request content set-bandwidth-limit lim limit 1k period 1s\n", be);
    let (elapsed, bytes) = fetch(fe);
    common::stop(&mut child);
    assert_eq!(bytes, HEAD.len() + BODY, "head + body: {bytes}");
    assert!(elapsed >= Duration::from_secs(4), "limited response took {elapsed:?}");
}

/// TCP mode with a `tcp-response content` rule: the request is flushed to the server at the
/// connect, before the first forwarding pass, with the limiter already armed.
#[test]
fn a_tcp_mode_limit_holds_with_a_tcp_response_rule() {
    let be = serve_backend();
    let (mut child, fe) = start_with(
        "  mode tcp\n  tcp-request content set-bandwidth-limit lim limit 1k period 1s\n",
        "  mode tcp\n  tcp-response content accept\n",
        be,
    );
    let (elapsed, bytes) = fetch(fe);
    common::stop(&mut child);
    assert_eq!(bytes, HEAD.len() + BODY, "head + body: {bytes}");
    assert!(elapsed >= Duration::from_secs(4), "limited response took {elapsed:?}");
}

// HTTP/2 (h2c prior knowledge, `proto h2`): the response is framed by
// `forward_response`, not sent by `process_cli_io`, so `bwlim-out` has to cap
// there too. Measured on HAProxy 3.6-dev1 (`T281_ORACLE=`, 2026-12-21): both
// `http-request` and `http-response` `set-bandwidth-limit` take ~5.9 s for the
// 6000-byte body at 1k/1s, and 0.002 s without a rule.

fn start_h2(body: &str, be: std::net::SocketAddr) -> (std::process::Child, std::net::SocketAddr) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f\n  bind {fe} proto h2\n{FILTER}{body}  default_backend b\nbackend b\n  server s {be}\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin()).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "proxy never listened");
    (child, fe)
}

/// Fetches `/` once over h2c and returns `(elapsed, body bytes)`.
fn fetch_h2(fe: std::net::SocketAddr) -> (Duration, usize) {
    let t0 = Instant::now();
    let out = Command::new("curl")
        .args(["-s", "--http2-prior-knowledge", "-o", "/dev/null", "-w", "%{http_code} %{size_download}", "-m", "30"])
        .arg(format!("http://{fe}/"))
        .output()
        .expect("curl");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut parts = text.split_whitespace();
    assert_eq!(parts.next(), Some("200"), "curl status: {text:?} stderr: {}", String::from_utf8_lossy(&out.stderr));
    let size: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (t0.elapsed(), size)
}

#[test]
fn h2_http_request_set_bandwidth_limit_throttles() {
    let be = serve_backend();
    let (mut child, fe) = start_h2("  http-request set-bandwidth-limit lim limit 1k period 1s\n", be);
    let (elapsed, bytes) = fetch_h2(fe);
    common::stop(&mut child);
    assert_eq!(bytes, BODY, "body: {bytes}");
    assert!(elapsed >= Duration::from_secs(4), "limited h2 response took {elapsed:?}");
}

#[test]
fn h2_http_response_set_bandwidth_limit_throttles() {
    let be = serve_backend();
    let (mut child, fe) = start_h2("  http-response set-bandwidth-limit lim limit 1k period 1s\n", be);
    let (elapsed, bytes) = fetch_h2(fe);
    common::stop(&mut child);
    assert_eq!(bytes, BODY, "body: {bytes}");
    assert!(elapsed >= Duration::from_secs(4), "limited h2 response took {elapsed:?}");
}

#[test]
fn h2_without_a_limit_is_not_delayed() {
    let be = serve_backend();
    let (mut child, fe) = start_h2("", be);
    let (elapsed, bytes) = fetch_h2(fe);
    common::stop(&mut child);
    assert_eq!(bytes, BODY, "body: {bytes}");
    assert!(elapsed < Duration::from_secs(2), "unlimited h2 response took {elapsed:?}");
}
