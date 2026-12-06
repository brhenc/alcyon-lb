// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Two HAProxy global keywords that relax HTTP/1 rules Alcyon already enforces:
//!
//!   - `h1-accept-payload-with-any-method`: by default a HTTP/1.0 `GET`/`HEAD`/`DELETE`
//!     request that carries a body is answered `413 Payload Too Large`; with the keyword the
//!     request is accepted and forwarded.
//!   - `h1-do-not-close-on-insecure-transfer-encoding`: a request carrying both
//!     `Transfer-Encoding` and `Content-Length` has its `Content-Length` dropped, and by
//!     default the client connection is closed after the response; with the keyword the
//!     message is still sanitized but the connection stays open.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// The read timeout used to decide whether the client connection stayed open: a read that
/// times out means the proxy kept the connection open, an EOF means it closed it.
const OPEN_TIMEOUT: Duration = Duration::from_millis(1_500);

/// The test server's standard answer: `200 OK`, `content-length: 2`, body `ok`; the server
/// keeps its connection open afterwards.
const SERVER_RESP_200: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
/// The T4 answer: `200 OK` with *both* `content-length: 2` and `transfer-encoding: chunked`,
/// with a chunked body.
const SERVER_RESP_200_CLEN_TE: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";

/// A request with both `Content-Length` and `Transfer-Encoding: chunked`, with a chunked body
/// (one chunk `abc` and the terminator).
const INSECURE_POST: &[u8] =
    b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";

struct Proxy {
    child: std::process::Child,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The backend: reads each request (head plus its body, per the request framing), records the
/// raw bytes it received into `seen`, then answers with `resp` and holds the connection open
/// for two seconds before closing it (long enough for the client to observe an open connection
/// after the response).
fn server(resp: Vec<u8>, seen: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().unwrap();
    let resp = Arc::new(resp);
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let resp = Arc::clone(&resp);
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = Vec::new();
                let mut b = [0u8; 65536];
                loop {
                    if request_complete(&req) {
                        break;
                    }
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => return,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                seen.lock().unwrap().extend_from_slice(&req);
                if s.write_all(&resp).is_err() {
                    return;
                }
                thread::sleep(Duration::from_secs(2));
            });
        }
    });
    addr
}

/// Whether `buf` holds a complete request: its head, plus its body if it is framed by
/// `transfer-encoding: chunked` or `content-length`.
fn request_complete(buf: &[u8]) -> bool {
    let Some(eoh) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = std::str::from_utf8(&buf[..eoh]).unwrap_or("");
    let body = &buf[eoh + 4..];
    if is_chunked(head) {
        contains_sub(body, b"0\r\n\r\n")
    } else if let Some(len) = content_length(head) {
        body.len() >= len
    } else {
        true
    }
}

/// Whether `buf` holds a complete response: its head, plus its body if it is framed by
/// `transfer-encoding: chunked` or `content-length`.
fn response_complete(buf: &[u8]) -> bool {
    let Some(eoh) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = std::str::from_utf8(&buf[..eoh]).unwrap_or("");
    let body = &buf[eoh + 4..];
    if is_chunked(head) {
        contains_sub(body, b"0\r\n\r\n")
    } else if let Some(len) = content_length(head) {
        body.len() >= len
    } else {
        true
    }
}

fn is_chunked(head: &str) -> bool {
    header_val(head, "transfer-encoding:").map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false)
}

fn content_length(head: &str) -> Option<usize> {
    header_val(head, "content-length:").and_then(|v| v.parse().ok())
}

/// The value of the (case-insensitive) header `name` in `head`, if present.
fn header_val(head: &str, name: &str) -> Option<String> {
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix(name) {
            return Some(val.trim().to_string());
        }
    }
    None
}

/// Whether `haystack` contains the byte sub-slice `needle`.
fn contains_sub(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Starts the proxy with the given extra `global` section lines (may be empty) and a backend
/// answering `resp`; returns the proxy and the shared `seen` buffer the backend records into.
fn start(global_kw: &str, resp: &[u8], seen: Arc<Mutex<Vec<u8>>>) -> Proxy {
    let fe = common::reserve_addr();
    let be = server(resp.to_vec(), Arc::clone(&seen));
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
            "global\n  thread-groups 1\n{global_kw}\n\
             defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend f\n  bind {fe}\n  default_backend b\n\
             backend b\n  server s {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, fe, _cfg: cfg }
}

/// Sends `req` to the proxy, reads the whole response, then probes the connection with the
/// open timeout: returns the response bytes and whether the connection stayed open.
fn exchange(p: &Proxy, req: &[u8]) -> (Vec<u8>, bool) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(OPEN_TIMEOUT)).unwrap();
    c.write_all(req).expect("write");
    let mut got = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        if response_complete(&got) {
            break;
        }
        match c.read(&mut b) {
            Ok(0) => break, // closed before the response was complete
            Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    // Probe for an open connection: a timeout means the proxy kept it open, an EOF that it
    // closed it. Rust reports an expired read timeout as either `TimedOut` or `WouldBlock`,
    // so both mean "no data yet, connection still open".
    let open = match c.read(&mut b) {
        Ok(0) => false,
        Err(e)
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock =>
        {
            true
        }
        Ok(n) => {
            got.extend_from_slice(&b[..n]);
            false
        }
        Err(_) => false,
    };
    (got, open)
}

/// The status line of a response, and whether it carries a `connection: close` header.
fn status_and_close(got: &[u8]) -> (String, bool) {
    let head = std::str::from_utf8(got).unwrap_or("");
    let status = head.lines().next().unwrap_or("");
    let close = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("connection: close"));
    (status.to_string(), close)
}

/// Asserts the exchange produced `want_status`, with `want_close` `connection: close` headers
/// and the connection in the `want_open` state.
fn assert_exchange(name: &str, p: &Proxy, req: &[u8], want_status: &str, want_close: bool, want_open: bool) {
    let (got, open) = exchange(p, req);
    let (status, close) = status_and_close(&got);
    assert_eq!(status, want_status, "{name}: status");
    assert_eq!(close, want_close, "{name}: connection: close");
    assert_eq!(open, want_open, "{name}: connection open");
}

// ---------------------------------------------------------------------------
// P: `h1-accept-payload-with-any-method`
// ---------------------------------------------------------------------------

/// P1: without the keyword, a HTTP/1.0 `GET` with a body is refused with 413 and the
/// connection is closed.
#[test]
fn p1_get_http10_body_rejected() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start("", SERVER_RESP_200, seen);
    let req = b"GET / HTTP/1.0\r\ncontent-length: 3\r\n\r\nabc";
    assert_exchange("P1", &p, req, "HTTP/1.1 413 Payload Too Large", false, false);
}

/// P2: with the keyword, the same request is accepted and forwarded (200), with
/// `connection: close` (HTTP/1.0) and the connection closed.
#[test]
fn p2_get_http10_body_accepted() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start("  h1-accept-payload-with-any-method\n", SERVER_RESP_200, seen);
    let req = b"GET / HTTP/1.0\r\ncontent-length: 3\r\n\r\nabc";
    assert_exchange("P2", &p, req, "HTTP/1.1 200 OK", true, false);
}

/// P3: without the keyword, a HTTP/1.0 `DELETE` with a body is refused with 413 and the
/// connection is closed.
#[test]
fn p3_delete_http10_body_rejected() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start("", SERVER_RESP_200, seen);
    let req = b"DELETE / HTTP/1.0\r\ncontent-length: 3\r\n\r\nabc";
    assert_exchange("P3", &p, req, "HTTP/1.1 413 Payload Too Large", false, false);
}

/// P4: with the keyword, the same request is accepted and forwarded (200), with
/// `connection: close` (HTTP/1.0) and the connection closed.
#[test]
fn p4_delete_http10_body_accepted() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start("  h1-accept-payload-with-any-method\n", SERVER_RESP_200, seen);
    let req = b"DELETE / HTTP/1.0\r\ncontent-length: 3\r\n\r\nabc";
    assert_exchange("P4", &p, req, "HTTP/1.1 200 OK", true, false);
}

/// P5: a HTTP/1.1 `GET` with a body is accepted (200) and the connection stays open.
#[test]
fn p5_get_http11_body_accepted() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start("", SERVER_RESP_200, seen);
    let req = b"GET / HTTP/1.1\r\nhost: x\r\ncontent-length: 3\r\n\r\nabc";
    assert_exchange("P5", &p, req, "HTTP/1.1 200 OK", false, true);
}

// ---------------------------------------------------------------------------
// T: `h1-do-not-close-on-insecure-transfer-encoding`
// ---------------------------------------------------------------------------

/// T1: without the keyword, a request with both `Transfer-Encoding` and `Content-Length` is
/// sanitized (CL dropped) but the client connection is closed after the response.
#[test]
fn t1_insecure_te_close() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start("", SERVER_RESP_200, seen);
    let req = INSECURE_POST;
    assert_exchange("T1", &p, &req, "HTTP/1.1 200 OK", true, false);
}

/// T2: with the keyword, the same request is sanitized (CL dropped) but the client
/// connection stays open.
#[test]
fn t2_insecure_te_keep_open() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start(
        "  h1-do-not-close-on-insecure-transfer-encoding\n",
        SERVER_RESP_200,
        seen,
    );
    let req = INSECURE_POST;
    assert_exchange("T2", &p, &req, "HTTP/1.1 200 OK", false, true);
}

/// T3: with the keyword, the server receives `transfer-encoding: chunked` and no
/// `content-length` (the CL is still dropped).
#[test]
fn t3_insecure_te_server_sees_no_cl() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start(
        "  h1-do-not-close-on-insecure-transfer-encoding\n",
        SERVER_RESP_200,
        Arc::clone(&seen),
    );
    let req = INSECURE_POST;
    let (got, open) = exchange(&p, &req);
    let (status, close) = status_and_close(&got);
    assert_eq!(status, "HTTP/1.1 200 OK", "T3: status");
    assert_eq!(close, false, "T3: connection: close");
    assert!(open, "T3: connection open");
    let guard = seen.lock().unwrap();
    let got = String::from_utf8_lossy(&guard);
    let lower = got.to_ascii_lowercase();
    assert!(lower.contains("transfer-encoding: chunked"), "T3: server saw transfer-encoding: chunked");
    assert!(!lower.contains("content-length"), "T3: server did not see content-length");
}

/// T4: a server response carrying both `content-length` and `transfer-encoding` is relayed
/// (200) and the client connection stays open.
#[test]
fn t4_server_response_cl_and_te() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = start("", SERVER_RESP_200_CLEN_TE, seen);
    let req = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";
    assert_exchange("T4", &p, req, "HTTP/1.1 200 OK", false, true);
}

// ---------------------------------------------------------------------------
// L: config load
// ---------------------------------------------------------------------------

/// L1: `h1-accept-payload-with-any-method` does not accept an argument.
#[test]
fn l1_accept_payload_rejects_argument() {
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
            "global\n  h1-accept-payload-with-any-method foo\n  defaults\n  mode http\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin)
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .output()
        .expect("run");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(
        text.contains("'h1-accept-payload-with-any-method' cannot handle unexpected argument 'foo'"),
        "L1: unexpected output: {text}"
    );
}

/// L2: `h1-do-not-close-on-insecure-transfer-encoding` does not accept an argument.
#[test]
fn l2_do_not_close_rejects_argument() {
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
            "global\n  h1-do-not-close-on-insecure-transfer-encoding foo\n  defaults\n  mode http\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin)
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .output()
        .expect("run");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(
        text.contains("'h1-do-not-close-on-insecure-transfer-encoding' cannot handle unexpected argument 'foo'"),
        "L2: unexpected output: {text}"
    );
}
