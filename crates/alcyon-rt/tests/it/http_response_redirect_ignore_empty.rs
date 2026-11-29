// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-response redirect ... ignore-empty`
//!
//! When the `location <fmt>` format of an `http-response redirect` rule evaluates to the empty
//! string, `ignore-empty` makes the rule skip itself: processing continues with the remaining
//! `http-response` rules and the response is forwarded, instead of replying with a redirect
//! whose `Location:` is empty. `http-request redirect` already had this; the response form
//! refused it at load time (`'http-response redirect ignore-empty' is not implemented.`).
//!
//! `prefix` and `scheme` are still refused for the response form (HAProxy: `response only
//! supports redirect type 'location'.`), even with `ignore-empty`.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11. Header *names* are compared
//! case-insensitively: Alcyon preserves header case by design while HAProxy lowercases
//! response headers. Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`:
//! they pass all.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

struct Proxy {
    child: Child,
    _cfg: NamedTempFile,
    fe: SocketAddr,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A backend that answers `/go` with an `x-next: https://ex.test/dest` header and every other
/// path without it; both bodies are `ok` (2 bytes).
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let mut req = Vec::new();
                let mut b = [0u8; 65536];
                loop {
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => break,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                    let Some(_) = req.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                    // The head is complete: answer it once.
                    let req_str = String::from_utf8_lossy(&req);
                    let path = req_str.split(' ').nth(1).unwrap_or("");
                    let head = if path == "/go" {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-next: https://ex.test/dest\r\nConnection: close\r\n\r\nok"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    };
                    let _ = s.write_all(head.as_bytes());
                    return;
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                return;
            });
        }
    });
    addr
}

/// Starts the backend and the proxy with `frontend_rules` (whole lines, each ending in a
/// newline) in frontend `f` and `backend_rules` in backend `b`. Returns the proxy with the
/// frontend address.
fn start(frontend_rules: &str, backend_rules: &str) -> Proxy {
    let fe = common::reserve_addr();
    let be = server();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 2s\n  \
         timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n{frontend_rules}\n  default_backend b\n\
         backend b\n  {backend_rules}\n  server s1 {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-f").arg(cfg.path()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let (tx, _logs) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, _cfg: cfg, fe }
}

/// Sends `GET {path}` with `Connection: close` and reads the response until the proxy closes.
fn get(p: &Proxy, path: &str) -> Vec<u8> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    c.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    got
}

/// Splits a raw response into (head, body) at the first blank line.
fn split_head_body(resp: &[u8]) -> (&[u8], &[u8]) {
    match resp.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&resp[..i + 4], &resp[i + 4..]),
        None => (resp, b""),
    }
}

/// The status-line of a head.
fn status_line(head: &[u8]) -> &str {
    std::str::from_utf8(head).unwrap().lines().next().unwrap()
}

/// A header value by (case-insensitive) name, or `None` if absent.
fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    std::str::from_utf8(head)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.split_once(':').and_then(|(k, v)| {
                if k.trim().eq_ignore_ascii_case(name) {
                    Some(v.trim())
                } else {
                    None
                }
            })
        })
}

/// Asserts the status-line, every `present` header (case-insensitive), the absence of every
/// `absent` header, and the exact body.
fn assert_response(name: &str, resp: &[u8], status: &str, present: &[(&str, &str)], absent: &[&str], body: &str) {
    let (head, actual) = split_head_body(resp);
    assert_eq!(status_line(head), status, "{name}: status line");
    for (k, v) in present {
        assert_eq!(header(head, k), Some(*v), "{name}: header {k}");
    }
    for k in absent {
        assert!(header(head, k).is_none(), "{name}: header {k} should be absent");
    }
    assert_eq!(std::str::from_utf8(actual).unwrap(), body, "{name}: body");
}

#[test]
fn frontend_redirect_ignore_empty() {
    let p = start(
        "http-response redirect location %[res.hdr(x-next)] ignore-empty\n  http-response set-header x-continued yes\n",
        "",
    );
    // Row 1: /stay (no x-next) -> the rule is skipped, 200, x-continued set, no location, body ok.
    assert_response(
        "row1 /stay continue",
        &get(&p, "/stay"),
        "HTTP/1.1 200 OK",
        &[("x-continued", "yes")],
        &["location"],
        "ok",
    );
    // Row 2: /go (x-next) -> 302, location set, cache-control, x-continued skipped, empty body.
    assert_response(
        "row2 /go redirect",
        &get(&p, "/go"),
        "HTTP/1.1 302 Found",
        &[("location", "https://ex.test/dest"), ("cache-control", "no-cache")],
        &["x-continued"],
        "",
    );
}

#[test]
fn frontend_redirect_ignore_empty_307_set_cookie() {
    let p = start(
        "http-response redirect location %[res.hdr(x-next)] ignore-empty code 307 set-cookie SID=1\n  http-response set-header x-continued yes\n",
        "",
    );
    // Row 3: /stay (no x-next) -> 200, x-continued set, no set-cookie/location, body ok.
    assert_response(
        "row3 /stay continue",
        &get(&p, "/stay"),
        "HTTP/1.1 200 OK",
        &[("x-continued", "yes")],
        &["set-cookie", "location"],
        "ok",
    );
    // Row 4: /go (x-next) -> 307, location, cache-control, set-cookie, x-continued skipped, empty body.
    assert_response(
        "row4 /go redirect",
        &get(&p, "/go"),
        "HTTP/1.1 307 Temporary Redirect",
        &[
            ("location", "https://ex.test/dest"),
            ("cache-control", "no-cache"),
            ("set-cookie", "SID=1; path=/;"),
        ],
        &["x-continued"],
        "",
    );
}

#[test]
fn backend_redirect_ignore_empty() {
    let p = start(
        "",
        "http-response redirect location %[res.hdr(x-next)] ignore-empty\n",
    );
    // The rule lives in the backend section: /go redirects, /stay continues.
    assert_response(
        "backend /go redirect",
        &get(&p, "/go"),
        "HTTP/1.1 302 Found",
        &[("location", "https://ex.test/dest"), ("cache-control", "no-cache")],
        &[],
        "",
    );
    assert_response(
        "backend /stay continue",
        &get(&p, "/stay"),
        "HTTP/1.1 200 OK",
        &[],
        &["location"],
        "ok",
    );
}

#[test]
fn parser_refuses_prefix_and_scheme_with_ignore_empty() {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    for rule in [
        "http-response redirect prefix /p ignore-empty",
        "http-response redirect scheme https ignore-empty",
    ] {
        let mut cfg = NamedTempFile::new().expect("tmp");
        write!(
            cfg,
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 2s\n  \
             timeout client 5s\n  timeout server 5s\nfrontend f\n  bind 127.0.0.1:21234\n  {rule}\n  \
             default_backend be\nbackend be\n  server s1 127.0.0.1:21235\n"
        )
        .expect("write");
        let out = Command::new(&bin).arg("-c").arg("-f").arg(cfg.path()).output().expect("run");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("response only supports redirect type 'location'."),
            "{rule}: expected 'response only supports redirect type location.'; got: {combined}"
        );
    }
}
