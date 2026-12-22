// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `acceptable-http-request-violations` / `acceptable-http-response-violations`
//! (global, HAProxy 3.6): which HTTP/1 violations the `accept-unsafe-violations-in-http-*`
//! options are allowed to relax.
//!
//! The two directives take a comma list of violation names, each optionally prefixed
//! with `+` (add) or `-` (remove); a bare list replaces the current set. By default the
//! set is `all`, so an `accept-unsafe` option alone relaxes every violation. The bits
//! are consulted only when the matching `accept-unsafe-violations-in-http-request`
//! (frontend) or `accept-unsafe-violations-in-http-response` (backend) option is set:
//! with the option set and a violation outside the acceptable set, a request is
//! answered `400` and a response `502`; with the violation in the set, it is
//! forwarded.
//!
//! Each test below runs one violation twice, with the `accept-unsafe` option set:
//! once with `<directive> none` (the violation must be refused) and once with
//! `<directive> none` followed by `<directive> +<violation>` (the same request or
//! response must be forwarded). The two runs differ by that one bit only, so a proxy
//! that ignores the directives (or accepts them all) fails every test.
//!
//! Every expected value was measured on HAProxy 3.6-dev1-c28e778eb. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against HAProxy: they all pass.
//! On HAProxy 3.5-dev11 the tests for `nul-in-header-value` (both directions),
//! response `invalid-version-string`, `trace-with-content` and
//! `http-1.0-status-1xx` fail: dev11 tests the NUL bit against the wrong mask, reads
//! the request set for response versions, and does not define the last two names.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

const REQ_OPT: &str = "option accept-unsafe-violations-in-http-request\n";
const RES_OPT: &str = "option accept-unsafe-violations-in-http-response\n";

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A backend that reads the request head (and any `Content-Length` body), then answers
/// with `canned` when given, else `200` with an empty body. Then it closes.
fn backend(canned: Option<&'static [u8]>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let mut want_body = 0usize;
                for line in head.split(|&b| b == b'\n').skip(1) {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix(b"content-length:") {
                        want_body = std::str::from_utf8(rest.trim_ascii()).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                    }
                }
                // Bytes already read past the blank line belong to the body.
                let mut body = head.split_off(head.windows(4).position(|w| w == b"\r\n\r\n").map_or(head.len(), |i| i + 4));
                while body.len() < want_body {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&buf[..n]),
                    }
                }
                let resp: &[u8] = match canned {
                    Some(c) => c,
                    None => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                };
                let _ = s.write_all(resp);
                let _ = s.flush();
            });
        }
    });
    addr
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

/// Starts the proxy (Alcyon, or the oracle when `T281_ORACLE` is set) with `global`
/// lines in `global`, the request option on the frontend when `fe_opt`, the response
/// option on the backend when `be_opt`, behind the given backend.
fn start(be: SocketAddr, global: &str, fe_opt: bool, be_opt: bool) -> Proxy {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n{global}\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend f\n  bind {fe}\n{}  default_backend b\n\
         backend b\n{}  server s {be}\n",
        if fe_opt { REQ_OPT } else { "" },
        if be_opt { RES_OPT } else { "" },
    );
    let mut file = NamedTempFile::new().expect("tmp");
    file.write_all(cfg.as_bytes()).expect("write config");
    let child = common::alcyon_command(bin())
        .arg("-f")
        .arg(file.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let mut proxy = Proxy { child, fe, _cfg: file };
    // A refused config exits at once: fail fast instead of waiting out `wait_listening`.
    for _ in 0..20 {
        if let Ok(Some(status)) = proxy.child.try_wait() {
            panic!("proxy exited before listening ({status}) for global lines:\n{global}");
        }
        if TcpStream::connect(proxy.fe).is_ok() {
            return proxy;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(common::wait_listening(proxy.fe), "never listened on {} for global lines:\n{global}", proxy.fe);
    proxy
}

/// Sends `req` and collects whatever comes back until the proxy closes or the read
/// times out (an upgraded connection may stay open; the status line is already in).
fn exchange(p: &Proxy, req: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c.write_all(req).expect("write");
    let _ = c.flush();
    let mut got = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

fn first_line(got: &[u8]) -> String {
    let end = got.windows(2).position(|w| w == b"\r\n").unwrap_or(got.len());
    String::from_utf8_lossy(&got[..end]).into_owned()
}

/// One violation class, twice: with `<directive> none` the client must get
/// `want_none` as its status line; with `<directive> none` then
/// `<directive> +<violation>` it must get `want_plus` (a prefix of the status line),
/// or, when `plus_contains` is set, the received bytes must contain that slice
/// (for the HTTP/1.0 `1xx` case, where the accepted answer starts with a `103`
/// interim response and the final `200` follows it).
fn assert_pair(
    name: &str,
    kind: &str,
    violation: &str,
    req: &[u8],
    canned: Option<&'static [u8]>,
    want_none: &str,
    want_plus: &str,
    plus_contains: Option<&'static [u8]>,
) {
    let kw = if kind == "req" {
        "acceptable-http-request-violations"
    } else {
        "acceptable-http-response-violations"
    };
    let (fe_opt, be_opt) = if kind == "req" { (true, false) } else { (false, true) };

    let be = backend(canned);
    let p = start(be, &format!("  {kw} none\n"), fe_opt, be_opt);
    let got = exchange(&p, req);
    assert!(
        first_line(&got).starts_with(want_none),
        "{name} with `{kw} none`: want status line starting {want_none:?}, got {:?}",
        first_line(&got)
    );
    drop(p);

    let be = backend(canned);
    let p = start(be, &format!("  {kw} none\n  {kw} +{violation}\n"), fe_opt, be_opt);
    let got = exchange(&p, req);
    match plus_contains {
        Some(needle) => assert!(
            got.windows(needle.len()).any(|w| w == needle),
            "{name} with `{kw} none` + `+{violation}`: want received bytes to contain {needle:?}, got {got:?}"
        ),
        None => assert!(
            first_line(&got).starts_with(want_plus),
            "{name} with `{kw} none` + `+{violation}`: want status line starting {want_plus:?}, got {:?}",
            first_line(&got)
        ),
    }
}

// ---- request violations (frontend option, acceptable-http-request-violations) ----

#[test]
fn req_fragment_in_url() {
    assert_pair(
        "fragment-in-url",
        "req",
        "fragment-in-url",
        b"GET /a#b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_non_ascii_in_url() {
    assert_pair(
        "non-ascii-in-url",
        "req",
        "non-ascii-in-url",
        b"GET /a\xe9 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_non_token_in_header_name() {
    assert_pair(
        "non-token-in-header-name (request)",
        "req",
        "non-token-in-header-name",
        b"GET / HTTP/1.1\r\nHost: x\r\na(b: 1\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_nul_in_header_value() {
    assert_pair(
        "nul-in-header-value (request)",
        "req",
        "nul-in-header-value",
        b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x00b\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_unparsable_authority() {
    // No Host header: a Host would itself be rejected for the `,` (unconditionally),
    // and a clean Host would trip the mismatch check instead.
    assert_pair(
        "unparsable-authority",
        "req",
        "unparsable-authority",
        b"GET http://a,b/ HTTP/1.1\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_invalid_connect_authority() {
    assert_pair(
        "invalid-connect-authority",
        "req",
        "invalid-connect-authority",
        b"CONNECT a HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_empty_authority_host() {
    // No Host header, so the mismatch check (empty authority vs Host) is not what
    // refuses the request.
    assert_pair(
        "empty-authority-host",
        "req",
        "empty-authority-host",
        b"GET http:/// HTTP/1.1\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_mismatch_authority_host() {
    assert_pair(
        "mismatch-authority-host",
        "req",
        "mismatch-authority-host",
        b"GET http://a/ HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_invalid_version_string() {
    assert_pair(
        "invalid-version-string (request)",
        "req",
        "invalid-version-string",
        b"GET / HTTP/1.10\r\nHost: x\r\nConnection: close\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_invalid_websocket_key() {
    // A websocket upgrade with no Sec-WebSocket-Key; the backend echoes a plain 200.
    assert_pair(
        "invalid-websocket-key (request)",
        "req",
        "invalid-websocket-key",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn req_trace_with_content() {
    assert_pair(
        "trace-with-content",
        "req",
        "trace-with-content",
        b"TRACE / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        None,
        "HTTP/1.1 400",
        "HTTP/1.1 200",
        None,
    );
}

// ---- response violations (backend option, acceptable-http-response-violations) ----

#[test]
fn res_long_status_code() {
    assert_pair(
        "long-status-code",
        "res",
        "long-status-code",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        Some(b"HTTP/1.1 2000 OK\r\nContent-Length: 2\r\n\r\nok"),
        "HTTP/1.1 502",
        "HTTP/1.1 2000",
        None,
    );
}

#[test]
fn res_short_status_code() {
    assert_pair(
        "short-status-code",
        "res",
        "short-status-code",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        Some(b"HTTP/1.1 20 OK\r\nContent-Length: 2\r\n\r\nok"),
        "HTTP/1.1 502",
        "HTTP/1.1 20",
        None,
    );
}

#[test]
fn res_non_token_in_header_name() {
    assert_pair(
        "non-token-in-header-name (response)",
        "res",
        "non-token-in-header-name",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        Some(b"HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 2\r\n\r\nok"),
        "HTTP/1.1 502",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn res_nul_in_header_value() {
    assert_pair(
        "nul-in-header-value (response)",
        "res",
        "nul-in-header-value",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        Some(b"HTTP/1.1 200 OK\r\nX-A: a\x00b\r\nContent-Length: 2\r\n\r\nok"),
        "HTTP/1.1 502",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn res_inconsistent_transfer_encoding() {
    assert_pair(
        "inconsistent-transfer-encoding",
        "res",
        "inconsistent-transfer-encoding",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        Some(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"),
        "HTTP/1.1 502",
        "HTTP/1.1 200",
        None,
    );
}

#[test]
fn res_invalid_version_string() {
    assert_pair(
        "invalid-version-string (response)",
        "res",
        "invalid-version-string",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        Some(b"HTTP/1.10 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        "HTTP/1.1 502",
        "HTTP/1.10 200",
        None,
    );
}

#[test]
fn res_http_1_0_status_1xx() {
    // HTTP/1.0 client, backend answers 103 then a final 200. Accepted: both are
    // forwarded; refused: the proxy answers 502 and the 103 never reaches the client.
    assert_pair(
        "http-1.0-status-1xx",
        "res",
        "http-1.0-status-1xx",
        b"GET / HTTP/1.0\r\nHost: x\r\n\r\n",
        Some(b"HTTP/1.0 103 Early Hints\r\n\r\nHTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        "HTTP/1.1 502",
        "",
        Some(b"HTTP/1.0 200 OK"),
    );
}

#[test]
fn res_invalid_websocket_key() {
    // A valid upgrade request, but the backend's 101 carries no Sec-WebSocket-Accept.
    assert_pair(
        "invalid-websocket-key (response)",
        "res",
        "invalid-websocket-key",
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        Some(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"),
        "HTTP/1.1 502",
        "HTTP/1.1 101",
        None,
    );
}
