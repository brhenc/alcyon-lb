// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-request early-hint <name> <fmt>`: while the request is still being processed, the
//! proxy sends a `103 Early Hints` interim response to the client carrying one header
//! `<name>: <value>`, where `<value>` is a log-format string evaluated on the request.
//!
//! Every expected value was measured on the reference binary, `HAProxy 3.5-dev11`
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`), on 2026-11-29:
//!
//! * configuration A (frontend rules), the origin answers `200` to everything:
//!   * `GET /one`  -> `103` with `link: </style.css>; rel=preload; as=style`, then the `200`;
//!   * `GET /two`  -> two `103`s (each rule is conditional, so each ends its own `103`):
//!     `link: </a.js>; rel=preload`, then `link: </b.js>; rel=preload`; then the `200`;
//!   * `GET /fmt` with `x-a: v` -> a `103` with `x-fmt: /fmt-v`, then the `200`;
//!   * `GET /split` -> a `103` with `link: </c.js>`, a `103` with `link: </d.js>`, then the `200`;
//!   * `GET /deny` -> a `103` with `link: </e.js>`, then the `403`;
//!   * `GET /one HTTP/1.0` -> no `103`, only the `200`;
//!   * `GET /none` -> no `103`, only the `200`;
//! * configuration B (backend rules, unconditional):
//!   * `GET /m`, then `GET /m2` on the same keep-alive connection -> for each request, one
//!     `103` with `link: </a.js>`, `link: </b.js>`, `x-other: 1` (in that order), then its `200`;
//!   * `GET /be` -> a `103` with `link: </be.js>`, then the `200`;
//!   * `GET /m` over HTTP/2 (prior knowledge) -> a HEADERS frame with `:status 103` and the
//!     three headers, then the `200`.
//! * Errors at load (`haproxy -c`; the text after `parsing [<file>:<line>] : `):
//!   * `http-request early-hint` -> "expects exactly 2 arguments.";
//!   * `http-request early-hint link` -> same;
//!   * `http-request early-hint link "%[bogus]"` -> "unknown fetch method 'bogus'";
//!   * `http-response early-hint link "</a>"` -> refused, and the text names `early-hint`.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same rows against `HAProxy`: it passes all.
//!
//! Header names are compared case-insensitively: the reference writes them in lower case on
//! HTTP/1, Alcyon keeps the case as configured (by design). Values are compared exactly.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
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

/// Starts the proxy (the oracle when `T281_ORACLE` is set) with the frontend lines `lines`
/// and one backend server on `srv`. The global section carries `thread-groups 1`: the
/// oracle otherwise shards each bind into several listeners on a many-CPU host; Alcyon
/// accepts `1` (it refuses only values above 1).
fn start(lines: &str, srv: SocketAddr) -> Proxy {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n{lines}\
         \n  default_backend be\nbackend be\n  server s1 {srv}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{cfg}");
    Proxy { child, fe, _cfg: f }
}

/// A keep-alive HTTP/1 server that answers every request with `200` and body `ok`.
fn server() -> SocketAddr {
    let ls = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = ls.local_addr().expect("addr");
    thread::spawn(move || {
        for c in ls.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                    let head = std::str::from_utf8(&buf[..head_end]).expect("ascii head");
                    let content_length = head
                        .split("\r\n")
                        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim()))
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    let body_end = head_end + 4 + content_length;
                    while buf.len() < body_end {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                    if c.write_all(resp).is_err() {
                        return;
                    }
                    buf.drain(..body_end);
                }
            });
        }
    });
    addr
}

/// One parsed HTTP response: its status code and its headers (names case-insensitive,
/// values as sent).
#[derive(Debug)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
}

/// Splits `raw` into the whole responses it contains (a bodyless 103, or a body of the
/// announced `content-length`), in order.
fn parse_responses(raw: &str) -> Vec<Response> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let Some(head_end) = rest.find("\r\n\r\n") else {
            break;
        };
        let head = &rest[..head_end];
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or("");
        let status = status
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if let Some((n, v)) = line.split_once(':') {
                headers.push((n.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let content_length = headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .map(|(_, v)| v.parse::<usize>().unwrap_or(0))
            .unwrap_or(0);
        out.push(Response { status, headers });
        let next = head_end + 4 + content_length;
        if next > rest.len() {
            break;
        }
        rest = &rest[next..];
    }
    out
}

/// The value of the header named `name` in `resp` (case-insensitive), or `None`.
fn header<'a>(resp: &'a Response, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Sends `GET path` (with `extra` headers, and `Connection: close` when `close`) and
/// reads the whole reply (the connection is closed by the proxy).
fn get_close(fe: SocketAddr, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut s = TcpStream::connect(fe).expect("connect");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n");
    for (n, v) in extra {
        req.push_str(&format!("{n}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("write");
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).expect("read");
    buf
}

// configuration A: frontend rules.
const FE_A: &str = "  http-request early-hint link \"</style.css>; rel=preload; as=style\" if { path_beg /one }\
    \n  http-request early-hint link \"</a.js>; rel=preload\" if { path_beg /two }\
    \n  http-request early-hint link \"</b.js>; rel=preload\" if { path_beg /two }\
    \n  http-request early-hint x-fmt \"%[path]-%[req.hdr(x-a)]\" if { path_beg /fmt }\
    \n  http-request early-hint link \"</c.js>\" if { path_beg /split }\
    \n  http-request set-header x-mid 1 if { path_beg /split }\
    \n  http-request early-hint link \"</d.js>\" if { path_beg /split }\
    \n  http-request early-hint link \"</e.js>\" if { path_beg /deny }\
    \n  http-request deny if { path_beg /deny }";

#[test]
fn one_103_when_one_unconditional_hint_matches() {
    let p = start(FE_A, server());
    let raw = get_close(p.fe, "/one", &[]);
    let r = parse_responses(&String::from_utf8_lossy(&raw));
    assert_eq!(r.len(), 2, "expected a 103 and a 200, got {r:?}");
    assert_eq!(r[0].status, 103);
    assert_eq!(header(&r[0], "link"), Some("</style.css>; rel=preload; as=style"));
    assert_eq!(r[1].status, 200);
}

#[test]
fn two_conditional_hints_send_two_103s() {
    let p = start(FE_A, server());
    let raw = get_close(p.fe, "/two", &[]);
    let r = parse_responses(&String::from_utf8_lossy(&raw));
    assert_eq!(r.len(), 3, "expected two 103s and a 200, got {r:?}");
    assert_eq!(r[0].status, 103);
    assert_eq!(header(&r[0], "link"), Some("</a.js>; rel=preload"));
    assert_eq!(r[1].status, 103);
    assert_eq!(header(&r[1], "link"), Some("</b.js>; rel=preload"));
    assert_eq!(r[2].status, 200);
}

#[test]
fn a_fmt_hint_evaluates_on_the_request() {
    let p = start(FE_A, server());
    let raw = get_close(p.fe, "/fmt", &[("x-a", "v")]);
    let r = parse_responses(&String::from_utf8_lossy(&raw));
    assert_eq!(r.len(), 2, "got {r:?}");
    assert_eq!(r[0].status, 103);
    assert_eq!(header(&r[0], "x-fmt"), Some("/fmt-v"));
    assert_eq!(r[1].status, 200);
}

#[test]
fn a_set_header_between_hints_splits_the_103s() {
    let p = start(FE_A, server());
    let raw = get_close(p.fe, "/split", &[]);
    let r = parse_responses(&String::from_utf8_lossy(&raw));
    assert_eq!(r.len(), 3, "got {r:?}");
    assert_eq!(r[0].status, 103);
    assert_eq!(header(&r[0], "link"), Some("</c.js>"));
    assert_eq!(r[1].status, 103);
    assert_eq!(header(&r[1], "link"), Some("</d.js>"));
    assert_eq!(r[2].status, 200);
}

#[test]
fn a_hint_before_a_deny_is_still_sent() {
    let p = start(FE_A, server());
    let raw = get_close(p.fe, "/deny", &[]);
    let r = parse_responses(&String::from_utf8_lossy(&raw));
    assert_eq!(r.len(), 2, "got {r:?}");
    assert_eq!(r[0].status, 103);
    assert_eq!(header(&r[0], "link"), Some("</e.js>"));
    assert_eq!(r[1].status, 403);
}

#[test]
fn no_103_for_http_1_0() {
    let p = start(FE_A, server());
    let mut s = TcpStream::connect(p.fe).expect("connect");
    s.write_all(b"GET /one HTTP/1.0\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).expect("read");
    let r = parse_responses(&String::from_utf8_lossy(&buf));
    assert_eq!(r.len(), 1, "got {r:?}");
    assert_eq!(r[0].status, 200);
}

#[test]
fn no_103_when_no_hint_matches() {
    let p = start(FE_A, server());
    let raw = get_close(p.fe, "/none", &[]);
    let r = parse_responses(&String::from_utf8_lossy(&raw));
    assert_eq!(r.len(), 1, "got {r:?}");
    assert_eq!(r[0].status, 200);
}

/// Configuration B: the `early-hint` rules live in the backends (unconditional). `GET /be`
/// is routed to `backend bk`; everything else to `backend b`.
fn start_backend(srv: SocketAddr) -> Proxy {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  use_backend bk if {{ path_beg /be }}\n  default_backend b\n\
         backend b\n  http-request early-hint link \"</a.js>\"\n  http-request early-hint link \"</b.js>\"\n  http-request early-hint x-other \"1\"\n  server s1 {srv}\n\
         backend bk\n  http-request early-hint link \"</be.js>\"\n  server s1 {srv}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{cfg}");
    Proxy { child, fe, _cfg: f }
}

#[test]
fn backend_hints_go_to_every_request_on_keep_alive() {
    let p = start_backend(server());
    let mut s = TcpStream::connect(p.fe).expect("connect");
    // first request, keep the connection open
    s.write_all(b"GET /m HTTP/1.1\r\nHost: x\r\n\r\n").expect("write");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    // read until the first request's 103 and 200 are both in (two responses)
    let deadline = Instant::now() + Duration::from_secs(5);
    while parse_responses(&String::from_utf8_lossy(&buf)).len() < 2 && Instant::now() < deadline {
        match s.read(&mut tmp) {
            Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    // second request, then close
    s.write_all(b"GET /m2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    while Instant::now() < deadline {
        if parse_responses(&String::from_utf8_lossy(&buf)).len() >= 4 {
            break;
        }
        match s.read(&mut tmp) {
            Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    let r = parse_responses(&String::from_utf8_lossy(&buf));
    assert_eq!(r.len(), 4, "got {r:?}");
    for (i, resp) in r.iter().enumerate() {
        if i % 2 == 0 {
            assert_eq!(resp.status, 103, "response {i}: {r:?}");
            // the three headers of one 103, in order
            assert_eq!(
                resp.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect::<Vec<_>>(),
                vec![("link", "</a.js>"), ("link", "</b.js>"), ("x-other", "1")]
            );
        } else {
            assert_eq!(resp.status, 200, "response {i}: {r:?}");
        }
    }
}

#[test]
fn backend_hint_with_condition_matches_its_path() {
    let p = start_backend(server());
    let raw = get_close(p.fe, "/be", &[]);
    let r = parse_responses(&String::from_utf8_lossy(&raw));
    assert_eq!(r.len(), 2, "got {r:?}");
    assert_eq!(r[0].status, 103);
    assert_eq!(header(&r[0], "link"), Some("</be.js>"));
    assert_eq!(r[1].status, 200);
}

// --------------------------------------------------------------------------- H2

fn frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
    f.extend_from_slice(&sid.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn block(list: &[(&str, &str)]) -> Vec<u8> {
    list.iter()
        .flat_map(|(n, v)| {
            let mut f = vec![0, n.len() as u8];
            f.extend_from_slice(n.as_bytes());
            f.push(v.len() as u8);
            f.extend_from_slice(v.as_bytes());
            f
        })
        .collect()
}

type Frame = (u8, u8, u32, Vec<u8>);

/// The frames of stream 1 up to its END_STREAM (or 5 s).
fn read_stream_1(s: &mut TcpStream) -> Vec<Frame> {
    let (mut out, mut buf, mut tmp) = (Vec::new(), Vec::new(), [0u8; 4096]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        while buf.len() >= 9 {
            let len = (usize::from(buf[0]) << 16) | (usize::from(buf[1]) << 8) | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let id = u32::from_be_bytes([buf[5] & 0x7f, buf[6], buf[7], buf[8]]);
            let f = (buf[3], buf[4], id, buf[9..9 + len].to_vec());
            buf.drain(..9 + len);
            let end = f.2 == 1 && matches!(f.0, 0 | 1) && f.1 & 1 != 0;
            out.push(f);
            if end {
                return out;
            }
        }
        match s.read(&mut tmp) {
            Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => {}
        }
    }
    out
}

fn connect(fe: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
    s.write_all(&frame(4, 0, 0, &[])).expect("settings");
    s.write_all(&frame(4, 1, 0, &[])).expect("ack");
    s
}

fn get(path: &str) -> Vec<u8> {
    let l = vec![(":method", "GET"), (":scheme", "http"), (":authority", "x"), (":path", path)];
    frame(1, 5, 1, &block(&l))
}

/// The stream's HEADERS and DATA frames as `H end=<0|1> name: value, ..` and `D end=<0|1> <text>`.
fn shape(frames: &[Frame]) -> Vec<String> {
    let mut dec = alcyon_proto::hpack::HpackDecoder::new();
    frames
        .iter()
        .filter(|f| f.2 == 1 && matches!(f.0, 0 | 1))
        .map(|f| {
            let end = f.1 & 1;
            if f.0 == 1 {
                let fields = dec.decode(&f.3).expect("a header block");
                format!("H end={end} {}", fields.iter().map(|h| format!("{}: {}", h.name, h.value)).collect::<Vec<_>>().join(", "))
            } else {
                format!("D end={end} {}", String::from_utf8_lossy(&f.3))
            }
        })
        .collect()
}

fn h2_proxy(srv: SocketAddr) -> Proxy {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe} proto h2\n  default_backend b\n\
         backend b\n  http-reuse never\n  http-request early-hint link \"</a.js>\"\
         \n  http-request early-hint link \"</b.js>\"\
         \n  http-request early-hint x-other \"1\"\
         \n  server s1 {srv}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{cfg}");
    Proxy { child, fe, _cfg: f }
}

#[test]
fn an_early_hint_is_an_interim_headers_on_h2() {
    let p = h2_proxy(server());
    let mut s = connect(p.fe);
    s.write_all(&get("/m")).expect("request");
    let f = read_stream_1(&mut s);
    let sh = shape(&f);
    assert_eq!(
        sh,
        [
            "H end=0 :status: 103, link: </a.js>, link: </b.js>, x-other: 1",
            "H end=0 :status: 200, content-length: 2",
            "D end=1 ok"
        ],
        "{sh:?}"
    );
}

// --------------------------------------------------------------------------- load errors

/// `bin -c -f <cfg>`: (exit code, stdout + stderr).
fn check(cfg: &str) -> (Option<i32>, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run -c");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.code(), text)
}

const LOAD_HEAD: &str = "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:1\n";

#[test]
fn load_rejects_rules_with_the_wrong_number_of_arguments() {
    for rule in ["http-request early-hint", "http-request early-hint link"] {
        let (code, text) = check(&format!("{LOAD_HEAD}  {rule}\n  default_backend b\nbackend b\n  server s1 127.0.0.1:1\n"));
        assert!(code.is_none() || code.unwrap() != 0, "expected a load failure for {rule}, got {code:?}");
        assert!(text.contains("expects exactly 2 arguments"), "for {rule}, got: {text}");
    }
}

#[test]
fn load_rejects_an_unknown_fetch_in_a_hint() {
    let (code, text) = check(&format!("{LOAD_HEAD}  http-request early-hint link \"%[bogus]\"\n  default_backend b\nbackend b\n  server s1 127.0.0.1:1\n"));
    assert!(code.is_none() || code.unwrap() != 0, "expected a load failure, got {code:?}");
    assert!(text.contains("unknown fetch method 'bogus'"), "got: {text}");
}

#[test]
fn load_rejects_early_hint_in_http_response() {
    let (code, text) = check(&format!("{LOAD_HEAD}  http-response early-hint link \"</a>\"\n  default_backend b\nbackend b\n  server s1 127.0.0.1:1\n"));
    assert!(code.is_none() || code.unwrap() != 0, "expected a load failure, got {code:?}");
    assert!(text.contains("early-hint"), "got: {text}");
}

// --------------------------------------------------------------------------- review rows

/// Configuration A's rules on an HTTP/2 (`proto h2`) frontend.
fn h2_start_a(srv: SocketAddr) -> Proxy {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe} proto h2\n{FE_A}\n  default_backend be\n\
         backend be\n  server s1 {srv}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin()).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{cfg}");
    Proxy { child, fe, _cfg: f }
}

/// The `:status` of each HEADERS frame of stream 1, and the first one's other fields.
fn h2_statuses(sh: &[String]) -> Vec<String> {
    sh.iter().filter(|l| l.starts_with("H ")).map(|l| l.split(", ").next().unwrap_or("").to_string()).collect()
}

/// Review: a hint before a `deny` reaches an HTTP/2 client too (row 5 over h2): the 103
/// HEADERS, then the 403. Measured on the oracle.
#[test]
fn h2_a_hint_before_a_deny_is_still_sent() {
    let p = h2_start_a(server());
    let mut s = connect(p.fe);
    s.write_all(&get("/deny")).expect("request");
    let sh = shape(&read_stream_1(&mut s));
    assert_eq!(h2_statuses(&sh), ["H end=0 :status: 103", "H end=0 :status: 403"], "{sh:?}");
    assert_eq!(sh[0], "H end=0 :status: 103, link: </e.js>", "{sh:?}");
}

/// Review: two conditional hints are two 103 HEADERS on HTTP/2 (row 2 over h2).
#[test]
fn h2_two_conditional_hints_send_two_103s() {
    let p = h2_start_a(server());
    let mut s = connect(p.fe);
    s.write_all(&get("/two")).expect("request");
    let sh = shape(&read_stream_1(&mut s));
    assert_eq!(
        sh.iter().filter(|l| l.starts_with("H ")).cloned().collect::<Vec<_>>(),
        [
            "H end=0 :status: 103, link: </a.js>; rel=preload",
            "H end=0 :status: 103, link: </b.js>; rel=preload",
            "H end=0 :status: 200, content-length: 2",
        ],
        "{sh:?}"
    );
}

const BIG: usize = 32 << 20;

/// A keep-alive origin: `/big` answers a 32 MiB body, anything else `200 ok`.
fn big_server() -> SocketAddr {
    let ls = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = ls.local_addr().expect("addr");
    thread::spawn(move || {
        for c in ls.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let big = buf.starts_with(b"GET /big ");
                    buf.drain(..end);
                    let ok = if big {
                        let body = vec![b'x'; BIG];
                        c.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {BIG}\r\n\r\n").as_bytes()).is_ok() && c.write_all(&body).is_ok()
                    } else {
                        c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").is_ok()
                    };
                    if !ok {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Review: a hint for a pipelined request does not cut the response still going out
/// before it. The client sends `GET /big` and `GET /one` together and reads nothing for a
/// while: it must then receive the whole 32 MiB `200`, the 103, and the second `200`.
#[test]
fn a_pipelined_hint_waits_for_the_response_before_it() {
    let p = start(FE_A, big_server());
    let mut s = TcpStream::connect(p.fe).expect("connect");
    s.write_all(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\nGET /one HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    thread::sleep(Duration::from_millis(1500));
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a first head") + 4;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let rest = &raw[(head_end + BIG).min(raw.len())..];
    let rest = String::from_utf8_lossy(rest);
    let r = parse_responses(&rest);
    assert_eq!(r.iter().map(|x| x.status).collect::<Vec<_>>(), [103, 200], "{} bytes in all; after the big body: {:?}", raw.len(), &rest[..rest.len().min(300)]);
}
