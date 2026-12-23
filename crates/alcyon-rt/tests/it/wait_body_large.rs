// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-request wait-for-body ... use-large-buffer`: the wait uses the large buffer
//! (`tune.bufsize.large`), so a body bigger than the default buffer can be waited for.
//!
//! Every expected value below was measured on `HAProxy 3.5-dev11` on 2026-12-12, with the
//! same configurations and a raw-socket client and server. Set `T281_ORACLE=/path/to/haproxy`
//! to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n";

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(cfg: &str, srv: SocketAddr) -> (Alcyon, SocketAddr) {
    let fe = common::reserve_addr();
    let text = cfg.replace("{fe}", &fe.to_string()).replace("{srv}", &srv.to_string());
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let alcyon = Alcyon { child, _cfg: f };
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{text}");
    (alcyon, fe)
}

struct Seen {
    body: Vec<u8>,
}

struct Server {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn seen(&self) -> std::sync::MutexGuard<'_, Vec<Seen>> {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A server that records the body of each request it received.
fn server() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let log = log.clone();
            thread::spawn(move || {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = vec![0u8; 65536];
                loop {
                    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let eoh = buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(0, |p| p + 4);
                    buf.drain(..eoh);
                    // Report once the head is here, then whatever body has arrived within a
                    // short silence -- the same shape `a_full_buffer_ends_the_wait_with_what_fits` uses.
                    c.set_read_timeout(Some(Duration::from_millis(400))).ok();
                    loop {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => break,
                        }
                    }
                    let body = std::mem::take(&mut buf);
                    log.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(Seen { body });
                    if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        return;
                    }
                }
            });
        }
    });
    Server { addr, seen }
}

const BODY: usize = 100_000;
const FIRST: usize = 16_384;

fn cfg(fe_rule: &str, tune: &str) -> String {
    format!(
        "global\n  tune.bufsize 16384\n{tune}{DEFAULTS}frontend fe\n  bind {{fe}}\n  {fe_rule}\n  default_backend be\nbackend be\n  server s {{srv}}\n"
    )
}

/// The client sends the head and the first `FIRST` bytes of a `BODY`-byte body, then waits
/// 1.5 s, then sends the rest. Returns (how many requests the server saw during the wait,
/// what the client got).
fn run(cfg: &str, srv: &Server) -> (usize, String) {
    let (_i, fe) = start(cfg, srv.addr);
    let mut c = TcpStream::connect(fe).expect("connect");
    let body = vec![b'y'; BODY];
    let mut req = format!("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: {BODY}\r\n\r\n").into_bytes();
    req.extend_from_slice(&body[..FIRST]);
    c.write_all(&req).expect("send first");
    thread::sleep(Duration::from_millis(1500));
    let during_wait = srv.seen().len();
    c.write_all(&body[FIRST..]).expect("send rest");
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut resp = Vec::new();
    let mut chunk = vec![0u8; 65536];
    while let Ok(n) = c.read(&mut chunk) {
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&chunk[..n]);
    }
    (during_wait, String::from_utf8_lossy(&resp).into_owned())
}

#[test]
fn a_body_bigger_than_the_buffer_is_waited_for_with_the_large_buffer() {
    // HAProxy: the wait continues until `at-least` bytes are here, so the server sees the
    // request only once the client has sent 20000 bytes; the whole body reaches the server.
    let srv = server();
    let tune = "  tune.bufsize.large 65536\n";
    let (during_wait, resp) = run(&cfg("http-request wait-for-body time 5s at-least 20000 use-large-buffer", tune), &srv);
    assert_eq!(during_wait, 0, "the server saw the request before 20000 bytes were here");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let seen = srv.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body.len(), BODY, "the whole body reached the server");
}

#[test]
fn the_same_rule_without_the_flag_ends_the_wait_when_the_buffer_is_full() {
    // HAProxy: the wait ends when the default buffer is full (~16384 bytes), so the server
    // sees the request right after the first send.
    let srv = server();
    let (during_wait, resp) = run(&cfg("http-request wait-for-body time 5s at-least 20000", ""), &srv);
    assert_eq!(during_wait, 1, "the server did not see the request once the buffer was full");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let seen = srv.seen();
    // The wait ends when the buffer is full, so the server sees the head and the bytes that
    // fit in it; the rest streams after the client sends it.
    assert!(seen[0].body.len() < BODY, "the server saw the whole body: {:?}", seen[0].body.len());
    assert!(seen[0].body.len() >= 13000, "the server saw too few bytes: {}", seen[0].body.len());
}

// http-response wait-for-body use-large-buffer
// -----------------------------------------------------------------------------------------

/// A server that answers its first request with the `script`: byte strings sent as they
/// are, a number being a pause in milliseconds.
enum Step {
    Send(&'static [u8]),
    Pause(u64),
}

fn scripted(script: Vec<Step>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let script = Arc::new(script);
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let script = script.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                for step in script.iter() {
                    match step {
                        Step::Send(b) => {
                            if c.write_all(b).is_err() {
                                return;
                            }
                        }
                        Step::Pause(ms) => thread::sleep(Duration::from_millis(*ms)),
                    }
                }
                thread::sleep(Duration::from_millis(800));
            });
        }
    });
    addr
}

fn res_cfg(rule: &str) -> String {
    format!(
        "global\n  tune.bufsize 16384\n  tune.bufsize.large 65536\n{DEFAULTS}frontend fe\n  bind {{fe}}\n  default_backend be\nbackend be\n  {rule}\n  http-response set-header X-Len %[res.body_len]\n  server s {{srv}}\n"
    )
}

fn res_header(resp: &str, name: &str) -> Option<String> {
    resp.split("\r\n\r\n").next()?.split("\r\n").skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

fn res_get(fe: SocketAddr) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.write_all(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n").expect("send");
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut resp = Vec::new();
    let mut chunk = vec![0u8; 65536];
    while let Ok(n) = c.read(&mut chunk) {
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&resp).into_owned()
}

#[test]
fn a_response_body_bigger_than_the_buffer_is_held_with_the_large_buffer() {
    // HAProxy: the wait continues until the whole body is here, so the answer is held
    // for the pause and the client sees the whole 50000-byte body.
    let body = vec![b'y'; 50_000];
    let head_bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n".to_vec();
    let first_bytes = body[..20_000].to_vec();
    let rest_bytes = body[20_000..].to_vec();
    let script: Vec<Step> = vec![
        Step::Send(Box::leak(head_bytes.into_boxed_slice())),
        Step::Send(Box::leak(first_bytes.into_boxed_slice())),
        Step::Pause(1500),
        Step::Send(Box::leak(rest_bytes.into_boxed_slice())),
    ];
    let srv = scripted(script);
    let (_i, fe) = start(&res_cfg("http-response wait-for-body time 5s use-large-buffer"), srv);
    let resp = res_get(fe);
    assert_eq!(res_header(&resp, "x-len").as_deref(), Some("50000"), "{resp}");
    let expected = "y".repeat(50_000);
    assert!(resp.ends_with(&expected), "{resp}");
}

// What the review of the case added, measured on `HAProxy 3.6-dev1`.
// -----------------------------------------------------------------------------------------

const LARGE: &str = "  tune.bufsize.large 65536\n";

/// The rules answer with the length of the body they see.
fn len_cfg(rules: &str) -> String {
    format!(
        "global\n  tune.bufsize 16384\n{LARGE}{DEFAULTS}frontend fe\n  bind {{fe}}\n{rules}  http-request return status 200 hdr X-Len %[req.body_len]\n  default_backend be\nbackend be\n  server s {{srv}}\n"
    )
}

/// Reads one response head without a body; empty when none came within `ms`.
fn head_within(c: &mut TcpStream, ms: u64) -> String {
    c.set_read_timeout(Some(Duration::from_millis(ms))).ok();
    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut chunk) {
            Ok(n) if n > 0 => resp.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

fn x_len(resp: &str) -> usize {
    res_header(resp, "x-len").and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("no x-len: {resp:?}"))
}

/// Any address: the rules answer before a server is needed.
fn no_server() -> SocketAddr {
    "127.0.0.1:9".parse().expect("addr")
}

fn post(fe: SocketAddr, len: usize, first: usize) -> TcpStream {
    let mut c = TcpStream::connect(fe).expect("connect");
    let mut req = format!("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: {len}\r\n\r\n").into_bytes();
    req.extend_from_slice(&vec![b'y'; first]);
    c.write_all(&req).expect("send");
    c
}

#[test]
fn the_rules_after_the_wait_see_the_whole_body_from_the_large_buffer() {
    let (_i, fe) = start(&len_cfg("  http-request wait-for-body time 5s use-large-buffer\n"), no_server());
    let mut c = post(fe, 50_000, 16_384);
    assert_eq!(head_within(&mut c, 500), "", "held until the body is here");
    c.write_all(&vec![b'y'; 50_000 - 16_384]).expect("rest");
    assert_eq!(x_len(&head_within(&mut c, 4000)), 50_000);
}

#[test]
fn a_chunked_body_is_waited_for_in_the_large_buffer() {
    let (_i, fe) = start(&len_cfg("  http-request wait-for-body time 5s use-large-buffer\n"), no_server());
    let mut c = TcpStream::connect(fe).expect("connect");
    c.write_all(b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n").expect("head");
    for _ in 0..4 {
        c.write_all(b"2710\r\n").expect("size");
        c.write_all(&[b'y'; 10_000]).expect("chunk");
        c.write_all(b"\r\n").expect("crlf");
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(head_within(&mut c, 300), "", "held until the last chunk");
    c.write_all(b"0\r\n\r\n").expect("end");
    assert_eq!(x_len(&head_within(&mut c, 4000)), 40_000);
}

#[test]
fn the_bytes_asked_for_end_the_wait_though_the_standard_buffer_was_full() {
    // All the client sends is here: no later read ends the wait.
    let (_i, fe) = start(&len_cfg("  http-request wait-for-body time 5s at-least 15900 use-large-buffer\n"), no_server());
    let mut c = post(fe, 50_000, 16_000);
    let n = x_len(&head_within(&mut c, 2000));
    assert!(n >= 15_900, "{n}");
}

#[test]
fn a_full_large_buffer_ends_the_wait() {
    let (_i, fe) = start(&len_cfg("  http-request wait-for-body time 5s use-large-buffer\n"), no_server());
    let mut c = TcpStream::connect(fe).expect("connect");
    let mut w = c.try_clone().expect("clone");
    let sender = thread::spawn(move || {
        w.write_all(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 500000\r\n\r\n").ok();
        w.write_all(&vec![b'y'; 200_000]).ok();
    });
    let n = x_len(&head_within(&mut c, 3000));
    drop(c);
    sender.join().expect("sender");
    assert!((60_000..=65_536).contains(&n), "{n}");
}

#[test]
fn a_body_that_stops_in_the_large_buffer_is_a_408() {
    let (_i, fe) = start(&len_cfg("  http-request wait-for-body time 700ms use-large-buffer\n"), no_server());
    let mut c = post(fe, 50_000, 30_000);
    let resp = head_within(&mut c, 3000);
    assert!(resp.starts_with("HTTP/1.1 408"), "{resp:?}");
}

#[test]
fn a_wait_without_the_flag_ends_at_the_standard_size_before_one_with_it() {
    let rules = "  http-request wait-for-body time 5s\n  http-request set-var(txn.a) req.body_len\n  http-request wait-for-body time 5s use-large-buffer\n  http-request return status 200 hdr X-First %[var(txn.a)] hdr X-Len %[req.body_len]\n";
    let (_i, fe) = start(&len_cfg(rules), no_server());
    let mut c = post(fe, 50_000, 16_384);
    assert_eq!(head_within(&mut c, 500), "", "the second wait holds");
    c.write_all(&vec![b'y'; 50_000 - 16_384]).expect("rest");
    let resp = head_within(&mut c, 4000);
    let first: usize = res_header(&resp, "x-first").and_then(|v| v.parse().ok()).expect("x-first");
    assert!(first < 16_384, "{resp}");
    assert_eq!(x_len(&resp), 50_000);
}

fn big_response(pause: u64) -> SocketAddr {
    scripted(vec![
        Step::Send(b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n"),
        Step::Send(Box::leak(vec![b'y'; 20_000].into_boxed_slice())),
        Step::Pause(pause),
        Step::Send(Box::leak(vec![b'y'; 30_000].into_boxed_slice())),
    ])
}

#[test]
fn a_response_rule_that_does_not_apply_takes_no_large_buffer() {
    // The first rule's condition is false, so the second, without the flag, ends its wait at
    // the standard size.
    let rules = "http-response wait-for-body time 5s use-large-buffer if { status 404 }\n  http-response wait-for-body time 5s";
    let (_i, fe) = start(&res_cfg(rules), big_response(800));
    let resp = res_get(fe);
    let n = x_len(&resp);
    assert!(n < 16_384, "the wait went on past the standard buffer: {n}");
    assert!(resp.ends_with(&"y".repeat(50_000)), "the whole body follows");
}

#[test]
fn a_response_wait_with_the_flag_after_one_without_it_goes_on() {
    let rules = "http-response wait-for-body time 5s\n  http-response set-header X-First %[res.body_len]\n  http-response wait-for-body time 5s use-large-buffer";
    let (_i, fe) = start(&res_cfg(rules), big_response(800));
    let resp = res_get(fe);
    let first: usize = res_header(&resp, "x-first").and_then(|v| v.parse().ok()).expect("x-first");
    assert!(first < 16_384, "{first}");
    assert_eq!(x_len(&resp), 50_000);
    assert!(resp.ends_with(&"y".repeat(50_000)), "the whole body follows");
}

#[test]
fn an_http2_body_is_waited_for_in_the_large_buffer() {
    let (_i, fe) = start(&len_cfg("  http-request wait-for-body time 5s use-large-buffer\n"), no_server());
    let mut child = Command::new("curl")
        .args(["-sS", "-i", "--max-time", "4", "--http2-prior-knowledge", "-X", "POST", "-T", "-", "-H", "Content-Length: 50000"])
        .arg(format!("http://{fe}/x"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("curl");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(&[b'y'; 20_000]).expect("first");
    thread::sleep(Duration::from_millis(500));
    stdin.write_all(&[b'y'; 30_000]).expect("rest");
    drop(stdin);
    let out = child.wait_with_output().expect("out");
    let resp = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(resp.contains("x-len: 50000"), "{resp:?} {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn the_refusal_without_large_buffers_names_the_first_proxy_and_the_line_of_each_rule() {
    // The backend comes first in the file: its two rules are named, the frontend's is not.
    let text = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nbackend b\n  http-response wait-for-body time 5s use-large-buffer\n  http-request wait-for-body time 5s use-large-buffer\nfrontend f\n  bind 127.0.0.1:18080\n  http-request wait-for-body time 5s use-large-buffer\n  default_backend b\n";
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin).arg("-c").arg("-f").arg(f.path()).output().expect("run");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let at = |line: u32| {
        let want = format!("Proxy 'b': unable to use large buffers at {}:{line}, 'tune.bufsize.large' global parameter must be set.\n", f.path().display());
        err.find(&want).unwrap_or_else(|| panic!("want {want:?} in {err}"))
    };
    assert!(at(8) < at(7), "the request rules first: {err}");
    assert!(!err.contains("Proxy 'f'"), "{err}");
}
