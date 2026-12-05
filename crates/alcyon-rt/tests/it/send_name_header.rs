// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-send-name-header <header>`: the proxy drops every copy of the client's
//! `<header>` (matched case-insensitively) and appends a single one whose value is the
//! name of the server the request is sent to, at the moment it is sent. On a retry or
//! redispatch to another server the header is rewritten to name the server actually
//! tried.
//!
//! Every expected value was measured on the reference binary, `HAProxy 3.5-dev11`
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`), on 2026-11-29, with the configuration of each
//! row. Header names are compared case-insensitively (the reference writes them in lower
//! case on HTTP/1; Alcyon keeps the case as configured); header values are compared
//! exactly.
//!
//! `T281_ORACLE=/path/to/haproxy` runs these same rows against `HAProxy`: every row passes
//! on both binaries.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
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

/// Position of the first `\r\n\r\n` in a byte buffer, or `None`.
fn find_eoh(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// A server that records every request's headers (name, value, in order, as received) and
/// answers `200` with body `ok`. It keeps the connection open for keep-alive requests and
/// closes it when the client asks.
fn recording_origin(recorded: Arc<Mutex<Vec<Vec<(String, String)>>>>) -> SocketAddr {
    let ls = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = ls.local_addr().expect("addr");
    thread::spawn(move || {
        for c in ls.incoming().flatten() {
            let recorded = Arc::clone(&recorded);
            thread::spawn(move || {
                let mut c = c;
                c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    if find_eoh(&buf).is_none() {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => break,
                        }
                    }
                    let Some(eoh) = find_eoh(&buf) else { break };
                    let head = &buf[..eoh];
                    // `head` excludes the CRLF that terminates the last header line (it is the
                    // first half of the `\r\n\r\n` end-of-head), so the final line has no
                    // trailing CRLF. Split on the CRLF and process every non-empty line,
                    // including that final one.
                    let mut headers = Vec::new();
                    let mut want_close = false;
                    for line in std::str::from_utf8(head).unwrap_or("").split("\r\n") {
                        if line.is_empty() {
                            continue;
                        }
                        let Some(pos) = line.find(':') else { continue };
                        let k = line[..pos].to_string();
                        let mut v = line[pos + 1..].to_string();
                        if v.starts_with(' ') {
                            v.remove(0);
                        }
                        if k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close") {
                            want_close = true;
                        }
                        headers.push((k, v));
                    }
                    recorded.lock().unwrap().push(headers);
                    let mut resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n".to_vec();
                    if want_close {
                        resp.extend_from_slice(b"Connection: close\r\n");
                    } else {
                        resp.extend_from_slice(b"Connection: keep-alive\r\n");
                    }
                    resp.extend_from_slice(b"\r\nok");
                    let _ = c.write_all(&resp);
                    buf.drain(..(eoh + 4));
                    if want_close {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn spawn(cfg: String, fe: SocketAddr) -> Proxy {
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

/// The canonical configuration for rows 1-5.
fn start_main(
    s1: Arc<Mutex<Vec<Vec<(String, String)>>>>,
    s2: Arc<Mutex<Vec<Vec<(String, String)>>>>,
) -> Proxy {
    let o1 = recording_origin(Arc::clone(&s1));
    let o2 = recording_origin(Arc::clone(&s2));
    let dead = common::reserve_port();
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 2s\n\
         frontend f\n  bind {fe}\n  use_backend b2 if {{ path_beg /two }}\n  use_backend b4 if {{ path_beg /retry }}\n  default_backend b\n\
         backend b\n  http-send-name-header X-Srv\n  server s1 {o1}\n\
         backend b2\n  balance roundrobin\n  http-send-name-header X-Srv\n  server s1 {o1}\n  server s2 {o2}\n\
         backend b4\n  retries 1\n  option redispatch\n  balance first\n  http-send-name-header X-Srv\n  server dead 127.0.0.1:{dead}\n  server s2 {o2}\n",
    );
    spawn(cfg, fe)
}

/// `http-send-name-header` set only in `defaults`; the backend inherits it (row 6).
fn start_defaults(s1: Arc<Mutex<Vec<Vec<(String, String)>>>>) -> Proxy {
    let o1 = recording_origin(Arc::clone(&s1));
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 2s\n\
         http-send-name-header X-From-Defaults\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  server s1 {o1}\n",
    );
    spawn(cfg, fe)
}

/// `http-send-name-header` set in a `frontend`; the frontend has no backend capability
/// (row 7).
fn start_frontend(s1: Arc<Mutex<Vec<Vec<(String, String)>>>>) -> Proxy {
    let o1 = recording_origin(Arc::clone(&s1));
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 2s\n\
         frontend f\n  bind {fe}\n  http-send-name-header X-Srv\n  default_backend b\n\
         backend b\n  server s1 {o1}\n",
    );
    spawn(cfg, fe)
}

/// Send one GET request and read the full response, returning the body bytes.
fn send_request(stream: &mut TcpStream, path: &str, headers: &[(&str, &str)], connection: &str) -> Vec<u8> {
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: h\r\nConnection: {connection}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write");
    stream.flush().expect("flush");
    read_response(stream)
}

fn parse_content_length(head: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(head).ok()?;
    for line in text.split("\r\n") {
        let Some(pos) = line.find(':') else { continue };
        let k = &line[..pos];
        if k.eq_ignore_ascii_case("content-length") {
            let v = &line[pos + 1..].trim();
            return v.parse().ok();
        }
    }
    None
}

fn read_response(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(eoh) = find_eoh(&buf) {
                    let cl = parse_content_length(&buf[..eoh]).unwrap_or(0);
                    if buf.len() >= eoh + 4 + cl as usize {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    buf
}

/// All values of the `x-srv` header in a recorded request, in order (case-insensitive).
fn srv_values(rec: &[(String, String)]) -> Vec<String> {
    rec.iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-srv"))
        .map(|(_, v)| v.clone())
        .collect()
}

/// All values of the `x-from-defaults` header (case-insensitive).
fn from_defaults_values(rec: &[(String, String)]) -> Vec<String> {
    rec.iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-from-defaults"))
        .map(|(_, v)| v.clone())
        .collect()
}

/// Row 1: `GET /a` goes to `s1`; the origin sees exactly one `X-Srv: s1`.
#[test]
fn row01() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_main(Arc::clone(&s1), Arc::clone(&s2));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/a", &[], "close");
    drop(s);
    let rec = s1.lock().unwrap();
    assert_eq!(rec.len(), 1, "s1 got {} requests, expected 1", rec.len());
    assert_eq!(srv_values(&rec[0]), vec!["s1".to_string()], "s1 request headers: {:?}", rec[0]);
    assert_eq!(s2.lock().unwrap().len(), 0, "s2 got requests, expected none");
}

/// Row 2: client sends two copies (`X-Srv: evil`, `x-srv: evil2`); both are removed and the
/// origin sees exactly one `X-Srv: s1`.
#[test]
fn row02() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_main(Arc::clone(&s1), Arc::clone(&s2));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/a", &[("X-Srv", "evil"), ("x-srv", "evil2")], "close");
    drop(s);
    let rec = s1.lock().unwrap();
    assert_eq!(rec.len(), 1, "s1 got {} requests, expected 1", rec.len());
    assert_eq!(srv_values(&rec[0]), vec!["s1".to_string()], "s1 request headers: {:?}", rec[0]);
}

/// Row 3: three `GET /two`, one connection each; round-robin gives `s1`, `s2`, `s1`.
#[test]
fn row03() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_main(Arc::clone(&s1), Arc::clone(&s2));
    for _ in 0..3 {
        let mut s = TcpStream::connect(proxy.fe).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        send_request(&mut s, "/two", &[], "close");
    }
    let s1r = s1.lock().unwrap();
    let s2r = s2.lock().unwrap();
    assert_eq!(s1r.len(), 2, "s1 got {} requests, expected 2", s1r.len());
    assert_eq!(s2r.len(), 1, "s2 got {} requests, expected 1", s2r.len());
    assert_eq!(srv_values(&s1r[0]), vec!["s1".to_string()], "s1 req0: {:?}", s1r[0]);
    assert_eq!(srv_values(&s1r[1]), vec!["s1".to_string()], "s1 req1: {:?}", s1r[1]);
    assert_eq!(srv_values(&s2r[0]), vec!["s2".to_string()], "s2 req0: {:?}", s2r[0]);
}

/// Row 4: `GET /retry` reaches the dead server first, then redispatches to `s2` with
/// `X-Srv: s2`.
#[test]
fn row04() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_main(Arc::clone(&s1), Arc::clone(&s2));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/retry", &[], "close");
    drop(s);
    let s2r = s2.lock().unwrap();
    assert_eq!(s2r.len(), 1, "s2 got {} requests, expected 1", s2r.len());
    assert_eq!(srv_values(&s2r[0]), vec!["s2".to_string()], "s2 request headers: {:?}", s2r[0]);
    assert_eq!(s1.lock().unwrap().len(), 0, "s1 got requests, expected none");
}

/// Row 5: two `GET /two` on one keep-alive connection; each names the server it went to.
#[test]
fn row05() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_main(Arc::clone(&s1), Arc::clone(&s2));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/two", &[], "keep-alive");
    send_request(&mut s, "/two", &[], "close");
    drop(s);
    let s1r = s1.lock().unwrap();
    let s2r = s2.lock().unwrap();
    assert_eq!(s1r.len(), 1, "s1 got {} requests, expected 1", s1r.len());
    assert_eq!(s2r.len(), 1, "s2 got {} requests, expected 1", s2r.len());
    assert_eq!(srv_values(&s1r[0]), vec!["s1".to_string()], "s1 req0: {:?}", s1r[0]);
    assert_eq!(srv_values(&s2r[0]), vec!["s2".to_string()], "s2 req0: {:?}", s2r[0]);
}

/// Row 6: `http-send-name-header X-From-Defaults` in `defaults` only; the origin receives
/// `X-From-Defaults: s1`.
#[test]
fn row06() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_defaults(Arc::clone(&s1));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/a", &[], "close");
    drop(s);
    let rec = s1.lock().unwrap();
    assert_eq!(rec.len(), 1, "s1 got {} requests, expected 1", rec.len());
    assert_eq!(
        from_defaults_values(&rec[0]),
        vec!["s1".to_string()],
        "s1 request headers: {:?}",
        rec[0]
    );
}

/// Row 7: `http-send-name-header X-Srv` in a `frontend` loads (with a warning) and the
/// frontend adds no header.
#[test]
fn row07() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_frontend(Arc::clone(&s1));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/a", &[], "close");
    drop(s);
    let rec = s1.lock().unwrap();
    assert_eq!(rec.len(), 1, "s1 got {} requests, expected 1", rec.len());
    assert_eq!(
        srv_values(&rec[0]),
        Vec::<String>::new(),
        "s1 request headers: {:?}",
        rec[0]
    );
}

/// A `listen` section with `http-send-name-header` (the section also holds a server, so the
/// header is written through the listen proxy's configuration).
fn start_listen(s1: Arc<Mutex<Vec<Vec<(String, String)>>>>) -> Proxy {
    let o1 = recording_origin(Arc::clone(&s1));
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 2s\n\
         listen l\n  bind {fe}\n  http-send-name-header X-Srv\n  server s1 {o1}\n",
    );
    spawn(cfg, fe)
}

/// The header is written through a `listen` section's own server.
#[test]
fn listen_path() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_listen(Arc::clone(&s1));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/a", &[], "close");
    drop(s);
    let rec = s1.lock().unwrap();
    assert_eq!(rec.len(), 1, "s1 got {} requests, expected 1", rec.len());
    assert_eq!(srv_values(&rec[0]), vec!["s1".to_string()], "s1 request headers: {:?}", rec[0]);
}

/// A single-server backend (so a second keep-alive request reuses the server connection):
/// the header is rewritten on the reuse path and still names the server actually tried.
fn start_single(s1: Arc<Mutex<Vec<Vec<(String, String)>>>>) -> Proxy {
    let o1 = recording_origin(Arc::clone(&s1));
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 2s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  http-send-name-header X-Srv\n  server s1 {o1}\n",
    );
    spawn(cfg, fe)
}

/// Two keep-alive requests to a single server: the first uses the normal path, the second
/// reuses the server connection; both must carry `X-Srv: s1`.
#[test]
fn reuse_path() {
    let s1 = Arc::new(Mutex::new(Vec::new()));
    let proxy = start_single(Arc::clone(&s1));
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, "/a", &[("X-Srv", "evil")], "keep-alive");
    send_request(&mut s, "/a", &[], "keep-alive");
    drop(s);
    let rec = s1.lock().unwrap();
    assert_eq!(rec.len(), 2, "s1 got {} requests, expected 2", rec.len());
    for req in rec.iter() {
        assert_eq!(srv_values(req), vec!["s1".to_string()], "s1 request headers: {:?}", req);
    }
}

/// A `-c` check with `line` placed in the `backend` section.
fn check_cfg_backend(line: &str) -> (bool, String) {
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind 127.0.0.1:12700\n  default_backend be\n\
         backend be\n  {line}\n  server s1 127.0.0.1:12701\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run -c");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A `-c` check with `line` placed in the `frontend` section.
fn check_cfg_frontend(line: &str) -> (bool, String) {
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind 127.0.0.1:12700\n  {line}\n  default_backend be\n\
         backend be\n  server s1 127.0.0.1:12701\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run -c");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Rows 8-12: load-time refusals in a backend.
#[test]
fn load_time() {
    let cases: [(&str, &[&str]); 5] = [
        (
            "http-send-name-header",
            &["'http-send-name-header' requires a header string."],
        ),
        (
            "http-send-name-header host",
            &["'host' cannot be used as header name for 'http-send-name-header' directive."],
        ),
        (
            "http-send-name-header Content-Length",
            &["'Content-Length' cannot be used as header name for 'http-send-name-header' directive."],
        ),
        (
            "http-send-name-header transfer-encoding",
            &["'transfer-encoding' cannot be used as header name for 'http-send-name-header' directive."],
        ),
        (
            "http-send-name-header connection",
            &["'connection' cannot be used as header name for 'http-send-name-header' directive."],
        ),
    ];
    for (line, msgs) in cases {
        let (ok, out) = check_cfg_backend(line);
        assert!(!ok, "[{line}] loaded, expected a refusal:\n{out}");
        for m in msgs {
            assert!(out.contains(m), "[{line}] missing {m:?} in:\n{out}");
        }
    }
    // In a frontend the line loads with a warning.
    let (ok, out) = check_cfg_frontend("http-send-name-header X-Srv");
    assert!(ok, "frontend refused:\n{out}");
    assert!(
        out.contains("'http-send-name-header' ignored because frontend 'f' has no backend capability."),
        "missing the frontend warning in:\n{out}"
    );
}

/// h2: a server spoken to in HTTP/2, with a head a rule edited. Once the server connection is
/// up, such a head is held back and written as HTTP/2 blocks at the send; the header must be in
/// it too. The server is a second proxy that answers with the count and value of `x-srv` it got.
/// Two requests on one client connection: the second goes over the server connection the first
/// opened.
#[test]
fn h2_server_with_an_edited_head() {
    let back_addr = common::reserve_addr();
    let _back = spawn(
        format!(
            "defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend b\n  bind {back_addr} proto h2\n  \
             http-request return status 200 hdr x-got \"%[req.fhdr_cnt(x-srv)]:%[req.hdr(x-srv)]\"\n"
        ),
        back_addr,
    );
    let fe = common::reserve_addr();
    let p = spawn(
        format!(
            "defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend f\n  bind {fe}\n  http-request set-header x-edit 1\n  default_backend b\n\
             backend b\n  http-send-name-header x-srv\n  server s1 {back_addr} proto h2\n"
        ),
        fe,
    );
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    for i in 0..2 {
        let rsp = String::from_utf8_lossy(&send_request(&mut c, "/", &[("x-srv", "client")], "keep-alive")).into_owned();
        assert!(rsp.starts_with("HTTP/1.1 200"), "request {i}: {rsp:?}");
        assert!(rsp.to_ascii_lowercase().contains("x-got: 1:s1\r\n"), "request {i}: {rsp:?}");
    }
}
