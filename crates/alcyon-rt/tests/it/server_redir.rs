// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `server <name> <address> redir <prefix>` (and `default-server redir <prefix>`):
//! HTTP `GET` and `HEAD` requests dispatched to such a server become an immediate
//! `302 Found` redirect whose `Location` header is `<prefix><request_path>` (or
//! `<request_path>` unchanged when `<prefix>` is literally `/`), without connecting to the
//! server. Other methods (`POST`, etc.) are not redirected and are forwarded to the server
//! as usual.
//!
//! `redir` in a non-HTTP (`mode tcp` / `mode health`) section is refused, as in HAProxy.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (the oracle at
//! `/var/tmp/qwen-next-eval/oracle/haproxy`). Set `T281_ORACLE=/path/to/haproxy` to run
//! these tests against `HAProxy`: they all pass there too.

use crate::common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

struct Proxy {
    child: Child,
    fe: SocketAddr,
    /// Everything the mock backend received on its connections.
    seen: Arc<Mutex<Vec<u8>>>,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The mock backend: records everything it receives, then answers `HTTP/1.1 200 OK`,
/// `content-length: 2`, body `S1`, and closes.
fn mock_backend(seen: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut data = Vec::new();
                loop {
                    let mut buf = [0u8; 4096];
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Err(_) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if complete(&data) {
                                break;
                            }
                        }
                    }
                }
                seen.lock().unwrap().extend_from_slice(&data);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nS1");
                let _ = s.flush();
                let _ = s.shutdown(Shutdown::Both);
            });
        }
    });
    addr
}

/// Whether `data` holds a complete head and, when `Content-Length` is present, a complete body.
fn complete(data: &[u8]) -> bool {
    let Some(idx) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = std::str::from_utf8(&data[..idx]).expect("utf-8 head");
    let body = &data[idx + 4..];
    let mut cl: Option<usize> = None;
    for line in head.split("\r\n") {
        let (name, value) = match line.split_once(':') {
            Some((n, v)) => (n, v),
            None => continue,
        };
        if name.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = value.trim().parse::<usize>() {
                cl = Some(n);
            }
        }
    }
    match cl {
        None => true,
        Some(n) => body.len() >= n,
    }
}

/// Starts the proxy with the given `backend be` body (with `{be}` replaced by the mock
/// backend's address). Returns the proxy and a handle to what the backend saw.
fn start(backend_lines: &str) -> Proxy {
    let (fe, sentinel) = (common::reserve_addr(), common::reserve_addr());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let be = mock_backend(Arc::clone(&seen));
    let backend_lines = backend_lines.replace("{be}", &be.to_string());
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend f\n  bind {fe}\n  default_backend be\n\
         backend be\n{backend_lines}\n\
         frontend s\n  bind {sentinel}\n  http-request return status 200\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-f").arg(cfg.path()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(sentinel), "never listened");
    Proxy { child, fe, seen, _cfg: cfg }
}

/// Sends `req` to the frontend and reads until the connection closes.
fn exchange(p: &Proxy, req: &str) -> Vec<u8> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let _ = c.write_all(req.as_bytes());
    let mut buf = Vec::new();
    let _ = c.read_to_end(&mut buf);
    buf
}

struct Response {
    status: String,
    /// Header names lower-cased, with their (trimmed) values.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_response(data: &[u8]) -> Response {
    let Some(idx) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        panic!("no head/body separator in response: {data:?}");
    };
    let head = std::str::from_utf8(&data[..idx]).expect("utf-8 head");
    let body = &data[idx + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().expect("status line").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_lowercase(), value.trim().to_string()));
        }
    }
    Response { status, headers, body: body.to_vec() }
}

fn header<'a>(r: &'a Response, name: &str) -> Option<&'a str> {
    r.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

/// Asserts a 302 redirect with the given `Location` and an empty body.
fn assert_redirect(resp: &Response, location: &str) {
    assert_eq!(resp.status, "HTTP/1.1 302 Found", "status line");
    assert_eq!(header(resp, "cache-control"), Some("no-cache"), "cache-control");
    assert_eq!(header(resp, "content-length"), Some("0"), "content-length");
    assert_eq!(header(resp, "location"), Some(location), "location");
    assert!(resp.body.is_empty(), "empty body, got {}", resp.body.len());
}

#[test]
fn row1_full_prefix_get() {
    let p = start("  server s1 {be} redir http://cdn.example.com");
    let resp = parse_response(&exchange(
        &p,
        "GET /a/b?x=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    ));
    assert_redirect(&resp, "http://cdn.example.com/a/b?x=1");
    assert!(p.seen.lock().unwrap().is_empty(), "backend must not be contacted");
}

#[test]
fn row2_full_prefix_with_path() {
    let p = start("  server s1 {be} redir https://cdn.example.com/v2");
    let resp = parse_response(&exchange(
        &p,
        "GET /a/b?x=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    ));
    assert_redirect(&resp, "https://cdn.example.com/v2/a/b?x=1");
    assert!(p.seen.lock().unwrap().is_empty(), "backend must not be contacted");
}

#[test]
fn row3_root_prefix() {
    let p = start("  server s1 {be} redir /");
    let resp = parse_response(&exchange(
        &p,
        "GET /a/b?q=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    ));
    assert_redirect(&resp, "/a/b?q=1");
    assert!(p.seen.lock().unwrap().is_empty(), "backend must not be contacted");
}

#[test]
fn row4_head() {
    let p = start("  server s1 {be} redir http://cdn.example.com");
    let resp = parse_response(&exchange(
        &p,
        "HEAD /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    ));
    assert_redirect(&resp, "http://cdn.example.com/x");
    assert!(p.seen.lock().unwrap().is_empty(), "backend must not be contacted");
}

#[test]
fn row5_post_not_redirected() {
    let p = start("  server s1 {be} redir http://cdn.example.com");
    let resp = parse_response(&exchange(
        &p,
        "POST /sub HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi",
    ));
    assert_eq!(resp.status, "HTTP/1.1 200 OK", "status line");
    assert_eq!(resp.body, b"S1", "body");
    assert!(!p.seen.lock().unwrap().is_empty(), "backend must be contacted");
}

#[test]
fn row6_default_server() {
    let p = start("  default-server redir http://def.example.com\n  server s1 {be}");
    let resp = parse_response(&exchange(
        &p,
        "GET /p HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    ));
    assert_redirect(&resp, "http://def.example.com/p");
    assert!(p.seen.lock().unwrap().is_empty(), "backend must not be contacted");
}

fn check_config(cfg: &str) -> (i32, String) {
    let f = NamedTempFile::new().expect("tmp");
    write!(&f, "{cfg}").expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin).arg("-c").arg("-f").arg(f.path()).output().expect("run -c");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn http_config(backend_lines: &str) -> String {
    format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend f\n  bind 127.0.0.1:1\n  default_backend be\nbackend be\n{backend_lines}\n"
    )
}

#[test]
fn row7_redir_missing_argument() {
    let (rc, stderr) = check_config(&http_config("  server s1 127.0.0.1:1 redir"));
    assert_ne!(rc, 0, "expected config failure, stderr: {stderr}");
    assert!(
        stderr.contains("'redir' expects <prefix> as argument."),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn row8_redir_empty_argument() {
    let (rc, _stderr) = check_config(&http_config("  server s1 127.0.0.1:1 redir \"\""));
    assert_ne!(rc, 0, "expected config failure for empty redir argument");
}

#[test]
fn row9_redir_last_wins() {
    let (rc, stderr) = check_config(&http_config("  server s1 127.0.0.1:1 redir http://a redir http://b"));
    assert_eq!(rc, 0, "expected valid config, stderr: {stderr}");
}

#[test]
fn row10_no_redir_unknown() {
    let (rc, stderr) = check_config(&http_config("  server s1 127.0.0.1:1 no-redir"));
    assert_ne!(rc, 0, "expected config failure, stderr: {stderr}");
    assert!(
        stderr.contains("unknown keyword 'no-redir'"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn row11_redir_in_tcp_mode() {
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         listen l\n  bind 127.0.0.1:1\n  server s1 127.0.0.1:1 redir http://x\n"
    );
    let (rc, stderr) = check_config(&cfg);
    assert_ne!(rc, 0, "expected config failure, stderr: {stderr}");
    assert!(
        stderr.contains("server cannot have cookie or redirect prefix in non-HTTP mode."),
        "unexpected stderr: {stderr}"
    );
}

/// Reads one response (head plus `content-length` body) off a kept-alive connection.
fn read_one(c: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
            let cl = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
                .unwrap_or(0);
            if buf.len() >= i + 4 + cl {
                return buf;
            }
        }
        match c.read(&mut chunk) {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// H2: the 302 does not close the client connection (HAProxy sends no `connection: close`
/// for a keep-alive request): a `POST` on the same connection reaches the server.
#[test]
fn keepalive_get_302_then_post_on_same_connection() {
    let p = start("  server s1 {be} redir http://cdn.example.com");
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let r1 = parse_response(&read_one(&mut c));
    assert_eq!(r1.status, "HTTP/1.1 302 Found");
    assert_eq!(header(&r1, "location"), Some("http://cdn.example.com/1"));
    assert_eq!(header(&r1, "connection"), None, "no connection: close on a keep-alive request");
    c.write_all(b"POST /2 HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi").unwrap();
    let r2 = parse_response(&read_one(&mut c));
    assert_eq!(r2.status, "HTTP/1.1 200 OK");
    assert_eq!(r2.body, b"S1");
}

/// X1: an absolute-URI request line is redirected with its path only (`http_parse_path`).
#[test]
fn absolute_uri_redirects_to_its_path() {
    let p = start("  server s1 {be} redir http://cdn.example.com");
    let resp = parse_response(&exchange(
        &p,
        "GET http://h/abs?q=1 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    ));
    assert_redirect(&resp, "http://cdn.example.com/abs?q=1");
}
