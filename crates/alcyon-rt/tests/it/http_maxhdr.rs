// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The global `tune.http.maxhdr <n>` (default 101): a request or response head may carry
//! `n - 1` header lines. A request over the limit is a 400 (`<BADREQ>`), a response over
//! the limit a 502 (`PH--`); nothing over the limit reaches the server or the client.
//!
//! Every expected answer was measured on `HAProxy` 3.5-dev11 (2026-11-29). The rows are the
//! task's table: M1-M9 are HTTP/1 request/response line counts, H1-H4 are HTTP/2 header-field
//! counts, L1-L4 are the load-time refusals. Set `T281_ORACLE=/path/to/haproxy` to run all
//! of these against `HAProxy`; it passes all.

use crate::common;

use alcyon_proto::hpack::HpackDecoder;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

// ---------------------------------------------------------------------------
// HTTP/1 rows (M1-M9)
// ---------------------------------------------------------------------------

/// What the server received for each request, keyed by the path the test gave it.
type Seen = Arc<Mutex<HashMap<String, Vec<u8>>>>;

struct Proxy {
    child: Child,
    fe: SocketAddr,
    seen: Seen,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The server's response for `n` header lines: the status line, `Content-Length: 2`, then
/// `n - 1` `x-r<i>: v` lines and a two-byte body.
fn response_with(n: usize) -> Vec<u8> {
    let mut r = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n".to_vec();
    for i in 0..n - 1 {
        r.extend_from_slice(format!("x-r{i}: v\r\n").as_bytes());
    }
    r.extend_from_slice(b"\r\nok");
    r
}

/// A server that records each request and answers `/res<n>` with `n` header lines, anything
/// else with a two-byte body and `Connection: close`.
fn server(seen: Seen) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
                let mut got = Vec::new();
                let mut b = [0u8; 65536];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&b[..n]);
                }
                let path = got
                    .split(|&c| c == b' ')
                    .nth(1)
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .unwrap_or_default();
                let reply = match path.strip_prefix("/res").and_then(|r| r.parse::<usize>().ok()) {
                    Some(n) => response_with(n),
                    None => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
                };
                seen.lock().unwrap().insert(path.clone(), got);
                let _ = s.write_all(&reply);
                thread::sleep(Duration::from_millis(100));
            });
        }
    });
    addr
}

/// An alcyon (or oracle) with the global section `global` (the `tune.http.maxhdr` line, if
/// any), a backend that records requests, and its frontend address.
fn start(global: &str) -> Proxy {
    let fe = common::reserve_addr();
    let seen: Seen = Arc::default();
    let be = server(Arc::clone(&seen));
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  thread-groups 1\n{global}\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  server s {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, fe, seen, _cfg: cfg }
}

/// The client's whole answer to `req`.
fn send(to: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(to).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(req).unwrap();
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    got
}

/// A request with `n` header lines: the request line, `Host: x` and `n - 1` `x-q<i>: v`
/// lines.
fn many(path: &str, n: usize) -> Vec<u8> {
    let mut r = format!("GET {path} HTTP/1.1\r\nHost: x\r\n").into_bytes();
    for i in 0..n - 1 {
        r.extend_from_slice(format!("x-q{i}: v\r\n").as_bytes());
    }
    r.extend_from_slice(b"\r\n");
    r
}

/// The header lines of a head: the lines after the request/status line, up to the blank line.
fn header_line_count(head: &str) -> usize {
    let mut lines = head.lines();
    lines.next();
    let mut count = 0;
    for l in lines {
        if l.is_empty() {
            break;
        }
        count += 1;
    }
    count
}

/// The status code of the response.
fn response_status(got: &[u8]) -> u16 {
    let s = String::from_utf8_lossy(got);
    s.lines().next().unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

struct Case {
    sent: Vec<u8>,
    status: u16,
    /// If `Some(n)`, the server must have received a request with `n` header lines.
    server_lines: Option<usize>,
    /// If `Some(n)`, the client must have received a response with `n` header lines.
    client_lines: Option<usize>,
}

fn case(sent: &[u8], status: u16, server_lines: Option<usize>, client_lines: Option<usize>) -> Case {
    Case { sent: sent.to_vec(), status, server_lines, client_lines }
}

/// Runs the cases, each on its own connection, and lists every case whose answer or line
/// counts differ from what was measured on `HAProxy`.
fn run(p: &Proxy, cases: &[Case]) {
    let got: Vec<Vec<u8>> = cases.iter().map(|c| send(p.fe, &c.sent)).collect();
    let seen = p.seen.lock().unwrap();
    let mut wrong = Vec::new();
    for (c, got) in cases.iter().zip(&got) {
        let path = c.sent
            .split(|&b| b == b' ')
            .nth(1)
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_default();
        let status = response_status(got);
        let mut ok = status == c.status;
        if ok {
            if let Some(n) = c.server_lines {
                let n2 = seen
                    .get(&path)
                    .map(|f| header_line_count(&String::from_utf8_lossy(f)))
                    .unwrap_or(0);
                if n2 != n {
                    ok = false;
                }
            }
            if let Some(n) = c.client_lines {
                if header_line_count(&String::from_utf8_lossy(got)) != n {
                    ok = false;
                }
            }
        }
        if !ok {
            wrong.push(format!(
                "{path}: wanted status {} (got {}); server lines {:?}, client lines {:?}\n    got: {:?}",
                c.status,
                status,
                c.server_lines,
                c.client_lines,
                String::from_utf8_lossy(&got[..got.len().min(200)])
            ));
        }
    }
    assert!(wrong.is_empty(), "{} case(s) differ from HAProxy:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn m1_default_request_100_lines() {
    let p = start("");
    run(&p, &[case(&many("/r100", 100), 200, Some(100), None)]);
}

#[test]
fn m2_default_request_101_lines() {
    let p = start("");
    run(&p, &[case(&many("/r101", 101), 400, None, None)]);
}

#[test]
fn m3_default_response_100_lines() {
    let p = start("");
    run(&p, &[case(&many("/res100", 1), 200, None, Some(100))]);
}

#[test]
fn m4_default_response_101_lines() {
    let p = start("");
    run(&p, &[case(&many("/res101", 1), 502, None, None)]);
}

#[test]
fn m5_maxhdr5_request_4_lines() {
    let p = start("  tune.http.maxhdr 5\n");
    run(&p, &[case(&many("/r4", 4), 200, Some(4), None)]);
}

#[test]
fn m6_maxhdr5_request_5_lines() {
    let p = start("  tune.http.maxhdr 5\n");
    run(&p, &[case(&many("/r5", 5), 400, None, None)]);
}

#[test]
fn m7_maxhdr5_response_4_lines() {
    let p = start("  tune.http.maxhdr 5\n");
    run(&p, &[case(&many("/res4", 1), 200, None, Some(4))]);
}

#[test]
fn m8_maxhdr5_response_5_lines() {
    let p = start("  tune.http.maxhdr 5\n");
    run(&p, &[case(&many("/res5", 1), 502, None, None)]);
}

#[test]
fn m9_maxhdr200_request_and_response_150_lines() {
    let p = start("  tune.http.maxhdr 200\n");
    run(&p, &[case(&many("/res150", 150), 200, Some(150), Some(150))]);
}

// ---------------------------------------------------------------------------
// HTTP/2 rows (H1-H4)
// ---------------------------------------------------------------------------

fn frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("short");
    let mut v = Vec::new();
    v.extend_from_slice(&len.to_be_bytes()[1..]);
    v.push(ftype);
    v.push(flags);
    v.extend_from_slice(&stream_id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// A literal field without indexing, new name, no Huffman.
fn lit(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut v = vec![0x00, u8::try_from(name.len()).expect("short")];
    v.extend_from_slice(name);
    v.push(u8::try_from(value.len()).expect("short"));
    v.extend_from_slice(value);
    v
}

/// The request's HEADERS block: the four pseudo-headers and `n` literal `x-q<i>: v` fields.
/// `:authority` becomes `host` and is counted; the other pseudo-headers become the request
/// line.
fn block(n: usize) -> Vec<u8> {
    let mut b = lit(b":method", b"GET");
    b.extend(lit(b":scheme", b"http"));
    b.extend(lit(b":path", b"/"));
    b.extend(lit(b":authority", b"x"));
    for i in 0..n {
        b.extend(lit(format!("x-q{i}").as_bytes(), b"v"));
    }
    b
}

#[derive(Debug, PartialEq, Eq, Clone)]
enum Got {
    Rst(u32),
    Status(String),
    Goaway(u32),
    Nothing,
}

/// One connection: send the frames and return the first stream-level answer (the status or
/// the `RST_STREAM` code).
fn exchange(port: u16, frames: &[u8]) -> Got {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    conn.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    conn.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
    conn.write_all(&frame(4, 0, 0, &[])).unwrap();
    conn.write_all(frames).unwrap();
    let mut buf = Vec::new();
    let mut dec = HpackDecoder::new();
    let end = Instant::now() + Duration::from_secs(4);
    let mut chunk = [0u8; 16384];
    while Instant::now() < end {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {}
        }
        let mut i = 0;
        while i + 9 <= buf.len() {
            let len = usize::from(buf[i]) << 16 | usize::from(buf[i + 1]) << 8 | usize::from(buf[i + 2]);
            if i + 9 + len > buf.len() {
                break;
            }
            let (ftype, p) = (buf[i + 3], &buf[i + 9..i + 9 + len]);
            match ftype {
                3 => return Got::Rst(u32::from_be_bytes([p[0], p[1], p[2], p[3]])),
                7 => return Got::Goaway(u32::from_be_bytes([p[4], p[5], p[6], p[7]])),
                1 => {
                    let fields = dec.decode(p).expect("hpack");
                    let st = fields
                        .iter()
                        .find(|f| f.name == ":status")
                        .map(|f| f.value.clone())
                        .unwrap_or_default();
                    return Got::Status(st);
                }
                _ => {}
            }
            i += 9 + len;
        }
    }
    Got::Nothing
}

/// An alcyon (or oracle) with an h2 frontend that returns status 200, and its port.
fn h2_proxy(global: &str) -> (common::Alcyon, u16, PathBuf) {
    let port = common::reserve_port();
    let cfg = std::env::temp_dir().join(format!(
        "alcyon_maxhdr_h2_{}_{port}.cfg",
        std::process::id()
    ));
    std::fs::write(
        &cfg,
        format!(
            "global\n\tthread-groups 1\n{global}defaults\n\tmode http\n\ttimeout connect 3s\n\ttimeout client 20s\n\ttimeout server 20s\n\
             frontend fe\n\tbind 127.0.0.1:{port} proto h2\n\thttp-request return status 200\n"
        ),
    )
    .expect("write config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    assert!(common::wait_listening(([127, 0, 0, 1], port).into()), "never listened");
    (child, port, cfg)
}

/// Runs the h2 cases and lists the ones whose answer differs from what was measured on
/// `HAProxy`.
fn h2_run(global: &str, cases: &[(&str, usize, Got)]) {
    let (mut child, port, cfg) = h2_proxy(global);
    let answers: Vec<Got> = cases
        .iter()
        .map(|(_, n, _)| {
            let f = frame(1, 5, 1, &block(*n));
            thread::spawn(move || exchange(port, &f))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().expect("client"))
        .collect();
    thread::sleep(Duration::from_millis(500));
    common::stop(&mut child);
    let _ = std::fs::remove_file(&cfg);
    let mut wrong = Vec::new();
    for ((id, n, want), got) in cases.iter().zip(&answers) {
        if want != got {
            wrong.push(format!("{id} (n={n}): want {want:?}, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} case(s) differ from HAProxy:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn h1_default_99_fields() {
    h2_run("", &[("h1", 99, Got::Status("200".into()))]);
}

#[test]
fn h2_default_100_fields() {
    h2_run("", &[("h2", 100, Got::Rst(1))]);
}

#[test]
fn h3_maxhdr5_3_fields() {
    h2_run("  tune.http.maxhdr 5\n", &[("h3", 3, Got::Status("200".into()))]);
}

#[test]
fn h4_maxhdr5_4_fields() {
    h2_run("  tune.http.maxhdr 5\n", &[("h4", 4, Got::Rst(1))]);
}

// ---------------------------------------------------------------------------
// Load rows (L1-L4)
// ---------------------------------------------------------------------------

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cfg_with(global: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "alcyon_maxhdr_{}_{}.cfg",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "global\n  thread-groups 1\n{global}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend g\n  bind 127.0.0.1:8080\n  http-request return status 200\n"
        ),
    )
    .expect("write config");
    path
}

/// `bin -c -f <cfg>`: exit code and stderr.
fn check_global(global: &str) -> (i32, String) {
    let path = cfg_with(global);
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn l1_maxhdr_no_arg() {
    let (rc, stderr) = check_global("  tune.http.maxhdr\n");
    assert_eq!(rc, 1, "rc should be 1, stderr: {stderr}");
    assert!(stderr.contains("'tune.http.maxhdr' expects an integer argument."), "stderr: {stderr}");
}

#[test]
fn l2_maxhdr_0() {
    let (rc, stderr) = check_global("  tune.http.maxhdr 0\n");
    assert_eq!(rc, 1, "rc should be 1, stderr: {stderr}");
    assert!(stderr.contains("'tune.http.maxhdr' expects a numeric value between 1 and 32767"), "stderr: {stderr}");
}

#[test]
fn l3_maxhdr_32768() {
    let (rc, stderr) = check_global("  tune.http.maxhdr 32768\n");
    assert_eq!(rc, 1, "rc should be 1, stderr: {stderr}");
    assert!(stderr.contains("'tune.http.maxhdr' expects a numeric value between 1 and 32767"), "stderr: {stderr}");
}

#[test]
fn l4_maxhdr_5_x() {
    let (rc, stderr) = check_global("  tune.http.maxhdr 5 x\n");
    assert_eq!(rc, 1, "rc should be 1, stderr: {stderr}");
    assert!(stderr.contains("'tune.http.maxhdr' cannot handle unexpected argument 'x'."), "stderr: {stderr}");
}

// ---------------------------------------------------------------------------
// The parser itself, in-process. The rows above run the binary; these call `parse_str`
// directly so the `tune.http.maxhdr` parser lines are executed by a test (the gate's
// covercheck requires every changed line to be run, and the binary path does not touch the
// in-process parser).
// ---------------------------------------------------------------------------

fn parsed_global(line: &str) -> alcyon_config::ast::GlobalSection {
    alcyon_config::parse_str(&format!("global\n  {line}\n")).expect("parse").global.expect("global")
}

fn refused_message(line: &str) -> String {
    alcyon_config::parse_str(&format!("global\n  {line}\n")).expect_err(line).message
}

#[test]
fn the_keyword_sets_the_global_ast() {
    assert_eq!(parsed_global("tune.http.maxhdr 5").max_http_hdr, Some(5));
    assert_eq!(parsed_global("tune.http.maxhdr 32767").max_http_hdr, Some(32767));
    assert_eq!(parsed_global("maxconn 10").max_http_hdr, None, "the default is absent");
}

#[test]
fn the_keyword_rejects_bad_arguments() {
    assert_eq!(
        refused_message("tune.http.maxhdr"),
        "'tune.http.maxhdr' expects an integer argument.");
    for v in ["0", "32768"] {
        assert_eq!(
            refused_message(&format!("tune.http.maxhdr {v}")),
            "'tune.http.maxhdr' expects a numeric value between 1 and 32767");
    }
    assert_eq!(
        refused_message("tune.http.maxhdr 5 x"),
        "'tune.http.maxhdr' cannot handle unexpected argument 'x'.");
}
