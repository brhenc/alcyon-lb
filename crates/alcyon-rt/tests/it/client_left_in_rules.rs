// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The client leaves while a rule holds its request: `http-request wait-for-body`, `tarpit`,
//! `pause` and `do-resolve`, and `tcp-request content` rules under an `inspect-delay`, in the
//! frontend or the backend. The wait is over at once, the rules behind it still run (they name
//! the backend and set what the log prints), and the stream ends without looking for a server:
//! `-1 ... CR--` and a failed request (`ereq`) when the request was whole, `400 ... CR--` and none
//! when its body was still coming; a tarpit ends with its own `500 ... PT--`.
//!
//! Measured on `HAProxy` 3.6-dev1: `T281_ORACLE=/path/to/haproxy` runs every test against it.

use crate::common;

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// How long every rule would wait.
const WAIT: Duration = Duration::from_millis(2500);

struct Proxy {
    child: Child,
    fe: SocketAddr,
    log: UdpSocket,
    server: TcpListener,
    dir: tempfile::TempDir,
    /// The resolver that never answers.
    _dns: UdpSocket,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A frontend and a backend with `rule` in one of them.
fn start(rule: &str, in_backend: bool, option: &str) -> Proxy {
    let log = UdpSocket::bind("127.0.0.1:0").expect("bind log");
    let dns = UdpSocket::bind("127.0.0.1:0").expect("bind dns");
    let server = TcpListener::bind("127.0.0.1:0").expect("bind server");
    server.set_nonblocking(true).expect("nonblocking");
    let fe = common::reserve_addr();
    let dir = tempfile::tempdir().expect("tempdir");
    let rules = format!("  {rule}\n  http-request set-var(txn.a) str(ran)\n");
    let (in_fe, in_be) = if in_backend { ("", rules.as_str()) } else { (rules.as_str(), "") };
    let cfg = format!(
        "global\n  stats socket {}/s.sock level admin\nresolvers dn\n  nameserver n {}\n  resolve_retries 1\n  timeout retry 9s\n  timeout resolve 9s\n\
         defaults\n  mode http\n  {option}\n  timeout connect 5s\n  timeout client 9s\n  timeout server 9s\n  timeout tarpit {}ms\n\
         frontend fe\n  bind {fe}\n  log {} local0\n  log-format \"%b/%s %ST %tsc %[var(txn.a)]\"\n{in_fe}  default_backend bk\n\
         backend bk\n{in_be}  server s {}\n",
        dir.path().display(),
        dns.local_addr().expect("addr"),
        WAIT.as_millis(),
        log.local_addr().expect("addr"),
        server.local_addr().expect("addr"),
    );
    let path = dir.path().join("a.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_config(&cfg), "not listening:\n{cfg}");
    Proxy { child, fe, log, server, dir, _dns: dns }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(payload.len()).expect("short").to_be_bytes()[1..].to_vec();
    f.extend([kind, flags]);
    f.extend(stream.to_be_bytes());
    f.extend(payload);
    f
}

/// A request head on `stream`, its body still to come when `open`.
fn head(stream: u32, open: bool) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in [(":method", if open { "POST" } else { "GET" }), (":scheme", "http"), (":authority", "h"), (":path", "/")] {
        block.extend([0, u8::try_from(name.len()).expect("short")]);
        block.extend(name.as_bytes());
        block.push(u8::try_from(value.len()).expect("short"));
        block.extend(value.as_bytes());
    }
    frame(1, if open { 4 } else { 5 }, stream, &block)
}

fn reset(stream: u32) -> Vec<u8> {
    frame(3, 0, stream, &8u32.to_be_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Leave {
    /// `RST_STREAM` once the rule waits; the connection stays.
    Reset,
    /// `RST_STREAM` in the packet of the request.
    SamePacket,
    /// The HTTP/2 connection closed once the rule waits.
    Close,
    /// An HTTP/1 client closing once the rule waits.
    H1Close,
    /// An HTTP/1 client that sends its request and the end of its side together.
    H1Fin,
}

/// One request that is left; its log line, and whether a server was connected to.
fn leave(p: &Proxy, how: Leave, open: bool) -> (String, bool) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_nodelay(true).expect("nodelay");
    let begin = Instant::now();
    if matches!(how, Leave::H1Close | Leave::H1Fin) {
        let request: &[u8] = if open { b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 10\r\n\r\nabc" } else { b"GET / HTTP/1.1\r\nhost: h\r\n\r\n" };
        c.write_all(request).expect("request");
        if how == Leave::H1Fin {
            c.shutdown(Shutdown::Write).expect("fin");
        }
    } else {
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        out.extend(frame(4, 0, 0, &[]));
        out.extend(head(1, open));
        if how == Leave::SamePacket {
            out.extend(reset(1));
        }
        c.write_all(&out).expect("request");
    }
    let mut line = [0u8; 2048];
    let mut kept = Some(c);
    if !matches!(how, Leave::SamePacket | Leave::H1Fin) {
        // The rule holds the request: nothing is logged.
        p.log.set_read_timeout(Some(Duration::from_millis(250))).expect("timeout");
        if let Ok(n) = p.log.recv(&mut line) {
            panic!("{how:?} open={open}: not held: {}", String::from_utf8_lossy(&line[..n]));
        }
        if how == Leave::Reset {
            kept.as_mut().expect("connection").write_all(&reset(1)).expect("reset");
        } else {
            drop(kept.take());
        }
    }
    p.log.set_read_timeout(Some(WAIT * 2)).expect("timeout");
    let n = p.log.recv(&mut line).unwrap_or_else(|e| panic!("{how:?} open={open}: no log line: {e}"));
    assert!(begin.elapsed() < WAIT * 3 / 4, "{how:?} open={open}: waited {:?}: {}", begin.elapsed(), String::from_utf8_lossy(&line[..n]));
    let line = String::from_utf8_lossy(&line[..n]).split("]: ").nth(1).expect("a log line").trim().to_string();
    (line, p.server.accept().is_ok())
}

/// The value of `column` in the frontend's row of `show stat`.
fn stat(p: &Proxy, column: &str) -> u64 {
    let mut s = UnixStream::connect(p.dir.path().join("s.sock")).expect("stats socket");
    s.write_all(b"show stat\n").expect("command");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("answer");
    let at = out.lines().next().expect("header").split(',').position(|c| c == column).expect("column");
    let row = out.lines().find(|l| l.starts_with("fe,FRONTEND")).expect("row");
    row.split(',').nth(at).expect("value").parse().unwrap_or(0)
}

const EVERY_WAY: [Leave; 5] = [Leave::Reset, Leave::SamePacket, Leave::Close, Leave::H1Close, Leave::H1Fin];

/// Every way to leave `rule`, in the frontend and in the backend: the line of each and the
/// failed requests it counted.
fn check(rule: &str, bodies: &[bool], expected: impl Fn(bool, bool) -> (&'static str, u64)) {
    let mut wrong = Vec::new();
    for in_backend in [false, true] {
        let p = start(rule, in_backend, "");
        for how in EVERY_WAY {
            for &open in bodies {
                let before = stat(&p, "ereq");
                let (line, connected) = leave(&p, how, open);
                let failed = stat(&p, "ereq") - before;
                let want = expected(in_backend, open);
                if (line.as_str(), failed) != want || connected {
                    wrong.push(format!("{how:?} open={open} backend={in_backend}: {line:?}, ereq +{failed}, server {connected}; expected {want:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{rule}:\n{}", wrong.join("\n"));
}

fn left(_: bool, open: bool) -> (&'static str, u64) {
    if open { ("bk/<NOSRV> 400 CR-- ran", 0) } else { ("bk/<NOSRV> -1 CR-- ran", 1) }
}

#[test]
fn a_wait_for_the_body_ends() {
    check("http-request wait-for-body time 2500ms", &[true], left);
}

#[test]
fn a_pause_ends() {
    check("http-request pause 2500ms", &[false, true], left);
}

#[test]
fn a_name_resolution_ends() {
    // (A name for each request: one that was asked for already is waited for less.)
    check("http-request do-resolve(txn.ip,dn,ipv4) rand,concat(,,.example)", &[false, true], left);
}

#[test]
fn an_inspect_delay_ends() {
    check("tcp-request inspect-delay 2500ms\n  tcp-request content accept if WAIT_END", &[false, true], left);
}

#[test]
fn a_tarpit_ends_with_its_answer() {
    check("http-request tarpit", &[false, true], |in_backend, _| (if in_backend { "bk/<NOSRV> 500 PT-- -" } else { "fe/<NOSRV> 500 PT-- -" }, 0));
}

/// Two waits: the second does not begin.
#[test]
fn no_other_wait_begins() {
    check("http-request pause 2500ms\n  http-request wait-for-body time 2500ms\n  http-request pause 2500ms", &[false, true], left);
}

/// Without `abortonclose` an HTTP/1 client that ends its side after a whole request, with a body
/// or without, still waits for its answer.
#[test]
fn without_abortonclose_a_whole_request_stays() {
    for request in ["GET / HTTP/1.1\r\nhost: h\r\n\r\n", "POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 3\r\n\r\nabc"] {
        for rule in ["http-request pause 400ms", "tcp-request inspect-delay 400ms\n  tcp-request content accept if WAIT_END"] {
            let p = start(rule, false, "no option abortonclose");
            p.server.set_nonblocking(false).expect("blocking");
            let mut c = TcpStream::connect(p.fe).expect("connect");
            c.write_all(request.as_bytes()).expect("request");
            c.shutdown(Shutdown::Write).expect("fin");
            c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
            let server = p.server.try_clone().expect("clone");
            let served = std::thread::spawn(move || {
                let (mut s, _) = server.accept().expect("accept");
                s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
                let mut got = Vec::new();
                let mut b = [0u8; 1024];
                while !got.ends_with(b"\r\n\r\n") && !got.ends_with(b"abc") {
                    let n = s.read(&mut b).expect("read");
                    assert_ne!(n, 0, "the server's connection was closed");
                    got.extend(&b[..n]);
                }
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").expect("answer");
            });
            let mut answer = String::new();
            c.read_to_string(&mut answer).expect("answer");
            assert!(answer.starts_with("HTTP/1.1 200 "), "{rule}, {request:?}: {answer:?}");
            served.join().expect("server");
        }
    }
}

/// The other streams of the connection go on, and what the reset ones held is let go.
#[test]
fn the_connection_serves_its_next_stream() {
    let p = start("http-request return status 204 if { method GET }\n  http-request pause 2500ms", false, "");
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_nodelay(true).expect("nodelay");
    c.set_read_timeout(Some(WAIT / 2)).expect("timeout");
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(4, 0, 0, &[]));
    for i in 0..50 {
        out.extend(head(2 * i + 1, true));
        out.extend(reset(2 * i + 1));
    }
    out.extend(head(101, false));
    c.write_all(&out).expect("requests");
    let begin = Instant::now();
    let mut got = Vec::new();
    loop {
        let mut h = [0u8; 9];
        c.read_exact(&mut h).expect("a frame");
        let mut payload = vec![0; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
        c.read_exact(&mut payload).expect("its payload");
        let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]);
        got.push((h[3], stream));
        if (h[3], stream) == (1, 101) {
            break;
        }
    }
    assert!(got.iter().all(|&(kind, s)| kind > 1 || s == 101), "an answer on a stream the client reset: {got:?}");
    assert!(begin.elapsed() < WAIT / 2, "answered after {:?}", begin.elapsed());
    // All 51 were logged by then or shortly after, and none is still held.
    p.log.set_read_timeout(Some(WAIT / 2)).expect("timeout");
    let mut line = [0u8; 2048];
    for i in 0..51 {
        p.log.recv(&mut line).unwrap_or_else(|e| panic!("line {i}: {e}"));
    }
    assert_eq!(stat(&p, "ereq"), 0);
}

/// The body's end is not known by a length, or the end of the client's side is not one of the
/// request (`no option abortonclose`): a body still coming is a request left all the same. And a
/// client that is only late (`timeout client`) while a rule holds its request.
#[test]
fn a_body_that_never_ends() {
    let chunked: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n";
    let length: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 10\r\n\r\nabc";
    let late = "timeout client 300ms\n  http-request wait-for-body time 2500ms no-fail";
    for (rule, option, request, fin, wanted) in [
        ("http-request pause 2500ms", "", chunked, true, "bk/<NOSRV> 400 CR-- ran"),
        ("http-request pause 2500ms", "no option abortonclose", length, true, "bk/<NOSRV> 400 CR-- ran"),
        (late, "", length, false, "bk/<NOSRV> 400 cR-- ran"),
    ] {
        let p = start(rule, false, option);
        let mut c = TcpStream::connect(p.fe).expect("connect");
        c.write_all(request).expect("request");
        if fin {
            c.shutdown(Shutdown::Write).expect("fin");
        }
        let mut line = [0u8; 2048];
        p.log.set_read_timeout(Some(WAIT * 2)).expect("timeout");
        let n = p.log.recv(&mut line).expect("a log line");
        let line = String::from_utf8_lossy(&line[..n]).split("]: ").nth(1).expect("a log line").trim().to_string();
        assert_eq!(line, wanted, "{rule} {option}");
    }
}

/// The log lines that come, until none does for a while.
fn lines(p: &Proxy) -> Vec<String> {
    let mut line = [0u8; 2048];
    p.log.set_read_timeout(Some(WAIT / 3)).expect("timeout");
    std::iter::from_fn(|| {
        let n = p.log.recv(&mut line).ok()?;
        Some(String::from_utf8_lossy(&line[..n]).split("]: ").nth(1)?.trim().to_string())
    })
    .collect()
}

/// The log lines of a client that sends `request` and leaves after `after`.
fn line_of(p: &Proxy, request: &[u8], after: Duration) -> Vec<String> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.write_all(request).expect("request");
    std::thread::sleep(after);
    c.shutdown(Shutdown::Write).expect("fin");
    lines(p)
}

const OPEN: &str = "POST /b HTTP/1.1\r\nhost: h\r\ncontent-length: 10\r\n\r\nabc";

/// The request and the end of the client's side are there before the proxy reads either: the
/// client had left when the wait began.
#[test]
fn a_wait_that_begins_after_the_client_left() {
    let p = start("http-request pause 2500ms", false, "");
    let signal = |name: &str| {
        let sent = Command::new("kill").args([name, &p.child.id().to_string()]).status().expect("kill");
        assert!(sent.success());
    };
    for (request, wanted) in [(OPEN, "bk/<NOSRV> 400 CR-- ran"), ("GET / HTTP/1.1\r\nhost: h\r\n\r\n", "bk/<NOSRV> -1 CR-- ran")] {
        signal("-STOP");
        let mut c = TcpStream::connect(p.fe).expect("connect");
        c.write_all(request.as_bytes()).expect("request");
        c.shutdown(Shutdown::Write).expect("fin");
        signal("-CONT");
        assert_eq!(lines(&p), [wanted]);
    }
}

/// A client `timeout client` found late leaves while the next rule waits: its request ends.
/// (`HAProxy` ends it before that, without the other rules: T742.)
#[test]
fn a_late_client_leaves() {
    let p = start("timeout client 300ms\n  http-request wait-for-body time 2500ms no-fail\n  http-request pause 2500ms", false, "");
    let ended = line_of(&p, OPEN.as_bytes(), Duration::from_millis(700));
    assert!(ended.len() == 1 && ended[0].contains("<NOSRV>") && ended[0].contains("R--"), "{ended:?}");
}

/// No rule waits and the request waits for a place at the server, its body still coming.
#[test]
fn a_body_that_ends_early_in_the_queue() {
    let p = start("http-request set-var(txn.b) str(x)", false, "no option abortonclose\n  default-server maxconn 1");
    let mut first = TcpStream::connect(p.fe).expect("connect");
    first.write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n").expect("request");
    let begin = Instant::now();
    let _held = loop {
        if let Ok(conn) = p.server.accept() {
            break conn;
        }
        assert!(begin.elapsed() < WAIT, "the first request is not at the server");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(line_of(&p, OPEN.as_bytes(), Duration::from_millis(200)), ["bk/<NOSRV> -1 CQ-- ran"]);
}
