// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A rule announces more body than the request has (`http-request set-header content-length 10`
//! over 3 bytes): the server would wait for the rest, so the end of the body is an error
//! (`http-messaging/h1_clen_short_payload.vtc`, `h1_make_data`).
//!
//! The whole request here before its head goes to the server: the server gets the head alone and
//! the end of the connection, the client a 500 (`IH`). Else the server gets what there is and the
//! end; an HTTP/1 client gets a 502 (`SH`), one of an HTTP/2 stream a 500 (`IH`). A response that
//! began before is `SD` or `ID`. An HTTP/2 server gets the end of the stream.
//!
//! Measured on `HAProxy` 3.6-dev1: `T281_ORACLE=/path/to/haproxy` runs every test against it.

use crate::common;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
/// The first two bytes of ten.
const HALF: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nok";

struct Proxy {
    child: Child,
    fe: SocketAddr,
    log: UdpSocket,
    server: TcpListener,
    dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A proxy that makes every request with a `content-length` one of `len` bytes.
fn start(len: usize, server_options: &str) -> Proxy {
    let log = UdpSocket::bind("127.0.0.1:0").expect("bind log");
    log.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let server = TcpListener::bind("127.0.0.1:0").expect("bind server");
    let fe = common::reserve_addr();
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = format!(
        "global\n  stats socket {}/s.sock level admin\n\
         defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 2s\n\
         frontend fe\n  bind {fe}\n  log {} local0\n  log-format \"%b/%s %ST %ts\"\n\
         \x20 http-request set-header content-length {len} if {{ req.hdr(content-length) -m found }}\n  default_backend bk\n\
         backend bk\n  server s {} {server_options}\n",
        dir.path().display(),
        log.local_addr().expect("addr"),
        server.local_addr().expect("addr"),
    );
    let path = dir.path().join("a.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_config(&cfg), "not listening:\n{cfg}");
    Proxy { child, fe, log, server, dir }
}

fn timed(s: TcpStream) -> TcpStream {
    s.set_nodelay(true).expect("nodelay");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s
}

impl Proxy {
    fn client(&self) -> TcpStream {
        timed(TcpStream::connect(self.fe).expect("connect"))
    }

    fn accept(&self) -> TcpStream {
        timed(self.server.accept().expect("accept").0)
    }

    /// `backend/server status termination` of the next request that ended.
    fn line(&self) -> String {
        let mut line = [0u8; 2048];
        let n = self.log.recv(&mut line).expect("a log line");
        String::from_utf8_lossy(&line[..n]).split("]: ").nth(1).expect("a log line").trim().to_string()
    }

    /// `eresp` of the server, and `hrsp_5xx` of the frontend.
    fn counted(&self) -> (u64, u64) {
        let mut s = UnixStream::connect(self.dir.path().join("s.sock")).expect("stats socket");
        s.write_all(b"show stat\n").expect("command");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("answer");
        let value = |row: &str, column: &str| {
            let at = out.lines().next().expect("header").split(',').position(|c| c == column).expect("column");
            out.lines().find(|l| l.starts_with(row)).expect("row").split(',').nth(at).expect("value").parse().unwrap_or(0)
        };
        (value("bk,s,", "eresp"), value("fe,FRONTEND,", "hrsp_5xx"))
    }

    /// The server saw the end of `failed`, and the client's connection serves another request,
    /// on another connection to the server.
    fn goes_on(&self, client: &mut TcpStream, failed: &mut TcpStream) {
        assert_eq!(rest(failed), b"", "the server got more");
        client.write_all(b"GET /next HTTP/1.1\r\nhost: h\r\n\r\n").expect("second request");
        let mut server = self.accept();
        let head = read_head(&mut server);
        assert!(head.starts_with("GET /next "), "{head}");
        server.write_all(OK).expect("response");
        assert_eq!(answer(client), "200 ok");
        assert_eq!(self.line(), "bk/s 200 --");
    }
}

/// Up to the end of a head, and nothing behind it.
fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut byte).expect("a head"), 1, "closed in the head: {:?}", String::from_utf8_lossy(&head));
        head.push(byte[0]);
    }
    String::from_utf8(head).expect("text").to_ascii_lowercase().replacen("get ", "GET ", 1)
}

/// What comes until the peer closes.
fn rest(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    match s.read_to_end(&mut out) {
        // The proxy ends its side and resets: Linux tells the reader of the end alone.
        Err(e) if cfg!(not(target_os = "linux")) && e.kind() == std::io::ErrorKind::ConnectionReset => {}
        end => drop(end.expect("the end of the connection")),
    }
    out
}

/// The status and, of a 200, the body of the next response.
fn answer(s: &mut TcpStream) -> String {
    let head = read_head(s);
    let len = head.lines().find_map(|l| l.strip_prefix("content-length: ")).expect("a length").parse().expect("number");
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).expect("body");
    let status = head.split(' ').nth(1).expect("status").to_string();
    if status == "200" { format!("200 {}", String::from_utf8_lossy(&body)) } else { status }
}

const HEAD: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 3\r\n\r\n";

#[test]
fn a_whole_request_is_a_500_and_the_server_gets_the_head_alone() {
    let p = start(10, "");
    let mut c = p.client();
    c.write_all(&[HEAD, b"abc"].concat()).expect("request");
    let mut s = p.accept();
    let head = read_head(&mut s);
    assert!(head.contains("content-length: 10\r\n"), "{head}");
    assert_eq!(answer(&mut c), "500");
    assert_eq!(p.line(), "bk/s 500 IH");
    assert_eq!(p.counted(), (1, 1));
    p.goes_on(&mut c, &mut s);
}

/// The body comes once the server has the head.
#[test]
fn a_streamed_request_is_a_502_and_the_server_gets_the_body() {
    // (More than a buffer as well.)
    for (len, body) in [(10, b"abc".to_vec()), (100_000, vec![b'x'; 50_000])] {
        let p = start(len, "");
        let mut c = p.client();
        c.write_all(format!("POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes()).expect("head");
        let mut s = p.accept();
        read_head(&mut s);
        c.write_all(&body).expect("body");
        let mut got = vec![0u8; body.len()];
        s.read_exact(&mut got).expect("the body");
        assert_eq!(got, body);
        assert_eq!(answer(&mut c), "502");
        assert_eq!(p.line(), "bk/s 502 SH");
        assert_eq!(p.counted(), (2, 1));
        p.goes_on(&mut c, &mut s);
    }
}

/// The server answered before the end of the body: the client has its response, and the
/// connection to the server is not used again.
#[test]
fn a_response_before_the_end_of_the_body_is_delivered() {
    let p = start(10, "");
    let mut c = p.client();
    c.write_all(HEAD).expect("head");
    let mut s = p.accept();
    read_head(&mut s);
    s.write_all(OK).expect("response");
    assert_eq!(answer(&mut c), "200 ok");
    c.write_all(b"abc").expect("body");
    let mut got = [0u8; 3];
    s.read_exact(&mut got).expect("the body");
    assert_eq!(p.line(), "bk/s 200 SD");
    assert_eq!(p.counted(), (1, 0));
    p.goes_on(&mut c, &mut s);
}

/// Half a response is cut there.
#[test]
fn a_response_under_way_is_cut() {
    let p = start(10, "");
    let mut c = p.client();
    c.write_all(HEAD).expect("head");
    let mut s = p.accept();
    read_head(&mut s);
    s.write_all(HALF).expect("response");
    assert!(read_head(&mut c).starts_with("http/1.1 200 "));
    c.write_all(b"abc").expect("body");
    assert_eq!(rest(&mut c), b"ok");
    assert_eq!(rest(&mut s), b"abc");
    assert_eq!(p.line(), "bk/s 200 SD");
    assert_eq!(p.counted(), (1, 0));
}

/// A length the body has, and a length on a request that has no body: the server answers.
#[test]
fn a_length_that_fits_and_one_without_a_body_are_no_errors() {
    for (len, request, closes) in [
        (3, [HEAD, b"abc"].concat(), false),
        (10, b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 0\r\n\r\n".to_vec(), true),
    ] {
        let p = start(len, "");
        let mut c = p.client();
        c.write_all(&request).expect("request");
        let mut s = p.accept();
        let head = read_head(&mut s);
        assert!(head.contains(&format!("content-length: {len}\r\n")), "{head}");
        assert_eq!(head.contains("connection: close\r\n"), closes, "{head}");
        s.write_all(OK).expect("response");
        assert_eq!(answer(&mut c), "200 ok");
        assert_eq!(p.line(), "bk/s 200 --");
        assert_eq!(p.counted(), (0, 0));
    }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(payload.len()).expect("short").to_be_bytes()[1..].to_vec();
    f.extend([kind, flags]);
    f.extend(stream.to_be_bytes());
    f.extend(payload);
    f
}

/// A request head on `stream`: a POST of 3 bytes, or a GET.
fn h2_head(stream: u32, post: bool) -> Vec<u8> {
    let mut block = Vec::new();
    let mut fields = vec![(":method", if post { "POST" } else { "GET" }), (":scheme", "http"), (":authority", "h"), (":path", "/next")];
    if post {
        fields.push(("content-length", "3"));
    }
    for (name, value) in fields {
        block.extend([0, u8::try_from(name.len()).expect("short")]);
        block.extend(name.as_bytes());
        block.push(u8::try_from(value.len()).expect("short"));
        block.extend(value.as_bytes());
    }
    frame(1, if post { 4 } else { 5 }, stream, &block)
}

/// The next frame: kind, flags, stream, payload.
fn read_frame(s: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
    let mut h = [0u8; 9];
    s.read_exact(&mut h).expect("a frame");
    let mut payload = vec![0u8; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
    s.read_exact(&mut payload).expect("a payload");
    (h[3], h[4], u32::from_be_bytes([h[5], h[6], h[7], h[8]]), payload)
}

/// How `stream` ends: its status, then `end` or the code of its reset.
fn h2_answer(s: &mut TcpStream, stream: u32) -> String {
    let mut status = "";
    loop {
        let (kind, flags, id, payload) = read_frame(s);
        if id != stream {
            continue;
        }
        match kind {
            1 => {
                // `:status` 200 and 500 are single entries of the static table.
                status = match payload[0] {
                    0x88 => "200",
                    0x8e => "500",
                    _ => "?",
                };
                if flags & 1 != 0 {
                    return format!("{status} end");
                }
            }
            0 if flags & 1 != 0 => return format!("{status} end"),
            3 => return format!("{status} reset {}", payload[3]),
            _ => {}
        }
    }
}

/// An HTTP/2 client: whole, or its body once the server has the head, with nothing, a whole
/// response or half of one sent by the server before the end.
#[test]
fn an_http2_stream_gets_a_500_or_its_response() {
    for (whole, response, body, answered, line, counted) in [
        (true, None, &b""[..], "500 end", "bk/s 500 IH", (1, 1)),
        (false, None, b"abc", "500 end", "bk/s 500 IH", (1, 1)),
        (false, Some(OK), b"abc", "200 end", "bk/s 200 ID", (1, 0)),
        (false, Some(HALF), b"abc", "200 reset 8", "bk/s 200 ID", (1, 0)),
    ] {
        let p = start(10, "");
        let mut c = p.client();
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        out.extend(frame(4, 0, 0, &[]));
        out.extend(h2_head(1, true));
        if whole {
            out.extend(frame(0, 1, 1, b"abc"));
        }
        c.write_all(&out).expect("request");
        let mut s = p.accept();
        let head = read_head(&mut s);
        assert!(head.contains("content-length: 10\r\n"), "{head}");
        if !whole {
            c.write_all(&frame(0, 0, 1, b"abc")).expect("body");
            let mut got = [0u8; 3];
            s.read_exact(&mut got).expect("the body");
            assert_eq!(got, body);
            if let Some(response) = response {
                s.write_all(response).expect("response");
                // The client has it before the request ends.
                while !matches!(read_frame(&mut c), (1, _, 1, payload) if payload[0] == 0x88) {}
            }
            c.write_all(&frame(0, 1, 1, b"")).expect("end");
        }
        let got = h2_answer(&mut c, 1);
        // (The status went by above when the response came first.)
        assert_eq!(got.trim_start(), if response.is_some() { &answered[4..] } else { answered }, "{line}");
        assert_eq!(p.line(), line);
        assert_eq!(p.counted(), counted, "{line}");
        assert_eq!(rest(&mut s), b"", "{line}");
        // The connection's other streams go on, on another connection to the server.
        c.write_all(&h2_head(3, false)).expect("second request");
        let mut s = p.accept();
        assert!(read_head(&mut s).starts_with("GET /next "));
        s.write_all(OK).expect("response");
        assert_eq!(h2_answer(&mut c, 3), "200 end");
        assert_eq!(p.line(), "bk/s 200 --");
    }
}

/// An HTTP/2 server: the stream ends after the bytes there are, and the server refuses it.
#[test]
fn an_http2_server_gets_the_end_of_the_stream() {
    let p = start(10, "proto h2");
    let mut c = p.client();
    c.write_all(&[HEAD, b"abc"].concat()).expect("request");
    let mut s = p.accept();
    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).expect("preface");
    s.write_all(&frame(4, 0, 0, &[])).expect("settings");
    let mut body = Vec::new();
    let stream = loop {
        let (kind, flags, id, payload) = read_frame(&mut s);
        if kind == 0 {
            body.extend(payload);
            if flags & 1 != 0 {
                break id;
            }
        }
    };
    assert_eq!(body, b"abc");
    s.write_all(&frame(3, 0, stream, &1u32.to_be_bytes())).expect("reset");
    assert_eq!(answer(&mut c), "502");
    assert_eq!(p.line(), "bk/s 502 SH");
}
