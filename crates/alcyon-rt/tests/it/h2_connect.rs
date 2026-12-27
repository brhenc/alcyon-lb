// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A plain CONNECT over HTTP/2 to an HTTP/1.1 server (T692): the request ends at its headers
//! and what the client sends after them is tunnel data, held until the server says 2xx and
//! never sent when it refuses. Sent before, or as the chunks of a body, it is a request of the
//! client's making on a connection to the server (request smuggling).
//!
//! Set `T692_ORACLE=/path/to/haproxy` to run these tests against `HAProxy` (3.6-dev1): it
//! passes all.

use crate::common;

use alcyon_proto::hpack::HpackDecoder;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST: u8 = 3;
const ES: u8 = 1;
const EH: u8 = 4;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const CONNECT: &[(&str, &str)] = &[(":method", "CONNECT"), (":authority", "example.com:443")];
const LINE: &str = "CONNECT example.com:443 HTTP/1.1\r\nhost: example.com:443\r\n";
/// Longer than a proxy takes to forward what it wrongly would.
const QUIET: Duration = Duration::from_millis(300);

fn frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(payload.len()).expect("short").to_be_bytes()[1..].to_vec();
    v.extend_from_slice(&[kind, flags]);
    v.extend_from_slice(&sid.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (n, val) in fields {
        v.push(0);
        for s in [n, val] {
            v.push(u8::try_from(s.len()).ok().filter(|l| *l < 127).expect("short"));
            v.extend_from_slice(s.as_bytes());
        }
    }
    v
}

struct Rig {
    _child: common::Alcyon,
    _cfg: NamedTempFile,
    addr: SocketAddr,
    server: TcpListener,
    log: UdpSocket,
}

fn rig() -> Rig {
    let server = TcpListener::bind("127.0.0.1:0").expect("bind");
    let log = UdpSocket::bind("127.0.0.1:0").expect("bind");
    log.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let addr = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\nlisten fe\n bind {addr} proto h2\n log {} local0\n log-format \"%ST %tsc U=%U B=%B r=%r\"\n server s {}\n",
        log.local_addr().expect("addr"),
        server.local_addr().expect("addr")
    )
    .expect("write");
    let bin = std::env::var("T692_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").into());
    let child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let child = common::Alcyon(child);
    assert!(common::wait_listening(addr), "never listened");
    Rig { _child: child, _cfg: cfg, addr, server, log }
}

impl Rig {
    /// The server connection of the request, and its head up to and with the blank line.
    fn accept(&self) -> (TcpStream, String) {
        self.server.set_nonblocking(true).expect("nonblocking");
        let t = Instant::now();
        let mut s = loop {
            match self.server.accept() {
                Ok((s, _)) => break s,
                Err(_) => assert!(t.elapsed() < Duration::from_secs(5), "no server connection"),
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        s.set_nonblocking(false).expect("blocking");
        let head = read_head(&mut s);
        (s, head)
    }

    /// The next request's connection, `s` again or a new one, and its head.
    fn accept_or(&self, mut s: TcpStream) -> (TcpStream, String) {
        self.server.set_nonblocking(true).expect("nonblocking");
        s.set_read_timeout(Some(Duration::from_millis(5))).expect("timeout");
        let t = Instant::now();
        loop {
            if let Ok((n, _)) = self.server.accept() {
                n.set_nonblocking(false).expect("blocking");
                s = n;
                break;
            }
            if s.peek(&mut [0u8; 1]).is_ok_and(|n| n > 0) {
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(5), "no next request");
        }
        let head = read_head(&mut s);
        (s, head)
    }

    /// The log line of the CONNECT.
    fn line(&self) -> String {
        loop {
            let mut b = [0u8; 2048];
            let n = self.log.recv(&mut b).expect("a log line");
            let l = String::from_utf8_lossy(&b[..n]).into_owned();
            if l.contains("r=CONNECT") {
                return l.split_once("]: ").expect("a tag").1.trim_end().to_string();
            }
        }
    }
}

/// A head, read a byte at a time: what comes after it stays in the socket.
fn read_head(s: &mut TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).expect("a head"), 1, "cut: {}", head.escape_ascii());
        head.push(b[0]);
    }
    String::from_utf8(head).expect("text")
}

/// What comes within `wait`: the bytes, and whether the connection ended.
fn read_for(s: &mut TcpStream, wait: Duration) -> (Vec<u8>, bool) {
    s.set_read_timeout(Some(wait)).expect("timeout");
    let (mut got, mut b) = (Vec::new(), [0u8; 4096]);
    loop {
        match s.read(&mut b) {
            Ok(0) => return (got, true),
            Ok(n) => got.extend_from_slice(&b[..n]),
            // The proxy ends its side and resets: Linux tells the reader of the end alone.
            Err(e) => return (got, cfg!(not(target_os = "linux")) && e.kind() == std::io::ErrorKind::ConnectionReset),
        }
    }
}

/// `want` bytes of a tunnel.
fn expect_bytes(s: &mut TcpStream, want: &[u8]) {
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut b = vec![0u8; want.len()];
    s.read_exact(&mut b).expect("tunnel data");
    assert_eq!(b, want, "{}", b.escape_ascii());
}

#[derive(Debug, PartialEq, Eq)]
enum Ev {
    /// The `:status` of a head, and `len=<content-length>` when it has one.
    Head(String),
    Data(Vec<u8>),
    /// The end of the stream.
    End,
    Reset(u32),
}

struct Client {
    tx: TcpStream,
    rx: mpsc::Receiver<(u32, Ev)>,
}

impl Drop for Client {
    /// The reader has a copy of the socket: closed for both.
    fn drop(&mut self) {
        let _ = self.tx.shutdown(std::net::Shutdown::Both);
    }
}

impl Client {
    fn new(addr: SocketAddr) -> Self {
        let mut tx = TcpStream::connect(addr).expect("connect");
        let mut c = tx.try_clone().expect("clone");
        let (send, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut dec = HpackDecoder::new();
            loop {
                let mut h = [0u8; 9];
                if c.read_exact(&mut h).is_err() {
                    return;
                }
                let mut p = vec![0u8; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
                if c.read_exact(&mut p).is_err() {
                    return;
                }
                let sid = u32::from_be_bytes([h[5], h[6], h[7], h[8]]);
                let ev = match h[3] {
                    HEADERS => {
                        let fields = dec.decode(&p).expect("hpack");
                        let get = |n: &str| fields.iter().find(|f| f.name == n).map(|f| f.value.as_str());
                        let status = get(":status").expect("a status");
                        Ev::Head(get("content-length").map_or(status.into(), |l| format!("{status} len={l}")))
                    }
                    DATA if p.is_empty() => Ev::End,
                    DATA => Ev::Data(p),
                    RST => Ev::Reset(u32::from_be_bytes(p[..4].try_into().expect("a code"))),
                    _ => continue,
                };
                let end = ev != Ev::End && h[3] <= HEADERS && h[4] & ES != 0;
                let _ = send.send((sid, ev));
                if end {
                    let _ = send.send((sid, Ev::End));
                }
            }
        });
        tx.write_all(&[PREFACE, &frame(4, 0, 0, &[]), &frame(4, 1, 0, &[])].concat()).expect("preface");
        Self { tx, rx }
    }

    fn head(&mut self, sid: u32, fields: &[(&str, &str)], es: bool) {
        self.tx.write_all(&frame(HEADERS, EH | if es { ES } else { 0 }, sid, &block(fields))).expect("send");
    }

    fn data(&mut self, sid: u32, d: &[u8], es: bool) {
        self.tx.write_all(&frame(DATA, u8::from(es), sid, d)).expect("send");
    }

    /// What stream `sid` gets, to its end or its reset; the DATA joined.
    fn answer(&self, sid: u32) -> (String, String, Ev) {
        let (mut status, mut body) = (String::new(), Vec::new());
        loop {
            let (id, ev) = self.rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|e| panic!("{e} after {status} {}", body.escape_ascii()));
            assert_eq!(id, sid);
            match ev {
                Ev::Head(s) => status = s,
                Ev::Data(d) => body.extend_from_slice(&d),
                end => return (status, String::from_utf8(body).expect("text"), end),
            }
        }
    }

    fn next(&self) -> Ev {
        self.rx.recv_timeout(Duration::from_secs(5)).expect("a frame").1
    }
}

/// The server refuses: it never sees what the client sent for the tunnel, before its answer or
/// after, and the client, which need not end its stream, is told to stop.
#[test]
fn the_data_of_a_refused_connect_never_reaches_the_server() {
    let r = rig();
    let mut c = Client::new(r.addr);
    c.head(1, CONNECT, false);
    c.data(1, b"GET /early HTTP/1.1\r\n\r\n", false);
    let (mut s, head) = r.accept();
    assert_eq!(head, format!("{LINE}\r\n"));
    assert_eq!(read_for(&mut s, QUIET), (vec![], false), "before the answer");
    s.write_all(b"HTTP/1.1 403 F\r\nContent-Length: 6\r\n\r\n").expect("send");
    assert_eq!(c.next(), Ev::Head("403 len=6".into()));
    c.data(1, b"GET /late HTTP/1.1\r\n\r\n", false);
    assert_eq!(read_for(&mut s, QUIET).0, b"", "after it");
    s.write_all(b"denied").expect("send");
    assert_eq!(c.answer(1), (String::new(), "denied".into(), Ev::End));
    assert_eq!(c.next(), Ev::Reset(0), "NO_ERROR");
    assert_eq!(read_for(&mut s, QUIET).0, b"", "after the end");
    // The connection goes on, and no data of the tunnel is on the way of its next request.
    c.head(3, &[(":method", "GET"), (":scheme", "http"), (":authority", "a"), (":path", "/next")], true);
    let (mut s, head) = r.accept_or(s);
    assert!(head.starts_with("GET /next HTTP/1.1\r\n"), "{head}");
    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").expect("send");
    assert_eq!(c.answer(3), ("200 len=2".into(), "ok".into(), Ev::End));
}

/// The server accepts: the data held goes first, then both ways; the client's end is the
/// server's end of input, the server's close the end of the stream. The answer's own length
/// means nothing, and is not sent on (RFC 9110 9.3.6).
#[test]
fn an_accepted_connect_is_a_tunnel() {
    for length in ["", "Content-Length: 3\r\n"] {
        let r = rig();
        let mut c = Client::new(r.addr);
        c.head(1, CONNECT, false);
        c.data(1, b"early", false);
        let (mut s, head) = r.accept();
        assert_eq!(head, format!("{LINE}\r\n"));
        assert_eq!(read_for(&mut s, QUIET), (vec![], false), "before the answer");
        s.write_all(format!("HTTP/1.1 200 OK\r\n{length}\r\nhello").as_bytes()).expect("send");
        assert_eq!(c.next(), Ev::Head("200".into()));
        assert_eq!(c.next(), Ev::Data(b"hello".to_vec()));
        expect_bytes(&mut s, b"early");
        c.data(1, b"late", false);
        expect_bytes(&mut s, b"late");
        c.data(1, b"last", true);
        assert_eq!(read_for(&mut s, Duration::from_secs(5)), (b"last".to_vec(), true));
        s.write_all(b"bye").expect("send");
        drop(s);
        assert_eq!(c.answer(1), (String::new(), "bye".into(), Ev::End));
        let l = r.line();
        assert!(l.starts_with("200 ---- U=83 B="), "{l}");
        assert!(l.ends_with("r=CONNECT example.com:443 HTTP/2.0"), "{l}");
    }
}

/// More than the stream's window goes through a tunnel, both ways.
#[test]
fn a_tunnel_takes_more_than_one_window() {
    let r = rig();
    let mut c = Client::new(r.addr);
    c.head(1, CONNECT, false);
    let (mut s, _) = r.accept();
    s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").expect("send");
    assert_eq!(c.next(), Ev::Head("200".into()));
    let chunk = [b'x'; 8000];
    for _ in 0..40 {
        c.data(1, &chunk, false);
        expect_bytes(&mut s, &chunk);
    }
    // Under the 65,535 bytes the client's own window allows.
    for _ in 0..7 {
        s.write_all(&chunk).expect("send");
    }
    drop(s);
    let (_, body, end) = c.answer(1);
    assert_eq!((body.len(), end), (7 * chunk.len(), Ev::End));
}

/// A CONNECT names its target by `:authority` alone (RFC 9113 8.5), without a port if the
/// client says none; any other form is the stream's error and no request.
#[test]
fn a_connect_with_a_path_a_scheme_or_no_authority_is_reset() {
    let r = rig();
    for head in [
        &[CONNECT[0], CONNECT[1], (":path", "/")][..],
        &[CONNECT[0], CONNECT[1], (":scheme", "https")],
        &[CONNECT[0], CONNECT[1], (":scheme", "https"), (":path", "/")],
        &[CONNECT[0], ("host", "example.com:443")],
        &[CONNECT[0], (":authority", "")],
        &[CONNECT[0], (":authority", "a@example.com:443")],
    ] {
        let mut c = Client::new(r.addr);
        c.head(1, head, true);
        assert_eq!(c.answer(1), (String::new(), String::new(), Ev::Reset(1)), "{head:?}");
    }
    let mut c = Client::new(r.addr);
    c.head(1, &[CONNECT[0], (":authority", "example.com")], true);
    let (mut s, head) = r.accept();
    assert_eq!(head, "CONNECT example.com HTTP/1.1\r\nhost: example.com\r\n\r\n", "the first request the server sees");
    s.write_all(b"HTTP/1.1 403 F\r\nContent-Length: 0\r\n\r\n").expect("send");
    assert_eq!(c.answer(1), ("403 len=0".into(), String::new(), Ev::End));
}

/// A `content-length` on a CONNECT frames nothing: the data is the tunnel's all the same.
#[test]
fn a_content_length_does_not_make_the_data_a_body() {
    let r = rig();
    let mut c = Client::new(r.addr);
    c.head(1, &[CONNECT[0], CONNECT[1], ("content-length", "5")], false);
    c.data(1, b"early", false);
    let (mut s, head) = r.accept();
    assert!(head.starts_with(LINE), "{head}");
    // A server that reads the length waits for a body that does not come: the connection has
    // no other request.
    assert_eq!(read_for(&mut s, QUIET), (vec![], false), "before the answer");
    s.write_all(b"HTTP/1.1 403 F\r\nContent-Length: 0\r\n\r\n").expect("send");
    assert_eq!(read_for(&mut s, Duration::from_secs(5)), (vec![], true), "closed after it, {head}");
}

/// A client that leaves a tunnel it has not ended, or resets its stream, cut it (`CD`), whether
/// or not the server had closed its side.
#[test]
fn a_client_that_leaves_a_tunnel_open_is_logged() {
    let r = rig();
    for server_first in [true, false] {
        for reset in [true, false] {
            let mut c = Client::new(r.addr);
            c.head(1, CONNECT, false);
            let (mut s, _) = r.accept();
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nhi").expect("send");
            assert_eq!((c.next(), c.next()), (Ev::Head("200".into()), Ev::Data(b"hi".to_vec())));
            let mut held = Some(s);
            if server_first {
                held = None;
                assert_eq!(c.next(), Ev::End);
            }
            if reset {
                c.tx.write_all(&frame(RST, 0, 1, &8u32.to_be_bytes())).expect("reset");
            } else {
                c.tx.shutdown(std::net::Shutdown::Both).expect("leave");
            }
            let line = r.line();
            assert!(line.starts_with("200 CD--"), "server first {server_first}, reset {reset}: {line}");
            drop(held);
        }
    }
}
