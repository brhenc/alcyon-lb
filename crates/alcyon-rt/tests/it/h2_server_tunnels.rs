// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T548: CONNECT, WebSocket and other upgrades from HTTP/1.1 and HTTP/2 clients to servers
//! that speak HTTP/2 (RFC 8441), and the two halves of a tunnel ending apart, for HTTP/1.1
//! servers too.
//!
//! Every expected value (heads, bodies, log status, `%B`, `%U` and termination flags) was
//! measured on `HAProxy` 3.6-dev1-c28e778eb. `T281_ORACLE=/path/to/haproxy` runs the tests
//! against it: they all pass there.

use crate::common;

use alcyon_proto::hpack::HpackDecoder;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_101: &str = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
const CONNECT: &str = "CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\n\r\n";
const CONNECT_200: &str = "HTTP/1.1 200 OK\r\n\r\n";
const DENIED: &str = "HTTP/1.1 403 Forbidden\r\ncontent-length: 6\r\n\r\ndenied";
const WAIT: Duration = Duration::from_secs(5);

fn ws(method: &str) -> String {
    format!("{method} /ws HTTP/1.1\r\nHost: a.b\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n")
}

fn frame(ftype: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(payload.len()).expect("short").to_be_bytes()[1..].to_vec();
    v.extend_from_slice(&[ftype, flags]);
    v.extend_from_slice(&stream.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Literal fields without indexing, new names, no Huffman.
fn fields(f: &[(&str, &str)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (n, val) in f {
        v.extend_from_slice(&[0, u8::try_from(n.len()).expect("short")]);
        v.extend_from_slice(n.as_bytes());
        v.push(u8::try_from(val.len()).expect("short"));
        v.extend_from_slice(val.as_bytes());
    }
    v
}

/// One end of an HTTP/2 connection. What comes is told as text: `HEADERS 1 a=b; ES`,
/// `DATA 1 <bytes> ES`, `RST 1 8`, `WU 1`; SETTINGS and PING are not told.
struct H2 {
    s: TcpStream,
    buf: Vec<u8>,
    dec: HpackDecoder,
    /// What may be sent, on the connection and on the stream.
    window: [i64; 2],
}

impl H2 {
    fn new(s: TcpStream) -> Self {
        s.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
        Self { s, buf: Vec::new(), dec: HpackDecoder::new(), window: [65535; 2] }
    }

    fn send(&mut self, ftype: u8, flags: u8, stream: u32, payload: &[u8]) {
        let _ = self.s.write_all(&frame(ftype, flags, stream, payload));
    }

    /// The next frame (type, flags, stream, payload); `None` at the end, or when `wait` is over.
    fn next(&mut self, wait: Duration) -> Option<(u8, u8, u32, Vec<u8>)> {
        let end = Instant::now() + wait;
        let mut tmp = [0; 16384];
        loop {
            if self.buf.starts_with(b"PRI") && self.buf.len() >= 24 {
                self.buf.drain(..24);
            }
            if self.buf.len() >= 9 && !self.buf.starts_with(b"PRI") {
                let n = 9 + u32::from_be_bytes([0, self.buf[0], self.buf[1], self.buf[2]]) as usize;
                if self.buf.len() >= n {
                    let f: Vec<u8> = self.buf.drain(..n).collect();
                    let sid = u32::from_be_bytes([f[5], f[6], f[7], f[8]]);
                    match f[3] {
                        4 if f[4] == 0 => {
                            if let Some(w) = f[9..].chunks(6).find(|c| c[..2] == [0, 4]) {
                                self.window[1] += i64::from(u32::from_be_bytes([w[2], w[3], w[4], w[5]])) - 65535;
                            }
                            self.send(4, 1, 0, &[]);
                        }
                        8 => self.window[usize::from(sid != 0)] += i64::from(u32::from_be_bytes([f[9], f[10], f[11], f[12]])),
                        _ => {}
                    }
                    return Some((f[3], f[4], sid, f[9..].to_vec()));
                }
            }
            match self.s.read(&mut tmp) {
                Ok(0) => return None,
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    if Instant::now() > end {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
    }

    fn told(&mut self, f: &(u8, u8, u32, Vec<u8>)) -> Option<String> {
        let es = if f.1 & 1 != 0 { " ES" } else { "" };
        Some(match f.0 {
            0 => format!("DATA {} {}{es}", f.2, String::from_utf8_lossy(&f.3)),
            1 => {
                let l = self.dec.decode(&f.3).expect("hpack");
                let l: Vec<String> = l.iter().map(|f| format!("{}={};", f.name, f.value)).collect();
                format!("HEADERS {} {}{es}", f.2, l.concat())
            }
            3 => format!("RST {} {}", f.2, f.3[3]),
            8 => format!("WU {}", f.2),
            _ => return None,
        })
    }

    /// The next thing told that is no `WINDOW_UPDATE`; `-` when nothing more comes.
    fn read(&mut self) -> String {
        while let Some(f) = self.next(WAIT) {
            if let Some(t) = self.told(&f).filter(|t| !t.starts_with("WU")) {
                return t;
            }
        }
        "-".to_string()
    }
}

/// What the HTTP/2 server does with each request.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    /// 200, then every DATA comes back, and `late` behind the client's end.
    Echo,
    /// [`Does::Echo`], with no `ENABLE_CONNECT_PROTOCOL` in its SETTINGS.
    EchoNoExtended,
    /// 200, and `last` with `END_STREAM` at the first DATA.
    EndsFirst,
    /// 200, and `RST_STREAM` CANCEL at the first DATA.
    Resets,
    /// 403, its 6 bytes a little later.
    Refuses,
}

/// An HTTP/2 server; what it is sent, with the number of the connection.
fn h2_server(does: Does) -> (SocketAddr, mpsc::Receiver<(usize, String)>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for (n, c) in l.incoming().map_while(Result::ok).enumerate() {
            let tx = tx.clone();
            thread::spawn(move || h2_serve(H2::new(c), does, |t| drop(tx.send((n, t)))));
        }
    });
    (addr, rx)
}

fn h2_serve(mut h: H2, does: Does, tell: impl Fn(String)) {
    let ext: &[u8] = if does == Does::EchoNoExtended { &[] } else { &[0, 8, 0, 0, 0, 1] };
    h.send(4, 0, 0, ext);
    // To send on the stream, and whether its end follows.
    let (mut out, mut end) = (Vec::new(), false);
    while let Some(f) = h.next(WAIT) {
        let sid = f.2;
        if let Some(t) = h.told(&f).filter(|t| !t.starts_with("WU")) {
            tell(t);
        }
        match (f.0, does) {
            (1, Does::Refuses) => {
                h.send(1, 4, sid, &fields(&[(":status", "403"), ("content-length", "6")]));
                thread::sleep(Duration::from_millis(100));
                h.send(0, 1, sid, b"denied");
            }
            // An ordinary request.
            (1, _) if f.1 & 1 != 0 => h.send(1, 5, sid, &fields(&[(":status", "200")])),
            (1, _) => h.send(1, 4, sid, &fields(&[(":status", "200")])),
            (0, Does::EndsFirst) if f.3 == b"bye" => h.send(0, 1, sid, b"last"),
            (0, Does::Resets) => h.send(3, 0, sid, &[0, 0, 0, 8]),
            (0, Does::Echo | Does::EchoNoExtended) => {
                if !f.3.is_empty() {
                    let n = u32::try_from(f.3.len()).expect("short").to_be_bytes();
                    h.send(8, 0, 0, &n);
                    h.send(8, 0, sid, &n);
                }
                out.extend_from_slice(&f.3);
                end = f.1 & 1 != 0;
                if end {
                    out.extend_from_slice(b"late");
                }
            }
            _ => {}
        }
        while !out.is_empty() {
            let n = usize::try_from(h.window[0].min(h.window[1]).clamp(0, 16384)).expect("clamped").min(out.len());
            if n == 0 {
                break;
            }
            let part: Vec<u8> = out.drain(..n).collect();
            h.window.iter_mut().for_each(|w| *w -= i64::try_from(n).expect("short"));
            h.send(0, u8::from(end && out.is_empty()), sid.max(1), &part);
        }
    }
}

/// An HTTP/1.1 server that reads a request head, answers `head`, tells what it is sent then
/// and says `late` behind the client's end.
fn h1_server(head: &'static str) -> (SocketAddr, mpsc::Receiver<(usize, String)>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for (i, mut c) in l.incoming().map_while(Result::ok).enumerate() {
            c.set_read_timeout(Some(WAIT)).expect("timeout");
            let mut b = [0; 4096];
            let _ = c.read(&mut b);
            let _ = c.write_all(head.as_bytes());
            loop {
                match c.read(&mut b) {
                    Ok(n) if n > 0 => {
                        let _ = tx.send((i, String::from_utf8_lossy(&b[..n]).into_owned()));
                        if &b[..n] == b"bye" {
                            let _ = c.write_all(b"last");
                            let _ = c.shutdown(Shutdown::Write);
                        }
                    }
                    _ => break,
                }
            }
            let _ = tx.send((i, "EOF".to_string()));
            let _ = c.write_all(b"late");
        }
    });
    (addr, rx)
}

struct Proxy {
    _child: common::Alcyon,
    h1: SocketAddr,
    h2: SocketAddr,
    _dir: tempfile::TempDir,
    logs: mpsc::Receiver<String>,
}

fn proxy(server: SocketAddr, opts: &str) -> Proxy {
    let dir = tempfile::tempdir().expect("dir");
    let (h1, h2) = (common::reserve_addr(), common::reserve_addr());
    let cfg = dir.path().join("t.cfg");
    let text = format!(
        "global\n  nbthread 1\n  log stdout format raw local0\n\
         defaults\n  mode http\n  log global\n  log-format \"LOG %ST %B %U %ts\"\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n  timeout tunnel 1500ms\n  http-reuse always\n\
         frontend f1\n  bind {h1}\n  default_backend be\n\
         frontend f2\n  bind {h2} proto h2\n  default_backend be\n\
         backend be\n  server s {server} {opts}\n"
    );
    std::fs::write(&cfg, text).expect("cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child =
        Command::new(bin).arg("-db").arg("-f").arg(&cfg).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map(common::Alcyon).expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let (tx, logs) = mpsc::channel();
    thread::spawn(move || {
        use std::io::BufRead;
        for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    assert!(common::wait_listening(h1) && common::wait_listening(h2), "never listened");
    Proxy { _child: child, h1, h2, _dir: dir, logs }
}

impl Proxy {
    /// The next request's line (a connection without one, as the probes', has no status or 400).
    fn log(&self) -> String {
        loop {
            let l = self.logs.recv_timeout(WAIT).expect("a log line");
            if l.starts_with("LOG") && !l.starts_with("LOG 400 0 0") && !l.starts_with("LOG 0 ") {
                return l;
            }
        }
    }

    fn h1(&self, request: &str) -> TcpStream {
        let mut c = TcpStream::connect(self.h1).expect("connect");
        c.set_read_timeout(Some(WAIT)).expect("timeout");
        c.write_all(request.as_bytes()).expect("send");
        c
    }

    /// An HTTP/2 client that sent the HEADERS of stream 1.
    fn h2(&self, head: &[(&str, &str)]) -> H2 {
        let mut h = H2::new(TcpStream::connect(self.h2).expect("connect"));
        h.s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("send");
        h.send(4, 0, 0, &[]);
        h.send(1, 4, 1, &fields(head));
        h
    }
}

const H2_WS: &[(&str, &str)] =
    &[(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"), (":authority", "a.b"), (":path", "/ws"), ("sec-websocket-version", "13")];
const H2_CONNECT: &[(&str, &str)] = &[(":method", "CONNECT"), (":authority", "h:1")];
const SRV_CONNECT: &str = "HEADERS 1 :method=CONNECT;:authority=h:1;";

/// `want` comes next, all of it.
fn expect(c: &mut TcpStream, want: &str) {
    let mut b = vec![0; want.len()];
    let r = c.read_exact(&mut b);
    assert_eq!((String::from_utf8_lossy(&b).as_ref(), r.is_ok()), (want, true));
}

fn expect_eof(c: &mut TcpStream) {
    let mut b = [0; 64];
    let n = c.read(&mut b).expect("an end, not a reset or a wait");
    assert_eq!(String::from_utf8_lossy(&b[..n]), "", "the end");
}

fn told(rx: &mpsc::Receiver<(usize, String)>) -> String {
    rx.recv_timeout(WAIT).map_or_else(|_| "nothing".to_string(), |(_, t)| t)
}

/// The two requests for a tunnel of an HTTP/1.1 client: what the server is sent, what the
/// client is answered.
fn h1_tunnels() -> [(String, String, &'static str); 2] {
    let sent = format!(
        "HEADERS 1 :method=CONNECT;:scheme=https;:authority=a.b;:path=/ws;:protocol=websocket;sec-websocket-key={KEY};sec-websocket-version=13;"
    );
    [(ws("GET"), sent, WS_101), (CONNECT.to_string(), SRV_CONNECT.to_string(), CONNECT_200)]
}

/// The client's FIN is the stream's `END_STREAM`; what the server still sends arrives.
#[test]
fn an_h1_clients_tunnel_goes_both_ways_and_its_halves_end_apart() {
    let (srv, seen) = h2_server(Does::Echo);
    let p = proxy(srv, "proto h2");
    for ((request, sent, answer), log) in h1_tunnels().into_iter().zip(["LOG 101 73 143 --", "LOG 200 40 50 --"]) {
        let mut c = p.h1(&request);
        expect(&mut c, answer);
        // (The second is on the first one's connection.)
        assert_eq!(told(&seen).replace("HEADERS 3", "HEADERS 1"), sent);
        c.write_all(b"ping").expect("send");
        expect(&mut c, "ping");
        assert!(told(&seen).ends_with(" ping"));
        c.shutdown(Shutdown::Write).expect("fin");
        assert!(told(&seen).ends_with("  ES"), "an empty DATA with END_STREAM");
        expect(&mut c, "late");
        expect_eof(&mut c);
        assert_eq!(p.log(), log);
    }
}

/// The same from an HTTP/2 client, which sends no `sec-websocket-key` and is given no accept.
#[test]
fn an_h2_clients_tunnel_goes_both_ways_and_its_halves_end_apart() {
    let ws = "HEADERS 1 :method=CONNECT;:scheme=https;:authority=a.b;:path=/ws;:protocol=websocket;sec-websocket-version=13;";
    for (head, sent, log) in [(H2_WS, ws, "LOG 101 73 113 --"), (H2_CONNECT, SRV_CONNECT, "LOG 200 40 50 --")] {
        let (srv, seen) = h2_server(Does::Echo);
        let p = proxy(srv, "proto h2");
        let mut c = p.h2(head);
        assert_eq!(c.read(), "HEADERS 1 :status=200;");
        assert_eq!(told(&seen), sent);
        c.send(0, 0, 1, b"ping");
        assert_eq!(c.read(), "DATA 1 ping");
        assert_eq!(told(&seen), "DATA 1 ping");
        c.send(0, 1, 1, b"");
        assert_eq!(told(&seen), "DATA 1  ES");
        // The end may come with `late` or behind it.
        let late = c.read();
        assert!(late == "DATA 1 late ES" || (late == "DATA 1 late" && c.read() == "DATA 1  ES"), "{late}");
        assert_eq!(p.log(), log);
    }
}

/// The client's last data and its end in one write: the server gets both (T737).
#[test]
fn an_h2_clients_last_data_and_end_together_both_reach_the_server() {
    let (srv, seen) = h2_server(Does::Echo);
    let p = proxy(srv, "proto h2");
    let mut c = p.h2(H2_CONNECT);
    assert_eq!(c.read(), "HEADERS 1 :status=200;");
    assert!(told(&seen).starts_with("HEADERS"));
    c.s.write_all(&[frame(0, 0, 1, b"ping"), frame(0, 1, 1, b"")].concat()).expect("send");
    assert_eq!([told(&seen), told(&seen)], ["DATA 1 ping", "DATA 1  ES"]);
    // (The server's `late` may come with it.)
    assert!(c.read().starts_with("DATA 1 ping"));
}

/// The server's `END_STREAM` is the client's end; what the client still sends arrives.
#[test]
fn a_server_that_ends_first_is_still_sent_what_the_client_says() {
    for ((request, _, answer), log) in h1_tunnels().into_iter().zip(["LOG 101 69 146 --", "LOG 200 36 53 --"]) {
        let (srv, seen) = h2_server(Does::EndsFirst);
        let p = proxy(srv, "proto h2");
        let mut c = p.h1(&request);
        expect(&mut c, answer);
        c.write_all(b"bye").expect("send");
        expect(&mut c, "last");
        expect_eof(&mut c);
        c.write_all(b"more").expect("send");
        assert!(told(&seen).starts_with("HEADERS"));
        assert_eq!([told(&seen), told(&seen)], ["DATA 1 bye", "DATA 1 more"]);
        c.shutdown(Shutdown::Write).expect("fin");
        assert_eq!(told(&seen), "DATA 1  ES");
        assert_eq!(p.log(), log);
    }
    let (srv, seen) = h2_server(Does::EndsFirst);
    let p = proxy(srv, "proto h2");
    let mut c = p.h2(H2_CONNECT);
    assert_eq!(c.read(), "HEADERS 1 :status=200;");
    c.send(0, 0, 1, b"bye");
    let last = c.read();
    assert!(last == "DATA 1 last ES" || (last == "DATA 1 last" && c.read() == "DATA 1  ES"), "{last}");
    // In one write: the end was lost when both came in one read (T737).
    c.s.write_all(&[frame(0, 0, 1, b"more"), frame(0, 1, 1, b"")].concat()).expect("send");
    assert!(told(&seen).starts_with("HEADERS"));
    assert_eq!([told(&seen), told(&seen), told(&seen)], ["DATA 1 bye", "DATA 1 more", "DATA 1  ES"]);
    assert_eq!(p.log(), "LOG 200 36 53 --");
}

/// The server's `RST_STREAM` ends both sides at once, `SD`.
#[test]
fn a_tunnel_the_server_resets_ends_sd() {
    let (srv, _seen) = h2_server(Does::Resets);
    let p = proxy(srv, "proto h2");
    for ((request, _, answer), log) in h1_tunnels().into_iter().zip(["LOG 101 65 142 SD", "LOG 200 32 49 SD"]) {
        let mut c = p.h1(&request);
        expect(&mut c, answer);
        c.write_all(b"rst").expect("send");
        expect_eof(&mut c);
        assert_eq!(p.log(), log);
    }
    let mut c = p.h2(H2_CONNECT);
    assert_eq!(c.read(), "HEADERS 1 :status=200;");
    c.send(0, 0, 1, b"rst");
    assert_eq!([c.read(), c.read()], ["DATA 1  ES", "RST 1 0"]);
    assert_eq!(p.log(), "LOG 200 32 49 SD");
}

/// `timeout tunnel` is the idle tunnel's, not `timeout client` or `timeout server`.
#[test]
fn an_idle_tunnel_ends_with_timeout_tunnel() {
    let (srv, _seen) = h2_server(Does::Echo);
    let p = proxy(srv, "proto h2");
    let mut c = p.h1(CONNECT);
    expect(&mut c, CONNECT_200);
    let t = Instant::now();
    expect_eof(&mut c);
    assert!((1200..4000).contains(&t.elapsed().as_millis()), "{:?}", t.elapsed());
    assert_eq!(p.log(), "LOG 200 32 46 cD");
}

/// A refusal is an ordinary response: relayed whole, both connections kept.
#[test]
fn a_refused_tunnel_is_an_ordinary_response() {
    let (srv, seen) = h2_server(Does::Refuses);
    let p = proxy(srv, "proto h2");
    let mut c = p.h1(CONNECT);
    expect(&mut c, DENIED);
    assert_eq!([told(&seen), told(&seen)], [SRV_CONNECT, "DATA 1  ES"]);
    assert_eq!(p.log(), "LOG 403 53 46 --");
    c.write_all(b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n").expect("send");
    expect(&mut c, DENIED);
    assert!(told(&seen).starts_with("HEADERS 3 :method=GET;"), "on the same connection");
    assert_eq!(p.log(), "LOG 403 53 39 --");
    drop(c);
    // Bytes sent for the tunnel ahead of the refusal go nowhere: the server's stream is reset
    // behind its response, and the h1 client, which cannot send a request after them, let go.
    for ((request, ..), log) in h1_tunnels().into_iter().zip(["LOG 403 53 144 SD", "LOG 403 53 51 SD"]) {
        let mut c = p.h1(&format!("{request}EARLY"));
        expect(&mut c, "HTTP/1.1 403 Forbidden\r\ncontent-length: 6\r\nconnection: close\r\n\r\ndenied");
        expect_eof(&mut c);
        assert_eq!(p.log(), log);
        assert!(told(&seen).starts_with("HEADERS"));
        assert!(told(&seen).starts_with("RST"));
    }
}

/// Bytes the client sent ahead of the answer wait for it.
#[test]
fn early_bytes_go_once_the_tunnel_is_open() {
    let (srv, seen) = h2_server(Does::Echo);
    let p = proxy(srv, "proto h2");
    let mut c = p.h1(&format!("{CONNECT}EARLY"));
    expect(&mut c, &format!("{CONNECT_200}EARLY"));
    assert_eq!([told(&seen), told(&seen)], [SRV_CONNECT, "DATA 1 EARLY"]);
}

/// RFC 8441 needs the server's leave; a CONNECT does not. A request with a body, or another
/// method than GET, has no extended CONNECT. 502 at once, `SH`, no stream opened.
#[test]
fn an_upgrade_the_server_cannot_take_is_a_502() {
    let post = ws("POST").replace("\r\n\r\n", "\r\nContent-Length: 4\r\n\r\nbody");
    for (does, request) in [(Does::EchoNoExtended, ws("GET")), (Does::Echo, ws("DELETE")), (Does::Echo, post)] {
        let (srv, seen) = h2_server(does);
        let p = proxy(srv, "proto h2");
        let mut c = p.h1(&request);
        let t = Instant::now();
        expect(&mut c, "HTTP/1.1 502 Bad Gateway\r\n");
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        let l = p.log();
        assert!(l.starts_with("LOG 502 0 ") && l.ends_with(" SH"), "{l}");
        assert!(seen.recv_timeout(Duration::from_millis(100)).is_err(), "no stream");
    }
    let (srv, _seen) = h2_server(Does::EchoNoExtended);
    let p = proxy(srv, "proto h2");
    expect(&mut p.h1(CONNECT), CONNECT_200);
}

/// The first protocol asked for is the `:protocol`; one that is not `websocket` has no accept.
#[test]
fn another_protocol_is_carried_by_its_name() {
    let (srv, seen) = h2_server(Does::Echo);
    let p = proxy(srv, "proto h2");
    let mut c = p.h1("GET http://a.b/x HTTP/1.1\r\nHost: a.b\r\nConnection: keep-alive, Upgrade\r\nUpgrade: foo, bar\r\nContent-Length: 0\r\n\r\n");
    expect(&mut c, "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\n");
    assert_eq!(told(&seen), "HEADERS 1 :method=CONNECT;:scheme=http;:authority=a.b;:path=/x;:protocol=foo;content-length=0;");
}

/// A tunnel over, its server connection carries the next request.
#[test]
fn the_server_connection_is_used_again_after_a_tunnel() {
    let (srv, seen) = h2_server(Does::EndsFirst);
    let p = proxy(srv, "proto h2");
    let mut c = p.h1(CONNECT);
    expect(&mut c, CONNECT_200);
    c.write_all(b"bye").expect("send");
    expect(&mut c, "last");
    c.shutdown(Shutdown::Write).expect("fin");
    expect_eof(&mut c);
    assert_eq!(p.log(), "LOG 200 36 49 --");
    let mut g = p.h1("GET /n HTTP/1.1\r\nHost: a\r\n\r\n");
    expect(&mut g, "HTTP/1.1 200 OK\r\n");
    let all: Vec<_> = (0..4).map(|_| seen.recv_timeout(WAIT).expect("seen")).collect();
    assert!(all.iter().all(|(n, _)| *n == all[0].0) && all[3].1.starts_with("HEADERS 3 "), "{all:?}");
}

/// 4 MB each way at once, past every window and buffer.
#[test]
fn bulk_data_goes_both_ways_under_flow_control() {
    const LEN: usize = 4 << 20;
    let (srv, _seen) = h2_server(Does::Echo);
    let p = proxy(srv, "proto h2");
    let mut c = p.h1(&ws("GET"));
    expect(&mut c, WS_101);
    let byte = |i: usize| u8::try_from((i * 7 + i / 251) % 256).expect("a byte");
    let mut w = c.try_clone().expect("clone");
    let sender = thread::spawn(move || {
        w.write_all(&(0..LEN).map(byte).collect::<Vec<u8>>()).expect("send");
        w.shutdown(Shutdown::Write).expect("fin");
    });
    let mut got = Vec::new();
    c.read_to_end(&mut got).expect("read");
    sender.join().expect("sent");
    assert_eq!(got.len(), LEN + 4);
    assert!(got[..LEN].iter().enumerate().all(|(i, b)| *b == byte(i)) && got.ends_with(b"late"));
    assert_eq!(p.log(), format!("LOG 101 {} {} --", LEN + 4 + 65, LEN + 139));
}

/// The halves of a tunnel end apart with an HTTP/1.1 server as well.
#[test]
fn an_h1_servers_tunnel_ends_a_side_at_a_time() {
    let (srv, seen) = h1_server(CONNECT_200);
    let p = proxy(srv, "");
    let mut c = p.h1(CONNECT);
    expect(&mut c, CONNECT_200);
    c.shutdown(Shutdown::Write).expect("fin");
    assert_eq!(told(&seen), "EOF");
    expect(&mut c, "late");
    expect_eof(&mut c);
    assert_eq!(p.log(), "LOG 200 38 46 --");

    let mut c = p.h1(CONNECT);
    expect(&mut c, CONNECT_200);
    c.write_all(b"bye").expect("send");
    expect(&mut c, "last");
    expect_eof(&mut c);
    c.write_all(b"more").expect("send");
    assert_eq!([told(&seen), told(&seen)], ["bye", "more"]);
    c.shutdown(Shutdown::Write).expect("fin");
    assert_eq!(told(&seen), "EOF");
    assert_eq!(p.log(), "LOG 200 38 53 --");
}

/// A `101` ahead of the request's end is a 502, `PH`.
#[test]
fn a_101_before_the_requests_end_is_refused() {
    let (srv, _seen) = h1_server("HTTP/1.1 101 S\r\nConnection: upgrade\r\nUpgrade: foo\r\n\r\n");
    let p = proxy(srv, "");
    let mut c = p.h1("POST / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: foo\r\nContent-Length: 10\r\n\r\n");
    expect(&mut c, "HTTP/1.1 502 Bad Gateway\r\n");
    // (Alcyon waits for the rest of a request it has answered before it logs.)
    drop(c);
    let l = p.log();
    assert!(l.starts_with("LOG 502 0 ") && l.ends_with(" PH"), "{l}");
}

/// What an HTTP/2 client sends for a tunnel is acknowledged as it comes, ahead of the answer and
/// behind a refusal, however little (reg-test `connect_aborted_inflight.vtc`).
#[test]
fn an_h2_clients_tunnel_data_is_acknowledged_when_refused_too() {
    let (srv, _seen) = h1_server("HTTP/1.1 403 Forbidden\r\ncontent-length: 6\r\n\r\n");
    let p = proxy(srv, "");
    let mut c = p.h2(H2_CONNECT);
    let until = |c: &mut H2, want: &str| {
        while let Some(f) = c.next(Duration::from_secs(2)) {
            if c.told(&f).is_some_and(|t| t.starts_with(want)) {
                return true;
            }
        }
        false
    };
    // (`HAProxy` opens the stream's window at once with one of its own.)
    c.send(0, 0, 1, b"early");
    assert!(until(&mut c, "HEADERS 1 :status=403;content-length=6;"));
    // More than a buffer holds.
    for _ in 0..4 {
        c.send(0, 0, 1, &[b'x'; 16000]);
        assert!(until(&mut c, "WU 1"), "the stream's window opens again");
    }
}
