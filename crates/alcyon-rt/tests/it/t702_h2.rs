// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T702: HTTP/2 differences the reg-tests found. Every expectation was run on `HAProxy`
//! 3.6-dev1 (`ALCYON_IT_ORACLE=/path/to/haproxy` runs this file on it).

use crate::common;

use alcyon_proto::hpack::HpackDecoder;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("ALCYON_IT_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("short");
    let mut v = len.to_be_bytes()[1..].to_vec();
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

/// A request's field block: `:method`, `:scheme http`, `:path`, `:authority x`, then `extra`.
fn block(method: &str, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut b = Vec::new();
    for (n, v) in [(":method", method), (":scheme", "http"), (":path", path), (":authority", "x")].iter().chain(extra) {
        b.extend(lit(n.as_bytes(), v.as_bytes()));
    }
    b
}

/// A server that answers each connection's requests with 200 once their head has come, and
/// keeps what each connection carried.
/// What each connection carried.
type Seen = Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>>;

struct Server {
    addr: SocketAddr,
    seen: Seen,
}

fn server() -> Server {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen = Seen::default();
    let all = Arc::clone(&seen);
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let got: Arc<Mutex<Vec<u8>>> = Arc::default();
            all.lock().unwrap().push(Arc::clone(&got));
            thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(n @ 1..) = s.read(&mut b) {
                    let mut got = got.lock().unwrap();
                    let before = got.len().saturating_sub(3);
                    got.extend_from_slice(&b[..n]);
                    if got[before..].windows(4).any(|w| w == b"\r\n\r\n") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                }
            });
        }
    });
    Server { addr, seen }
}

impl Server {
    /// Everything the server was sent, on every connection.
    fn all(&self) -> String {
        self.seen.lock().unwrap().iter().map(|c| String::from_utf8_lossy(&c.lock().unwrap()).into_owned()).collect()
    }
}

struct Proxy {
    child: common::Alcyon,
    cfg: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child.0);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// The proxy with `listen f` on an h2c bind, `rules` in it and `srv` behind it.
fn proxy(name: &str, global: &str, rules: &str, srv: SocketAddr) -> (Proxy, SocketAddr) {
    let fe = common::reserve_addr();
    let cfg = std::env::temp_dir().join(format!("t702-{name}-{}.cfg", std::process::id()));
    std::fs::write(
        &cfg,
        format!("global\n{global}defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\nlisten f\n  bind {fe} proto h2\n{rules}  server s1 {srv}\n"),
    )
    .expect("write config");
    let child = common::Alcyon(Command::new(binary()).args(["-db", "-f"]).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    assert!(common::wait_listening(fe), "proxy not listening");
    (Proxy { child, cfg }, fe)
}

/// Sends the preface and each of `writes` 100 ms apart, and returns what stream by stream came
/// back within a second of the last: `RST<id>:<code>`, `<status><@id>`, `GOAWAY:<code>`.
fn exchange(fe: SocketAddr, writes: &[Vec<u8>]) -> Vec<String> {
    let mut conn = TcpStream::connect(fe).expect("connect");
    conn.set_read_timeout(Some(Duration::from_millis(100))).expect("timeout");
    let mut first = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    first.extend(frame(4, 0, 0, &[]));
    conn.write_all(&first).expect("preface");
    for w in writes {
        conn.write_all(w).expect("write");
        thread::sleep(Duration::from_millis(100));
    }
    let (mut buf, mut out, mut chunk) = (Vec::new(), Vec::new(), [0u8; 16384]);
    let mut dec = HpackDecoder::new();
    let end = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < end {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {}
        }
        while buf.len() >= 9 {
            let len = usize::from(buf[0]) << 16 | usize::from(buf[1]) << 8 | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let f: Vec<u8> = buf.drain(..9 + len).collect();
            let (ftype, sid, p) = (f[3], u32::from_be_bytes([f[5], f[6], f[7], f[8]]), &f[9..]);
            match ftype {
                1 => {
                    let fields = dec.decode(p).expect("hpack");
                    let st = fields.iter().find(|h| h.name == ":status").map_or_else(String::new, |h| h.value.clone());
                    out.push(format!("{st}@{sid}"));
                }
                3 => out.push(format!("RST{sid}:{}", u32::from_be_bytes([p[0], p[1], p[2], p[3]]))),
                7 => out.push(format!("GOAWAY:{}", u32::from_be_bytes([p[4], p[5], p[6], p[7]]))),
                _ => {}
            }
        }
    }
    out
}

/// A request's DATA that breaks its `content-length` resets that stream and no other, and
/// the server never gets a byte past the length (`http-messaging/h2_to_h1`).
#[test]
fn data_that_breaks_the_content_length_resets_only_its_stream() {
    let srv = server();
    let (_p, fe) = proxy("clen", "", "  option http-server-close\n", srv.addr);
    let head = |flags, len: &str| frame(1, flags, 1, &block("POST", "/one", &[("content-length", len)]));
    let next = frame(1, 5, 3, &block("GET", "/next", &[]));
    let data = |flags, d: &[u8]| frame(0, flags, 1, d);
    let cases: [(&str, Vec<Vec<u8>>); 6] = [
        ("too long, one write", vec![[head(4, "2"), data(1, b"abSMUGGLED")].concat()]),
        ("too long, later", vec![head(4, "2"), data(0, b"a"), data(1, b"bSMUGGLED")]),
        ("too long after the end", vec![head(4, "2"), data(0, b"ab"), data(1, b"SMUGGLED")]),
        ("short at the DATA's end", vec![head(4, "10"), data(1, b"abc")]),
        ("short at the head's end", vec![head(5, "10")]),
        ("short at the trailers", vec![head(4, "10"), data(0, b"abc"), frame(1, 5, 1, &lit(b"x-t", b"1"))]),
    ];
    for (what, mut writes) in cases {
        writes.push(next.clone());
        let got = exchange(fe, &writes);
        assert!(got.contains(&"RST1:1".to_string()), "{what}: {got:?}");
        assert!(got.contains(&"200@3".to_string()), "{what}: {got:?}");
        assert!(!got.iter().any(|g| g.starts_with("GOAWAY")), "{what}: {got:?}");
    }
    assert!(!srv.all().contains("SMUGGLED"), "{}", srv.all());
    // The exact length, with padding that is no part of it.
    let got = exchange(fe, &[head(4, "2"), frame(0, 9, 1, b"\x03ab\0\0\0"), next.clone()]);
    assert_eq!(got, ["200@1", "200@3"]);
    // Such a stream is a glitch: at the threshold the connection goes.
    let srv = server();
    let (_p, fe) = proxy("clen-glitch", "  tune.h2.fe.glitches-threshold 2\n", "", srv.addr);
    let bad = |sid| frame(1, 5, sid, &block("POST", "/", &[("content-length", "1")]));
    let got = exchange(fe, &[bad(1), bad(3), bad(5)]);
    assert!(got.contains(&"GOAWAY:11".to_string()), "{got:?}");
}

/// The `host` the server gets has no default port of the request's scheme
/// (`http_scheme_based_normalize`, `http-messaging/scheme_based_normalize`).
#[test]
fn the_schemes_default_port_leaves_host() {
    let srv = server();
    let (_p, fe) = proxy("norm", "", "  option http-server-close\n", srv.addr);
    for (i, (scheme, authority, host, want)) in [
        ("http", Some("a.test:80"), None, "a.test"),
        ("https", Some("a.test:443"), None, "a.test"),
        ("http", Some("a.test:443"), None, "a.test:443"),
        ("https", Some("a.test:80"), None, "a.test:80"),
        ("http", Some("a.test:80"), Some("A.test:80"), "a.test"),
        ("http", None, Some("a.test:80"), "a.test:80"),
        // A path that is not ASCII: the head goes as text.
        ("http", Some("t.test:80"), Some("t.test:80"), "t.test"),
    ]
    .into_iter()
    .enumerate()
    {
        let path = if i == 6 { "/caf\u{e9}-6".to_string() } else { format!("/{i}") };
        let mut fields = vec![(":method", "GET"), (":scheme", scheme), (":path", &path)];
        fields.extend(authority.map(|a| (":authority", a)));
        fields.extend(host.map(|h| ("host", h)));
        let b: Vec<u8> = fields.iter().flat_map(|(n, v)| lit(n.as_bytes(), v.as_bytes())).collect();
        let got = exchange(fe, &[frame(1, 5, 1, &b)]);
        assert_eq!(got, ["200@1"], "{i}");
        let seen = srv.all();
        let head = seen.split("GET ").find(|h| h.starts_with(&path)).unwrap_or_else(|| panic!("{i}: {seen}"));
        let hosts: Vec<&str> = head.split("\r\n").filter_map(|l| l.strip_prefix("host: ")).collect();
        assert_eq!(hosts, [want], "{i}: {head}");
    }
}

/// A request head or trailer block the mux refuses is one glitch of its connection
/// (`h2c_dec_hdrs`, `connection/h2_glitches`): at the threshold the connection goes.
#[test]
fn a_refused_head_is_a_glitch() {
    let srv = server();
    let (_p, fe) = proxy("glitch", "  tune.h2.fe.glitches-threshold 2\n", "", srv.addr);
    let bad_path = |sid| frame(1, 5, sid, &block("GET", "hello-world", &[]));
    let got = exchange(fe, &[bad_path(1), bad_path(3), bad_path(5)]);
    assert!(got.contains(&"GOAWAY:11".to_string()), "{got:?}");
    let bad_trailer = |sid| [frame(1, 4, sid, &block("POST", "/", &[])), frame(1, 5, sid, &lit(b":path", b"/"))].concat();
    let got = exchange(fe, &[bad_trailer(1), bad_trailer(3), bad_trailer(5)]);
    assert!(got.contains(&"GOAWAY:11".to_string()), "{got:?}");
}

/// `PRI` is the preface's method: a request with it is a 400 and never reaches the server
/// (`http-messaging/h1_to_h2_upgrade`).
#[test]
fn a_pri_request_is_a_400() {
    let srv = server();
    let (_p, fe) = proxy("pri", "", "", srv.addr);
    for method in ["PRI", "pri"] {
        let got = exchange(fe, &[frame(1, 5, 1, &block(method, "/", &[]))]);
        assert_eq!(got, ["400@1"], "{method}");
    }
    assert_eq!(srv.all(), "");
}

/// A `HEAD` over h2 whose server is sent a `GET`: the client gets no body, and the server
/// connection is read to the body's end and used again
/// (`http-messaging/http_bodyless_response`).
#[test]
fn a_head_over_h2_drops_the_body_the_server_sends() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let srv = l.local_addr().expect("addr");
    let connections: Arc<Mutex<usize>> = Arc::default();
    let count = Arc::clone(&connections);
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            *count.lock().unwrap() += 1;
            thread::spawn(move || {
                let mut got = Vec::new();
                let mut b = [0u8; 4096];
                while let Ok(n @ 1..) = s.read(&mut b) {
                    got.extend_from_slice(&b[..n]);
                    if !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        continue;
                    }
                    let answer = if got.starts_with(b"GET /length") {
                        format!("HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n{}", "a".repeat(50000))
                    } else {
                        let chunk = format!("{:x}\r\n{}\r\n", 20000, "b".repeat(20000));
                        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}{chunk}0\r\nx-t: 1\r\n\r\n")
                    };
                    got.clear();
                    // In pieces, the head first: the body is still coming when the
                    // client has its whole answer.
                    let (head, body) = answer.split_at(answer.find("\r\n\r\n").expect("head") + 4);
                    let _ = s.write_all(head.as_bytes());
                    for piece in body.as_bytes().chunks(9000) {
                        thread::sleep(Duration::from_millis(30));
                        let _ = s.write_all(piece);
                    }
                }
            });
        }
    });
    let (_p, fe) = proxy("head", "", "  http-request set-method GET\n", srv);
    let mut conn = TcpStream::connect(fe).expect("connect");
    conn.set_read_timeout(Some(Duration::from_secs(8))).expect("timeout");
    let mut first = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    first.extend(frame(4, 0, 0, &[]));
    conn.write_all(&first).expect("preface");
    for (i, path) in ["/length", "/chunked", "/length"].into_iter().enumerate() {
        let sid = 2 * u32::try_from(i).expect("few") + 1;
        conn.write_all(&frame(1, 5, sid, &block("HEAD", path, &[]))).expect("request");
        // Frames until this stream ends.
        let mut data = 0;
        loop {
            let mut h = [0u8; 9];
            conn.read_exact(&mut h).expect("frame header");
            let len = usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2]);
            let mut p = vec![0; len];
            conn.read_exact(&mut p).expect("payload");
            if u32::from_be_bytes([h[5], h[6], h[7], h[8]]) != sid {
                continue;
            }
            assert_ne!(h[3], 3, "{path}: reset {p:?}");
            if h[3] == 0 {
                data += len;
            }
            if h[4] & 1 != 0 {
                break;
            }
        }
        assert_eq!(data, 0, "{path}");
        // The next request comes once this body is over.
        thread::sleep(Duration::from_millis(400));
    }
    assert_eq!(*connections.lock().unwrap(), 1);
}
