// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `http-hardening` rows on HTTP/2: requests and trailers of a client, responses and
//! trailers of a `proto h2` server (T691).
//!
//! One profile per option, each on a `bind` (or a `listen` with its own server) of one
//! process; a row must refuse or delete what it names, and the same message must pass under
//! the empty profile. A refused request is `RST_STREAM` PROTOCOL_ERROR, a lower case method
//! `400`, a refused response `502`.
//!
//! Set `T690_ORACLE=/path/to/haproxy` to run these tests against `HAProxy` (3.6-dev1): it
//! passes all.

use crate::common;

use alcyon_proto::hpack::HpackDecoder;
use alcyon_proto::htx::HeaderField;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const ES: u8 = 1;
const EH: u8 = 4;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

type Fields<'a> = &'a [(&'a str, &'a str)];

fn frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(payload.len()).expect("short").to_be_bytes()[1..].to_vec();
    v.extend_from_slice(&[kind, flags]);
    v.extend_from_slice(&sid.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Each field as a literal without indexing, no Huffman, a character as its Latin-1 byte.
fn block(fields: Fields) -> Vec<u8> {
    let mut v = Vec::new();
    for (n, val) in fields {
        v.push(0);
        for s in [n, val] {
            v.push(u8::try_from(s.chars().count()).ok().filter(|l| *l < 127).expect("short"));
            v.extend(s.chars().map(|c| u8::try_from(c).expect("Latin-1")));
        }
    }
    v
}

/// The next frame: type, flags, stream, payload. `None` at the end of the connection.
fn read_frame(c: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut h = [0u8; 9];
    c.read_exact(&mut h).ok()?;
    let mut p = vec![0u8; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
    c.read_exact(&mut p).ok()?;
    Some((h[3], h[4], u32::from_be_bytes([h[5], h[6], h[7], h[8]]), p))
}

/// What the client got for its request.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    /// Status, header and trailer fields as `name: value` lines, body.
    Answer(String, String, String),
    Reset(u32),
    Closed,
}

impl Got {
    fn status(&self) -> &str {
        match self {
            Self::Answer(s, ..) => s,
            Self::Reset(_) => "reset",
            Self::Closed => "closed",
        }
    }
}

/// One request on a connection of its own: its head, `body` in a DATA frame, `trailers`.
fn ask(addr: SocketAddr, head: Fields, body: Option<&str>, trailers: Option<Fields>) -> Got {
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).expect("timeout");
    let mut out = PREFACE.to_vec();
    out.extend(frame(SETTINGS, 0, 0, &[]));
    let last = body.is_none() && trailers.is_none();
    out.extend(frame(HEADERS, EH | if last { ES } else { 0 }, 1, &block(head)));
    if let Some(b) = body {
        out.extend(frame(DATA, if trailers.is_none() { ES } else { 0 }, 1, b.as_bytes()));
    }
    if let Some(t) = trailers {
        out.extend(frame(HEADERS, EH | ES, 1, &block(t)));
    }
    c.write_all(&out).expect("send");
    let mut dec = HpackDecoder::new();
    let (mut status, mut lines, mut text) = (String::new(), String::new(), Vec::new());
    while let Some((kind, flags, sid, p)) = read_frame(&mut c) {
        match kind {
            HEADERS if sid == 1 => {
                assert_ne!(flags & EH, 0, "a head in one frame");
                for HeaderField { name, value } in dec.decode(&p).expect("hpack") {
                    if name == ":status" {
                        status = value;
                    } else {
                        let _ = writeln!(lines, "{name}: {value}");
                    }
                }
            }
            DATA if sid == 1 => text.extend_from_slice(&p),
            RST if sid == 1 => {
                let code = u32::from_be_bytes(p[..4].try_into().expect("a code"));
                return Got::Reset(code);
            }
            _ => continue,
        }
        if flags & ES != 0 {
            return Got::Answer(status, lines, String::from_utf8_lossy(&text).into_owned());
        }
    }
    Got::Closed
}

/// An HTTP/1.1 server that answers 200 with all it received as the body: the head, and
/// what follows it to the end of a chunked body.
fn h1_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
                    if let Some(p) = text.find("\r\n\r\n") {
                        let done = !text[..p].contains("chunked") || text[p + 4..].ends_with("\r\n\r\n");
                        if done {
                            break;
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", got.len()).as_bytes());
                let _ = s.write_all(&got);
            });
        }
    });
    addr
}

struct Proxy {
    _child: common::Alcyon,
    _cfg: NamedTempFile,
    /// Per profile, in the order given: its address.
    addrs: Vec<SocketAddr>,
}

impl Proxy {
    /// The address of the listener whose profile turns `options[i]` on.
    fn of(&self, options: &[&str], option: &str) -> SocketAddr {
        self.addrs[options.iter().position(|o| *o == option).expect("a profile of the test")]
    }
}

/// One `listen` per option, with a profile of that option alone (`none` is the empty one),
/// on its `bind` or on its `server`.
fn start(options: &[&str], on_server: bool, server: SocketAddr) -> Proxy {
    start_with(options, on_server, server, false)
}

/// [`start`]; with `wait`, each response is held for its body.
fn start_with(options: &[&str], on_server: bool, server: SocketAddr, wait: bool) -> Proxy {
    let mut cfg = String::from("global\n    thread-groups 1\n");
    for o in options {
        let _ = writeln!(cfg, "http-hardening p-{o}");
        if *o != "none" {
            let _ = writeln!(cfg, "    {o} on");
        }
    }
    cfg.push_str("defaults\n    mode http\n    http-reuse never\n    timeout client 5s\n    timeout server 5s\n    timeout connect 5s\n");
    let rules = if wait { "    http-response wait-for-body time 4s\n" } else { "" };
    let mut addrs = Vec::new();
    for o in options {
        let addr = common::reserve_addr();
        let (b, s) = if on_server { (String::new(), format!("proto h2 http-hardening p-{o}")) } else { (format!("http-hardening p-{o}"), String::new()) };
        let _ = writeln!(cfg, "listen l-{o}\n    bind {addr} proto h2 {b}\n{rules}    server s {server} {s}");
        addrs.push(addr);
    }
    let file = NamedTempFile::new().expect("config");
    std::fs::write(file.path(), cfg).expect("write config");
    let bin = std::env::var("T690_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(file.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let child = common::Alcyon(child);
    for a in &addrs {
        assert!(common::wait_listening(*a), "the proxy never listened");
    }
    Proxy { _child: child, _cfg: file, addrs }
}

fn request<'a>(method: &'a str, more: Fields<'a>) -> Vec<(&'a str, &'a str)> {
    let mut v = vec![(":method", method), (":scheme", "http"), (":authority", "a"), (":path", "/")];
    v.extend_from_slice(more);
    v
}

/// The rows that refuse a request, and what each lets by.
#[test]
fn request_rows_refuse_what_they_name() {
    const REJ_US: &str = "reject-underscore-in-header-name";
    const HOST: &str = "reject-duplicate-host-header";
    const CTL: &str = "reject-ctl-in-header-trailer";
    const ZERO: &str = "reject-content-length-leading-zero";
    const DUP: &str = "reject-duplicate-content-length";
    const ADV: &str = "reject-advanced-methods";
    const PLD: &str = "reject-unexpected-request-payload";
    let options = ["none", REJ_US, HOST, CTL, ZERO, DUP, ADV, PLD];
    let p = start(&options, false, h1_server());
    // Option, method, more fields, body, refused.
    type Row<'a> = (&'a str, &'a str, Fields<'a>, Option<&'a str>, bool);
    let rows: &[Row] = &[
        (REJ_US, "GET", &[("x_a", "1")], None, true),
        (REJ_US, "GET", &[("x-a", "1_2")], None, false),
        (HOST, "GET", &[("host", "a"), ("host", "a")], None, true),
        (HOST, "GET", &[("host", "a")], None, false),
        (CTL, "GET", &[("b", "x\x01y")], None, true),
        (CTL, "GET", &[("b", "x\x7fy")], None, true),
        (CTL, "GET", &[("b", "x\ty")], None, false),
        (ZERO, "POST", &[("content-length", "02")], Some("ok"), true),
        (ZERO, "POST", &[("content-length", "00")], Some(""), true),
        (ZERO, "POST", &[("content-length", "0")], Some(""), false),
        (ZERO, "POST", &[("content-length", "2")], Some("ok"), false),
        (DUP, "POST", &[("content-length", "2"), ("content-length", "2")], Some("ok"), true),
        (DUP, "POST", &[("content-length", "2, 2")], Some("ok"), true),
        (DUP, "POST", &[("content-length", "2")], Some("ok"), false),
        (ADV, "TRACE", &[], None, true),
        (ADV, "FOO", &[], None, true),
        (ADV, "patch", &[], None, true),
        (ADV, "PATCH", &[], Some("ok"), false),
        (ADV, "QUERY", &[], Some("ok"), false),
        (ADV, "OPTIONS", &[], None, false),
        (PLD, "GET", &[], Some("ok"), true),
        (PLD, "GET", &[], Some(""), true),
        (PLD, "DELETE", &[], Some("ok"), true),
        (PLD, "GET", &[], None, false),
        (PLD, "PUT", &[], Some("ok"), false),
    ];
    for (option, method, more, body, refused) in rows {
        let head = request(method, more);
        let got = ask(p.of(&options, option), &head, *body, None);
        if *refused {
            assert_eq!(got, Got::Reset(1), "{option}: {method} {more:?}");
        } else {
            assert_eq!(got.status(), "200", "{option}: {method} {more:?}: {got:?}");
        }
        let got = ask(p.of(&options, "none"), &head, *body, None);
        assert_eq!(got.status(), "200", "no option: {method} {more:?}: {got:?}");
    }
}

/// A lower case letter in the method is a `400`, not a reset; an extended CONNECT is judged
/// by its protocol, and is neither an advanced method nor one with a payload.
#[test]
fn method_case_and_extended_connect_rows() {
    const CASE: &str = "reject-lowercase-method";
    const UPG: &str = "reject-unexpected-request-upgrade";
    const ADV: &str = "reject-advanced-methods";
    const PLD: &str = "reject-unexpected-request-payload";
    let options = ["none", CASE, UPG, ADV, PLD];
    let p = start(&options, false, h1_server());
    for (option, status) in [("none", "200"), (CASE, "400")] {
        assert_eq!(ask(p.of(&options, option), &request("Get", &[]), None, None).status(), status, "{option}");
    }
    assert_eq!(ask(p.of(&options, CASE), &request("GET", &[]), None, None).status(), "200");
    // The server does not switch protocols: its 200 is the end of a refused upgrade.
    let connect = |addr, protocol: &str| ask(addr, &request("CONNECT", &[(":protocol", protocol)]), Some(""), None);
    let websocket = connect(p.of(&options, "none"), "websocket");
    for option in [UPG, ADV, PLD] {
        assert_eq!(connect(p.of(&options, option), "websocket").status(), websocket.status(), "{option}");
    }
    assert_ne!(websocket, Got::Reset(1));
    assert_ne!(connect(p.of(&options, "none"), "other"), Got::Reset(1));
    assert_eq!(connect(p.of(&options, UPG), "other"), Got::Reset(1));
}

/// The rows that delete request fields. A deleted field is still checked, and is not seen by
/// the rule that pseudo-headers come first.
#[test]
fn request_rows_delete_what_they_name() {
    const US: &str = "delete-underscore-in-header-name";
    const XH: &str = "delete-unregistered-header-fields";
    let options = ["none", US, XH];
    let p = start(&options, false, h1_server());
    let more: Fields = &[("x_a", "1"), ("x-b", "2"), ("y-c", "3"), ("x", "4")];
    for (option, kept) in [("none", [true, true]), (US, [false, true]), (XH, [true, false])] {
        let got = ask(p.of(&options, option), &request("GET", more), None, None);
        let Got::Answer(status, _, seen) = &got else { panic!("{option}: {got:?}") };
        assert_eq!(status, "200", "{option}");
        assert_eq!([seen.contains("x_a: 1"), seen.contains("x-b: 2")], kept, "{option}: {seen}");
        assert!(seen.contains("y-c: 3") && seen.contains("x: 4"), "{option}: {seen}");
        // Deleted or not, a value with a line end is malformed.
        for bad in ["x_a", "x-b"] {
            assert_eq!(ask(p.of(&options, option), &request("GET", &[(bad, "1\r\nz: 1")]), None, None), Got::Reset(1), "{option}: {bad}");
        }
    }
    let late = [(":method", "GET"), (":scheme", "http"), (":authority", "a"), ("x_a", "1"), (":path", "/")];
    assert_eq!(ask(p.of(&options, "none"), &late, None, None), Got::Reset(1));
    assert_eq!(ask(p.of(&options, US), &late, None, None).status(), "200");
}

const TRAILER_OPTIONS: [&str; 6] = [
    "none",
    "reject-underscore-in-trailer-name",
    "reject-ctl-in-header-trailer",
    "delete-underscore-in-trailer-name",
    "delete-unregistered-trailer-fields",
    "delete-all-trailer-fields",
];

/// Which of `x_a`, `x-b` and `y-c` each option of [`TRAILER_OPTIONS`] lets by; `None`: the
/// message is refused.
const TRAILERS_KEPT: [Option<[bool; 3]>; 6] =
    [Some([true, true, true]), None, Some([true, true, true]), Some([false, true, true]), Some([true, false, true]), Some([false, false, false])];

/// The trailer rows on a client's trailers.
#[test]
fn request_trailer_rows() {
    let p = start(&TRAILER_OPTIONS, false, h1_server());
    for (option, kept) in TRAILER_OPTIONS.iter().zip(TRAILERS_KEPT) {
        let addr = p.of(&TRAILER_OPTIONS, option);
        let got = ask(addr, &request("POST", &[]), Some("ok"), Some(&[("x_a", "1"), ("x-b", "2"), ("y-c", "3")]));
        match (kept, &got) {
            (None, _) => assert_ne!(got.status(), "200", "{option}: {got:?}"),
            (Some(kept), Got::Answer(status, _, seen)) => {
                assert_eq!(status, "200", "{option}");
                assert_eq!([seen.contains("x_a: 1"), seen.contains("x-b: 2"), seen.contains("y-c: 3")], kept, "{option}: {seen}");
            }
            _ => panic!("{option}: {got:?}"),
        }
        let got = ask(addr, &request("POST", &[]), Some("ok"), Some(&[("y-c", "a\x01b")]));
        assert_eq!(got.status() == "200", *option != "reject-ctl-in-header-trailer", "{option}: {got:?}");
    }
}

/// The answers of [`h2_server`]: path, head, body, trailers.
type Answer<'a> = (&'a str, Fields<'a>, &'a str, Option<Fields<'a>>);
const ANSWERS: &[Answer] = &[
    ("/ok", &[(":status", "200")], "ok", None),
    ("/fields", &[(":status", "200"), ("x_a", "1"), ("x-b", "2"), ("y-c", "3")], "ok", None),
    ("/ctl", &[(":status", "200"), ("y-c", "a\x01b")], "ok", None),
    ("/latin1", &[(":status", "200"), ("y-c", "a\tb\u{e9}c")], "ok", None),
    ("/zero", &[(":status", "200"), ("content-length", "02")], "ok", None),
    ("/dup", &[(":status", "200"), ("content-length", "2"), ("content-length", "2")], "ok", None),
    ("/list", &[(":status", "200"), ("content-length", "2, 2")], "ok", None),
    ("/cl", &[(":status", "200"), ("content-length", "2")], "ok", None),
    ("/600", &[(":status", "600")], "ok", None),
    ("/599", &[(":status", "599")], "ok", None),
    ("/204", &[(":status", "204"), ("content-length", "2")], "", None),
    ("/204-0", &[(":status", "204"), ("content-length", "0")], "", None),
    ("/trailers", &[(":status", "200")], "ok", Some(&[("x_a", "1"), ("x-b", "2"), ("y-c", "3")])),
];

fn h2_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut preface = [0u8; 24];
                let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
                if s.read_exact(&mut preface).is_err() || s.write_all(&frame(SETTINGS, 0, 0, &[])).is_err() {
                    return;
                }
                let mut dec = HpackDecoder::new();
                while let Some((kind, flags, sid, p)) = read_frame(&mut s) {
                    match kind {
                        SETTINGS if flags & 1 == 0 => drop(s.write_all(&frame(SETTINGS, 1, 0, &[]))),
                        PING if flags & 1 == 0 => drop(s.write_all(&frame(PING, 1, 0, &p))),
                        HEADERS => {
                            let path = dec.decode(&p).expect("hpack").into_iter().find(|f| f.name == ":path").expect("a path").value;
                            let (_, head, body, trailers) = ANSWERS.iter().find(|a| a.0 == path).expect("a known path");
                            let mut out = frame(HEADERS, EH | if body.is_empty() { ES } else { 0 }, sid, &block(head));
                            if !body.is_empty() {
                                out.extend(frame(DATA, if trailers.is_none() { ES } else { 0 }, sid, body.as_bytes()));
                            }
                            if let Some(t) = trailers {
                                out.extend(frame(HEADERS, EH | ES, sid, &block(t)));
                            }
                            let _ = s.write_all(&out);
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    addr
}

fn fetch(addr: SocketAddr, path: &str) -> Got {
    ask(addr, &[(":method", "GET"), (":scheme", "http"), (":authority", "a"), (":path", path)], None, None)
}

/// The rows of a server's profile on the head of its responses.
#[test]
fn response_rows() {
    const US: &str = "reject-underscore-in-header-name";
    const DUS: &str = "delete-underscore-in-header-name";
    const DXH: &str = "delete-unregistered-header-fields";
    let options = [
        "none",
        US,
        DUS,
        DXH,
        "reject-ctl-in-header-trailer",
        "reject-content-length-leading-zero",
        "reject-duplicate-content-length",
        "reject-out-of-range-status",
        "reject-forbidden-payload",
    ];
    let refused = [
        ("/fields", US),
        ("/ctl", "reject-ctl-in-header-trailer"),
        ("/zero", "reject-content-length-leading-zero"),
        ("/dup", "reject-duplicate-content-length"),
        ("/list", "reject-duplicate-content-length"),
        ("/600", "reject-out-of-range-status"),
        ("/204", "reject-forbidden-payload"),
    ];
    let p = start(&options, true, h2_server());
    for option in options {
        for (path, head, ..) in ANSWERS.iter().filter(|a| a.3.is_none()) {
            let got = fetch(p.of(&options, option), path);
            let status = if refused.contains(&(path, option)) { "502" } else { head[0].1 };
            assert_eq!(got.status(), status, "{option}: {path}: {got:?}");
        }
    }
    for (option, kept) in [("none", [true, true]), (DUS, [false, true]), (DXH, [true, false])] {
        let Got::Answer(_, fields, _) = fetch(p.of(&options, option), "/fields") else { panic!("{option}: no answer") };
        assert_eq!([fields.contains("x_a: 1"), fields.contains("x-b: 2")], kept, "{option}: {fields}");
        assert!(fields.contains("y-c: 3"), "{option}: {fields}");
    }
    // The decoder of this test shows a byte that is not UTF-8 as a NUL (one in the response
    // would have it refused).
    let Got::Answer(_, fields, _) = fetch(p.of(&options, "none"), "/latin1") else { panic!("no answer") };
    assert!(fields.contains("y-c: a\tb\0c"), "{fields:?}");
}

/// The trailer rows on a server's trailers. A refused one ends a response already on its way.
#[test]
fn response_trailer_rows() {
    let p = start(&TRAILER_OPTIONS, true, h2_server());
    for (option, kept) in TRAILER_OPTIONS.iter().zip(TRAILERS_KEPT) {
        let got = fetch(p.of(&TRAILER_OPTIONS, option), "/trailers");
        match (kept, &got) {
            (None, Got::Answer(status, ..)) => assert_eq!(status, "502", "{option}: {got:?}"),
            (None, _) => {}
            (Some(kept), Got::Answer(status, fields, body)) => {
                assert_eq!((status.as_str(), body.as_str()), ("200", "ok"), "{option}");
                assert_eq!([fields.contains("x_a: 1"), fields.contains("x-b: 2"), fields.contains("y-c: 3")], kept, "{option}: {fields}");
            }
            _ => panic!("{option}: {got:?}"),
        }
    }
}

/// A response held by `wait-for-body` is refused as a whole when its trailers are: a 502.
#[test]
fn trailers_refused_during_a_wait_for_the_body_are_a_502() {
    let p = start_with(&TRAILER_OPTIONS, true, h2_server(), true);
    for (option, kept) in TRAILER_OPTIONS.iter().zip(TRAILERS_KEPT) {
        let got = fetch(p.of(&TRAILER_OPTIONS, option), "/trailers");
        assert_eq!(got.status(), if kept.is_some() { "200" } else { "502" }, "{option}: {got:?}");
    }
}
