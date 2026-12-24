// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `http-hardening` rows on the trailers of a chunked HTTP/1 message that is forwarded
//! to HTTP/1: requests by the profile of the `bind`, responses by that of the `server`, both
//! when the trailers come with the head and when they come in a later read (T691).
//!
//! Set `T690_ORACLE=/path/to/haproxy` to run these tests against `HAProxy` (3.6-dev1): it
//! passes all.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;
use tempfile::NamedTempFile;

/// Option, trailer lines, and what of them goes on: `None` when the message is refused.
const ROWS: &[(&str, &str, Option<&str>)] = &[
    ("none", "t_b: 2\r\nx-c: 3\r\nd: 4\r\n", Some("t_b: 2\r\nx-c: 3\r\nd: 4\r\n")),
    ("none", "a: b\x01c\r\n", Some("a: b\x01c\r\n")),
    ("none", "a: b\r\n c\r\n", Some("a: b   c\r\n")),
    ("reject-underscore-in-trailer-name", "t_b: 2\r\n", None),
    ("reject-underscore-in-trailer-name", "d: 4\r\nt_b: 2\r\n", None),
    ("reject-underscore-in-trailer-name", "d: 4_4\r\n", Some("d: 4_4\r\n")),
    ("reject-header-trailer-folding", "a: b\r\n c\r\n", None),
    ("reject-header-trailer-folding", "a: b c\r\n", Some("a: b c\r\n")),
    ("reject-ctl-in-header-trailer", "a: b\x01c\r\n", None),
    ("reject-ctl-in-header-trailer", "a: b\x7fc\r\n", None),
    ("reject-ctl-in-header-trailer", "a: b\tc\r\n", Some("a: b\tc\r\n")),
    ("delete-underscore-in-trailer-name", "t_b: 2\r\nd: 4\r\n", Some("d: 4\r\n")),
    ("delete-unregistered-trailer-fields", "x-c: 3\r\nd: 4\r\n", Some("d: 4\r\n")),
    ("delete-all-trailer-fields", "x-c: 3\r\nd: 4\r\n", Some("")),
];

const BODY: &str = "2\r\nok\r\n";

/// What a socket reads until its end, or until `end` is at the end of it.
fn read_to(s: &mut TcpStream, end: &str) -> String {
    let _ = s.set_read_timeout(Some(Duration::from_secs(6)));
    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
    while !(got.ends_with(end.as_bytes()) && !end.is_empty()) {
        match s.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// `head`, a chunk and the trailers in one write, or the last chunk on in a second one after
/// a while.
fn send(s: &mut TcpStream, head: &str, trailers: &str, later: bool) {
    let (first, last) = (format!("{head}{BODY}"), format!("0\r\n{trailers}\r\n"));
    if later {
        let _ = s.write_all(first.as_bytes());
        std::thread::sleep(Duration::from_millis(120));
        let _ = s.write_all(last.as_bytes());
    } else {
        let _ = s.write_all((first + &last).as_bytes());
    }
}

/// A server for one connection per row and run, in the order of its answers: it reads the
/// request to its end, tells what it read, and answers with `reply` (the trailers of the
/// response, and whether they come later) or with a plain 200.
fn server(reply: Option<bool>) -> (SocketAddr, Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut got = String::new();
                // A chunked request ends with its trailers' blank line: past the head.
                while !(got.ends_with("\r\n\r\n") && (reply.is_some() || got.contains("\r\n0\r\n"))) {
                    let more = read_to(&mut s, "\r\n\r\n");
                    if more.is_empty() {
                        break;
                    }
                    got += &more;
                }
                if let Some(later) = reply {
                    let row: usize = got.split_once("/row").and_then(|(_, r)| r.split(' ').next()?.parse().ok()).expect("a row");
                    send(&mut s, "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n", ROWS[row].1, later);
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                }
                let _ = tx.send(got);
            });
        }
    });
    (addr, rx)
}

struct Proxy {
    _child: common::Alcyon,
    _cfg: NamedTempFile,
    addrs: Vec<SocketAddr>,
}

/// One `listen` per row, with a profile of its option alone on the `bind` or the `server`.
fn start(on_server: bool, server: SocketAddr) -> Proxy {
    let mut cfg = String::from("global\n    thread-groups 1\n");
    for (i, (o, ..)) in ROWS.iter().enumerate() {
        let _ = writeln!(cfg, "http-hardening p{i}");
        if *o != "none" {
            let _ = writeln!(cfg, "    {o} on");
        }
    }
    cfg.push_str("defaults\n    mode http\n    http-reuse never\n    timeout client 5s\n    timeout server 5s\n    timeout connect 5s\n");
    let addrs: Vec<SocketAddr> = ROWS.iter().map(|_| common::reserve_addr()).collect();
    for (i, a) in addrs.iter().enumerate() {
        let (b, s) = if on_server { ("trusted".into(), format!("p{i}")) } else { (format!("p{i}"), "trusted".to_string()) };
        let _ = writeln!(cfg, "listen l{i}\n    bind {a} http-hardening {b}\n    server s {server} http-hardening {s}");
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

fn requests(later: bool) {
    let (addr, seen) = server(None);
    let p = start(false, addr);
    for (i, (option, trailers, kept)) in ROWS.iter().enumerate() {
        let what = format!("{option}: {trailers:?}, later {later}");
        let mut c = TcpStream::connect(p.addrs[i]).expect("connect");
        send(&mut c, "POST / HTTP/1.1\r\nhost: a\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n", trailers, later);
        let got = read_to(&mut c, "");
        let sent = seen.recv_timeout(Duration::from_millis(if kept.is_some() { 4000 } else { 300 }));
        if let Some(kept) = kept {
            assert!(got.starts_with("HTTP/1.1 200"), "{what}: {got:?}");
            let sent = sent.expect("the server had the request");
            assert!(sent.ends_with(&format!("{BODY}0\r\n{kept}\r\n")), "{what}: {sent:?}");
        } else {
            assert!(!got.starts_with("HTTP/1.1 200"), "{what}: {got:?}");
            assert!(later || got.starts_with("HTTP/1.1 400"), "{what}: {got:?}");
            // The head and the chunk went on before the trailers came; the end never does.
            assert!(sent.as_ref().map_or(true, |s| later && !s.contains("\r\n0\r\n")), "{what}: {sent:?}");
        }
    }
}

fn responses(later: bool) {
    let (addr, _seen) = server(Some(later));
    let p = start(true, addr);
    for (i, (option, _, kept)) in ROWS.iter().enumerate() {
        let what = format!("{option}: row {i}, later {later}");
        let mut c = TcpStream::connect(p.addrs[i]).expect("connect");
        c.write_all(format!("GET /row{i} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n").as_bytes()).expect("send");
        let got = read_to(&mut c, "");
        match kept {
            Some(kept) => assert!(got.starts_with("HTTP/1.1 200") && got.ends_with(&format!("{BODY}0\r\n{kept}\r\n")), "{what}: {got:?}"),
            None if later => assert!(got.starts_with("HTTP/1.1 200") && got.ends_with(BODY), "{what}: {got:?}"),
            None => assert!(got.starts_with("HTTP/1.1 502"), "{what}: {got:?}"),
        }
    }
}

#[test]
fn request_trailers_with_the_head() {
    requests(false);
}

#[test]
fn request_trailers_in_a_later_read() {
    requests(true);
}

#[test]
fn response_trailers_with_the_head() {
    responses(false);
}

#[test]
fn response_trailers_in_a_later_read() {
    responses(true);
}
