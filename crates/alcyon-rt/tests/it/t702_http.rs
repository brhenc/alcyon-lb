// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T702: HTTP/1 differences the reg-tests found. Every expectation was run on `HAProxy`
//! 3.6-dev1 (`ALCYON_IT_ORACLE=/path/to/haproxy` runs this file on it).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

fn binary() -> String {
    std::env::var("ALCYON_IT_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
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

/// The proxy running `cfg` after the usual `defaults`; `fe` must be one of its binds.
fn proxy(name: &str, cfg: &str, fe: SocketAddr) -> Proxy {
    let path = std::env::temp_dir().join(format!("t702h-{name}-{}.cfg", std::process::id()));
    let defaults = "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n";
    std::fs::write(&path, format!("{defaults}{cfg}")).expect("write config");
    let child = common::Alcyon(Command::new(binary()).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    assert!(common::wait_listening(fe), "proxy not listening");
    Proxy { child, cfg: path }
}

/// Writes `request` and reads until the proxy closes, or nothing comes for two seconds.
fn exchange(fe: SocketAddr, request: &[u8]) -> String {
    let mut conn = TcpStream::connect(fe).expect("connect");
    conn.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    conn.write_all(request).expect("write");
    let mut got = Vec::new();
    let mut chunk = [0u8; 8192];
    while let Ok(n @ 1..) = conn.read(&mut chunk) {
        got.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// `map_dom` and `map_dir` cut words where the `dom` and `dir` ACL matches do
/// (`pat_match_dom`, `pat_match_dir`): `:`, `/` and `?` too (`http-rules/map_redirect`).
#[test]
fn map_dom_and_map_dir_use_haproxys_delimiters() {
    let map = std::env::temp_dir().join(format!("t702h-{}.map", std::process::id()));
    std::fs::write(&map, "test1.example.com dom1\nstatic dir1\n").expect("write map");
    let fe = common::reserve_addr();
    let _p = proxy(
        "map",
        &format!(
            "frontend f\n  bind {fe}\n  http-request return status 200 hdr dom \"%[req.hdr(x-v),map_dom({m},none)]\" hdr dir \"%[req.hdr(x-v),map_dir({m},none)]\"\n",
            m = map.display()
        ),
        fe,
    );
    for (value, dom, dir) in [
        ("test1.example.com:1234", "dom1", "none"),
        ("test1.example.com/a", "dom1", "dom1"),
        ("test1.example.com?a", "dom1", "dom1"),
        ("www.test1.example.com", "dom1", "none"),
        ("test1.example.commons", "none", "none"),
        ("/a/static?x=1", "dir1", "dir1"),
        ("/a/static.css", "dir1", "none"),
        ("/a/statics", "none", "none"),
    ] {
        let got = exchange(fe, format!("GET / HTTP/1.1\r\nHost: a\r\nX-V: {value}\r\nConnection: close\r\n\r\n").as_bytes());
        assert!(got.contains(&format!("\r\ndom: {dom}\r\n")) && got.contains(&format!("\r\ndir: {dir}\r\n")), "{value}: {got}");
    }
    let _ = std::fs::remove_file(map);
}

/// A server that answers each connection with the response its request's path names, after
/// sending what it got down the channel.
fn scripted(answers: Vec<Vec<u8>>) -> (SocketAddr, mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let (tx, answers) = (tx.clone(), answers.clone());
            thread::spawn(move || {
                let mut got = Vec::new();
                let mut b = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n @ 1..) = s.read(&mut b) else { return };
                    got.extend_from_slice(&b[..n]);
                }
                let got = String::from_utf8_lossy(&got).into_owned();
                let n: usize = got.split_whitespace().nth(1).and_then(|p| p.get(1..)).and_then(|p| p.parse().ok()).unwrap_or(0);
                let _ = tx.send(got);
                let _ = s.write_all(&answers[n]);
            });
        }
    });
    (addr, rx)
}

/// The `Content-Length` lines of a head, their names in lower case.
fn lengths(head: &str) -> Vec<String> {
    head.split("\r\n\r\n").next().unwrap_or_default().lines().map(str::to_ascii_lowercase).filter(|l| l.starts_with("content-length:")).collect()
}

/// A `Content-Length` is a list of numerically equal values, in one line or several, sent on
/// as one (`http_parse_cont_len_header`, `http-rules/h1or2_to_h1c`); anything else, a byte
/// that is not a space or a tab included, is a 400 from a client and a 502 from a server.
#[test]
fn content_length_is_read_as_haproxy_reads_it() {
    let taken: [(&[&str], &str); 8] = [
        (&["000, 00"], "0"),
        (&["0,0"], "0"),
        (&["00"], "0"),
        (&["5, 05"], "5"),
        (&["5", "005"], "5"),
        (&["005, 5", "5"], "5"),
        (&["5\t,\t5"], "5"),
        (&["5 ,5"], "5"),
    ];
    let refused: [&[&str]; 13] = [
        &["0, 1"],
        &["0,"],
        &[",0"],
        &["0,,0"],
        &["+0"],
        &["-0"],
        &["0 0"],
        &["5", "5,6"],
        &["18446744073709551616"],
        &["\x0b5"],
        &["\x0c5"],
        &["5\x0c"],
        &["5\x0c, 5"],
    ];
    let lines = |v: &[&str]| v.iter().map(|x| format!("Content-Length: {x}\r\n")).collect::<String>();
    let all: Vec<&[&str]> = taken.iter().map(|t| t.0).chain(refused).collect();
    let answers = all.iter().map(|v| format!("HTTP/1.1 200 OK\r\n{}Connection: close\r\n\r\nhello", lines(v)).into_bytes()).collect();
    let (srv, seen) = scripted(answers);
    let fe = common::reserve_addr();
    let _p = proxy("clen", &format!("listen f\n  bind {fe}\n  server s1 {srv}\n"), fe);
    for (i, v) in all.iter().enumerate() {
        let want = taken.get(i).map(|t| format!("content-length: {}", t.1));
        let response = exchange(fe, format!("GET /{i} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes());
        let _ = seen.try_recv();
        match &want {
            Some(w) => assert_eq!(lengths(&response), [w.clone()], "response {v:?}: {response}"),
            None => assert!(response.starts_with("HTTP/1.1 502 "), "response {v:?}: {response}"),
        }
        let response = exchange(fe, format!("POST /{i} HTTP/1.1\r\nHost: a\r\n{}Connection: close\r\n\r\nhello", lines(v)).as_bytes());
        match &want {
            Some(w) => assert_eq!(lengths(&seen.recv_timeout(Duration::from_secs(2)).expect("forwarded")), [w.clone()], "request {v:?}"),
            None => assert!(response.starts_with("HTTP/1.1 400 ") && seen.try_recv().is_err(), "request {v:?}: {response}"),
        }
    }
}

/// A server whose first check has not ended starts with the health `HAProxy` gives it: the
/// `rise` of a `default-server` before it, else 0 (`UP -2/2`, as measured); `init-state`
/// inherited from `default-server` is not undone by `init-state none` on the line
/// (`server/server_settings`).
#[test]
fn a_server_not_checked_yet_has_haproxys_health() {
    // A server that accepts and never answers: no check ends.
    let sink = TcpListener::bind("127.0.0.1:0").expect("bind");
    let be = sink.local_addr().expect("addr");
    let held: std::sync::Arc<std::sync::Mutex<Vec<TcpStream>>> = std::sync::Arc::default();
    let keep = held.clone();
    thread::spawn(move || sink.incoming().for_each(|c| keep.lock().expect("lock").extend(c.ok())));
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("t702h-{}.sock", std::process::id()));
    let _p = proxy(
        "health",
        &format!(
            "global\n  stats socket {sock}\nlisten s\n  bind {fe}\nbackend be\n  option httpchk GET /\n  timeout check 1h\n  \
             server bare {be} check rise 3\n  default-server check inter 100ms rise 4 fall 5 init-state fully-down\n  \
             server none {be} init-state none\n  server inh {be}\n  server nr {be} init-state none rise 3\n  server up {be} init-state up\n  \
             default-server init-state none\n  server back {be}\n  server again {be} disabled\n  server on {be} disabled enabled rise 6\n\
             backend two\n  option httpchk GET /\n  timeout check 1h\n  default-server check fall 2\n  server dflt {be} maxqueue 11\n",
            sock = sock.display()
        ),
        fe,
    );
    thread::sleep(Duration::from_millis(300));
    let mut cli = std::os::unix::net::UnixStream::connect(&sock).expect("stats socket");
    cli.write_all(b"show stat\n").expect("write");
    let mut page = String::new();
    cli.read_to_string(&mut page).expect("read");
    let states: Vec<(&str, &str)> = page
        .lines()
        .filter(|l| (l.starts_with("be,") || l.starts_with("two,")) && !l.contains(",BACKEND,"))
        .map(|l| (l.split(',').nth(1).unwrap_or(""), l.split(',').nth(17).unwrap_or("")))
        .collect();
    assert_eq!(
        states,
        [("bare", "UP -2/3"), ("none", "DOWN"), ("inh", "DOWN"), ("nr", "DOWN"), ("up", "UP 1/5"), ("back", "UP 1/5"), ("again", "MAINT"), ("on", "UP 1/5"), ("dflt", "UP 1/2")],
        "{page}"
    );
    // `maxqueue` is the row's `qlimit`, empty without one.
    let limits: Vec<&str> = page.lines().filter(|l| l.starts_with("two,dflt,") || l.starts_with("be,up,")).map(|l| l.split(',').nth(25).unwrap_or("?")).collect();
    assert_eq!(limits, ["", "11"], "{page}");
}
