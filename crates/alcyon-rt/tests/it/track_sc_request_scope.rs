// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! How long a `track-sc` rule tracks on a kept-alive connection (C0423): what an HTTP or
//! `tcp-request content` rule took is let go when its request ends and the next one tracks
//! anew, what a `tcp-request connection` or `session` rule took stays until the connection
//! closes, and an occupied slot is left alone. Every row was measured on HAProxy 3.6-dev1.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proxy {
    child: Child,
    addr: SocketAddr,
    cfg: PathBuf,
    sock: PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.cfg);
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// Answers every request with ten bytes: 404 to `/404`, and to `/slow` once the caller says so.
fn server() -> (SocketAddr, std::sync::mpsc::Sender<()>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (Ok(mut s), wait) = (s, wait.clone()) else { return };
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    while let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..end]).into_owned();
                        got.drain(..end + 4);
                        if head.contains(" /slow ") {
                            let _ = wait.lock().expect("lock").recv();
                        }
                        let status = if head.contains(" /404 ") { "404 Not Found" } else { "200 OK" };
                        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 10\r\n\r\n0123456789");
                        if s.write_all(answer.as_bytes()).is_err() {
                            return;
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
            });
        }
    });
    (addr, go)
}

/// A proxy with the rules `fe` in its frontend and `be` in its backend, up to its stats socket.
fn start(tag: &str, fe: &[&str], be: &[&str], server: SocketAddr) -> Proxy {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let base = std::env::temp_dir().join(format!("track-scope-{tag}-{}", std::process::id()));
    let (cfg, sock) = (base.with_extension("cfg"), base.with_extension("sock"));
    let addr = common::reserve_addr();
    let rules = |r: &[&str]| r.iter().map(|r| format!("  {r}\n")).collect::<String>();
    let text = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n\
         defaults\n  mode http\n  timeout connect 5s\n  timeout client 10s\n  timeout server 10s\n\
         backend t\n  stick-table type string len 32 size 100 expire 60s store conn_cnt,conn_cur,sess_cnt,http_req_cnt,http_err_cnt,bytes_in_cnt,bytes_out_cnt\n\
         frontend f\n  bind {addr}\n{}  default_backend b\n\
         backend b\n{}  server s {server}\n",
        sock.display(),
        rules(fe),
        rules(be),
    );
    std::fs::write(&cfg, text).expect("cfg");
    let child = Command::new(bin).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proxy { child, addr, cfg, sock };
    // The frontend is not probed: a rule of the connection would count the probe.
    let end = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(&p.sock).is_err() {
        assert!(Instant::now() < end, "no stats socket");
        std::thread::sleep(Duration::from_millis(5));
    }
    p
}

/// The first connection the frontend gets, once it listens.
fn connect(p: &Proxy) -> TcpStream {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpStream::connect(p.addr) {
            Ok(s) => return s,
            Err(e) => assert!(Instant::now() < end, "no frontend: {e}"),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The table, one `key:use/conn_cnt/conn_cur/sess_cnt/http_req_cnt/http_err_cnt` per entry;
/// ` !in` or ` !out` follows an entry no byte was credited to.
fn table(p: &Proxy) -> String {
    let mut s = UnixStream::connect(&p.sock).expect("stats socket");
    s.write_all(b"show table t\n").expect("write");
    let mut text = String::new();
    s.read_to_string(&mut text).expect("read");
    let mut rows: Vec<String> = text
        .lines()
        .filter(|l| l.contains("key="))
        .map(|l| {
            let f = |name: &str| l.split_whitespace().find_map(|w| w.strip_prefix(name)?.strip_prefix('=')).unwrap_or("?");
            let none = |name, mark| if f(name) == "0" { mark } else { "" };
            let counts = ["use", "conn_cnt", "conn_cur", "sess_cnt", "http_req_cnt", "http_err_cnt"].map(f).join("/");
            format!("{}:{counts}{}{}", f("key"), none("bytes_in_cnt", " !in"), none("bytes_out_cnt", " !out"))
        })
        .collect();
    rows.sort();
    rows.join(", ")
}

/// Waits for the table to read `want`: the end of a request is settled after its last byte left.
fn expect(p: &Proxy, when: &str, want: &str) {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        let got = table(p);
        if got == want {
            return;
        }
        assert!(Instant::now() < end, "{when}: {got:?}, not {want:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn send(s: &mut TcpStream, path: &str, key: &str) {
    let key = if key.is_empty() { String::new() } else { format!("x-key: {key}\r\n") };
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a\r\n{key}\r\n").as_bytes()).expect("write");
}

/// Reads one answer, whose length its head gives.
fn answer(s: &mut TcpStream) {
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut got = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let len: usize = head.split("content-length: ").nth(1).and_then(|l| l.lines().next()?.trim().parse().ok()).expect("length");
            if body.len() >= len {
                return;
            }
        }
        match s.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            other => panic!("no whole answer ({other:?}): {text:?}"),
        }
    }
}

/// `(path, x-key, the table once the request is over)`.
type Step<'a> = (&'a str, &'a str, &'a str);

/// Sends `steps` on one connection; the last reading is that of the closed connection.
fn check(tag: &str, fe: &[&str], be: &[&str], steps: &[Step<'_>], closed: &str) {
    let (srv, _go) = server();
    let p = start(tag, fe, be, srv);
    let mut s = connect(&p);
    for (path, key, want) in steps {
        send(&mut s, path, key);
        answer(&mut s);
        expect(&p, &format!("{tag}, after {path} {key}"), want);
    }
    drop(s);
    expect(&p, &format!("{tag}, closed"), closed);
}

/// The entry is free between two requests and each request counts a connection in it.
#[test]
fn an_http_request_rule_tracks_for_its_request() {
    let rule = ["http-request track-sc0 src table t"];
    let last = "127.0.0.1:0/3/0/0/3/1";
    check("http", &rule, &[], &[("/a", "", "127.0.0.1:0/1/0/0/1/0"), ("/b", "", "127.0.0.1:0/2/0/0/2/0"), ("/404", "", last)], last);
    let rules = ["http-request track-sc0 src table t", "http-request return status 200"];
    // An answer of the proxy's own is not counted in `bytes_out_cnt`.
    let last = "127.0.0.1:0/2/0/0/2/0 !out";
    check("return", &rules, &[], &[("/a", "", "127.0.0.1:0/1/0/0/1/0 !out"), ("/b", "", last)], last);
}

/// One key per request: the first one's entry gets nothing of the second.
#[test]
fn each_request_tracks_its_own_key() {
    let rule = ["http-request track-sc0 hdr(x-key) table t"];
    let last = "k1:0/2/0/0/2/0, k2:0/1/0/0/1/1";
    check("keys", &rule, &[], &[("/a", "k1", "k1:0/1/0/0/1/0"), ("/404", "k2", "k1:0/1/0/0/1/0, k2:0/1/0/0/1/1"), ("/b", "k1", last)], last);
    // A refused request, tracked in the last of the three default slots.
    check("deny", &["http-request track-sc2 hdr(x-key) table t", "http-request deny if { path /b }"], &[], &[
        ("/a", "k1", "k1:0/1/0/0/1/0"),
        ("/b", "k2", "k1:0/1/0/0/1/0, k2:0/1/0/0/1/1 !out"),
    ], "k1:0/1/0/0/1/0, k2:0/1/0/0/1/1 !out");
}

/// The rules of the backend, of the response and of `tcp-request content` are the request's too.
#[test]
fn the_other_rules_of_a_request_track_for_it() {
    let last = "127.0.0.1:0/2/0/0/2/1";
    let steps = [("/a", "", "127.0.0.1:0/1/0/0/1/0"), ("/404", "", last)];
    check("content", &["tcp-request content track-sc0 src table t"], &[], &steps, last);
    check("response", &["http-response track-sc0 src table t"], &[], &steps, last);
    let last = "k1:0/1/0/0/1/0, k2:0/1/0/0/1/1";
    let steps = [("/a", "k1", "k1:0/1/0/0/1/0"), ("/404", "k2", last)];
    check("be-http", &[], &["http-request track-sc0 hdr(x-key) table t"], &steps, last);
    check("be-content", &[], &["tcp-request content track-sc0 hdr(x-key) table t"], &steps, last);
}

/// While the server thinks, the entry is in use; the answer frees it on the open connection.
#[test]
fn the_entry_is_held_while_its_request_runs() {
    let (srv, go) = server();
    let p = start("slow", &["http-request track-sc0 hdr(x-key) table t"], &[], srv);
    let mut s = connect(&p);
    send(&mut s, "/slow", "k1");
    let end = Instant::now() + Duration::from_secs(3);
    while !table(&p).starts_with("k1:1/1/1/0/1/0") {
        assert!(Instant::now() < end, "in flight: {:?}", table(&p));
        std::thread::sleep(Duration::from_millis(10));
    }
    go.send(()).expect("go");
    answer(&mut s);
    expect(&p, "answered", "k1:0/1/0/0/1/0");
}

/// What the connection's own rules track lives as long as it does, and counts every request.
#[test]
fn the_connections_trackers_stay() {
    for (tag, rule) in [("conn", "tcp-request connection track-sc0 src table t"), ("sess", "tcp-request session track-sc0 src table t")] {
        let steps = [("/a", "", "127.0.0.1:1/1/1/1/1/0"), ("/404", "", "127.0.0.1:1/1/1/1/2/1")];
        check(tag, &[rule], &[], &steps, "127.0.0.1:0/1/0/1/2/1");
        // Next to one of the request's, in another slot.
        let both = [rule, "http-request track-sc1 hdr(x-key) table t"];
        check(&format!("{tag}-both"), &both, &[], &[
            ("/a", "k1", "127.0.0.1:1/1/1/1/1/0, k1:0/1/0/0/1/0"),
            ("/404", "k2", "127.0.0.1:1/1/1/1/2/1, k1:0/1/0/0/1/0, k2:0/1/0/0/1/1"),
        ], "127.0.0.1:0/1/0/1/2/1, k1:0/1/0/0/1/0, k2:0/1/0/0/1/1");
    }
}

/// A slot in use is left alone, whoever took it: the rule does nothing.
#[test]
fn an_occupied_slot_keeps_its_entry() {
    for (tag, second) in [("over-http", "http-request track-sc0 hdr(x-key) table t"), ("over-content", "tcp-request content track-sc0 hdr(x-key) table t")] {
        let steps = [("/a", "k1", "127.0.0.1:1/1/1/1/1/0"), ("/404", "k2", "127.0.0.1:1/1/1/1/2/1")];
        check(tag, &["tcp-request connection track-sc0 src table t", second], &[], &steps, "127.0.0.1:0/1/0/1/2/1");
    }
    let last = "127.0.0.1:0/1/0/0/1/0, k1:0/1/0/0/1/0";
    let steps = [("/a", "k1", "k1:0/1/0/0/1/0"), ("/b", "", last)];
    for (tag, first) in [("two", "http-request track-sc0 hdr(x-key) table t"), ("content-first", "tcp-request content track-sc0 hdr(x-key) table t")] {
        check(tag, &[first, "http-request track-sc0 src table t"], &[], &steps, last);
    }
}

/// A request whose rule does not run is counted nowhere, the previous one's entry included.
#[test]
fn a_request_no_rule_tracks_is_not_counted() {
    let rule = ["http-request track-sc0 hdr(x-key) table t if { path /a }"];
    let last = "k1:0/1/0/0/1/0";
    check("cond", &rule, &[], &[("/a", "k1", last), ("/404", "k2", last)], last);
}
