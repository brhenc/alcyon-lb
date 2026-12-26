// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/log.c (strm_log, _process_send_log_override) and src/stream.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a `log-profile` writes for a stream (T734): the status and the bytes of the frontend's
//! own line, whoever made the response; one `accept` step for each request; and no line at the
//! close when the frontend has neither a `log-format` nor `log-steps`.
//!
//! `T281_ORACLE=<haproxy>` runs the same tests on `HAProxy`.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// A server that answers every connection once, with an empty 200.
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the server");
    let addr = l.local_addr().expect("addr");
    thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = [0; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    addr
}

/// Runs a frontend with `lines` under the profile `prof`, sends it each of `reqs` on a
/// connection of its own, and returns the log lines each one gave.
fn run(prof: &str, lines: &str, reqs: &[&str]) -> Vec<Vec<String>> {
    let log = UdpSocket::bind("127.0.0.1:0").expect("bind the collector");
    log.set_read_timeout(Some(Duration::from_millis(400))).expect("timeout");
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\nlog-profile lp\n{prof}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {fe}\n  log {} profile lp local0\n{lines}\n  http-request deny if {{ path /deny }}\n  http-request return status 200 if {{ path /return }}\n  http-request redirect location /x if {{ path /redirect }}\n  use_backend k if {{ path /server }}\n  default_backend none\n\
         backend none\nbackend k\n  server s {}\n",
        log.local_addr().expect("addr"),
        server()
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("c");
    std::fs::write(&path, cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_bound(&[fe], &[]), "the proxy never listened");
    let mut out = Vec::new();
    for req in reqs {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        c.write_all(req.as_bytes()).expect("send");
        let _ = c.read_to_end(&mut Vec::new());
        let mut got = Vec::new();
        let mut buf = [0; 4096];
        while let Ok(n) = log.recv(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]);
            let msg = line.split_once("]: ").map_or(&*line, |(_, m)| m).trim_end();
            got.push(if msg.starts_with("Connect from ") { "Connect".to_string() } else { msg.to_string() });
        }
        out.push(got);
    }
    common::stop(&mut child);
    out
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
}

/// The requests, with the status of the response.
fn requests() -> Vec<(String, u16)> {
    let mut v: Vec<(String, u16)> =
        [("/deny", 403), ("/return", 200), ("/redirect", 302), ("/none", 503), ("/server", 200)].iter().map(|(p, s)| (get(p), *s)).collect();
    v.push(("BAD\r\n\r\n".to_string(), 400));
    v
}

fn check(prof: &str, lines: &str, want: impl Fn(u16) -> Vec<String>) {
    let reqs = requests();
    let texts: Vec<&str> = reqs.iter().map(|(r, _)| r.as_str()).collect();
    let got = run(prof, lines, &texts);
    let want: Vec<Vec<String>> = reqs.iter().map(|(_, s)| want(*s)).collect();
    assert_eq!(got, want, "{lines}");
}

const ANY: &str = "  on any format \"%ST %OG\"";

fn close_line(st: u16) -> String {
    format!("{st} {}", if st == 400 { "sess_error" } else { "txn_close" })
}

/// A line made by the profile has the status the frontend's own line has.
#[test]
fn the_status_of_every_response() {
    check(ANY, "  option httplog", |st| vec![close_line(st)]);
    check(ANY, "  log-steps close", |st| vec![close_line(st)]);
}

/// The bytes sent and the marks of `option logasap`, too.
#[test]
fn the_bytes_are_those_of_the_frontends_line() {
    let own = run("  on error drop", "  log-format \"%ST %B %U\"", &[&get("/server"), &get("/deny")]);
    let prof = run("  on any format \"%ST %B %U\"", "  option httplog", &[&get("/server"), &get("/deny")]);
    assert_eq!(own, prof);
}

/// A profile makes no line of its own: without `log-format` and `log-steps` a stream has its
/// `Connect from` line and no other, and only a refused request has one.
#[test]
fn no_line_at_the_close_without_a_format() {
    check(ANY, "", |st| vec![if st == 400 { close_line(st) } else { "Connect".to_string() }]);
}

/// The step a profile does not name gets the frontend's line; `drop` sends nothing.
#[test]
fn steps_not_named_and_dropped() {
    check("  on error format \"E %ST\"", "  log-format \"F %ST\"", |st| vec![if st == 400 { "E 400".into() } else { format!("F {st}") }]);
    check("  on close drop\n  on error drop", "  log-format \"F %ST %B\"", |_| vec![]);
}

/// `log-steps accept,request`: both for each request of a connection, none for a request
/// refused by the parser.
#[test]
fn an_accept_step_for_each_request() {
    let two = "GET /server HTTP/1.1\r\nHost: x\r\n\r\n".to_string() + "GET /server HTTP/1.1\r\nHost: x\r\n\r\n" + &get("/return");
    let got = run("  on any format \"%OG\"", "  log-steps accept,request", &[&two, "BAD\r\n\r\n"]);
    assert_eq!(got[1], ["sess_error"]);
    assert_eq!(got[0].iter().filter(|l| *l == "txn_accept").count(), got[0].iter().filter(|l| *l == "txn_request").count());
    assert_eq!(got[0][..2], ["txn_accept", "txn_request"]);
    let got = run("  on any format \"%OG\"", "  log-steps accept", &[&get("/return")]);
    assert_eq!(got, [["txn_accept"]]);
}
