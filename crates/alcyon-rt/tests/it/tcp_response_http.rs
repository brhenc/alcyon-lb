// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-response content` rules in a `mode http` backend: a first pass on the empty response and,
//! with an `inspect-delay`, others on what has come (`tcp_inspect_response`). Measured on
//! HAProxy 3.6-dev1 and 3.4.7 (`T281_ORACLE=<binary>` runs this there).

use crate::common;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

/// 200 with a body of 2 bytes; `/slow` after half a second, `/two` 6000 bytes in two parts.
fn serve(mut c: TcpStream) {
    let (mut buf, mut n) = ([0u8; 2048], 0);
    while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut buf[n..]) {
            Ok(got) if got > 0 => n += got,
            _ => return,
        }
    }
    let has = |what: &[u8]| buf[..n].windows(what.len()).any(|w| w == what);
    let head = |len: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nX-A: abc\r\n\r\n");
    let parts = if has(b"/two") {
        [head(6000) + &"x".repeat(10), "x".repeat(5990)]
    } else {
        [head(2) + "hi", String::new()]
    };
    if has(b"/slow") {
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = c.write_all(parts[0].as_bytes());
    std::thread::sleep(Duration::from_millis(60));
    let _ = c.write_all(parts[1].as_bytes());
    let _ = c.read(&mut [0; 1]);
}

const DELAY: &str = "  tcp-response inspect-delay 200ms\n";

/// Whether the rules wait, the rule, the path, the status the client gets, and what the log says:
/// status, termination state, `res.len` when the rules ended (0: they saw no response).
const ROWS: &[(bool, &str, &str, &str, &str)] = &[
    (false, "accept", "/", "200", "200 -- 0"),
    // Without a delay the rules see an empty response, whatever comes.
    (false, "reject", "/", "", "-1 PD 0"),
    (false, "reject if { res.len 0 }", "/", "", "-1 PD 0"),
    (false, "reject if { res.len gt 0 }", "/", "200", "200 -- 0"),
    (false, "reject if !{ status 200 }", "/", "", "-1 PD 0"),
    (false, "reject if { status 200 }", "/", "200", "200 -- 0"),
    (false, "reject if WAIT_END", "/", "", "-1 PD 0"),
    (false, "close", "/", "502", "502 SH 0"),
    (false, "silent-drop", "/", "", "-1 PR 0"),
    // With one, they start again on what has come. (A condition that read the head has given
    // the log its status.)
    (true, "reject if { res.len 0 }", "/", "", "-1 PD 0"),
    (true, "reject if { res.len gt 0 }", "/", "", "-1 PD 57"),
    (true, "reject if { res.len 57 }", "/", "", "-1 PD 57"),
    (true, "reject if { res.len gt 5000 }", "/", "200", "200 -- 57"),
    (true, "reject if { res.len gt 5000 }", "/two", "", "-1 PD 6058"),
    (true, "reject if { status 200 }", "/", "", "200 PD 57"),
    (true, "reject if !{ status 200 }", "/", "200", "200 -- 57"),
    (true, "reject if { res.ver 1.1 }", "/", "", "200 PD 57"),
    (true, "reject if { res.hdr(X-A) abc }", "/", "", "200 PD 57"),
    (true, "reject if { res.hdr(X-A) -m len gt 3 }", "/", "200", "200 -- 57"),
    (true, "reject if { res.hdr(X-A) -m len gt 2 }", "/", "", "200 PD 57"),
    (true, "reject if { res.hdr(X-B) -m found }", "/", "200", "200 -- 57"),
    (true, "reject if { res.len gt 0 } WAIT_END", "/", "", "-1 PD 57"),
    (true, "close if { res.len gt 0 }", "/", "200", "200 -- 57"),
    (true, "silent-drop if { res.len gt 0 }", "/", "", "-1 PR 57"),
    // Nothing had come when the delay was over: decided on that.
    (true, "reject if { res.len gt 0 }", "/slow", "200", "200 -- 0"),
    (true, "reject if { status 200 }", "/slow", "200", "200 -- 0"),
    (true, "reject if !{ status 200 }", "/slow", "", "-1 PD 0"),
    (true, "close if WAIT_END", "/slow", "502", "502 SH 0"),
];

#[test]
fn the_rules_see_what_haproxy_shows_them() {
    let backend = TcpListener::bind("127.0.0.1:0").expect("bind");
    let to = backend.local_addr().expect("addr");
    std::thread::spawn(move || backend.incoming().flatten().for_each(|c| drop(std::thread::spawn(move || serve(c)))));
    let log = UdpSocket::bind("127.0.0.1:0").expect("log");
    log.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let fe = common::reserve_addr();
    let mut cfg = format!(
        "global\n  log {} local0\ndefaults\n  mode http\n  retries 0\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  log global\n  log-format \"%b %ST %ts %[var(txn.len)]\"\n  use_backend b%[req.hdr(host)]\n",
        log.local_addr().expect("addr")
    );
    for (n, (wait, rule, ..)) in ROWS.iter().enumerate() {
        let delay = if *wait { DELAY } else { "" };
        cfg += &format!("backend b{n}\n{delay}  tcp-response content set-var(txn.len) res.len\n  tcp-response content {rule}\n  server s {to}\n");
    }
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, &cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned());
    let mut p = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start the proxy");
    let up = common::wait_bound(&[fe], &[]);
    let mut wrong = Vec::new();
    for (n, (wait, rule, uri, status, line)) in ROWS.iter().enumerate().take_while(|_| up) {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        c.write_all(format!("GET {uri} HTTP/1.1\r\nHost: {n}\r\nConnection: close\r\n\r\n").as_bytes()).expect("send");
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        let got = String::from_utf8_lossy(&got).split(' ').nth(1).unwrap_or("").to_owned();
        let mut buf = [0; 1024];
        let len = log.recv(&mut buf).unwrap_or(0);
        let said = String::from_utf8_lossy(&buf[..len]).trim_end().split_once(&format!(" b{n} ")).map(|(_, l)| l.to_owned());
        if got != *status || said.as_deref() != Some(*line) {
            wrong.push(format!("{}{rule} {uri}: {got:?} {said:?}, not {status:?} {line:?}", if *wait { "delay, " } else { "" }));
        }
    }
    common::stop(&mut p);
    assert!(up, "the proxy did not start");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
