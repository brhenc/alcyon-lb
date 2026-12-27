// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `timeout client` runs between two attempts to connect to a server (T704): a client that owes
//! the rest of its request, or in `mode tcp` anything at all, is timed out there as elsewhere;
//! one whose request is all here is not, and gets its 503 when the attempts are used up.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::Write;
use std::net::{TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0, 0, u8::try_from(payload.len()).expect("short"), kind, flags, 0, 0, 0, u8::from(kind != 4)];
    f.extend(payload);
    f
}

/// Runs one connection that sends `bytes` through a proxy whose server refuses: the log line,
/// `<status> <termination state> <retries>`.
fn line(mode: &str, bytes: &[u8]) -> String {
    let fe = common::reserve_addr();
    let log = UdpSocket::bind("127.0.0.1:0").expect("log");
    log.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut cfg = tempfile::NamedTempFile::new().expect("cfg");
    // `wait_listening` connects too, and says nothing: only its line has no connection attempt.
    write!(
        cfg,
        "global\n  log {} local0\ndefaults\n  mode {mode}\n  log global\n  log-format \"%ST %ts %rc %ci:%cp\"\n\
         \x20 timeout connect 1s\n  timeout client 700ms\n  timeout server 1s\n  retries 2\n\
         listen l\n  bind {fe}\n  server s 127.0.0.1:1\n",
        log.local_addr().expect("addr")
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    let mut s = TcpStream::connect(fe).expect("connect");
    s.write_all(bytes).expect("send");
    let me = s.local_addr().expect("addr").to_string();
    let mut b = [0u8; 1024];
    let got = loop {
        let Ok(n) = log.recv(&mut b) else { break "no line".into() };
        if let Some(l) = String::from_utf8_lossy(&b[..n]).trim_end().strip_suffix(&me) {
            break l.split("]: ").nth(1).expect("a message").trim_end().to_string();
        }
    };
    common::stop(&mut child);
    got
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs a connect() held up by a full accept queue, which a BSD refuses")]
fn a_client_that_owes_something_is_timed_out_between_two_attempts() {
    let h2 = |head: &[u8], rest: Vec<u8>| [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), frame(4, 0, b""), head.to_vec(), rest].concat();
    let post = frame(1, 4, b"\x83\x86\x84\x41\x01x\x0f\x0d\x013");
    let upload = |body: &str| format!("POST / HTTP/1.1\r\nhost: a\r\n{body}").into_bytes();
    std::thread::scope(|t| {
        for (name, mode, bytes, want) in [
            ("a GET", "http", b"GET / HTTP/1.1\r\nhost: a\r\n\r\n".to_vec(), "503 SC 2"),
            ("a whole body", "http", upload("content-length: 3\r\n\r\nabc"), "503 SC 2"),
            ("a part of one", "http", upload("content-length: 4\r\n\r\nabc"), "-1 cC 1"),
            ("a whole chunked body", "http", upload("transfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"), "503 SC 2"),
            ("a part of one", "http", upload("transfer-encoding: chunked\r\n\r\n3\r\nabc\r\n"), "-1 cC 1"),
            ("an h2 GET", "http", h2(&frame(1, 5, b"\x82\x86\x84\x41\x01x"), vec![]), "503 SC 2"),
            ("a whole h2 body", "http", h2(&post, frame(0, 1, b"abc")), "503 SC 2"),
            ("a part of one", "http", h2(&post, frame(0, 0, b"ab")), "-1 cC 1"),
            ("nothing", "tcp", vec![], "0 cC 1"),
            ("three bytes", "tcp", b"abc".to_vec(), "0 SC 2"),
        ] {
            t.spawn(move || assert_eq!(line(mode, &bytes), want, "mode {mode}, {name}"));
        }
    });
}
