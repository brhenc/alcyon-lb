// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `http-request return` / `http-response return` with `errorfile`: the client gets the
//! file's own status line on the wire, while the log (`%ST` and the `status` fetch)
//! records the status the rule configured (measured on the oracle with
//! `HTTP/1.1 418 Teapot / content-length: 6 / teapot` in the file and `status 200` on
//! the rule: the wire says `418`, the log says `200`). `HAProxy` sets
//! `s->txn.http->status` to the rule's status before `http_reply_message`
//! (`http_action_return`), and `http_reply_message` keeps it (it only fills a status
//! that is still -1), so the transaction's status -- not the file's -- is what is
//! logged:
//!
//! ```text
//! server: HTTP/1.1 200 OK / content-length: 2 / hi
//! 418.http: HTTP/1.1 418 Teapot / content-length: 6 / teapot
//! 503.http: HTTP/1.1 503 ErrBody / content-length: 7 / ErrBody
//! http-request return status 200 errorfile 418.http          : wire 418 Teapot, log "200 0 LR 200"
//! http-response return status 200 errorfile 418.http         : wire 418 Teapot, log "200 B LH 200"
//! errorfile 503 503.http + http-response return status 503
//!   default-errorfiles                                        : wire 503 ErrBody, log "503 B LH 503"
//! ```

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tempfile::{NamedTempFile, TempDir};

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
    _dir: TempDir,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A server answering every request with `HTTP/1.1 200 OK / content-length: 2 / hi`
/// and keeping the connection. Returns its address and its accept counter.
fn server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(0) + 4;
                    buf.drain(..end);
                    if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, accepted)
}

const HEAD: &str = "global\n  tune.alcyon.h1-lowercase-headers on\n  log {log} local0\ndefaults\n  mode http\n  log global\n  \
    timeout client 5s\n  timeout server 5s\n  timeout connect 2s\n";

fn start() -> (Alcyon, SocketAddr, UdpSocket, Arc<AtomicUsize>) {
    let fe = common::reserve_addr();
    let (srv, accepted) = server();
    let logs = UdpSocket::bind("127.0.0.1:0").expect("log socket");
    logs.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("418.http"), "HTTP/1.1 418 Teapot\r\nContent-Length: 6\r\n\r\nteapot").expect("418");
    std::fs::write(dir.path().join("503.http"), "HTTP/1.1 503 ErrBody\r\nContent-Length: 7\r\n\r\nErrBody").expect("503");
    let text = format!(
        "{HEAD}frontend f\n  bind {fe}\n  \
            log-format \"%ST %B %ts %[status]\"\n  \
            http-request return status 200 errorfile {dir}/418.http if {{ path -m str /hr }}\n  \
            http-request set-var(txn.p) path\n  \
            default_backend b\nbackend b\n  server s {srv}\n  \
            errorfile 503 {dir}/503.http\n  \
            http-response return status 200 errorfile {dir}/418.http if {{ var(txn.p) -m str /rr }}\n  \
            http-response return status 503 default-errorfiles if {{ var(txn.p) -m str /de }}\n",
        dir = dir.path().display()
    )
    .replace("{log}", &logs.local_addr().expect("addr").to_string());
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let alcyon = Alcyon { child, _cfg: f, _dir: dir };
    assert!(common::wait_listening(fe), "alcyon never listened on {fe} with:\n{text}");
    // The probe connection of `wait_listening` leaves a line of its own: wait for it (on a
    // loaded host it comes late) rather than for a fixed time, so it cannot be taken for
    // the line of the first request.
    logs.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut sink = [0u8; 2048];
    let _ = logs.recv(&mut sink);
    logs.set_read_timeout(Some(Duration::from_secs(3))).ok();
    logs.set_nonblocking(true).ok();
    while logs.recv(&mut sink).is_ok() {}
    logs.set_nonblocking(false).ok();
    (alcyon, fe, logs, accepted)
}

/// Sends `req` and returns what came back until the connection closed or went quiet.
fn talk(c: &mut TcpStream, req: &str, quiet_ms: u64) -> String {
    c.write_all(req.as_bytes()).expect("send");
    c.set_read_timeout(Some(Duration::from_millis(quiet_ms))).ok();
    let mut got = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = c.read(&mut chunk) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&got).into_owned()
}

fn log_line(logs: &UdpSocket) -> String {
    let mut buf = [0u8; 2048];
    let n = logs.recv(&mut buf).expect("a log line");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// The four fields the log format asks for: `%ST`, `%B`, `%ts`, `%[status]`, after the
/// syslog prefix (`<134>Nov 26 09:41:45 haproxy[pid]: `), anchored on the first
/// three-digit token, the status.
fn log_fields(line: &str) -> Vec<String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let i = words
        .iter()
        .position(|w| w.len() == 3 && w.bytes().all(|b| b.is_ascii_digit()))
        .expect("a status field");
    words[i..].iter().map(|w| (*w).to_string()).collect()
}

#[test]
fn a_request_return_with_an_errorfile_logs_the_rule_status_not_the_file_status() {
    let (_i, fe, logs, _) = start();
    let mut c = TcpStream::connect(fe).expect("connect");
    let got = talk(&mut c, "GET /hr HTTP/1.1\r\nHost: x\r\n\r\n", 400);
    // The wire keeps the file's own status line and body (a keep-alive client that said
    // nothing about `Connection` gets no `Connection` header of its own, as a server's
    // HTTP/1.1 response to it).
    assert_eq!(got, "HTTP/1.1 418 Teapot\r\ncontent-length: 6\r\n\r\nteapot");
    // The log records the rule's status (200), the request never reached a server, and
    // the `status` fetch gives the same number as `%ST`.
    let tail = log_fields(&log_line(&logs));
    assert_eq!(tail, ["200".to_string(), "0".to_string(), "LR".to_string(), "200".to_string()]);
}

#[test]
fn a_response_return_with_an_errorfile_logs_the_rule_status_not_the_file_status() {
    let (_i, fe, logs, _) = start();
    let mut c = TcpStream::connect(fe).expect("connect");
    let got = talk(&mut c, "GET /rr HTTP/1.1\r\nHost: x\r\n\r\n", 400);
    assert_eq!(got, "HTTP/1.1 418 Teapot\r\ncontent-length: 6\r\n\r\nteapot");
    let tail = log_fields(&log_line(&logs));
    assert_eq!(tail[0], "200", "the log records the rule's status, not the file's: {tail:?}");
    assert_eq!(tail[2], "LH");
    assert_eq!(tail[3], "200", "the `status` fetch follows %ST: {tail:?}");
}

#[test]
fn a_default_errorfiles_return_logs_the_status_the_file_and_the_rule_agree_on() {
    let (_i, fe, logs, _) = start();
    let mut c = TcpStream::connect(fe).expect("connect");
    let got = talk(&mut c, "GET /de HTTP/1.1\r\nHost: x\r\n\r\n", 400);
    assert_eq!(got, "HTTP/1.1 503 ErrBody\r\ncontent-length: 7\r\n\r\nErrBody");
    let tail = log_fields(&log_line(&logs));
    assert_eq!(tail[0], "503", "the file's status, which the rule configures: {tail:?}");
    assert_eq!(tail[2], "LH");
    assert_eq!(tail[3], "503");
}
