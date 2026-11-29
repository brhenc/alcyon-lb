// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A connect-time `tcp-response content reject` forwards the client's pending bytes first.
//!
//! The client sends `x\n` before the server connection is up. `HAProxy` writes the request
//! channel to the server in the same pass that detects the connect (`sc_conn_send` from
//! `back_establish`'s wake, src/stream.c / src/stconn.c), and the `AN_RES_INSPECT` verdict
//! only closes afterwards: the server receives `x\n`, then the stream is rejected. A reject
//! that ran before that write left the server with a connection that carried nothing.
//! Set `T281_ORACLE=/path/to/haproxy` to run it against the oracle.

use crate::common;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

/// The server answers at once, then records what the proxy sent it until the close.
fn server(addr: SocketAddr, seen: Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind(addr).expect("bind server");
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let _ = s.write_all(b"hello\n");
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut b = [0u8; 64];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 {
                        break;
                    }
                    seen.lock().unwrap().extend_from_slice(&b[..n]);
                }
            });
        }
    });
}

fn run(rule: &str) -> (Vec<u8>, Vec<u8>) {
    let fe = common::reserve_addr();
    let srv = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("cfg");
    cfg.write_fmt(format_args!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nfrontend f\n  bind {fe}\n  default_backend be\nbackend be\n  {rule}\n  server s1 {srv}\n",
    ))
    .expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(&bin).arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let seen = Arc::new(Mutex::new(Vec::new()));
    server(srv, Arc::clone(&seen));
    assert!(common::wait_listening(fe), "frontend never listened");
    let mut cli = TcpStream::connect(fe).expect("connect");
    cli.set_read_timeout(Some(Duration::from_secs(4))).expect("timeout");
    cli.write_all(b"x\n").expect("send");
    let mut got = Vec::new();
    let mut b = [0u8; 64];
    while let Ok(n) = cli.read(&mut b) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&b[..n]);
    }
    thread::sleep(Duration::from_millis(300));
    common::stop(&mut child);
    let s = seen.lock().unwrap().clone();
    (got, s)
}

#[test]
fn reject_on_connect_forwards_the_request_first() {
    let (got, srv) = run("tcp-response content reject");
    assert_eq!(got, b"", "the response must not reach the client");
    assert_eq!(srv, b"x\n", "the server must receive the client's bytes before the reject closes");
}

#[test]
fn silent_drop_on_connect_forwards_the_request_first() {
    let (_, srv) = run("tcp-response content silent-drop");
    assert_eq!(srv, b"x\n", "the server must receive the client's bytes before the drop");
}
