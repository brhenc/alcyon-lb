// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A server that ends the connection during the TLS handshake is a server that could not be
//! connected to: the client hears of it at once in both modes, and the log says `SC` with no
//! connect time. The connect time of one that answers covers its handshake.
//! (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// What a client gets from a proxy whose TLS server closes `after` it has read the hello, how
/// long that took, and the log line.
fn one_client(name: &str, mode: &str, retries: usize, after: Duration) -> (String, Duration, String) {
    let fe = common::reserve_addr();
    let origin = TcpListener::bind("127.0.0.1:0").expect("origin");
    let port = origin.local_addr().expect("origin address").port();
    std::thread::spawn(move || {
        for c in origin.incoming() {
            let Ok(mut c) = c else { break };
            let _ = c.read(&mut [0u8; 4096]);
            std::thread::sleep(after);
        }
    });
    let log = UdpSocket::bind("127.0.0.1:0").expect("log socket");
    log.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let dir = std::env::temp_dir().join(format!("srv-hs-{name}-{mode}-{retries}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let cfg = format!(
        "global\n  nbthread 1\n  log {} local0\ndefaults\n  mode {mode}\n  log global\n  log-format \"LL %ts %Tc %rc\"\n  \
         retries {retries}\n  timeout connect 200ms\n  timeout client 8s\n  timeout server 8s\nfrontend f\n  bind {fe}\n  \
         default_backend b\nbackend b\n  server s 127.0.0.1:{port} ssl verify none\n",
        log.local_addr().expect("log address")
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).expect("configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start");
    let _p = Proc(child, dir);
    assert!(common::wait_bound(&[fe], &[]), "never listened");

    let started = Instant::now();
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    client.write_all(b"GET / HTTP/1.0\r\n\r\n").expect("request");
    let mut got = Vec::new();
    match client.read_to_end(&mut got) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        Err(e) => panic!("{mode}: the client was left waiting: {e}"),
    }
    let took = started.elapsed();
    let line = loop {
        let mut buf = [0u8; 2048];
        let n = log.recv(&mut buf).expect("log line");
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        if let Some(i) = text.find("LL ") {
            break text[i + 3..].trim_end().to_string();
        }
    };
    (String::from_utf8_lossy(&got).chars().take(12).collect(), took, line)
}

#[test]
fn a_server_that_closes_during_the_handshake_ends_the_client_at_once() {
    for (mode, answer) in [("tcp", ""), ("http", "HTTP/1.1 503")] {
        for retries in [0, 1] {
            let (got, took, line) = one_client("close", mode, retries, Duration::ZERO);
            assert!(took < Duration::from_secs(4), "{mode}, retries {retries}: the client waited {took:?}, log {line}");
            assert_eq!(got.replace("1.0", "1.1"), answer, "{mode}, retries {retries}");
            assert_eq!(line, format!("SC -1 {retries}"), "{mode}, retries {retries}: %ts %Tc %rc");
        }
    }
}

/// `timeout connect` covers the handshake.
#[test]
fn a_handshake_that_hangs_is_a_connect_timeout() {
    for (mode, answer) in [("tcp", ""), ("http", "HTTP/1.1 503")] {
        let (got, took, line) = one_client("hang", mode, 0, Duration::from_secs(30));
        assert!(took < Duration::from_secs(4), "{mode}: the client waited {took:?}, log {line}");
        assert_eq!(got.replace("1.0", "1.1"), answer, "{mode}");
        assert_eq!(line, "sC -1 0", "{mode}: %ts %Tc %rc");
    }
}
