// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A request that waits in the queue when the last server goes away is answered `503` at
//! once (`pendconn_redistribute`) and has left the queue: the next request of its connection goes through its own rules, is given a
//! server once and holds one place on it. (`T281_ORACLE=<haproxy>` runs this against it.)

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn cli(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("admin socket");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("command");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("answer");
    out
}

/// Field `n` of server `s`'s row of `show stat`.
fn field(sock: &Path, n: usize) -> String {
    let all = cli(sock, "show stat b 4 -1");
    all.lines().find(|l| l.starts_with("b,s,")).and_then(|l| l.split(',').nth(n)).unwrap_or("-").to_string()
}

fn client(fe: SocketAddr) -> TcpStream {
    let c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    c
}

fn send(mut c: &TcpStream, path: &str) {
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes()).expect("request");
}

/// One answer: its status, and its head and body.
fn answer(mut c: &TcpStream) -> (String, String) {
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        assert_eq!(c.read(&mut byte).expect("answer"), 1, "closed after {:?}", String::from_utf8_lossy(&got));
        got.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&got).to_lowercase();
    let len = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.trim().parse().expect("length"));
    let mut body = vec![0u8; len];
    c.read_exact(&mut body).expect("body");
    (head[9..12].to_string(), head)
}

#[test]
fn the_next_request_after_a_503_from_the_queue_is_not_a_waiting_one() {
    let fe = common::reserve_addr();
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("origin");
    let port = origin.local_addr().expect("origin address").port();
    std::thread::spawn(move || {
        for c in origin.incoming() {
            let Ok(mut c) = c else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(n @ 1..) = c.read(&mut buf) {
                    if buf[..n].starts_with(b"GET /slow") {
                        std::thread::sleep(Duration::from_millis(700));
                    }
                    if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").is_err() {
                        break;
                    }
                }
            });
        }
    });
    let dir = std::env::temp_dir().join(format!("queue-nosrv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let sock = dir.join("cli.sock");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} mode 600 level admin\ndefaults\n  mode http\n  timeout connect 2s\n  \
         timeout client 5s\n  timeout server 5s\n  timeout queue 5s\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  \
         http-request deny deny_status 429 if {{ path /denied }}\n  server s 127.0.0.1:{port} maxconn 1\n",
        sock.display()
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).expect("configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start");
    let _p = Proc(child, dir);
    assert!(common::wait_bound(&[fe], &[&sock]), "never listened");

    let wait_for = |n: usize, want: &str, what: &str| {
        let end = Instant::now() + Duration::from_secs(5);
        while field(&sock, n) != want {
            assert!(Instant::now() < end, "{what}: {:?}", field(&sock, n));
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let (busy, waits) = (client(fe), client(fe));
    send(&busy, "/slow");
    wait_for(4, "1", "the first request holds the only place");
    send(&waits, "/waits");
    let queued = || cli(&sock, "show stat b 2 -1").lines().find(|l| l.starts_with("b,BACKEND,")).and_then(|l| l.split(',').nth(2)).map(str::to_string);
    let end = Instant::now() + Duration::from_secs(5);
    while queued().as_deref() != Some("1") {
        assert!(Instant::now() < end, "the second request never waited");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(cli(&sock, "disable server b/s").trim(), "", "disable server");
    let since = Instant::now();
    assert_eq!(answer(&waits).0, "503", "no server is left for it");
    assert!(since.elapsed() < Duration::from_secs(3), "told at `timeout queue` only: {:?}", since.elapsed());
    assert_eq!(queued().as_deref(), Some("0"), "answered, it waits no more");
    assert_eq!(answer(&busy).0, "200");
    assert_eq!(cli(&sock, "enable server b/s").trim(), "", "enable server");

    let sessions = field(&sock, 7);
    send(&waits, "/denied");
    assert_eq!(answer(&waits).0, "429", "its own rules are run");
    assert_eq!(field(&sock, 7), sessions, "a denied request is given no server");
    let before: u32 = sessions.parse().expect("stot");
    for i in 1..=3 {
        send(&waits, "/next");
        assert_eq!(answer(&waits).0, "200", "request {i} after it");
        assert_eq!(field(&sock, 7), (before + i).to_string(), "given a server once");
    }
    wait_for(4, "0", "no place is held once all is answered");
}
