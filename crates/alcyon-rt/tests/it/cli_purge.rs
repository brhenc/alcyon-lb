// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `purge server`, `purge all servers` and `purge backend` on the stats socket.
//! Every answer below was measured on `HAProxy` 3.5-dev11
//! (`T281_ORACLE=<haproxy>` runs this file against it).

use crate::common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

const CFG: &str = r####"global
  stats socket {sock} mode 600 level admin
  stats socket {op_sock} mode 600 level operator
  stats socket {usr_sock} mode 600 level user
defaults
  mode http
  timeout connect 5s
  timeout client 5s
  timeout server 5s
frontend fe
  bind {fe}
  default_backend be1
backend be1
  balance roundrobin
  server s1 127.0.0.1:{s1}
  server s2 127.0.0.1:10
backend be_unref
  server u1 127.0.0.1:{u1}
  server u2 127.0.0.1:{u2}
"####;

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3)).into()).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// An origin that holds each request's answer until the test sends its release token.
fn held_origin() -> (u16, mpsc::Receiver<mpsc::Sender<()>>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("held origin");
    let port = l.local_addr().expect("held addr").port();
    let (ready_tx, ready_rx) = mpsc::channel::<mpsc::Sender<()>>();
    let h = std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { break };
            let ready = ready_tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                        Err(_) => break,
                    }
                }
                let (rel_tx, rel_rx) = mpsc::channel::<()>();
                let _ = ready.send(rel_tx);
                let _ = rel_rx.recv();
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nW1\n");
                let _ = conn.flush();
            });
        }
    });
    let _ = h;
    (port, ready_rx)
}

fn start(dir: &std::path::Path, sock: &str, ports: &[(&str, &str)]) -> Proc {
    let mut cfg = CFG.to_string();
    for (k, v) in ports {
        cfg = cfg.replace(&format!("{{{k}}}"), v);
    }
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(dir.join("proxy.err")).unwrap()))
        .spawn()
        .unwrap();
    Proc(child, dir.to_path_buf())
}

fn wait_sock(sock: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[allow(dead_code)]
fn get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(8)).into()).unwrap();
    let _ = s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes());
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn setup(name: &str) -> (Proc, std::path::PathBuf, SocketAddr, String, String, String, mpsc::Receiver<mpsc::Sender<()>>) {
    let fe = common::reserve_addr();
    let (s1, ready) = held_origin();
    let u1 = common::reserve_port();
    let u2 = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("purge-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let op_sock = dir.join("op.sock").display().to_string();
    let usr_sock = dir.join("usr.sock").display().to_string();
    let p = start(
        &dir,
        &sock,
        &[
            ("sock", &sock),
            ("op_sock", &op_sock),
            ("usr_sock", &usr_sock),
            ("fe", &fe.to_string()),
            ("s1", &s1.to_string()),
            ("u1", &u1.to_string()),
            ("u2", &u2.to_string()),
        ],
    );
    wait_sock(&sock);
    assert!(common::wait_config(&std::fs::read_to_string(&dir.join("c.cfg")).unwrap()), "the proxy never listened on all of its sockets");
    (p, dir, fe, sock, op_sock, usr_sock, ready)
}

#[test]
fn purge_server_idle_deleted_immediately() {
    let (_p, _d, _fe, sock, _op, _usr, _r) = setup("v1");
    let mut bad = Vec::new();
    let r = cli(&sock, "purge server be1/s2");
    if r != "Server deleted.\n\n" {
        bad.push(format!("V1 first: want {:?}, got {:?}", "Server deleted.\n\n", r));
    }
    let r = cli(&sock, "purge server be1/s2");
    if r != "No such server.\n\n" {
        bad.push(format!("V1 second: want {:?}, got {:?}", "No such server.\n\n", r));
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_server_in_flight_scheduled() {
    let (_p, _d, fe, sock, _op, _usr, ready_rx) = setup("v2");
    let mut bad = Vec::new();
    // In-flight request to be1/s1 (the held origin).
    let mut client = TcpStream::connect(fe).expect("connect fe");
    client.set_read_timeout(Some(Duration::from_secs(8)).into()).unwrap();
    let _ = client.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let rel_tx = ready_rx.recv_timeout(Duration::from_secs(5)).expect("held origin got the request");
    let r = cli(&sock, "purge server be1/s1");
    if r != "Server scheduled for purge.\n\n" {
        bad.push(format!("V2 first: want {:?}, got {:?}", "Server scheduled for purge.\n\n", r));
    }
    let r = cli(&sock, "purge server be1/s1");
    if r != "Server scheduled for purge.\n\n" {
        bad.push(format!("V2 repeat: want {:?}, got {:?}", "Server scheduled for purge.\n\n", r));
    }
    // The request finishes; the server is deleted in the background.
    let _ = rel_tx.send(());
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        match client.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut gone = false;
    while Instant::now() < deadline {
        let st = cli(&sock, "show servers state be1");
        if !st.contains(" s1 ") {
            gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !gone {
        bad.push("V2: s1 still listed after the request finished".to_string());
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_all_servers_unref() {
    let (_p, _d, _fe, sock, _op, _usr, _r) = setup("v3");
    let mut bad = Vec::new();
    let r = cli(&sock, "purge all servers be_unref");
    if r != "Servers backend iteration performed: 2 removed, 0 scheduled, 0 skipped.\n\n" {
        bad.push(format!("V3 first: want {:?}, got {:?}", "Servers backend iteration performed: 2 removed, 0 scheduled, 0 skipped.\n\n", r));
    }
    let st = cli(&sock, "show servers state be_unref");
    if st.lines().any(|l| l.contains(" u1 ") || l.contains(" u2 ")) {
        bad.push(format!("V3 show servers state: {:?}", st));
    }
    let r = cli(&sock, "purge all servers be_unref");
    if r != "Servers backend iteration performed: 0 removed, 0 scheduled, 0 skipped.\n\n" {
        bad.push(format!("V3 second: want {:?}, got {:?}", "Servers backend iteration performed: 0 removed, 0 scheduled, 0 skipped.\n\n", r));
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_backend_referenced_refused() {
    let (_p, _d, _fe, sock, _op, _usr, _r) = setup("v4");
    let mut bad = Vec::new();
    let r = cli(&sock, "purge backend be1");
    if r != "This proxy cannot be removed at runtime due to other configuration elements pointing to it.\n\n" {
        bad.push(format!("V4: want {:?}, got {:?}", "This proxy cannot be removed at runtime due to other configuration elements pointing to it.\n\n", r));
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_backend_before_unpublish_refused() {
    let (_p, _d, _fe, sock, _op, _usr, _r) = setup("v5");
    let mut bad = Vec::new();
    let r = cli(&sock, "purge backend be_unref");
    if r != "Backend must be unpublished prior to its deletion.\n\n" {
        bad.push(format!("V5: want {:?}, got {:?}", "Backend must be unpublished prior to its deletion.\n\n", r));
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_backend_with_unpurged_server_refused() {
    let (_p, _d, _fe, sock, _op, _usr, _r) = setup("v6");
    let mut bad = Vec::new();
    let r = cli(&sock, "unpublish backend be_unref");
    if r != "Backend unpublished.\n\n" {
        bad.push(format!("V6 unpublish: want {:?}, got {:?}", "Backend unpublished.\n\n", r));
    }
    let r = cli(&sock, "purge backend be_unref");
    if r != "At least one server not flagged for purge.\n\n" {
        bad.push(format!("V6: want {:?}, got {:?}", "At least one server not flagged for purge.\n\n", r));
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_backend_after_purge_all_servers() {
    let (_p, _d, _fe, sock, _op, _usr, _r) = setup("v7");
    let mut bad = Vec::new();
    let r = cli(&sock, "unpublish backend be_unref");
    if r != "Backend unpublished.\n\n" {
        bad.push(format!("V7 unpublish: want {:?}, got {:?}", "Backend unpublished.\n\n", r));
    }
    let r = cli(&sock, "purge all servers be_unref");
    if r != "Servers backend iteration performed: 2 removed, 0 scheduled, 0 skipped.\n\n" {
        bad.push(format!("V7 purge all: want {:?}, got {:?}", "Servers backend iteration performed: 2 removed, 0 scheduled, 0 skipped.\n\n", r));
    }
    let r = cli(&sock, "purge backend be_unref");
    if r != "Backend deleted.\n\n" {
        bad.push(format!("V7 purge backend: want {:?}, got {:?}", "Backend deleted.\n\n", r));
    }
    let st = cli(&sock, "show backend");
    if st.contains("be_unref") {
        bad.push(format!("V7 show backend lists be_unref: {:?}", st));
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_error_forms() {
    let (_p, _d, _fe, sock, _op, _usr, _r) = setup("v8");
    let mut bad = Vec::new();
    let cases: &[(&str, &str)] = &[
        ("purge server", "Require 'backend/server'.\n\n"),
        ("purge server nosuch/s1", "No such backend.\n\n"),
        ("purge server be1/nosuch", "No such server.\n\n"),
        ("purge all servers", "A backend name is expected.\n\n"),
        ("purge all servers nosuch", "No such backend.\n\n"),
        ("purge backend", "No such backend.\n\n"),
        ("purge backend nosuch", "No such backend.\n\n"),
    ];
    for (cmd, want) in cases {
        let r = cli(&sock, cmd);
        if r != *want {
            bad.push(format!("{cmd}: want {want:?}, got {r:?}"));
        }
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}

#[test]
fn purge_requires_admin() {
    let (_p, _d, _fe, sock, op_sock, usr_sock, _r) = setup("v9");
    let mut bad = Vec::new();
    for (s, name) in [(&op_sock, "operator"), (&usr_sock, "user")] {
        for cmd in ["purge server be1/s2", "purge all servers be_unref", "purge backend be_unref"] {
            let r = cli(s, cmd);
            if r != "Permission denied\n\n" {
                bad.push(format!("{name} {cmd}: want {:?}, got {:?}", "Permission denied\n\n", r));
            }
        }
    }
    if !bad.is_empty() {
        panic!("{}", bad.join("\n"));
    }
}
