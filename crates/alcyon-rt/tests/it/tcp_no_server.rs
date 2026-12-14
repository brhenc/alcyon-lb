// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A `mode tcp` connection whose backend has no server to take it. The server is either
//! unreachable (the connect fails at once) or marked DOWN by its check. `HAProxy` closes the
//! client at once, and its soft stop then exits at once. Measured on the reference binary
//! 2026-12-14 with `nbthread 1`: the client read EOF after 0.000 s, and `SIGUSR1` exited in
//! 0.021 s. Both held for a client that closed first and for one that waits.
//!
//! Alcyon connected to the server after the client's first read. A connect that failed in
//! that step left the session with its server side in error, its client side half-closed and
//! nothing polled or timed. Nothing ran it again: the client waited for `timeout client`, a
//! client that had closed first stayed in `show sess` for good, and the soft stop waited for
//! it until it was killed. This was the T660 "still running 5 s after SIGUSR1" seen in
//! `check_rules` and `tcp_check_expect_lf`: their `wait_listening` probe is such a client
//! once the check has marked the server DOWN.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("ALCYON_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    proc: common::Alcyon,
    front: SocketAddr,
    sock: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

/// One frontend on `default_backend b`, whose only server is `server`.
fn start(server: &str) -> Proxy {
    let dir = tempfile::tempdir().expect("tempdir");
    let front = common::reserve_addr();
    let sock = dir.path().join("stats.sock");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {sock}\n  log stdout format raw local0\n\
         defaults\n  mode tcp\n  log global\n  option tcplog\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f\n  bind {front}\n  default_backend b\n\
         backend b\n  server s {server}\n",
        sock = sock.display()
    );
    let cfg_path = dir.path().join("alcyon.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let child = common::alcyon_command(bin())
        .args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let proc = common::Alcyon(child);
    assert!(common::wait_listening(front), "alcyon did not listen on {front}");
    Proxy { proc, front, sock, _dir: dir }
}

fn cli(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("stats socket");
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Waits for the check to mark `b/s` DOWN, for up to five seconds.
fn wait_down(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if cli(sock, "show stat").lines().any(|l| l.starts_with("b,s,") && l.contains(",DOWN,")) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("b/s was not marked DOWN:\n{}", cli(sock, "show stat"));
}

/// The client is closed well before `timeout client` (30 s): it reads EOF.
fn closed_at_once(front: SocketAddr) {
    let mut c = TcpStream::connect(front).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 16];
    match c.read(&mut buf) {
        Ok(0) => {}
        other => panic!("the client was not closed within 2 s: {other:?}"),
    }
}

/// A client that closes at once is gone, and the soft stop exits well before `common::stop`
/// gives up at 5 s.
fn closing_client_does_not_hold_the_soft_stop(mut p: Proxy) {
    drop(TcpStream::connect(p.front).expect("connect"));
    // Let alcyon take the connection and fail its connect before the stop.
    std::thread::sleep(Duration::from_millis(200));
    // The stats socket closes with the listeners at the stop: what is left, before it.
    let sess = cli(&p.sock, "show sess");
    let pid = rustix::process::Pid::from_raw(i32::try_from(p.proc.id()).unwrap()).unwrap();
    let t = Instant::now();
    rustix::process::kill_process(pid, rustix::process::Signal::Usr1).unwrap();
    while t.elapsed() < Duration::from_secs(2) {
        if matches!(p.proc.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = p.proc.kill();
    let _ = p.proc.wait();
    panic!("alcyon was still running 2 s after SIGUSR1; show sess before it:\n{sess}");
}

#[test]
fn an_unreachable_server_closes_the_client_at_once() {
    let p = start("255.255.255.255:9");
    closed_at_once(p.front);
}

#[test]
fn an_unreachable_server_does_not_hold_the_soft_stop() {
    closing_client_does_not_hold_the_soft_stop(start("255.255.255.255:9"));
}

#[test]
fn a_server_down_closes_the_client_at_once() {
    let dead = common::reserve_port();
    let p = start(&format!("127.0.0.1:{dead} check inter 100ms rise 1 fall 1"));
    wait_down(&p.sock);
    closed_at_once(p.front);
}

#[test]
fn a_server_down_does_not_hold_the_soft_stop() {
    let dead = common::reserve_port();
    let p = start(&format!("127.0.0.1:{dead} check inter 100ms rise 1 fall 1"));
    wait_down(&p.sock);
    closing_client_does_not_hold_the_soft_stop(p);
}

/// The client that closed before its connect failed is logged as the connect's failure, `SC`,
/// as `HAProxy` logs it (measured 2026-12-14; Alcyon logged it `--`, a complete session).
#[test]
fn a_server_down_logs_the_closed_client_as_a_failed_connect() {
    let dead = common::reserve_port();
    let mut p = start(&format!("127.0.0.1:{dead} check inter 100ms rise 1 fall 1"));
    wait_down(&p.sock);
    drop(TcpStream::connect(p.front).expect("connect"));
    std::thread::sleep(Duration::from_millis(200));
    let mut out = p.proc.stdout.take().expect("stdout");
    common::stop(&mut p.proc);
    let mut log = String::new();
    let _ = out.read_to_string(&mut log);
    let lines: Vec<&str> = log.lines().filter(|l| l.contains(" f b/")).collect();
    assert!(!lines.is_empty(), "no traffic log line:\n{log}");
    // The last one is the client above; the earlier ones are `wait_listening`'s.
    let last = lines[lines.len() - 1];
    assert!(last.contains(" b/<NOSRV> ") && last.contains(" SC "), "expected `b/<NOSRV>` and `SC` in:\n{last}");
}
