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

/// One frontend on `default_backend b`, whose only server is `server`. `mode` is `tcp` or
/// `http` (with `option tcplog`/`option httplog`); with `retries`, the backend's `retries`
/// option is set, otherwise the default (0) is kept.
fn start_with(server: &str, mode: &str, retries: Option<u32>) -> Proxy {
    let dir = tempfile::tempdir().expect("tempdir");
    let front = common::reserve_addr();
    let sock = dir.path().join("stats.sock");
    let option = if mode == "http" { "httplog" } else { "tcplog" };
    let retries_opt = retries.map(|n| format!("\n  retries {n}")).unwrap_or_default();
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {sock}\n  log stdout format raw local0\n\
         defaults\n  mode {mode}\n  log global\n  option {option}\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f\n  bind {front}\n  default_backend b\n\
         backend b\n  server s {server}{retries_opt}\n",
        sock = sock.display(),
        mode = mode,
        option = option,
        server = server,
        retries_opt = retries_opt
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

/// `start_with` for `mode tcp` and the default `retries` (0).
fn start(server: &str) -> Proxy {
    start_with(server, "tcp", None)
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

/// The client connects, sends an `HTTP` request when `mode` is `http`, and reads until the
/// server closes it (the backend failed, so the server closes the client).
fn drive_client(front: SocketAddr, mode: &str) {
    let mut c = TcpStream::connect(front).expect("connect");
    if mode == "http" {
        c.write_all(b"GET / HTTP/1.0\r\n\r\n").expect("write request");
    }
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 16];
    loop {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => panic!("client read error: {e}"),
        }
    }
}

/// Stop the proxy and return the last ` f b/` traffic log line (the client this test sent;
/// the earlier ones are `wait_listening`'s).
fn last_traffic_log_line(mut p: Proxy) -> String {
    let mut out = p.proc.stdout.take().expect("stdout");
    common::stop(&mut p.proc);
    let mut log = String::new();
    let _ = out.read_to_string(&mut log);
    let lines: Vec<&str> = log.lines().filter(|l| l.contains(" f b/")).collect();
    assert!(!lines.is_empty(), "no traffic log line:\n{log}");
    lines[lines.len() - 1].to_string()
}

/// The timer fields of a traffic log line: the `/`-separated field right after `b/<server>`
/// (`Tw/Tc/Tt` in `mode tcp`; `TR/Tw/Tc/Tr/Ta` in `mode http`).
fn timer_fields(line: &str) -> Vec<i64> {
    let mut after_b = false;
    for tok in line.split_whitespace() {
        if after_b {
            return tok.split('/').filter_map(|s| s.parse().ok()).collect();
        }
        if tok.starts_with("b/") {
            after_b = true;
        }
    }
    panic!("no `b/<server>` field in:\n{line}");
}

/// The connect failed at once (`255.255.255.255:9`): the oracle logs `Tw` non-negative, `Tc`
/// and `Tt` as `1/-1/0`, the state `SC` (measured 2026-12-23). Alcyon logged `Tw` as `-1`.
#[test]
fn an_immediate_connect_failure_logs_the_queue_time() {
    let p = start_with("255.255.255.255:9", "tcp", None);
    drive_client(p.front, "tcp");
    let last = last_traffic_log_line(p);
    let [tw, tc, tt] = timer_fields(&last).as_slice().try_into().expect("3 timer fields");
    assert!(last.contains(" SC "), "expected state `SC` in:\n{last}");
    assert!(tw >= 0, "Tw should be non-negative, got {tw} in:\n{last}");
    assert_eq!(tc, -1, "Tc should be -1 in:\n{last}");
    assert!(tt >= 0, "Tt should be non-negative, got {tt} in:\n{last}");
}

/// The same, with `retries 2`: the retries are immediate, so the oracle still logs `Tw`
/// non-negative (it is set at the first attempt) and `Tc`/`Tt` as `-1`/`0`.
#[test]
fn an_immediate_connect_failure_retries_logs_the_queue_time() {
    let p = start_with("255.255.255.255:9", "tcp", Some(2));
    drive_client(p.front, "tcp");
    let last = last_traffic_log_line(p);
    let [tw, tc, tt] = timer_fields(&last).as_slice().try_into().expect("3 timer fields");
    assert!(last.contains(" SC "), "expected state `SC` in:\n{last}");
    assert!(tw >= 0, "Tw should be non-negative, got {tw} in:\n{last}");
    assert_eq!(tc, -1, "Tc should be -1 in:\n{last}");
    assert!(tt >= 0, "Tt should be non-negative, got {tt} in:\n{last}");
}

/// The server-down case is the control: it already matches the oracle (`Tw` is `-1`, because
/// the connect was never attempted). This test keeps it matching.
#[test]
fn a_server_down_still_logs_no_queue_time() {
    let dead = common::reserve_port();
    let mut p = start_with(&format!("127.0.0.1:{dead} check inter 100ms rise 1 fall 1"), "tcp", None);
    wait_down(&p.sock);
    drive_client(p.front, "tcp");
    let last = last_traffic_log_line(p);
    assert!(last.contains(" b/<NOSRV> "), "expected `b/<NOSRV>` in:\n{last}");
    let [tw, tc, tt] = timer_fields(&last).as_slice().try_into().expect("3 timer fields");
    assert!(tw == -1, "Tw should be -1 (no attempt), got {tw} in:\n{last}");
    assert_eq!(tc, -1, "Tc should be -1 in:\n{last}");
    assert!(tt >= 0, "Tt should be non-negative, got {tt} in:\n{last}");
}

/// In `mode http` with `option httplog`, the connect that failed at once is logged `Tw`
/// non-negative and `Tc` as `-1` (oracle `0/0/-1/-1/0`, state `SC--`), measured 2026-12-23.
#[test]
fn an_immediate_connect_failure_in_http_logs_the_queue_time() {
    let p = start_with("255.255.255.255:9", "http", None);
    drive_client(p.front, "http");
    let last = last_traffic_log_line(p);
    let [tr, tw, tc, tr2, ta] = timer_fields(&last).as_slice().try_into().expect("5 timer fields");
    assert!(last.contains("SC--"), "expected state `SC--` in:\n{last}");
    assert!(tr == 0, "TR should be 0, got {tr} in:\n{last}");
    assert!(tw >= 0, "Tw should be non-negative, got {tw} in:\n{last}");
    assert_eq!(tc, -1, "Tc should be -1 in:\n{last}");
    assert_eq!(tr2, -1, "Tr should be -1 in:\n{last}");
    assert!(ta >= 0, "Ta should be non-negative, got {ta} in:\n{last}");
}
