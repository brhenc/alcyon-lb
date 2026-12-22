// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `echo` and `wait` commands on the stats socket. Every answer was measured on `HAProxy`
//! 3.6-dev1 over `stats socket <sock> level admin`; `T281_ORACLE=<haproxy>` runs this file
//! against it. `wait` yields to the scheduler and is woken by a deadline timer, so it must not
//! stall the CLI worker; when the client shuts its side the wait answers `Interrupted. (null)`.
//! 3.6 added `wait -u` (uninterruptible mode) to the usage text.

use crate::common;

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

const CFG: &str = r####"global
  thread-groups 1
  stats socket {sock} mode 600 level admin
defaults
  mode http
  timeout client 3s
  timeout server 3s
  timeout connect 1s

frontend f
  bind {f1}
  default_backend b

backend b
  stick-table type ip size 10
  server s 127.0.0.1:{od}
"####;

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// One command on the stats socket, as one connection: the binary closes after the answer.
fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// One command, timed from the send to the full answer (for `wait` durations).
fn cli_timed(sock: &str, cmd: &str) -> (String, Duration) {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(10)));
    let t0 = Instant::now();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let elapsed = t0.elapsed();
    (out, elapsed)
}

/// Send `cmd`, shut the client's write side after `pause`, then read the answer.
fn cli_shutdown(sock: &str, cmd: &str, pause: Duration) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    std::thread::sleep(pause);
    s.shutdown(Shutdown::Write).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

struct Rig {
    sock: String,
    _p: Proc,
}

fn start() -> Rig {
    let f1 = common::reserve_addr();
    let od = common::reserve_port();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("cli-echo-wait-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let cfg = CFG
        .replace("{sock}", &sock)
        .replace("{od}", &od.to_string())
        .replace("{f1}", &f1.to_string());
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let p = Proc(child, dir);
    assert!(common::wait_listening(f1), "no listener on f");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    Rig { sock, _p: p }
}

const USAGE: &str = "Usage: wait {-h|[-u] <duration>} [condition [args...]]\n  - '-h' displays this help\n  - '-u' activates uninterruptible mode\n  - <duration> is the maximum wait time, optionally suffixed by the unit among\n    'us', 'ms', 's', 'm', 'h', and 'd'. ; the default unit is milliseconds.\n  - <condition> indicates what to wait for, no longer than the specified\n    duration. Supported conditions are:\n    - <none> : by default, just sleep for the specified duration.\n    - srv-removable <px>/<sv> : wait for this server to become removable.\n    - srv-unknown <px>/<sv> : wait for this server name to be available.\n    - be-removable <px> : wait for this backend to become removable.\n    - be-unknown <px> : wait for this backend name to become available.\n\n";

macro_rules! check {
    ($what:expr, $got:expr, $want:expr) => {
        assert_eq!($got, $want, "{}", $what)
    };
}

#[test]
fn echo_one_word() {
    let r = start();
    check!("echo hi", cli(&r.sock, "echo hi"), "hi\n\n");
}

#[test]
fn echo_collapse_spaces() {
    let r = start();
    check!("echo hi   there  x", cli(&r.sock, "echo hi   there  x"), "hi there x\n\n");
}

#[test]
fn echo_empty() {
    let r = start();
    check!("echo", cli(&r.sock, "echo"), "\n\n");
}

#[test]
fn echo_two_commands() {
    let r = start();
    check!("echo a; echo b", cli(&r.sock, "echo a; echo b"), "a\n\nb\n\n");
}

#[test]
fn wait_missing_duration() {
    let r = start();
    check!("wait", cli(&r.sock, "wait"), "Expects a duration in milliseconds.\n\n");
}

#[test]
fn wait_invalid_duration() {
    let r = start();
    check!("wait abc", cli(&r.sock, "wait abc"), "Invalid duration.\n\n");
}

#[test]
fn wait_invalid_duration_zero() {
    let r = start();
    check!("wait 0", cli(&r.sock, "wait 0"), "Invalid duration.\n\n");
}

#[test]
fn wait_help() {
    let r = start();
    check!("wait -h", cli(&r.sock, "wait -h"), USAGE);
}

#[test]
fn wait_unknown_condition() {
    let r = start();
    check!("wait 300 foo", cli(&r.sock, "wait 300 foo"), USAGE);
}

#[test]
fn wait_duration() {
    let r = start();
    let (out, elapsed) = cli_timed(&r.sock, "wait 800");
    check!("wait 800 answer", out, "Done.\n\n");
    let secs = elapsed.as_secs_f64();
    assert!(secs >= 0.6 && secs <= 1.6, "wait 800 took {secs:.3}s, expected ~0.8s");
}

#[test]
fn wait_duration_ms() {
    let r = start();
    check!("wait 500ms", cli(&r.sock, "wait 500ms"), "Done.\n\n");
}

#[test]
fn wait_uninterruptible_flag() {
    let r = start();
    let (out, elapsed) = cli_timed(&r.sock, "wait -u 200");
    check!("wait -u 200 answer", out, "Done.\n\n");
    let secs = elapsed.as_secs_f64();
    assert!(secs >= 0.1 && secs <= 1.6, "wait -u 200 took {secs:.3}s, expected ~0.2s");
}

#[test]
fn wait_interrupted() {
    let r = start();
    check!("wait 800 + shutdown", cli_shutdown(&r.sock, "wait 800", Duration::from_millis(150)), "Interrupted. (null)\n\n");
}

#[test]
fn wait_srv_removable() {
    let r = start();
    check!("not in maintenance", cli(&r.sock, "wait 300 srv-removable b/s"), "Failed. Only servers in maintenance mode can be deleted.\n\n");
}

#[test]
fn wait_srv_removable_disabled() {
    let r = start();
    cli(&r.sock, "disable server b/s");
    check!("disabled", cli(&r.sock, "wait 300 srv-removable b/s"), "Done.\n\n");
}

#[test]
fn wait_srv_removable_unknown() {
    let r = start();
    check!("no such server", cli(&r.sock, "wait 300 srv-removable b/nosuch"), "Failed. No such server.\n\n");
}

#[test]
fn wait_srv_removable_missing_name() {
    let r = start();
    check!("missing name", cli(&r.sock, "wait 300 srv-removable"), "Missing server name (<backend>/<server>).\n\n");
}

#[test]
fn wait_srv_unknown() {
    let r = start();
    check!("unknown server", cli(&r.sock, "wait 300 srv-unknown b/zz"), "Done.\n\n");
}

#[test]
fn wait_srv_unknown_not_scheduled() {
    let r = start();
    check!("not scheduled", cli(&r.sock, "wait 300 srv-unknown b/s"), "Failed. Server not scheduled for purge.\n\n");
}

#[test]
fn wait_be_removable() {
    let r = start();
    check!("stick-table", cli(&r.sock, "wait 300 be-removable b"), "Failed. Cannot remove a backend with stick-table.\n\n");
}

#[test]
fn wait_be_unknown() {
    let r = start();
    check!("unknown backend", cli(&r.sock, "wait 300 be-unknown zz"), "Done.\n\n");
}

#[test]
fn wait_be_unknown_not_scheduled() {
    let r = start();
    check!("not scheduled", cli(&r.sock, "wait 300 be-unknown b"), "Failed. Backend not scheduled for purge.\n\n");
}

#[test]
fn wait_condition_slot_help() {
    let r = start();
    check!("condition slot -h", cli(&r.sock, "wait 300 -h"), USAGE);
}

#[test]
fn wait_srv_removable_requires_slash() {
    let r = start();
    check!("require backend/server", cli(&r.sock, "wait 300 srv-removable b"), "Require 'backend/server'.\n\n");
}

#[test]
fn wait_be_removable_missing_name() {
    let r = start();
    check!("missing backend name", cli(&r.sock, "wait 300 be-removable"), "Missing backend name.\n\n");
}

#[test]
fn wait_srv_unknown_no_backend() {
    let r = start();
    check!("no such backend", cli(&r.sock, "wait 300 srv-unknown nosuch/s"), "Done.\n\n");
}

#[test]
fn wait_be_unknown_frontend() {
    let r = start();
    check!("frontend name", cli(&r.sock, "wait 300 be-unknown f"), "Failed. Name already used by a frontend/listen instance.\n\n");
}

#[test]
fn wait_srv_removable_no_backend() {
    let r = start();
    check!("no such backend", cli(&r.sock, "wait 300 srv-removable nosuch/s"), "Failed. No such backend.\n\n");
}

#[test]
fn wait_be_removable_no_backend() {
    let r = start();
    check!("no such backend", cli(&r.sock, "wait 300 be-removable nosuch"), "Failed. No such backend.\n\n");
}

/// A running binary whose server `s` holds one stream for `hold`, then closes it without an
/// answer (the stream ends with a 502). `s` is in maintenance when this returns.
struct Held {
    sock: String,
    server: Option<std::thread::JoinHandle<()>>,
    _client: std::net::TcpStream,
    _p: Proc,
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(t) = self.server.take() {
            let _ = t.join();
        }
    }
}

fn start_held(hold: Duration) -> Held {
    let be = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let od = be.local_addr().unwrap().port();
    let f1 = common::reserve_addr();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("cli-wait-held-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let cfg = CFG.replace("{sock}", &sock).replace("{od}", &od.to_string()).replace("{f1}", &f1.to_string());
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let p = Proc(child, dir);
    assert!(common::wait_listening(f1), "no listener on f");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (conn, _) = be.accept().unwrap();
        tx.send(()).unwrap();
        std::thread::sleep(hold);
        drop(conn);
    });
    let mut client = std::net::TcpStream::connect(f1).unwrap();
    client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").unwrap();
    rx.recv_timeout(Duration::from_secs(5)).expect("the server got no connection");
    cli(&sock, "disable server b/s");
    Held { sock, server: Some(server), _client: client, _p: p }
}

/// A server in maintenance that still serves a stream is not removable yet: the wait goes on
/// (`srv_check_for_deletion` returns 0, "may change over time"), and when the deadline passes
/// first the answer names why.
#[test]
fn wait_srv_removable_in_use_expires() {
    let h = start_held(Duration::from_millis(1500));
    check!(
        "in use until the deadline",
        cli(&h.sock, "wait 300 srv-removable b/s"),
        "Wait delay expired. Server still has connections attached to it, cannot remove it.\n\n"
    );
}

/// A `wait` whose condition becomes true before the deadline ends then, not at the deadline:
/// `cli_io_handler_wait` re-checks on a backoff (`elapsed / 2 + 1` ms, at most a tenth of the
/// duration), so a server that becomes removable 0.6 s into a 3 s wait answers well before 3 s.
#[test]
fn wait_srv_removable_rechecks_before_the_deadline() {
    let h = start_held(Duration::from_millis(600));
    let (out, elapsed) = cli_timed(&h.sock, "wait 3000 srv-removable b/s");
    check!("removable once the stream ended", out, "Done.\n\n");
    let secs = elapsed.as_secs_f64();
    assert!(secs >= 0.3, "the wait answered after {secs:.3}s: it did not wait for the stream on the server");
    assert!(secs < 1.5, "the wait answered after {secs:.3}s: it was not re-checked before its 3 s deadline");
}
