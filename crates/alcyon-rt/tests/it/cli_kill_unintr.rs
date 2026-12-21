// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `kill unintr` and `wait -u` (3.6-dev1): an uninterruptible wait runs to its
//! deadline even if the client goes away, and `kill unintr` ends it with
//! `Killed.`. Every answer was measured on 3.6-dev1; `T281_ORACLE=<haproxy>`
//! runs this file against it.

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
"####;

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Rig {
    sock: String,
    _p: Proc,
}

fn start() -> Rig {
    let f1 = common::reserve_addr();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("cli-kill-unintr-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let cfg = CFG.replace("{sock}", &sock).replace("{f1}", &f1.to_string());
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

/// One command on the stats socket, as one connection: the binary closes after the answer.
fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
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

fn check(what: &str, got: &str, want: &str) {
    assert_eq!(got, want, "{what}");
}

#[test]
fn kill_unintr_kills_a_parked_wait() {
    let r = start();
    let mut parked = UnixStream::connect(&r.sock).expect("parked cli");
    parked.set_read_timeout(Some(Duration::from_secs(5)));
    parked.write_all(b"wait -u 10000\n").unwrap();
    // Let the wait park before killing it.
    std::thread::sleep(Duration::from_millis(300));
    check("kill answer", &cli(&r.sock, "kill unintr"), "Killed 1 job.\n\n");
    let mut out = String::new();
    let _ = parked.read_to_string(&mut out);
    check("killed wait answer", &out, "Killed.\n\n");
}

#[test]
fn kill_unintr_with_nothing_parked() {
    let r = start();
    check("kill with no jobs", &cli(&r.sock, "kill unintr"), "Killed 0 jobs.\n\n");
}

#[test]
fn kill_argument_validation() {
    let r = start();
    check("kill with no argument", &cli(&r.sock, "kill"), "Expects an argument.\n\n");
    check("kill with unknown target", &cli(&r.sock, "kill foo"), "Unsupported target value.\n\n");
    check("kill with extra argument", &cli(&r.sock, "kill unintr extra"), "Invalid extra argument.\n\n");
}

#[test]
fn wait_uninterruptible_survives_the_client_going_away() {
    let r = start();
    check("wait -u 300 + shutdown", &cli_shutdown(&r.sock, "wait -u 300", Duration::from_millis(150)), "Done.\n\n");
}
