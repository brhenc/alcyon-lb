// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Global `fd-hard-limit` and `ulimit-n` (T281).
//!
//! `fd-hard-limit <n>` caps the descriptors the process plans for when computing `maxsock`
//! and the automatic `maxconn` (only when no `maxconn` is given); `ulimit-n <n>` sets the
//! soft `RLIMIT_NOFILE` to `<n>` at start, which `show info` `Ulimit-n` reports, and the
//! start fails when the hard limit is lower. Measured on the oracle (`3.5-dev11`), the process
//! started through `prlimit --nofile=<soft>:<hard>`; the columns below are the soft limit in
//! `/proc/<pid>/limits` and the `show info` values.
//!
//! | # | soft:hard | global | soft | Ulimit-n | Maxsock | Maxconn |
//! |---|-----------|--------|------|----------|---------|---------|
//! | F1 | 65536:65536 | (none) | 65536 | 65535 | 65535 | 32755 |
//! | F2 | 1024:65536 | (none) | 65535 | 65535 | 65535 | 32755 |
//! | F3 | 65536:65536 | `fd-hard-limit 2048` | 65536 | 2047 | 2047 | 1011 |
//! | F4 | 65536:65536 | `fd-hard-limit 512` | 65536 | 511 | 511 | 243 |
//! | F5 | 1024:65536 | `fd-hard-limit 2048` | 2047 | 2047 | 2047 | 1011 |
//! | F6 | 1024:65536 | `ulimit-n 4096`, `maxconn 100` | 4096 | 4096 | 225 | 100 |
//! | F7 | 65536:65536 | `ulimit-n 4096`, `maxconn 100` | 65536 | 4096 | 225 | 100 |
//! | F8 | 65536:65536 | `ulimit-n 100000` | exit 1 |
//!
//! F8: the alert, up to and including `hard limit is 65536.`, is `Cannot raise FD limit to
//! 100000, current limit is 65536 and hard limit is 65536.`.

use crate::common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The binary to run: `T281_ORACLE` (the HAProxy oracle) or `ALCYON_BIN` (any other binary,
/// e.g. the base) override the one built for this crate.
fn binary() -> String {
    std::env::var("T281_ORACLE")
        .or_else(|_| std::env::var("ALCYON_BIN"))
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    sock: PathBuf,
    dir: PathBuf,
    fe: SocketAddr,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn cfg(soft: u64, hard: u64, global: &str, fe: SocketAddr, dir: &PathBuf) -> PathBuf {
    let sock = dir.join("s.sock");
    let cfg = format!(
        "global\n  thread-groups 1\n  nbthread 1\n  stats socket {} level admin\n{}\n\
         defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n\
         frontend f\n  bind {}\n",
        sock.display(),
        global,
        fe
    );
    let path = dir.join("cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    path
}

/// Start the binary under `prlimit --nofile=<soft>:<hard>` with the extra `global` lines;
/// wait until it listens and the stats socket exists.
fn start(soft: u64, hard: u64, global: &str) -> Proxy {
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("alcyon_fd_{}_{}", std::process::id(), fe.port()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    cfg(soft, hard, global, fe, &dir);
    let child = Command::new("prlimit")
        .arg(format!("--nofile={soft}:{hard}"))
        .arg(binary())
        .arg("-f")
        .arg(dir.join("cfg"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn prlimit");
    let mut p = Proxy { child, sock: dir.join("s.sock"), dir, fe };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !p.sock.exists() {
        if let Some(status) = p.child.try_wait().expect("try_wait") {
            panic!("process exited before the stats socket (status {:?})", status);
        }
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_listening(p.fe), "did not listen on {}", p.fe);
    p
}

/// Start the binary under `prlimit` for a row expected to refuse to start; returns the exit
/// code and the captured stderr.
fn start_refused(soft: u64, hard: u64, global: &str) -> (Option<i32>, String) {
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("alcyon_fd_{}_{}", std::process::id(), fe.port()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    cfg(soft, hard, global, fe, &dir);
    let mut child = Command::new("prlimit")
        .arg(format!("--nofile={soft}:{hard}"))
        .arg(binary())
        .arg("-f")
        .arg(dir.join("cfg"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn prlimit");
    let mut stderr = child.stderr.take().expect("stderr");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait") {
            break st;
        }
        assert!(Instant::now() < deadline, "the process did not exit");
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut err = String::new();
    let _ = stderr.read_to_string(&mut err);
    (status.code(), err)
}

/// The soft limit on open files of `pid`, from `/proc/<pid>/limits`.
fn soft_nofile(pid: u32) -> u64 {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).expect("limits");
    let line = limits.lines().find(|l| l.starts_with("Max open files")).expect("nofile line");
    line.split_whitespace().nth(3).expect("soft").parse().expect("number")
}

/// `show info` as a map of `key` -> value.
fn info(sock: &Path) -> HashMap<String, String> {
    let mut s = UnixStream::connect(sock).expect("connect stats socket");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    s.write_all(b"show info\nquit\n").expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.lines()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Assert the soft limit and the three `show info` values of `p` match.
fn assert_info(p: &Proxy, soft: u64, ulimit_n: &str, maxsock: &str, maxconn: &str) {
    assert_eq!(soft_nofile(p.child.id()), soft, "soft limit on open files");
    let i = info(&p.sock);
    assert_eq!(i.get("Ulimit-n").map(String::as_str), Some(ulimit_n), "Ulimit-n");
    assert_eq!(i.get("Maxsock").map(String::as_str), Some(maxsock), "Maxsock");
    assert_eq!(i.get("Maxconn").map(String::as_str), Some(maxconn), "Maxconn");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f1_no_keywords() {
    let p = start(65536, 65536, "");
    assert_info(&p, 65536, "65535", "65535", "32755");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f2_no_keywords_low_soft() {
    let p = start(1024, 65536, "");
    assert_info(&p, 65535, "65535", "65535", "32755");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f3_fd_hard_limit() {
    let p = start(65536, 65536, "  fd-hard-limit 2048\n");
    assert_info(&p, 65536, "2047", "2047", "1011");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f4_fd_hard_limit_small() {
    let p = start(65536, 65536, "  fd-hard-limit 512\n");
    assert_info(&p, 65536, "511", "511", "243");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f5_fd_hard_limit_low_soft() {
    let p = start(1024, 65536, "  fd-hard-limit 2048\n");
    assert_info(&p, 2047, "2047", "2047", "1011");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f6_ulimit_n_low_soft() {
    let p = start(1024, 65536, "  ulimit-n 4096\n  maxconn 100\n");
    assert_info(&p, 4096, "4096", "225", "100");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f7_ulimit_n_high_soft() {
    let p = start(65536, 65536, "  ulimit-n 4096\n  maxconn 100\n");
    assert_info(&p, 65536, "4096", "225", "100");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f8_ulimit_n_above_hard_refused() {
    let (code, err) = start_refused(65536, 65536, "  ulimit-n 100000\n");
    assert_eq!(code, Some(1), "exit code");
    assert!(
        err.contains("Cannot raise FD limit to 100000, current limit is 65536 and hard limit is 65536."),
        "expected the alert, got:\n{err}"
    );
}

// `fd-hard-limit 0` and `ulimit-n 0` are not set (`if (global.fd_hard_limit)` /
// `if (!global.rlimit_nofile)`), so they behave like the keyword being absent: `fd-hard-limit 0`
// is F1 (no cap) and `ulimit-n 0` is F2 (soft raised to `maxsock`).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f9_fd_hard_limit_zero_is_not_a_cap() {
    let p = start(65536, 65536, "  fd-hard-limit 0\n");
    assert_info(&p, 65536, "65535", "65535", "32755");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn f10_ulimit_n_zero_is_not_set() {
    let p = start(1024, 65536, "  ulimit-n 0\n");
    assert_info(&p, 65535, "65535", "65535", "32755");
}
