// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `debug dev log [msg] ...`: the message goes to the GLOBAL log targets (`src/debug.c`
//! `debug_parse_cli_log`, `src/log.c` `send_log(NULL, LOG_INFO, ...)`), not to a proxy's.
//!
//! Measured on `HAProxy` 3.5-dev11 (2026-12-12). The configuration for every row is:
//!
//! ```text
//! global
//!     log stdout format raw local0 debug
//!     stats socket <dir>/admin.sock level admin
//!     stats socket <dir>/operator.sock level operator
//!     stats socket <dir>/user.sock level user
//! ```
//!
//! with the `log` line replaced per row (T1/T2/T3/T4). The command is sent on one line,
//! chained after `expert-mode on;` (HAProxy splits on `;`). `T281_ORACLE` runs the same
//! expectations against the reference binary.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Daemon {
    child: Child,
    admin_sock: PathBuf,
    operator_sock: PathBuf,
    user_sock: PathBuf,
    stdout: Arc<Mutex<String>>,
    stderr: Arc<Mutex<String>>,
    dir: PathBuf,
}

impl Daemon {
    fn stderr(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

static TMP_GEN: AtomicUsize = AtomicUsize::new(0);

fn start_with(global_line: &str) -> Daemon {
    let tmp = std::env::temp_dir().join(format!(
        "alcyon-devlog-{}-{}",
        std::process::id(),
        TMP_GEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let admin_sock = tmp.join("admin.sock");
    let operator_sock = tmp.join("operator.sock");
    let user_sock = tmp.join("user.sock");
    let conf = format!(
        "global\n{}    stats socket {} level admin\n    stats socket {} level operator\n    stats socket {} level user\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{}\n",
        if global_line.is_empty() { String::new() } else { format!("    {global_line}\n") },
        admin_sock.display(),
        operator_sock.display(),
        user_sock.display(),
        common::reserve_port(),
    );
    let cfg = tmp.join("cfg");
    std::fs::write(&cfg, &conf).unwrap();
    let mut child = common::alcyon_command(bin())
        .args(["-f", &cfg.to_string_lossy()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = Arc::new(Mutex::new(String::new()));
    let mut pipe = child.stdout.take().unwrap();
    let sink = Arc::clone(&stdout);
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 { break; }
            sink.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    let stderr = Arc::new(Mutex::new(String::new()));
    let mut pipe = child.stderr.take().unwrap();
    let sink = Arc::clone(&stderr);
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 { break; }
            sink.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    let end = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(&admin_sock).is_err() {
        assert!(Instant::now() < end, "the admin stats socket never came up; stderr: {}", stderr.lock().unwrap());
        std::thread::sleep(Duration::from_millis(10));
        if let Ok(Some(_)) = child.try_wait() {
            panic!("proxy exited before the stats socket appeared; stderr: {}", stderr.lock().unwrap());
        }
    }
    assert!(common::wait_config(&conf), "the proxy never listened on all of its sockets");
    Daemon { child, admin_sock, operator_sock, user_sock, stdout, stderr, dir: tmp }
}

fn start() -> Daemon {
    start_with("log stdout format raw local0 debug")
}

/// One non-interactive CLI command on a fresh connection, whole answer.
fn cli(d: &Daemon, sock: &Path, cmd: &str) -> String {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.write_all(cmd.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    String::from_utf8(out).unwrap_or_else(|e| panic!("cli answer is ascii: {e}; stderr: {}", d.stderr()))
}

/// Waits up to 2 s for `stdout` to contain `want`.
fn wait_stdout(d: &Daemon, want: &str) -> String {
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        let cur = d.stdout.lock().unwrap().clone();
        if cur.contains(want) {
            return cur;
        }
        if Instant::now() > end {
            return cur;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_stdout_empty(d: &Daemon) -> String {
    let end = Instant::now() + Duration::from_millis(500);
    loop {
        let cur = d.stdout.lock().unwrap().clone();
        if cur.is_empty() {
            return cur;
        }
        if Instant::now() > end {
            return cur;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a1_admin_without_expert_mode_is_refused() {
    let d = start();
    assert_eq!(cli(&d, &d.admin_sock, "debug dev log hello world"),
        "This command is restricted to expert mode only.\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn a2_admin_expert_mode_sends_the_message() {
    let d = start();
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log hello world"), "\n\n");
    assert!(wait_stdout(&d, "hello world").contains("hello world"), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn a3_expert_mode_on_alone_answers_newline() {
    let d = start();
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on"), "\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn a4_operator_without_expert_mode_is_refused() {
    let d = start();
    assert_eq!(cli(&d, &d.operator_sock, "debug dev log hello world"),
        "This command is restricted to expert mode only.\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn a5_operator_expert_mode_is_refused_then_expert_refusal() {
    let d = start();
    assert_eq!(cli(&d, &d.operator_sock, "expert-mode on; debug dev log hello world"),
        "Permission denied\n\nThis command is restricted to expert mode only.\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn a6_operator_expert_mode_alone_is_refused() {
    let d = start();
    assert_eq!(cli(&d, &d.operator_sock, "expert-mode on"), "Permission denied\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn a7_user_without_expert_mode_is_refused() {
    let d = start();
    assert_eq!(cli(&d, &d.user_sock, "debug dev log hello world"),
        "This command is restricted to expert mode only.\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn a8_user_expert_mode_is_refused_then_expert_refusal() {
    let d = start();
    assert_eq!(cli(&d, &d.user_sock, "expert-mode on; debug dev log hello world"),
        "Permission denied\n\nThis command is restricted to expert mode only.\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn a9_user_expert_mode_alone_is_refused() {
    let d = start();
    assert_eq!(cli(&d, &d.user_sock, "expert-mode on"), "Permission denied\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn m1_no_words_sends_an_empty_line() {
    let d = start();
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log"), "\n\n");
    assert!(wait_stdout(&d, "").contains(""), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn m2_words_joined_by_one_space() {
    let d = start();
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log a   b\tc"), "\n\n");
    assert!(wait_stdout(&d, "a b c").contains("a b c"), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn m3_double_quotes_stay() {
    let d = start();
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log \"x  y\" z"), "\n\n");
    assert!(wait_stdout(&d, "\"x y\" z").contains("\"x y\" z"), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn m4_backslash_is_removed() {
    let d = start();
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log 'single quoted' back\\slash"), "\n\n");
    assert!(wait_stdout(&d, "'single quoted' backslash").contains("'single quoted' backslash"), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn m5_ten_words_one_space_apart() {
    let d = start();
    let words = "one two three four five six seven eight nine ten";
    assert_eq!(cli(&d, &d.admin_sock, &format!("expert-mode on; debug dev log {words}")), "\n\n");
    assert!(wait_stdout(&d, words).contains(words), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn m6_one_word_of_1000_a() {
    let d = start();
    let word = "A".repeat(1000);
    assert_eq!(cli(&d, &d.admin_sock, &format!("expert-mode on; debug dev log {word}")), "\n\n");
    assert!(wait_stdout(&d, &word).contains(&word), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn m7_one_word_of_1500_a_is_cut_to_1023() {
    let d = start();
    let word = "A".repeat(1500);
    assert_eq!(cli(&d, &d.admin_sock, &format!("expert-mode on; debug dev log {word}")), "\n\n");
    let want = "A".repeat(1023);
    let out = wait_stdout(&d, &want);
    assert!(out.contains(&want), "stdout: {:?}; stderr: {}", out, d.stderr());
    assert!(!out.contains(&"A".repeat(1024)), "stdout: {:?}; stderr: {}", out, d.stderr());
}

#[test]
fn m8_a_then_b_is_cut_at_1023() {
    let d = start();
    let word = format!("{}{}", "A".repeat(1000), "B".repeat(200));
    assert_eq!(cli(&d, &d.admin_sock, &format!("expert-mode on; debug dev log {word}")), "\n\n");
    let want = format!("{}{}", "A".repeat(1000), "B".repeat(23));
    let out = wait_stdout(&d, &want);
    assert!(out.contains(&want), "stdout: {:?}; stderr: {}", out, d.stderr());
    assert!(!out.contains(&"B".repeat(24)), "stdout: {:?}; stderr: {}", out, d.stderr());
}

#[test]
fn t1_info_is_filtered_by_notice() {
    let d = start_with("log stdout format raw local0 notice");
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log lvl-test"), "\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn t2_info_passes_info() {
    let d = start_with("log stdout format raw local0 info");
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log lvl-test"), "\n\n");
    assert!(wait_stdout(&d, "lvl-test").contains("lvl-test"), "stdout: {:?}; stderr: {}", d.stdout.lock().unwrap(), d.stderr());
}

#[test]
fn t3_no_log_line_is_silent() {
    let d = start_with("");
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log lvl-test"), "\n\n");
    assert_eq!(wait_stdout_empty(&d), "");
}

#[test]
fn t4_udp_syslog_datagram_carries_the_message() {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let d = start_with(&format!("log 127.0.0.1:{port} local0 debug"));
    assert_eq!(cli(&d, &d.admin_sock, "expert-mode on; debug dev log hello world"), "\n\n");
    let mut buf = [0u8; 4096];
    let n = udp.recv(&mut buf).unwrap_or_else(|e| panic!("datagram: {e}; stderr: {}", d.stderr()));
    let line = String::from_utf8_lossy(&buf[..n]);
    // `<134><Mon DD HH:MM:SS> haproxy[<pid>]: hello world`
    assert!(line.starts_with("<134>"), "datagram: {line:?}; stderr: {}", d.stderr());
    let rest = &line["<134>".len()..];
    let (time, tail) = rest.split_once(" haproxy[").unwrap_or_else(|| panic!("datagram: {line:?}; stderr: {}", d.stderr()));
    assert!(time.len() == 15, "time: {time:?}"); // `Dec 14 05:50:44`
    let (pid, tail) = tail.split_once("]: hello world\n").unwrap_or_else(|| panic!("datagram: {line:?}; stderr: {}", d.stderr()));
    assert!(!pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()), "pid: {pid:?}; stderr: {}", d.stderr());
}
