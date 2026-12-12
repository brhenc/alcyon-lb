// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-check set-var`, `set-var-fmt` and `unset-var` on `check.<name>`: the actions are
//! evaluated at check time and `tcp-check send-lf` / `expect` read the variables they set.
//! Measured on `HAProxy` 3.5-dev11 (2026-12-06):
//!
//! ```text
//! V1  tcp-check set-var(check.a) str(alpha)
//!     tcp-check set-var-fmt(check.b) "v=%[var(check.a)]"
//!     tcp-check set-var(check.c) str(gone)
//!     tcp-check unset-var(check.c)
//!     tcp-check connect
//!     tcp-check send-lf "%[var(check.b)]|%[var(check.c)]\r\n"
//!     tcp-check expect string PONG
//!     -> the proxy sends `v=alpha|\r\n` to the check server
//! L1  set-var / set-var-fmt / unset-var in a tcp-check ruleset: valid (rc=0)
//! L2  tcp-check set-var(txn.a) str(alpha): accepted (rc=0)
//! L3  tcp-check set-var(check.a): refused (rc=1)
//! L4  tcp-check set-var() str(alpha): refused (rc=1)
//! L5  tcp-check set-var(check.a: refused (rc=1)
//! ```
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Alcyon(std::process::Child);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A listener that records the bytes of every connection and replies `PONG\r\n`.
fn spawn_capture_server(port: u16) -> Arc<Mutex<Vec<String>>> {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let rec = Arc::clone(&seen);
    thread::spawn(move || {
        for c in listener.incoming() {
            let Ok(mut c) = c else { continue };
            let rec = Arc::clone(&rec);
            thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_millis(300)));
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if data.windows(4).any(|w| w == b"\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !data.is_empty() {
                    rec.lock().unwrap().push(String::from_utf8_lossy(&data).into_owned());
                }
                let _ = c.write_all(b"PONG\r\n");
            });
        }
    });
    seen
}

/// Runs the proxy with the given tcp-check rules and returns the recorded packets.
fn verdict(rules: &str, port: u16) -> Vec<String> {
    let seen = spawn_capture_server(port);
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let front = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {}\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  \
         timeout server 2s\n  timeout check 1s\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n  \
         option tcp-check\n{rules}\n  server s1 127.0.0.1:{port} check inter 100ms rise 1 fall 2\n",
        sock.display(),
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut child = child;
    let start = Instant::now();
    while !sock.exists() {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("proxy exited early with {status}: {err}");
        }
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never appeared");
        thread::sleep(Duration::from_millis(20));
    }
    while UnixStream::connect(&sock).is_err() {
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never accepted");
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(900));
    let packets = seen.lock().unwrap().clone();
    let _alcyon = Alcyon(child);
    packets
}

#[test]
fn tcp_check_set_var_fmt_and_unset_var_flow_into_send_lf() {
    let port = common::reserve_port();
    let rules = format!(
        "  tcp-check set-var(check.a) str(alpha)\n  tcp-check set-var-fmt(check.b) \"v=%[var(check.a)]\"\n  \
         tcp-check set-var(check.c) str(gone)\n  tcp-check unset-var(check.c)\n  tcp-check connect\n  \
         tcp-check send-lf \"%[var(check.b)]|%[var(check.c)]\\r\\n\"\n  tcp-check expect string PONG"
    );
    let packets = verdict(&rules, port);
    assert!(
        packets.iter().any(|p| p == "v=alpha|\r\n"),
        "expected the send-lf render `v=alpha|\\r\\n`, got {packets:?}"
    );
}

/// Load checks: `-c -f` must accept/refuse the rulesets as the oracle does.
fn load_rc(rules: &str) -> (i32, String) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let front = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n  timeout check 1s\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n  option tcp-check\n{rules}\n  server s1 127.0.0.1:{port} check inter 100ms rise 1 fall 2\n",
        port = common::reserve_port(),
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin)
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("run -c");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code().unwrap_or(-1), err)
}

#[test]
fn tcp_check_set_var_load_checks() {
    let (rc, err) = load_rc(
        "  tcp-check set-var(check.a) str(alpha)\n  tcp-check set-var-fmt(check.b) \"v=%[var(check.a)]\"\n  tcp-check unset-var(check.c)",
    );
    assert_eq!(rc, 0, "expected rc=0, got rc={rc}: {err}");
}

#[test]
fn tcp_check_set_var_non_check_scope_accepted() {
    let (rc, err) = load_rc("  tcp-check set-var(txn.a) str(alpha)");
    assert_eq!(rc, 0, "expected rc=0, got rc={rc}: {err}");
}

#[test]
fn tcp_check_set_var_missing_expression_refused() {
    let (rc, err) = load_rc("  tcp-check set-var(check.a)");
    assert_eq!(rc, 1, "expected rc=1, got rc={rc}: {err}");
}

/// L4: an empty variable name is refused at load time.
#[test]
fn tcp_check_set_var_empty_name_refused() {
    let (rc, err) = load_rc("  tcp-check set-var() str(alpha)");
    assert_eq!(rc, 1, "expected rc=1, got rc={rc}: {err}");
}

/// L5: a missing closing parenthesis is refused at load time.
#[test]
fn tcp_check_set_var_missing_paren_refused() {
    let (rc, err) = load_rc("  tcp-check set-var(check.a");
    assert_eq!(rc, 1, "expected rc=1, got rc={rc}: {err}");
}
