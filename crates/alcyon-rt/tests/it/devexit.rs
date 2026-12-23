// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T281: `debug dev exit [code]` (src/debug.c:1124).
//!
//! Measured on HAProxy 3.5-dev11 (`HAProxy version 3.5-dev11-ce79f339c`), 2026-12-12:
//!
//! * the exit happens at once, before any reply is flushed: the reply is 0 bytes for every
//!   exit row, and stderr has only the startup `[NOTICE]` lines;
//! * the exit status is the low 8 bits of `atoi(args[3])`: `256` exits 0, `-1` exits 255,
//!   `abc` exits 0, `7x` exits 7, `5 9` exits 5 (extra words ignored), no code exits 0;
//! * the expert check comes first: without `expert-mode on` the command is refused with
//!   "This command is restricted to expert mode only." at every level, and the process lives;
//! * at operator/user level the `expert-mode on` itself is refused with "Permission denied",
//!   then the exit command is refused with the expert text;
//! * master-worker (`-W`): the worker exits with the code and is NOT respawned; the master
//!   logs the exit and exits with the same status.
//!
//! Each row runs its own process (the exit rows kill it). Set
//! `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

static TMP_GEN: AtomicUsize = AtomicUsize::new(0);

struct Daemon {
    child: Child,
    dir: PathBuf,
    admin: PathBuf,
    operator: PathBuf,
    user: PathBuf,
    stderr: Arc<Mutex<String>>,
}

impl Daemon {
    fn stderr(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    /// One command line on a fresh connection, whole answer (until EOF).
    fn cli(&self, sock: &Path, line: &str) -> String {
        let mut s = UnixStream::connect(sock).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        s.write_all(format!("{line}\n").as_bytes()).expect("write");
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    /// Sends the line and returns the reply read before the connection closed (or timed out).
    fn cli_send(&self, sock: &Path, line: &str) -> Vec<u8> {
        let mut s = UnixStream::connect(sock).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        s.write_all(format!("{line}\n").as_bytes()).expect("write");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        out
    }

    fn wait_exit(&mut self, within: Duration) -> Option<std::process::ExitStatus> {
        let end = Instant::now() + within;
        while Instant::now() < end {
            if let Ok(Some(st)) = self.child.try_wait() {
                return Some(st);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start() -> Daemon {
    let dir = std::env::temp_dir().join(format!(
        "alcyon-devexit-{}-{}",
        std::process::id(),
        TMP_GEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let admin = dir.join("admin.sock");
    let operator = dir.join("operator.sock");
    let user = dir.join("user.sock");
    let cfg = dir.join("cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {} level admin\n  stats socket {} level operator\n  stats socket {} level user\n",
            admin.display(),
            operator.display(),
            user.display()
        ),
    )
    .expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let stderr = Arc::new(Mutex::new(String::new()));
    let mut pipe = child.stderr.take().expect("stderr");
    let sink = Arc::clone(&stderr);
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    let end = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(&admin).is_err() {
        assert!(Instant::now() < end, "the admin socket never came up");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_config(&std::fs::read_to_string(&cfg).unwrap()), "the proxy never listened on all of its sockets");
    Daemon { child, dir, admin, operator, user, stderr }
}


/// One exit row: the process exits with `want`, the reply is 0 bytes and stderr carries no
/// text from the exit itself.
fn exit_row(line: &str, want: i32) {
    let mut d = start();
    let out = d.cli_send(&d.admin, line);
    let status = d
        .wait_exit(Duration::from_secs(10))
        .unwrap_or_else(|| panic!("the process did not exit; stderr: {}", d.stderr()));
    let err = d.stderr();
    assert_eq!(status.code(), Some(want), "exit status; stderr: {err}");
    assert_eq!(out.len(), 0, "the reply is 0 bytes; stderr: {err}");
    assert!(
        !err.to_lowercase().contains("exit"),
        "stderr carries no text from the exit itself: {err}"
    );
}

#[test]
fn e1_no_code_exits_0() {
    exit_row("expert-mode on; debug dev exit", 0);
}

#[test]
fn e2_code_0() {
    exit_row("expert-mode on; debug dev exit 0", 0);
}

#[test]
fn e3_code_3() {
    exit_row("expert-mode on; debug dev exit 3", 3);
}

#[test]
fn e4_code_255() {
    exit_row("expert-mode on; debug dev exit 255", 255);
}

#[test]
fn e5_code_256_is_low_8_bits() {
    exit_row("expert-mode on; debug dev exit 256", 0);
}

#[test]
fn e6_negative_code_is_low_8_bits() {
    exit_row("expert-mode on; debug dev exit -1", 255);
}

#[test]
fn e7_non_number_is_0() {
    exit_row("expert-mode on; debug dev exit abc", 0);
}

#[test]
fn e8_leading_digits_are_read() {
    exit_row("expert-mode on; debug dev exit 7x", 7);
}

#[test]
fn e9_extra_words_are_ignored() {
    exit_row("expert-mode on; debug dev exit 5 9", 5);
}


#[test]
fn a1_admin_without_expert_mode_is_refused() {
    let mut d = start();
    let out = d.cli(&d.admin, "debug dev exit 3");
    assert_eq!(out, "This command is restricted to expert mode only.\n\n");
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

#[test]
fn a2_admin_expert_mode_on_is_alive() {
    let mut d = start();
    let out = d.cli(&d.admin, "expert-mode on");
    assert_eq!(out, "\n");
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

#[test]
fn a3_operator_without_expert_mode_is_refused() {
    let mut d = start();
    let out = d.cli(&d.operator, "debug dev exit 3");
    assert_eq!(out, "This command is restricted to expert mode only.\n\n");
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

#[test]
fn a4_operator_expert_mode_on_then_exit_is_refused() {
    let mut d = start();
    let out = d.cli(&d.operator, "expert-mode on; debug dev exit 3");
    assert_eq!(
        out,
        "Permission denied\n\nThis command is restricted to expert mode only.\n\n"
    );
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

#[test]
fn a5_operator_expert_mode_on_is_refused() {
    let mut d = start();
    let out = d.cli(&d.operator, "expert-mode on");
    assert_eq!(out, "Permission denied\n\n");
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

#[test]
fn a6_user_without_expert_mode_is_refused() {
    let mut d = start();
    let out = d.cli(&d.user, "debug dev exit 3");
    assert_eq!(out, "This command is restricted to expert mode only.\n\n");
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

#[test]
fn a7_user_expert_mode_on_then_exit_is_refused() {
    let mut d = start();
    let out = d.cli(&d.user, "expert-mode on; debug dev exit 3");
    assert_eq!(
        out,
        "Permission denied\n\nThis command is restricted to expert mode only.\n\n"
    );
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

#[test]
fn a8_user_expert_mode_on_is_refused() {
    let mut d = start();
    let out = d.cli(&d.user, "expert-mode on");
    assert_eq!(out, "Permission denied\n\n");
    assert!(d.child.try_wait().expect("try_wait").is_none());
}

/// W1: master-worker (`-W`). The worker exits with code 3, is NOT respawned, and the master
/// exits with the same status.
#[test]
fn w1_master_worker_exit_is_not_respawned() {
    let dir = std::env::temp_dir().join(format!(
        "alcyon-devexit-master-{}-{}",
        std::process::id(),
        TMP_GEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let admin = dir.join("admin.sock");
    let cfg = dir.join("cfg");
    std::fs::write(
        &cfg,
        format!("global\n  stats socket {} level admin\n", admin.display()),
    )
    .expect("cfg");
    let msock = dir.join("m.sock");
    let mut master = Command::new(bin())
        .args(["-W", "-S"])
        .arg(&msock)
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn master");
    let end = Instant::now() + Duration::from_secs(15);
    while UnixStream::connect(&admin).is_err() {
        assert!(Instant::now() < end, "the worker's admin socket never came up");
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut s = UnixStream::connect(&admin).expect("connect worker");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(b"expert-mode on; debug dev exit 3\n").expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    drop(s);
    let end = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Ok(Some(st)) = master.try_wait() {
            break st;
        }
        assert!(Instant::now() < end, "the master did not exit");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(3), "the master exits with the worker's code");
    let _ = std::fs::remove_dir_all(&dir);
}
