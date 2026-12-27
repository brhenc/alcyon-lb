// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `debug dev delay [ms]` (src/debug.c `debug_parse_cli_delay`): a real sleep on the CLI's
//! thread, expert-mode only, on the admin/operator/user stats sockets.
//!
//! Measured on the oracle (HAProxy 3.5-dev11, 2026-12-12), one line per connection, the
//! expert rows chained after `expert-mode on; ` on the same line:
//!
//! * admin, `expert-mode on; debug dev delay 0|<no value>|abc|7x|10 20`: 2 bytes (`\n` for
//!   the expert line, `\n` for the finish) -- the value is parsed with `atoi` (`abc` is 0,
//!   `7x` is 7, `10 20` is 10) and never appears in the reply;
//! * admin, `debug dev delay 0`: `This command is restricted to expert mode only.\n\n` (49);
//! * admin, `expert-mode on`: `\n` (1);
//! * operator/user, `debug dev delay 0`: the same restricted text (49);
//! * operator/user, `expert-mode on; debug dev delay 0`: `Permission denied\n\n` + the
//!   restricted text (68);
//! * admin, `expert-mode on; debug dev delay 300`: 2 bytes, the reply arrives no earlier
//!   than 280 ms after the send (measured 307 ms).
//!
//! `T281_ORACLE=/path/to/haproxy` runs every row against the reference binary.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common;

fn cli(sock: &Path, cmd: &str) -> String {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.write_all(cmd.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    String::from_utf8(out).expect("cli answer is ascii")
}

/// Sends one line, times the round trip, and returns the answer.
fn cli_timed(sock: &Path, cmd: &str) -> (String, Duration) {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let t0 = Instant::now();
    stream.write_all(cmd.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    (String::from_utf8(out).expect("cli answer is ascii"), t0.elapsed())
}

static TMP_GEN: AtomicUsize = AtomicUsize::new(0);

struct Daemon {
    child: Child,
    s_sock: PathBuf,
    o_sock: PathBuf,
    u_sock: PathBuf,
    stderr: Arc<Mutex<String>>,
    dir: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Daemon {
    fn stderr(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

fn start() -> Daemon {
    let tmp = std::env::temp_dir().join(format!("alcyon-devdelay-{}-{}", std::process::id(), TMP_GEN.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&tmp).unwrap();
    let s_sock = tmp.join("s.sock");
    let o_sock = tmp.join("o.sock");
    let u_sock = tmp.join("u.sock");
    let port = common::reserve_port();
    let cfg = tmp.join("cfg");
    let conf = format!(
        "global\n    thread-groups 1\n    stats socket {} level admin\n    stats socket {} level operator\n    stats socket {} level user\n\ndefaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n\nfrontend f\n    bind 127.0.0.1:{}\n",
        s_sock.display(),
        o_sock.display(),
        u_sock.display(),
        port,
    );
    std::fs::write(&cfg, &conf).unwrap();
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = common::alcyon_command(&bin)
        .args(["-f", &cfg.to_string_lossy(), "-db"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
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
    for _ in 0..200 {
        if UnixStream::connect(&s_sock).is_ok() {
            assert!(common::wait_config(&conf), "the proxy never listened on all of its sockets");
            return Daemon { child, s_sock, o_sock, u_sock, stderr, dir: tmp };
        }
        std::thread::sleep(Duration::from_millis(10));
        if child.try_wait().unwrap().is_some() {
            panic!("proxy exited before the stats socket appeared");
        }
    }
    panic!("stats socket never appeared");
}

const RESTRICTED: &str = "This command is restricted to expert mode only.\n\n";

#[test]
fn p1_delay_zero() {
    let mut d = start();
    assert_eq!(cli(&d.s_sock, "expert-mode on; debug dev delay 0"), "\n\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn p2_delay_no_value() {
    let mut d = start();
    assert_eq!(cli(&d.s_sock, "expert-mode on; debug dev delay"), "\n\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn p3_delay_non_number() {
    let mut d = start();
    assert_eq!(cli(&d.s_sock, "expert-mode on; debug dev delay abc"), "\n\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn p4_delay_trailing_junk() {
    let mut d = start();
    assert_eq!(cli(&d.s_sock, "expert-mode on; debug dev delay 7x"), "\n\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn p5_delay_extra_words() {
    let mut d = start();
    assert_eq!(cli(&d.s_sock, "expert-mode on; debug dev delay 10 20"), "\n\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn a1_admin_without_expert() {
    let mut d = start();
    assert_eq!(cli(&d.s_sock, "debug dev delay 0"), RESTRICTED);
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn a2_expert_mode_on() {
    let mut d = start();
    assert_eq!(cli(&d.s_sock, "expert-mode on"), "\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn a3_operator_without_expert() {
    let mut d = start();
    assert_eq!(cli(&d.o_sock, "debug dev delay 0"), RESTRICTED);
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn a4_operator_expert_mode_denied() {
    let mut d = start();
    assert_eq!(cli(&d.o_sock, "expert-mode on; debug dev delay 0"), "Permission denied\n\nThis command is restricted to expert mode only.\n\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn a5_user_without_expert() {
    let mut d = start();
    assert_eq!(cli(&d.u_sock, "debug dev delay 0"), RESTRICTED);
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn a6_user_expert_mode_denied() {
    let mut d = start();
    assert_eq!(cli(&d.u_sock, "expert-mode on; debug dev delay 0"), "Permission denied\n\nThis command is restricted to expert mode only.\n\n");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}

#[test]
fn d1_delay_sleeps() {
    let mut d = start();
    let (out, elapsed) = cli_timed(&d.s_sock, "expert-mode on; debug dev delay 300");
    assert_eq!(out, "\n\n");
    assert!(elapsed >= Duration::from_millis(280), "reply arrived in {elapsed:?}");
    assert!(d.alive(), "proxy exited; stderr: {}", d.stderr());
}
