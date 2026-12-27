// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `debug dev write [size]`: the expert-mode-gated payload writer (src/debug.c:1497).
//!
//! The configuration for every row is:
//!
//! ```text
//! global
//!     thread-groups 1
//!     stats socket <dir>/s.sock level admin
//!     stats socket <dir>/o.sock level operator
//!     stats socket <dir>/u.sock level user
//!     <global line>
//! defaults
//!     mode http
//!     timeout client 2s
//!     timeout server 2s
//!     timeout connect 1s
//! frontend f
//!     bind 127.0.0.1:<port>
//!     default_backend web
//! backend web
//!     server app1 127.0.0.1:<port2>
//! ```
//!
//! `<global line>` is empty unless the row supplies one (e.g. `tune.bufsize 65536`).
//! Every expected byte was measured on the oracle (HAProxy 3.5-dev11). `T281_ORACLE` runs
//! the same expectations against the reference binary.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::common;

/// One non-interactive CLI command on a fresh worker-socket connection, whole answer.
fn cli(sock: &Path, cmd: &str) -> Vec<u8> {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(cmd.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    out
}

struct Daemon {
    child: Child,
    s_sock: PathBuf,
    o_sock: PathBuf,
    u_sock: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

static TMP_GEN: AtomicUsize = AtomicUsize::new(0);

fn start(global_line: &str) -> Daemon {
    let tmp = std::env::temp_dir().join(format!(
        "alcyon-devwrite-{}-{}",
        std::process::id(),
        TMP_GEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let s_sock = tmp.join("s.sock");
    let o_sock = tmp.join("o.sock");
    let u_sock = tmp.join("u.sock");
    let port = common::reserve_port();
    let port2 = common::reserve_port();
    let cfg = tmp.join("cfg");
    let global = if global_line.is_empty() {
        String::new()
    } else {
        format!("    {global_line}\n")
    };
    let conf = format!(
        "global\n    thread-groups 1\n    stats socket {} level admin\n    stats socket {} level operator\n    stats socket {} level user\n{}\n    defaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n    frontend f\n    bind 127.0.0.1:{}\n    default_backend web\n    backend web\n    server app1 127.0.0.1:{}\n",
        s_sock.display(),
        o_sock.display(),
        u_sock.display(),
        global,
        port,
        port2,
    );
    std::fs::write(&cfg, conf).unwrap();
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = common::alcyon_command(&bin)
        .args(["-f", &cfg.to_string_lossy(), "-db"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        // Bound one after the other: the first there does not mean the last is.
        if [&s_sock, &o_sock, &u_sock].iter().all(|s| UnixStream::connect(s).is_ok()) {
            return Daemon { child, s_sock, o_sock, u_sock };
        }
        std::thread::sleep(Duration::from_millis(10));
        if child.try_wait().unwrap().is_some() {
            panic!("proxy exited before the stats socket appeared");
        }
    }
    panic!("stats socket never appeared");
}

/// The payload of `debug dev write N` (src/debug.c:1497): N bytes, `.` everywhere except a
/// `\n` at every 64th byte below N.
fn payload(n: u64) -> Vec<u8> {
    let mut v = vec![b'.'; n as usize];
    let mut i = 64u64;
    while i < n {
        v[i as usize] = b'\n';
        i += 64;
    }
    v
}

/// The full reply of `expert-mode on; debug dev write N`: the expert line, the payload with
/// its trailing newlines stripped (as `cli_output_msg` does) plus one newline, and the
/// finish newline.
fn expected_payload_reply(n: u64) -> Vec<u8> {
    let mut msg = payload(n);
    while msg.last() == Some(&b'\n') {
        msg.pop();
    }
    let mut out = vec![b'\n'];
    out.extend_from_slice(&msg);
    out.push(b'\n');
    out.push(b'\n');
    out
}

fn assert_reply(out: &[u8], expected: &[u8]) {
    assert_eq!(out.len(), expected.len(), "reply length (got {}, expected {})", out.len(), expected.len());
    assert_eq!(out, expected, "reply bytes");
}

fn assert_payload_row(n: u64) {
    let d = start("");
    let out = cli(&d.s_sock, &format!("expert-mode on; debug dev write {n}"));
    let expected = expected_payload_reply(n);
    assert_eq!(out.len(), expected.len(), "reply length (got {}, expected {})", out.len(), expected.len());
    // The first 90 bytes are compared exactly; the rest is checked by length.
    let head = out.len().min(90);
    assert_eq!(&out[..head], &expected[..head], "first {head} bytes");
}

#[test]
fn s1_missing_size() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write");
    assert_reply(&out, b"\nMissing output size.\n\n");
}

#[test]
fn s2_zero() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 0");
    assert_reply(&out, b"\n\n\n");
}

#[test]
fn s3_one() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 1");
    assert_reply(&out, b"\n.\n\n");
}

#[test]
fn s4_63() {
    assert_payload_row(63);
}

#[test]
fn s5_64() {
    assert_payload_row(64);
}

#[test]
fn s6_65() {
    assert_payload_row(65);
}

#[test]
fn s7_129() {
    assert_payload_row(129);
}

#[test]
fn s8_16383() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 16383");
    let expected = expected_payload_reply(16383);
    assert_eq!(out.len(), expected.len(), "reply length (got {}, expected {})", out.len(), expected.len());
    let head = out.len().min(90);
    assert_eq!(&out[..head], &expected[..head], "first {head} bytes");
}

#[test]
fn s9_16384_refused() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 16384");
    assert_reply(&out, b"\nOutput too large, must be <tune.bufsize.\n\n");
}

#[test]
fn s10_16385_refused() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 16385");
    assert_reply(&out, b"\nOutput too large, must be <tune.bufsize.\n\n");
}

#[test]
fn s11_5_extra() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 5 extra");
    assert_reply(&out, b"\n.....\n\n");
}

#[test]
fn n1_abc_is_zero() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write abc");
    assert_reply(&out, b"\n\n\n");
}

#[test]
fn n2_hex() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 0x10");
    assert_reply(&out, b"\n................\n\n");
}

#[test]
fn n3_octal() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 010");
    assert_reply(&out, b"\n........\n\n");
}

#[test]
fn n4_plus() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write +5");
    assert_reply(&out, b"\n.....\n\n");
}

#[test]
fn n5_trailing_junk() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 5x");
    assert_reply(&out, b"\n.....\n\n");
}

#[test]
fn n6_exponent_stops_at_e() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 1e3");
    assert_reply(&out, b"\n.\n\n");
}

#[test]
fn n7_negative_wraps_refused() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write -1");
    assert_reply(&out, b"\nOutput too large, must be <tune.bufsize.\n\n");
}

#[test]
fn n8_overflow_refused() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 99999999999999999999");
    assert_reply(&out, b"\nOutput too large, must be <tune.bufsize.\n\n");
}

#[test]
fn b1_65535_accepted_with_65536_bufsize() {
    let d = start("tune.bufsize 65536");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 65535");
    let expected = expected_payload_reply(65535);
    assert_eq!(out.len(), expected.len(), "reply length (got {}, expected {})", out.len(), expected.len());
    let head = out.len().min(90);
    assert_eq!(&out[..head], &expected[..head], "first {head} bytes");
}

#[test]
fn b2_65536_refused_with_65536_bufsize() {
    let d = start("tune.bufsize 65536");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 65536");
    assert_reply(&out, b"\nOutput too large, must be <tune.bufsize.\n\n");
}

#[test]
fn b3_4095_accepted_with_4096_bufsize() {
    let d = start("tune.bufsize 4096");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 4095");
    let expected = expected_payload_reply(4095);
    assert_eq!(out.len(), expected.len(), "reply length (got {}, expected {})", out.len(), expected.len());
    let head = out.len().min(90);
    assert_eq!(&out[..head], &expected[..head], "first {head} bytes");
}

#[test]
fn b4_4096_refused_with_4096_bufsize() {
    let d = start("tune.bufsize 4096");
    let out = cli(&d.s_sock, "expert-mode on; debug dev write 4096");
    assert_reply(&out, b"\nOutput too large, must be <tune.bufsize.\n\n");
}

#[test]
fn a1_admin_no_expert_refused() {
    let d = start("");
    let out = cli(&d.s_sock, "debug dev write 5");
    assert_reply(&out, b"This command is restricted to expert mode only.\n\n");
}

#[test]
fn a2_admin_no_size_no_expert_refused() {
    let d = start("");
    let out = cli(&d.s_sock, "debug dev write");
    assert_reply(&out, b"This command is restricted to expert mode only.\n\n");
}

#[test]
fn a3_admin_expert_on() {
    let d = start("");
    let out = cli(&d.s_sock, "expert-mode on");
    assert_reply(&out, b"\n");
}

#[test]
fn a4_operator_no_expert_refused() {
    let d = start("");
    let out = cli(&d.o_sock, "debug dev write 5");
    assert_reply(&out, b"This command is restricted to expert mode only.\n\n");
}

#[test]
fn a5_operator_expert_chained() {
    let d = start("");
    let out = cli(&d.o_sock, "expert-mode on; debug dev write 5");
    assert_reply(&out, b"Permission denied\n\nThis command is restricted to expert mode only.\n\n");
}

#[test]
fn a6_operator_expert_on() {
    let d = start("");
    let out = cli(&d.o_sock, "expert-mode on");
    assert_reply(&out, b"Permission denied\n\n");
}

#[test]
fn a7_user_no_expert_refused() {
    let d = start("");
    let out = cli(&d.u_sock, "debug dev write 5");
    assert_reply(&out, b"This command is restricted to expert mode only.\n\n");
}

#[test]
fn a8_user_expert_chained() {
    let d = start("");
    let out = cli(&d.u_sock, "expert-mode on; debug dev write 5");
    assert_reply(&out, b"Permission denied\n\nThis command is restricted to expert mode only.\n\n");
}

#[test]
fn a9_user_expert_on() {
    let d = start("");
    let out = cli(&d.u_sock, "expert-mode on");
    assert_reply(&out, b"Permission denied\n\n");
}
