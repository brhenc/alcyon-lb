// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T281: `ungrpc` must not parse compressed gRPC messages (HAProxy 3.5-dev14,
//! `BUG/MINOR: sample: do not parse compressed gRPC messages in ungrpc`).
//!
//! Rows V1-V3 below were measured on `HAProxy 3.5-dev14` (`/var/tmp/ibex-oracles/dev14/haproxy`)
//! on 2026-12-08. Set `T281_ORACLE=/path/to/haproxy` to run the same rows against the oracle:
//! a row the oracle does not pass is a wrong row.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct App {
    child: Child,
    stderr: std::path::PathBuf,
}

impl Drop for App {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.stderr);
    }
}

/// Spawn the proxy with `cfg`; returns the child and everything it logged.
fn spawn(tag: &str, cfg: &str) -> (App, SocketAddr) {
    let fe = common::reserve_addr();
    let cfg = cfg.replace("@FE@", &fe.to_string());
    let dir = std::env::temp_dir().join(format!("ungrpc_compressed-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("c.cfg");
    std::fs::write(&cfg_path, cfg).unwrap();
    let stderr_path = dir.join("stderr.log");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !common::wait_listening(fe) {
        if Instant::now() >= deadline {
            panic!("proxy never listened on {fe}");
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            panic!("proxy exited at startup: {stderr}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    (App { child, stderr: stderr_path }, fe)
}

fn get(fe: SocketAddr) -> String {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    write!(s, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn header(answer: &str, name: &str) -> Option<String> {
    let head = answer.split("\r\n\r\n").next().unwrap_or("");
    head.lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
}

fn cfg(hdr_expr: &str) -> String {
    format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind @FE@\n  http-request return status 200 {hdr_expr}\n"
    )
}

/// Row V1: an uncompressed gRPC frame (flag 0x00) is parsed normally.
#[test]
fn v1_uncompressed_frame_is_parsed() {
    let (mut app, fe) = spawn("v1", &cfg("hdr x-u0 \"%[bin(0000000003089601),ungrpc(1),hex]\""));
    let answer = get(fe);
    common::stop(&mut app.child);
    let stderr = std::fs::read_to_string(&app.stderr).unwrap_or_default();
    assert_eq!(header(&answer, "x-u0").as_deref(), Some("9601"), "answer: {answer:?}; stderr: {stderr}");
}

/// Row V2: a gRPC frame with compression flag 0x01 yields no sample.
#[test]
fn v2_compressed_frame_yields_no_sample() {
    let (mut app, fe) = spawn("v2", &cfg("hdr x-u1 \"%[bin(0100000003089601),ungrpc(1),hex]\""));
    let answer = get(fe);
    common::stop(&mut app.child);
    let stderr = std::fs::read_to_string(&app.stderr).unwrap_or_default();
    assert_eq!(header(&answer, "x-u1"), None, "answer: {answer:?}; stderr: {stderr}");
}

/// Row V3: a gRPC frame with any non-zero compression flag (0x02) yields no sample.
#[test]
fn v3_nonzero_flag_yields_no_sample() {
    let (mut app, fe) = spawn("v3", &cfg("hdr x-u2 \"%[bin(0200000003089601),ungrpc(1),hex]\""));
    let answer = get(fe);
    common::stop(&mut app.child);
    let stderr = std::fs::read_to_string(&app.stderr).unwrap_or_default();
    assert_eq!(header(&answer, "x-u2"), None, "answer: {answer:?}; stderr: {stderr}");
}

/// A compressed frame in the middle of a multi-message buffer is skipped, not parsed: the
/// first uncompressed frame after it is what the sample comes from (measured on HAProxy
/// 3.5-dev14).
#[test]
fn multi_message_skips_a_compressed_frame() {
    // frame(0x01, 089601) ++ frame(0x00, 089601): the first frame is compressed and skipped.
    let (mut app, fe) = spawn("multi", &cfg("hdr x-u3 \"%[bin(01000000030896010000000003089601),ungrpc(1),hex]\""));
    let answer = get(fe);
    common::stop(&mut app.child);
    let stderr = std::fs::read_to_string(&app.stderr).unwrap_or_default();
    assert_eq!(header(&answer, "x-u3").as_deref(), Some("9601"), "answer: {answer:?}; stderr: {stderr}");
}
