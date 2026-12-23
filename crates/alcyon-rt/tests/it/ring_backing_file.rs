// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ring` `backing-file <path>`: the backing file is sized to the ring's `size`, carries the
//! written events, wraps in place and is not restored on restart.
//!
//! Measured on HAProxy 3.5-dev11 (2026-12-06) with the same sections and the same file
//! (`cfg_parse_ring` in `src/sink.c`). Set `T281_ORACLE=/path/to/haproxy` to run these tests
//! against the oracle.
use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn config(sock: &Path, bf: &Path, port: u16) -> String {
    format!(
        "global\n    stats socket {} mode 600 level admin\ndefaults\n    timeout client 2s\nring r1\n    size 4096\n    backing-file {}\nlog-forward lf1\n    bind 127.0.0.1:{port}\n    log ring@r1 local0\n",
        sock.display(),
        bf.display()
    )
}

struct Run {
    child: common::Alcyon,
    sock: PathBuf,
    bf: PathBuf,
    port: u16,
}

impl Run {
    fn start(dir: &Path) -> Self {
        let port = common::reserve_port();
        let sock = dir.join("s.sock");
        let bf = dir.join("ring.bin");
        let cfg_path = dir.join("alcyon.cfg");
        std::fs::write(&cfg_path, config(&sock, &bf, port)).expect("write cfg");
        let child = Command::new(binary())
            .arg("-f")
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let child = common::Alcyon(child);
        assert!(common::wait_listening(SocketAddr::from(([127, 0, 0, 1], port))), "never listened on {port}");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        Run { child, sock, bf, port }
    }

    fn events(&self) -> String {
        let mut c = UnixStream::connect(&self.sock).expect("stats socket");
        c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        c.write_all(b"show events r1\n").expect("ask");
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    fn send(&self, msg: &[u8]) {
        let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], self.port))).expect("connect");
        c.write_all(msg).expect("send");
        c.shutdown(std::net::Shutdown::Write).expect("shutdown");
        std::thread::sleep(Duration::from_millis(400));
    }

    fn stop(&mut self) {
        common::stop(&mut self.child);
    }
}

#[test]
fn backing_file_is_sized_and_carries_the_event() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let mut run = Run::start(dir.path());
    run.send(b"<134>Jan  1 00:00:00 host app: ring-file-payload-xyz\n");
    std::thread::sleep(Duration::from_millis(300));
    let bf = std::fs::read(&run.bf).expect("backing file exists");
    assert_eq!(bf.len(), 4096, "the backing file is sized to the ring's size");
    assert!(bf.windows("ring-file-payload-xyz".len()).any(|w| w == b"ring-file-payload-xyz"), "the backing file carries the payload");
    assert!(run.events().contains("ring-file-payload-xyz"), "show events r1 carries the payload: {:?}", run.events());
    run.stop();
}

#[test]
fn backing_file_wraps_in_place_and_does_not_grow() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let mut run = Run::start(dir.path());
    let mut msg = Vec::new();
    for i in 0..200 {
        msg.extend_from_slice(format!("<134>Jan  1 00:00:00 host app: line-{i:03}-padding-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n").as_bytes());
    }
    msg.extend_from_slice(b"<134>Jan  1 00:00:00 host app: final-wrap-marker\n");
    assert!(msg.len() > 4096, "the message exceeds the ring size");
    run.send(&msg);
    let marked = |bf: &[u8]| bf.windows("final-wrap-marker".len()).any(|w| w == b"final-wrap-marker");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut bf = std::fs::read(&run.bf).expect("backing file");
    while !marked(&bf) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
        bf = std::fs::read(&run.bf).expect("backing file");
    }
    assert_eq!(bf.len(), 4096, "the backing file does not grow past the ring's size");
    assert!(marked(&bf), "the backing file wraps and carries the last event");
    run.stop();
}

#[test]
fn backing_file_is_reinitialized_on_restart() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let mut run = Run::start(dir.path());
    run.send(b"<134>Jan  1 00:00:00 host app: restart-payload\n");
    std::thread::sleep(Duration::from_millis(300));
    assert!(run.events().contains("restart-payload"));
    let dir_path = dir.path().to_path_buf();
    run.stop();
    // The same directory and the same backing file: the ring starts empty.
    let mut run2 = Run::start(&dir_path);
    let events = run2.events();
    assert!(!events.contains("restart-payload"), "the ring is reinitialized on restart: {events:?}");
    run2.stop();
}

#[test]
fn check_accepts_a_valid_backing_file() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let bf = dir.path().join("ring.bin");
    std::fs::write(&bf, b"").expect("create");
    let sock = dir.path().join("s.sock");
    let cfg_path = dir.path().join("cfg.txt");
    std::fs::write(&cfg_path, config(&sock, &bf, common::reserve_port())).expect("write cfg");
    let mut cmd = Command::new(binary());
    cmd.arg("-c").arg("-f").arg(&cfg_path);
    let out = cmd.output().expect("output");
    assert!(out.status.success(), "rc={:?}: {}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn check_refuses_an_unreadable_backing_file() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let bf = dir.path().join("ring.bin");
    std::fs::write(&bf, b"").expect("write");
    let mut perms = std::fs::metadata(&bf).expect("meta").permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o000);
    }
    std::fs::set_permissions(&bf, perms).expect("chmod");
    let sock = dir.path().join("s.sock");
    let cfg = dir.path().join("alcyon.cfg");
    std::fs::write(&cfg, format!(
        "global\n  stats socket {} mode 600 level admin\ndefaults\n  timeout client 2s\nring r1\n  size 4096\n  backing-file {}\n",
        sock.display(), bf.display()
    )).expect("write cfg");
    let out = Command::new(binary()).arg("-c").arg("-f").arg(&cfg)
        .stdout(Stdio::null()).stderr(Stdio::piped())
        .output().expect("output");
    let err = String::from_utf8_lossy(&out.stderr);
    let mut perms = std::fs::metadata(&bf).expect("meta").permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o644);
    }
    std::fs::set_permissions(&bf, perms).expect("chmod back");
    assert!(!out.status.success(), "check passed: {err}");
    assert!(err.contains("cannot open backing-file"), "{err}");
}

#[test]
fn check_refuses_a_missing_backing_file_argument() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sock = dir.path().join("s.sock");
    let cfg_path = dir.path().join("cfg.txt");
    std::fs::write(&cfg_path, format!(
        "global\n    stats socket {} mode 600 level admin\ndefaults\n    timeout client 2s\nring r1\n    size 4096\n    backing-file\n",
        sock.display()
    )).expect("write cfg");
    let mut cmd = Command::new(binary());
    cmd.arg("-c").arg("-f").arg(&cfg_path);
    let out = cmd.output().expect("output");
    assert_eq!(out.status.code(), Some(1), "rc={:?}", out.status.code());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot open backing-file '' for ring 'r1': No such file or directory."), "{err}");
}

#[test]
fn check_refuses_a_backing_file_in_a_missing_directory() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sock = dir.path().join("s.sock");
    let cfg_path = dir.path().join("cfg.txt");
    std::fs::write(&cfg_path, format!(
        "global\n    stats socket {} mode 600 level admin\ndefaults\n    timeout client 2s\nring r1\n    size 4096\n    backing-file /nonexistent_dir_xyz/ring.bin\n",
        sock.display()
    )).expect("write cfg");
    let mut cmd = Command::new(binary());
    cmd.arg("-c").arg("-f").arg(&cfg_path);
    let out = cmd.output().expect("output");
    assert_eq!(out.status.code(), Some(1), "rc={:?}", out.status.code());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot open backing-file '/nonexistent_dir_xyz/ring.bin' for ring 'r1': No such file or directory."), "{err}");
}
