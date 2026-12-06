// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Global `unix-bind` and the UNIX-socket `bind` options `mode`, `uid`, `gid`, `user`,
//! `group` (T281).
//!
//! Runs against Alcyon by default, or against `HAProxy` when `T281_ORACLE=<haproxy>` is set.
//! Every expected value was measured against `HAProxy` 3.5-dev11-ce79f339c with umask 022,
//! running as the same user the suite runs under:
//!
//! * `bind <path> mode 600` -> socket mode 600 (B1).
//! * `bind <path> uid <uid> gid <gid> mode 0604` -> socket mode 604, owner uid:gid (B2).
//! * `bind <path> user <user> group <group> mode 0604` -> socket mode 604 (B3).
//! * `bind <path> user nobody` -> start fails:
//!   `cannot change UNIX socket ownership (Operation not permitted) [<path>]` (B4).
//! * `bind <path>` with `stats socket <path> mode 600` -> fe.sock 755, st.sock 600 (B5).
//! * global `unix-bind mode 600` -> fe.sock 600, stats socket unaffected (G1).
//! * the bind's own `mode` beats the global `unix-bind mode` (G2).
//! * global `unix-bind prefix <dir>/` + `bind unix@fe.sock` -> `<dir>/fe.sock` (G3).
//! * global `unix-bind prefix <dir>/pre-` -> plain string prefix, no extra `/` (G4).
//! * the prefix is NOT applied to the stats socket (G5).
//! * global `unix-bind prefix <dir>/ mode 640` -> `<dir>/fe.sock` 640 (G6).
//! * global `unix-bind uid <uid> gid <gid> mode 0640` -> `<dir>/fe.sock` 640 (G7).
//! * global `unix-bind prefix <dir>/` + absolute `bind <dir>/fe.sock` -> start fails: the
//!   prefix is prepended to the absolute path (G8).
//! * global `unix-bind mode abc` -> mode not set (abc reads as 0) (G9).
//! * load: `unix-bind foo 1` / `user nosuchuser` / `group nosuchgrp` / bare `prefix` all fail
//!   (L1-L4); a bare `unix-bind` is accepted (L5).

use crate::common;

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The uid/gid of the user running the test, read from `/proc/self/status` so it is correct
/// for whichever user the suite runs under.
fn current_uid_gid() -> (u32, u32) {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let mut uid = 0u32;
    let mut gid = 0u32;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().unwrap().parse().unwrap();
        } else if let Some(v) = line.strip_prefix("Gid:") {
            gid = v.split_whitespace().next().unwrap().parse().unwrap();
        }
    }
    (uid, gid)
}

/// The name of the current user (from `/etc/passwd`).
fn current_user() -> String {
    let uid = current_uid_gid().0;
    let uid_s = uid.to_string();
    match std::fs::read_to_string("/etc/passwd") {
        Ok(pw) => pw
            .lines()
            .find(|l| l.split(':').nth(3) == Some(&uid_s))
            .map(|l| l.split(':').next().unwrap_or_default().to_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// The name of the current group (from `/etc/group`).
fn current_group() -> String {
    let gid = current_uid_gid().1;
    let gid_s = gid.to_string();
    match std::fs::read_to_string("/etc/group") {
        Ok(g) => g
            .lines()
            .find(|l| l.split(':').nth(2) == Some(&gid_s))
            .map(|l| l.split(':').next().unwrap_or_default().to_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// A fresh temp directory under `/tmp`; removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        let p = PathBuf::from(format!("/tmp/t281-{tag}-{pid}-{n}"));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The shared configuration. `global` holds extra global lines (e.g. `unix-bind ...`),
/// `stats_extra` holds extra `stats socket` options (e.g. `mode 600`).
fn cfg(global: &str, bind: &str, stats: &str, stats_extra: &str) -> String {
    let stats = if stats_extra.is_empty() {
        format!("  stats socket {stats} level admin")
    } else {
        format!("  stats socket {stats} level admin {stats_extra}")
    };
    format!(
        "global\n  thread-groups 1\n{global}{stats}\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\nfrontend f\n  bind {bind}\n  http-request return status 200\n"
    )
}

/// Like `cfg`, but the socket is bound by a `listen` section instead of a `frontend`. The
/// `listen` section needs no servers to bind a UNIX socket.
fn cfg_listen(global: &str, bind: &str, stats: &str, stats_extra: &str) -> String {
    let stats = if stats_extra.is_empty() {
        format!("  stats socket {stats} level admin")
    } else {
        format!("  stats socket {stats} level admin {stats_extra}")
    };
    format!(
        "global\n  thread-groups 1\n{global}{stats}\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\nlisten l\n  bind {bind}\n"
    )
}

/// Start the proxy in the foreground with `cfg` and return the child.
fn start(cfg_path: &Path, cwd: &Path) -> common::Alcyon {
    let mut cmd = Command::new(proxy_bin());
    cmd.arg("-f").arg(cfg_path).arg("-db");
    cmd.current_dir(cwd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    common::Alcyon(child)
}

/// Wait up to five seconds for every path in `wait` to exist while the child is alive.
fn wait_for_files(wait: &[PathBuf], child: &mut std::process::Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return false;
        }
        if wait.iter().all(|p| p.exists()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

fn owner_of(path: &Path) -> (u32, u32) {
    let m = std::fs::metadata(path).unwrap_or_else(|e| panic!("stat {}: {e}", path.display()));
    (m.uid(), m.gid())
}

/// Start the proxy and wait for it to exit; return (exit code, stderr).
fn run_to_exit(cfg_path: &Path, cwd: &Path) -> (i32, String) {
    let mut child = start(cfg_path, cwd);
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    child.kill();
                    break child.wait().expect("wait");
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break child.wait().expect("wait"),
        }
    };
    let mut stderr = Vec::new();
    let mut pipe = child.stderr.take().expect("stderr pipe");
    let _ = pipe.read_to_end(&mut stderr);
    (status.code().unwrap_or(-1), String::from_utf8_lossy(&stderr).into_owned())
}

/// Run `haproxy -c` / `alcyon -c` on `cfg`; return (exit code, stderr).
fn load_cfg(cfg_path: &Path, cwd: &Path) -> (i32, String) {
    let out = Command::new(proxy_bin())
        .arg("-f")
        .arg(cfg_path)
        .arg("-c")
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Start the proxy, wait for the `wait` files, assert their mode and owner, then stop it.
fn check_running(
    tag: &str,
    dir: &TempDir,
    global: &str,
    bind: &str,
    stats: &str,
    stats_extra: &str,
    cwd: &Path,
    wait: Vec<PathBuf>,
    expected: Vec<(PathBuf, u32, u32, u32)>,
) {
    let cfg = cfg(global, bind, stats, stats_extra);
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = start(&cfg_path, cwd);
    assert!(wait_for_files(&wait, &mut child), "row {tag}: timed out waiting for sockets");
    for (p, mode, uid, gid) in &expected {
        assert_eq!(
            mode_of(p),
            *mode,
            "row {tag}: {} has mode {:04o}, want {:04o}",
            p.display(),
            mode_of(p),
            mode
        );
        assert_eq!(
            owner_of(p),
            (*uid, *gid),
            "row {tag}: {} owner is {:?}, want ({}, {})",
            p.display(),
            owner_of(p),
            uid,
            gid
        );
    }
    common::stop(&mut child);
}

/// Load a configuration and assert on the exit code and a stderr substring.
fn check_load(tag: &str, global: &str, want_rc: i32, want_sub: &str) {
    let dir = TempDir::new(tag);
    let d = dir.path().display().to_string();
    let cfg = cfg(global, &format!("{d}/fe.sock"), &format!("{d}/st.sock"), "");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, want_rc, "row {tag}: rc {rc}, want {want_rc}\n{stderr}");
    if !want_sub.is_empty() {
        assert!(
            stderr.contains(want_sub),
            "row {tag}: stderr missing '{want_sub}': {stderr}"
        );
    }
}

#[test]
fn b0_default() {
    let dir = TempDir::new("b0");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "b0",
        &dir,
        "",
        &format!("{d}/fe.sock"),
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o755, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn b1_bind_mode() {
    let dir = TempDir::new("b1");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "b1",
        &dir,
        "",
        &format!("{d}/fe.sock mode 600"),
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o600, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn b2_bind_uid_gid_mode() {
    let dir = TempDir::new("b2");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "b2",
        &dir,
        "",
        &format!("{d}/fe.sock uid {uid} gid {gid} mode 0604"),
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o604, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn b3_bind_user_group_mode() {
    let dir = TempDir::new("b3");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let user = current_user();
    let group = current_group();
    assert!(!user.is_empty(), "current_user() returned empty");
    assert!(!group.is_empty(), "current_group() returned empty");
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "b3",
        &dir,
        "",
        &format!("{d}/fe.sock user {user} group {group} mode 0604"),
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o604, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn b4_bind_user_nobody() {
    let dir = TempDir::new("b4");
    let d = dir.path().display().to_string();
    let cfg = cfg("", &format!("{d}/fe.sock user nobody"), &format!("{d}/st.sock"), "");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let (rc, stderr) = run_to_exit(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row b4: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("cannot change UNIX socket ownership (Operation not permitted)"),
        "row b4: stderr missing ownership error: {stderr}"
    );
    assert!(
        stderr.contains(&format!("[{}]", dir.path().join("fe.sock").display())),
        "row b4: stderr missing path: {stderr}"
    );
}

#[test]
fn b5_stats_mode() {
    let dir = TempDir::new("b5");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "b5",
        &dir,
        "",
        &format!("{d}/fe.sock"),
        &format!("{d}/st.sock"),
        "mode 600",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o755, uid, gid), (st, 0o600, uid, gid)],
    );
}

#[test]
fn g1_global_mode() {
    let dir = TempDir::new("g1");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "g1",
        &dir,
        "  unix-bind mode 600\n",
        &format!("{d}/fe.sock"),
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o600, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn g2_bind_beats_global() {
    let dir = TempDir::new("g2");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "g2",
        &dir,
        "  unix-bind mode 600\n",
        &format!("{d}/fe.sock mode 644"),
        &format!("{d}/st.sock"),
        "mode 660",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o644, uid, gid), (st, 0o660, uid, gid)],
    );
}

#[test]
fn g3_global_prefix() {
    let dir = TempDir::new("g3");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "g3",
        &dir,
        &format!("  unix-bind prefix {d}/\n"),
        "unix@fe.sock",
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o755, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn g4_global_prefix_plain() {
    let dir = TempDir::new("g4");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let pre_fe = dir.path().join("pre-fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "g4",
        &dir,
        &format!("  unix-bind prefix {d}/pre-\n"),
        "unix@fe.sock",
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![pre_fe.clone(), st.clone()],
        vec![(pre_fe, 0o755, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn g5_prefix_not_on_stats() {
    let dir = TempDir::new("g5");
    let d = dir.path().display().to_string();
    let scratch = TempDir::new("g5-scratch");
    let s = scratch.path();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = scratch.path().join("st.sock");
    check_running(
        "g5",
        &dir,
        &format!("  unix-bind prefix {d}/\n"),
        "unix@fe.sock",
        "unix@st.sock",
        "",
        s,
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o755, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn g6_global_prefix_mode() {
    let dir = TempDir::new("g6");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "g6",
        &dir,
        &format!("  unix-bind prefix {d}/ mode 640\n"),
        "unix@fe.sock",
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o640, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn g7_global_uid_gid_mode() {
    let dir = TempDir::new("g7");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "g7",
        &dir,
        &format!("  unix-bind uid {uid} gid {gid} mode 0640\n"),
        &format!("{d}/fe.sock"),
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o640, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn g8_prefix_absolute() {
    let dir = TempDir::new("g8");
    let d = dir.path().display().to_string();
    let cfg = cfg(&format!("  unix-bind prefix {d}/\n"), &format!("{d}/fe.sock"), &format!("{d}/st.sock"), "");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let (rc, stderr) = run_to_exit(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row g8: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("cannot bind UNIX socket (No such file or directory)"),
        "row g8: stderr missing bind error: {stderr}"
    );
    assert!(
        stderr.contains(&format!("[{}]", format!("{d}/{d}/fe.sock"))),
        "row g8: stderr missing double path: {stderr}"
    );
}

#[test]
fn g9_global_mode_bad() {
    let dir = TempDir::new("g9");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    check_running(
        "g9",
        &dir,
        "  unix-bind mode abc\n",
        &format!("{d}/fe.sock"),
        &format!("{d}/st.sock"),
        "",
        dir.path(),
        vec![fe.clone(), st.clone()],
        vec![(fe, 0o755, uid, gid), (st, 0o755, uid, gid)],
    );
}

#[test]
fn l1_unsupported_option() {
    check_load(
        "l1",
        "  unix-bind foo 1\n",
        1,
        "only supports the 'prefix', 'mode', 'uid', 'gid', 'user' and 'group' options",
    );
}

#[test]
fn l2_unknown_user() {
    check_load("l2", "  unix-bind user nosuchuser\n", 1, "'nosuchuser' unknown user");
}

#[test]
fn l3_unknown_group() {
    check_load("l3", "  unix-bind group nosuchgrp\n", 1, "'nosuchgrp' unknown group");
}

#[test]
fn l4_prefix_missing_arg() {
    check_load("l4", "  unix-bind prefix\n", 1, "expects a path as an argument");
}

#[test]
fn l5_bare_unix_bind() {
    check_load("l5", "  unix-bind\n", 0, "");
}

#[test]
fn listen_section_unix_bind_applies_bind_mode() {
    // The `listen` section (not just the `frontend`) applies the bind's `mode` to the UNIX socket.
    let dir = TempDir::new("listen-ux");
    let d = dir.path().display().to_string();
    let (uid, gid) = current_uid_gid();
    let fe = dir.path().join("fe.sock");
    let st = dir.path().join("st.sock");
    let cfg = cfg_listen("", &format!("{d}/fe.sock mode 600"), &format!("{d}/st.sock"), "");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = start(&cfg_path, dir.path());
    assert!(
        wait_for_files(&[fe.clone(), st.clone()], &mut child),
        "row listen-ux: timed out waiting for sockets"
    );
    assert_eq!(mode_of(&fe), 0o600, "row listen-ux: fe.sock mode {:04o}, want 0600", mode_of(&fe));
    assert_eq!(owner_of(&fe), (uid, gid), "row listen-ux: fe.sock owner");
    assert_eq!(mode_of(&st), 0o755, "row listen-ux: st.sock mode {:04o}", mode_of(&st));
    common::stop(&mut child);
}
