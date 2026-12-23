// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `log-forward` UNIX `bind` ownership (`user`/`group`/`uid`/`gid`) and `backlog <n>` (T281).
//!
//! Runs against Alcyon by default, or against `HAProxy` when `T281_ORACLE=<haproxy>` is set.
//! Every expected value was measured against `HAProxy` 3.5-dev11-ce79f339c:
//!
//! * V1: `bind unix@<sock> mode 640 user <user> group <group>` + `backlog 64` -> the socket
//!   is mode 640, owned by the current uid/gid.
//! * V2: the same config forwards a syslog line to the ring (`show events r1` contains
//!   `lf-own-ok`).
//! * L1: load with `bind unix@<sock> mode 600 uid <uid> gid <gid>` + `backlog 64` -> rc=0.
//! * L2: load with `bind unix@<sock> user <user> group <group>` -> rc=0.
//! * L3: load with `bind unix@<sock> user nonexistent_user_xyz` -> rc=1, unknown user name.
//! * L4: load with `backlog` (missing argument) -> rc=1, expects an integer argument.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The uid/gid of the user running the test, read from `/proc/self/status`.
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
        let p = PathBuf::from(format!("/tmp/t281-lf-{tag}-{pid}-{n}"));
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

/// The configuration: a ring to receive the forwarded events, a stats socket to read them
/// back, and one `log-forward` section bound to a UNIX socket.
fn cfg(lf_sock: &Path, stats_sock: &Path, bind: &str, extra: &str) -> String {
    format!(
        "global\n  thread-groups 1\n  stats socket {} mode 600 level admin\ndefaults\n  timeout client 2s\nring r1\n  size 1024\nlog-forward lf1\n  bind unix@{} {}\n{}  log ring@r1 local0\n",
        stats_sock.display(),
        lf_sock.display(),
        bind,
        extra,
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

/// Wait up to five seconds for the socket `path` to listen while the child is alive.
fn wait_for_file(path: &Path, child: &mut std::process::Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return false;
        }
        if common::unix_listens(path) {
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

/// Send `cmd` to the stats socket and return what came back.
fn cli(sock: &Path, cmd: &str) -> String {
    let mut c = UnixStream::connect(sock).expect("connect cli");
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    writeln!(c, "{cmd}").expect("write");
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// V1: the UNIX socket is created with the bind's `mode`, `user` and `group` applied.
#[test]
fn v1_unix_bind_mode_user_group() {
    let dir = TempDir::new("v1");
    let (uid, gid) = current_uid_gid();
    let user = current_user();
    let group = current_group();
    assert!(!user.is_empty(), "current_user() returned empty");
    assert!(!group.is_empty(), "current_group() returned empty");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(
            &lf,
            &st,
            &format!("mode 640 user {user} group {group}"),
            "  backlog 64\n",
        ),
    )
    .expect("write cfg");
    let mut child = start(&cfg_path, dir.path());
    assert!(wait_for_file(&lf, &mut child), "row v1: timed out waiting for the log-forward socket");
    assert!(wait_for_file(&st, &mut child), "row v1: timed out waiting for the stats socket");
    assert_eq!(
        mode_of(&lf),
        0o640,
        "row v1: {} has mode {:04o}, want 0640",
        lf.display(),
        mode_of(&lf)
    );
    assert_eq!(
        owner_of(&lf),
        (uid, gid),
        "row v1: {} owner is {:?}, want ({uid}, {gid})",
        lf.display(),
        owner_of(&lf)
    );
    common::stop(&mut child);
}

/// V2: a syslog line sent to the socket is forwarded to the ring, which answers `show events`.
#[test]
fn v2_unix_bind_with_backlog_forwards_messages() {
    let dir = TempDir::new("v2");
    let (uid, gid) = current_uid_gid();
    let user = current_user();
    let group = current_group();
    assert!(!user.is_empty(), "current_user() returned empty");
    assert!(!group.is_empty(), "current_group() returned empty");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(
            &lf,
            &st,
            &format!("mode 640 user {user} group {group}"),
            "  backlog 64\n",
        ),
    )
    .expect("write cfg");
    let mut child = start(&cfg_path, dir.path());
    assert!(wait_for_file(&lf, &mut child), "row v2: timed out waiting for the log-forward socket");
    assert!(wait_for_file(&st, &mut child), "row v2: timed out waiting for the stats socket");
    let mut c = UnixStream::connect(&lf).expect("connect to the log-forward socket");
    c.write_all(b"<134>Jan  1 00:00:00 host app: lf-own-ok\n").expect("write syslog line");
    drop(c);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut out = String::new();
    while Instant::now() < deadline {
        out = cli(&st, "show events r1");
        if out.contains("lf-own-ok") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        out.contains("lf-own-ok"),
        "row v2: show events r1 did not contain the forwarded message: {out}"
    );
    common::stop(&mut child);
}

/// L1: `mode`, `uid`, `gid` and `backlog` on a UNIX bind load fine.
#[test]
fn l1_load_uid_gid_backlog() {
    let dir = TempDir::new("l1");
    let (uid, gid) = current_uid_gid();
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(
            &lf,
            &st,
            &format!("mode 600 uid {uid} gid {gid}"),
            "  backlog 64\n",
        ),
    )
    .expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 0, "row l1: rc {rc}, want 0\n{stderr}");
}

/// L2: `user` and `group` on a UNIX bind load fine.
#[test]
fn l2_load_user_group() {
    let dir = TempDir::new("l2");
    let user = current_user();
    let group = current_group();
    assert!(!user.is_empty(), "current_user() returned empty");
    assert!(!group.is_empty(), "current_group() returned empty");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(&lf, &st, &format!("user {user} group {group}"), ""),
    )
    .expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 0, "row l2: rc {rc}, want 0\n{stderr}");
}

/// L3: an unknown `user` on a UNIX bind is refused.
#[test]
fn l3_load_unknown_user() {
    let dir = TempDir::new("l3");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(&lf, &st, "user nonexistent_user_xyz", ""),
    )
    .expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l3: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("unknown user name"),
        "row l3: stderr missing 'unknown user name': {stderr}"
    );
}

/// L4: `backlog` with no argument is refused.
#[test]
fn l4_load_backlog_missing_arg() {
    let dir = TempDir::new("l4");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(&lf, &st, "mode 600", "  backlog\n"),
    )
    .expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l4: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("expects an integer argument"),
        "row l4: stderr missing 'expects an integer argument': {stderr}"
    );
}


/// L5: `uid` with no value is refused.
#[test]
fn l5_load_uid_missing_value() {
    let dir = TempDir::new("l5");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg(&lf, &st, "uid", "")).expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l5: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("'uid' : missing value"),
        "row l5: stderr missing 'missing value': {stderr}"
    );
}

/// L6: `gid` with no value is refused.
#[test]
fn l6_load_gid_missing_value() {
    let dir = TempDir::new("l6");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg(&lf, &st, "gid", "")).expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l6: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("'gid' : missing value"),
        "row l6: stderr missing 'missing value': {stderr}"
    );
}

/// L7: `user` with no value is refused.
#[test]
fn l7_load_user_missing_value() {
    let dir = TempDir::new("l7");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg(&lf, &st, "user", "")).expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l7: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("'user' : missing user name"),
        "row l7: stderr missing 'missing user name': {stderr}"
    );
}

/// L8: `group` with no value is refused.
#[test]
fn l8_load_group_missing_value() {
    let dir = TempDir::new("l8");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg(&lf, &st, "group", "")).expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l8: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("'group' : missing group name"),
        "row l8: stderr missing 'missing group name': {stderr}"
    );
}

/// L9: an unknown `group` on a UNIX bind is refused.
#[test]
fn l9_load_unknown_group() {
    let dir = TempDir::new("l9");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(&lf, &st, "group nonexistent_group_xyz", ""),
    )
    .expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l9: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("unknown group name"),
        "row l9: stderr missing 'unknown group name': {stderr}"
    );
}

/// L10: an unsupported bind parameter on a UNIX socket is refused.
#[test]
fn l10_load_unknown_bind_parameter() {
    let dir = TempDir::new("l10");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg(&lf, &st, "foo", "")).expect("write cfg");
    let (rc, stderr) = load_cfg(&cfg_path, dir.path());
    assert_eq!(rc, 1, "row l10: rc {rc}, want 1\n{stderr}");
    assert!(
        stderr.contains("unknown keyword 'foo'"),
        "row l10: stderr missing 'unknown keyword': {stderr}"
    );
}

/// V3: a UNIX bind whose `chown` fails (a uid that does not exist) is refused at startup.
#[test]
fn v3_unix_bind_chown_failure() {
    let dir = TempDir::new("v3");
    let lf = dir.path().join("lf.sock");
    let st = dir.path().join("st.sock");
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(
        &cfg_path,
        cfg(&lf, &st, "uid 99999", ""),
    )
    .expect("write cfg");
    let mut child = start(&cfg_path, dir.path());
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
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
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    assert_eq!(status.code().unwrap_or(-1), 1, "row v3: rc {:?}, want 1\n{stderr}", status.code());
    assert!(
        stderr.contains("cannot change UNIX socket ownership"),
        "row v3: stderr missing 'cannot change UNIX socket ownership': {stderr}"
    );
}
