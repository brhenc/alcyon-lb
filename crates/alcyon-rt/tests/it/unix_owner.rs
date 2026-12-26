// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! UNIX socket owner and mode on the three listeners that are not proxy `bind` lines:
//! the `stats socket` (global), the master CLI (`-S`), and a `log-forward` UNIX `bind`.
//! Every one goes through the same bind-temporary / change owner and mode / rename
//! sequence as a proxy `bind`, so the socket never appears at its final path with the
//! umask's mode, and a failed change is fatal at startup (rows U1-U7, measured on
//! HAProxy 3.6-dev1).
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same tests against HAProxy.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The uid/gid of the user running the test, read from `/proc/self/status`.
fn current_uid_gid() -> (u32, u32) {
    let mut uid = 0u32;
    let mut gid = 0u32;
    for line in std::fs::read_to_string("/proc/self/status").expect("status").lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().unwrap().parse().unwrap();
        }
        if let Some(v) = line.strip_prefix("Gid:") {
            gid = v.split_whitespace().next().unwrap().parse().unwrap();
        }
    }
    (uid, gid)
}

/// The login name of the current uid, from `/etc/passwd`.
fn current_user() -> String {
    let uid_s = current_uid_gid().0.to_string();
    std::fs::read_to_string("/etc/passwd")
        .expect("passwd")
        .lines()
        .find(|l| l.split(':').nth(2) == Some(&uid_s))
        .and_then(|l| l.split(':').next())
        .expect("current user in /etc/passwd")
        .to_string()
}

fn mode_of(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).expect("stat socket").mode() & 0o777
}

fn owner_of(path: &std::path::Path) -> (u32, u32) {
    let m = std::fs::metadata(path).expect("stat socket");
    (m.uid(), m.gid())
}

/// Starts the binary on a config in `dir`, waits for `sock` to appear, and returns the
/// child (the caller stops it). Panics if the socket never appears.
fn start_waiting(cfg_text: &str, dir: &std::path::Path, sock: &std::path::Path) -> common::Alcyon {
    let cfg = dir.join("c.cfg");
    std::fs::write(&cfg, cfg_text).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    let end = Instant::now() + Duration::from_secs(15);
    while !sock.exists() {
        assert!(Instant::now() < end, "socket {} never appeared", sock.display());
        std::thread::sleep(Duration::from_millis(50));
    }
    child
}

/// U1: `stats socket <dir>/s mode 600` starts and the socket is mode 0600.
#[test]
fn u1_stats_socket_mode() {
    let dir = TempDir::new().expect("temp dir");
    let sock = dir.path().join("s");
    let mut child = start_waiting(
        &format!("global\n  stats socket {} mode 600\n", sock.display()),
        dir.path(),
        &sock,
    );
    assert_eq!(mode_of(&sock), 0o600);
    common::stop(&mut child);
}

/// U2: `stats socket <dir>/s uid <uid> gid <gid> mode 640` starts; owner and mode.
#[test]
fn u2_stats_socket_uid_gid_mode() {
    let dir = TempDir::new().expect("temp dir");
    let sock = dir.path().join("s");
    let (uid, gid) = current_uid_gid();
    let mut child = start_waiting(
        &format!(
            "global\n  stats socket {} uid {uid} gid {gid} mode 640\n",
            sock.display()
        ),
        dir.path(),
        &sock,
    );
    assert_eq!(owner_of(&sock), (uid, gid));
    assert_eq!(mode_of(&sock), 0o640);
    common::stop(&mut child);
}

/// U3: `stats socket <dir>/s user <user> mode 660` starts; owner is the current uid.
#[test]
fn u3_stats_socket_user_mode() {
    let dir = TempDir::new().expect("temp dir");
    let sock = dir.path().join("s");
    let mut child = start_waiting(
        &format!(
            "global\n  stats socket {} user {} mode 660\n",
            sock.display(),
            current_user()
        ),
        dir.path(),
        &sock,
    );
    assert_eq!(owner_of(&sock).0, current_uid_gid().0);
    assert_eq!(mode_of(&sock), 0o660);
    common::stop(&mut child);
}

/// U4: `unix-bind mode 600` in global does not reach the stats socket: with no `mode`
/// of its own the socket keeps `0o777 & !umask` (0755 under umask 022).
#[test]
fn u4_unix_bind_defaults_do_not_reach_stats_socket() {
    let dir = TempDir::new().expect("temp dir");
    let sock = dir.path().join("s");
    let mut child = start_waiting(
        &format!("global\n  unix-bind mode 600\n  stats socket {}\n", sock.display()),
        dir.path(),
        &sock,
    );
    let got = mode_of(&sock);
    common::stop(&mut child);
    assert_ne!(got, 0o600, "the stats socket took the unix-bind default");
    // The child inherits this process's umask; read it rather than assume 022.
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    let umask = status
        .lines()
        .find_map(|l| l.strip_prefix("Umask:"))
        .map(|v| u32::from_str_radix(v.trim(), 8).expect("umask"))
        .expect("Umask line");
    let want = 0o777 & !umask;
    assert_eq!(got, want, "the stats socket mode is {got:o}, expected {want:o} under umask {umask:03o}");
}

/// U5: a gid the test user is not in refuses the start: the ownership error and the
/// path are on stderr, and no socket is left at the final path.
#[test]
fn u5_stats_socket_bad_gid_refuses_start() {
    if current_uid_gid().0 == 0 {
        // Root can chown to any gid: the row only makes sense unprivileged.
        return;
    }
    let dir = TempDir::new().expect("temp dir");
    let sock = dir.path().join("s");
    let cfg = dir.path().join("c.cfg");
    std::fs::write(
        &cfg,
        format!("global\n  stats socket {} gid 0\n", sock.display()),
    )
    .expect("write cfg");
    let out = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn")
        .wait_with_output()
        .expect("wait");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success(), "the start must fail, stderr: {err}");
    assert!(
        err.contains("cannot change UNIX socket ownership (Operation not permitted)")
            || err.contains("cannot change UNIX socket ownership (Invalid argument)"),
        "stderr: {err}"
    );
    assert!(err.contains(&sock.display().to_string()), "stderr: {err}");
    assert!(!sock.exists(), "no socket may be left at {}", sock.display());
}

/// U6: a `log-forward` UNIX `bind` with `mode 600` starts and the socket is 0600.
#[test]
fn u6_log_forward_bind_mode() {
    let dir = TempDir::new().expect("temp dir");
    let lf = dir.path().join("l");
    let stats = dir.path().join("s");
    let text = format!(
        "global\n  thread-groups 1\n  stats socket {stats} mode 600 level admin\n\
         defaults\n  timeout client 2s\n\
         ring r1\n  size 1024\n\
         log-forward lf1\n  bind unix@{lf} mode 600\n  log ring@r1 local0\n",
        stats = stats.display(),
        lf = lf.display(),
    );
    let mut child = start_waiting(&text, dir.path(), &lf);
    assert_eq!(mode_of(&lf), 0o600);
    common::stop(&mut child);
}

/// Writes a configuration for the `-S` rows in `dir` and starts it under a master with
/// `-S <dir>/m,<opts>`.
fn start_master(dir: &std::path::Path, opts: &str) -> common::Alcyon {
    let cfg = dir.join("c.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\n  maxconn 100\ndefaults\n  mode http\n  timeout connect 10\n  timeout client 10\n  timeout server 10\nfrontend f\n  bind {}/fe.sock\n",
            dir.display()
        ),
    )
    .expect("write cfg");
    Command::new(bin())
        .arg("-W")
        .arg("-S")
        .arg(format!("{},{opts}", dir.join("m").display()))
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("err")).expect("stderr file"))
        .spawn()
        .map(common::Alcyon)
        .expect("spawn master")
}

/// Starts with `-S <dir>/m,<opts>` and returns the socket's owner and mode while it runs.
fn master_socket(opts: &str) -> ((u32, u32), u32) {
    let dir = TempDir::new().expect("temp dir");
    let mut child = start_master(dir.path(), opts);
    let sock = dir.path().join("m");
    let end = Instant::now() + Duration::from_secs(30);
    // The worker's own socket too: HAProxy's master misses a stop that comes before it is up.
    while !sock.exists() || !dir.path().join("fe.sock").exists() {
        let err = std::fs::read_to_string(dir.path().join("err")).unwrap_or_default();
        assert!(child.try_wait().expect("try_wait").is_none(), "-S m,{opts} did not start: {err}");
        assert!(Instant::now() < end, "socket {} never appeared: {err}", sock.display());
        std::thread::sleep(Duration::from_millis(50));
    }
    let got = (owner_of(&sock), mode_of(&sock));
    common::stop(&mut child);
    got
}

/// U7: `-W -S <dir>/m,mode,600` starts and the master CLI socket is 0600.
#[test]
fn u7_master_cli_mode() {
    assert_eq!(master_socket("mode,600").1, 0o600);
}

/// U8 (C0419): `uid` and `gid` of `-S` are read with `atol`: the leading number, whatever
/// follows it, cut to 32 bits; -1 leaves the owner alone.
#[test]
fn u8_master_cli_uid_gid_are_atol() {
    let me = current_uid_gid();
    let (uid, gid) = me;
    for opts in [
        format!("uid,{uid}"),
        format!("uid,{uid}abc"),
        format!("gid,{gid}x"),
        format!("uid, {uid},gid,+{gid}"),
        format!("gid,{}", (1u64 << 32) + u64::from(gid)),
        "uid,-1x".to_string(),
    ] {
        assert_eq!(master_socket(&opts).0, me, "-S m,{opts}");
    }
}

/// The alerts of a `-S <dir>/m,<opts>` that must exit 1, less the PID; `{m}` is the socket.
fn master_refused(opts: &str) -> Vec<String> {
    let dir = TempDir::new().expect("temp dir");
    let mut child = start_master(dir.path(), opts);
    let status = child.wait().expect("wait");
    let err = std::fs::read_to_string(dir.path().join("err")).expect("stderr");
    assert_eq!(status.code(), Some(1), "-S m,{opts}: {err}");
    assert!(!dir.path().join("m").exists(), "-S m,{opts}: a socket is left");
    let m = dir.path().join("m").display().to_string();
    // The oracle's worker may add its own alert about the sockpair when the master goes first.
    err.lines()
        .filter(|l| l.starts_with("[ALERT]") && !l.contains("Cannot transfer connection fd"))
        .map(|l| l.split_once(") : ").expect("a PID in the alert").1.replace(&m, "{m}"))
        .collect()
}

/// U9 (C0419): a word with no number is 0, root, whom an ordinary user cannot give the socket
/// to: the bind fails as any other does.
#[test]
fn u9_master_cli_uid_without_a_number_is_root() {
    if current_uid_gid().0 == 0 {
        return;
    }
    for opts in ["uid,abc", "gid,abc", "uid,0"] {
        let err = master_refused(opts);
        assert_eq!(
            err.len(),
            2,
            "-S m,{opts}"
        );
        assert!(
            err[0].contains("cannot change UNIX socket ownership (Operation not permitted)")
                || err[0].contains("cannot change UNIX socket ownership (Invalid argument)"),
            "stderr: {err:?}"
        );
        assert_eq!(
            err[1],
            "[haproxy.main()] Some protocols failed to start their listeners! Exiting.",
            "-S m,{opts}"
        );
    }
}

/// U10 (C0419): no word at all is still an error, before anything is bound.
#[test]
fn u10_master_cli_uid_needs_a_value() {
    for kw in ["uid", "gid"] {
        assert_eq!(master_refused(kw), [format!("'{{m}} {kw}' : ''{kw}' : missing value'"), "Can't create the master's CLI.".to_string()]);
    }
}

/// U11 (C0419): `stats socket` in `global` reads its `uid` the same way.
#[test]
fn u11_stats_socket_uid_is_atol() {
    let me = current_uid_gid();
    let dir = TempDir::new().expect("temp dir");
    let sock = dir.path().join("s");
    let mut child = start_waiting(
        &format!(
            "global\n  stats socket {} uid {}abc gid {}x\ndefaults\n  timeout client 2s\nfrontend f\n  bind {}/fe.sock\n",
            sock.display(),
            me.0,
            me.1,
            dir.path().display()
        ),
        dir.path(),
        &sock,
    );
    assert_eq!(owner_of(&sock), me);
    common::stop(&mut child);
}

/// U12: the master's own directory, in `TMPDIR`, cannot be made: it does not start. (`HAProxy`
/// makes none, so there is nothing to run on it.)
#[test]
fn u12_master_without_its_private_directory() {
    if std::env::var_os("T281_ORACLE").is_some() {
        return;
    }
    let dir = TempDir::new().expect("temp dir");
    let cfg = dir.path().join("c.cfg");
    std::fs::write(&cfg, format!("defaults\n  mode http\nfrontend f\n  bind {}/fe.sock\n", dir.path().display())).expect("write cfg");
    let out = Command::new(bin())
        .env("TMPDIR", dir.path().join("absent"))
        .args(["-W", "-S"])
        .arg(dir.path().join("m"))
        .arg("-f")
        .arg(&cfg)
        .output()
        .expect("run the master");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("Can't create the master's CLI."), "{err}");
}
