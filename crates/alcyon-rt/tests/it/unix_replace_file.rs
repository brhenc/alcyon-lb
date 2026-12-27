// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! C0413-UNIXREPLACEFILE: a UNIX socket bound where something else already is, as HAProxy's
//! `sock_unix_bind_receiver` does it, on each kind of listener that binds one: the
//! `stats socket`, a proxy `bind unix@`, a `log-forward` `bind unix@` and the master CLI
//! (`-W -S`). Measured on HAProxy 3.6-dev1-c28e778eb:
//!
//! * a regular file, a symlink or a FIFO at the path is replaced by the socket (a symlink's
//!   target is untouched);
//! * a regular file at the temporary name `<path>.<pid>.tmp` is removed;
//! * a directory at the path is refused with `error when trying to preserve previous UNIX
//!   socket (Operation not permitted)`, and a directory at `<path>.<pid>.tmp` or
//!   `<path>.<pid>.bak` with `error when trying to unlink previous UNIX socket (Is a
//!   directory)`: exit 1, and what was at the path stays.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every test against `HAProxy`.

use crate::common;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEFAULTS: &str =
    "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

#[derive(Clone, Copy, Debug)]
enum Kind {
    Stats,
    Bind,
    LogForward,
    Master,
}
const KINDS: [Kind; 4] = [Kind::Stats, Kind::Bind, Kind::LogForward, Kind::Master];

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn tmpdir() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("urf-").tempdir_in("/tmp").expect("tempdir")
}

fn is_socket(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

/// Starts the proxy with a `kind` listener on `sock`, after `prep` ran in the same process
/// (a shell that then `exec`s the proxy, so `$$` in `prep` is the proxy's pid). Returns
/// `None` once `sock` is a socket (the proxy is then stopped), or the exit code and stderr.
fn start(dir: &Path, kind: Kind, sock: &Path, prep: &str) -> Option<(i32, String)> {
    let s = sock.display();
    let listen = format!("listen l\n  bind 127.0.0.1:{}\n", common::reserve_port());
    let (cfg, args) = match kind {
        Kind::Stats => (format!("global\n  stats socket {s}\n{DEFAULTS}{listen}"), String::new()),
        Kind::Bind => (format!("{DEFAULTS}listen l\n  bind unix@{s}\n"), String::new()),
        Kind::LogForward => (
            format!("{DEFAULTS}log-forward lf\n  bind unix@{s}\n  log 127.0.0.1:514 local0\n{listen}"),
            String::new(),
        ),
        Kind::Master => (format!("{DEFAULTS}{listen}"), format!("-W -S '{s}'")),
    };
    let cfg_path = dir.join("cfg.txt");
    let err_path = dir.join("stderr.txt");
    std::fs::write(&cfg_path, cfg).unwrap();
    let mut child = common::Alcyon(
        Command::new("sh")
            .arg("-c")
            .arg(format!("{prep} exec '{}' {args} -f '{}'", bin(), cfg_path.display()))
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&err_path).unwrap())
            .spawn()
            .expect("spawn"),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(st) = child.try_wait().expect("wait") {
            let err = std::fs::read(&err_path).unwrap();
            return Some((st.code().unwrap_or(-1), String::from_utf8_lossy(&err).into_owned()));
        }
        if is_socket(sock) {
            // Past the bind: let the start finish before the soft stop.
            std::thread::sleep(Duration::from_millis(300));
            common::stop(&mut child);
            return None;
        }
        assert!(Instant::now() < deadline, "{kind:?}: neither bound nor exited");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Entries of `dir` next to `sock` that are named after it (`.tmp`, `.bak`).
fn leftovers(sock: &Path) -> Vec<PathBuf> {
    let prefix = format!("{}.", sock.file_name().unwrap().to_string_lossy());
    std::fs::read_dir(sock.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(&prefix))
        .collect()
}

#[test]
fn a_file_a_symlink_or_a_fifo_at_the_path_is_replaced() {
    for kind in KINDS {
        let dir = tmpdir();
        let target = dir.path().join("target");
        std::fs::write(&target, "keep\n").unwrap();
        let (reg, link, fifo) = (dir.path().join("reg"), dir.path().join("link"), dir.path().join("fifo"));
        std::fs::write(&reg, "data\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        for sock in [&reg, &link, &fifo] {
            assert_eq!(start(dir.path(), kind, sock, ""), None, "{kind:?} {}", sock.display());
            assert_eq!(leftovers(sock), Vec::<PathBuf>::new(), "{kind:?}");
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep\n", "{kind:?}: symlink target");
    }
}

#[test]
fn a_file_at_the_temporary_name_is_removed() {
    for kind in KINDS {
        let dir = tmpdir();
        let sock = dir.path().join("s");
        let prep = format!("echo x > '{}'.$$.tmp;", sock.display());
        assert_eq!(start(dir.path(), kind, &sock, &prep), None, "{kind:?}");
        assert_eq!(leftovers(&sock), Vec::<PathBuf>::new(), "{kind:?}");
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD reports another error for unlink() of a directory")]
fn a_directory_in_the_way_is_refused_and_the_path_kept() {
    for kind in KINDS {
        let dir = tmpdir();
        let refused = |sock: &Path, prep: &str, why: &str| {
            let (code, err) = start(dir.path(), kind, sock, prep)
                .unwrap_or_else(|| panic!("{kind:?} {}: started", sock.display()));
            assert_eq!(code, 1, "{kind:?}: {err}");
            let want = format!("protocol unix_stream: {why} [{}].", sock.display());
            assert!(err.contains(&want), "{kind:?}: want {want:?}\n{err}");
        };
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        refused(&sub, "", "error when trying to preserve previous UNIX socket (Operation not permitted)");
        assert!(sub.is_dir(), "{kind:?}");
        assert_eq!(leftovers(&sub), Vec::<PathBuf>::new(), "{kind:?}");

        for ext in ["tmp", "bak"] {
            let file = dir.path().join(format!("file-{ext}"));
            std::fs::write(&file, "data\n").unwrap();
            let prep = format!("mkdir '{}'.$$.{ext};", file.display());
            refused(&file, &prep, "error when trying to unlink previous UNIX socket (Is a directory)");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "data\n", "{kind:?} {ext}");
        }
    }
}
