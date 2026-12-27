// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Server-line errors use `'server <px>/<srv>'` and `[<file>:<line>]` prefix, as in HAProxy.
//!
//! Measured on `/var/tmp/ibex-oracles/dev36-1/haproxy` (HAProxy 3.6-dev1) with `-c -f`.
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn tmpdir(tag: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("servererr-{tag}-"))
        .tempdir_in("/tmp")
        .expect("tempdir")
}

/// `<bin> -c -f <cfg>`: the exit code and stderr.
fn check(dir: &Path, cfg: &str) -> (i32, String) {
    let path = dir.join("cfg.txt");
    std::fs::write(&path, cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("run");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn file_path(dir: &Path) -> String {
    dir.join("cfg.txt").display().to_string()
}

/// S1: `listen l` / `server s 127.0.0.1:1 bogus`.
fn s1() -> (i32, String) {
    let dir = tmpdir("s1");
    let (code, err) = check(dir.path(), "listen l\n  bind 127.0.0.1:12345\n  server s 127.0.0.1:1 bogus\n");
    let f = file_path(dir.path());
    assert_eq!(code, 1, "{err}");
    assert!(err.contains(&format!("[{f}:3] : 'server l/s' : unknown keyword 'bogus'.")), "{err}");
    (code, err)
}

/// S2: `backend b` / `server s 127.0.0.1:1 bogus`.
fn s2() -> (i32, String) {
    let dir = tmpdir("s2");
    let (code, err) = check(dir.path(), "backend b\n  server s 127.0.0.1:1 bogus\n");
    let f = file_path(dir.path());
    assert_eq!(code, 1, "{err}");
    assert!(err.contains(&format!("[{f}:2] : 'server b/s' : unknown keyword 'bogus'.")), "{err}");
    (code, err)
}

/// S3: invalid argument on a known server keyword (`observe bogus`, `log-proto bogus`).
fn s3() -> (i32, String) {
    let dir = tmpdir("s3");
    let (code, err) = check(dir.path(), "backend b\n  server s 127.0.0.1:1 observe bogus\n  server t 127.0.0.1:1 log-proto bogus\n");
    let f = file_path(dir.path());
    assert_eq!(code, 1, "{err}");
    assert!(err.contains(&format!("[{f}:2] : 'server b/s' : 'observe' expects one of 'none', 'layer4', 'layer7' but got 'bogus'.")), "{err}");
    assert!(err.contains(&format!("[{f}:3] : 'server b/t' : 'log-proto' expects one of 'legacy' or 'octet-count' but got 'bogus'.")), "{err}");
    (code, err)
}

/// S4: `default-server bogus` in `backend b` and in `defaults`.
fn s4_backend() -> (i32, String) {
    let dir = tmpdir("s4b");
    let (code, err) = check(dir.path(), "backend b\n  default-server bogus\n");
    let f = file_path(dir.path());
    assert_eq!(code, 1, "{err}");
    assert!(err.contains(&format!("[{f}:2] : unknown keyword 'bogus'. Hint: no address was expected for this server.")), "{err}");
    (code, err)
}

fn s4_defaults() -> (i32, String) {
    let dir = tmpdir("s4d");
    let (code, err) = check(dir.path(), "defaults\n  default-server bogus\n");
    let f = file_path(dir.path());
    assert_eq!(code, 1, "{err}");
    assert!(err.contains(&format!("[{f}:2] : unknown keyword 'bogus'. Hint: no address was expected for this server.\n")), "{err}");
    (code, err)
}

/// S5: `server-template s 1-2 127.0.0.1:1 bogus`.
fn s5() -> (i32, String) {
    let dir = tmpdir("s5");
    let (code, err) = check(dir.path(), "backend b\n  server-template s 1-2 127.0.0.1:1 bogus\n");
    let f = file_path(dir.path());
    assert_eq!(code, 1, "{err}");
    assert!(err.contains(&format!("[{f}:2] : 'server-template b/s' : unknown keyword 'bogus'.")), "{err}");
    (code, err)
}

#[test]
fn s1_listen_server_prefix() { s1(); }

#[test]
fn s2_backend_server_prefix() { s2(); }

#[test]
fn s3_known_keyword_arg_prefix() { s3(); }

#[test]
fn s4_default_server_hint() { s4_backend(); s4_defaults(); }

#[test]
fn s5_server_template_prefix() { s5(); }
