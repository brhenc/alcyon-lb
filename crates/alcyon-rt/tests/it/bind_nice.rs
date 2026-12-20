// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// LICENSE for the full text.
//!
//! The `bind ... nice <n>` keyword (T281).
//!
//! HAProxy parses `nice` in `-1024..=1024` (`bind_parse_nice`, src/listener.c): the
//! argument is `atol`'d (so "abc" reads as 0), and a value outside the range is refused
//! with `'nice' : invalid value <v>, allowed range is -1024..1024`. A missing value is
//! refused with `'nice' : missing value`.
//!
//! These are load checks: `<bin> -c -f <config>`. Run with `T281_ORACLE` set to the
//! HAProxy oracle to check the same rows against it.

use std::io::Write;
use std::process::{Command, Output};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run `bin() -c -f <path>`; returns (exit code, combined stdout+stderr).
fn check_config(config: &str) -> (Option<i32>, String) {
    let mut path = NamedTempFile::new().expect("tempfile");
    path.write_all(config.as_bytes()).expect("write config");
    let out: Output = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(path.path())
        .output()
        .expect("run -c");
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

fn config_with_nice(nice_line: &str) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n\
         frontend f\n  bind 127.0.0.1:14443 nice {nice_line}\n  default_backend b\nbackend b\n  server s1 127.0.0.1:14444\n"
    )
}

#[test]
fn nice_load_checks() {
    // L1: `nice -1024` is valid.
    let (code, out) = check_config(&config_with_nice("-1024"));
    assert!(code == Some(0), "nice -1024 refused: {out}");

    // L2: `nice 0` and `nice 1024` are valid.
    for v in ["0", "1024"] {
        let (code, out) = check_config(&config_with_nice(v));
        assert!(code == Some(0), "nice {v} refused: {out}");
    }

    // L3: `nice abc` is valid (`atol` yields 0).
    let (code, out) = check_config(&config_with_nice("abc"));
    assert!(code == Some(0), "nice abc refused: {out}");

    // L4: `nice -1025` is refused.
    let (code, out) = check_config(&config_with_nice("-1025"));
    assert!(code.is_some_and(|c| c != 0), "nice -1025 was accepted: {out}");
    assert!(
        out.contains("'nice' : invalid value -1025, allowed range is -1024..1024"),
        "L4 message: {out}"
    );

    // L5: `nice 1025` is refused.
    let (code, out) = check_config(&config_with_nice("1025"));
    assert!(code.is_some_and(|c| c != 0), "nice 1025 was accepted: {out}");
    assert!(
        out.contains("'nice' : invalid value 1025, allowed range is -1024..1024"),
        "L5 message: {out}"
    );

    // L6: a missing value is refused.
    let (code, out) = check_config(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n\
         frontend f\n  bind 127.0.0.1:14443 nice\n  default_backend b\nbackend b\n  server s1 127.0.0.1:14444\n",
    );
    assert!(code.is_some_and(|c| c != 0), "nice with no value was accepted: {out}");
    assert!(out.contains("'nice' : missing value"), "L6 message: {out}");
}
