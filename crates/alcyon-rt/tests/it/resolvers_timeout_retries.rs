// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `resolve_retries` and `timeout resolve` / `timeout retry` in a `resolvers` section are
//! refused when they are null or non-positive (HAProxy 3.5-dev14, measured on
//! `/var/tmp/ibex-oracles/dev14/haproxy`, 2026-12-08):
//!
//! - `resolve_retries 0` and `resolve_retries -1` are refused with
//!   `'resolve_retries' expects a strictly positive integer as argument (was '<raw>').`
//! - `timeout resolve 0s` and `timeout retry 0s` are refused with
//!   `<timeout resolve> must not be null.` / `<timeout retry> must not be null.`
//!
//! `resolve_retries 3`, `timeout resolve 1s` and `timeout retry 1s` are valid.
//!
//! One test per row, each running `-c -f` on the row's config. Set
//! `T281_ORACLE=/path/to/haproxy` to run the same rows against the oracle: every row
//! passes there.

use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cfg(line: &str) -> String {
    format!(
        "global\n    nbthread 1\nresolvers mydns\n    nameserver ns1 127.0.0.1:5353\n    {line}\ndefaults\n    mode http\n    timeout connect 1s\n    timeout client  1s\n    timeout server  1s\nfrontend fe\n    bind 127.0.0.1:18443\n    http-request return status 200\n"
    )
}

/// Runs the binary on `cfg`; returns `(exit_code, stderr)`.
fn run_check(cfg: &str) -> (i32, String) {
    let path: PathBuf = std::env::temp_dir().join(format!(
        "resolvers_timeout_retries_{}_{:x}.cfg",
        std::process::id(),
        cfg.bytes().fold(0u64, |h, b| h.wrapping_mul(1099511628211).wrapping_add(u64::from(b)))
    ));
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .args(["-c", "-f"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// One row: the config with `<line>` in the `resolvers` section must exit 1 and print
/// the expected message, or exit 0.
fn check(line: &str, expected: Option<&str>) {
    let (code, stderr) = run_check(&cfg(line));
    match expected {
        Some(msg) => {
            assert_eq!(code, 1, "`{line}` must be refused\nstderr: {stderr}");
            assert!(
                stderr.contains(msg),
                "`{line}` must print `{msg}`\nstderr: {stderr}"
            );
        }
        None => {
            assert_eq!(code, 0, "`{line}` must be valid\nstderr: {stderr}");
        }
    }
}

#[test]
fn resolve_retries_zero_is_refused() {
    check("resolve_retries 0", Some("'resolve_retries' expects a strictly positive integer as argument (was '0')."));
}

#[test]
fn resolve_retries_negative_is_refused() {
    check("resolve_retries -1", Some("'resolve_retries' expects a strictly positive integer as argument (was '-1')."));
}

#[test]
fn resolve_retries_three_is_valid() {
    check("resolve_retries 3", None);
}

#[test]
fn timeout_resolve_zero_is_refused() {
    check("timeout resolve 0s", Some("<timeout resolve> must not be null."));
}

#[test]
fn timeout_retry_zero_is_refused() {
    check("timeout retry 0s", Some("<timeout retry> must not be null."));
}

#[test]
fn timeout_resolve_one_second_is_valid() {
    check("timeout resolve 1s", None);
}

#[test]
fn timeout_retry_one_second_is_valid() {
    check("timeout retry 1s", None);
}
