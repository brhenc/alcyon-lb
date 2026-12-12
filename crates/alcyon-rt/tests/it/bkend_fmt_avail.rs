// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! `http-request` `%[...]` format strings: the `SMP_USE_BKEND` fetches (`be_id`, `be_name`,
//! the `be_*_timeout`/`be_max_retries` and `cur_*_timeout`/`cur_max_retries` fetches) are
//! refused in a frontend (which has no backend capability) and accepted in a `listen` and a
//! backend (which have it), in `HAProxy`'s words.
//!
//! Measured on the oracle (3.5-dev11) with `<bin> -c -f t.cfg`, the file being named
//! `t.cfg` in a temporary directory the test chdir's into. `RULE` sits on line 10 of the
//! frontend, line 13 of the backend and line 18 of the listen; the other two are replaced
//! by `#`.
//!
//! With `T281_ORACLE=<haproxy>` the very same rows run against HAProxy itself.

use crate::common;
use std::process::Command;

/// The configuration, with `rule` on line 10 (frontend), `rule2` on line 13 (backend) and
/// `rule3` on line 18 (listen).
fn config(port: u16, rule: &str, rule2: &str, rule3: &str) -> String {
    format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:{p}\n\
         \x20 {rule}\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 {rule2}\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:{p2}\n\
         \x20 {rule3}\n\
         \x20 server s2 127.0.0.1:1\n",
        p = port,
        p2 = port + 1,
        rule = rule,
        rule2 = rule2,
        rule3 = rule3,
    )
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Run `<bin> -c -f t.cfg` with `rule` on line 10, `rule2` on line 13 and `rule3` on line 18,
/// and return `(stdout, stderr, exit_ok)`.
fn run(rule: &str, rule2: &str, rule3: &str) -> (String, String, bool) {
    let port = common::reserve_port();
    let cfg = config(port, rule, rule2, rule3);
    let dir = std::env::temp_dir().join(format!(
        "bkend-fmt-avail-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("t.cfg"), &cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg("t.cfg")
        .current_dir(&dir)
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
        out.status.success(),
    )
}

/// A refusal: the configuration must exit non-zero and stderr must contain the quoted text.
fn expect_refusal(rule: &str, rule2: &str, rule3: &str, fetch: &str, part: &str) {
    let (out, err, ok) = run(rule, rule2, rule3);
    let want = format!(
        "sample fetch <{fetch}> may not be reliably used here because it needs '{part}' which is not available here"
    );
    assert!(
        !ok,
        "{rule} on line 10: expected the configuration to be refused, got:\n{err}{out}"
    );
    assert!(
        err.contains(&want),
        "{rule} on line 10: stderr must contain {want:?}, got:\n{err}"
    );
}

/// An acceptance: the configuration must load.
fn expect_accept(rule: &str, rule2: &str, rule3: &str) {
    let (out, err, ok) = run(rule, rule2, rule3);
    assert!(
        ok,
        "{rule} on line 10: expected the configuration to load, got:\n{err}{out}"
    );
}

// ---------------------------------------------------------------------------
// The refusals: `SMP_USE_BKEND` fetches in a frontend's `http-request` format.
// ---------------------------------------------------------------------------

/// E1: `be_tarpit_timeout` in a frontend.
#[test]
fn e1_frontend_be_tarpit_timeout() {
    expect_refusal(
        "http-request return status 200 hdr x-v \"%[be_tarpit_timeout]\"",
        "#",
        "#",
        "be_tarpit_timeout",
        "backend",
    );
}

/// E2: `be_connect_timeout` in a frontend.
#[test]
fn e2_frontend_be_connect_timeout() {
    expect_refusal(
        "http-request return status 200 hdr x-v \"%[be_connect_timeout]\"",
        "#",
        "#",
        "be_connect_timeout",
        "backend",
    );
}

/// E3: `be_server_timeout` in a frontend.
#[test]
fn e3_frontend_be_server_timeout() {
    expect_refusal(
        "http-request return status 200 hdr x-v \"%[be_server_timeout]\"",
        "#",
        "#",
        "be_server_timeout",
        "backend",
    );
}

/// E4: `be_max_retries` in a frontend.
#[test]
fn e4_frontend_be_max_retries() {
    expect_refusal(
        "http-request return status 200 hdr x-v \"%[be_max_retries]\"",
        "#",
        "#",
        "be_max_retries",
        "backend",
    );
}

/// E5: `cur_connect_timeout` in a frontend.
#[test]
fn e5_frontend_cur_connect_timeout() {
    expect_refusal(
        "http-request return status 200 hdr x-v \"%[cur_connect_timeout]\"",
        "#",
        "#",
        "cur_connect_timeout",
        "backend",
    );
}

/// E6: `cur_server_timeout` in a frontend.
#[test]
fn e6_frontend_cur_server_timeout() {
    expect_refusal(
        "http-request return status 200 hdr x-v \"%[cur_server_timeout]\"",
        "#",
        "#",
        "cur_server_timeout",
        "backend",
    );
}

// ---------------------------------------------------------------------------
// The acceptances and the regression guards.
// ---------------------------------------------------------------------------

/// A1: `be_id` in a `listen`.
#[test]
fn a1_listen_be_id() {
    expect_accept(
        "#",
        "#",
        "http-request return status 200 hdr x-v \"%[be_id]\"",
    );
}

/// A2: `be_name` in a `listen`.
#[test]
fn a2_listen_be_name() {
    expect_accept(
        "#",
        "#",
        "http-request return status 200 hdr x-v \"%[be_name]\"",
    );
}

/// A3: `be_id` in a frontend.
#[test]
fn a3_frontend_be_id() {
    expect_refusal(
        "http-request return status 200 hdr x-v \"%[be_id]\"",
        "#",
        "#",
        "be_id",
        "backend",
    );
}

/// A4: `be_tarpit_timeout` in a `listen`.
#[test]
fn a4_listen_be_tarpit_timeout() {
    expect_accept(
        "#",
        "#",
        "http-request return status 200 hdr x-v \"%[be_tarpit_timeout]\"",
    );
}

/// A5: `be_tarpit_timeout` in a backend.
#[test]
fn a5_backend_be_tarpit_timeout() {
    expect_accept(
        "#",
        "http-request return status 200 hdr x-v \"%[be_tarpit_timeout]\"",
        "#",
    );
}
