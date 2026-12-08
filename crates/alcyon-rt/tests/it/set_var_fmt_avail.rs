// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! `tcp-request`/`tcp-response` `set-var-fmt`: the `%[...]` expressions of the format are
//! checked for fetch availability at load, in HAProxy's words.
//!
//! Measured on the oracle (3.5-dev11) with `<bin> -c -f t.cfg`, the file being named
//! `t.cfg` in a temporary directory the test chdir's into. `RULE` sits on line 10 of the
//! frontend and `RULE2` on line 13 of the backend; the other one is replaced by `#`.
//!
//! With `T281_ORACLE=<haproxy>` the very same rows run against HAProxy itself.

use crate::common;
use std::process::Command;

/// The configuration, with `rule` on line 10 (frontend) and `rule2` on line 13 (backend).
fn config(port: u16, rule: &str, rule2: &str) -> String {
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
         \x20 server s1 127.0.0.1:1\n",
        p = port,
        rule = rule,
        rule2 = rule2,
    )
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Run `<bin> -c -f t.cfg` with `rule` on line 10 and `rule2` on line 13, and return
/// `(stdout, stderr, exit_ok)`.
fn run(rule: &str, rule2: &str) -> (String, String, bool) {
    let port = common::reserve_port();
    let cfg = config(port, rule, rule2);
    let dir = std::env::temp_dir().join(format!(
        "set-var-fmt-avail-{}-{}",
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
fn expect_refusal(rule: &str, rule2: &str, fetch: &str, part: &str) {
    let (out, err, ok) = run(rule, rule2);
    let want = format!("sample fetch <{fetch}> may not be reliably used here because it needs '{part}' which is not available here");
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
fn expect_accept(rule: &str, rule2: &str) {
    let (out, err, ok) = run(rule, rule2);
    assert!(ok, "{rule} on line 10: expected the configuration to load, got:\n{err}{out}");
}

// ---------------------------------------------------------------------------
// The refusals.
// ---------------------------------------------------------------------------

/// E1: a request fetch in `tcp-request connection`.
#[test]
fn e1_conn_req_hdr() {
    expect_refusal(
        "tcp-request connection set-var-fmt(txn.x) \"%[req.hdr(host)]\"",
        "#",
        "req.hdr",
        "HTTP request headers",
    );
}

/// E2: a response fetch in `tcp-request connection`.
#[test]
fn e2_conn_res_hdr() {
    expect_refusal(
        "tcp-request connection set-var-fmt(txn.x) \"%[res.hdr(x)]\"",
        "#",
        "res.hdr",
        "HTTP response headers",
    );
}

/// E3: a client-side connection fetch in `tcp-request connection`.
#[test]
fn e3_conn_ssl_fc() {
    expect_refusal(
        "tcp-request connection set-var-fmt(txn.x) \"%[ssl_fc]\"",
        "#",
        "ssl_fc",
        "client-side connection",
    );
}

/// E4: the leading fetch of a mixed format is what is refused.
#[test]
fn e4_conn_mixed_format() {
    expect_refusal(
        "tcp-request connection set-var-fmt(txn.x) \"prefix-%[src]-%[req.hdr(host)]\"",
        "#",
        "req.hdr",
        "HTTP request headers",
    );
}

/// E5: a request fetch in `tcp-request session`.
#[test]
fn e5_session_req_hdr() {
    expect_refusal(
        "tcp-request session set-var-fmt(txn.x) \"%[req.hdr(host)]\"",
        "#",
        "req.hdr",
        "HTTP request headers",
    );
}

/// E6: a response fetch in `tcp-request session`.
#[test]
fn e6_session_res_hdr() {
    expect_refusal(
        "tcp-request session set-var-fmt(txn.x) \"%[res.hdr(x)]\"",
        "#",
        "res.hdr",
        "HTTP response headers",
    );
}

/// E7: a response fetch in `tcp-request content`.
#[test]
fn e7_content_res_hdr() {
    expect_refusal(
        "tcp-request content set-var-fmt(txn.x) \"%[res.hdr(x)]\"",
        "#",
        "res.hdr",
        "HTTP response headers",
    );
}

/// E8: a server fetch in `tcp-request content` of a backend.
#[test]
fn e8_backend_content_srv_id() {
    expect_refusal(
        "#",
        "tcp-request content set-var-fmt(txn.x) \"%[srv_id]\"",
        "srv_id",
        "server",
    );
}

/// E9: a backend fetch in `tcp-request content` of a frontend.
#[test]
fn e9_frontend_content_be_id() {
    expect_refusal(
        "tcp-request content set-var-fmt(txn.x) \"%[be_id]\"",
        "#",
        "be_id",
        "backend",
    );
}

/// E10: a request fetch in `tcp-response content`.
#[test]
fn e10_backend_response_req_hdr() {
    expect_refusal(
        "#",
        "tcp-response content set-var-fmt(txn.x) \"%[req.hdr(host)]\"",
        "req.hdr",
        "HTTP request headers",
    );
}

// ---------------------------------------------------------------------------
// The acceptances: valid fetches must not be over-refused.
// ---------------------------------------------------------------------------

/// A1: `src` in `tcp-request connection`.
#[test]
fn a1_conn_src() {
    expect_accept(
        "tcp-request connection set-var-fmt(txn.x) \"%[src]\"",
        "#",
    );
}

/// A2: `ssl_fc` in `tcp-request session`.
#[test]
fn a2_session_ssl_fc() {
    expect_accept(
        "tcp-request session set-var-fmt(txn.x) \"%[ssl_fc]\"",
        "#",
    );
}

/// A3: `req.hdr` in `tcp-request content`.
#[test]
fn a3_content_req_hdr() {
    expect_accept(
        "tcp-request content set-var-fmt(txn.x) \"%[req.hdr(host)]\"",
        "#",
    );
}

/// A4: `be_id` in `tcp-request content` of a backend.
#[test]
fn a4_backend_content_be_id() {
    expect_accept(
        "#",
        "tcp-request content set-var-fmt(txn.x) \"%[be_id]\"",
    );
}

/// A5: `res.hdr` in `tcp-response content` of a backend.
#[test]
fn a5_backend_response_res_hdr() {
    expect_accept(
        "#",
        "tcp-response content set-var-fmt(txn.x) \"%[res.hdr(x)]\"",
    );
}
