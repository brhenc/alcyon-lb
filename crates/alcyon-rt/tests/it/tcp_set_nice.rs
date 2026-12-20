// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `tcp-request content set-nice <n>` and `tcp-response content set-nice <n>` load checks.
//!
//! Measured on the oracle (3.5-dev11): both are valid in `content` hooks, `set-nice abc` is
//! valid (`atoi` reads it as `0`), a missing argument is refused with
//! `expects exactly 1 argument (integer value)`, and `set-nice` in `connection`/`session`
//! hooks is refused. `T281_ORACLE=/path/to/haproxy` runs the same rows against HAProxy.

use std::process::Command;

fn alcyon_bin() -> std::path::PathBuf {
    std::env::var("T281_ORACLE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_BIN_EXE_alcyon")))
}

fn cfg_for(rule: &str) -> String {
    format!(
        "global\n  log stdout format raw local0\ndefaults\n  mode tcp\n  timeout connect 3s\n  timeout client 5s\n  timeout server 5s\n\
         listen l1\n  mode tcp\n  bind 127.0.0.1:18443\n  server s1 127.0.0.1:18444\n  {rule}\n"
    )
}

fn load_check(rule: &str) -> (bool, String) {
    let mut f = tempfile::NamedTempFile::new().expect("tmp");
    use std::io::Write;
    f.write_all(cfg_for(rule).as_bytes()).expect("cfg");
    let out = Command::new(alcyon_bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("-c -f");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn tcp_request_content_set_nice_is_valid() {
    let (ok, text) = load_check("tcp-request content set-nice 5");
    assert!(ok, "tcp-request content set-nice 5 was refused: {text}");
}

#[test]
fn tcp_response_content_set_nice_is_valid() {
    let (ok, text) = load_check("tcp-response content set-nice -5");
    assert!(ok, "tcp-response content set-nice -5 was refused: {text}");
}

#[test]
fn tcp_request_content_set_nice_abc_is_valid() {
    let (ok, text) = load_check("tcp-request content set-nice abc");
    assert!(ok, "tcp-request content set-nice abc was refused: {text}");
}

#[test]
fn tcp_response_content_set_nice_abc_is_valid() {
    let (ok, text) = load_check("tcp-response content set-nice abc");
    assert!(ok, "tcp-response content set-nice abc was refused: {text}");
}

#[test]
fn tcp_request_content_set_nice_missing_argument_is_refused() {
    let (ok, text) = load_check("tcp-request content set-nice");
    assert!(!ok, "tcp-request content set-nice (missing argument) was accepted");
    assert!(
        text.contains("expects exactly 1 argument (integer value)"),
        "tcp-request content set-nice missing argument: expected the quoted text, got: {text}"
    );
}

#[test]
fn tcp_response_content_set_nice_missing_argument_is_refused() {
    let (ok, text) = load_check("tcp-response content set-nice");
    assert!(!ok, "tcp-response content set-nice (missing argument) was accepted");
    assert!(
        text.contains("expects exactly 1 argument (integer value)"),
        "tcp-response content set-nice missing argument: expected the quoted text, got: {text}"
    );
}

#[test]
fn tcp_request_connection_set_nice_is_refused() {
    let (ok, text) = load_check("tcp-request connection set-nice 5");
    assert!(!ok, "tcp-request connection set-nice 5 was accepted: {text}");
}

#[test]
fn tcp_request_session_set_nice_is_refused() {
    let (ok, text) = load_check("tcp-request session set-nice 5");
    assert!(!ok, "tcp-request session set-nice 5 was accepted: {text}");
}
