// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! A named `defaults` section that defines TCP/HTTP rules may be inherited by sections of one
//! kind only. `HAProxy` checks the inheritance of a section that names its defaults explicitly
//! (`frontend f from a`) and of one that names none (it inherits the last `defaults` section
//! above it), and it refuses with its own text and no `Fatal errors` line. Alcyon checked only
//! the explicit case, and worded the alert differently.
//!
//! Each row is a whole `t.cfg` run through `<bin> -c -f t.cfg` from a temporary directory, with
//! `T281_ORACLE` selecting the binary, exactly as `defaults_rules.rs` does.

use std::process::Command;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn header(rule: &str) -> String {
    format!("defaults a\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n  {rule}\n")
}

fn alerts(out: &std::process::Output) -> Vec<String> {
    let txt = String::from_utf8_lossy(&out.stderr).to_string();
    txt.lines()
        .filter(|l| l.contains("[ALERT]"))
        .filter_map(|l| l.split_once("config : ").map(|(_, t)| t.trim_end().to_string()))
        .collect()
}

fn run_one(cfg: &str) -> (bool, Vec<String>) {
    let d = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(d.path().join("t.cfg"), cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg("t.cfg")
        .current_dir(d.path())
        .output()
        .unwrap();
    (out.status.success(), alerts(&out))
}

fn check(cfg: &str, expect_ok: bool, expect: &[&str]) {
    let (ok, got) = run_one(cfg);
    assert_eq!(ok, expect_ok, "exit code:\n{cfg}\nalerts: {got:?}");
    assert_eq!(got, expect, "alerts:\n{cfg}");
}

#[test]
fn h1_explicit_frontend_backend_same_defaults() {
    let cfg = header("http-request set-header x y")
        + "frontend f from a\n  bind 127.0.0.1:1\n  default_backend b\nbackend b from a\n  server s 127.0.0.1:1\n";
    check(&cfg, false, &[
        "parsing [t.cfg:10]: frontends and backends cannot inherit from the same defaults section if it defines TCP/HTTP rules (defaults section at t.cfg:1).",
        "Error(s) found in configuration file : t.cfg",
    ]);
}

#[test]
fn h2_explicit_frontend_tcp_response_content() {
    let cfg = header("tcp-response content accept")
        + "frontend f from a\n  bind 127.0.0.1:1\n";
    check(&cfg, false, &[
        "parsing [t.cfg:7]: a frontend section cannot inherit from a defaults section defining 'tcp-response content' rules (defaults section at t.cfg:1).",
        "Error(s) found in configuration file : t.cfg",
    ]);
}

#[test]
fn h3_defaults_from_defaults() {
    let cfg = header("http-request set-header x y")
        + "defaults c from a\n  mode http\n";
    check(&cfg, false, &[
        "parsing [t.cfg:7]: a defaults section cannot inherit from a defaults section defining TCP/HTTP rules (defaults section at t.cfg:1).",
        "Error(s) found in configuration file : t.cfg",
    ]);
}

#[test]
fn h4_implicit_frontend_backend_same_defaults() {
    let cfg = header("http-request set-header x y")
        + "frontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n";
    check(&cfg, false, &[
        "parsing [t.cfg:10]: frontends and backends cannot inherit from the same defaults section if it defines TCP/HTTP rules (defaults section at t.cfg:1).",
        "Error(s) found in configuration file : t.cfg",
    ]);
}

#[test]
fn h5_implicit_listen() {
    let cfg = header("http-request set-header x y")
        + "listen l\n  bind 127.0.0.1:1\n";
    check(&cfg, false, &[
        "parsing [t.cfg:7]: a listen section cannot inherit from a defaults section defining TCP/HTTP rules.",
        "Error(s) found in configuration file : t.cfg",
    ]);
}

#[test]
fn h6_implicit_backend_l4_l5() {
    let cfg = header("tcp-request connection accept")
        + "backend b\n  server s 127.0.0.1:1\n";
    check(&cfg, false, &[
        "parsing [t.cfg:7]: a backend section cannot inherit from a defaults section defining 'tcp-request connection' or 'tcp-request session' rules (defaults section at t.cfg:1).",
        "Error(s) found in configuration file : t.cfg",
    ]);
}

#[test]
fn c1_frontend_only() {
    let cfg = header("http-request set-header x y")
        + "frontend f\n  bind 127.0.0.1:1\n  http-request return status 200\n";
    check(&cfg, true, &[]);
}

#[test]
fn c2_second_defaults_no_rules() {
    let cfg = header("http-request set-header x y")
        + "defaults b\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n"
        + "frontend f from a\n  bind 127.0.0.1:1\n  default_backend bb\nbackend bb\n  server s 127.0.0.1:1\n";
    check(&cfg, true, &[]);
}

#[test]
fn c3a_http_error_not_a_rule() {
    let cfg = header("http-error status 503 content-type text/plain string x")
        + "frontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n";
    check(&cfg, true, &[]);
}

#[test]
fn c3b_tcp_request_inspect_delay_not_a_rule() {
    let cfg = header("tcp-request inspect-delay 1s")
        + "frontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n";
    check(&cfg, true, &[]);
}

#[test]
fn c4_anonymous_defaults_rule() {
    let cfg = "defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n  http-request set-header x y\nfrontend f\n  bind 127.0.0.1:1\n";
    check(cfg, false, &[
        "parsing [t.cfg:6] : 'http-request' not allowed in anonymous 'defaults' section.",
        "Error(s) found in configuration file : t.cfg",
        "Fatal errors found in configuration.",
    ]);
}

#[test]
fn include_style_second_file() {
    let d = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(d.path().join("a.cfg"), header("http-request set-header x y")).unwrap();
    std::fs::write(
        d.path().join("b.cfg"),
        "frontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg("a.cfg")
        .arg("-f")
        .arg("b.cfg")
        .current_dir(d.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        alerts(&out),
        vec![
            "parsing [b.cfg:4]: frontends and backends cannot inherit from the same defaults section if it defines TCP/HTTP rules (defaults section at a.cfg:1).",
            "Error(s) found in configuration file : b.cfg",
        ]
    );
}

#[test]
fn defaults_in_second_file_reports_file_local_line() {
    let d = tempfile::TempDir::new().expect("tempdir");
    std::fs::write(d.path().join("a.cfg"), "global\n  maxconn 100\n").unwrap();
    std::fs::write(
        d.path().join("b.cfg"),
        header("http-request set-header x y")
            + "frontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg("a.cfg")
        .arg("-f")
        .arg("b.cfg")
        .current_dir(d.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        alerts(&out),
        vec![
            "parsing [b.cfg:10]: frontends and backends cannot inherit from the same defaults section if it defines TCP/HTTP rules (defaults section at b.cfg:1).",
            "Error(s) found in configuration file : b.cfg",
        ]
    );
}
