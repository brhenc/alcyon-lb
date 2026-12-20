// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! `http-request`, `http-response` and `http-after-response` rules get the same
//! incompatible-ACL warning `tcp-request`/`tcp-response` rules get, with HAProxy's
//! HTTP wording: the message wrapped in single quotes with a trailing period, no
//! `in '<directive>'`, and plural `keywords` in the partial-conflict case.
//!
//! Every row below was measured on the oracle (3.5-dev11) with `-c -f t.cfg`, the file being
//! named `t.cfg` in a temporary directory the test chdir's into, so the `<file>` part of the
//! text is `t.cfg` on both binaries. One section's rule(s) are active and the others omitted,
//! so the line numbers are per-row.
//!
//! With `T281_ORACLE=<haproxy>` the very same rows run against HAProxy itself.

use crate::common;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static RUN: AtomicU32 = AtomicU32::new(0);

/// The configuration with the frontend's rule on line 10 and the other sections omitted.
fn config_fe(rule: &str) -> String {
    format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:18080\n\
         \x20 {rule}\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:18081\n\
         \x20 server s2 127.0.0.1:1\n",
        rule = rule,
    )
}

/// The configuration with the backend's rule on line 12 and the other sections omitted.
fn config_be(rule: &str) -> String {
    format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:18080\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 {rule}\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:18081\n\
         \x20 server s2 127.0.0.1:1\n",
        rule = rule,
    )
}

/// The configuration with the listen's rule on line 15 and the other sections omitted.
fn config_li(rule: &str) -> String {
    format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:18080\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:18081\n\
         \x20 {rule}\n\
         \x20 server s2 127.0.0.1:1\n",
        rule = rule,
    )
}

/// The configuration with the frontend's ACL lines on lines 10-11 and the rule on line 11.
fn config_fe_acl_rule(acl: &str, rule: &str) -> String {
    format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:18080\n\
         \x20 {acl}\n\
         \x20 {rule}\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:18081\n\
         \x20 server s2 127.0.0.1:1\n",
        acl = acl,
        rule = rule,
    )
}

/// The configuration with the backend's ACL line on line 12 and the rule on line 13.
fn config_be_acl_rule(acl: &str, rule: &str) -> String {
    format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:18080\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 {acl}\n\
         \x20 {rule}\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:18081\n\
         \x20 server s2 127.0.0.1:1\n",
        acl = acl,
        rule = rule,
    )
}

/// The configuration with `zero-warning` in `global`, the frontend's rule on line 11.
fn config_zero_warning(rule: &str) -> String {
    format!(
        "global\n\
         \x20 maxconn 100\n\
         \x20 zero-warning\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:18080\n\
         \x20 {rule}\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:18081\n\
         \x20 server s2 127.0.0.1:1\n",
        rule = rule,
    )
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run `<bin> -c -f t.cfg` in a temp dir and return `(stderr, exit_ok)`.
fn run(cfg: &str) -> (String, bool) {
    let dir = std::env::temp_dir().join(format!(
        "http-acl-warn-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("t.cfg"), cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg("t.cfg")
        .current_dir(&dir)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    (err, out.status.success())
}

/// The lines after `config : ` in the stderr, in order.
fn warnings(err: &str) -> Vec<String> {
    err.lines()
        .filter(|l| l.contains("[WARNING"))
        .map(|l| {
            let m = ") : ";
            l[l.find(m).unwrap() + m.len()..].to_string()
        })
        .collect()
}

/// The lines after `) : ` in the stderr, in order (the abort alert is a `[ALERT]`).
fn alerts(err: &str) -> Vec<String> {
    err.lines()
        .filter(|l| l.contains("[ALERT"))
        .map(|l| {
            let m = ") : ";
            l[l.find(m).unwrap() + m.len()..].to_string()
        })
        .collect()
}

fn assert_warning(cfg: &str, expected: &str) {
    let (err, _) = run(cfg);
    let got = warnings(&err);
    assert_eq!(got, vec![expected.to_string()], "full stderr:\n{err}");
}

/// W1: `http-request` in a frontend, anonymous condition, `res.hdr` is unavailable.
#[test]
fn w1_frontend_http_request_anonymous() {
    assert_warning(
        &config_fe("http-request deny if { res.hdr(x) -m found }"),
        "config : parsing [t.cfg:10] : 'anonymous acl will never match because it uses keyword 'res.hdr' which is incompatible with 'frontend http-request header rule''.",
    );
}

/// W2: `http-response` in a backend, anonymous condition, `req.hdr` is unavailable.
#[test]
fn w2_backend_http_response_anonymous() {
    assert_warning(
        &config_be("http-response set-header x 1 if { req.hdr(host) -m found }"),
        "config : parsing [t.cfg:12] : 'anonymous acl will never match because it uses keyword 'req.hdr' which is incompatible with 'backend http-response header rule''.",
    );
}

/// W3: `http-after-response` in a frontend, anonymous condition, `req.hdr` is unavailable.
#[test]
fn w3_frontend_http_after_response_anonymous() {
    assert_warning(
        &config_fe("http-after-response set-header x 1 if { req.hdr(host) -m found }"),
        "config : parsing [t.cfg:10] : 'anonymous acl will never match because it uses keyword 'req.hdr' which is incompatible with 'frontend http-response header rule''.",
    );
}

/// W4: `http-request` in a listen, anonymous condition, `res.hdr` is unavailable.
#[test]
fn w4_listen_http_request_anonymous() {
    assert_warning(
        &config_li("http-request deny if { res.hdr(x) -m found }"),
        "config : parsing [t.cfg:15] : 'anonymous acl will never match because it uses keyword 'res.hdr' which is incompatible with 'frontend http-request header rule''.",
    );
}

/// W5: `http-response` in a listen, anonymous condition, `req.hdr` is unavailable.
#[test]
fn w5_listen_http_response_anonymous() {
    assert_warning(
        &config_li("http-response set-header x 1 if { req.hdr(host) -m found }"),
        "config : parsing [t.cfg:15] : 'anonymous acl will never match because it uses keyword 'req.hdr' which is incompatible with 'backend http-response header rule''.",
    );
}

/// W6: `http-request` in a frontend, a named ACL that only involves incompatible keywords.
#[test]
fn w6_frontend_http_request_named_all_incompatible() {
    assert_warning(
        &config_fe_acl_rule(
            "acl bad res.hdr(x) -m found",
            "http-request deny if bad",
        ),
        "config : parsing [t.cfg:11] : 'acl 'bad' will never match because it only involves keywords that are incompatible with 'frontend http-request header rule''.",
    );
}

/// W7: `http-request` in a frontend, a named ACL that partially conflicts.
#[test]
fn w7_frontend_http_request_named_partial_conflict() {
    assert_warning(
        &config_fe_acl_rule(
            "acl mix res.hdr(x) -m found\n\x20 acl mix src 127.0.0.1",
            "http-request deny if mix",
        ),
        "config : parsing [t.cfg:12] : 'acl 'mix' involves keywords 'res.hdr' which is incompatible with 'frontend http-request header rule''.",
    );
}

/// W8: `http-response` in a backend, a named ACL that only involves incompatible keywords.
#[test]
fn w8_backend_http_response_named_all_incompatible() {
    assert_warning(
        &config_be_acl_rule(
            "acl bad req.hdr(host) -m found",
            "http-response set-header x 1 if bad",
        ),
        "config : parsing [t.cfg:13] : 'acl 'bad' will never match because it only involves keywords that are incompatible with 'backend http-response header rule''.",
    );
}

/// W9: W1 with `zero-warning` in `global`: the warning is still printed and the
/// configuration is refused with the abort alert.
#[test]
fn w9_zero_warning_refuses() {
    let (err, ok) = run(&config_zero_warning("http-request deny if { res.hdr(x) -m found }"));
    assert!(!ok, "expected a refusal, got:\n{err}");
    let got: Vec<String> = warnings(&err).into_iter().chain(alerts(&err)).collect();
    assert_eq!(
        got,
        vec![
            "config : parsing [t.cfg:11] : 'anonymous acl will never match because it uses keyword 'res.hdr' which is incompatible with 'frontend http-request header rule''.".to_string(),
            "Some warnings were found and 'zero-warning' is set. Aborting.".to_string(),
        ],
        "full stderr:\n{err}"
    );
}
