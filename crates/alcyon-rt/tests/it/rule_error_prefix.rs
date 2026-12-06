// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! Rule refusals name the line: `parsing [<file>:<line>] : ` in front of every rule-set alert
//! and warning, and the `'<rule set> <keyword>' : ` prefix in front of a `tcp-request`
//! `track-sc`/`capture` refusal, exactly as `HAProxy` does.
//!
//! Every row below was measured on the oracle (3.5-dev11) with `-c -f t.cfg`, the file being
//! named `t.cfg` in a temporary directory the test chdir's into, so the `<file>` part of the
//! text is `t.cfg` on both binaries. `RULE` sits on line 10 of the frontend and `RULE2` on line
//! 13 of the backend; the other one is replaced by `#`.
//!
//! With `T281_ORACLE=<haproxy>` the very same rows run against HAProxy itself.

use crate::common;
use std::process::Command;

/// The configuration, with `rule` on line 10 (frontend) and `rule2` on line 13 (backend).
fn config(port: u16, rule: &str, rule2: &str) -> String {
    format!(
        "backend st\n\
         \x20 stick-table type ip size 10\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout client 1s\n\
         \x20 timeout server 1s\n\
         \x20 timeout connect 1s\n\
         frontend f\n\
         \x20 bind 127.0.0.1:{p}\n\
         \x20 {rule}\n\
         \x20 http-request return status 200\n\
         backend b\n\
         \x20 {rule2}\n\
         \x20 server s 127.0.0.1:1\n",
        p = port,
        rule = rule,
        rule2 = rule2,
    )
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run `<bin> -c -f t.cfg` with `rule` on line 10 and `rule2` on line 13, and return
/// `(stdout, stderr, exit_ok)`.
fn run(rule: &str, rule2: &str) -> (String, String, bool) {
    let port = common::reserve_port();
    let cfg = config(port, rule, rule2);
    let dir = std::env::temp_dir().join(format!(
        "rule-error-prefix-{}-{}",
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

static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The first `config : ` line of the given style, exactly as written after it.
fn line_of(text: &str, style: &str) -> String {
    let marker = "config : ";
    for l in text.lines() {
        if !l.contains(&format!("[{style}")) || !l.contains(marker) {
            continue;
        }
        let at = l.find(marker).unwrap() + marker.len();
        return l[at..].to_string();
    }
    panic!("no {style} line in:\n{text}");
}

/// An alert line that must be exactly `expect`, on a configuration that must be refused.
fn expect_alert(rule: &str, rule2: &str, expect: &str) {
    let (out, err, ok) = run(rule, rule2);
    assert!(!ok, "{rule} on line 10: expected the configuration to be refused, got:\n{err}{out}");
    let got = line_of(&err, "ALERT");
    assert_eq!(got, expect, "rule {rule:?} on line 10");
}

/// A warning line that must be exactly `expect`, on a configuration that must load.
fn expect_warning(rule: &str, rule2: &str, expect: &str) {
    let (out, err, ok) = run(rule, rule2);
    assert!(ok, "{rule} on line 10: expected the configuration to load, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(got, expect, "rule {rule:?} on line 10");
}

// ---------------------------------------------------------------------------
// The alerts: the line and the rule name.
// ---------------------------------------------------------------------------

/// E1: `tcp-request connection track-sc<n>` names the rule in front of the refusal.
#[test]
fn e1_conn_track_sc_names_the_rule() {
    expect_alert(
        "tcp-request connection track-sc0 req.hdr(host) table st",
        "#",
        "parsing [t.cfg:10] : 'tcp-request connection track-sc0' : fetch method 'req.hdr(host)' \
         extracts information from 'HTTP request headers', none of which is available here",
    );
}

/// E2: the same in `tcp-request session`.
#[test]
fn e2_session_track_sc_names_the_rule() {
    expect_alert(
        "tcp-request session track-sc1 req.hdr(host) table st",
        "#",
        "parsing [t.cfg:10] : 'tcp-request session track-sc1' : fetch method 'req.hdr(host)' \
         extracts information from 'HTTP request headers', none of which is available here",
    );
}

/// E3: the same in `tcp-request content`, with a response fetch.
#[test]
fn e3_content_track_sc_names_the_rule() {
    expect_alert(
        "tcp-request content track-sc2 res.hdr(x) table st",
        "#",
        "parsing [t.cfg:10] : 'tcp-request content track-sc2' : fetch method 'res.hdr(x)' \
         extracts information from 'HTTP response headers', none of which is available here",
    );
}

/// E4: `set-var` in `tcp-request session` gets the line only.
#[test]
fn e4_session_set_var_gets_the_line() {
    expect_alert(
        "tcp-request session set-var(sess.a) req.hdr(host)",
        "#",
        "parsing [t.cfg:10] : fetch method 'set-var(sess.a)' extracts information from \
         'HTTP request headers', none of which is available here",
    );
}

/// E5: `set-var` in `tcp-request content` gets the line only.
#[test]
fn e5_content_set_var_gets_the_line() {
    expect_alert(
        "tcp-request content set-var(txn.a) res.hdr(x)",
        "#",
        "parsing [t.cfg:10] : fetch method 'set-var(txn.a)' extracts information from \
         'HTTP response headers', none of which is available here",
    );
}

/// E6: `sc-set-gpt0` names the fetch, not the action.
#[test]
fn e6_conn_sc_set_gpt0_names_the_fetch() {
    expect_alert(
        "tcp-request session sc-set-gpt0(0) req.hdr(host)",
        "#",
        "parsing [t.cfg:10] : fetch method 'req.hdr(host)' extracts information from \
         'HTTP request headers', none of which is available here",
    );
}

/// E7: a `tcp-response` rule in the backend is reported with the backend's line.
#[test]
fn e7_res_content_gets_the_backend_line() {
    expect_alert(
        "#",
        "tcp-response content set-var(txn.a) req.hdr(host)",
        "parsing [t.cfg:13] : fetch method 'set-var(txn.a)' extracts information from \
         'HTTP request headers', none of which is available here",
    );
}

/// E8: an `http-request` rule keeps its wrapper and gains the line.
#[test]
fn e8_http_request_keeps_its_wrapper() {
    expect_alert(
        "http-request set-var(txn.a) res.hdr(x)",
        "#",
        "parsing [t.cfg:10] : error detected in frontend 'f' while parsing \
         'http-request set-var(txn.a)' rule : fetch method 'set-var(txn.a)' extracts information \
         from 'HTTP response headers', none of which is available here.",
    );
}

/// E9: `http-request track-sc0` keeps its wrapper and names the rule without `rule`.
#[test]
fn e9_http_request_track_sc() {
    expect_alert(
        "http-request track-sc0 res.hdr(x) table st",
        "#",
        "parsing [t.cfg:10] : error detected in frontend 'f' while parsing \
         'http-request track-sc0' rule : fetch method 'res.hdr(x)' extracts information from \
         'HTTP response headers', none of which is available here.",
    );
}

/// E10: an `http-response` rule in the backend is reported with the backend's line.
#[test]
fn e10_http_response_keeps_its_wrapper() {
    expect_alert(
        "#",
        "http-response set-var(txn.a) req.hdr(host)",
        "parsing [t.cfg:13] : error detected in backend 'b' while parsing \
         'http-response set-var(txn.a)' rule : fetch method 'set-var(txn.a)' extracts information \
         from 'HTTP request headers', none of which is available here.",
    );
}

/// E11: an unknown fetch in `tcp-request content` is reported bare, with the line.
#[test]
fn e11_unknown_fetch_has_no_wrapper() {
    expect_alert(
        "tcp-request content set-var(txn.a) nosuchfetch",
        "#",
        "parsing [t.cfg:10] : unknown fetch method 'nosuchfetch'",
    );
}

/// E12: an unknown fetch in a `track-sc` rule keeps the rule name.
#[test]
fn e12_unknown_fetch_in_track_sc() {
    expect_alert(
        "tcp-request connection track-sc0 nosuchfetch table st",
        "#",
        "parsing [t.cfg:10] : 'tcp-request connection track-sc0' : unknown fetch method 'nosuchfetch'",
    );
}

/// E13: an unknown fetch in `http-after-response` gets the line and wrapper.
#[test]
fn e13_http_after_response_unknown_fetch() {
    expect_alert(
        "http-after-response set-var(txn.a) nosuchfetch",
        "#",
        "parsing [t.cfg:10] : error detected in frontend 'f' while parsing \
         'http-after-response set-var(txn.a)' rule : unknown fetch method 'nosuchfetch'.",
    );
}

/// E14: an unavailable fetch in `http-after-response` gets the line and wrapper.
#[test]
fn e14_http_after_response_unavailable_fetch() {
    expect_alert(
        "http-after-response set-var(txn.a) req.hdr(host)",
        "#",
        "parsing [t.cfg:10] : error detected in frontend 'f' while parsing \
         'http-after-response set-var(txn.a)' rule : fetch method 'set-var(txn.a)' extracts \
         information from 'HTTP request headers', none of which is available here.",
    );
}

// ---------------------------------------------------------------------------
// The warnings: a condition that can never match.
// ---------------------------------------------------------------------------

/// W1: an anonymous condition in `tcp-request connection` that only reads request headers.
#[test]
fn w1_anonymous_conn_cond_never_matches() {
    expect_warning(
        "tcp-request connection accept if { req.hdr(host) -m found }",
        "#",
        "parsing [t.cfg:10] : anonymous acl will never match in 'tcp-request connection' because \
         it uses keyword 'req.hdr' which is incompatible with 'frontend tcp-request connection rule'",
    );
}

/// W2: the same in `tcp-request content` with a response fetch.
#[test]
fn w2_anonymous_content_cond_never_matches() {
    expect_warning(
        "tcp-request content accept if { res.hdr(x) -m found }",
        "#",
        "parsing [t.cfg:10] : anonymous acl will never match in 'tcp-request content' because it \
         uses keyword 'res.hdr' which is incompatible with 'frontend tcp-request content rule'",
    );
}

/// W3: a named ACL only involves incompatible keywords; one warning per rule that uses it.
#[test]
fn w3_named_acl_never_matches() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!(
        "rule-error-prefix-w3-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Line 10 is the `acl`, lines 11 and 12 the two rules that use it.
    let mut cfg = config(port, "acl hh req.hdr(host) -m found", "#");
    cfg = cfg.replace(
        "  acl hh req.hdr(host) -m found\n  http-request return status 200",
        "  acl hh req.hdr(host) -m found\n  tcp-request connection accept if hh\n  tcp-request session accept if hh !{ src 1.2.3.4 }\n  http-request return status 200",
    );
    std::fs::write(dir.join("t.cfg"), &cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg("t.cfg")
        .current_dir(&dir)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "expected the configuration to load, got:\n{err}");
    let got: Vec<String> = err
        .lines()
        .filter(|l| l.contains("[WARNING") && l.contains("config : "))
        .map(|l| {
            let m = "config : ";
            l[l.find(m).unwrap() + m.len()..].to_string()
        })
        .collect();
    assert_eq!(
        got,
        vec![
            "parsing [t.cfg:11] : acl 'hh' will never match in 'tcp-request connection' because \
             it only involves keywords that are incompatible with 'frontend tcp-request \
             connection rule'"
                .to_string(),
            "parsing [t.cfg:12] : acl 'hh' will never match in 'tcp-request session' because it \
             only involves keywords that are incompatible with 'frontend tcp-request session rule'"
                .to_string(),
        ],
        "full stderr:\n{err}"
    );
}

/// W4. With `zero-warning` in `global`, the same warning refuses the configuration. Measured on
/// the oracle: exit 1, the warning still printed, then the abort alert -- and no "Fatal errors
/// found in configuration", which is a parse failure's alert and not this one.
#[test]
fn w4_zero_warning_refuses() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!(
        "rule-error-prefix-w4-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = config(
        port,
        "tcp-request connection accept if { req.hdr(host) -m found }",
        "#",
    )
    .replace("defaults\n", "global\n  zero-warning\ndefaults\n");
    std::fs::write(dir.join("t.cfg"), &cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg("t.cfg")
        .current_dir(&dir)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!out.status.success(), "expected a refusal, got:\n{err}");
    let got: Vec<String> = err
        .lines()
        .filter(|l| l.contains("[WARNING") || l.contains("[ALERT"))
        .map(|l| {
            let m = ") : ";
            l[l.find(m).unwrap() + m.len()..].to_string()
        })
        .collect();
    assert_eq!(
        got,
        vec![
            "config : parsing [t.cfg:12] : anonymous acl will never match in 'tcp-request \
             connection' because it uses keyword 'req.hdr' which is incompatible with \
             'frontend tcp-request connection rule'"
                .to_string(),
            "Some warnings were found and 'zero-warning' is set. Aborting.".to_string(),
        ],
        "full stderr:\n{err}"
    );
}