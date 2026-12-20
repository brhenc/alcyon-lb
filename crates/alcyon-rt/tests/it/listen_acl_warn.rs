// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! TCP-rule incompatible-ACL warnings in `listen` sections, and the partial-conflict
//! wording for a named ACL that mixes one incompatible keyword with one compatible one.
//!
//! Every row below was measured on the oracle (3.5-dev11) with `-c -f t.cfg`, the file being
//! named `t.cfg` in a temporary directory the test chdir's into, so the `<file>` part of the
//! text is `t.cfg` on both binaries. The `listen` rule sits on line 15 (or 16 with a `zero-warning`
//! line added to `global`); the frontend rule on line 12. With `T281_ORACLE=<haproxy>` the very
//! same rows run against HAProxy itself.

use crate::common;
use std::process::Command;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The configuration, with `rule` on line 15 (listen) or `rule` on line 12 (frontend).
fn config(port: u16, rule: &str, listen_rule: &str, zero_warning: bool) -> String {
    let global = if zero_warning {
        "global\n    maxconn 100\n    zero-warning\n"
    } else {
        "global\n    maxconn 100\n"
    };
    format!(
        "{global}\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         frontend fe\n\
         \x20 bind 127.0.0.1:{fe}\n\
         {fe_rule}\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 127.0.0.1:1\n\
         listen li\n\
         \x20 bind 127.0.0.1:{li}\n\
         {li_rule}\
         \x20 server s2 127.0.0.1:1\n",
        fe = port,
        li = port + 1,
        fe_rule = if rule.is_empty() {
            String::new()
        } else {
            rule.lines().map(|l| format!("    {l}")).collect::<Vec<_>>().join("\n") + "\n"
        },
        li_rule = if listen_rule.is_empty() {
            String::new()
        } else {
            listen_rule.lines().map(|l| format!("    {l}")).collect::<Vec<_>>().join("\n") + "\n"
        },
    )
}

fn run(cfg: &str) -> (String, String, bool) {
    let dir = std::env::temp_dir().join(format!(
        "listen-acl-warn-{}-{}",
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
    (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
        out.status.success(),
    )
}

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

fn listen_config(port: u16, rule: &str) -> String {
    config(port, "", rule, false)
}

fn frontend_config(port: u16, rule: &str) -> String {
    config(port, rule, "", false)
}

/// W1: anonymous ACL in `tcp-request connection` of a listen section.
#[test]
fn w1_listen_conn_anonymous() {
    let port = common::reserve_port();
    let (out, err, ok) = run(&listen_config(port, "tcp-request connection accept if { req.hdr(host) -m found }"));
    assert!(ok, "expected the configuration to load, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(
        got,
        "parsing [t.cfg:15] : anonymous acl will never match in 'tcp-request connection' because \
         it uses keyword 'req.hdr' which is incompatible with 'frontend tcp-request connection rule'",
        "full stderr:\n{err}"
    );
}

/// W2: anonymous ACL in `tcp-request session` of a listen section.
#[test]
fn w2_listen_session_anonymous() {
    let port = common::reserve_port();
    let (out, err, ok) = run(&listen_config(port, "tcp-request session accept if { req.hdr(host) -m found }"));
    assert!(ok, "expected the configuration to load, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(
        got,
        "parsing [t.cfg:15] : anonymous acl will never match in 'tcp-request session' because \
         it uses keyword 'req.hdr' which is incompatible with 'frontend tcp-request session rule'",
        "full stderr:\n{err}"
    );
}

/// W3: anonymous ACL in `tcp-request content` of a listen section.
#[test]
fn w3_listen_content_anonymous() {
    let port = common::reserve_port();
    let (out, err, ok) = run(&listen_config(port, "tcp-request content accept if { res.hdr(x) -m found }"));
    assert!(ok, "expected the configuration to load, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(
        got,
        "parsing [t.cfg:15] : anonymous acl will never match in 'tcp-request content' because \
         it uses keyword 'res.hdr' which is incompatible with 'frontend tcp-request content rule'",
        "full stderr:\n{err}"
    );
}

/// W4: anonymous ACL in `tcp-response content` of a listen section.
#[test]
fn w4_listen_response_content_anonymous() {
    let port = common::reserve_port();
    let (out, err, ok) = run(&listen_config(port, "tcp-response content accept if { req.hdr(host) -m found }"));
    assert!(ok, "expected the configuration to load, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(
        got,
        "parsing [t.cfg:15] : anonymous acl will never match in 'tcp-response content' because \
         it uses keyword 'req.hdr' which is incompatible with 'backend tcp-response content rule'",
        "full stderr:\n{err}"
    );
}

/// W5: a named ACL in a listen section that only involves incompatible keywords.
#[test]
fn w5_listen_named_acl_never_matches() {
    let port = common::reserve_port();
    let (out, err, ok) = run(&listen_config(
        port,
        "acl hh req.hdr(host) -m found\ntcp-request connection accept if hh",
    ));
    assert!(ok, "expected the configuration to load, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(
        got,
        "parsing [t.cfg:16] : acl 'hh' will never match in 'tcp-request connection' because \
         it only involves keywords that are incompatible with 'frontend tcp-request connection rule'",
        "full stderr:\n{err}"
    );
}

/// W6: a named ACL that mixes one incompatible keyword with one compatible keyword.
#[test]
fn w6_frontend_named_acl_partial_conflict() {
    let port = common::reserve_port();
    let (out, err, ok) = run(&frontend_config(
        port,
        "acl mix req.hdr(host) -m found\nacl mix src 127.0.0.1\ntcp-request connection accept if mix",
    ));
    assert!(ok, "expected the configuration to load, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(
        got,
        "parsing [t.cfg:12] : acl 'mix' involves keyword 'req.hdr' which is incompatible with \
         'frontend tcp-request connection rule'",
        "full stderr:\n{err}"
    );
}

/// W7: W1 with `zero-warning` in `global` refuses the configuration.
#[test]
fn w7_listen_conn_zero_warning_refuses() {
    let port = common::reserve_port();
    let (out, err, ok) = run(&config(
        port,
        "",
        "tcp-request connection accept if { req.hdr(host) -m found }",
        true,
    ));
    assert!(!ok, "expected a refusal, got:\n{err}{out}");
    let got = line_of(&err, "WARNING");
    assert_eq!(
        got,
        "parsing [t.cfg:16] : anonymous acl will never match in 'tcp-request connection' because \
         it uses keyword 'req.hdr' which is incompatible with 'frontend tcp-request connection rule'",
        "full stderr:\n{err}"
    );
    let alert = err
        .lines()
        .find(|l| l.contains("[ALERT"))
        .map(|l| l[l.find(") : ").unwrap() + 4..].to_string())
        .unwrap_or_default();
    assert_eq!(
        alert,
        "Some warnings were found and 'zero-warning' is set. Aborting.",
        "full stderr:\n{err}"
    );
}
