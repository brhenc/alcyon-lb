// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-check expect` / `http-check expect` without a pattern: refusal text and validation
//! order, measured on HAProxy 3.5-dev11 (2026-11-23). Every row runs the binary with `-c`
//! on a backend that carries the rule, and compares the alert text. Set `CHECK_BIN` to run
//! the same rows against the oracle.

use std::process::{Command, Stdio};

fn bin() -> String {
    std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// What `bin -c -f <cfg>` says about a backend made of `body`.
fn config_check(mode: &str, check: &str, rule: &str) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cfg");
    let cfg = format!(
        "global\ndefaults\n\tmode {mode}\n\ttimeout connect 1s\n\ttimeout client 5s\n\ttimeout server 5s\n\ttimeout check 500ms\n\
         backend be\n\t{check}\n\t{rule}\n\tserver s1 127.0.0.1:61001 check inter 300 rise 1 fall 1\n"
    );
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the binary with -c");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code(), combined)
}

/// One row: mode, check option, rule, and the alert text HAProxy prints (the part after
/// `parsing [file:line] : `).
struct Row {
    mode: &'static str,
    check: &'static str,
    rule: &'static str,
    want: &'static str,
}

const fn tcp(rule: &'static str, want: &'static str) -> Row {
    Row { mode: "tcp", check: "option tcp-check", rule, want }
}

const fn http(rule: &'static str, want: &'static str) -> Row {
    Row { mode: "http", check: "option httpchk", rule, want }
}

const ROWS: &[Row] = &[
    // E1/E2: bare expect.
    tcp("tcp-check expect", "'tcp-check expect' : expects at least a matching pattern as arguments."),
    http("http-check expect", "'http-check expect' : expects at least a matching pattern as arguments."),
    // E3: options without a pattern.
    tcp("tcp-check expect status-code int(7)", "'tcp-check expect' : pattern not found."),
    tcp("tcp-check expect min-recv 10", "'tcp-check expect' : pattern not found."),
    tcp("tcp-check expect comment hello", "'tcp-check expect' : pattern not found."),
    tcp("tcp-check expect ok-status L7OK", "'tcp-check expect' : pattern not found."),
    tcp("tcp-check expect error-status L7RSP", "'tcp-check expect' : pattern not found."),
    tcp("tcp-check expect tout-status L7TOUT", "'tcp-check expect' : pattern not found."),
    tcp("tcp-check expect on-success ok", "'tcp-check expect' : pattern not found."),
    tcp("tcp-check expect on-error fail", "'tcp-check expect' : pattern not found."),
    // E4: the same on http-check expect.
    http("http-check expect status-code int(7)", "'http-check expect' : pattern not found."),
    http("http-check expect min-recv 10", "'http-check expect' : pattern not found."),
    http("http-check expect comment hello", "'http-check expect' : pattern not found."),
    http("http-check expect ok-status L7OK", "'http-check expect' : pattern not found."),
    http("http-check expect error-status L7RSP", "'http-check expect' : pattern not found."),
    http("http-check expect tout-status L7TOUT", "'http-check expect' : pattern not found."),
    http("http-check expect on-success ok", "'http-check expect' : pattern not found."),
    http("http-check expect on-error fail", "'http-check expect' : pattern not found."),
    // E5/E6/E7: status-code expressions refused before `pattern not found`.
    tcp(
        "tcp-check expect status-code ssl_fc",
        "error detected while parsing status-code expression :  fetch method 'ssl_fc' extracts information from 'client-side connection', none of which is available here.",
    ),
    tcp(
        "tcp-check expect status-code req.hdr(host)",
        "error detected while parsing status-code expression :  fetch method 'req.hdr(host)' extracts information from 'HTTP request headers', none of which is available here.",
    ),
    tcp(
        "tcp-check expect status-code bogus()",
        "error detected while parsing status-code expression : unknown fetch method 'bogus'.",
    ),
    // E8/E9/E10: the same on http-check expect, with and without a pattern.
    http(
        "http-check expect status-code ssl_fc",
        "error detected while parsing status-code expression :  fetch method 'ssl_fc' extracts information from 'client-side connection', none of which is available here.",
    ),
    http(
        "http-check expect status 200 status-code ssl_fc",
        "error detected while parsing status-code expression :  fetch method 'ssl_fc' extracts information from 'client-side connection', none of which is available here.",
    ),
    http(
        "http-check expect status-code req.hdr(host)",
        "error detected while parsing status-code expression :  fetch method 'req.hdr(host)' extracts information from 'HTTP request headers', none of which is available here.",
    ),
    http(
        "http-check expect status 200 status-code req.hdr(host)",
        "error detected while parsing status-code expression :  fetch method 'req.hdr(host)' extracts information from 'HTTP request headers', none of which is available here.",
    ),
    http(
        "http-check expect status-code bogus()",
        "error detected while parsing status-code expression : unknown fetch method 'bogus'.",
    ),
    // E11/E12: on-success/on-error log-format strings refused before `pattern not found`.
    tcp(
        "tcp-check expect on-success %[bogus]",
        "'%[bogus]' invalid log-format string (failed to parse sample expression <bogus]> : unknown fetch method 'bogus').",
    ),
    tcp(
        "tcp-check expect on-error %[bogus]",
        "'%[bogus]' invalid log-format string (failed to parse sample expression <bogus]> : unknown fetch method 'bogus').",
    ),
    http(
        "http-check expect on-success %[bogus]",
        "'%[bogus]' invalid log-format string (failed to parse sample expression <bogus]> : unknown fetch method 'bogus').",
    ),
    http(
        "http-check expect on-error %[bogus]",
        "'%[bogus]' invalid log-format string (failed to parse sample expression <bogus]> : unknown fetch method 'bogus').",
    ),
    // E13: a log-format string that names a fetch that is not available here.
    tcp(
        "tcp-check expect on-success %[ssl_fc]",
        "'%[ssl_fc]' invalid log-format string (sample fetch <ssl_fc> may not be reliably used here because it needs 'client-side connection' which is not available here).",
    ),
    http(
        "http-check expect on-success %[ssl_fc]",
        "'%[ssl_fc]' invalid log-format string (sample fetch <ssl_fc> may not be reliably used here because it needs 'client-side connection' which is not available here).",
    ),
    // E14: missing arguments.
    tcp("tcp-check expect min-recv", "'min-recv' expects a integer as argument."),
    tcp("tcp-check expect comment", "'comment' expects a string as argument."),
    tcp("tcp-check expect string", "'string' expects a <pattern> as argument."),
    // E15: `!` on min-recv/comment.
    tcp("tcp-check expect !min-recv 10", "[!] not supported with 'min-recv'."),
    tcp("tcp-check expect !comment hello", "[!] not supported with 'comment'."),
    http("http-check expect !min-recv 10", "[!] not supported with 'min-recv'."),
    http("http-check expect !comment hello", "[!] not supported with 'comment'."),
];

#[test]
fn expect_no_pattern_rows_agree_with_haproxy() {
    for (i, row) in ROWS.iter().enumerate() {
        let (code, out) = config_check(row.mode, row.check, row.rule);
        assert_ne!(code, Some(0), "row {i} `{}` was accepted:\n{out}", row.rule);
        assert!(
            out.contains(row.want),
            "row {i} `{}`:\n{out}\n(want a line containing `{}`)",
            row.rule,
            row.want
        );
    }
}
