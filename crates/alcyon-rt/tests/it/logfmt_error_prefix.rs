// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! `%[...]` refusals: the file, the line and the rule, as `HAProxy` prints them.
//!
//! Every row below was measured on the oracle (3.5-dev11) with `-c -f t.cfg`, the file being
//! named `t.cfg` in a temporary directory the test chdir's into, so the `<file>` part of the
//! text is `t.cfg` on both binaries. `RULE` sits on line 8 of the frontend (or line 6 of a
//! named `defaults`, line 3 of the second file, line 7 of a backend).
//!
//! With `T281_ORACLE=<haproxy>` the very same rows run against HAProxy itself (the oracle
//! is the judge; a row the oracle does not pass is a wrong row, not a pass).

use std::process::Command;

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The `defaults` + frontend configuration, with `rule` on line 8.
fn config(port: u16, rule: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{p}\n  {rule}\n  http-request return status 200\n",
        p = port,
        rule = rule,
    )
}

/// The `[ALERT]` lines of `stderr`, with their `[ALERT]    (<pid>) : ` start removed.
fn alert_lines(stderr: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stderr.lines() {
        let line = line.trim();
        if !line.starts_with("[ALERT]") {
            continue;
        }
        let start = line.find(") : ").map(|i| i + 4).unwrap_or(0);
        out.push(line[start..].to_string());
    }
    out
}

/// Run `<bin> -c -f t.cfg` (or `-f a.cfg -f t.cfg`) in a temporary directory and return
/// `(exit_code, alert lines)`.
fn run(files: &[(&str, &str)], args: &[&str]) -> (i32, Vec<String>) {
    let dir = std::env::temp_dir().join(format!(
        "logfmt-error-prefix-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, content) in files {
        std::fs::write(dir.join(name), content).unwrap();
    }
    let out = Command::new(bin())
        .args(args)
        .current_dir(&dir)
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    (code, alert_lines(&String::from_utf8_lossy(&out.stderr)))
}

static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// A row: the configuration files, the `-f` arguments and the exact `[ALERT]` lines.
struct Row {
    files: Vec<(&'static str, String)>,
    args: Vec<&'static str>,
    expect: Vec<&'static str>,
}

fn frontend_row(rule: &str, expect: Vec<&'static str>) -> Row {
    Row {
        files: vec![("t.cfg", config(18443, rule))],
        args: vec!["-c", "-f", "t.cfg"],
        expect,
    }
}

fn check(row: &Row) {
    let files: Vec<(&str, &str)> = row.files.iter().map(|(n, c)| (*n, c.as_str())).collect();
    let (code, lines) = run(&files, &row.args);
    assert_eq!(code, 1, "exit code: {lines:?}");
    assert_eq!(lines, row.expect, "[ALERT] lines");
}

// ---------------------------------------------------------------------------
// P1: unknown fetch method in a rule.
// ---------------------------------------------------------------------------

#[test]
fn p1_unknown_fetch_in_set_header() {
    check(&frontend_row(
        "http-request set-header x %[nosuchfetch]",
        vec![
            "config : parsing [t.cfg:8] : error detected in frontend 'f' while parsing 'http-request set-header' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P2: unknown converter.
// ---------------------------------------------------------------------------

#[test]
fn p2_unknown_converter_in_add_header() {
    check(&frontend_row(
        "http-request add-header x %[req.hdr(host),nosuchconv]",
        vec![
            "config : parsing [t.cfg:8] : error detected in frontend 'f' while parsing 'http-request add-header' rule : failed to parse sample expression <req.hdr(host),nosuchconv]> : unknown converter 'nosuchconv'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P3: unknown fetch method in an http-response rule.
// ---------------------------------------------------------------------------

#[test]
fn p3_unknown_fetch_in_http_response() {
    check(&frontend_row(
        "http-response set-header x %[nosuchfetch]",
        vec![
            "config : parsing [t.cfg:8] : error detected in frontend 'f' while parsing 'http-response set-header' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P4: unknown fetch method in a `return` rule's lf-string.
// ---------------------------------------------------------------------------

#[test]
fn p4_unknown_fetch_in_return_lf_string() {
    check(&frontend_row(
        "http-request return status 200 content-type text/plain lf-string %[nosuchfetch]",
        vec![
            "config : parsing [t.cfg:8] : error detected in frontend 'f' while parsing 'http-request return' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P5: unknown fetch method in a redirect location.
// ---------------------------------------------------------------------------

#[test]
fn p5_unknown_fetch_in_redirect_location() {
    check(&frontend_row(
        "http-request redirect location %[nosuchfetch]",
        vec![
            "config : parsing [t.cfg:8] : error detected in frontend 'f' while parsing 'http-request redirect' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P6: truncated line.
// ---------------------------------------------------------------------------

#[test]
fn p6_truncated_line() {
    check(&frontend_row(
        "http-request set-header x %{+Q",
        vec![
            "config : parsing [t.cfg:8] : error detected in frontend 'f' while parsing 'http-request set-header' rule : truncated line after '+Q'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P7: a fetch of the response in a request rule.
// ---------------------------------------------------------------------------

#[test]
fn p7_response_fetch_in_request_rule() {
    check(&frontend_row(
        "http-request set-header x %[res.hdr(x)]",
        vec![
            "config : parsing [t.cfg:8] : error detected in frontend 'f' while parsing 'http-request set-header' rule : sample fetch <res.hdr> may not be reliably used here because it needs 'HTTP response headers' which is not available here.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P8: log-format, unknown fetch.
// ---------------------------------------------------------------------------

#[test]
fn p8_log_format_unknown_fetch() {
    check(&frontend_row(
        "log-format %[nosuchfetch]",
        vec![
            "Parsing [t.cfg:8]: failed to parse log-format : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P9: unique-id-format, unknown fetch.
// ---------------------------------------------------------------------------

#[test]
fn p9_unique_id_format_unknown_fetch() {
    check(&frontend_row(
        "unique-id-format %[nosuchfetch]",
        vec![
            "Parsing [t.cfg:8]: failed to parse unique-id : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P10: log-format, no such format alias.
// ---------------------------------------------------------------------------

#[test]
fn p10_log_format_no_alias() {
    check(&frontend_row(
        "log-format %ZZ",
        vec![
            "Parsing [t.cfg:8]: failed to parse log-format : no such format alias 'ZZ'. If you wanted to emit the '%' character verbatim, you need to use '%%'.",
        ],
    ));
}

// ---------------------------------------------------------------------------
// P11: log-format in a named `defaults`, the line of the `log-format`.
// ---------------------------------------------------------------------------

#[test]
fn p11_log_format_in_named_defaults() {
    let cfg = "defaults d\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n  log-format %[nosuchfetch]\nfrontend f\n  bind 127.0.0.1:18443\n  http-request return status 200\n";
    check(&Row {
        files: vec![("t.cfg", cfg.to_string())],
        args: vec!["-c", "-f", "t.cfg"],
        expect: vec![
            "Parsing [t.cfg:6]: failed to parse log-format : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
        ],
    });
}

// ---------------------------------------------------------------------------
// P12: P1 with the configuration split over two files, the rule in the second.
// ---------------------------------------------------------------------------

#[test]
fn p12_two_files_rule_in_second() {
    let a = "defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n";
    let t = "frontend f\n  bind 127.0.0.1:18443\n  http-request set-header x %[nosuchfetch]\n  http-request return status 200\n";
    check(&Row {
        files: vec![("a.cfg", a.to_string()), ("t.cfg", t.to_string())],
        args: vec!["-c", "-f", "a.cfg", "-f", "t.cfg"],
        expect: vec![
            "config : parsing [t.cfg:3] : error detected in frontend 'f' while parsing 'http-request set-header' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    });
}

// ---------------------------------------------------------------------------
// P13: P1 in a backend.
// ---------------------------------------------------------------------------

#[test]
fn p13_backend() {
    let cfg = "defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\nbackend b\n  http-request set-header x %[nosuchfetch]\n  server s 127.0.0.1:1\n";
    check(&Row {
        files: vec![("t.cfg", cfg.to_string())],
        args: vec!["-c", "-f", "t.cfg"],
        expect: vec![
            "config : parsing [t.cfg:7] : error detected in backend 'b' while parsing 'http-request set-header' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ],
    });
}


#[test]
fn p14_listen_section_rule() {
    let cfg = "defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\nlisten l\n  bind 127.0.0.1:18444\n  http-request set-header x %[nosuchfetch]\n  http-request return status 200\n";
    let (rc, lines) = run(&[("t.cfg", cfg)], &["-c", "-f", "t.cfg"]);
    assert_eq!(rc, 1);
    assert_eq!(
        lines,
        vec![
            "config : parsing [t.cfg:8] : error detected in proxy 'l' while parsing 'http-request set-header' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ]
    );
}

#[test]
fn p15_named_defaults_section_rule() {
    let cfg = "defaults d\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n  http-request set-header x %[nosuchfetch]\nfrontend f\n  bind 127.0.0.1:18444\n  http-request return status 200\n";
    let (rc, lines) = run(&[("t.cfg", cfg)], &["-c", "-f", "t.cfg"]);
    assert_eq!(rc, 1);
    assert_eq!(
        lines,
        vec![
            "config : parsing [t.cfg:6] : error detected in defaults 'd' while parsing 'http-request set-header' rule : failed to parse sample expression <nosuchfetch]> : unknown fetch method 'nosuchfetch'.",
            "config : Error(s) found in configuration file : t.cfg",
            "config : Fatal errors found in configuration.",
        ]
    );
}
