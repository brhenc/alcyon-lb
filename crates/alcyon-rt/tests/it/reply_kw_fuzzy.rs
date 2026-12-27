// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `deny` / `tarpit` / `return` / `http-error`: an unknown reply keyword is
//! refused with `unknown keyword '<w>' in '<action>'.` and, when a reply
//! keyword is close, ` Maybe you meant '<kw>' ?` -- `http_parse_http_reply`
//! with `find_word_index_in_array` (`src/tools.c`), since 3.5-dev14.
//!
//! Every row was measured on the 3.6-dev1 oracle with `-c -f` (2026-12-21).
//! The oracle's message ends in `\n` and the caller appends `.`, so a rule
//! refusal prints a lone `.` line after the ALERT line; `http-error` prints
//! a blank line instead. Alcyon prints the message as one line. The
//! `want` strings below are the ALERT-line text, common to both, so the
//! module passes with `T281_ORACLE=/path/to/haproxy` as well as on Alcyon.

use std::io::Write;
use std::process::{Command, Stdio};

use tempfile::NamedTempFile;

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn check(rule: &str) -> (bool, String) {
    let fe = crate::common::reserve_addr();
    let text = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend f\n  bind {fe}\n  {rule}\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let out = Command::new(binary())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn")
        .wait_with_output()
        .expect("wait");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A reply-action refusal: the config must not start, and the output must
/// contain `want`. On the oracle the reply parser's message ends in a
/// newline and the caller appends `.`, so the ALERT line is followed by a
/// lone `.` line; Alcyon prints the message on one line.
fn refused(rule: &str, want: &str) {
    let (ok, all) = check(rule);
    assert!(!ok, "{rule}: config accepted:\n{all}");
    assert!(all.contains(want), "{rule}: want `{want}` in:\n{all}");
    if std::env::var("T281_ORACLE").is_ok() {
        assert!(
            all.contains(&format!("{want}\n.\n")),
            "{rule}: oracle must print a lone `.` line after `{want}` in:\n{all}"
        );
    }
}

/// A refusal whose message has no trailing newline in HAProxy (so no lone
/// `.` line follows): the config must not start, and the output must
/// contain `want`.
fn refused_plain(rule: &str, want: &str) {
    let (ok, all) = check(rule);
    assert!(!ok, "{rule}: config accepted:\n{all}");
    assert!(all.contains(want), "{rule}: want `{want}` in:\n{all}");
}

/// The same for `http-error`, whose caller prints a blank line after the
/// message instead of a lone `.`.
fn refused_http_error(rule: &str, want: &str) {
    let (ok, all) = check(rule);
    assert!(!ok, "{rule}: config accepted:\n{all}");
    assert!(all.contains(want), "{rule}: want `{want}` in:\n{all}");
    if std::env::var("T281_ORACLE").is_ok() {
        assert!(
            all.contains(&format!("{want}\n\n")),
            "{rule}: oracle must print a blank line after `{want}` in:\n{all}"
        );
    }
}

fn accepted(rule: &str) {
    let (ok, all) = check(rule);
    assert!(ok, "{rule}: config refused:\n{all}");
}

#[test]
fn unknown_reply_keywords_are_fuzzy() {
    refused("http-request deny foo", "unknown keyword 'foo' in 'deny'.");
    refused("http-response deny foo", "unknown keyword 'foo' in 'deny'.");
    refused(
        "http-response deny status 403 deny_status 404",
        "unknown keyword 'deny_status' in 'deny'. Maybe you meant 'status' ?",
    );
    refused(
        "http-request deny status 403 content-type text/plain strng x",
        "unknown keyword 'strng' in 'deny'. Maybe you meant 'string' ?",
    );
    refused("http-request return status 200 foo", "unknown keyword 'foo' in 'return'.");
    refused(
        "http-request return stats",
        "unknown keyword 'stats' in 'return'. Maybe you meant 'status' ?",
    );
    refused(
        "http-request return status 200 hdrs x y",
        "unknown keyword 'hdrs' in 'return'. Maybe you meant 'hdr' ?",
    );
    refused("http-request tarpit foo", "unknown keyword 'foo' in 'tarpit'.");
    refused(
        "http-request tarpit status 403 deny_status 404",
        "unknown keyword 'deny_status' in 'tarpit'. Maybe you meant 'status' ?",
    );
    // `return` never had the legacy form: `deny_status` is unknown to the
    // reply parser even as the first argument.
    refused(
        "http-request return deny_status 404",
        "unknown keyword 'deny_status' in 'return'. Maybe you meant 'status' ?",
    );
    // The legacy `deny_status` alone (first) is still accepted.
    accepted("http-request deny deny_status 404");
    accepted("http-request tarpit deny_status 404");
    // A non-reply action keeps the old condition message.
    refused_plain(
        "http-request set-header X y foo",
        "'http-request set-header' expects either 'if' or 'unless' followed by a condition but found 'foo'.",
    );
    // `http-error` carries its own prefix.
    refused_http_error(
        "http-error status 400 strng x",
        "http-error : unknown keyword 'strng' in 'http-error'. Maybe you meant 'string' ?",
    );
}

/// A reply keyword with its value missing is a known keyword: HAProxy says
/// what it expects, not that the keyword is unknown (`http_parse_http_reply`,
/// the `expects` arms). Measured on 3.6-dev1 (2026-12-21).
#[test]
fn known_reply_keyword_missing_its_value() {
    for (rule, want) in [
        ("http-request return status", "'status' expects <status_code> as argument"),
        ("http-request deny status", "'status' expects <status_code> as argument"),
        ("http-request return content-type", "'content-type' expects <ctype> as argument"),
        ("http-request return status 200 hdr", "'hdr' expects <name> and <value> as arguments"),
        ("http-request return status 200 hdr x", "'hdr' expects <name> and <value> as arguments"),
        ("http-request return string", "'string' expects <str> as argument"),
        ("http-request return lf-string", "'lf-string' expects <fmt> as argument"),
    ] {
        refused_plain(rule, want);
    }
}

/// The first unknown word before `deny_status` is reported, not `deny_status`
/// itself (`parse_http_deny` / `http_parse_http_reply`, left-to-right).
/// Measured on the 3.6-dev1 oracle with `-c -f` (2026-12-21).
#[test]
fn unknown_word_before_deny_status_is_first() {
    refused(
        "http-request deny bogus deny_status 403",
        "error detected in frontend 'f' while parsing 'http-request deny' rule : unknown keyword 'bogus' in 'deny'.",
    );
    refused(
        "http-response deny bogus deny_status 403",
        "error detected in frontend 'f' while parsing 'http-response deny' rule : unknown keyword 'bogus' in 'deny'.",
    );
    refused(
        "http-request tarpit bogus deny_status 403",
        "error detected in frontend 'f' while parsing 'http-request tarpit' rule : unknown keyword 'bogus' in 'tarpit'.",
    );
    refused(
        "http-request deny status 403 deny_status 404",
        "error detected in frontend 'f' while parsing 'http-request deny' rule : unknown keyword 'deny_status' in 'deny'. Maybe you meant 'status' ?",
    );
    accepted("http-request deny deny_status 403");
    accepted("http-request tarpit deny_status 403");
    accepted("http-response deny deny_status 403");
}

/// The words are read from left to right, each with its values, and the first wrong one is
/// reported with the rule's name, whatever a later one is.
#[test]
fn reply_words_are_read_left_to_right_with_their_values() {
    for (list, act) in [("http-request", "deny"), ("http-response", "deny"), ("http-request", "tarpit")] {
        for (args, want) in [
            ("5 deny_status 403", format!("unknown keyword '5' in '{act}'.")),
            ("bogus status 99", format!("unknown keyword 'bogus' in '{act}'.")),
            ("status bogus", "Unexpected status code '0'.".to_string()),
            ("deny_status 99", "Unexpected status code '99'.".to_string()),
            ("deny_status", "'status' expects <status_code> as argument.".to_string()),
            ("hdr a", "'hdr' expects <name> and <value> as arguments.".to_string()),
            ("hdr deny_status", "'hdr' expects <name> and <value> as arguments.".to_string()),
            ("string x string y deny_status 403", "unexpected 'string' argument, 'string' already defined.".to_string()),
        ] {
            let rule = format!("{list} {act} {args}");
            refused_plain(&rule, &format!("error detected in frontend 'f' while parsing '{list} {act}' rule : {want}\n"));
        }
        // Values that are keywords elsewhere.
        accepted(&format!("{list} {act} hdr a deny_status status 200"));
        accepted(&format!("{list} {act} content-type status string x"));
    }
    refused_plain(
        "http-request return status 99",
        "error detected in frontend 'f' while parsing 'http-request return' rule : Unexpected status code '99'.\n",
    );
}
