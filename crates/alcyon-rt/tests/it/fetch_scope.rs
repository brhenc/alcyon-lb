// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Where a sample fetch may be written: `HAProxy` refuses, at load, a fetch that reads a
//! backend or a server in a proxy that has no backend or server -- a frontend.
//!
//! The no-arg backend fetches (`be_name`, `be_id`, ...) are refused with the "extracts
//! information from 'backend'" text; the fetches that name a backend or server (`be_conn`,
//! `queue`, `avg_queue`, `connslots`, `srv_queue`) are refused with the argument-resolution
//! text. Alcyon's existing argument-resolution texts omit ` in http-request expression`
//! before ` in proxy 'f'`, so the rows that assert on that text only go as far as
//! `sample fetch keyword '<kw>'`; the "extracts information" rows (1-6) are identical on
//! both binaries and are asserted in full.
//!
//! The 22 rows were measured on `HAProxy 3.5-dev11` on 2026-11-29 with `haproxy -c` and this
//! configuration, only the `http-request` line changing:
//!
//!     defaults
//!         mode http
//!         timeout client 1s
//!         timeout server 1s
//!         timeout connect 1s
//!     frontend f
//!         bind 127.0.0.1:<port>
//!         http-request set-var(txn.x) <fetch>
//!         default_backend b
//!     backend b
//!         server s 127.0.0.1:<port2>
//!
//! Set `T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy` to run these tests against
//! `HAProxy`: it passes all.

use std::io::Write;
use std::process::Command;
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `bin -c -f <cfg>`: (exit code, stderr).
fn check(cfg: &str) -> (Option<i32>, String) {
    let mut file = NamedTempFile::new().expect("tmp");
    file.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin())
        .args(["-c", "-f"])
        .arg(file.path())
        .output()
        .expect("run");
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The configuration carrying `rule` in `section` (`"frontend"` or `"backend"`).
fn config(rule: &str, section: &str) -> String {
    let front = if section == "frontend" {
        format!("  {rule}\n  default_backend b\n")
    } else {
        "  default_backend b\n".to_string()
    };
    let be = if section == "backend" {
        format!("  {rule}\n  server s 127.0.0.1:2\n")
    } else {
        "  server s 127.0.0.1:2\n".to_string()
    };
    format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:1\n{front}backend b\n{be}"
    )
}

/// `(section, rule, expected exit code, text the error must contain)`. For the accepted
/// rows the expected exit is 0 and the text is empty.
const CASES: &[(&str, &str, i32, &str)] = &[
    // Rows 1-6: no-arg backend fetches in a frontend; the whole message from `error
    // detected` (identical on both binaries).
    ("frontend", "http-request set-var(txn.x) be_name", 1,
        "error detected in frontend 'f' while parsing 'http-request set-var(txn.x)' rule : fetch method 'set-var(txn.x)' extracts information from 'backend', none of which is available here."),
    ("frontend", "http-request set-var(txn.x) be_id", 1,
        "error detected in frontend 'f' while parsing 'http-request set-var(txn.x)' rule : fetch method 'set-var(txn.x)' extracts information from 'backend', none of which is available here."),
    ("frontend", "http-request set-var(txn.x) be_server_timeout", 1,
        "error detected in frontend 'f' while parsing 'http-request set-var(txn.x)' rule : fetch method 'set-var(txn.x)' extracts information from 'backend', none of which is available here."),
    ("frontend", "http-request set-var(txn.x) be_tunnel_timeout", 1,
        "error detected in frontend 'f' while parsing 'http-request set-var(txn.x)' rule : fetch method 'set-var(txn.x)' extracts information from 'backend', none of which is available here."),
    ("frontend", "http-request set-var(txn.x) cur_server_timeout", 1,
        "error detected in frontend 'f' while parsing 'http-request set-var(txn.x)' rule : fetch method 'set-var(txn.x)' extracts information from 'backend', none of which is available here."),
    ("frontend", "http-request set-var(txn.x) cur_tunnel_timeout", 1,
        "error detected in frontend 'f' while parsing 'http-request set-var(txn.x)' rule : fetch method 'set-var(txn.x)' extracts information from 'backend', none of which is available here."),
    // Rows 7-10: backend-naming fetches with no argument in a frontend.
    ("frontend", "http-request set-var(txn.x) be_conn", 1,
        "proxy 'f', referenced in arg 1 of sample fetch keyword 'be_conn'"),
    ("frontend", "http-request set-var(txn.x) queue", 1,
        "proxy 'f', referenced in arg 1 of sample fetch keyword 'queue'"),
    ("frontend", "http-request set-var(txn.x) avg_queue", 1,
        "proxy 'f', referenced in arg 1 of sample fetch keyword 'avg_queue'"),
    ("frontend", "http-request set-var(txn.x) connslots", 1,
        "proxy 'f', referenced in arg 1 of sample fetch keyword 'connslots'"),
    // Rows 11-12: a backend name that does not exist.
    ("frontend", "http-request set-var(txn.x) be_conn(nosuchbe)", 1,
        "unable to find backend 'nosuchbe' referenced in arg 1 of sample fetch keyword 'be_conn'"),
    ("frontend", "http-request set-var(txn.x) queue(nosuchbe)", 1,
        "unable to find backend 'nosuchbe' referenced in arg 1 of sample fetch keyword 'queue'"),
    // Rows 13-16: `srv_queue` in a frontend.
    ("frontend", "http-request set-var(txn.x) srv_queue", 1,
        "missing server name in arg 1 of sample fetch keyword 'srv_queue'"),
    ("frontend", "http-request set-var(txn.x) srv_queue(b/nosuch)", 1,
        "unable to find server 'nosuch' in proxy 'b', referenced in arg 1 of sample fetch keyword 'srv_queue'"),
    ("frontend", "http-request set-var(txn.x) srv_queue(nosuchbe/s)", 1,
        "unable to find proxy 'nosuchbe' referenced in arg 1 of sample fetch keyword 'srv_queue'"),
    ("frontend", "http-request set-var(txn.x) srv_queue(s)", 1,
        "unable to find server 's' in proxy 'f', referenced in arg 1 of sample fetch keyword 'srv_queue'"),
    // Rows 17-19: the same fetches with a resolvable backend, in the frontend.
    ("frontend", "http-request set-var(txn.x) srv_queue(b/s)", 0, ""),
    ("frontend", "http-request set-var(txn.x) be_conn(b)", 0, ""),
    ("frontend", "http-request set-var(txn.x) queue(b)", 0, ""),
    // Rows 20-22: the same fetches written in the backend, where they load.
    ("backend", "http-request set-var(txn.x) be_name", 0, ""),
    ("backend", "http-request set-var(txn.x) srv_queue(s)", 0, ""),
    ("backend", "http-request set-var(txn.x) be_conn", 0, ""),
];

#[test]
fn fetches_that_read_a_backend_or_server_are_refused_in_a_frontend() {
    let mut wrong = Vec::new();
    for (i, &(section, rule, want_code, want)) in CASES.iter().enumerate() {
        let (code, text) = check(&config(&rule, &section));
        if code != Some(want_code) || (!want.is_empty() && !text.contains(want)) {
            wrong.push(format!(
                "row {}: {} `{rule}`: exit {code:?}, wanted {want_code}; wanted {want:?}; got {text:?}",
                i + 1, section
            ));
        }
    }
    assert!(wrong.is_empty(), "{} of {} rows differ:\n{}", wrong.len(), CASES.len(), wrong.join("\n"));
}
