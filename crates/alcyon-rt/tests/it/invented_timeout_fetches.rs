// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The five timeout fetches Alcyon registered that `HAProxy` 3.5 does not have:
//! `be_client_timeout`, `fe_connect_timeout`, `fe_server_timeout`, `fe_queue_timeout`,
//! `fe_tunnel_timeout`. They were invented by an early bulk port that made HAProxy's
//! timeout fetches symmetric. HAProxy's real set is not symmetric: a frontend has
//! `fe_client_timeout` and `fe_tarpit_timeout`; a backend has `be_connect_timeout`,
//! `be_queue_timeout`, `be_server_timeout`, `be_tarpit_timeout` and `be_tunnel_timeout`;
//! the current stream has the `cur_*_timeout` fetches.
//!
//! A configuration using one of the five loads on Alcyon, and `HAProxy` refuses it with
//! "unknown fetch method". Measured on 11-29 on the oracle (3.5-dev11) with `haproxy -c`
//! and the config below, with only the rule line changing: every row in `REFUSED` exits 1
//! and its message contains `unknown fetch method '<name>'`; every row in `ACCEPTED`
//! exits 0 (real `HAProxy` fetches).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run the same rows against `HAProxy`: it passes all.

use std::process::Command;

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A configuration with `fe_rule` in frontend `f` and `be_rule` in backend `b`, as in the
/// oracle run.
fn config(fe_rule: &str, be_rule: &str) -> String {
    format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:1\n  {fe_rule}\n  default_backend b\n\
         backend b\n  server s 127.0.0.1:2\n  {be_rule}\n"
    )
}

/// `<bin> -c -f <cfg>`: (exit code, stdout + stderr).
fn check(i: usize, cfg: &str) -> (Option<i32>, String) {
    let p = std::env::temp_dir().join(format!("alcyon_invtimeout_{}_{i}.cfg", std::process::id()));
    std::fs::write(&p, cfg).expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&p).output().expect("run -c");
    let _ = std::fs::remove_file(&p);
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// `(frontend rule, backend rule, text the error must contain)`. The text is asserted up to
/// and including `unknown fetch method '<name>'`: after that, Alcyon's wording differs
/// slightly from HAProxy's for the sample-expression and ACL rows.
const REFUSED: &[(&str, &str, &str)] = &[
    ("http-request set-var(txn.x) be_client_timeout", "", "unknown fetch method 'be_client_timeout'"),
    ("http-request set-var(txn.x) fe_connect_timeout", "", "unknown fetch method 'fe_connect_timeout'"),
    ("http-response set-var(txn.x) fe_server_timeout", "", "unknown fetch method 'fe_server_timeout'"),
    ("http-request set-var(txn.x) fe_queue_timeout", "", "unknown fetch method 'fe_queue_timeout'"),
    ("http-request set-var(txn.x) fe_tunnel_timeout", "", "unknown fetch method 'fe_tunnel_timeout'"),
    ("http-request set-header x %[fe_tunnel_timeout]", "", "unknown fetch method 'fe_tunnel_timeout'"),
    ("http-request deny if { fe_queue_timeout gt 0 }", "", "unknown fetch method 'fe_queue_timeout'"),
    ("", "http-request set-var(txn.x) be_client_timeout", "unknown fetch method 'be_client_timeout'"),
];

/// The controls: the real HAProxy timeout fetches (a frontend `fe_*`, the current stream
/// `cur_*`, a backend `be_*`), in frontend `f` or backend `b` as the fetch allows.
const ACCEPTED: &[(&str, &str)] = &[
    ("http-request set-var(txn.x) fe_client_timeout", ""),
    ("http-request set-var(txn.x) fe_tarpit_timeout", ""),
    ("http-request set-var(txn.x) cur_client_timeout", ""),
    ("http-request set-var(txn.x) cur_tarpit_timeout", ""),
    ("", "http-request set-var(txn.x) be_server_timeout"),
    ("", "http-request set-var(txn.x) be_tunnel_timeout"),
];

#[test]
fn alcyon_c_refuses_the_invented_timeout_fetches_as_haproxy_does() {
    let mut wrong = Vec::new();
    for (i, &(fe, be, want)) in REFUSED.iter().enumerate() {
        let (code, text) = check(i, &config(fe, be));
        if code != Some(1) || !text.contains(want) {
            wrong.push(format!("fe `{fe}` be `{be}`: exit {code:?}, wanted 1 and {want:?}; got {text:?}"));
        }
    }
    for (i, &(fe, be)) in ACCEPTED.iter().enumerate() {
        let (code, text) = check(100 + i, &config(fe, be));
        if code != Some(0) {
            wrong.push(format!("control fe `{fe}` be `{be}`: exit {code:?}, wanted 0; got {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} of {} cases differ from HAProxy:\n{}", wrong.len(), REFUSED.len() + ACCEPTED.len(), wrong.join("\n"));
}
