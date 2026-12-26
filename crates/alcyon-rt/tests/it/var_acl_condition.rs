// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `var(...)` in an ACL or inline condition without `-m` is refused: `var(...)`
//! has output type `SMP_T_ANY`, which has no default ACL matching method. Measured on the
//! oracle (`HAProxy` 3.6-dev1, `haproxy -c`) on 2026-12-12:
//! - `http-request deny if { var(txn.x) foo }` and `http-request deny if { var(txn.x) }`
//!   are refused with `matching method must be specified first (using '-m') when using a`
//!   `sample fetch of this type ('var')`.
//! - `acl a var(txn.x) foo` and `acl a var(txn.x) ` are refused with the same message.
//! - `var(txn.x) -m found`, `var(txn.x) -m int 1`, `var(txn.x) -m str foo` load.
//! - `var(txn.x),lower foo` loads (the converter changes the output type Any -> Str).
//! - `req.payload(0,4) 0102` and `req.payload(0,4)` are refused with the same message;
//!   `path /a`, `method GET` and `src 127.0.0.1` load.
//! - `sc0_key foo` and `sc0_key` are refused with the same message; `sc_key foo` is refused
//!   with `fetch method 'sc_key' : expected type 'integer' at position 1` (it takes an
//!   integer argument).

use alcyon_config::parse_config;
use alcyon_rt::rule_exprs::validate_config;
use std::path::PathBuf;
use std::process::Command;

/// The oracle binary, when `T281_ORACLE` points at one.
fn oracle() -> Option<PathBuf> {
    std::env::var_os("T281_ORACLE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// What the oracle does with `cfg`: `(loaded, stderr)`.
fn oracle_verdict(cfg: &str, tag: usize) -> Option<(bool, String)> {
    let oracle = oracle()?;
    let dir = std::env::temp_dir();
    let path = dir.join(format!("var_acl_condition_{}_{}.cfg", std::process::id(), tag));
    std::fs::write(&path, cfg).unwrap();
    let out = Command::new(oracle).arg("-c").arg("-f").arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    Some((out.status.success(), stderr))
}

/// What Alcyon does with `cfg`: `Ok(())` (loads) or `Err(err)`.
fn alcyon_verdict(cfg: &str) -> Result<(), String> {
    let c = parse_config(cfg).map_err(|e| format!("parse: {e}"))?;
    validate_config(&c).map_err(|e| e.to_string())
}

/// Asserts that Alcyon behaves as `expected`, and — when the oracle is available —
/// that the oracle agrees. `expected` is `Ok(())` to require a load, or `Err(&str)`
/// to require a refusal whose message contains `msg`.
fn check(cfg: &str, expected: Result<(), &str>, tag: usize) {
        let alcyon = alcyon_verdict(cfg);
        match expected {
            Ok(()) => assert!(alcyon.is_ok(), "Alcyon should load {cfg}: {alcyon:?}"),
            Err(msg) => {
                let e = alcyon.unwrap_err();
                assert!(e.contains(msg), "Alcyon should refuse {cfg} with {msg:?}: {e}");
            }
        }
        if let Some((oracle_loaded, oracle_stderr)) = oracle_verdict(cfg, tag) {
            match expected {
                Ok(()) => assert!(oracle_loaded, "oracle should load {cfg}: {oracle_stderr}"),
                Err(msg) => {
                    assert!(!oracle_loaded, "oracle should refuse {cfg}: {oracle_stderr}");
                    assert!(oracle_stderr.contains(msg), "oracle should say {msg:?}: {oracle_stderr}");
                }
            }
        }
    }

fn base() -> String {
    "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:18080\n  default_backend b\nbackend b\n  server s1 127.0.0.1:1\n".to_string()
}

#[test]
fn c1_http_request_deny_var_with_pattern_is_refused() {
    let cfg = base() + "\n  http-request deny if { var(txn.x) foo }\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 1);
}

#[test]
fn c1_http_request_deny_var_without_pattern_is_refused() {
    let cfg = base() + "\n  http-request deny if { var(txn.x) }\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 2);
}

#[test]
fn c2_acl_var_with_pattern_is_refused() {
    let cfg = base() + "\n  acl a var(txn.x) foo\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 3);
}

#[test]
fn c2_acl_var_without_pattern_is_refused() {
    let cfg = base() + "\n  acl a var(txn.x)\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 4);
}

#[test]
fn c3_var_with_explicit_match_method_loads() {
    let cfg = base() + "\n  acl a var(txn.x) -m found\n";
    check(&cfg, Ok(()), 5);
    let cfg = base() + "\n  acl a var(txn.x) -m bool\n";
    check(&cfg, Ok(()), 6);
    let cfg = base() + "\n  acl a var(txn.x) -m str foo\n";
    check(&cfg, Ok(()), 7);
    let cfg = base() + "\n  acl a var(txn.x) -m int 1\n";
    check(&cfg, Ok(()), 8);
}

#[test]
fn c4_var_with_converter_loads() {
    let cfg = base() + "\n  acl a var(txn.x),lower foo\n";
    check(&cfg, Ok(()), 9);
}

#[test]
fn c5_payload_without_match_method_is_refused() {
    let cfg = base() + "\n  acl a req.payload(0,4) 0102\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 10);
}

#[test]
fn c5_payload_without_pattern_is_refused() {
    let cfg = base() + "\n  acl a req.payload(0,4)\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 11);
}

#[test]
fn c5_normal_fetches_load() {
    let cfg = base() + "\n  acl a path /a\n";
    check(&cfg, Ok(()), 12);
    let cfg = base() + "\n  acl a method GET\n";
    check(&cfg, Ok(()), 13);
    let cfg = base() + "\n  acl a src 127.0.0.1\n";
    check(&cfg, Ok(()), 14);
}

#[test]
fn c5_sc0_key_is_refused() {
    let cfg = base() + "\n  acl a sc0_key foo\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 15);
    let cfg = base() + "\n  acl a sc0_key\n";
    check(&cfg, Err("matching method must be specified first (using '-m') when using a sample fetch of this type"), 16);
}

#[test]
fn c5_sc_key_is_refused_for_argument() {
    let cfg = base() + "\n  acl a sc_key foo\n";
    check(&cfg, Err("fetch method 'sc_key' : expected type 'integer' at position 1"), 17);
}
