// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.max-rules-at-once`, `tune.streams-elasticity`, `tune.ring.queues`,
//! `tune.ssl.ssl-ctx-cache-size` and `tune.ssl.force-private-cache` (T281): five global
//! tuning knobs Alcyon has no equivalent for, so each is accepted with a warning that names
//! the keyword and says it has no effect.
//!
//! Measured on the oracle (`HAProxy` 3.5-dev11-ce79f339c, `haproxy -c -f`) on 2026-12-12:
//! - `tune.max-rules-at-once 10` loads; `0` loads; `abc` loads (`atol`, so it is 0);
//!   `1.5` loads (`atol`, so it is 1); `-1` fails ("expects a positive numeric value");
//!   no argument fails ("expects a positive numeric value"); `10 20` fails
//!   ("cannot handle unexpected argument '20'.").
//! - `tune.streams-elasticity 100` loads; `0` loads; `50` fails
//!   ("expects 0 or a positive percentage value of 100 or above"); `-1` fails; `abc` fails;
//!   no argument fails (same message); `10 20` fails ("cannot handle unexpected argument '20'.").
//! - `tune.ring.queues 4` loads; `0` loads; `17` fails
//!   ("expects a number between 0 and 16 but got '17'."); `1000` fails; no argument loads
//!   (`atoi` of the empty word is 0); `10 20` fails ("cannot handle unexpected argument '20'.").
//! - `tune.ssl.ssl-ctx-cache-size 100` loads; `0` loads; `-1` fails
//!   ("expects a positive numeric value."); no argument fails
//!   ("expects an integer argument."); `100 abc` fails ("cannot handle unexpected argument 'abc'.").
//! - `tune.ssl.force-private-cache` loads; `1` fails
//!   ("cannot handle unexpected argument '1'.").

use std::path::PathBuf;
use std::process::Command;

/// The oracle binary, when `T281_ORACLE` points at one.
fn oracle() -> Option<PathBuf> {
    std::env::var_os("T281_ORACLE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// What the oracle does with `line`: `(loaded, stderr)`.
fn oracle_verdict(line: &str, tag: usize) -> Option<(bool, String)> {
    let oracle = oracle()?;
    let dir = std::env::temp_dir();
    let path = dir.join(format!("tune_misc_{}_{}.cfg", std::process::id(), tag));
    std::fs::write(&path, format!("global\n  {line}\n")).unwrap();
    let out = Command::new(oracle).arg("-c").arg("-f").arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    Some((out.status.success(), stderr))
}

/// What Alcyon does with `line`: `Ok(())` (loads) or `Err(message)`.
fn alcyon_verdict(line: &str) -> Result<(), String> {
    alcyon_config::parse_str(&format!("global\n  {line}\n")).map(|_| ()).map_err(|e| e.message)
}

/// Asserts that Alcyon behaves as `expected`, and — when the oracle is available — that the
/// oracle agrees. `expected` is `Ok(())` to require a load, `Err(msg)` to require a refusal
/// whose message contains `msg`.
fn check(line: &str, expected: Result<(), &str>, tag: usize) {
    let alcyon = alcyon_verdict(line);
    match expected {
        Ok(()) => assert!(alcyon.is_ok(), "Alcyon should load `{line}`: {alcyon:?}"),
        Err(msg) => {
            let e = alcyon.unwrap_err();
            assert!(e.contains(msg), "Alcyon should refuse `{line}` with {msg:?}: {e}");
        }
    }
    if let Some((oracle_loaded, oracle_stderr)) = oracle_verdict(line, tag) {
        match expected {
            Ok(()) => assert!(oracle_loaded, "oracle should load `{line}`: {oracle_stderr}"),
            Err(msg) => {
                assert!(!oracle_loaded, "oracle should refuse `{line}`: {oracle_stderr}");
                assert!(oracle_stderr.contains(msg), "oracle should say {msg:?}: {oracle_stderr}");
            }
        }
    }
}

#[test]
fn g1_max_rules_at_once_loads() {
    check("tune.max-rules-at-once 10", Ok(()), 1);
}

#[test]
fn g2_streams_elasticity_50_is_refused() {
    check(
        "tune.streams-elasticity 50",
        Err("'tune.streams-elasticity' expects 0 or a positive percentage value of 100 or above"),
        2,
    );
}

#[test]
fn g3_ring_queues_loads() {
    check("tune.ring.queues 4", Ok(()), 3);
}

#[test]
fn g4_ssl_ctx_cache_size_loads() {
    check("tune.ssl.ssl-ctx-cache-size 100", Ok(()), 4);
}

#[test]
fn g5_force_private_cache_loads() {
    check("tune.ssl.force-private-cache", Ok(()), 5);
}

#[test]
fn v1_streams_elasticity_boundary() {
    check("tune.streams-elasticity 100", Ok(()), 10);
    check("tune.streams-elasticity 0", Ok(()), 11);
    check(
        "tune.streams-elasticity -1",
        Err("'tune.streams-elasticity' expects 0 or a positive percentage value of 100 or above"),
        12,
    );
    check(
        "tune.streams-elasticity abc",
        Err("'tune.streams-elasticity' expects 0 or a positive percentage value of 100 or above"),
        13,
    );
}

#[test]
fn v2_ring_queues_bounds() {
    check("tune.ring.queues 0", Ok(()), 20);
    check(
        "tune.ring.queues 1000",
        Err("'tune.ring.queues' expects a number between 0 and 16 but got '1000'."),
        21,
    );
}

#[test]
fn v3_ssl_ctx_cache_size_refusals() {
    check(
        "tune.ssl.ssl-ctx-cache-size -1",
        Err("'tune.ssl.ssl-ctx-cache-size' expects a positive numeric value."),
        30,
    );
    check(
        "tune.ssl.ssl-ctx-cache-size",
        Err("'tune.ssl.ssl-ctx-cache-size' expects an integer argument."),
        31,
    );
}

#[test]
fn v4_max_rules_at_once_zero_loads() {
    check("tune.max-rules-at-once 0", Ok(()), 40);
}

#[test]
fn v5_force_private_cache_takes_no_argument() {
    check(
        "tune.ssl.force-private-cache 1",
        Err("'tune.ssl.force-private-cache' cannot handle unexpected argument '1'."),
        50,
    );
}

#[test]
fn max_rules_at_once_extra_rows() {
    check("tune.max-rules-at-once abc", Ok(()), 60);
    check("tune.max-rules-at-once 1.5", Ok(()), 61);
    check(
        "tune.max-rules-at-once -1",
        Err("'tune.max-rules-at-once' expects a positive numeric value"),
        62,
    );
    check(
        "tune.max-rules-at-once",
        Err("'tune.max-rules-at-once' expects a positive numeric value"),
        63,
    );
    check(
        "tune.max-rules-at-once 10 20",
        Err("'tune.max-rules-at-once' cannot handle unexpected argument '20'."),
        64,
    );
}

#[test]
fn ring_queues_extra_rows() {
    check("tune.ring.queues", Ok(()), 70);
    check(
        "tune.ring.queues 17",
        Err("'tune.ring.queues' expects a number between 0 and 16 but got '17'."),
        71,
    );
    check(
        "tune.ring.queues 10 20",
        Err("'tune.ring.queues' cannot handle unexpected argument '20'."),
        72,
    );
}

#[test]
fn streams_elasticity_extra_rows() {
    check(
        "tune.streams-elasticity",
        Err("'tune.streams-elasticity' expects 0 or a positive percentage value of 100 or above"),
        80,
    );
    check(
        "tune.streams-elasticity 10 20",
        Err("'tune.streams-elasticity' cannot handle unexpected argument '20'."),
        81,
    );
}

#[test]
fn ssl_ctx_cache_size_extra_rows() {
    check("tune.ssl.ssl-ctx-cache-size 0", Ok(()), 90);
    check(
        "tune.ssl.ssl-ctx-cache-size 100 abc",
        Err("'tune.ssl.ssl-ctx-cache-size' cannot handle unexpected argument 'abc'."),
        91,
    );
}

#[test]
fn accepted_keywords_warn_by_name() {
    // Each accepted keyword loads with one warning that names it and says it has no effect.
    for (line, keyword) in [
        ("tune.max-rules-at-once 10", "tune.max-rules-at-once"),
        ("tune.streams-elasticity 100", "tune.streams-elasticity"),
        ("tune.ring.queues 4", "tune.ring.queues"),
        ("tune.ssl.ssl-ctx-cache-size 100", "tune.ssl.ssl-ctx-cache-size"),
        ("tune.ssl.force-private-cache", "tune.ssl.force-private-cache"),
    ] {
        let c = alcyon_config::parse_str(&format!("global\n  {line}\n")).expect("loads");
        let g = c.global.expect("global section");
        let warnings: Vec<&str> = g.load_warnings.iter().map(|w| w.text.as_str()).collect();
        assert!(
            warnings.iter().any(|w| w.contains(keyword) && w.contains("no effect")),
            "{line}: warnings {warnings:?} should name {keyword} and say it has no effect"
        );
    }
}
