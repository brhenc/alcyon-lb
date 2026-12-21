// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `spread-checks` / `max-spread-checks` (global): stagger check starts and jitter
//! check intervals. Measured on 3.5-dev11 (2026-12-20) via `haproxy -c`:
//! `spread-checks` takes `atol` (a non-numeric word is 0), 0..=50, a second
//! non-zero value only warns and keeps the first; `max-spread-checks` takes a
//! time in ms, with the parse_time overflow / unsupported-character messages.

use alcyon_config::{parse_str, Config, ConfigError, GlobalSection};

fn global_of(cfg: &str) -> Result<GlobalSection, ConfigError> {
    Ok(parse_str(cfg)?.global.expect("global section"))
}

fn ok(cfg: &str) -> GlobalSection {
    global_of(cfg).unwrap_or_else(|e| panic!("refused: {}", e.message))
}

fn refused(cfg: &str) -> String {
    global_of(cfg).expect_err("must be refused").message
}

#[test]
fn spread_checks_accepts_0_to_50() {
    assert_eq!(ok("global\n  spread-checks 0\n").spread_checks, Some(0));
    assert_eq!(ok("global\n  spread-checks 10\n").spread_checks, Some(10));
    assert_eq!(ok("global\n  spread-checks 50\n").spread_checks, Some(50));
    // `atol` semantics: a non-numeric word reads as 0.
    assert_eq!(ok("global\n  spread-checks abc\n").spread_checks, Some(0));
}

#[test]
fn spread_checks_out_of_range_and_missing_are_refused() {
    for bad in ["51", "-1", "999999999999999999999"] {
        let msg = refused(&format!("global\n  spread-checks {bad}\n"));
        assert!(msg.contains("'spread-checks' needs a positive value in range 0..50."), "{bad}: got {msg}");
    }
    let msg = refused("global\n  spread-checks\n");
    assert!(msg.contains("'spread-checks' expects an integer argument (0..50)."), "got {msg}");
}

#[test]
fn spread_checks_extra_argument_is_refused() {
    let msg = refused("global\n  spread-checks 10 extra\n");
    assert!(msg.contains("'spread-checks' cannot handle unexpected argument 'extra'."), "got {msg}");
}

#[test]
fn spread_checks_second_nonzero_warns_and_keeps_first() {
    let g = ok("global\n  spread-checks 10\n  spread-checks 20\n");
    assert_eq!(g.spread_checks, Some(10));
    assert!(g.load_warnings.iter().any(|w| w.text == "'spread-checks' already specified. Continuing."), "warnings: {:?}", g.load_warnings);
    // A first value of 0 does not block a later one (`global.spread_checks != 0` in HAProxy).
    let g = ok("global\n  spread-checks 0\n  spread-checks 20\n");
    assert_eq!(g.spread_checks, Some(20));
    assert!(g.load_warnings.is_empty(), "warnings: {:?}", g.load_warnings);
}

#[test]
fn max_spread_checks_accepts_times() {
    assert_eq!(ok("global\n  max-spread-checks 0\n").max_spread_checks_ms, Some(0));
    assert_eq!(ok("global\n  max-spread-checks 2000\n").max_spread_checks_ms, Some(2000));
    assert_eq!(ok("global\n  max-spread-checks 2s\n").max_spread_checks_ms, Some(2000));
    assert_eq!(ok("global\n  max-spread-checks 1m\n").max_spread_checks_ms, Some(60_000));
}

#[test]
fn max_spread_checks_bad_input_is_refused() {
    let msg = refused("global\n  max-spread-checks\n");
    assert!(msg.contains("'max-spread-checks' expects an integer argument (0..50)."), "got {msg}");
    let msg = refused("global\n  max-spread-checks abc\n");
    assert!(msg.contains("unsupported character 'a' in 'max-spread-checks' (wants an integer delay)."), "got {msg}");
    let msg = refused("global\n  max-spread-checks 999999999999999999d\n");
    assert!(msg.contains("timer overflow in argument <999999999999999999d> to <max-spread-checks>, maximum value is 2147483647 ms (~24.8 days)."), "got {msg}");
    let msg = refused("global\n  max-spread-checks 10 extra\n");
    assert!(msg.contains("'max-spread-checks' cannot handle unexpected argument 'extra'."), "got {msg}");
}

#[test]
fn spread_fields_default_to_none() {
    let g = ok("global\n");
    assert_eq!(g.spread_checks, None);
    assert_eq!(g.max_spread_checks_ms, None);
}
