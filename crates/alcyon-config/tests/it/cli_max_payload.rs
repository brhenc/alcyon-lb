// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global tune.cli.max-payload-size <size>`: the largest payload a CLI command may carry in
//! its dedicated area (larger than the command-line buffer). Default 128 kB.
//!
//! Every message below is what `HAProxy` 3.5-dev11-ce79f339c printed for the same line on
//! 2026-12-12 (`haproxy -c -f`, the `global` line alone).

use alcyon_config::{parse_str, GlobalSection};

fn parse_global(config: &str) -> GlobalSection {
    parse_str(config).expect("config should parse").global.expect("global section")
}

fn reject_global(config: &str) -> String {
    parse_str(config).expect_err("config should be refused").message
}

#[test]
fn g1_a_size_is_accepted() {
    let g = parse_global("global\n  tune.cli.max-payload-size 1024\n");
    assert_eq!(g.cli_max_payload_size, Some(1024));
}

#[test]
fn g2_zero_is_accepted() {
    let g = parse_global("global\n  tune.cli.max-payload-size 0\n");
    assert_eq!(g.cli_max_payload_size, Some(0));
}

#[test]
fn g3_no_argument_is_refused() {
    assert_eq!(
        reject_global("global\n  tune.cli.max-payload-size\n"),
        "'tune.cli.max-payload-size' expects a size argument."
    );
}

#[test]
fn suffixes_and_overflows() {
    let g = parse_global("global\n  tune.cli.max-payload-size 128k\n");
    assert_eq!(g.cli_max_payload_size, Some(131072));
    let g = parse_global("global\n  tune.cli.max-payload-size 2m\n");
    assert_eq!(g.cli_max_payload_size, Some(2 * 1024 * 1024));
    let g = parse_global("global\n  tune.cli.max-payload-size 3g\n");
    assert_eq!(g.cli_max_payload_size, Some(3 * 1024 * 1024 * 1024));
    // 4g is past u32::MAX: the suffix is the character that overflows.
    assert_eq!(
        reject_global("global\n  tune.cli.max-payload-size 4g\n"),
        "unexpected 'g' after size passed to 'tune.cli.max-payload-size'"
    );
    // The digit run overflows: the first character that overflows is named.
    assert_eq!(
        reject_global("global\n  tune.cli.max-payload-size 4294967296\n"),
        "unexpected '6' after size passed to 'tune.cli.max-payload-size'"
    );
    assert_eq!(
        reject_global("global\n  tune.cli.max-payload-size 4294967296k\n"),
        "unexpected '6k' after size passed to 'tune.cli.max-payload-size'"
    );
    // A character after the suffix is named.
    assert_eq!(
        reject_global("global\n  tune.cli.max-payload-size 1k1\n"),
        "unexpected '1' after size passed to 'tune.cli.max-payload-size'"
    );
    // An extra argument is refused, like the other global size keywords.
    assert_eq!(
        reject_global("global\n  tune.cli.max-payload-size 1024 extra\n"),
        "'tune.cli.max-payload-size' cannot handle unexpected argument 'extra'."
    );
}
