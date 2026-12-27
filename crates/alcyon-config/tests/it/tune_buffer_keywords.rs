// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Parser-level tests for the six global `tune.{rcvbuf,sndbuf,notsent-lowat}.{client,server}`
//! keywords (T281). The socket options they produce end-to-end are checked by the `alcyon-rt`
//! integration test `tune_socket_buffers`; this runs `parse_tune_size` in-process, including the
//! branches the socket tests never hit: the `K`/`M`/`G` suffixes, a character after the suffix,
//! and the two overflow guards. The expected messages match `HAProxy`'s `parse_size_ui` (see
//! `cfgparse-global.c`, `parse_size_err`); the overflow cases are not in the tested matrix, so
//! only that they are refused is asserted.

use alcyon_config::{parse_str, GlobalSection};

/// Parse a full configuration and return its global section, failing the test on any error.
fn parse_global(config: &str) -> GlobalSection {
    parse_str(config).expect("config should parse").global.expect("global section")
}

/// Parse a full configuration and return the error message, failing the test if it parsed.
fn reject_global(config: &str) -> String {
    parse_str(config)
        .expect_err("config should be refused")
        .message
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn the_six_keywords_parse_to_their_sizes() {
    let g = parse_global(
        "global\n  tune.rcvbuf.client 50000\n  tune.sndbuf.client 40000\n  tune.notsent-lowat.client 16384\n  tune.rcvbuf.server 30k\n  tune.sndbuf.server 50000\n  tune.notsent-lowat.server 8k\n",
    );
    assert_eq!(g.rcvbuf_client, Some(50000));
    assert_eq!(g.sndbuf_client, Some(40000));
    assert_eq!(g.notsent_lowat_client, Some(16384));
    assert_eq!(g.rcvbuf_server, Some(30 * 1024));
    assert_eq!(g.sndbuf_server, Some(50000));
    assert_eq!(g.notsent_lowat_server, Some(8 * 1024));
}

#[test]
fn the_k_m_g_suffixes_scale_the_value() {
    let g = parse_global(
        "global\n  tune.rcvbuf.client 1M\n  tune.sndbuf.server 1G\n  tune.rcvbuf.server 1k\n",
    );
    assert_eq!(g.rcvbuf_client, Some(1024 * 1024));
    assert_eq!(g.sndbuf_server, Some(1024 * 1024 * 1024));
    assert_eq!(g.rcvbuf_server, Some(1024));
}

#[test]
fn a_character_after_the_suffix_is_refused() {
    assert_eq!(
        reject_global("global\n  tune.rcvbuf.client 1Kx\n"),
        "unexpected 'x' after size passed to 'tune.rcvbuf.client'"
    );
}

#[test]
fn a_size_that_overflows_the_digit_run_is_refused() {
    // 2^64 does not fit a `usize`. The exact message is not part of the tested matrix.
    assert!(reject_global("global\n  tune.rcvbuf.client 18446744073709551616\n")
        .starts_with("unexpected"));
}

#[test]
fn a_size_that_overflows_after_the_suffix_is_refused() {
    // 2^64 - 1 shifted left by 30 does not fit a `usize`. The exact message is not part of the
    // tested matrix.
    assert!(reject_global("global\n  tune.sndbuf.server 18446744073709551615G\n")
        .starts_with("unexpected"));
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn a_keyword_with_no_argument_is_refused() {
    assert_eq!(
        reject_global("global\n  tune.notsent-lowat.server\n"),
        "'tune.notsent-lowat.server' expects an integer argument."
    );
    assert_eq!(
        reject_global("global\n  tune.rcvbuf.client\n"),
        "'tune.rcvbuf.client' expects an integer argument."
    );
}

#[test]
fn non_size_values_are_refused() {
    assert_eq!(
        reject_global("global\n  tune.sndbuf.server 1x\n"),
        "unexpected 'x' after size passed to 'tune.sndbuf.server'"
    );
    assert_eq!(
        reject_global("global\n  tune.rcvbuf.client abc\n"),
        "unexpected 'abc' after size passed to 'tune.rcvbuf.client'"
    );
    assert_eq!(
        reject_global("global\n  tune.sndbuf.client -5\n"),
        "unexpected '-5' after size passed to 'tune.sndbuf.client'"
    );
}

#[test]
fn a_second_specification_keeps_the_first_and_warns() {
    let g = parse_global(
        "global\n  tune.rcvbuf.client 1000\n  tune.rcvbuf.client 2000\n",
    );
    assert_eq!(g.rcvbuf_client, Some(1000));
    assert_eq!(g.load_warnings.len(), 1);
    assert_eq!(g.load_warnings[0].text, "'tune.rcvbuf.client' already specified. Continuing.");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn zero_means_not_set_and_loads_without_warning() {
    let g = parse_global(
        "global\n  tune.rcvbuf.server 0\n  tune.rcvbuf.client 1k\n  tune.notsent-lowat.client 1k\n",
    );
    assert_eq!(g.rcvbuf_server, Some(0));
    assert_eq!(g.rcvbuf_client, Some(1024));
    assert_eq!(g.notsent_lowat_client, Some(1024));
    assert!(g.load_warnings.is_empty());
}
