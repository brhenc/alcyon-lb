// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.ssl.cachesize` and `tune.ssl.lifetime` (T281): the session-ID cache size and the
//! lifetime of cached sessions and tickets. `HAProxy` parses `cachesize` with
//! `ssl_parse_global_int` (`atoi`, so a non-numeric word is 0) and `lifetime` with
//! `parse_time_err(.., TIME_UNIT_S)`; both refuse a second argument, and `lifetime` also a
//! non-numeric character and an overflow. A second occurrence overwrites the value (no
//! "already configured" error). Every text below is measured with `haproxy -c` (3.5-dev11).

use alcyon_config::ast::GlobalSection;
use alcyon_config::parse_str;

fn global(cfg: &str) -> GlobalSection {
    parse_str(cfg).unwrap_or_else(|e| panic!("refused: {}", e.message)).global.expect("global")
}

fn refusal(cfg: &str) -> (usize, String) {
    match parse_str(cfg) {
        Ok(_) => panic!("accepted:\n{cfg}"),
        Err(e) => (e.line, e.message),
    }
}

#[test]
fn the_cachesize_is_stored() {
    assert_eq!(global("global\n tune.ssl.cachesize 1024\n").tune_ssl_cachesize, Some(1024));
    assert_eq!(global("global\n tune.ssl.cachesize 0\n").tune_ssl_cachesize, Some(0));
    assert_eq!(global("global\n daemon\n").tune_ssl_cachesize, None, "unset: the default cache size");
    // `atoi`: a word is 0, a number stops at the first non-digit; both load.
    assert_eq!(global("global\n tune.ssl.cachesize abc\n").tune_ssl_cachesize, Some(0));
    assert_eq!(global("global\n tune.ssl.cachesize 12abc\n").tune_ssl_cachesize, Some(12));
}

#[test]
fn the_lifetime_is_stored() {
    assert_eq!(global("global\n tune.ssl.lifetime 6s\n").tune_ssl_lifetime, Some(6));
    assert_eq!(global("global\n tune.ssl.lifetime 6\n").tune_ssl_lifetime, Some(6));
    assert_eq!(global("global\n tune.ssl.lifetime 0\n").tune_ssl_lifetime, Some(0));
    assert_eq!(global("global\n daemon\n").tune_ssl_lifetime, None, "unset: the default lifetime");
}

#[test]
fn a_second_occurrence_overwrites() {
    assert_eq!(global("global\n tune.ssl.cachesize 5\n tune.ssl.cachesize 6\n").tune_ssl_cachesize, Some(6));
    assert_eq!(global("global\n tune.ssl.lifetime 5\n tune.ssl.lifetime 6\n").tune_ssl_lifetime, Some(6));
}

#[test]
fn syntax_errors_are_haproxys() {
    assert_eq!(refusal("global\n tune.ssl.cachesize\n").1, "'tune.ssl.cachesize' expects an integer argument.");
    assert_eq!(refusal("global\n tune.ssl.cachesize -1\n").1, "'tune.ssl.cachesize' expects a positive numeric value.");
    assert_eq!(refusal("global\n tune.ssl.cachesize 16 extra\n").1, "'tune.ssl.cachesize' cannot handle unexpected argument 'extra'.");
    assert_eq!(refusal("global\n tune.ssl.lifetime\n").1, "'tune.ssl.lifetime' expects ssl sessions <lifetime> in seconds as argument.");
    assert_eq!(refusal("global\n tune.ssl.lifetime abc\n").1, "unexpected character 'a' in argument to <tune.ssl.lifetime>.");
    assert_eq!(refusal("global\n tune.ssl.lifetime -1\n").1, "unexpected character '-' in argument to <tune.ssl.lifetime>.");
    assert_eq!(refusal("global\n tune.ssl.lifetime 5 6\n").1, "'tune.ssl.lifetime' cannot handle unexpected argument '6'.");
    assert_eq!(refusal("global\n tune.ssl.lifetime 99999999999s\n").1, "timer overflow in argument '99999999999s' to <tune.ssl.lifetime> (maximum value is 2147483647 s or ~68 years).");
}
