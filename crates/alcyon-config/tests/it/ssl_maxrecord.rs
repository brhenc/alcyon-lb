// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.ssl.maxrecord` / `tune.ssl.hard-maxrecord` (T281) cap the size of the TLS records the
//! proxy sends: the former bounds each record to the value bytes of plaintext, the latter a cap no
//! record ever exceeds, and a value of 0 means "no limit". `HAProxy` parses both with
//! `ssl_parse_global_int` (`atoi`, so a word is 0), refuses a missing or a negative value, and does
//! not refuse a second occurrence (the last one wins). Every text below is measured with
//! `haproxy -c` (3.5-dev11).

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
fn the_size_is_stored() {
    let g = global("global\n tune.ssl.maxrecord 1400\n");
    assert_eq!(g.tune_ssl_maxrecord, 1400);
    assert_eq!(g.tune_ssl_hard_maxrecord, 0);
    assert_eq!(global("global\n tune.ssl.maxrecord 0\n").tune_ssl_maxrecord, 0, "0 is no limit");
    assert_eq!(global("global\n daemon\n").tune_ssl_maxrecord, 0, "unset is 0: no limit");
    assert_eq!(global("global\n tune.ssl.maxrecord abc\n").tune_ssl_maxrecord, 0, "atoi: a word is 0");
    assert_eq!(global("global\n tune.ssl.maxrecord 12abc\n").tune_ssl_maxrecord, 12, "atoi stops at the first non-digit");

    let g = global("global\n tune.ssl.hard-maxrecord 1000\n");
    assert_eq!(g.tune_ssl_hard_maxrecord, 1000);
    assert_eq!(g.tune_ssl_maxrecord, 0);
    assert_eq!(global("global\n tune.ssl.hard-maxrecord 0\n").tune_ssl_hard_maxrecord, 0, "0 is no limit");
    assert_eq!(global("global\n daemon\n").tune_ssl_hard_maxrecord, 0, "unset is 0: no limit");
    assert_eq!(global("global\n tune.ssl.hard-maxrecord abc\n").tune_ssl_hard_maxrecord, 0, "atoi: a word is 0");
    assert_eq!(global("global\n tune.ssl.hard-maxrecord 12abc\n").tune_ssl_hard_maxrecord, 12, "atoi stops at the first non-digit");
}

#[test]
fn syntax_errors_are_haproxys() {
    for k in ["tune.ssl.maxrecord", "tune.ssl.hard-maxrecord"] {
        assert_eq!(refusal(&format!("global\n {k}\n")).1, format!("'{k}' expects an integer argument."));
        assert_eq!(refusal(&format!("global\n {k} -1\n")).1, format!("'{k}' expects a positive numeric value."));
        assert_eq!(refusal(&format!("global\n {k} 16 extra\n")).1, format!("'{k}' cannot handle unexpected argument 'extra'."));
    }
}

#[test]
fn a_second_occurrence_overwrites() {
    // Unlike `tune.ssl.capture-buffer-size`, a second occurrence is not refused: the last value
    // wins (HAProxy overwrites the global; there is no "already configured" check).
    assert_eq!(global("global\n tune.ssl.maxrecord 1000\n tune.ssl.maxrecord 2000\n").tune_ssl_maxrecord, 2000);
    assert_eq!(global("global\n tune.ssl.hard-maxrecord 1000\n tune.ssl.hard-maxrecord 2000\n").tune_ssl_hard_maxrecord, 2000);
}
