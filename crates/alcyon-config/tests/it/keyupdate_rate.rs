// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.ssl.keyupdate-rate-limit` (T-keyupdate): the number of TLS 1.3 KeyUpdate messages a
//! connection may send per second; 0 disables the limit. `HAProxy` parses it with `atoi` (a
//! word is 0) and refuses a negative value; a missing argument is refused with a number
//! message. Every text below is measured with `haproxy -c` (3.5-dev11).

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
fn the_limit_is_stored() {
    assert_eq!(global("global\n tune.ssl.keyupdate-rate-limit 10\n").tune_ssl_keyupdate_rate_limit, 10);
    assert_eq!(global("global\n tune.ssl.keyupdate-rate-limit 0\n").tune_ssl_keyupdate_rate_limit, 0);
    assert_eq!(global("global\n daemon\n").tune_ssl_keyupdate_rate_limit, 100, "unset is the HAProxy default of 100");
    // `atoi`: a word is 0, a number stops at the first non-digit; both load.
    assert_eq!(global("global\n tune.ssl.keyupdate-rate-limit abc\n").tune_ssl_keyupdate_rate_limit, 0);
    assert_eq!(global("global\n tune.ssl.keyupdate-rate-limit 12abc\n").tune_ssl_keyupdate_rate_limit, 12);
}

#[test]
fn syntax_errors_are_haproxys() {
    let k = "tune.ssl.keyupdate-rate-limit";
    assert_eq!(refusal(&format!("global\n {k}\n")).1, format!("'{k}' expects a number (KeyUpdates/s, 0 to disable)."));
    assert_eq!(refusal(&format!("global\n {k} -1\n")).1, format!("'{k}' expects a positive number."));
    assert_eq!(refusal(&format!("global\n {k} 10 20\n")).1, format!("'{k}' cannot handle unexpected argument '20'."));
}

#[test]
fn a_warning_names_the_keyword_and_says_it_has_no_effect() {
    let g = global("global\n tune.ssl.keyupdate-rate-limit 10\n daemon\n");
    assert_eq!(g.load_warnings.len(), 1);
    assert_eq!(g.load_warnings[0].line, 2);
    assert!(g.load_warnings[0].text.contains("tune.ssl.keyupdate-rate-limit"));
    assert!(g.load_warnings[0].text.contains("no effect"));
}
