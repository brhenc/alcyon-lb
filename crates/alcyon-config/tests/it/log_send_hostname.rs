// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global log-send-hostname [<name>]` (`src/cfgparse-global.c`): the keyword is accepted
//! with or without a name, the first line wins, and the second only warns. The name goes
//! into the syslog header (`alcyon-rt` `tests/it/log_send_hostname.rs`).

use alcyon_config::parse_str;

#[test]
fn the_keyword_is_accepted() {
    let g = parse_str("global\n  thread-groups 1\n  log-send-hostname\n").expect("parse").global.expect("global");
    assert_eq!(g.log_send_hostname, Some(String::new()), "no name: the system's hostname");
}

#[test]
fn the_given_name_is_kept() {
    let g = parse_str("global\n  thread-groups 1\n  log-send-hostname myhost\n").expect("parse").global.expect("global");
    assert_eq!(g.log_send_hostname, Some("myhost".to_string()));
}

#[test]
fn the_first_line_wins_and_the_second_warns() {
    let g = parse_str("global\n  thread-groups 1\n  log-send-hostname first\n  log-send-hostname second\n")
        .expect("parse")
        .global
        .expect("global");
    assert_eq!(g.log_send_hostname, Some("first".to_string()), "the first line is kept");
    assert_eq!(g.load_warnings.len(), 1, "one warning");
    assert!(
        g.load_warnings[0].text.contains("'log-send-hostname' already specified. Continuing."),
        "the warning text: {}",
        g.load_warnings[0].text,
    );
}

#[test]
fn the_keyword_is_absent_by_default() {
    let g = parse_str("global\n  thread-groups 1\n").expect("parse").global.expect("global");
    assert_eq!(g.log_send_hostname, None);
}
