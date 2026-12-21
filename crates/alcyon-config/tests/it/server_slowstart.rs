// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `slowstart <time>` on `server` and `default-server` (`srv_parse_slowstart`,
//! src/server.c): the warm-up timer of a server coming back up. Measured on
//! 3.5-dev11 (2026-12-21) via `haproxy -c`: the value is a time in ms, stored
//! in seconds rounded up (`(val + 999) / 1000`); over 2147483647 ms it is an
//! overflow, a non-numeric word an "unexpected character", a missing argument
//! an error. `default-server slowstart` is inherited by the servers.

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

fn server_line(rest: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}backend b\n  server s1 127.0.0.1:8080 {rest}\n"))
}

fn slowstart_of(cfg: &Result<Config, ConfigError>) -> Option<u32> {
    // `slowstart` is sparse, in the section's extras, not on the `Server`.
    cfg.as_ref().expect("must load").backends[0].server_extras.slowstart.iter().find(|(i, _)| *i == 0).map(|(_, v)| *v)
}

#[test]
fn slowstart_is_stored_in_seconds_rounded_up() {
    assert_eq!(slowstart_of(&server_line("slowstart 0")), Some(0));
    assert_eq!(slowstart_of(&server_line("slowstart 500ms")), Some(1));
    assert_eq!(slowstart_of(&server_line("slowstart 1000ms")), Some(1));
    assert_eq!(slowstart_of(&server_line("slowstart 30s")), Some(30));
    assert_eq!(slowstart_of(&server_line("slowstart 1m")), Some(60));
    assert_eq!(slowstart_of(&server_line("slowstart 1d")), Some(86_400));
    assert_eq!(slowstart_of(&server_line("slowstart 1500")), Some(2));
}

#[test]
fn slowstart_defaults_to_none_without_the_keyword() {
    assert_eq!(slowstart_of(&server_line("weight 3")), None);
}

#[test]
fn slowstart_bad_values_are_refused_with_haproxy_text() {
    let msg = server_line("slowstart xyz").expect_err("must be refused").message;
    assert!(msg.contains("unexpected character 'x' in 'slowstart' argument of server s1"), "got {msg}");
    let msg = server_line("slowstart 25d").expect_err("must be refused").message;
    assert!(msg.contains("overflow in argument <25d> to <slowstart> of server s1"), "got {msg}");
    assert!(msg.contains("2147483647 ms"), "got {msg}");
    // A word that is not a delay is not read as the next keyword either.
    assert!(server_line("slowstart backup").is_err());
    let msg = server_line("slowstart").expect_err("must be refused").message;
    assert!(msg.contains("'slowstart'"), "got {msg}");
}

#[test]
fn slowstart_is_inherited_from_default_server() {
    let cfg = parse_str(&format!("{DEFAULTS}backend b\n  default-server slowstart 10s\n  server s1 127.0.0.1:8080\n")).expect("must load");
    assert_eq!(cfg.backends[0].server_extras.slowstart, vec![(0, 10)]);
    // A server's own `slowstart` wins, including an explicit 0.
    let cfg = parse_str(&format!("{DEFAULTS}backend b\n  default-server slowstart 10s\n  server s1 127.0.0.1:8080 slowstart 5s\n")).expect("must load");
    assert_eq!(cfg.backends[0].server_extras.slowstart, vec![(0, 5)]);
    let cfg = parse_str(&format!("{DEFAULTS}backend b\n  default-server slowstart 10s\n  server s1 127.0.0.1:8080 slowstart 0\n")).expect("must load");
    assert_eq!(cfg.backends[0].server_extras.slowstart, vec![(0, 0)]);
    // And a `default-server` without one leaves the servers unset.
    let cfg = parse_str(&format!("{DEFAULTS}backend b\n  default-server weight 2\n  server s1 127.0.0.1:8080\n")).expect("must load");
    assert!(cfg.backends[0].server_extras.slowstart.is_empty());
}
