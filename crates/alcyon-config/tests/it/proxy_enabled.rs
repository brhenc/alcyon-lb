// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `enabled` in `frontend`/`listen`/`backend` and `disabled` in `defaults` (C0379).
//! Measured on HAProxy 3.6-dev1 with `haproxy -c` and live runs: every row parses, a
//! `defaults` `disabled` is inherited by frontends, listens and backends, and an `enabled`
//! in the section itself clears it for that proxy only. Before the fix Alcyon refused
//! `enabled` everywhere and `disabled` in `defaults` with `unknown keyword`.

use alcyon_config::parse_str;

fn cfg(defaults_extra: &str, frontend_extra: &str, backend_extra: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n{defaults_extra}\
         frontend fe\n  bind 127.0.0.1:18761\n{frontend_extra}  default_backend be\n\
         backend be\n{backend_extra}  server s1 127.0.0.1:18762\n"
    )
}

#[test]
fn e1_enabled_in_frontend_parses() {
    let c = parse_str(&cfg("", "  enabled\n", "")).expect("E1 parses");
    assert!(!c.frontends[0].disabled);
    assert!(!c.backends[0].disabled);
}

#[test]
fn e2_enabled_in_backend_parses() {
    let c = parse_str(&cfg("", "", "  enabled\n")).expect("E2 parses");
    assert!(!c.frontends[0].disabled);
    assert!(!c.backends[0].disabled);
}

#[test]
fn e3_defaults_disabled_frontend_enabled_backend_stays_disabled() {
    let c = parse_str(&cfg("  disabled\n", "  enabled\n", "")).expect("E3 parses");
    assert!(!c.frontends[0].disabled, "frontend `enabled` clears the inherited `disabled`");
    assert!(c.backends[0].disabled, "backend keeps the inherited `disabled`");
}

#[test]
fn e4_defaults_disabled_only_disables_everything() {
    let c = parse_str(&cfg("  disabled\n", "", "")).expect("E4 parses");
    assert!(c.frontends[0].disabled);
    assert!(c.backends[0].disabled);
}

#[test]
fn e5_control_no_enabled_or_disabled() {
    let c = parse_str(&cfg("", "", "")).expect("E5 parses");
    assert!(!c.frontends[0].disabled);
    assert!(!c.backends[0].disabled);
}

#[test]
fn enabled_in_listen_parses_and_clears_defaults_disabled() {
    let text = "defaults\n  mode http\n  disabled\nlisten li\n  bind 127.0.0.1:18763\n  enabled\n  server s1 127.0.0.1:18762\n";
    let c = parse_str(text).expect("listen `enabled` parses");
    assert!(!c.listens[0].disabled);
}

#[test]
fn defaults_disabled_is_inherited_by_listen() {
    let text = "defaults\n  mode http\n  disabled\nlisten li\n  bind 127.0.0.1:18763\n  server s1 127.0.0.1:18762\n";
    let c = parse_str(text).expect("parses");
    assert!(c.listens[0].disabled);
}

#[test]
fn disabled_then_enabled_in_same_section_is_enabled() {
    let c = parse_str(&cfg("", "  disabled\n  enabled\n", "")).expect("parses");
    assert!(!c.frontends[0].disabled);
}

#[test]
fn enabled_then_disabled_in_same_section_is_disabled() {
    let c = parse_str(&cfg("", "  enabled\n  disabled\n", "")).expect("parses");
    assert!(c.frontends[0].disabled);
}

fn refused_message(cfg: &str) -> String {
    parse_str(cfg).expect_err("refused").message
}

#[test]
fn disabled_with_trailing_argument_is_refused() {
    let msg = refused_message(&cfg("  disabled foo\n", "", ""));
    assert_eq!(msg, "'disabled' cannot handle unexpected argument 'foo'.");
    let msg = refused_message(&cfg("", "  disabled foo\n", ""));
    assert_eq!(msg, "'disabled' cannot handle unexpected argument 'foo'.");
    let msg = refused_message(&cfg("", "", "  disabled foo\n"));
    assert_eq!(msg, "'disabled' cannot handle unexpected argument 'foo'.");
    let msg = refused_message("defaults\n  mode http\nlisten li\n  bind 127.0.0.1:18763\n  disabled foo\n  server s1 127.0.0.1:18762\n");
    assert_eq!(msg, "'disabled' cannot handle unexpected argument 'foo'.");
}

#[test]
fn enabled_with_trailing_argument_is_refused() {
    let msg = refused_message(&cfg("  enabled foo\n", "", ""));
    assert_eq!(msg, "'enabled' cannot handle unexpected argument 'foo'.");
    let msg = refused_message(&cfg("", "  enabled foo\n", ""));
    assert_eq!(msg, "'enabled' cannot handle unexpected argument 'foo'.");
    let msg = refused_message(&cfg("", "", "  enabled foo\n"));
    assert_eq!(msg, "'enabled' cannot handle unexpected argument 'foo'.");
    let msg = refused_message("defaults\n  mode http\nlisten li\n  bind 127.0.0.1:18763\n  enabled foo\n  server s1 127.0.0.1:18762\n");
    assert_eq!(msg, "'enabled' cannot handle unexpected argument 'foo'.");
}
