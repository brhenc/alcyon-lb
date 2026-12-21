// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `check-pool-conn-name`: the keyword names the idle-connection pool a health check
//! borrows from. Alcyon has no such check-side reuse yet (C0254), so the keyword must
//! be refused at load with a message naming C0254 rather than silently ignored: a check
//! that reuses a warm connection tests something different from a fresh connect.
//!
//! Measured on 3.6-dev1 (2026-12-20): `haproxy -c` accepts the keyword on a `server`
//! line (N1) and on a `default-server` line (N2), and refuses it with no argument (N3).

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n";

fn server_line(rest: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}backend b\n  server s1 127.0.0.1:18091 {rest}\n"))
}

fn default_server_line(rest: &str) -> Result<Config, ConfigError> {
    parse_str(&format!(
        "{DEFAULTS}backend b\n  default-server {rest}\n  server s1 127.0.0.1:18091 check\n  server s2 127.0.0.1:18092 check\n"
    ))
}

/// N1: on a `server` line the keyword must be refused, naming the missing piece.
#[test]
fn check_pool_conn_name_on_a_server_is_refused_naming_c0254() {
    let err = server_line("check check-pool-conn-name p1").expect_err("must refuse");
    let msg = err.to_string();
    assert!(msg.contains("check-pool-conn-name"), "got: {msg}");
    assert!(msg.contains("health checks reusing idle pooled connections are not implemented"), "must name the missing piece, got: {msg}");
    assert!(!msg.contains("C0254"), "an internal case id means nothing to an operator, got: {msg}");
}

/// N2: on a `default-server` line the same refusal applies (the keyword is `def`).
#[test]
fn check_pool_conn_name_on_default_server_is_refused_naming_c0254() {
    let err = default_server_line("check check-pool-conn-name p1").expect_err("must refuse");
    let msg = err.to_string();
    assert!(msg.contains("check-pool-conn-name"), "got: {msg}");
    assert!(msg.contains("health checks reusing idle pooled connections are not implemented"), "must name the missing piece, got: {msg}");
    assert!(!msg.contains("C0254"), "an internal case id means nothing to an operator, got: {msg}");
}

/// N3: with no argument the keyword is refused (already true; regression guard).
#[test]
fn check_pool_conn_name_without_an_argument_is_refused() {
    let err = server_line("check check-pool-conn-name").expect_err("must refuse");
    assert!(err.to_string().contains("check-pool-conn-name"), "got: {err}");
}
