// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `option spop-check` in a `backend` (S1) and in `defaults` (S2) — C0377.
//!
//! Measured on HAProxy 3.6-dev1-c28e778eb: both configs load (`rc=0`). Alcyon
//! refused the option with a stale "only TCP connect health checks are
//! implemented" message. The option must parse into the section's
//! `ProtoCheckConfig` so the check runner can act on it (AGENTS.md rule 5).

use alcyon_config::{ast::ProtoCheckConfig, parse_config};

#[test]
fn spop_check_in_backend_parses() {
    let cfg = parse_config(
        "backend b\n  mode tcp\n  option spop-check\n  server s1 127.0.0.1:18495 check inter 500ms\n",
    )
    .expect("option spop-check in a backend must parse");
    assert_eq!(
        cfg.backends[0].proto_check,
        Some(ProtoCheckConfig::Spop),
        "backend proto_check must carry the SPOP check"
    );
}

#[test]
fn spop_check_in_defaults_parses() {
    let cfg = parse_config(
        "defaults\n  mode tcp\n  option spop-check\n  timeout check 1s\nbackend b\n  server s1 127.0.0.1:18495 check inter 500ms\n",
    )
    .expect("option spop-check in defaults must parse");
    assert_eq!(
        cfg.defaults.as_ref().and_then(|d| d.proto_check.clone()),
        Some(ProtoCheckConfig::Spop),
        "defaults proto_check must carry the SPOP check"
    );
}
