// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `guid-prefix` on `bind` lines (listener GUIDs in the stats file).
//!
//! Measured on the oracle (3.5-dev11):
//!
//! * `bind 127.0.0.1:1 guid-prefix L` gives the listener `L-0`; `bind a,b` gives `L-0`, `L-1`;
//! * `guid-prefix` with no argument: `'guid-prefix' : expects an argument`;
//! * `guid-prefix a/b`: `error on GUID generation : invalid character '/'.`;
//! * a 126-character prefix (`-0` makes 128): `error on GUID generation : invalid length.`;
//! * a prefix that makes a listener GUID collide with a backend GUID:
//!   `error on GUID generation : duplicate entry with backend b-0.`;
//! * two bind lines with the same prefix: `error on GUID generation : duplicate entry with
//!   listener f (<file>:<line>).`;
//! * a proxy `guid` that collides with a listener GUID: `duplicate entry with frontend f`.

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

fn in_frontend(bind: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}frontend f\n  {bind}\n"))
}

#[test]
fn bind_guid_prefix_makes_one_guid_per_address() {
    let cfg = in_frontend("bind 127.0.0.1:18081,127.0.0.1:18082 guid-prefix L name l").unwrap();
    assert_eq!(cfg.frontends[0].binds.len(), 2);
    assert_eq!(cfg.frontends[0].binds[0].guid.as_deref(), Some("L-0"));
    assert_eq!(cfg.frontends[0].binds[1].guid.as_deref(), Some("L-1"));
}

#[test]
fn bind_guid_prefix_missing_argument() {
    let err = in_frontend("bind 127.0.0.1:18081 guid-prefix").unwrap_err();
    assert!(err.message.contains("'guid-prefix' : expects an argument"), "{err:?}");
}

#[test]
fn bind_guid_prefix_invalid_character() {
    let err = in_frontend("bind 127.0.0.1:18081 guid-prefix a/b").unwrap_err();
    assert!(err.message.contains("invalid character '/'"), "{err:?}");
}

#[test]
fn bind_guid_prefix_invalid_length() {
    let prefix = "a".repeat(126);
    let err = in_frontend(&format!("bind 127.0.0.1:18081 guid-prefix {prefix}")).unwrap_err();
    assert!(err.message.contains("invalid length"), "{err:?}");
}

#[test]
fn bind_guid_prefix_duplicate_with_backend() {
    let cfg = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:18081 guid-prefix be-b\n  default_backend b-0\nbackend b-0\n  guid be-b-0\n  server s1 127.0.0.1:18083 guid sv-1\n"
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("duplicate entry with backend b-0"), "{err:?}");
}

#[test]
fn bind_guid_prefix_duplicate_with_listener() {
    let cfg = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:18081 guid-prefix L\n  bind 127.0.0.1:18082 guid-prefix L\n"
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("duplicate entry with listener f"), "{err:?}");
}

#[test]
fn bind_guid_prefix_duplicate_with_frontend_guid() {
    let cfg = format!(
        "{DEFAULTS}frontend f\n  guid L-0\n  bind 127.0.0.1:18081 guid-prefix L\n"
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("duplicate entry with frontend f"), "{err:?}");
}

#[test]
fn bind_guid_prefix_not_given_leaves_no_guid() {
    let cfg = in_frontend("bind 127.0.0.1:18081 name l").unwrap();
    assert_eq!(cfg.frontends[0].binds[0].guid, None);
}

#[test]
fn listen_guid_prefix_makes_one_guid_per_address() {
    let cfg = parse_str(&format!("{DEFAULTS}listen x\n  bind 127.0.0.1:18081,127.0.0.1:18082 guid-prefix L\n")).unwrap();
    assert_eq!(cfg.listens[0].binds.len(), 2);
    assert_eq!(cfg.listens[0].binds[0].guid.as_deref(), Some("L-0"));
    assert_eq!(cfg.listens[0].binds[1].guid.as_deref(), Some("L-1"));
}
