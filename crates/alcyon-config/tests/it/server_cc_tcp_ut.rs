// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `cc <algo>` and `tcp-ut <delay>` server keywords (T281): their argument
//! validation and the value that is stored.
//!
//! `cc` is stored verbatim (the kernel validates the name at `connect` time, so a bogus
//! name loads cleanly) and `tcp-ut` is a delay in milliseconds. The exact load-time
//! messages were measured on the `haproxy` oracle (3.5-dev11) with `haproxy -c`, one
//! keyword per run:
//!
//! * `cc` with no argument: `'server b/s' : 'cc' : missing TCP congestion control algorithm.`
//! * `tcp-ut` with no argument: `'server b/s' : 'tcp-ut' : missing TCP User Timeout value.`
//! * `tcp-ut <bad>` (non-numeric, negative, or a decimal): `'server b/s' : 'tcp-ut' : expects a positive delay in milliseconds.`
//! * `tcp-ut 2147483648`: `'server b/s' : timer overflow in argument '2147483648' to 'tcp-ut' (maximum value is 2147483647 ms or ~24.8 days).`
//! * `cc nosuch` and `tcp-ut 0` load cleanly (no error, no "not implemented" warning).
//!
//! On a `default-server` line the prefix is empty (no `server` name), and `tcp-ut` is
//! accepted but dropped there (a `default-server` has no address, so HAProxy does not
//! store the value).
//!
//! This file exists to drive the branches of `parse_tcp_ut` and the `cc`/`tcp-ut` keyword
//! arms that the keyword-acceptance tests (see `server_keywords.rs`, which only uses
//! `cc reno` and `tcp-ut 5s`) do not reach.

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str =
    "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

fn server_line(rest: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}backend b\n  server s1 127.0.0.1:8080 {rest}\n"))
}

fn default_server_line(rest: &str) -> Result<Config, ConfigError> {
    parse_str(&format!(
        "{DEFAULTS}backend b\n  default-server {rest}\n  server s1 127.0.0.1:8080\n"
    ))
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn cc_and_tcp_ut_server_keyword_validation() {
    // Row 9: `cc` with no argument is refused (the argument is not the next keyword).
    let err = server_line("cc").unwrap_err();
    assert!(
        err.message.contains("'cc' : missing TCP congestion control algorithm."),
        "got: {}",
        err.message
    );

    // Row 10: `tcp-ut` with no argument is refused.
    let err = server_line("tcp-ut").unwrap_err();
    assert!(
        err.message.contains("'tcp-ut' : missing TCP User Timeout value."),
        "got: {}",
        err.message
    );

    // Row 11: `tcp-ut` with a non-numeric argument is refused.
    let err = server_line("tcp-ut abc").unwrap_err();
    assert!(
        err.message.contains("'tcp-ut' : expects a positive delay in milliseconds."),
        "got: {}",
        err.message
    );

    // Row 12: `tcp-ut` with a negative argument is refused (same text as row 11).
    let err = server_line("tcp-ut -1").unwrap_err();
    assert!(
        err.message.contains("'tcp-ut' : expects a positive delay in milliseconds."),
        "got: {}",
        err.message
    );

    // A decimal argument is also refused (same text as row 11).
    let err = server_line("tcp-ut 1.5").unwrap_err();
    assert!(
        err.message.contains("'tcp-ut' : expects a positive delay in milliseconds."),
        "got: {}",
        err.message
    );

    // The delay may exceed u32::MAX only when it overflows the millisecond limit.
    let err = server_line("tcp-ut 2147483648").unwrap_err();
    assert!(
        err.message.contains(
            "timer overflow in argument '2147483648' to 'tcp-ut' (maximum value is 2147483647 ms or ~24.8 days)."
        ),
        "got: {}",
        err.message
    );

    // A digit string too long for u64 is an overflow too (same text).
    let err = server_line("tcp-ut 99999999999999999999").unwrap_err();
    assert!(
        err.message.contains(
            "timer overflow in argument '99999999999999999999' to 'tcp-ut' (maximum value is 2147483647 ms or ~24.8 days)."
        ),
        "got: {}",
        err.message
    );

    // Row 13: a bogus congestion-control name loads cleanly (validated by the kernel at connect).
    let cfg = server_line("cc nosuch").expect("cc nosuch must load");
    assert_eq!(cfg.backends[0].server_extras.cc.len(), 1);
    assert_eq!(cfg.backends[0].server_extras.cc[0].1.as_ref(), "nosuch");

    // Row 14: `tcp-ut 0` loads cleanly (it clears the timeout).
    let cfg = server_line("tcp-ut 0").expect("tcp-ut 0 must load");
    assert_eq!(cfg.backends[0].server_extras.tcp_ut.len(), 1);
    assert_eq!(cfg.backends[0].server_extras.tcp_ut[0].1, 0);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn tcp_ut_delay_units_are_accepted() {
    // No suffix: milliseconds.
    let cfg = server_line("tcp-ut 1500").expect("tcp-ut 1500 must load");
    assert_eq!(cfg.backends[0].server_extras.tcp_ut[0].1, 1500);

    // A `m` suffix: minutes.
    let cfg = server_line("tcp-ut 100m").expect("tcp-ut 100m must load");
    assert_eq!(cfg.backends[0].server_extras.tcp_ut[0].1, 100 * 60 * 1000);

    // An `h` suffix: hours.
    let cfg = server_line("tcp-ut 5h").expect("tcp-ut 5h must load");
    assert_eq!(cfg.backends[0].server_extras.tcp_ut[0].1, 5 * 3600 * 1000);

    // A `d` suffix: days.
    let cfg = server_line("tcp-ut 1d").expect("tcp-ut 1d must load");
    assert_eq!(cfg.backends[0].server_extras.tcp_ut[0].1, 1 * 86400 * 1000);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn default_server_cc_and_tcp_ut() {
    // `default-server cc` with no argument is refused (empty prefix).
    let err = default_server_line("cc").unwrap_err();
    assert!(
        err.message.contains("'cc' : missing TCP congestion control algorithm."),
        "got: {}",
        err.message
    );

    // `default-server tcp-ut` with no argument is refused (empty prefix).
    let err = default_server_line("tcp-ut").unwrap_err();
    assert!(
        err.message.contains("'tcp-ut' : missing TCP User Timeout value."),
        "got: {}",
        err.message
    );

    // `default-server tcp-ut` with a bogus argument is refused (empty prefix).
    let err = default_server_line("tcp-ut abc").unwrap_err();
    assert!(
        err.message.contains("'tcp-ut' : expects a positive delay in milliseconds."),
        "got: {}",
        err.message
    );

    // `default-server cc <algo>` is inherited (stored on the default-server config).
    let cfg = default_server_line("cc reno").expect("default-server cc reno must load");
    assert_eq!(
        cfg.backends[0].default_server.as_ref().unwrap().cc.as_deref(),
        Some("reno")
    );

    // `default-server tcp-ut` is accepted but dropped (no address), so the server's
    // extras carry no tcp-ut; only the cc is stored.
    let cfg = default_server_line("cc reno tcp-ut 3s")
        .expect("default-server cc reno tcp-ut 3s must load");
    assert_eq!(
        cfg.backends[0].default_server.as_ref().unwrap().cc.as_deref(),
        Some("reno")
    );
    assert_eq!(cfg.backends[0].server_extras.tcp_ut.len(), 0);
}
