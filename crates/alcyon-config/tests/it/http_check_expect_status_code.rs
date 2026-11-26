// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `status-code <expr>` argument of `http-check expect`: what `HAProxy`
//! (3.5-dev11) accepts and refuses at load, measured 2026-11-23 with `haproxy -c`
//! on a `mode http` backend with `option httpchk` and
//! `server s1 [::1]:<srv> id 7 check inter 300 rise 1 fall 1`.

use alcyon_config::{parse_str, Config, ConfigError};

fn parse(rule: &str) -> Result<Config, ConfigError> {
    parse_str(&format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         backend b\n  option httpchk\n  {rule}\n  server s 127.0.0.1:1 check\n"
    ))
}

/// `HAProxy` accepts `status-code <expr>` on an `http-check expect` rule (3.5-dev11 loads
/// it, and at run time overrides the reported code with the expression's value); Alcyon
/// must not refuse it at load.
#[test]
fn status_code_is_accepted() {
    for rule in [
        "http-check expect status 200 status-code int(77)",
        "http-check expect status 200 status-code res.hdr(x-code)",
        "http-check expect status 200 status-code int(77)\n  http-check expect string ok",
        "http-check expect status 200 status-code int(77) status-code res.hdr(x-code)",
    ] {
        parse(rule).unwrap_or_else(|e| panic!("HAProxy accepts `{rule}`: {}", e.message));
    }
}

/// The load-time refusals, as `HAProxy` worded them on 3.5-dev11.
#[test]
fn status_code_refusals() {
    // `http-check expect status 200 status-code`:
    //   ALERT 'http-check expect' : 'status-code' expects an expression as argument.
    let e = parse("http-check expect status 200 status-code").unwrap_err();
    assert!(
        e.message.contains("'status-code' expects an expression as argument"),
        "got: {}",
        e.message
    );

    // `http-check expect status 200 ! status-code int(1)`:
    //   ALERT 'http-check expect' : [!] not supported with 'status-code'.
    let e = parse("http-check expect status 200 ! status-code int(1)").unwrap_err();
    assert!(
        e.message.contains("[!] not supported with 'status-code'"),
        "got: {}",
        e.message
    );
}

/// The other `expect` arguments Alcyon does not implement are still refused.
#[test]
fn the_other_unsupported_arguments_stay_refused() {
    for rule in [
        "http-check expect status 200 on-success L7OKC",
        "http-check expect status 200 on-error L7CON",
        "http-check expect status 200 ok-status L7OKC",
        "http-check expect status 200 error-status L7CON",
        "http-check expect status 200 tout-status L7TOUT",
        "http-check expect status 200 custom",
    ] {
        assert!(parse(rule).is_err(), "`{rule}` must still be refused");
    }
}
