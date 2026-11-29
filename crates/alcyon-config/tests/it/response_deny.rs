// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-response deny` takes the same reply arguments as `http-request deny` and
//! `http-request return`: `status`, `content-type`, `string`, `lf-string`, `file`,
//! `lf-file`, `hdr`, `errorfile`, `errorfiles` and `default-errorfiles`.
//!
//! `HAProxy` 3.5 sends them all as the reply that replaces the server's answer. Alcyon's
//! parser used to refuse every body argument (`'http-response deny' takes only 'status
//! <code>' in Alcyon`) while `HAProxy` accepts them; it now parses them with the shared
//! reply parser (`parse_error_body_args`) and sends them (crates/alcyon-rt,
//! `ResStop::Deny`). A word `HAProxy` does not know either is refused by both
//! (`tests/corpus/56_response_deny_unknown_argument.cfg`).

use alcyon_config::parse_config;

fn cfg(line: &str) -> String {
    format!(
        "defaults\n    mode http\n    timeout connect 1s\n    timeout client 5s\n    timeout server 5s\n\n\
         frontend fe\n    bind 127.0.0.1:8080\n    default_backend be\n\nbackend be\n    {line}\n"
    )
}

#[test]
fn a_status_is_accepted() {
    for line in [
        "http-response deny",
        "http-response deny deny_status 503",
        "http-response deny status 503 if { status 500 }",
    ] {
        assert!(parse_config(&cfg(line)).is_ok(), "{line}: {:?}", parse_config(&cfg(line)));
    }
}

#[test]
fn body_arguments_are_accepted_like_http_request_deny() {
    for line in [
        "http-response deny content-type text/plain string nope",
        "http-response deny deny_status 503 hdr X-A b",
        "http-response deny errorfile /dev/null",
        "http-response deny status 403 content-type text/plain lf-string \"x %[status]\"",
        "http-response deny status 403 hdr x-a 1 content-type text/plain string z",
    ] {
        assert!(parse_config(&cfg(line)).is_ok(), "{line}: {:?}", parse_config(&cfg(line)));
    }
}
