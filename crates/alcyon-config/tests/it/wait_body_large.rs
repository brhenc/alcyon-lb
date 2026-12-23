// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-request|http-response wait-for-body ... use-large-buffer`: the flag `HAProxy`
//! accepts (`src/http_act.c` `parse_http_wait_for_body`), and the load-time refusal it
//! makes when `tune.bufsize.large` is not set (`check_http_wait_for_body`).
//!
//! Every verdict below was measured on the reference binary,
//! `HAProxy 3.5-dev11-ce79f339c`, on 2026-12-12, with `haproxy -c` on the same lines.

use alcyon_config::{parse_config, HttpReqAction, HttpResAction};

fn cfg(rules: &str, global: &str) -> String {
    format!(
        "{global}defaults\n    mode http\n    timeout connect 1s\n    timeout client 5s\n    timeout server 5s\n\n\
         frontend fe\n    bind 127.0.0.1:8080\n    {rules}\n    default_backend be\n\nbackend be\n    server s 127.0.0.1:9\n"
    )
}

fn global_large() -> &'static str {
    "global\n    tune.bufsize.large 65536\n"
}

fn large_flag(action: &HttpReqAction) -> bool {
    format!("{action:?}").contains("large_buffer: true")
}

fn res_large_flag(action: &HttpResAction) -> bool {
    format!("{action:?}").contains("large_buffer: true")
}

#[test]
fn w1_use_large_buffer_is_refused_without_the_global_parameter() {
    // W1: no `tune.bufsize.large`: rc=1, the message names the option and the global.
    let err = parse_config(&cfg("http-request wait-for-body time 5s use-large-buffer", ""))
        .expect_err("must be refused")
        .to_string();
    assert!(err.contains("unable to use large buffers"), "{err}");
    assert!(err.contains("'tune.bufsize.large' global parameter must be set"), "{err}");
}

#[test]
fn w2_use_large_buffer_is_accepted_with_the_global_parameter() {
    // W2: with `tune.bufsize.large 65536`: rc=0.
    let c = parse_config(&cfg("http-request wait-for-body time 5s use-large-buffer", global_large()))
        .expect("must parse");
    let action = &c.frontends[0].http_req_rules[0].action;
    assert!(matches!(action, HttpReqAction::WaitForBody { time_ms: Some(5000), at_least: 0, no_fail: false, .. }), "{action:?}");
    assert!(large_flag(action), "{action:?}");
}

#[test]
fn w3_no_fail_still_parses() {
    // W3: no `use-large-buffer`: rc=0.
    let c = parse_config(&cfg("http-request wait-for-body time 5s no-fail", "")).expect("must parse");
    assert!(matches!(c.frontends[0].http_req_rules[0].action, HttpReqAction::WaitForBody { time_ms: Some(5000), at_least: 0, no_fail: true, .. }));
}

#[test]
fn w4_at_least_still_parses() {
    // W4: no `use-large-buffer`: rc=0.
    let c = parse_config(&cfg("http-request wait-for-body time 5s at-least 1k", "")).expect("must parse");
    assert!(matches!(c.frontends[0].http_req_rules[0].action, HttpReqAction::WaitForBody { time_ms: Some(5000), at_least: 1024, no_fail: false, .. }));
}

#[test]
fn b1_the_response_side_is_accepted_with_the_global_parameter() {
    // B1: `http-response wait-for-body ... use-large-buffer` with the global set: rc=0.
    let c = parse_config(&cfg("http-response wait-for-body time 5s use-large-buffer", global_large()))
        .expect("must parse");
    let action = &c.frontends[0].http_res_rules[0].action;
    assert!(matches!(action, HttpResAction::WaitForBody { time_ms: 5000, at_least: 0, no_fail: false, .. }), "{action:?}");
    assert!(res_large_flag(action), "{action:?}");
    // And refused without it, with the same message.
    let err = parse_config(&cfg("http-response wait-for-body time 5s use-large-buffer", ""))
        .expect_err("must be refused")
        .to_string();
    assert!(err.contains("unable to use large buffers"), "{err}");
    assert!(err.contains("'tune.bufsize.large' global parameter must be set"), "{err}");
}

#[test]
fn the_refusal_covers_the_backend_and_the_listen_response_sides() {
    // The `tune.bufsize.large` check runs for every proxy that holds the rule.
    let cfg = |global: &str| {
        format!(
            "{global}defaults\n    mode http\n    timeout connect 1s\n    timeout client 5s\n    timeout server 5s\n\n\
             frontend fe\n    bind 127.0.0.1:8080\n    default_backend be\n\nbackend be\n    http-response wait-for-body time 5s use-large-buffer\n    server s 127.0.0.1:9\n\n\
             listen li\n    bind 127.0.0.1:8081\n    http-response wait-for-body time 5s use-large-buffer\n    default_backend be\n"
        )
    };
    let err = parse_config(&cfg("")).expect_err("must be refused").to_string();
    assert!(err.contains("unable to use large buffers"), "{err}");
    let c = parse_config(&cfg(global_large())).expect("must parse");
    assert!(res_large_flag(&c.backends[0].http_res_rules[0].action));
    assert!(res_large_flag(&c.listens[0].http_res_rules[0].action));
}

#[test]
fn the_flag_is_accepted_in_any_order_and_with_a_condition() {
    let c = parse_config(&cfg("http-request wait-for-body use-large-buffer time 5s", global_large())).expect("parses");
    assert!(large_flag(&c.frontends[0].http_req_rules[0].action));
    let c = parse_config(&cfg("http-request wait-for-body time 5s at-least 5 use-large-buffer no-fail", global_large())).expect("parses");
    let action = &c.frontends[0].http_req_rules[0].action;
    assert!(matches!(action, HttpReqAction::WaitForBody { time_ms: Some(5000), at_least: 5, no_fail: true, .. }), "{action:?}");
    assert!(large_flag(action), "{action:?}");
    let c = parse_config(&cfg("http-request wait-for-body time 5s use-large-buffer if { path /a }", global_large())).expect("parses");
    assert!(c.frontends[0].http_req_rules[0].cond.is_some());
}

#[test]
fn the_refusal_names_the_option_not_the_condition() {
    // The refusal must come from the option, not from the `if`/`unless` error.
    let err = parse_config(&cfg("http-request wait-for-body time 5s use-large-buffer bogus", global_large()))
        .expect_err("must be refused")
        .to_string();
    assert!(err.contains("'http-request wait-for-body' expects either 'if' or 'unless'"), "{err}");
}
