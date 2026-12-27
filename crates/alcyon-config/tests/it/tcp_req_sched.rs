// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `tcp-request content` scheduling actions: `set-retries`, `set-priority-class`,
//! `set-priority-offset` (and `set-nice`, already accepted). Measured on HAProxy
//! `3.6-dev1-c28e778eb` (`haproxy -c`): the three actions parse in a `listen` with
//! `tcp-request inspect-delay`, take exactly one argument, and the `tcp-response content`
//! side refuses them. `set-retries` reads its integer as `strtol(.., 0)` (so `0x3` is 3)
//! in 0..=100, else an expression; the priority actions take one fetch.

use alcyon_config::{parse_config, RetriesValue, TcpReqContentAction};

fn cfg(rule: &str) -> String {
    format!(
        "defaults\n  mode tcp\n  retries 0\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\n\
         listen l\n  bind 127.0.0.1:18301\n  tcp-request inspect-delay 1s\n  {rule}\n  server s 127.0.0.1:9\n"
    )
}

fn rule(rule: &str) -> TcpReqContentAction {
    parse_config(&cfg(rule)).expect(rule).listens[0].tcp_req_content_rules[0].action.clone()
}

#[test]
fn the_four_scheduling_actions_parse_in_tcp_request_content() {
    assert!(matches!(rule("tcp-request content set-retries 3"), TcpReqContentAction::SetRetries { value: RetriesValue::Fixed(3) }));
    assert!(matches!(rule("tcp-request content set-retries 0x3"), TcpReqContentAction::SetRetries { value: RetriesValue::Fixed(3) }));
    assert!(matches!(rule("tcp-request content set-retries int(3)"), TcpReqContentAction::SetRetries { value: RetriesValue::Expr(ref e) } if e == "int(3)"));
    assert!(matches!(rule("tcp-request content set-priority-class int(5)"), TcpReqContentAction::SetPriorityClass { ref expr } if expr == "int(5)"));
    assert!(matches!(rule("tcp-request content set-priority-offset int(100)"), TcpReqContentAction::SetPriorityOffset { ref expr } if expr == "int(100)"));
    // T4: `set-nice` already parses (TCPRESNICE); kept here so the row stays covered.
    assert!(matches!(rule("tcp-request content set-nice 5"), TcpReqContentAction::SetNice(5)));
    // T5: no scheduling rule at all.
    let c = parse_config(&cfg("tcp-request content accept")).expect("control");
    assert!(matches!(c.listens[0].tcp_req_content_rules[0].action, TcpReqContentAction::Accept));
}

#[test]
fn the_lines_haproxy_refuses_are_refused() {
    for (line, want) in [
        ("tcp-request content set-retries", "expects exactly 1 argument"),
        ("tcp-request content set-retries 101", "expects an expression or an integer between 1 and 100"),
        ("tcp-request content set-retries -1", "expects an expression or an integer between 1 and 100"),
        ("tcp-request content set-retries 5 6", "only accepts 'if' or 'unless'"),
        ("tcp-request content set-priority-class", "missing fetch method"),
        ("tcp-request content set-priority-class int(5) 6", "only accepts 'if' or 'unless'"),
        ("tcp-request content set-priority-offset", "missing fetch method"),
    ] {
        let err = parse_config(&cfg(line)).expect_err(line).to_string();
        assert!(err.contains(want), "{line}: {err}");
    }
}

#[test]
fn the_scheduling_actions_are_not_response_actions() {
    for line in [
        "tcp-response content set-retries 3",
        "tcp-response content set-priority-class int(5)",
        "tcp-response content set-priority-offset int(100)",
    ] {
        let err = parse_config(&cfg(line)).expect_err(line).to_string();
        assert!(err.contains("tcp-response content"), "{line}: {err}");
    }
}

/// `stream_parse_set_retries` (src/stream.c) wants a backend: `tcp-request content
/// set-retries` in a frontend or a named defaults section is refused, as its HTTP twin is.
/// Measured on HAProxy `3.6-dev1-c28e778eb`: rc=1 with "'tcp-request' only available in
/// backend or listen section" (frontend) and "'tcp-request' is not allowed in 'defaults'
/// sections" (named defaults). The priority actions stay accepted in a frontend (rc=0).
#[test]
fn set_retries_is_refused_outside_a_backend() {
    let base = "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n";
    let fe = format!("{base}frontend f\n  bind 127.0.0.1:18302\n  tcp-request content set-retries 3\n  default_backend b\nbackend b\n  server s 127.0.0.1:9\n");
    let err = parse_config(&fe).expect_err("frontend set-retries").to_string();
    assert!(err.contains("only available in backend or listen section"), "{err}");
    let nd = "defaults d\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n  tcp-request content set-retries 3\nlisten l from d\n  bind 127.0.0.1:18303\n  server s 127.0.0.1:9\n";
    let err = parse_config(nd).expect_err("defaults set-retries").to_string();
    assert!(err.contains("not allowed in 'defaults' sections"), "{err}");
    for act in ["set-priority-class int(1)", "set-priority-offset int(1)"] {
        let fe = format!("{base}frontend f\n  bind 127.0.0.1:18302\n  tcp-request content {act}\n  default_backend b\nbackend b\n  server s 127.0.0.1:9\n");
        parse_config(&fe).expect(act);
    }
}
