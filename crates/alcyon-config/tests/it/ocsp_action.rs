// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `do-ocsp-request` in `http-request` and `tcp-request content` (C0385).
//!
//! Measured on the oracle (`HAProxy` 3.6-dev1): both forms load with `-c` rc=0. The
//! action takes `status-var <var>` (mandatory) and an optional `reason-var <var>`, in
//! either order; without a `status-var` it is refused.

use alcyon_config::{ast::DoOcspRequest, parse_str};

fn http_config(rule: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:18080 ssl crt /tmp/x.pem\n  {rule}\n  default_backend b\n\
         backend b\n  server s 127.0.0.1:18081\n"
    )
}

fn tcp_config(rule: &str) -> String {
    format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         listen l\n  bind 127.0.0.1:18080 ssl crt /tmp/x.pem\n  tcp-request inspect-delay 1s\n  {rule}\n  server s 127.0.0.1:18081\n"
    )
}

#[test]
fn http_request_do_ocsp_request_with_status_and_reason_var_parses() {
    let cfg = parse_str(&http_config(
        "http-request do-ocsp-request status-var txn.ocsp_status reason-var txn.ocsp_reason",
    ))
    .expect("do-ocsp-request with status-var and reason-var must parse");
    let action = &cfg.frontends[0].http_req_rules[0].action;
    assert!(
        matches!(
            action,
            alcyon_config::HttpReqAction::DoOcspRequest(DoOcspRequest {
                status_var,
                reason_var: Some(reason_var),
            }) if status_var == "txn.ocsp_status" && reason_var == "txn.ocsp_reason"
        ),
        "unexpected action: {action:?}"
    );
}

#[test]
fn http_request_do_ocsp_request_status_var_only_parses() {
    let cfg = parse_str(&http_config("http-request do-ocsp-request status-var txn.ocsp_status"))
        .expect("do-ocsp-request with only a status-var must parse");
    let action = &cfg.frontends[0].http_req_rules[0].action;
    assert!(
        matches!(
            action,
            alcyon_config::HttpReqAction::DoOcspRequest(DoOcspRequest {
                status_var,
                reason_var: None,
            }) if status_var == "txn.ocsp_status"
        ),
        "unexpected action: {action:?}"
    );
}

#[test]
fn http_request_do_ocsp_request_vars_in_either_order_parses() {
    let cfg = parse_str(&http_config(
        "http-request do-ocsp-request reason-var txn.ocsp_reason status-var txn.ocsp_status",
    ))
    .expect("do-ocsp-request accepts reason-var before status-var");
    let action = &cfg.frontends[0].http_req_rules[0].action;
    assert!(
        matches!(
            action,
            alcyon_config::HttpReqAction::DoOcspRequest(DoOcspRequest {
                status_var,
                reason_var: Some(reason_var),
            }) if status_var == "txn.ocsp_status" && reason_var == "txn.ocsp_reason"
        ),
        "unexpected action: {action:?}"
    );
}

#[test]
fn http_request_do_ocsp_request_without_status_var_is_refused() {
    let err = parse_str(&http_config("http-request do-ocsp-request reason-var txn.ocsp_reason"))
        .expect_err("a status-var is mandatory");
    assert!(err.to_string().contains("status-var"), "error names the missing status-var: {err}");
}

#[test]
fn tcp_request_content_do_ocsp_request_parses() {
    let cfg = parse_str(&tcp_config("tcp-request content do-ocsp-request status-var txn.ocsp_status"))
        .expect("do-ocsp-request in tcp-request content must parse");
    let action = &cfg.listens[0].tcp_req_content_rules[0].action;
    assert!(
        matches!(
            action,
            alcyon_config::TcpReqContentAction::DoOcspRequest(DoOcspRequest {
                status_var,
                reason_var: None,
            }) if status_var == "txn.ocsp_status"
        ),
        "unexpected action: {action:?}"
    );
}

#[test]
fn tcp_request_content_do_ocsp_request_without_status_var_is_refused() {
    let err = parse_str(&tcp_config("tcp-request content do-ocsp-request"))
        .expect_err("a status-var is mandatory in tcp-request content too");
    assert!(err.to_string().contains("status-var"), "error names the missing status-var: {err}");
}
