// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `set-vars-from-map(<scope>,<file>[,<type>])` in `http-after-response` and in
//! `tcp-request connection` — the two rule sets C0304-SETVARSFROMMAP does not
//! name. Measured on HAProxy 3.6-dev1-c28e778eb (and 3.5-dev11): both lines
//! load, and the action parses with the same scope/file/type shape as the
//! `http-request` form.

use alcyon_config::{parse_config, HttpAfterResAction, TcpReqConnAction};

fn http_after_res_cfg(rule: &str) -> String {
    format!(
        "frontend f\n  bind 127.0.0.1:1\n  http-after-response {rule}\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n"
    )
}

fn tcp_conn_cfg(rule: &str) -> String {
    format!(
        "frontend f\n  bind 127.0.0.1:1\n  mode tcp\n  tcp-request connection {rule}\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n"
    )
}

#[test]
fn http_after_response_set_vars_from_map_parses() {
    let cfg = parse_config(&http_after_res_cfg("set-vars-from-map(txn,/tmp/sv/m.map)"))
        .expect("http-after-response set-vars-from-map must parse");
    let rule = &cfg.frontends[0].http_after_res_rules[0].rule;
    assert_eq!(
        rule.action,
        HttpAfterResAction::SetVarsFromMap {
            scope: "txn".into(),
            file: "/tmp/sv/m.map".into(),
            type_: "str".into(),
        },
        "default type is str"
    );
    assert!(rule.cond.is_none());
}

#[test]
fn http_after_response_set_vars_from_map_with_type_and_cond() {
    let cfg = parse_config(&http_after_res_cfg(
        "set-vars-from-map(sess,/tmp/sv/m.map,int) if { path /x }",
    ))
    .expect("typed set-vars-from-map with condition must parse");
    let rule = &cfg.frontends[0].http_after_res_rules[0].rule;
    assert_eq!(
        rule.action,
        HttpAfterResAction::SetVarsFromMap {
            scope: "sess".into(),
            file: "/tmp/sv/m.map".into(),
            type_: "int".into(),
        }
    );
    assert!(rule.cond.is_some());
}

#[test]
fn http_after_response_set_vars_from_map_bad_scope_and_type() {
    let err = parse_config(&http_after_res_cfg("set-vars-from-map(nope,/tmp/sv/m.map)"))
        .expect_err("bad scope must be refused");
    assert!(err.to_string().contains("invalid scope 'nope'"), "{err}");
    let err = parse_config(&http_after_res_cfg("set-vars-from-map(txn,/tmp/sv/m.map,bogus)"))
        .expect_err("bad type must be refused");
    assert!(err.to_string().contains("invalid type 'bogus'"), "{err}");
}

#[test]
fn tcp_request_connection_set_vars_from_map_parses() {
    let cfg = parse_config(&tcp_conn_cfg("set-vars-from-map(sess,/tmp/sv/m.map)"))
        .expect("tcp-request connection set-vars-from-map must parse");
    let rule = &cfg.frontends[0].tcp_req_conn_rules[0].rule;
    assert_eq!(
        rule.action,
        TcpReqConnAction::SetVarsFromMap {
            scope: "sess".into(),
            file: "/tmp/sv/m.map".into(),
            type_: "str".into(),
        }
    );
    assert!(rule.cond.is_none());
}

#[test]
fn tcp_request_connection_set_vars_from_map_with_type() {
    let cfg = parse_config(&tcp_conn_cfg("set-vars-from-map(req,/tmp/sv/m.map,bool)"))
        .expect("typed set-vars-from-map must parse");
    let rule = &cfg.frontends[0].tcp_req_conn_rules[0].rule;
    assert_eq!(
        rule.action,
        TcpReqConnAction::SetVarsFromMap {
            scope: "req".into(),
            file: "/tmp/sv/m.map".into(),
            type_: "bool".into(),
        }
    );
}
