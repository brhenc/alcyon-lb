// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The implicit `resolvers default` section (`resolvers_create_default`,
//! `src/resolvers.c`, `REGISTER_PRE_CHECK`): HAProxy creates one from
//! `/etc/resolv.conf` before its checks when no section is named `default`,
//! so a server may say `resolvers default` with no `resolvers` section at
//! all. Case C0241, rows R1 and D (the live rows R2-R8 are in
//! `alcyon-rt`'s `default_resolvers.rs`).

use std::time::Duration;

use alcyon_config::ast::{DoResolve, ResolversSection};
use alcyon_config::{parse_resolv_conf, parse_str};

/// The `nameserver` addresses of the host's `/etc/resolv.conf`, in order.
/// `None` when the file cannot be read or has no usable `nameserver` line:
/// the rows that depend on it skip, with the reason printed.
fn host_nameservers() -> Option<Vec<String>> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let mut names = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("nameserver") else { continue };
        // A token right after the keyword is another keyword (`nameserverX`).
        if rest.starts_with(|c: char| !matches!(c, ' ' | '\t' | '\r')) {
            continue;
        }
        if let Some(addr) = rest.split(|c: char| matches!(c, ' ' | '\t' | '\r')).find(|t| !t.is_empty()) {
            names.push(addr.to_string());
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(names)
    }
}

fn with_default_server(lines: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nbackend b\n  server s1 localhost:9999 resolvers default init-addr none\n{lines}"
    )
}

#[test]
fn r1_a_server_may_name_resolvers_default_without_a_section() {
    let Some(expected) = host_nameservers() else {
        eprintln!("skip: /etc/resolv.conf has no usable nameserver line");
        return;
    };
    let cfg = parse_str(&with_default_server("")).expect("a server may name `resolvers default` with no section");
    let default = cfg
        .resolvers
        .iter()
        .find(|r| r.name == "default")
        .expect("the implicit `default` section");
    assert_eq!(cfg.resolvers.len(), 1, "only the implicit section");
    assert!(default.implicit, "built from /etc/resolv.conf, not declared");
    assert_eq!(
        default.nameservers.iter().map(|n| n.name.clone()).collect::<Vec<_>>(),
        expected,
        "nameservers named after the addresses, as `parse-resolv-conf` does"
    );
    assert!(default.nameservers.iter().all(|n| n.addr.port() == 53));
    // The defaults of any new section (`resolvers_new`).
    assert_eq!(default.accepted_payload_size, 512);
    assert_eq!(default.timeout_resolve, Duration::from_secs(1));
    assert_eq!(default.timeout_retry, Duration::from_secs(1));
    assert_eq!(default.hold.valid, Duration::from_secs(10));
    assert_eq!(default.hold.nx, Duration::from_secs(30));
    assert_eq!(default.hold.other, Duration::from_secs(30));
    assert_eq!(default.hold.refused, Duration::from_secs(30));
    assert_eq!(default.hold.timeout, Duration::from_secs(30));
    assert_eq!(default.resolve_retries, 3);
}

#[test]
fn d_a_declared_default_is_used_as_written() {
    let cfg = parse_str(&format!(
        "resolvers default\n  nameserver ns1 127.0.0.1:5353\n{}",
        with_default_server("")
    ))
    .expect("a declared `resolvers default` loads");
    assert_eq!(cfg.resolvers.len(), 1, "no second, implicit one");
    let default = &cfg.resolvers[0];
    assert_eq!(default.name, "default");
    assert!(!default.implicit, "a declared section is used as written");
    assert_eq!(default.nameservers.len(), 1);
    assert_eq!(default.nameservers[0].name, "ns1");
    assert_eq!(default.nameservers[0].addr.port(), 5353);
}

#[test]
fn a_do_resolve_may_name_the_implicit_default() {
    if host_nameservers().is_none() {
        eprintln!("skip: /etc/resolv.conf has no usable nameserver line");
        return;
    }
    let cfg = parse_str(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind 127.0.0.1:9998\n  http-request do-resolve(req.hdr(host),default) str(a)\n  default_backend b\n\
         backend b\n  server s1 127.0.0.1:9999\n",
    )
    .expect("a `do-resolve(...,default)` loads against the implicit section");
    let rule = &cfg.frontends[0].http_req_rules[0];
    assert_eq!(rule.action, alcyon_config::HttpReqAction::DoResolve(DoResolve {
        var_name: "req.hdr(host)".to_string(),
        resolvers: "default".to_string(),
        section_idx: 0,
        prefer_ipv4: false,
        expr: "str(a)".to_string(),
    }));
}

#[test]
fn the_master_process_gets_no_implicit_default() {
    if host_nameservers().is_none() {
        eprintln!("skip: /etc/resolv.conf has no usable nameserver line");
        return;
    }
    alcyon_config::set_master_process(true);
    let refused = parse_str(&with_default_server(""));
    alcyon_config::set_master_process(false);
    let err = refused.expect_err("in the master, `resolvers default` is refused exactly as before");
    assert!(
        err.alerts.iter().any(|(_, t)| t.contains("unable to find required resolvers 'default'")),
        "alerts: {err:?}"
    );
    parse_str(&with_default_server("")).expect("the same config loads once not in the master");
}

#[test]
fn parse_resolv_conf_of_a_missing_file_fails() {
    let mut sec = ResolversSection::new("default".to_string(), 0);
    assert!(parse_resolv_conf(&mut sec, "/definitely/not/there/resolv.conf").is_err());
    assert!(sec.nameservers.is_empty());
}

#[test]
fn parse_resolv_conf_of_an_empty_file_adds_nothing_and_warns_not() {
    let path = std::env::temp_dir().join(format!("alcyon_c0241_empty_{}.conf", std::process::id()));
    std::fs::write(&path, "# nothing but a comment\nsearch example.com\n").expect("write fixture");
    let mut sec = ResolversSection::new("default".to_string(), 0);
    let warnings = parse_resolv_conf(&mut sec, path.to_str().expect("utf8 path")).expect("an empty file reads");
    assert!(warnings.is_empty(), "no per-line warnings: {warnings:?}");
    assert!(sec.nameservers.is_empty(), "an implicit section with no nameserver is dropped");
    let _ = std::fs::remove_file(&path);
}
