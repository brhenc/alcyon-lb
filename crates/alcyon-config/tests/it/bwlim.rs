// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `filter bwlim-in|bwlim-out` in per-stream mode and the `set-bandwidth-limit` action
//! (C0383). Measured against `HAProxy` 3.6-dev1 (`-c`), 2026-12-20: the per-stream filter
//! needs both `default-limit` and `default-period`, above 0; other filter types and the
//! shared mode (`key`/`table`) are refused, and a `set-bandwidth-limit` naming a filter the
//! proxy does not declare is an alert. The action accepts `limit`/`period` in any order,
//! either one, or none (the filter's defaults).

use alcyon_config::parse_str;

const HEAD: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";
const FILTER: &str = "  filter bwlim-out lim default-limit 1k default-period 1s\n";

fn frontend(body: &str) -> Result<alcyon_config::Config, alcyon_config::ConfigError> {
    parse_str(&format!(
        "{HEAD}frontend fe\n  bind 127.0.0.1:18341\n{body}  default_backend be\nbackend be\n  server s 127.0.0.1:1\n"
    ))
}

fn err_of(cfg: Result<alcyon_config::Config, alcyon_config::ConfigError>) -> String {
    cfg.expect_err("expected a refusal").message
}

#[test]
fn bwlim_filters_parse_in_frontend_and_backend() {
    frontend(FILTER).expect("filter bwlim-out in a frontend");
    frontend("  filter bwlim-in lim default-limit 1k default-period 1s\n").expect("filter bwlim-in");
    let cfg = parse_str(&format!(
        "{HEAD}frontend fe\n  bind 127.0.0.1:18341\n  default_backend be\nbackend be\n{FILTER}  server s 127.0.0.1:1\n"
    ))
    .expect("filter bwlim-out in a backend");
    assert_eq!(cfg.backends[0].bwlim_filters.len(), 1);
    assert_eq!(cfg.backends[0].bwlim_filters[0].name, "lim");
    assert_eq!(cfg.backends[0].bwlim_filters[0].default_limit, 1024);
    assert_eq!(cfg.backends[0].bwlim_filters[0].default_period_ms, 1000);
}

#[test]
fn set_bandwidth_limit_parses_in_the_three_rule_sets() {
    for rule in [
        "  http-response set-bandwidth-limit lim limit 1k period 1s\n",
        "  http-response set-bandwidth-limit lim\n",
        "  http-response set-bandwidth-limit lim limit 2k\n",
        "  http-response set-bandwidth-limit lim period 500ms\n",
        "  http-response set-bandwidth-limit lim period 500ms limit 2k if { path /x }\n",
        "  http-request set-bandwidth-limit lim limit 1k period 1s\n",
        "  tcp-request content set-bandwidth-limit lim limit 1k period 1s\n",
        "  tcp-request content set-bandwidth-limit lim\n",
    ] {
        frontend(&format!("{FILTER}{rule}")).unwrap_or_else(|e| panic!("{rule}: {}", e.message));
    }
    let cfg = frontend(&format!("{FILTER}  http-response set-bandwidth-limit lim limit 1k period 1s\n")).expect("http-response");
    assert!(matches!(
        &cfg.frontends[0].http_res_rules[0].action,
        alcyon_config::HttpResAction::SetBandwidthLimit { name, limit, period }
            if name == "lim" && *limit == Some(alcyon_config::BwlimValue::Fixed(1024)) && *period == Some(alcyon_config::BwlimValue::Fixed(1000))
    ));
}

#[test]
fn other_filter_types_and_the_shared_mode_are_refused_by_name() {
    let e = err_of(frontend("  filter compression algo gzip\n"));
    assert!(e.contains("compression"), "{e}");
    let e = err_of(frontend("  filter spoe engine\n"));
    assert!(e.contains("spoe"), "{e}");
    let e = err_of(frontend("  filter bwlim-out lim key src limit 1k period 1s\n"));
    assert!(e.contains("shared"), "{e}");
    let e = err_of(frontend("  filter bwlim-out lim table t limit 1k\n"));
    assert!(e.contains("shared"), "{e}");
}

#[test]
fn the_per_stream_filter_needs_both_defaults_above_zero() {
    let e = err_of(frontend("  filter bwlim-out lim\n"));
    assert!(e.contains("default-period"), "{e}");
    let e = err_of(frontend("  filter bwlim-out lim default-limit 1k\n"));
    assert!(e.contains("default-period"), "{e}");
    let e = err_of(frontend("  filter bwlim-out lim default-limit 0 default-period 1s\n"));
    assert!(e.contains("default-limit"), "{e}");
    let e = err_of(frontend("  filter bwlim-out lim default-limit 1k default-period 0\n"));
    assert!(e.contains("default-period"), "{e}");
}

#[test]
fn a_duplicate_filter_name_is_refused() {
    let e = err_of(frontend(&format!("{FILTER}{FILTER}")));
    assert!(e.contains("already declared") && e.contains("lim"), "{e}");
}

#[test]
fn set_bandwidth_limit_naming_no_filter_is_an_alert() {
    // The reference check, as `alcyon -c` runs it.
    for (body, want) in [
        ("  http-response set-bandwidth-limit nosuch limit 1k period 1s\n", "unable to find bwlim filter 'nosuch'"),
        // No filter declared at all: the same alert.
        ("  http-request set-bandwidth-limit lim limit 1k period 1s\n", "unable to find bwlim filter 'lim'"),
        ("  tcp-request content set-bandwidth-limit lim limit 1k period 1s\n", "unable to find bwlim filter 'lim'"),
    ] {
        let cfg = frontend(body).unwrap_or_else(|e| panic!("{body}: {}", e.message));
        let alerts = cfg.check_references().expect_err(body).alerts;
        let text = alerts.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("\n");
        assert!(text.contains(want), "{body}: {text}");
    }
    // A declared filter passes the reference check.
    frontend(&format!("{FILTER}  http-response set-bandwidth-limit lim limit 1k period 1s\n"))
        .expect("filter + action parse")
        .check_references()
        .expect("declared filter");
}

#[test]
fn a_bad_limit_or_period_in_the_action_is_refused() {
    let e = err_of(frontend(&format!("{FILTER}  http-response set-bandwidth-limit lim limit 12x period 1s\n")));
    assert!(e.contains("invalid size"), "{e}");
    frontend(&format!("{FILTER}  http-response set-bandwidth-limit lim limit 0 period 0\n")).expect("limit 0 / period 0 load");
    // A name is a sample expression: the load checks it with the rules' others.
    frontend(&format!("{FILTER}  http-response set-bandwidth-limit lim limit int(5) period int(6)\n")).expect("expressions");
    let cfg = frontend("  filter bwlim-out lim default-limit 1k default-period 1s min-size 2k\n").expect("min-size");
    assert_eq!(cfg.frontends[0].bwlim_filters[0].min_size, 2048);
    let e = err_of(frontend("  filter bwlim-out lim default-limit 1k default-period 1s min-size 2x\n"));
    assert!(e.contains("'bwlim-out' : invalid value for option 'min-size' (unexpected character 'x')"), "{e}");
}
