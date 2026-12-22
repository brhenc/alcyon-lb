// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `monitor-uri` and `log-steps` in a `defaults` section (C0380). Measured on HAProxy
//! 3.6-dev1: both keywords are accepted in `defaults` and the frontends and listens
//! inherit `monitor-uri`. `log-steps` in `defaults` is accepted but has no effect
//! (`proxy.c` masks `LW_LOGSTEPS` out of the inherited `to_log`), so Alcyon accepts it,
//! drops it and warns at startup instead of applying it as if it were on the frontend.

use alcyon_config::{parse_config, LOG_STEP_CLOSE, LOG_STEP_REQUEST, LOG_STEP_RESPONSE};

fn cfg(defaults_extra: &str, frontend_extra: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n{defaults_extra}\
         frontend fe\n  bind 127.0.0.1:18761\n{frontend_extra}  default_backend be\n\
         backend be\n  server s1 127.0.0.1:18762\n"
    )
}

#[test]
fn m1_monitor_uri_in_defaults_is_inherited_by_the_frontend() {
    let c = parse_config(&cfg("  monitor-uri /healthz\n", "")).expect("M1 parses");
    assert_eq!(c.frontends[0].monitor_uri.as_deref(), Some("/healthz"));
}

#[test]
fn m1_monitor_uri_in_defaults_is_inherited_by_a_listen() {
    let text = "defaults\n  mode http\n  monitor-uri /healthz\nlisten li\n  bind 127.0.0.1:18763\n  server s1 127.0.0.1:18762\n";
    let c = parse_config(text).expect("parses");
    assert_eq!(c.listens[0].monitor_uri.as_deref(), Some("/healthz"));
}

#[test]
fn m2_monitor_uri_in_frontend_is_kept() {
    let c = parse_config(&cfg("", "  monitor-uri /healthz\n")).expect("M2 parses");
    assert_eq!(c.frontends[0].monitor_uri.as_deref(), Some("/healthz"));
}

#[test]
fn frontend_monitor_uri_overrides_the_defaults_one() {
    let c = parse_config(&cfg("  monitor-uri /from-defaults\n", "  monitor-uri /own\n")).expect("parses");
    assert_eq!(c.frontends[0].monitor_uri.as_deref(), Some("/own"));
}

#[test]
fn l1_log_steps_in_defaults_is_accepted_but_has_no_effect() {
    let c = parse_config(&cfg("  log-steps request,response,close\n", "")).expect("L1 parses");
    assert_eq!(
        c.frontends[0].log_steps, None,
        "log-steps in defaults must not be inherited (HAProxy masks it out)"
    );
    let warnings: Vec<_> = c
        .proxy_warnings
        .iter()
        .filter(|w| w.text.contains("log-steps"))
        .collect();
    assert_eq!(warnings.len(), 1, "expected one log-steps warning, got {:?}", c.proxy_warnings.iter().map(|w| &w.text).collect::<Vec<_>>());
    assert!(!warnings[0].alert);
    assert!(warnings[0].text.contains("no effect"), "warning: {:?}", warnings[0].text);
}

#[test]
fn l1_invalid_log_step_in_defaults_is_still_refused() {
    let err = parse_config(&cfg("  log-steps bogus\n", "")).expect_err("refused");
    assert!(err.to_string().contains("invalid log step name"), "{err}");
}

#[test]
fn l2_log_steps_in_frontend_is_applied() {
    let c = parse_config(&cfg("", "  log-steps request,response,close\n")).expect("L2 parses");
    assert_eq!(
        c.frontends[0].log_steps,
        Some(LOG_STEP_REQUEST | LOG_STEP_RESPONSE | LOG_STEP_CLOSE)
    );
    assert!(
        c.proxy_warnings.iter().all(|w| !w.text.contains("log-steps")),
        "no warning for a frontend log-steps: {:?}",
        c.proxy_warnings.iter().map(|w| &w.text).collect::<Vec<_>>()
    );
}
