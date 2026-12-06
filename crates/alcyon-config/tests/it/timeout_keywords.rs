// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The word after `timeout` (T240 item 2). `parse_timeout_directive` ended in `_ => {}`, so
//! `timeout bogus 5s` loaded and did nothing. `client-fin` and `server-fin` are now
//! implemented for `mode tcp`; a section lacking the capability they need keeps them but is
//! warned, a `mode http` proxy refuses them, and only `client-hs` stays refused. HAProxy's
//! texts are measured with `haproxy -c` (3.5-dev8), less the `parsing [file:line] :` prefix.
//! Note that HAProxy lists `handshake` as supported and refuses it all the same.

use alcyon_config::parse_str;

const SUPPORTS: &str = "'timeout' supports 'client', 'server', 'connect', 'check', 'queue', 'handshake', \
                        'http-keep-alive', 'http-request', 'tunnel', 'tarpit', 'client-fin' and 'server-fin'";

fn refusal(cfg: &str) -> String {
    match parse_str(cfg) {
        Ok(_) => panic!("accepted:\n{cfg}"),
        Err(e) => e.message,
    }
}

#[test]
fn an_unknown_word_is_refused_with_the_list() {
    for (line, got) in [("timeout bogus 5s", "bogus"), ("timeout handshake 5s", "handshake"), ("timeout bogus", "bogus"), ("timeout", "")] {
        assert_eq!(refusal(&format!("defaults\n {line}\n")), format!("{SUPPORTS} (got '{got}')"), "{line}");
    }
}

#[test]
fn the_client_hs_timeout_loads() {
    // `client-hs` is the handshake's timeout (the PROXY or NetScaler header, or the TLS
    // accept); like `client-fin` it is frontend-capability only and loads quietly in a
    // `defaults` section.
    let c = parse_str("defaults\n timeout client-hs 5s\n").expect("loads");
    let t = &c.defaults.expect("defaults").timeouts;
    assert_eq!(t.client_hs, Some(std::time::Duration::from_secs(5)));
    assert!(c.proxy_warnings.is_empty(), "unexpected warnings: {:?}", c.proxy_warnings.iter().map(|w| &w.text).collect::<Vec<_>>());
}

#[test]
fn the_fin_timeouts_load_in_a_both_capable_section() {
    // `defaults` and `listen` have both capabilities: the fin timeouts load quietly.
    let c = parse_str("defaults\n timeout client-fin 1s\n timeout server-fin 2s\n").expect("loads");
    let t = &c.defaults.expect("defaults").timeouts;
    assert_eq!(t.client_fin, Some(std::time::Duration::from_secs(1)));
    assert_eq!(t.server_fin, Some(std::time::Duration::from_secs(2)));
    assert!(c.proxy_warnings.is_empty(), "unexpected warnings: {:?}", c.proxy_warnings.iter().map(|w| &w.text).collect::<Vec<_>>());
}

#[test]
fn a_fin_timeout_warns_when_the_section_lacks_the_capability() {
    // A backend has no frontend capability: `client-fin` is kept but warned as ignored.
    let c = parse_str("backend b\n  server s1 127.0.0.1:1\n  timeout client-fin 1s\n").expect("loads");
    assert!(
        c.proxy_warnings.iter().any(|w| w.text == "'timeout client-fin' will be ignored because backend 'b' has no frontend capability"),
        "warnings: {:?}",
        c.proxy_warnings.iter().map(|w| &w.text).collect::<Vec<_>>()
    );
    // A frontend has no backend capability: `server-fin` is kept but warned as ignored.
    let c = parse_str("frontend f\n  bind 127.0.0.1:2\n  timeout server-fin 1s\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n").expect("loads");
    assert!(
        c.proxy_warnings.iter().any(|w| w.text == "'timeout server-fin' will be ignored because frontend 'f' has no backend capability"),
        "warnings: {:?}",
        c.proxy_warnings.iter().map(|w| &w.text).collect::<Vec<_>>()
    );
    // The right side does not warn.
    let c = parse_str("frontend f\n  bind 127.0.0.1:2\n  timeout client-fin 1s\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n").expect("loads");
    assert!(c.proxy_warnings.is_empty(), "unexpected warnings: {:?}", c.proxy_warnings.iter().map(|w| &w.text).collect::<Vec<_>>());
}

#[test]
fn a_mode_http_proxy_refuses_a_fin_timeout() {
    for kw in ["client-fin", "server-fin"] {
        let e = parse_str(&format!(
            "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:2\n  timeout {kw} 1s\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n",
        ))
        .expect_err("a mode-http fin timeout must not load");
        assert_eq!(e.message, format!("'timeout {kw}' is implemented for 'mode tcp' only in Alcyon"), "{kw}");
    }
}

#[test]
fn a_missing_bad_or_extra_value_is_refused_with_haproxys_text() {
    assert_eq!(refusal("defaults\n timeout client\n"), "'timeout client' expects an integer value (in milliseconds)");
    assert_eq!(refusal("defaults\n timeout client 10x\n"), "unexpected character 'x' in 'timeout client'");
    assert_eq!(refusal("defaults\n timeout server -5\n"), "unexpected character '-' in 'timeout server'");
    assert_eq!(
        refusal("defaults\n timeout client 1s 2s\n"),
        "'timeout client' : unexpected extra argument '2s' after value '1s'."
    );
}

#[test]
fn the_implemented_timeouts_still_load() {
    let c = parse_str(
        "defaults\n timeout client 1s\n timeout server 2s\n timeout connect 3s\n timeout check 4s\n timeout queue 5s\n \
         timeout http-keep-alive 6s\n timeout http-request 7s\n timeout tunnel 8s\n timeout tarpit 9s\n timeout client 0\n",
    )
    .expect("loads");
    let t = &c.defaults.expect("defaults").timeouts;
    assert_eq!(t.client, Some(std::time::Duration::ZERO));
    assert_eq!(t.tarpit, Some(std::time::Duration::from_secs(9)));
}

#[test]
fn grace_is_refused_in_every_proxy_section() {
    // Alcyon used to store `grace` in a `listen` and never read it; HAProxy refuses it.
    for section in ["defaults", "frontend f", "backend b", "listen l"] {
        assert_eq!(
            refusal(&format!("{section}\n grace 5s\n")),
            "the 'grace' keyword is not supported any more since HAProxy version 2.5.",
            "{section}"
        );
    }
}
