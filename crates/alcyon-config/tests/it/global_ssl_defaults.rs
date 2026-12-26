// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T655 T0: the global TLS defaults Alcyon accepted and dropped (AGENTS.md rule 5).
//!
//! `ssl-default-{bind,server}-options` kept only the version words, `ssl-default-{bind,server}-ciphers`
//! were stored and never read, `-ciphersuites` / `-curves` were "unknown keyword". The options left
//! out are refused, naming the keyword; since T732 the lists reach the lines below them (tradeoff 6.38).

use alcyon_config::parse_str;

const TAIL: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nlisten x\n  bind 127.0.0.1:1\n";

/// A config with a backend that names no `curves`, for the default to reach.
const BACKEND_TAIL: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nbackend b\n  server s 127.0.0.1:3 ssl verify none\n";

fn global(line: &str) -> Result<alcyon_config::Config, alcyon_config::ConfigError> {
    parse_str(&format!("global\n  {line}\n{TAIL}"))
}

fn refused(line: &str, needle: &str) {
    let e = global(line).expect_err(line).to_string();
    assert!(e.contains(needle), "{line}: {e}");
}

#[test]
fn bind_options_nothing_reads_are_refused_by_name() {
    refused("ssl-default-bind-options no-alpn", "'no-alpn' is not supported");
    refused("ssl-default-bind-options no-tls-tickets generate-certificates", "'generate-certificates'");
    refused("ssl-default-bind-options no-alpn", "'ssl-default-bind-options'");
}

#[test]
fn bind_flags_of_several_lines_add_up() {
    let flags = |lines: &str| global(lines).unwrap().global.unwrap().ssl_default_bind_flags;
    let f = flags("ssl-default-bind-options prefer-client-ciphers strict-sni no-tls-tickets\n  ssl-default-bind-options ssl-min-ver TLSv1.2");
    assert!(f.prefer_client_ciphers && f.strict_sni && f.no_tls_tickets);
    let f = flags("ssl-default-bind-options strict-sni no-tls-tickets\n  ssl-default-bind-options no-strict-sni tls-tickets");
    assert_eq!(f, alcyon_config::ast::BindFlags::default());
}

#[test]
fn bind_option_no_tls_tickets_is_accepted() {
    assert!(global("ssl-default-bind-options no-tls-tickets").is_ok());
    assert!(global("ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets").is_ok());
}

#[test]
fn server_options_other_than_versions_are_refused_by_name() {
    refused("ssl-default-server-options no-tls-tickets", "'no-tls-tickets' is not supported");
    refused("ssl-default-server-options force-tlsv12 verify", "'ssl-default-server-options'");
}

#[test]
fn ssl_default_server_curves_is_accepted_and_stored() {
    let cfg = global("ssl-default-server-curves secp384r1").expect("loads");
    assert_eq!(cfg.global.as_ref().unwrap().ssl_default_server.curves.as_deref(), Some("secp384r1"));
    // An empty entry in the list is refused with the oracle's message.
    refused("ssl-default-server-curves secp384r1:", "unable to set SSL curves list to 'secp384r1:'");
    // A list of nothing but empty entries is refused too.
    refused("ssl-default-server-curves ::", "unable to set SSL curves list to '::'");
    // The unexpected-argument branch: `X25519 extra`.
    refused("ssl-default-server-curves X25519 extra", "cannot handle unexpected argument 'extra'");
    // No argument at all: the global is refused with the no-argument message.
    refused("ssl-default-server-curves", "expects a curves suite as an arguments");
    // The global reaches a server that names no `curves`: the default applies to it.
    let cfg = parse_str(&format!("global\n  ssl-default-server-curves secp384r1\n{BACKEND_TAIL}")).expect("loads");
    let server = cfg.backends[0].servers[0].ssl.as_ref().unwrap();
    assert_eq!(server.curves.as_deref(), Some("secp384r1"));
    // A server that names its own `curves` keeps its own list.
    let cfg = parse_str(&format!("global\n  ssl-default-server-curves secp384r1\n{BACKEND_TAIL}").replace("server s 127.0.0.1:3 ssl verify none", "server s 127.0.0.1:3 ssl verify none curves X25519")).expect("loads");
    let server = cfg.backends[0].servers[0].ssl.as_ref().unwrap();
    assert_eq!(server.curves.as_deref(), Some("X25519"));
}

#[test]
fn version_words_still_work() {
    assert!(global("ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13").is_ok());
    assert!(global("ssl-default-server-options force-tlsv12").is_ok());
    assert!(global("ssl-default-bind-options").is_ok());
}

const SUITE12: &str = "ECDHE-RSA-AES256-GCM-SHA384";
const SUITE13: &str = "TLS_AES_256_GCM_SHA384";

/// A default counts for the lines below it that have no list of their own.
#[test]
fn the_default_lists_reach_the_lines_below_them() {
    let lists = format!("global\n  ssl-default-bind-ciphers {SUITE12}\n  ssl-default-bind-ciphersuites {SUITE13}\n  ssl-default-bind-curves P-384\n  ssl-default-server-ciphers {SUITE12}\n  ssl-default-server-ciphersuites {SUITE13}\n");
    let lines = "frontend f\n  bind 127.0.0.1:2 ssl crt /tmp/c.pem\n  bind 127.0.0.1:4 ssl crt /tmp/c.pem curves X25519\nbackend b\n  server s 127.0.0.1:3 ssl verify none\n";
    let cfg = parse_str(&format!("{lists}{TAIL}{lines}")).unwrap();
    let [first, second] = &cfg.frontends[0].binds[..] else { panic!("two binds") };
    assert_eq!((first.ciphers.as_deref(), first.ciphersuites.as_deref(), first.curves.as_deref()), (Some(SUITE12), Some(SUITE13), Some("P-384")));
    assert_eq!(second.curves.as_deref(), Some("X25519"));
    let ssl = cfg.backends[0].servers[0].ssl.as_ref().unwrap();
    assert_eq!((ssl.ciphers.as_deref(), ssl.ciphersuites.as_deref(), ssl.curves.as_deref()), (Some(SUITE12), Some(SUITE13), None));
    let cfg = parse_str(&format!("{TAIL}{lines}{lists}")).unwrap();
    assert_eq!(cfg.frontends[0].binds[0].ciphers, None, "a global below the line");
    assert_eq!(cfg.backends[0].servers[0].ssl.as_ref().unwrap().ciphers, None, "a global below the line");
}

#[test]
fn a_list_with_nothing_usable_is_refused_on_every_line() {
    let texts = [
        ("ciphers", "unable to set SSL cipher list to 'NOPE'"),
        ("ciphersuites", "unable to set TLS 1.3 cipher suites to 'NOPE'"),
        ("curves", "unable to set SSL curves list to 'NOPE'"),
    ];
    for (kw, text) in texts.into_iter().chain([("ecdhe", "unable to set elliptic named curve to 'NOPE'")]) {
        let e = parse_str(&format!("{TAIL}  bind 127.0.0.1:2 ssl crt /tmp/c.pem {kw} NOPE\n")).expect_err(kw).to_string();
        assert!(e.contains(text), "bind {kw}: {e}");
    }
    for (kw, text) in texts {
        for line in [format!("server s 127.0.0.1:3 ssl {kw} NOPE"), format!("default-server ssl {kw} NOPE\n  server s 127.0.0.1:3")] {
            let e = parse_str(&format!("{TAIL}backend b\n  {line}\n")).expect_err(kw).to_string();
            assert!(e.contains(text), "{line}: {e}");
        }
    }
}

/// `tune.alcyon.reported-version` takes what the readers of `show info` can parse.
#[test]
fn the_reported_version_is_a_version() {
    for v in ["3.6.0", "3.6.0-alcyon", "10.0.12-dev1-c28e77"] {
        let cfg = global(&format!("tune.alcyon.reported-version {v}")).unwrap();
        assert_eq!(cfg.global.unwrap().reported_version.as_deref(), Some(v));
    }
    for v in ["", "3.6", "3.6.0.1", "3..0", "v3.6.0", "3.6.x", "3.6.0-", "3.6.0-a_b", "3.6.123456"] {
        refused(&format!("tune.alcyon.reported-version {v}"), "'tune.alcyon.reported-version' expects a version such as '3.6.0'");
    }
    refused("tune.alcyon.reported-version 3.6.0 x", "unexpected argument 'x'");
}
