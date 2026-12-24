// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T655 T0: the global TLS defaults Alcyon accepted and dropped (AGENTS.md rule 5).
//!
//! `ssl-default-{bind,server}-options` kept only the version words, `ssl-default-{bind,server}-ciphers`
//! were stored and never read, `-ciphersuites` / `-curves` were "unknown keyword". Each is now
//! refused, naming the keyword (tradeoff 6.38). The oracle accepts all of them.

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
    assert_eq!(cfg.global.as_ref().unwrap().ssl_default_server_curves.as_deref(), Some(&["secp384r1"][..]));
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
    assert_eq!(server.curves.as_deref(), Some(&["secp384r1"][..]));
    // A server that names its own `curves` keeps its own list.
    let cfg = parse_str(&format!("global\n  ssl-default-server-curves secp384r1\n{BACKEND_TAIL}").replace("server s 127.0.0.1:3 ssl verify none", "server s 127.0.0.1:3 ssl verify none curves X25519")).expect("loads");
    let server = cfg.backends[0].servers[0].ssl.as_ref().unwrap();
    assert_eq!(server.curves.as_deref(), Some(&["x25519"][..]));
}

#[test]
fn version_words_still_work() {
    assert!(global("ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13").is_ok());
    assert!(global("ssl-default-server-options force-tlsv12").is_ok());
    assert!(global("ssl-default-bind-options").is_ok());
}

#[test]
fn cipher_curve_globals_are_refused_by_keyword() {
    for kw in [
        "ssl-default-bind-ciphers",
        "ssl-default-server-ciphers",
        "ssl-default-bind-ciphersuites",
        "ssl-default-server-ciphersuites",
        "ssl-default-bind-curves",
    ] {
        refused(&format!("{kw} ECDHE-RSA-AES256-GCM-SHA384"), &format!("'{kw}' is not supported"));
    }
}

#[test]
fn per_line_cipher_keywords_are_refused() {
    let bind = |kw: &str| parse_str(&format!("{TAIL}  bind 127.0.0.1:2 ssl crt /tmp/c.pem {kw} NOPE\n"));
    for kw in ["curves", "ecdhe"] {
        let e = bind(kw).expect_err(kw).to_string();
        assert!(e.contains(&format!("'{kw}'")), "{kw}: {e}");
    }
    // `ciphers` / `ciphersuites` are accepted on a bind line now; an unknown name is refused at
    // the TLS build, not at the parser.
    assert!(bind("ciphers").is_ok());
    assert!(bind("ciphersuites").is_ok());
    for kw in ["ciphers", "ciphersuites"] {
        let e = parse_str(&format!("{TAIL}backend b\n  server s 127.0.0.1:3 ssl {kw} NOPE\n")).expect_err(kw).to_string();
        assert!(e.contains(&format!("'{kw}'")), "server {kw}: {e}");
        let e = parse_str(&format!("{TAIL}backend b\n  default-server ssl {kw} NOPE\n  server s 127.0.0.1:3\n")).expect_err(kw).to_string();
        assert!(e.contains(&format!("'{kw}'")), "default-server {kw}: {e}");
    }
    // `curves` is implemented: an unknown group is refused with the oracle's message.
    let e = parse_str(&format!("{TAIL}backend b\n  server s 127.0.0.1:3 ssl curves NOPE\n")).expect_err("curves").to_string();
    assert!(e.contains("unable to set SSL curves list to 'NOPE'"), "server curves: {e}");
    let e = parse_str(&format!("{TAIL}backend b\n  default-server ssl curves NOPE\n  server s 127.0.0.1:3\n")).expect_err("curves").to_string();
    assert!(e.contains("unable to set SSL curves list to 'NOPE'"), "default-server curves: {e}");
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
