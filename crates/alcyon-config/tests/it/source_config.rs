// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `source` keyword in a `defaults`, `backend` or `listen` section: the local address
//! (and optionally port) of the connections the proxy opens to its servers, inherited by every
//! server of the proxy. A range (`<addr>:<low>-<high>`) is only permitted on a `server` line
//! (`str2sa_range` with `PA_O_PORT_RANGE`); on a section line it is "port range not permitted
//! here". `usesrc` and `interface` are not implemented and are refused.
//!
//! Behaviour was measured with `haproxy -c` on 11-29, one row per section and form. The
//! server-line forms (single port, range, and the error spellings) are tested in
//! `server_keywords.rs`; this module covers the section lines.

use alcyon_config::{parse_str, Config, ConfigError};

const BASE: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

/// A `backend` section with the given `source` directive, then a server.
fn backend_source(source: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{BASE}backend b\n  {source}\n  server s1 127.0.0.1:8080\n"))
}

/// A `defaults` section with the given `source` directive, then a backend.
fn defaults_source(source: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{BASE}  {source}\nbackend b\n  server s1 127.0.0.1:8080\n"))
}

/// A `listen` section with the given `source` directive and an inline server.
fn listen_source(source: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{BASE}listen l\n  bind 127.0.0.1:8080\n  {source}\n  server s1 127.0.0.1:8081\n"))
}

/// A `server` line with a trailing keyword.
fn server_line(keyword: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{BASE}backend b\n  server s1 127.0.0.1:8080 {keyword}\n"))
}

/// A section-level `source <addr>` (no port) is accepted by `HAProxy` and so by Alcyon.
#[test]
fn section_source_address_is_accepted() {
    backend_source("source 127.0.0.1").expect("backend source <addr> loads");
    defaults_source("source 127.0.0.1").expect("defaults source <addr> loads");
    listen_source("source 127.0.0.1").expect("listen source <addr> loads");
}

/// A section-level `source <addr>:<port>` (single port) is accepted.
#[test]
fn section_source_single_port_is_accepted() {
    backend_source("source 127.0.0.1:10000").expect("backend source <addr>:<port> loads");
    defaults_source("source 127.0.0.1:10000").expect("defaults source <addr>:<port> loads");
    listen_source("source 127.0.0.1:10000").expect("listen source <addr>:<port> loads");
}

/// A port range is only allowed on a `server` line: on a section line `HAProxy` refuses it
/// with "port range not permitted here".
#[test]
fn section_source_port_range_is_not_permitted() {
    for (name, r) in [
        ("backend", backend_source("source 127.0.0.1:10000-10002")),
        ("defaults", defaults_source("source 127.0.0.1:10000-10002")),
        ("listen", listen_source("source 127.0.0.1:10000-10002")),
    ] {
        let err = r.expect_err(&format!("{name} source range must not load"));
        assert!(
            err.message.contains("port range not permitted here"),
            "{name}: {}",
            err.message
        );
    }
}

/// A section-level `source` without an argument is refused, and so is a bad port.
#[test]
fn section_source_missing_arg_and_bad_port_are_refused() {
    let err = backend_source("source").expect_err("backend source needs an argument");
    assert!(err.message.contains("'source'"), "{}", err.message);
    assert!(
        err.message.contains("expects <addr>[:<port>]"),
        "backend source missing arg: {}",
        err.message
    );
    let err = defaults_source("source 127.0.0.1:99999").expect_err("defaults bad port");
    assert!(err.message.contains("invalid port '99999'"), "{}", err.message);
    let err = listen_source("source 127.0.0.1:abc").expect_err("listen bad port");
    assert!(
        err.message.contains("invalid character 'a' in port number 'abc'"),
        "{}",
        err.message
    );
}

/// `usesrc` and `interface` are not implemented: Alcyon refuses them with a clear error.
#[test]
fn usesrc_and_interface_are_refused() {
    let err = backend_source("source 127.0.0.1 usesrc 10.0.0.1").expect_err("usesrc not implemented");
    assert!(
        err.message.to_lowercase().contains("usesrc"),
        "backend usesrc: {}",
        err.message
    );
    assert!(
        err.message.contains("not"),
        "backend usesrc should say not implemented: {}",
        err.message
    );
    let err = listen_source("source 127.0.0.1 interface eth0").expect_err("interface not implemented");
    assert!(
        err.message.contains("interface"),
        "listen interface: {}",
        err.message
    );
}

/// On a `server` line `usesrc` and `interface` (the options `HAProxy` allows after `source`) are
/// not implemented: Alcyon refuses them with a clear error that names the keyword.
#[test]
fn server_line_usesrc_and_interface_are_refused() {
    for (keyword, kw) in [("usesrc 10.0.0.1", "usesrc"), ("interface eth0", "interface")] {
        let err = server_line(keyword).expect_err(&format!("server `{keyword}` must be refused"));
        assert!(
            err.message.contains(&format!("'{}'", kw)),
            "server `{keyword}`: {}",
            err.message
        );
        assert!(
            err.message.contains("not supported"),
            "server `{keyword}` should say not supported: {}",
            err.message
        );
    }
}
