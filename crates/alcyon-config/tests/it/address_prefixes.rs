// SPDX-License-Identifier: GPL-2-0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Address prefixes (`tcp@`, `tcp4@`, `tcp6@`, `ip@`, `ipv4@`, `ipv6@`) on `bind`, a
//! `server` address and a check `addr` (T281).
//!
//! These parse in-process, so this module is the coverage mirror of the alcyon-rt
//! `address_prefixes` integration test (which runs the binary as a subprocess, and therefore
//! records no alcyon-config coverage). Every arm of the three prefix parsers is exercised
//! here so the changed lines are reached by a test. The expected messages match the oracle
//! (HAProxy 3.5-dev11), measured on `127.0.0.1`/`[::1]`.

use alcyon_config::{parse_str, Config, ConfigError};

const GLOBAL: &str = "global\n  thread-groups 1\n";
const DEFAULTS: &str = "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";
const BACKEND: &str = "backend b\n  server s1 127.0.0.1:9000\n";

fn in_frontend(bind: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{GLOBAL}{DEFAULTS}frontend f\n  bind {bind}\n  default_backend b\n{BACKEND}"))
}

fn in_backend(server: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{GLOBAL}{DEFAULTS}backend b\n  {server}\n"))
}

/// The address a prefixed bind should resolve to: the argument with its prefix stripped.
fn bind_addr(bind: &str) -> std::net::SocketAddr {
    let rest = bind
        .strip_prefix("tcp@")
        .or_else(|| bind.strip_prefix("tcp4@"))
        .or_else(|| bind.strip_prefix("tcp6@"))
        .or_else(|| bind.strip_prefix("ip@"))
        .or_else(|| bind.strip_prefix("ipv4@"))
        .or_else(|| bind.strip_prefix("ipv6@"))
        .unwrap_or(bind);
    rest.parse().expect("the prefixed address parses after stripping the prefix")
}

/// A prefixed bind that must load, with the parsed address asserted.
fn bind_ok(bind: &str) {
    let cfg = in_frontend(bind).unwrap_or_else(|e| panic!("{bind} refused: {e}"));
    assert_eq!(cfg.frontends[0].binds[0].addr, bind_addr(bind), "addr for {bind}");
}

fn bind_refused(bind: &str, msg: &str) {
    let err = in_frontend(bind).expect_err(&format!("{bind} should be refused"));
    assert!(err.to_string().contains(msg), "{bind}: '{msg}' not in {err}");
}

fn server_refused(server: &str, msg: &str) {
    let err = in_backend(server).expect_err(&format!("{server} should be refused"));
    assert!(err.to_string().contains(msg), "{server}: '{msg}' not in {err}");
}

#[test]
fn bind_selects_protocol_and_family() {
    // `tcp@`/`ip@` take the family from the address; `tcp4@`/`ipv4@` force IPv4;
    // `tcp6@`/`ipv6@` force IPv6. The prefix is consumed, so the address is the bare value.
    bind_ok("tcp@127.0.0.1:8080");
    bind_ok("tcp4@127.0.0.1:8080");
    bind_ok("tcp6@[::1]:8080");
    bind_ok("ip@127.0.0.1:8080");
    bind_ok("ip@[::1]:8080");
    bind_ok("ipv4@127.0.0.1:8080");
    bind_ok("ipv6@[::1]:8080");
}

#[test]
fn bind_prefix_family_mismatch() {
    // A family that contradicts an IP literal is refused with the address in brackets.
    bind_refused("tcp4@[::1]:8080", "'bind' : invalid address: '[::1]' in 'tcp4@[::1]:8080'");
    bind_refused("tcp6@127.0.0.1:8080", "'bind' : invalid address: '127.0.0.1' in 'tcp6@127.0.0.1:8080'");
    bind_refused("ipv4@[::1]:8080", "'bind' : invalid address: '[::1]' in 'ipv4@[::1]:8080'");
    bind_refused("ipv6@127.0.0.1:8080", "'bind' : invalid address: '127.0.0.1' in 'ipv6@127.0.0.1:8080'");
}

#[test]
fn bind_udp_prefixes_refused() {
    // The datagram prefixes are not acceptable on a bind, with the original argument.
    bind_refused("udp@127.0.0.1:8080", "'bind' : dgram-type address not acceptable in 'udp@127.0.0.1:8080'");
    bind_refused("udp4@127.0.0.1:8080", "'bind' : dgram-type address not acceptable in 'udp4@127.0.0.1:8080'");
    bind_refused("udp6@[::1]:8080", "'bind' : dgram-type address not acceptable in 'udp6@[::1]:8080'");
}

#[test]
fn bind_prefix_missing_port() {
    // A prefix with an address but no port is a missing-port error, naming the argument.
    bind_refused("tcp4@127.0.0.1", "'bind' : missing port specification in 'tcp4@127.0.0.1'");
    bind_refused("tcp@127.0.0.1", "'bind' : missing port specification in 'tcp@127.0.0.1'");
    // The bracketed missing-port path (no `:` after the `]`).
    bind_refused("[::1]", "'bind' : missing port specification in '[::1]'");
}

#[test]
fn bind_prefix_wildcard() {
    // The any-address satisfies both families, so `tcp4@*`/`tcp6@*`/`tcp6@[::]` load.
    in_frontend("tcp4@*:8080").unwrap();
    in_frontend("tcp6@*:8080").unwrap();
    in_frontend("tcp6@[::]:8080").unwrap();
}

#[test]
fn server_addr_prefixes() {
    // A server address with the protocol/family prefixes (the server's default port).
    in_backend("server s1 tcp@127.0.0.1:9000").unwrap();
    in_backend("server s1 tcp4@127.0.0.1:9000").unwrap();
    in_backend("server s1 tcp6@[::1]:9000").unwrap();
    in_backend("server s1 ip@127.0.0.1:9000").unwrap();
    in_backend("server s1 ipv4@127.0.0.1:9000").unwrap();
    in_backend("server s1 ipv6@[::1]:9000").unwrap();
}

#[test]
fn server_addr_udp_prefixes_refused() {
    // A dgram server address is not supported in a backend, naming the mode.
    server_refused("server s1 udp@127.0.0.1:9000", "unsupported transport for server address in 'tcp' backend.");
    server_refused("server s1 udp4@127.0.0.1:9000", "unsupported transport for server address in 'tcp' backend.");
    server_refused("server s1 udp6@[::1]:9000", "unsupported transport for server address in 'tcp' backend.");
}

#[test]
fn server_addr_family_mismatch() {
    // A family that contradicts an IP literal is refused as an unresolvable host.
    server_refused("server s1 tcp4@[::1]:9000", "could not resolve address '[::1]'");
    server_refused("server s1 tcp6@127.0.0.1:9000", "could not resolve address '127.0.0.1'");
    server_refused("server s1 ipv4@[::1]:9000", "could not resolve address '[::1]'");
    server_refused("server s1 ipv6@127.0.0.1:9000", "could not resolve address '127.0.0.1'");
}

#[test]
fn check_addr_prefixes() {
    // The family prefixes on a check `addr`: valid and mismatched.
    in_backend("server s1 127.0.0.1:9000 check addr tcp4@127.0.0.1 port 1").unwrap();
    in_backend("server s1 127.0.0.1:9000 check addr tcp6@[::1] port 1").unwrap();
    in_backend("server s1 127.0.0.1:9000 check addr tcp@127.0.0.1 port 1").unwrap();
    in_backend("server s1 127.0.0.1:9000 check addr ip@127.0.0.1 port 1").unwrap();
    in_backend("server s1 127.0.0.1:9000 check addr ipv4@127.0.0.1 port 1").unwrap();
    in_backend("server s1 127.0.0.1:9000 check addr ipv6@[::1] port 1").unwrap();
    // A family that contradicts the literal is refused, with the address in brackets.
    let err = in_backend("server s1 127.0.0.1:9000 check addr tcp4@[::1] port 1")
        .expect_err("tcp4@[::1] check addr must be refused");
    assert!(err.to_string().contains("invalid address: '[::1]' in 'tcp4@[::1]'"), "{err}");
    let err = in_backend("server s1 127.0.0.1:9000 check addr tcp6@127.0.0.1 port 1")
        .expect_err("tcp6@127.0.0.1 check addr must be refused");
    assert!(err.to_string().contains("invalid address: '127.0.0.1' in 'tcp6@127.0.0.1'"), "{err}");
}

#[test]
fn check_addr_udp_prefix_refused() {
    // A dgram check address is not acceptable, naming the original argument.
    let err = in_backend("server s1 127.0.0.1:9000 check addr udp@127.0.0.1 port 1")
        .expect_err("udp@ check addr must be refused");
    assert!(err.to_string().contains("dgram-type address not acceptable in 'udp@127.0.0.1'"), "{err}");
}
