// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `unix@` and absolute-path `bind` parsing and refusals (T655 slice U1).
//!
//! Measured against `HAProxy` 3.5-dev11-ce79f339c (`haproxy -c`):
//! * `bind unix@<path>`, `bind /<path>`, `bind stream+unix@<path>`, `bind stream+/<path>`
//!   are accepted in `frontend` and `listen` sections (including relative paths after `unix@`
//!   and `${VAR}` expansion).
//! * Socket path limit is 97 bytes after any `unix@` prefix: 97 bytes is accepted, 98 bytes
//!   fails with `'bind' : socket path '<arg>' too long (max 97)`.
//! * `uxdg@<path>` fails with `'bind' : dgram-type address not acceptable in '<arg>'`.
//! * `quic+unix@<path>` and `quic+/<path>` fail with
//!   `'bind' : unsupported stream protocol for datagram family 1 address '<arg>'`.
//! * `quic4@/<path>` and `quic6@/<path>` fail with a missing-port error (IPv4/IPv6 only).
//! * `mode`/`uid`/`gid`/`user`/`group` on a unix bind are accepted (stored on the bind, applied
//!   at bind time, T281); `user`/`group` are resolved to uid/gid at parse time.
//! * Still refused in U1: `unix@@`, empty `unix@`, and unix addresses on
//!   `server` (U2).

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

fn in_frontend(bind: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}frontend x\n  {bind}\n"))
}

fn in_listen(bind: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}listen x\n  {bind}\n"))
}

#[test]
fn unix_bind_forms_are_accepted_in_frontend_and_listen() {
    let valid = [
        "bind unix@/tmp/alcyon-u1-a.sock",
        "bind /tmp/alcyon-u1-b.sock",
        "bind unix@relative.sock",
        "bind stream+unix@/tmp/alcyon-u1-c.sock",
        "bind stream+/tmp/alcyon-u1-d.sock",
        "bind /tmp/alcyon-u1-e.sock ssl crt /tmp/c.pem",
        "bind unix@/tmp/alcyon-u1-f.sock name ubind id 42",
        "bind /tmp/alcyon-u1-g.sock accept-proxy",
    ];
    for line in valid {
        for f in [in_frontend, in_listen] {
            f(line).unwrap_or_else(|e| panic!("expected valid `{line}`, got: {e}"));
        }
    }

    // `${VAR}` expansion producing a bare absolute unix path (as HAProxy reg-tests write).
    std::env::set_var("ALCYON_U1_TEST_TMPDIR", "/tmp/u1-env-dir");
    let cfg = in_frontend("bind \"${ALCYON_U1_TEST_TMPDIR}/fe1.sock\" ssl crt /tmp/c.pem")
        .expect("expanded unix path must parse");
    assert_eq!(cfg.frontends[0].binds.len(), 1);
    assert!(cfg.frontends[0].binds[0].ssl);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn unix_bind_path_length_boundary_at_97_bytes() {
    let ok97 = format!("/{}", "a".repeat(96));
    let bad98 = format!("/{}", "a".repeat(97));
    assert_eq!(ok97.len(), 97);
    assert_eq!(bad98.len(), 98);

    for f in [in_frontend, in_listen] {
        f(&format!("bind {ok97}")).expect("97-byte bare path must load");
        f(&format!("bind unix@{ok97}")).expect("97-byte unix@ path must load");

        let e1 = f(&format!("bind {bad98}")).expect_err("98-byte bare path must fail").to_string();
        assert!(
            e1.contains(&format!("'bind' : socket path '{bad98}' too long (max 97)")),
            "bare 98: {e1}"
        );

        let e2 = f(&format!("bind unix@{bad98}")).expect_err("98-byte unix@ path must fail").to_string();
        assert!(
            e2.contains(&format!("'bind' : socket path 'unix@{bad98}' too long (max 97)")),
            "unix@ 98: {e2}"
        );
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn duplicate_id_on_abstract_bind_reports_the_abstract_address() {
    let err = parse_str(
        "frontend f\n    bind abns@foo id 42\n    bind abnsz@bar id 42\n",
    )
    .expect_err("duplicate id")
    .to_string();
    assert!(err.contains("bind abns@foo"), "{err}");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn refused_unix_variants_and_quic_on_unix_report_expected_errors() {
    for f in [in_frontend, in_listen] {
        // Refused prefixes kept out of U1.
        for (addr, prefix) in [("unix@@foo", "unix@@")] {
            let err = f(&format!("bind {addr}")).expect_err(addr).to_string();
            assert!(
                err.contains(&format!("address prefix '{prefix}' is not implemented")),
                "{addr}: {err}"
            );
        }

        // `abns@`/`abnsz@` are accepted (T281): the name is the whole abstract socket name.
        for addr in ["abns@foo", "abnsz@foo"] {
            let cfg = f(&format!("bind {addr}")).expect(addr);
            let binds = cfg.frontends.first().map(|x| &x.binds).or_else(|| cfg.listens.first().map(|x| &x.binds)).unwrap();
            assert!(binds[0].abstract_bind.is_some(), "{addr}");
        }

        // `abns@`/`abnsz@` refusals: empty name, NUL byte, overlong name.
        let empty = f("bind abns@").expect_err("empty abns@").to_string();
        assert!(empty.contains("empty abstract socket name"), "empty abns@: {empty}");
        let nul = f("bind abnsz@a\0b").expect_err("NUL in abnsz@").to_string();
        assert!(nul.contains("invalid NUL byte"), "NUL abnsz@: {nul}");
        let long = format!("bind abns@{}", "a".repeat(108));
        let long_err = f(&long).expect_err("overlong abns@").to_string();
        assert!(long_err.contains("too long (max 107)"), "overlong abns@: {long_err}");

        // Empty path after `unix@`: fail closed (do not bind abstract autobind).
        let empty = f("bind unix@").expect_err("empty unix@").to_string();
        assert!(empty.contains("unix@"), "empty unix@: {empty}");

        // `uxdg@`: measured HAProxy message.
        let uxdg = f("bind uxdg@/tmp/x.sock").expect_err("uxdg@").to_string();
        assert!(
            uxdg.contains("'bind' : dgram-type address not acceptable in 'uxdg@/tmp/x.sock'"),
            "uxdg@: {uxdg}"
        );

        // QUIC on a unix path: measured HAProxy messages.
        for qaddr in ["quic+unix@/tmp/q.sock", "quic+/tmp/q.sock"] {
            let err = f(&format!("bind {qaddr} ssl crt /tmp/c.pem")).expect_err(qaddr).to_string();
            assert!(
                err.contains(&format!("'bind' : unsupported stream protocol for datagram family 1 address '{qaddr}'")),
                "{qaddr}: {err}"
            );
        }
        for qaddr in ["quic4@/tmp/q.sock", "quic6@/tmp/q.sock"] {
            let err = f(&format!("bind {qaddr} ssl crt /tmp/c.pem")).expect_err(qaddr).to_string();
            assert!(err.contains("missing port"), "{qaddr}: {err}");
        }

        // Bare relative path without `unix@` still requires a port (as on HAProxy).
        let rel = f("bind ./rel.sock").expect_err("bare ./rel.sock").to_string();
        assert!(rel.contains("missing port"), "./rel.sock: {rel}");

        // Unix bind permissions/ownership keywords are accepted on unix binds (T281): stored on
        // the bind and applied at bind time; `user`/`group` are resolved to uid/gid at parse time.
        for kw_arg in ["mode 600", "uid 0", "gid 0", "user nobody", "group nobody"] {
            f(&format!("bind /tmp/m.sock {kw_arg}"))
                .unwrap_or_else(|e| panic!("expected to accept `bind /tmp/m.sock {kw_arg}`, got: {e}"));
        }
    }
}

#[test]
fn global_unix_bind_options_are_parsed_into_the_global_section() {
    // `prefix` / `mode` / `uid` / `gid` are stored verbatim.
    let cfg = parse_str(&format!(
        "global\n  unix-bind prefix /tmp/pre- mode 600 uid 1000 gid 1000\n{DEFAULTS}frontend x\n  bind /tmp/m.sock\n"
    ))
    .expect("global unix-bind options must parse");
    let ub = &cfg.global.as_ref().expect("global section").unix_bind;
    assert_eq!(ub.prefix.as_deref(), Some("/tmp/pre-"));
    assert_eq!(ub.mode, Some(0o600));
    assert_eq!(ub.uid, Some(1000));
    assert_eq!(ub.gid, Some(1000));

    // `user`/`group` are resolved to uid/gid at parse time (covers the success branch).
    let cfg = parse_str(&format!(
        "global\n  unix-bind user nobody group nobody\n{DEFAULTS}frontend x\n  bind /tmp/m.sock\n"
    ))
    .expect("global unix-bind user/group must parse");
    let ub = &cfg.global.as_ref().expect("global section").unix_bind;
    assert!(ub.uid.is_some(), "user should resolve to a uid");
    assert!(ub.gid.is_some(), "group should resolve to a gid");
}

#[test]
fn global_unix_bind_unknown_and_malformed_options_are_rejected() {
    let cfg = |global: &str| {
        parse_str(&format!("global\n  {global}\n{DEFAULTS}frontend x\n  bind /tmp/m.sock\n"))
    };
    // L1: unsupported option.
    let err = cfg("unix-bind foo 1").expect_err("foo").to_string();
    assert!(
        err.contains("'unix-bind' only supports the 'prefix', 'mode', 'uid', 'gid', 'user' and 'group' options."),
        "L1: {err}"
    );
    // L2: unknown user.
    let err = cfg("unix-bind user nosuchuser").expect_err("nosuchuser").to_string();
    assert!(err.contains("'nosuchuser' unknown user."), "L2: {err}");
    // L3: unknown group.
    let err = cfg("unix-bind group nosuchgrp").expect_err("nosuchgrp").to_string();
    assert!(err.contains("'nosuchgrp' unknown group."), "L3: {err}");
    // L4: prefix with no argument.
    let err = cfg("unix-bind prefix").expect_err("prefix").to_string();
    assert!(err.contains("unix_bind 'prefix' expects a path as an argument."), "L4: {err}");
    // L5: bare `unix-bind` is fine.
    cfg("unix-bind").expect("bare unix-bind must parse");
    // Duplicate prefix: the first wins (a warning, not an error).
    let cfg = cfg("unix-bind prefix /a/ prefix /b/").expect("dup prefix must parse");
    assert_eq!(cfg.global.as_ref().expect("global").unix_bind.prefix.as_deref(), Some("/a/"));
}

#[test]
fn bind_unix_option_errors_match_haproxy() {
    for f in [in_frontend, in_listen] {
        // `mode` with an invalid value names the value as written (`''` when the value is missing).
        for (arg, want) in [
            ("mode abc", "missing or invalid mode 'abc' (octal integer expected)"),
            ("mode", "missing or invalid mode '' (octal integer expected)"),
        ] {
            let err = f(&format!("bind /tmp/m.sock {arg}")).expect_err("mode").to_string();
            assert!(err.contains(want), "mode {arg}: {err}");
        }
        // `user`/`group` with unknown or missing names.
        for (arg, want) in [
            ("user nosuchuser", "unknown user name 'nosuchuser'"),
            ("user", "missing user name"),
            ("group nosuchgrp", "unknown group name 'nosuchgrp'"),
            ("group", "missing group name"),
        ] {
            let err = f(&format!("bind /tmp/m.sock {arg}")).expect_err("user/group").to_string();
            assert!(err.contains(want), "{arg}: {err}");
        }
        // `uid`/`gid` with a missing value.
        for arg in ["uid", "gid"] {
            let err = f(&format!("bind /tmp/m.sock {arg}")).expect_err("uid/gid").to_string();
            assert!(err.contains("missing value"), "{arg}: {err}");
        }
    }
}

#[test]
fn unix_bind_validation_errors_name_the_unix_path_and_servers_stay_refused() {
    // Duplicate listener id names the unix paths, not `0.0.0.0:0`.
    let dup = parse_str(&format!(
        "{DEFAULTS}frontend x\n  bind /tmp/a.sock id 7\n  bind /tmp/b.sock id 7\n"
    ))
    .expect_err("duplicate id")
    .to_string();
    assert!(dup.contains("/tmp/a.sock") && dup.contains("/tmp/b.sock"), "dup id: {dup}");
    assert!(!dup.contains("0.0.0.0:0"), "dup id leaked sentinel addr: {dup}");

    // `verify required` without `ca-file` names the unix path.
    let vfy = in_frontend("bind /tmp/v.sock ssl crt /tmp/c.pem verify required")
        .expect_err("verify without ca-file")
        .to_string();
    assert!(
        vfy.contains("Proxy 'x': verify is enabled but no CA file specified for bind '/tmp/v.sock' at "),
        "verify without ca-file: {vfy}"
    );

    // `server` with unix addresses is accepted (U2): the path is stored and the server's
    // `SocketAddr` is a placeholder.
    for saddr in ["unix@/tmp/srv.sock", "/tmp/srv.sock"] {
        let cfg = parse_str(&format!("{DEFAULTS}backend be\n  server s1 {saddr}\n"))
            .unwrap_or_else(|e| panic!("server {saddr}: {e}"));
        assert_eq!(cfg.backends[0].servers[0].id, "s1");
    }

    // An unset `${VAR}` in an unquoted bind address fails closed.
    let missing_env = in_frontend("bind ${ALCYON_U1_DEFINITELY_UNSET_VAR}")
        .expect_err("unset env var")
        .to_string();
    assert!(missing_env.contains("resolves to an empty address"), "missing env: {missing_env}");

    // Interior NUL byte in a unix bind path fails closed.
    let nul_path = in_frontend("bind /tmp/bad\0.sock")
        .expect_err("nul in unix path")
        .to_string();
    assert!(nul_path.contains("invalid NUL byte"), "nul path: {nul_path}");
}

#[test]
fn server_unix_path_error_branches_match_haproxy() {
    let parse = |saddr: &str| {
        parse_str(&format!("{DEFAULTS}backend be\n  server s1 {saddr}\n"))
    };
    // Empty path after `unix@`.
    let err = parse("unix@").expect_err("empty unix@").to_string();
    assert!(err.contains("empty unix socket path"), "empty: {err}");
    // NUL byte in the path.
    let err = parse("unix@/tmp/bad\0.sock").expect_err("nul").to_string();
    assert!(err.contains("invalid NUL byte"), "nul: {err}");
    // Path longer than 97 bytes (the bind limit; measured on HAProxy 3.5-dev11).
    let long = format!("/{}", "a".repeat(97));
    let err = parse(&format!("unix@{long}")).expect_err("too long").to_string();
    assert!(err.contains("too long"), "too long: {err}");
    // QUIC on a unix path is refused.
    let err = parse("quic+unix@/tmp/q.sock").expect_err("quic+unix@").to_string();
    assert!(
        err.contains("unsupported stream protocol for datagram family 1 address"),
        "quic+unix@: {err}"
    );
    // A bare absolute path is accepted (U2).
    parse("/tmp/srv.sock").expect("bare path");
    // `unix@` with a relative path is accepted, as on HAProxy.
    parse("unix@relative.sock").expect("relative unix@");
}
