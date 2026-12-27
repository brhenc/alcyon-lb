// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `bind` keywords in `listen` and `frontend` sections (T110).
//!
//! Both sections' bind loops ended in `_ => {}`, and `listen` kept only `accept-proxy`:
//! `bind :443 ssl crt c.pem` in a `listen` served plaintext. Measured with `haproxy -c`
//! 3.5-dev8-885761-29:
//!
//! * `bind 127.0.0.1:1 foo` is `unknown keyword 'foo'`, in `listen` and in `frontend`;
//! * `crt`, `alpn`... with no argument are alerts (`'crt' : missing certificate location`);
//! * `bind 127.0.0.1:1 ssl` with no `crt` loads (the failure comes at start).
//!
//! `haproxy -dKall` lists the other keywords; Alcyon refuses those it does not implement
//! when running without them would change security or who may connect. T207: the rest
//! are refused too, unless they reach the socket (`backlog`, `v6only`, `v4v6`, `tcp-ut`,
//! `cc`) or say which threads listen (`thread`, `shards`: `bind_threads`).

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

fn in_listen(bind: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}listen x\n  {bind}\n"))
}

fn in_frontend(bind: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}frontend x\n  {bind}\n"))
}

#[test]
fn listen_keeps_ssl_crt_alpn_and_proto() {
    let cfg = in_listen("bind 127.0.0.1:8443 ssl crt /tmp/c.pem alpn h2,http/1.1 proto h2").unwrap();
    let b = &cfg.listens[0].binds[0];
    assert!(b.ssl);
    assert_eq!(b.crt, vec!["/tmp/c.pem".to_string()]);
    assert_eq!(b.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
    assert_eq!(b.proto.as_deref(), Some("h2"));
}

#[test]
fn listen_keeps_every_bind_line() {
    let cfg = parse_str(&format!(
        "{DEFAULTS}listen x\n  bind 127.0.0.1:8080\n  bind 127.0.0.1:8443 ssl crt /tmp/c.pem\n  bind 127.0.0.1:9000 accept-proxy\n"
    ))
    .unwrap();
    let l = &cfg.listens[0];
    let ports: Vec<u16> = l.binds.iter().map(|b| b.addr.port()).collect();
    assert_eq!(ports, vec![8080, 8443, 9000]);
    assert!(!l.binds[0].ssl && l.binds[1].ssl);
    assert!(l.binds[2].accept_proxy && l.accept_proxy);
    assert_eq!(l.addr.port(), 8080, "the first bind stays the section's address");
}

#[test]
fn listen_accept_proxy_v2_is_kept() {
    let cfg = in_listen("bind 127.0.0.1:8080 accept-proxy-v2").unwrap();
    assert!(cfg.listens[0].accept_proxy && cfg.listens[0].accept_proxy_v2);
    assert!(cfg.listens[0].binds[0].accept_proxy_v2);
}

/// T530: `listen` takes a QUIC bind as a frontend does (`haproxy -c`, 3.5-dev7 +QUIC, accepts it).
#[test]
fn listen_accepts_quic() {
    let cfg = in_listen("bind quic4@127.0.0.1:8443 ssl crt /tmp/c.pem alpn h3").unwrap();
    let b = &cfg.listens[0].binds[0];
    assert!(b.quic && b.ssl && b.alpn == ["h3"], "{b:?}");
}

/// Measured: `bind quic4@... ssl crt c.pem` in a `listen` without `alpn` is accepted, and
/// `alpn h3` is the default, as in a frontend.
#[test]
fn listen_quic_defaults_alpn_to_h3() {
    let cfg = in_listen("bind quic4@127.0.0.1:8443 ssl crt /tmp/c.pem").unwrap();
    assert_eq!(cfg.listens[0].binds[0].alpn, ["h3"]);
}

/// Measured: without `ssl` the warning is followed by `Proxy 'x': no SSL certificate
/// specified for bind` and the configuration is refused.
#[test]
fn listen_quic_without_ssl_is_refused() {
    let err = in_listen("bind quic4@127.0.0.1:8443").unwrap_err();
    assert!(err.to_string().contains("no SSL certificate"), "{err}");
}

/// Measured: `mode tcp` listen: `proxy 'x' : MUX protocol 'quic' is not usable for
/// 'bind quic4@127.0.0.1:61071' at [file:7].`
#[test]
fn listen_quic_in_tcp_mode_is_refused() {
    let err = parse_str(&format!(
        "{}listen x\n  mode tcp\n  bind quic4@127.0.0.1:61071 ssl crt /tmp/c.pem alpn h3\n",
        DEFAULTS
    ))
    .unwrap_err();
    let text = format!("{err:?} {err}");
    assert!(text.contains("proxy 'x' : MUX protocol 'quic' is not usable for 'bind quic4@127.0.0.1:61071'"), "{text}");
}

#[test]
fn unknown_bind_keyword_is_refused_in_both_sections() {
    for f in [in_listen, in_frontend] {
        let err = f("bind 127.0.0.1:8080 foo").unwrap_err().to_string();
        assert!(err.contains("unknown keyword 'foo'"), "{err}");
    }
}

#[test]
fn bind_keywords_missing_their_argument_are_refused() {
    for kw in [
        "crt",
        "alpn",
        "proto",
        "verify",
        "ca-file",
        "ca-verify-file",
        "crl-file",
        "crt-ignore-err",
        "ca-ignore-err",
        "name",
    ] {
        for f in [in_listen, in_frontend] {
            let err = f(&format!("bind 127.0.0.1:8080 {kw}")).unwrap_err().to_string();
            assert!(err.contains(&format!("'{kw}'")), "{kw}: {err}");
        }
    }
}

#[test]
fn unimplemented_security_keywords_are_refused_in_both_sections() {
    let refused = [
        "ssl sigalgs RSA-PSS+SHA256",
    ];
    for b in refused {
        for f in [in_listen, in_frontend] {
            let err = f(&format!("bind 127.0.0.1:8080 {b}")).expect_err(b).to_string();
            let named = b.split_whitespace().any(|w| err.contains(&format!("'{w}'")));
            assert!(named && err.contains("not supported"), "{b}: {err}");
        }
    }
}

/// The four socket-option `bind` keywords parse into `SocketTuning` (T281). `interface` takes a
/// device name; without one it is refused, as in HAProxy.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn bind_socket_options_keywords_are_parsed() {
    let cfg = in_frontend("bind 127.0.0.1:8080 defer-accept tfo transparent").unwrap();
    let sock = &cfg.frontends[0].binds[0].sock.as_ref().unwrap();
    assert!(sock.defer_accept, "defer-accept");
    assert!(sock.tfo, "tfo");
    assert!(sock.transparent, "transparent");
    assert!(sock.interface.is_none(), "no interface set");

    let cfg = in_listen("bind 127.0.0.1:8080 interface lo").unwrap();
    let sock = &cfg.listens[0].binds[0].sock.as_ref().unwrap();
    assert_eq!(sock.interface.as_deref(), Some("lo"), "interface lo");
    assert!(!sock.defer_accept && !sock.tfo && !sock.transparent, "other flags unset");

    for f in [in_listen, in_frontend] {
        let err = f("bind 127.0.0.1:8080 interface").unwrap_err().to_string();
        assert!(err.contains("missing interface name"), "{err}");
    }
}

#[test]
fn bind_verify_unknown_method_is_refused_with_haproxy_message() {
    for f in [in_listen, in_frontend] {
        let err = f("bind 127.0.0.1:8080 ssl crt /tmp/c.pem verify maybe").unwrap_err().to_string();
        assert!(
            err.contains("unknown verify method 'maybe', only 'none', 'optional', and 'required' are supported"),
            "{err}"
        );
    }
}

#[test]
fn bind_missing_ca_file_is_refused_with_haproxy_message() {
    let missing = "/nonexistent/alcyon-bind-missing-ca.crt";
    for f in [in_listen, in_frontend] {
        let err = f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file {missing} verify required"))
            .unwrap_err()
            .to_string();
        assert!(err.contains(&format!("'ca-file' : unable to load {missing}")), "{err}");
    }
}

#[test]
fn bind_verify_without_ca_file_is_refused_with_haproxy_message() {
    for mode in ["required", "optional"] {
        for f in [in_listen, in_frontend] {
            let err = f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem verify {mode}"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("Proxy 'x': verify is enabled but no CA file specified for bind '127.0.0.1:8080' at "),
                "{mode}: {err}"
            );
        }
    }
    // Control: `verify none` needs no CA file.
    for f in [in_listen, in_frontend] {
        f("bind 127.0.0.1:8080 ssl crt /tmp/c.pem verify none")
            .unwrap_or_else(|e| panic!("verify none without ca-file must load: {e}"));
    }
}

#[test]
fn bind_verify_and_ca_file_are_kept_and_rebased_under_ca_base() {
    let ca_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../alcyon-rt/tests/data/client_auth");
    let ca_abs = ca_dir.join("v3-ca.crt");
    for (mode, expected) in [
        ("none", alcyon_config::BindVerify::None),
        ("optional", alcyon_config::BindVerify::Optional),
        ("required", alcyon_config::BindVerify::Required),
    ] {
        for f in [in_listen, in_frontend] {
            let cfg = f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file {} verify {mode}", ca_abs.display()))
                .unwrap_or_else(|e| panic!("{mode}: {e}"));
            let b = cfg.listens.first().map(|l| &l.binds[0]).or_else(|| cfg.frontends.first().map(|fe| &fe.binds[0])).expect("bind");
            assert_eq!(b.verify(), expected);
            assert_eq!(b.ca_file(), Some(ca_abs.to_str().unwrap()));
        }
    }
    let cfg = parse_str(&format!(
        "global\n  ca-base {}\n{DEFAULTS}\
         frontend x\n  bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file v3-ca.crt verify required\n\
         listen y\n  bind 127.0.0.1:8081 ssl crt /tmp/c.pem ca-file v3-ca.crt verify optional\n\
         log-forward lf\n  bind /tmp/alcyon-lf-test.sock\n  bind 127.0.0.1:8082 ssl crt /tmp/c.pem ca-file v3-ca.crt verify optional\n",
        ca_dir.display()
    ))
    .expect("ca-base must rebase relative bind ca-file in frontend, listen, and log-forward");
    assert_eq!(cfg.frontends[0].binds[0].verify(), alcyon_config::BindVerify::Required);
    assert_eq!(cfg.frontends[0].binds[0].ca_file(), Some(ca_abs.to_str().unwrap()));
    assert_eq!(cfg.listens[0].binds[0].ca_file(), Some(ca_abs.to_str().unwrap()));
    let lf_tcp = cfg.log_forwards[0]
        .binds
        .iter()
        .find_map(|b| match b {
            alcyon_config::LogForwardBind::Tcp(b) => Some(b),
            alcyon_config::LogForwardBind::Unix { .. } => None,
        })
        .expect("expected TCP log-forward bind");
    assert_eq!(lf_tcp.ca_file(), Some(ca_abs.to_str().unwrap()));

    // `@system-ca` is accepted without reading a file on disk.
    let sys_cfg = in_frontend("bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file @system-ca verify required")
        .expect("@system-ca must be accepted");
    assert_eq!(sys_cfg.frontends[0].binds[0].ca_file(), Some("@system-ca"));

    // Corrupt / empty PEM ca-file contents are refused with HAProxy's unable-to-load error.
    let tmp = std::env::temp_dir().join(format!("alcyon-bad-ca-pem-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    for (name, body) in [
        ("empty.pem", ""),
        ("bad_char.pem", "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
        ("early_pad.pem", "-----BEGIN CERTIFICATE-----\n=AAA\n-----END CERTIFICATE-----\n"),
        ("after_pad.pem", "-----BEGIN CERTIFICATE-----\nAA=A\n-----END CERTIFICATE-----\n"),
        ("short_b64.pem", "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n"),
    ] {
        let p = tmp.join(name);
        std::fs::write(&p, body).expect("write bad pem");
        let err = in_frontend(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file {} verify required", p.display()))
            .expect_err(name)
            .to_string();
        assert!(err.contains("'ca-file' : unable to load"), "{name}: {err}");
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bind_quic_verify_required_or_optional_is_refused() {
    let ca_abs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../alcyon-rt/tests/data/client_auth/v3-ca.crt");
    for mode in ["optional", "required"] {
        for f in [in_listen, in_frontend] {
            let err = f(&format!(
                "bind quic4@127.0.0.1:8443 ssl crt /tmp/c.pem ca-file {} verify {mode}",
                ca_abs.display()
            ))
            .expect_err(mode)
            .to_string();
            assert!(
                err.contains("not supported on QUIC binds yet"),
                "quic verify {mode} must be refused cleanly: {err}"
            );
        }
    }
    // Control: `verify none` on a QUIC bind stays accepted.
    for f in [in_listen, in_frontend] {
        f("bind quic4@127.0.0.1:8443 ssl crt /tmp/c.pem verify none")
            .unwrap_or_else(|e| panic!("quic verify none must be accepted: {e}"));
    }
}

#[test]
fn bind_crl_file_and_ca_verify_file_errors_and_rebasing() {
    let fx_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../alcyon-rt/tests/data/client_auth");
    let ca_abs = fx_dir.join("crl-root-ca.crt");
    let cav_abs = fx_dir.join("crl-ca-verify-only.crt");
    let crl_abs = fx_dir.join("crl-all.pem");

    // Missing arguments match HAProxy's exact text.
    for f in [in_listen, in_frontend] {
        let err = f("bind 127.0.0.1:8080 ssl crt /tmp/c.pem crl-file").unwrap_err().to_string();
        assert!(err.contains("'crl-file' : missing CRLfile path"), "{err}");
        let err = f("bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-verify-file").unwrap_err().to_string();
        assert!(err.contains("'ca-verify-file' : missing CAfile path"), "{err}");
    }

    // Nonexistent files match HAProxy's unable-to-load message.
    let missing_crl = "/nonexistent/alcyon-bind-missing.crl";
    let missing_cav = "/nonexistent/alcyon-bind-missing-cav.crt";
    for f in [in_listen, in_frontend] {
        let err = f(&format!(
            "bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file {} crl-file {missing_crl} verify required",
            ca_abs.display()
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(&format!("'crl-file' : unable to load {missing_crl}")), "{err}");

        let err = f(&format!(
            "bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-verify-file {missing_cav} verify required"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(&format!("'ca-verify-file' : unable to load {missing_cav}")), "{err}");
    }

    // Empty, garbage, or wrong-PEM files are refused.
    let tmp = std::env::temp_dir().join(format!("alcyon-bad-crl-cav-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let empty_f = tmp.join("empty.pem");
    let bad_f = tmp.join("garbage.pem");
    std::fs::write(&empty_f, "").expect("write empty");
    std::fs::write(&bad_f, "not a pem\n").expect("write bad");
    for p in [&empty_f, &bad_f, &ca_abs] {
        let err = in_frontend(&format!(
            "bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file {} crl-file {} verify required",
            ca_abs.display(),
            p.display()
        ))
        .expect_err("bad crl-file")
        .to_string();
        assert!(err.contains("'crl-file' : unable to load"), "{}: {err}", p.display());
    }
    for p in [&empty_f, &bad_f] {
        let err = in_frontend(&format!(
            "bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-verify-file {} verify required",
            p.display()
        ))
        .expect_err("bad ca-verify-file")
        .to_string();
        assert!(err.contains("'ca-verify-file' : unable to load"), "{}: {err}", p.display());
    }
    let _ = std::fs::remove_dir_all(&tmp);

    // Measured on oracle: `ca-verify-file` WITHOUT `ca-file` satisfies `verify required|optional`.
    for mode in ["optional", "required"] {
        for f in [in_listen, in_frontend] {
            f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-verify-file {} verify {mode}", cav_abs.display()))
                .unwrap_or_else(|e| panic!("ca-verify-file alone with verify {mode} must load: {e}"));
        }
    }
    in_frontend("bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-verify-file @system-ca verify required")
        .expect("@system-ca for ca-verify-file must load");

    // `ca-base` rebases relative `ca-verify-file` and `crl-file` in frontend, listen, and log-forward.
    parse_str(&format!(
        "global\n  ca-base {}\n{DEFAULTS}\
         frontend x\n  bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file crl-root-ca.crt ca-verify-file crl-ca-verify-only.crt crl-file crl-all.pem verify required no-ca-names\n\
         listen y\n  bind 127.0.0.1:8081 ssl crt /tmp/c.pem ca-verify-file crl-ca-verify-only.crt crl-file crl-all.pem verify optional\n\
         log-forward lf\n  bind 127.0.0.1:8082 ssl crt /tmp/c.pem ca-verify-file crl-ca-verify-only.crt crl-file crl-all.pem verify optional\n",
        fx_dir.display()
    ))
    .expect("ca-base must rebase relative ca-verify-file and crl-file");

    // Valid absolute crl-file + ca-file + ca-verify-file + no-ca-names.
    let cfg = in_frontend(&format!(
        "bind 127.0.0.1:8080 ssl crt /tmp/c.pem ca-file {} ca-verify-file {} crl-file {} verify required no-ca-names",
        ca_abs.display(),
        cav_abs.display(),
        crl_abs.display()
    ))
    .expect("valid C1b bind must load");
    let b = &cfg.frontends[0].binds[0];
    assert_eq!(b.ca_verify_file(), Some(cav_abs.to_str().unwrap()));
    assert_eq!(b.crl_file(), Some(crl_abs.to_str().unwrap()));
    assert!(b.no_ca_names());
    assert!(b.crt_ignore_err().is_empty());
    assert!(b.ca_ignore_err().is_empty());
}

#[test]
fn bind_ignore_err_parses_all_ids_and_names_and_refuses_bad_values() {
    for kw in ["crt-ignore-err", "ca-ignore-err"] {
        for f in [in_listen, in_frontend] {
            // Missing argument -> HAProxy's `missing error IDs list`; empty quoted argument ->
            // HAProxy's lexer `is empty and marks the end of the argument list` (both measured).
            let err = f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem {kw}")).unwrap_err().to_string();
            assert!(err.contains(&format!("'{kw}' : missing error IDs list")), "{kw}: {err}");
            let err = f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem {kw} \"\"")).unwrap_err().to_string();
            assert!(err.contains("is empty and marks the end of the argument list"), "{kw} empty: {err}");

            // Out-of-range numeric IDs (measured: 1..94).
            for (list, bad_id) in [("99999", "99999"), ("0", "0"), ("95", "95"), ("10,99999", "99999")] {
                let err = f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem {kw} {list}")).unwrap_err().to_string();
                let expected = format!("'{kw}' : ID '{bad_id}' out of range (1..94) in error IDs list '{list}'");
                assert!(err.contains(&expected), "{kw} {list}: expected `{expected}`, got `{err}`");
            }

            // Unknown constant names (including `-1`, since `isdigit('-')` is false in HAProxy).
            for (list, bad_tok) in [
                ("X509_V_ERR_BOGUS", "X509_V_ERR_BOGUS"),
                ("BOGUS", "BOGUS"),
                ("-1", "-1"),
                ("10,NOPE", "NOPE"),
            ] {
                let err = f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem {kw} {list}")).unwrap_err().to_string();
                let expected = format!("'{kw}' : error constant '{bad_tok}' unknown in error IDs list '{list}'");
                assert!(err.contains(&expected), "{kw} {list}: expected `{expected}`, got `{err}`");
            }

            // Valid values (measured on oracle).
            for ok in [
                "all",
                "1",
                "94",
                "10,23",
                "X509_V_ERR_CERT_REVOKED,X509_V_ERR_CERT_HAS_EXPIRED",
                "X509_V_OK",
                ",",
                "10abc",
            ] {
                f(&format!("bind 127.0.0.1:8080 ssl crt /tmp/c.pem {kw} {ok}"))
                    .unwrap_or_else(|e| panic!("{kw} {ok} must be accepted: {e}"));
            }
        }
    }
    // Repeated ignore-err directives on one bind line are accepted and combined.
    let cfg = in_frontend(
        "bind 127.0.0.1:8080 ssl crt /tmp/c.pem crt-ignore-err 10 crt-ignore-err 23 ca-ignore-err X509_V_ERR_CERT_REVOKED ca-ignore-err 10",
    )
    .expect("repeated ignore-err directives must be accepted");
    let b = &cfg.frontends[0].binds[0];
    assert!(b.crt_ignore_err().contains(10) && b.crt_ignore_err().contains(23) && !b.crt_ignore_err().contains(18));
    assert!(b.ca_ignore_err().contains(10) && b.ca_ignore_err().contains(23) && !b.ca_ignore_err().contains(18));
}

#[test]
fn bind_quic_c1b_verifier_keywords_refused_and_no_ca_names_accepted() {
    let fx_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../alcyon-rt/tests/data/client_auth");
    let cav_abs = fx_dir.join("crl-ca-verify-only.crt");
    let crl_abs = fx_dir.join("crl-all.pem");

    for (kw, arg) in [
        ("crl-file", crl_abs.to_str().unwrap()),
        ("ca-verify-file", cav_abs.to_str().unwrap()),
        ("crt-ignore-err", "all"),
        ("ca-ignore-err", "all"),
    ] {
        for f in [in_listen, in_frontend] {
            let err = f(&format!("bind quic4@127.0.0.1:8443 ssl crt /tmp/c.pem {kw} {arg}"))
                .expect_err(kw)
                .to_string();
            assert!(
                err.contains("not supported on QUIC binds yet"),
                "quic {kw} must be refused cleanly: {err}"
            );
        }
    }
    // `no-ca-names` needs no verifier (QUIC never sends a CertificateRequest without `verify`),
    // so it is harmless and accepted on QUIC binds just like `verify none`.
    for f in [in_listen, in_frontend] {
        f("bind quic4@127.0.0.1:8443 ssl crt /tmp/c.pem no-ca-names")
            .unwrap_or_else(|e| panic!("quic no-ca-names must be accepted: {e}"));
    }
}

#[test]
fn accept_netscaler_cip_is_read_with_its_magic() {
    for f in [in_listen, in_frontend] {
        let cfg = f("bind 127.0.0.1:8080 accept-netscaler-cip 305419896").unwrap();
        let b = match (cfg.listens.first(), cfg.frontends.first()) {
            (Some(l), _) => &l.binds[0],
            (_, Some(fe)) => &fe.binds[0],
            _ => unreachable!(),
        };
        assert_eq!(b.accept_netscaler_cip, Some(305419896), "the declared magic is kept");
    }
    // `bind_parse_accept_netscaler_cip`: a 0 value (including one `atol` makes 0) is
    // refused, and the keyword without a value is.
    for bad in [
        "accept-netscaler-cip 0",
        "accept-netscaler-cip abc",
        "accept-netscaler-cip -4294967296",
        // `atol` clamps to `LLONG_MIN` (2026-11-19, measured: the oracle refuses it as 0).
        "accept-netscaler-cip -99999999999999999999",
    ] {
        for f in [in_listen, in_frontend] {
            let err = f(&format!("bind 127.0.0.1:8080 {bad}")).unwrap_err().to_string();
            assert!(err.contains("invalid value 0, must be >= 0"), "{bad}: {err}");
        }
    }
    // `uint32_t val = atol(...)`: a negative wraps, a digit run with trailing garbage
    // keeps the run, and an overflow clamps to `LLONG_MAX`, whose low 32 bits are all
    // ones (measured on the oracle: `-1` is 0xFFFFFFFF, `123abc` is 123,
    // `99999999999999999999` is accepted as 0xFFFFFFFF).
    for (arg, magic) in [
        ("accept-netscaler-cip -1", u32::MAX),
        ("accept-netscaler-cip 123abc", 123u32),
        ("accept-netscaler-cip 99999999999999999999", u32::MAX),
    ] {
        for f in [in_listen, in_frontend] {
            let cfg = f(&format!("bind 127.0.0.1:8080 {arg}")).unwrap();
            let b = match (cfg.listens.first(), cfg.frontends.first()) {
                (Some(l), _) => &l.binds[0],
                (_, Some(fe)) => &fe.binds[0],
                _ => unreachable!(),
            };
            assert_eq!(b.accept_netscaler_cip, Some(magic), "{arg}: kept as {magic}");
        }
    }
    for f in [in_listen, in_frontend] {
        let err = f("bind 127.0.0.1:8080 accept-netscaler-cip").unwrap_err().to_string();
        assert!(err.contains("missing value"), "{err}");
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn tuning_keywords_are_read_and_their_argument_is_skipped() {
    // `name` and `backlog` take an argument: `ssl` after it must still be read.
    for f in [in_listen, in_frontend] {
        let cfg = f("bind 127.0.0.1:8080 name web backlog 100 v4v6 tcp-ut 5s cc reno thread all ssl crt /tmp/c.pem").unwrap();
        let b = match (cfg.listens.first(), cfg.frontends.first()) {
            (Some(l), _) => l.binds[0].clone(),
            (_, Some(fe)) => fe.binds[0].clone(),
            _ => unreachable!(),
        };
        assert!(b.ssl, "'ssl' after a keyword's argument must still be parsed");
        assert_eq!(b.sock.as_ref().expect("tuning").backlog, Some(100));
        assert_eq!(b.sock.as_ref().expect("tuning").v6only, Some(false));
        assert_eq!(b.sock.as_ref().expect("tuning").tcp_user_timeout, Some(std::time::Duration::from_secs(5)));
        assert_eq!(b.sock.as_ref().expect("tuning").congestion.as_deref(), Some("reno"));
        assert_eq!(b.crt, vec!["/tmp/c.pem".to_string()]);
    }
}

#[test]
fn frontend_quic_bind_defaults_its_alpn_to_h3() {
    let cfg = in_frontend("bind quic4@127.0.0.1:8443 ssl crt /tmp/c.pem").unwrap();
    assert_eq!(cfg.frontends[0].binds[0].alpn, vec!["h3".to_string()]);
}

#[test]
fn bind_keywords_that_would_be_dropped_are_refused() {
    for kw in [
        "process 1", "nbconn 1",
        "idle-ping 1s", "label foo",
    ] {
        let name = kw.split(' ').next().unwrap();
        for f in [in_listen, in_frontend] {
            let err = f(&format!("bind 127.0.0.1:8080 {kw}")).expect_err(kw).to_string();
            assert!(err.contains(&format!("'{name}'")), "{kw}: {err}");
        }
    }
}

#[test]
fn standalone_accept_proxy_is_an_unknown_keyword() {
    for sect in ["listen", "frontend"] {
        for kw in ["accept-proxy", "accept-proxy-v2"] {
            let err = parse_str(&format!("{DEFAULTS}{sect} x\n  bind 127.0.0.1:8080\n  {kw}\n")).unwrap_err().to_string();
            assert!(err.contains(&format!("unknown keyword '{kw}' in '{sect}' section")), "{err}");
        }
    }
}

#[test]
fn bind_socket_keywords_need_valid_arguments() {
    for b in ["backlog", "backlog x", "tcp-ut", "tcp-ut x", "cc"] {
        assert!(in_frontend(&format!("bind 127.0.0.1:8080 {b}")).is_err(), "{b}");
    }
}

#[test]
fn bind_mss_takes_an_absolute_value_between_1_and_65535() {
    for ok in ["1", "1200", "65535", "-1"] {
        in_frontend(&format!("bind 127.0.0.1:8080 mss {ok}")).unwrap_or_else(|e| panic!("mss {ok}: {e}"));
    }
    for bad in ["0", "65536", "abc"] {
        let err = in_frontend(&format!("bind 127.0.0.1:8080 mss {bad}")).expect_err(bad).to_string();
        assert!(err.contains("'mss' : expects an MSS with and absolute value between 1 and 65535"), "{bad}: {err}");
    }
    let err = in_frontend("bind 127.0.0.1:8080 mss").expect_err("missing").to_string();
    assert!(err.contains("'mss' : missing MSS value"), "{err}");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn bind_tcp_ss_parses_the_save_mode() {
    // 0 = off, 1 = save the SYN, 2 = save with the MAC header (`bind_parse_tcp_ss`).
    for f in [in_listen, in_frontend] {
        for (kw, mode) in [("tcp-ss 0", 0u8), ("tcp-ss 1", 1u8), ("tcp-ss 2", 2u8)] {
            let cfg = f(&format!("bind 127.0.0.1:8080 {kw}")).unwrap_or_else(|e| panic!("{kw}: {e}"));
            let b = cfg.listens.first().map(|l| &l.binds[0]).or_else(|| cfg.frontends.first().map(|fe| &fe.binds[0]))
                .expect("bind");
            assert_eq!(b.sock.as_ref().expect("tuning").tcp_save_syn, mode, "{kw}");
        }
    }
    for bad in ["tcp-ss", "tcp-ss 3", "tcp-ss -1", "tcp-ss abc", "tcp-ss 99999999999999999999"] {
        let err = in_frontend(&format!("bind 127.0.0.1:8080 {bad}")).expect_err(bad).to_string();
        assert!(err.contains("'tcp-ss'"), "{bad}: {err}");
    }
}

/// `strict-sni`, `no-strict-sni` and `default-crt` are accepted on the bind line. The last
/// of `strict-sni` / `no-strict-sni` wins (measured on the oracle); the first `default-crt`
/// wins (the oracle accepts two but the second is ignored).
#[test]
fn bind_strict_sni_and_default_crt_are_parsed() {
    let cfg = in_frontend("bind 127.0.0.1:8080 ssl crt /tmp/c.pem strict-sni").unwrap();
    assert_eq!(cfg.frontends[0].binds[0].strict_sni, Some(true));
    assert!(cfg.frontends[0].binds[0].default_crt.is_none());

    let cfg = in_frontend("bind 127.0.0.1:8080 ssl crt /tmp/c.pem strict-sni no-strict-sni").unwrap();
    assert_eq!(cfg.frontends[0].binds[0].strict_sni, Some(false));

    let cfg = in_frontend("bind 127.0.0.1:8080 ssl crt /tmp/c.pem no-strict-sni strict-sni").unwrap();
    assert_eq!(cfg.frontends[0].binds[0].strict_sni, Some(true));

    let cfg = in_frontend("bind 127.0.0.1:8080 ssl crt /tmp/c.pem default-crt /tmp/d.pem").unwrap();
    assert_eq!(cfg.frontends[0].binds[0].default_crt.as_deref(), Some("/tmp/d.pem"));
    // The default certificate is not pushed onto the crt list.
    assert_eq!(cfg.frontends[0].binds[0].crt, vec!["/tmp/c.pem".to_string()]);

    let cfg = in_frontend("bind 127.0.0.1:8080 ssl crt /tmp/c.pem default-crt /tmp/d.pem default-crt /tmp/e.pem").unwrap();
    assert_eq!(cfg.frontends[0].binds[0].default_crt.as_deref(), Some("/tmp/d.pem"));
}

#[test]
fn tls_ticket_keys_is_accepted_and_stores_the_path() {
    let tmp = std::env::temp_dir().join(format!("alcyon-tls-ticket-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let key_file = tmp.join("keys.pem");
    std::fs::write(&key_file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\nAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC\n").expect("write keys");
    let cfg = in_frontend(&format!("bind 127.0.0.1:8443 ssl crt /tmp/c.pem tls-ticket-keys {}", key_file.display()))
        .expect("tls-ticket-keys must be accepted");
    assert_eq!(cfg.frontends[0].binds[0].tls_ticket_keys.as_deref(), Some(key_file.as_path()));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn tls_ticket_keys_file_errors_are_the_oracles() {
    // Review (2026-12-19), measured on HAProxy 3.5-dev11 `-c`: every line is a key (a blank
    // line decodes to 0 bytes, a trailing space is invalid base64), the first key fixes the
    // size, and the message names the file: `'<file>' : <what>`. (The model's test here
    // expected blank lines to be skipped; the oracle refuses them.)
    let k48 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let k80 = format!("{}=", "A".repeat(107));
    let k47 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let tmp = std::env::temp_dir().join(format!("alcyon-tls-ticket-keys-errs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cases: Vec<(String, &str)> = vec![
        (format!("{k48}\n\n{k48}\n{k48}\n"), "wrong sized key on line 2"),
        (format!("\n{k48}\n{k48}\n{k48}\n"), "wrong sized key on line 1"),
        (format!("{k48} \n{k48}\n{k48}\n"), "unable to decode base64 key on line 1"),
        (format!("{k48}\n!!!notb64\n{k48}\n"), "unable to decode base64 key on line 2"),
        (format!("{k48}\n{k47}\n{k48}\n"), "wrong sized key on line 2"),
        (format!("{k48}\n{k80}\n{k48}\n"), "wrong sized key on line 2"),
        (format!("{k80}\n{k80}\n{k48}\n"), "wrong sized key on line 3"),
        (format!("{k48}\n{k48}\n"), "please supply at least 3 keys in the tls-tickets-file"),
        (String::new(), "please supply at least 3 keys in the tls-tickets-file"),
    ];
    for (i, (content, want)) in cases.iter().enumerate() {
        let key_file = tmp.join(format!("keys{i}"));
        std::fs::write(&key_file, content).expect("write keys");
        let err = in_frontend(&format!("bind 127.0.0.1:8443 ssl crt /tmp/c.pem tls-ticket-keys {}", key_file.display()))
            .expect_err(want)
            .to_string();
        assert!(err.contains(&format!("'{}' : {want}", key_file.display())), "case {i}: {err}");
    }
    // CRLF line ends and a missing final newline are accepted, as are 80-byte keys.
    for (i, content) in [format!("{k48}\r\n{k48}\r\n{k48}\r\n"), format!("{k48}\n{k48}\n{k48}"),
                         format!("{k80}\n{k80}\n{k80}\n")].iter().enumerate() {
        let key_file = tmp.join(format!("ok{i}"));
        std::fs::write(&key_file, content).expect("write keys");
        in_frontend(&format!("bind 127.0.0.1:8443 ssl crt /tmp/c.pem tls-ticket-keys {}", key_file.display()))
            .unwrap_or_else(|e| panic!("ok case {i}: {e}"));
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn tls_ticket_keys_refuses_a_missing_file() {
    let err = in_frontend("bind 127.0.0.1:8443 ssl crt /tmp/c.pem tls-ticket-keys /nonexistent/alcyon-keys.pem")
        .expect_err("missing file must be refused")
        .to_string();
    // The oracle's message (review 2026-12-19; the model's test only asked for the keyword).
    assert!(err.contains("'/nonexistent/alcyon-keys.pem' : unable to load ssl tickets keys file"), "{err}");
}

#[test]
fn tls_ticket_keys_refuses_too_few_keys() {
    let tmp = std::env::temp_dir().join(format!("alcyon-tls-ticket-keys-few-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let key_file = tmp.join("keys.pem");
    std::fs::write(&key_file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\n").expect("write");
    let err = in_frontend(&format!("bind 127.0.0.1:8443 ssl crt /tmp/c.pem tls-ticket-keys {}", key_file.display()))
        .expect_err("two keys must be refused")
        .to_string();
    assert!(err.contains("at least 3 keys"), "{err}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn tls_ticket_keys_refuses_a_wrong_size_key() {
    let tmp = std::env::temp_dir().join(format!("alcyon-tls-ticket-keys-size-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let key_file = tmp.join("keys.pem");
    // 47 bytes: invalid.
    std::fs::write(&key_file, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n").expect("write");
    let err = in_frontend(&format!("bind 127.0.0.1:8443 ssl crt /tmp/c.pem tls-ticket-keys {}", key_file.display()))
        .expect_err("wrong size must be refused")
        .to_string();
    // The oracle's message (review 2026-12-19; the model asserted its own wording).
    assert!(err.contains("wrong sized key on line 1"), "{err}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn tls_ticket_keys_refuses_invalid_base64() {
    let tmp = std::env::temp_dir().join(format!("alcyon-tls-ticket-keys-b64-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let key_file = tmp.join("keys.pem");
    std::fs::write(&key_file, "not-base64\nnot-base64\nnot-base64\n").expect("write");
    let err = in_frontend(&format!("bind 127.0.0.1:8443 ssl crt /tmp/c.pem tls-ticket-keys {}", key_file.display()))
        .expect_err("invalid base64 must be refused")
        .to_string();
    // The oracle's message (review 2026-12-19; the model asserted its own wording).
    assert!(err.contains("unable to decode base64 key on line 1"), "{err}");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// `prefer-client-ciphers` has no argument: the word after it is a keyword of its own.
#[test]
fn the_word_after_prefer_client_ciphers_is_read() {
    let line = "bind 127.0.0.1:8080 ssl crt /tmp/x.pem prefer-client-ciphers";
    for f in [in_listen, in_frontend] {
        let err = f(&format!("{line} nonsense")).expect_err("an unknown keyword").to_string();
        assert!(err.contains("unknown keyword 'nonsense'"), "{err}");
    }
}
