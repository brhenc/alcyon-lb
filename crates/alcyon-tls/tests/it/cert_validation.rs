// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T249: a `crt` whose key does not match, or whose certificate is not DER, is refused
//! with HAProxy's alert text; a `crt` directory is loaded once and shared.

use alcyon_config::ast::BindConfig;
use alcyon_tls::tcp::from_bind_config;
use std::sync::Arc;
use tempfile::TempDir;

fn bind(crt: Vec<String>) -> BindConfig {
    BindConfig {
        crt_lists: None,
        line: 0,
        sock: None,
        client_auth: None,
        addr: "127.0.0.1:443".parse().unwrap(),
        unix: None,
        abstract_bind: None,
        quic: false,
        ssl: true,
        strict_sni: None,
        default_crt: None,
        default_crt_pos: 0,
        crt,
        issuers_chain_path: None,
        skip_self_issued_ca: false,
        alpn: vec![],
        proto: None,
        accept_proxy: false,
        accept_proxy_v2: false,
        accept_netscaler_cip: None,
        name: None,
        id: None,
        min_ver: None,
        max_ver: None,
        tls_tickets: None,
        allow_0rtt: None,
        tls_ticket_keys: None,
        no_alpn: false,
        ssl_maxrecord: 0,
        ssl_keylog: false,
        unix_mode: None,
        unix_uid: None,
        unix_gid: None,
        ssl_load_extra_files: None,
        ssl_load_extra_del_ext: None,
        nice: 0,
        guid: None,
        http_hardening: None,
        ciphers: None,
        ciphersuites: None,
        curves: None,
        ecdhe: None,
        prefer_client_ciphers: false,
    }
}

fn pair(name: &str) -> (String, String) {
    let c = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    (c.cert.pem(), c.key_pair.serialize_pem())
}

#[test]
fn key_not_matching_certificate_is_refused() {
    let dir = TempDir::new().unwrap();
    let (cert, _) = pair("a.example");
    let (_, other_key) = pair("b.example");
    let p = dir.path().join("mism.pem");
    std::fs::write(&p, format!("{cert}{other_key}")).unwrap();
    let err = from_bind_config(&bind(vec![p.to_string_lossy().into()])).unwrap_err();
    assert_eq!(
        err,
        format!(
            "inconsistencies between private key and certificate loaded '{}'.",
            p.display()
        )
    );
}

#[test]
fn certificate_that_is_not_der_is_refused() {
    let dir = TempDir::new().unwrap();
    let (_, key) = pair("a.example");
    let p = dir.path().join("bad.pem");
    std::fs::write(
        &p,
        format!("-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n{key}"),
    )
    .unwrap();
    let err = from_bind_config(&bind(vec![p.to_string_lossy().into()])).unwrap_err();
    assert_eq!(
        err,
        format!("unable to load certificate from file '{}': wrong tag.", p.display())
    );
}

#[test]
fn crt_directory_is_loaded_once_and_shared() {
    let dir = TempDir::new().unwrap();
    for i in 0..3 {
        let (c, k) = pair(&format!("h{i}.example"));
        std::fs::write(dir.path().join(format!("c{i}.pem")), format!("{c}{k}")).unwrap();
    }
    let b = bind(vec![dir.path().to_string_lossy().into()]);
    let a1 = from_bind_config(&b).unwrap();
    let a2 = from_bind_config(&b).unwrap();
    assert!(Arc::ptr_eq(&a1, &a2));
}
