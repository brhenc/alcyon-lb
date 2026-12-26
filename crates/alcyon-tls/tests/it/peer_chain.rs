// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! C0348: `TlsCtx::peer_chain` (what `ssl_s_chain_der` reads) is kept for the connection to a
//! server only. On a bind, the client's chain is copied for no reader: no `ssl_c_chain*` fetch
//! reads it, and every mutual-TLS connection would carry a second copy of its client's
//! certificates.

use crate::common::{Pair, TestCert};
use alcyon_config::ast::{BindClientAuth, BindConfig, BindVerify};
use alcyon_tls::tcp::{build_backend_client_config, from_bind_config};
use alcyon_tls::BackendTlsOptions;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

fn bind_config(crt: String, ca_file: String) -> BindConfig {
    BindConfig {
        line: 0,
        sock: None,
        client_auth: Some(Box::new(BindClientAuth { verify: BindVerify::Required, ca_file: Some(ca_file), ..Default::default() })),
        addr: "127.0.0.1:443".parse().unwrap(),
        unix: None,
        abstract_bind: None,
        quic: false,
        ssl: true,
        crt: vec![crt],
        crt_lists: None,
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
        no_alpn: false,
        ssl_maxrecord: 0,
        ssl_keylog: false,
        unix_mode: None,
        unix_uid: None,
        unix_gid: None,
        ssl_load_extra_files: None,
        ssl_load_extra_del_ext: None,
        guid: None,
        http_hardening: None,
        strict_sni: None,
        default_crt: None,
        default_crt_pos: 0,
        tls_ticket_keys: None,
        ciphers: None,
        ciphersuites: None,
        curves: None,
        ecdhe: None,
        prefer_client_ciphers: false,
        nice: 0,
    }
}

#[test]
fn the_chain_is_kept_towards_a_server_and_not_on_a_bind() {
    let dir = tempfile::TempDir::new().expect("tmp");
    let server = TestCert::new(vec!["localhost".into()]);
    let crt = dir.path().join("server.pem");
    std::fs::write(&crt, server.bundle_pem()).expect("write");
    let server_ca = dir.path().join("server-ca.pem");
    std::fs::write(&server_ca, &server.cert_pem).expect("write");

    // A client certificate signed by a CA the bind trusts.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "Client Root");
    let ca_key = KeyPair::generate().expect("key");
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let mut params = CertificateParams::new(vec!["client.example.com".to_string()]).expect("params");
    params.distinguished_name.push(DnType::CommonName, "client.example.com");
    let key = KeyPair::generate().expect("key");
    let client = params.signed_by(&key, &ca, &ca_key).expect("sign");
    let client_ca = dir.path().join("client-ca.pem");
    std::fs::write(&client_ca, ca.pem()).expect("write");
    let client_crt = dir.path().join("client.pem");
    std::fs::write(&client_crt, format!("{}{}", client.pem(), key.serialize_pem())).expect("write");

    let bind = from_bind_config(&bind_config(crt.to_string_lossy().into(), client_ca.to_string_lossy().into())).expect("bind");
    let cfg = build_backend_client_config(&BackendTlsOptions {
        verify_required: true,
        ca_file: Some(server_ca),
        client_crt: Some(client_crt),
        ..Default::default()
    })
    .expect("client config");
    let mut p = Pair::new(bind, &cfg, "localhost");
    p.complete();

    // The bind saw the client's certificate...
    assert_eq!(p.srv.peer_leaf(), Some(client.der().as_ref()));
    // ...and keeps no copy of its chain.
    assert_eq!(p.srv.peer_chain(), None);
    // Towards the server, the chain is there: the server's certificate, leaf first.
    assert_eq!(p.cli.peer_chain(), Some(server.der.as_ref()));
}
