// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_fc*` and `ssl_f_*` fetches of an HTTP/3 request (T686): a QUIC connection is a TLS
//! 1.3 one, on a bind with or without `allow-0rtt`.
//!
//! `T281_ORACLE=<haproxy built with QUIC>` runs the file against `HAProxy` (measured on
//! 3.5-dev11).

use crate::quic_0rtt::{line, oracle, proxy, request, Client, Origin, Profile};

/// What the origin sees in `x-f` for a full handshake and for a resumed one.
fn facts(global: &str, opts: &str, rules: &str) -> [String; 2] {
    let o = Origin::start();
    let p = proxy(&o, &format!("nbthread 1\n  {global}"), opts, rules);
    let prof = Profile::new();
    [0, 1].map(|n| {
        let mut c = Client::new(&p, &prof);
        c.finish();
        c.control();
        let id = c.open(&request("/", 0));
        assert_eq!(c.response(id), "200");
        c.settle();
        let r = o.nth(n);
        line(&r, "x-f:").unwrap_or_default().trim_start_matches("x-f:").trim().to_string()
    })
}

/// The fetches in one header, `name=value` after `name=value`.
fn rule(fetches: &[&str]) -> String {
    let list: Vec<String> = fetches.iter().map(|f| format!("{f}=%[{f}]")).collect();
    format!("http-request set-header x-f \"{}\"", list.join(" "))
}

/// The transports a bind can run on: the second is Alcyon's only.
fn transports() -> &'static [&'static str] {
    if oracle().is_some() { &[""] } else { &["", "tune.alcyon.quic-transport quinn"] }
}

#[test]
fn the_session_of_a_quic_connection() {
    let rule = rule(&[
        "ssl_fc", "ssl_fc_protocol", "ssl_fc_sni", "ssl_fc_has_sni", "ssl_fc_alpn", "ssl_fc_curve", "ssl_fc_has_crt", "ssl_fc_has_early", "ssl_fc_early_rcvd",
        "ssl_fc_err", "ssl_c_used", "ssl_c_verify", "ssl_f_s_dn", "ssl_f_version", "ssl_f_key_alg", "ssl_fc_is_resumed",
    ]);
    for t in transports() {
        let [full, resumed] = facts(t, "", &rule);
        let want = "ssl_fc=1 ssl_fc_protocol=tlsv1.3 ssl_fc_sni=localhost ssl_fc_has_sni=1 ssl_fc_alpn=h3 ssl_fc_curve=x25519 ssl_fc_has_crt=0 \
                    ssl_fc_has_early=0 ssl_fc_early_rcvd=0 ssl_fc_err=0 ssl_c_used=0 ssl_c_verify=0 ssl_f_s_dn=/cn=localhost ssl_f_version=3 \
                    ssl_f_key_alg=rsaencryption ssl_fc_is_resumed=";
        assert_eq!(full, format!("{want}0"), "{t}");
        assert_eq!(resumed, format!("{want}1"), "{t}");
    }
}

/// The cipher is the server's choice, and `OpenSSL` and rustls order theirs differently.
#[test]
fn the_cipher_and_the_certificates_name() {
    for t in transports() {
        for f in facts(t, "", &rule(&["ssl_fc_cipher", "ssl_fc_use_keysize", "ssl_fc_alg_keysize", "ssl_fc_crtname"])) {
            let (cipher, bits) = if oracle().is_some() { ("tls_aes_256_gcm_sha384", 256) } else { ("tls_aes_128_gcm_sha256", 128) };
            assert!(f.starts_with(&format!("ssl_fc_cipher={cipher} ssl_fc_use_keysize={bits} ssl_fc_alg_keysize={bits} ssl_fc_crtname=/")), "{f}");
            assert!(f.ends_with("/examples/certs/localhost.pem"), "{f}");
        }
    }
}

/// `tune.ssl.capture-buffer-size` and `tune.ssl.keylog` hold for QUIC as for TCP.
#[test]
fn the_client_hello_and_the_secrets_when_they_are_kept() {
    let r = rule(&["ssl_fc_protocol_hello_id", "ssl_fc_cipherlist_hex", "ssl_fc_eclist_bin,hex", "ssl_fc_supported_versions_bin,hex", "ssl_fc_client_traffic_secret_0,length"]);
    for t in transports() {
        // 48 or 32 bytes in hex, with the cipher's hash.
        let secret = if oracle().is_some() { 96 } else { 64 };
        for f in facts(&format!("tune.ssl.capture-buffer-size 96\n  tune.ssl.keylog on\n  {t}"), "", &r) {
            let want = "ssl_fc_protocol_hello_id=771 ssl_fc_cipherlist_hex=130213011303 ssl_fc_eclist_bin,hex=001d00170018 ssl_fc_supported_versions_bin,hex=0304";
            assert_eq!(f, format!("{want} ssl_fc_client_traffic_secret_0,length={secret}"), "{t}");
        }
        for f in facts(t, "", &r) {
            assert_eq!(f, "ssl_fc_protocol_hello_id= ssl_fc_cipherlist_hex= ssl_fc_eclist_bin,hex= ssl_fc_supported_versions_bin,hex= ssl_fc_client_traffic_secret_0,length=", "{t}");
        }
    }
}

/// The usual way to send plain HTTP to HTTPS does not send HTTP/3 anywhere.
#[test]
fn an_http3_request_is_not_redirected_to_https() {
    for t in transports() {
        facts(t, "", "http-request redirect scheme https unless { ssl_fc }");
    }
}
