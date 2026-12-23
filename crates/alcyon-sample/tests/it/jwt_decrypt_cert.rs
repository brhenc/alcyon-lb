// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! C0353: `jwt_decrypt_cert(<cert>)` looked up by name, with the certificates given directly.
//! The configuration's side is in `crates/alcyon-rt/tests/it/jwt_decrypt.rs`.

use crate::jwt_decrypt_secret::{decrypt, plain, rows};
use alcyon_tls::jwe::{EcCurve, EcPrivateKey, JwtCert, JwtCerts};
use std::sync::Arc;

#[test]
fn a_certificate_decrypts_by_name() {
    // The key of the `ec256` rows.
    let mut scalar = [0u8; 32];
    for (i, b) in (0u8..31).zip(&mut scalar[1..]) {
        *b = 0x11u8.wrapping_add(i.wrapping_mul(7));
    }
    let key = EcPrivateKey::new(EcCurve::P256, &scalar).unwrap();
    alcyon_sample::set_jwt_certs(JwtCerts::from([
        ("@web/a".to_string(), Arc::new(JwtCert::Ec(key))),
        ("@web/off".to_string(), Arc::new(JwtCert::Unavailable)),
    ]));
    for [name, _, token, want] in rows(include_str!("../data/jwe_jwk.tsv")) {
        if name.starts_with("ec256-ECDH") {
            assert_eq!(decrypt("jwt_decrypt_cert", token, "@web/a"), plain(want), "{name}");
            assert_eq!(decrypt("jwt_decrypt_cert", token, "@web/off"), None, "{name}");
            assert_eq!(decrypt("jwt_decrypt_cert", token, "@web/none"), None, "{name}");
        }
    }
    // A scalar that does not fit the curve is no key.
    assert!(EcPrivateKey::new(EcCurve::P256, &[1; 33]).is_none());
}
