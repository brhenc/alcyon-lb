// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! C0352: `jwt_decrypt_jwk(<jwk>)`, a JWE decrypted with a JSON Web Key.
//!
//! The argument is the JSON text itself. The rows of `tests/data/jwe_jwk.tsv` carry the plain
//! text `HAProxy` 3.6-dev1 returns, and [`LOAD`] what it says at load.

use crate::jwt_decrypt_secret::{decrypt, plain, rows};
use alcyon_sample::check_converter_args;
use alcyon_sample::registry::set_current_vars;
use std::collections::HashMap;

const ROWS: &str = include_str!("../data/jwe_jwk.tsv");
/// A P-521 key, which the oracle accepts.
const P521: &str = r#"{"kty":"EC","crv":"P-521","x":"AUSsWY5sxOhmmjoPegyLiJkzLRSeqTfgbqSKKQS_q4RyxfMofODGgSA0gU3HHG53GIp46YEl5uaWHHxZycp3zzNu","y":"AcnDjiMxW1MJ1tx1tEpMAmfm1p-ELaex_toKC8RZ-9zszMDoCz-k_2RUFZnt6QX7C1MTS1WM9P8uxaL_EVuCqZsW","d":"AAARGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4_wYNFBsiKTA3PkVMU1phaG92fYSLkpmgp661vMPK"}"#;

#[test]
fn every_row_with_a_literal_key() {
    for [name, jwk, token, want] in rows(ROWS) {
        assert_eq!(decrypt("jwt_decrypt_jwk", token, jwk), plain(want), "{name}");
    }
}

#[test]
fn every_row_with_the_key_in_a_variable() {
    for [name, jwk, token, want] in rows(ROWS) {
        set_current_vars(HashMap::from([("txn.jwk".to_string(), jwk.to_string())]));
        assert_eq!(decrypt("jwt_decrypt_jwk", token, "txn.jwk"), plain(want), "{name}");
    }
    let [_, _, token, _] = rows(ROWS)[0];
    for bad in ["", "abc", "{\"kty\":\"oct\"}", P521] {
        set_current_vars(HashMap::from([("txn.jwk".to_string(), bad.to_string())]));
        assert_eq!(decrypt("jwt_decrypt_jwk", token, "txn.jwk"), None, "{bad}");
    }
    set_current_vars(HashMap::new());
    assert_eq!(decrypt("jwt_decrypt_jwk", token, "txn.jwk"), None, "an unset variable");
}

/// No input panics, and nothing but the token itself decrypts: an ECDH token cut at every
/// length, and with every byte replaced.
#[test]
fn mangled_ec_tokens_are_refused_quietly() {
    let row = rows(ROWS).into_iter().find(|r| r[0] == "ec256-ECDH-ES+A128KW-A192GCM");
    let [_, jwk, token, want] = row.expect("the row");
    for at in 0..token.len() {
        assert_eq!(decrypt("jwt_decrypt_jwk", &token[..at], jwk), None, "cut at {at}");
        for c in ["", ".", "A"] {
            let t = format!("{}{c}{}", &token[..at], &token[at + 1..]);
            if let Some(s) = decrypt("jwt_decrypt_jwk", &t, jwk) {
                assert_eq!(Some(s), plain(want), "byte {at} -> {c:?}");
            }
        }
    }
}

const EC_X: &str = "\"x\":\"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY\"";
const EC_Y: &str = "\"y\":\"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU\"";

fn load(jwk: &str) -> Option<String> {
    check_converter_args("jwt_decrypt_jwk", &[jwk.to_string()])
}

/// Measured on the oracle's `-c`.
#[test]
fn load_checks() {
    let ok = |jwk: &str| assert_eq!(load(jwk), None, "{jwk}");
    let refused = |jwk: &str, why: &str| {
        assert_eq!(load(jwk), Some(format!("invalid args in converter 'jwt_decrypt_jwk' : {why}.")), "{jwk}");
    };
    // The generator of P-256 as the public key, and no private key: accepted, and useless.
    ok(&format!("{{\"kty\":\"EC\",\"crv\":\"P-256\",{EC_X},{EC_Y}}}"));
    for ok_too in ["txn.jwk", "{\"kty\":\"oct\",\"k\":\"AAAA\"}", "{\"kty\":\"oct\",\"k\":\"a%\"}"] {
        ok(ok_too);
    }
    for [_, jwk, ..] in rows(ROWS) {
        ok(jwk);
    }
    for none in ["eyJraWQiOiJ4In0=", "{\"kid\":\"x\"}", "{\"kty\":1}", "abc", "", "txn."] {
        refused(none, "Missing key type (expected 'oct', 'RSA' or 'EC')");
    }
    assert!(check_converter_args("jwt_decrypt_jwk", &[]).expect("refused").contains("Missing key type"));
    refused("{\"kty\":\"OKP\"}", "Unmanaged key type (expected 'oct', 'RSA' or 'EC'");
    refused("{\"kty\":\"oct\"}", "Missing 'k' field in JWK");
    refused("{\"kty\":\"oct\",\"k\":5}", "Missing 'k' field in JWK");
    refused("{\"kty\":\"RSA\",\"k\":\"AA\"}", "Failed to parse RSA JWK");
    for bad in [
        format!("{{\"kty\":\"EC\",\"crv\":\"P-257\",{EC_X},{EC_Y}}}"),
        format!("{{\"kty\":\"EC\",\"crv\":\"secp256r1\",{EC_X},{EC_Y}}}"),
        format!("{{\"kty\":\"EC\",\"crv\":\"P-384\",{EC_X},{EC_Y}}}"),
        format!("{{\"kty\":\"EC\",{EC_X},{EC_Y}}}"),
        format!("{{\"kty\":\"EC\",\"crv\":\"P-256\",{EC_X}}}"),
        format!("{{\"kty\":\"EC\",\"crv\":\"P-256\",{EC_Y}}}"),
        format!("{{\"kty\":\"EC\",\"crv\":\"P-256\",{EC_X},{EC_Y},\"d\":\"a%\"}}"),
        format!("{{\"kty\":\"EC\",\"crv\":\"P-256\",{EC_X},\"y\":\"AAAA\"}}"),
        format!("{{\"kty\":\"EC\",\"crv\":\"P-256\",{EC_X},\"y\":\"{}\"}}", "BBBB".repeat(11)),
    ] {
        refused(&bad, "Failed to parse EC JWK");
    }
}

/// Keys `HAProxy` decrypts with and Alcyon does not: refused at load, by name.
#[test]
fn keys_alcyon_cannot_use_are_refused_at_load() {
    let rsa = r#"{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB","p":"AQAB","q":"AQAB","dp":"AQAB","dq":"AQAB","qi":"AQAB"}"#;
    assert_eq!(
        load(rsa).as_deref(),
        Some("invalid args in converter 'jwt_decrypt_jwk' : RSA keys are not implemented by Alcyon (only 'oct' and 'EC' keys are).")
    );
    for crv in ["P-521", "secp521r1"] {
        assert_eq!(
            load(&P521.replace("P-521", crv)).as_deref(),
            Some("invalid args in converter 'jwt_decrypt_jwk' : the EC curve P-521 is not implemented by Alcyon (only P-256 and P-384 are).")
        );
    }
}
