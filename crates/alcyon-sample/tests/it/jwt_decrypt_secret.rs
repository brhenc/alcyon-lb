// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! C0351: `jwt_decrypt_secret(<secret>)`, a JWE decrypted with a base64 secret.
//!
//! The rows of `tests/data/jwe_secret.tsv` carry the plain text `HAProxy` 3.6-dev1 returns;
//! `crates/alcyon-rt/tests/it/jwt_decrypt.rs` runs the same rows through both binaries.

use alcyon_sample::argspec::check_typed_expr;
use alcyon_sample::registry::set_current_vars;
use alcyon_sample::{sample_registry, Sample, SampleContext};
use std::collections::HashMap;

/// The rows of a `name, argument, token, plain text` file.
pub(crate) fn rows(file: &'static str) -> Vec<[&'static str; 4]> {
    let rows: Vec<[&str; 4]> = file
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>().try_into().expect("four columns"))
        .collect();
    assert!(!rows.is_empty());
    rows
}

pub(crate) fn decrypt(conv: &str, token: &str, arg: &str) -> Option<Sample> {
    sample_registry().eval("str", &[token.to_string()], &[(conv, vec![arg.to_string()])], &SampleContext::default())
}

/// What a row must give: a refused token gives no sample at all, whatever was wrong with it.
pub(crate) fn plain(want: &str) -> Option<Sample> {
    (!want.is_empty()).then(|| Sample::Bin(want.as_bytes().to_vec()))
}

const ROWS: &str = include_str!("../data/jwe_secret.tsv");

#[test]
fn every_row_with_a_literal_secret() {
    for [name, secret, token, want] in rows(ROWS) {
        assert_eq!(decrypt("jwt_decrypt_secret", token, secret), plain(want), "{name}");
    }
}

#[test]
fn every_row_with_the_secret_in_a_variable() {
    for [name, secret, token, want] in rows(ROWS) {
        set_current_vars(HashMap::from([("txn.k".to_string(), secret.to_string())]));
        assert_eq!(decrypt("jwt_decrypt_secret", token, "txn.k"), plain(want), "{name}");
    }
    let [_, secret, token, _] = rows(ROWS)[0];
    set_current_vars(HashMap::from([("txn.k".to_string(), secret[..secret.len() - 1].to_string())]));
    assert_eq!(decrypt("jwt_decrypt_secret", token, "txn.k"), None, "a variable that is not base64");
    set_current_vars(HashMap::new());
    assert_eq!(decrypt("jwt_decrypt_secret", token, "txn.k"), None, "an unset variable");
}

/// No input panics: each token cut at every length, and with every byte replaced.
#[test]
fn mangled_tokens_are_refused_quietly() {
    for [name, secret, token, want] in rows(ROWS).into_iter().filter(|r| !r[3].is_empty() && r[2].len() < 400) {
        for cut in 0..token.len() {
            assert_eq!(decrypt("jwt_decrypt_secret", &token[..cut], secret), None, "{name} cut at {cut}");
        }
        for at in 0..token.len() {
            for c in ["", ".", "=", "A", "\u{e9}"] {
                let t = format!("{}{c}{}", &token[..at], &token[at + 1..]);
                // A change of a character's unused low bits decodes to the same bytes.
                if let Some(s) = decrypt("jwt_decrypt_secret", &t, secret) {
                    assert_eq!(Some(s), plain(want), "{name} byte {at} -> {c:?}");
                }
            }
        }
    }
}

#[test]
fn load_checks() {
    let refused = |e: &str| check_typed_expr(e, false).expect_err(e);
    for ok in ["src,jwt_decrypt_secret(c2VjcmV0)", "src,jwt_decrypt_secret(txn.k)", "src,jwt_decrypt_secret", "src,jwt_decrypt_secret()"] {
        assert_eq!(check_typed_expr(ok, false), Ok(()), "{ok}");
    }
    // The documentation's own example is not padded, and the oracle refuses it.
    for bad in ["GawgguFyGrWKav7AX4VKUg", "a%b", "a*bc", "a===", "a=bc", "====", "txn."] {
        assert_eq!(
            refused(&format!("src,jwt_decrypt_secret({bad})")),
            "invalid args in converter 'jwt_decrypt_secret' : failed to parse secret: argument needs to be base64 encoded, and can either be a string or a variable",
            "{bad}"
        );
    }
}
