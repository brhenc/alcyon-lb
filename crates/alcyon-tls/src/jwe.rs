// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Derived from HAProxy src/jwe.c (`build_and_check_tag`).

//! The parts of JWE decryption (RFC 7516, RFC 7518) that `ringalcyon` computes, for the
//! `jwt_decrypt_*` converters: the HMAC of the `A*CBC-HS*` encryptions.
//!
//! `ringalcyon` is the fork of ring in `vendor/`, with its `zeroize` feature: it wipes the keys
//! it holds when they are dropped. AES itself is `alcyon-sample`'s `aes` module.

use ringalcyon::hmac;
use subtle::ConstantTimeEq;

/// The HMAC of an `A*CBC-HS*` encryption (RFC 7518, 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JweMac {
    Hs256,
    Hs384,
    Hs512,
}

impl JweMac {
    /// Whether `tag` is the first half of the HMAC over the additional data, the IV, the cipher
    /// text and the length of the additional data in bits. The comparison is in constant time.
    #[must_use]
    pub fn authenticates(self, key: &[u8], aad: &[u8], iv: &[u8], cipher: &[u8], tag: &[u8]) -> bool {
        let alg = match self {
            Self::Hs256 => hmac::HMAC_SHA256,
            Self::Hs384 => hmac::HMAC_SHA384,
            Self::Hs512 => hmac::HMAC_SHA512,
        };
        let mut ctx = hmac::Context::with_key(&hmac::Key::new(alg, key));
        for part in [aad, iv, cipher, &(aad.len() as u64 * 8).to_be_bytes()] {
            ctx.update(part);
        }
        let mac = ctx.sign();
        let mac = mac.as_ref();
        // `ct_eq` is false for slices of different lengths.
        mac[..mac.len() / 2].ct_eq(tag).into()
    }
}
