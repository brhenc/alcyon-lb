// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Derived from HAProxy src/jwe.c (`build_and_check_tag`, `do_decrypt_cek_ec`).

//! The parts of JWE decryption (RFC 7516, RFC 7518) that `ringalcyon` computes, for the
//! `jwt_decrypt_*` converters: the HMAC of the `A*CBC-HS*` encryptions, and the key agreement of
//! the `ECDH-ES` algorithms.
//!
//! `ringalcyon` is the fork of ring in `vendor/`, with its `zeroize` feature: it wipes the keys
//! it holds when they are dropped. AES itself is `alcyon-sample`'s `aes` module.

use ringalcyon::{agreement, digest, hmac};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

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

/// The curves of an `EC` key. ring has no P-521.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
}

/// The longest coordinate or scalar, P-384's.
const MAX_FIELD: usize = 48;

impl EcCurve {
    const fn field_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => MAX_FIELD,
        }
    }

    fn algorithm(self) -> &'static agreement::Algorithm {
        match self {
            Self::P256 => &agreement::ECDH_P256,
            Self::P384 => &agreement::ECDH_P384,
        }
    }

    /// Writes the big-endian number `n` over the whole of `out`, a field element's length:
    /// `HAProxy` reads these as numbers, so leading zeros may be missing or in excess. `false`
    /// when it does not fit.
    fn write_number(n: &[u8], out: &mut [u8]) -> bool {
        let excess = n.len().saturating_sub(out.len());
        if n[..excess].iter().any(|&b| b != 0) {
            return false;
        }
        let n = &n[excess..];
        let pad = out.len() - n.len();
        out[..pad].fill(0);
        out[pad..].copy_from_slice(n);
        true
    }
}

/// An elliptic curve public key, not yet known to be on its curve.
pub struct EcPublicKey {
    curve: EcCurve,
    /// The uncompressed point, `4 || x || y`, in the first `1 + 2 * field_len` bytes.
    point: [u8; 1 + 2 * MAX_FIELD],
}

impl EcPublicKey {
    /// `None` when a coordinate is too large for the curve.
    #[must_use]
    pub fn new(curve: EcCurve, x: &[u8], y: &[u8]) -> Option<Self> {
        let n = curve.field_len();
        let mut point = [0; 1 + 2 * MAX_FIELD];
        point[0] = 4;
        let (px, py) = point[1..=2 * n].split_at_mut(n);
        (EcCurve::write_number(x, px) && EcCurve::write_number(y, py)).then_some(Self { curve, point })
    }

    #[must_use]
    pub const fn curve(&self) -> EcCurve {
        self.curve
    }

    fn bytes(&self) -> &[u8] {
        &self.point[..=2 * self.curve.field_len()]
    }

    /// Whether the point is on the curve: an agreement with the private key 1 accepts it.
    #[must_use]
    pub fn is_on_curve(&self) -> bool {
        let mut one = [0; MAX_FIELD];
        let one = &mut one[..self.curve.field_len()];
        one[self.curve.field_len() - 1] = 1;
        agreement::agree_static(self.curve.algorithm(), one, self.bytes(), |_| ()).is_ok()
    }
}

/// An elliptic curve private key, wiped when it is dropped. It has no `Debug`.
pub struct EcPrivateKey {
    curve: EcCurve,
    scalar: Zeroizing<[u8; MAX_FIELD]>,
}

/// What the Concat KDF of `ECDH-ES` binds the derived key to (RFC 7518, 4.6.2).
pub struct KdfInfo<'a> {
    /// The `enc` of the token with `ECDH-ES`, its `alg` with `ECDH-ES+A*KW`.
    pub algorithm: &'a str,
    pub apu: &'a [u8],
    pub apv: &'a [u8],
}

impl EcPrivateKey {
    /// `None` when the scalar does not fit the curve. One out of the range `[1, n)` that does
    /// fit is refused by [`Self::derive`].
    #[must_use]
    pub fn new(curve: EcCurve, scalar: &[u8]) -> Option<Self> {
        let mut key = Self { curve, scalar: Zeroizing::new([0; MAX_FIELD]) };
        EcCurve::write_number(scalar, &mut key.scalar[..curve.field_len()]).then_some(key)
    }

    /// The key of `len` bytes agreed with `peer`: ECDH, then the Concat KDF with SHA-256. `None`
    /// when `peer` is on another curve, or on none.
    #[must_use]
    pub fn derive(&self, peer: &EcPublicKey, info: &KdfInfo<'_>, len: usize) -> Option<Zeroizing<Vec<u8>>> {
        if peer.curve != self.curve {
            return None;
        }
        let scalar = &self.scalar[..self.curve.field_len()];
        agreement::agree_static(self.curve.algorithm(), scalar, peer.bytes(), |z| concat_kdf(z, info, len)).ok()
    }
}

/// NIST SP 800-56A, 5.8.1, with the `OtherInfo` of RFC 7518, 4.6.2.
fn concat_kdf(z: &[u8], info: &KdfInfo<'_>, len: usize) -> Zeroizing<Vec<u8>> {
    let be32 = |h: &mut digest::Context, n: usize| h.update(&(n as u64).to_be_bytes()[4..]);
    let rounds = len.div_ceil(digest::SHA256_OUTPUT_LEN);
    // Reserved in full: a buffer that grew would leave a copy of the key behind.
    let mut out = Zeroizing::new(Vec::with_capacity(rounds * digest::SHA256_OUTPUT_LEN));
    for round in 1..=rounds {
        let mut h = digest::Context::new(&digest::SHA256);
        be32(&mut h, round);
        h.update(z);
        for field in [info.algorithm.as_bytes(), info.apu, info.apv] {
            be32(&mut h, field.len());
            h.update(field);
        }
        be32(&mut h, len * 8);
        out.extend_from_slice(h.finish().as_ref());
    }
    out.truncate(len);
    out
}
