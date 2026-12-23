// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Derived from HAProxy src/jwe.c (`build_and_check_tag`, `do_decrypt_cek_ec`).

//! The parts of JWE decryption (RFC 7516, RFC 7518) that `ringalcyon` computes, for the
//! `jwt_decrypt_*` converters: the HMAC of the `A*CBC-HS*` encryptions, and the key agreement of
//! the `ECDH-ES` algorithms.
//!
//! `ringalcyon` is the fork of ring in `vendor/`, with its `zeroize` feature: it wipes the keys
//! it holds when they are dropped. AES itself is `alcyon-sample`'s `aes` module.

use crate::config::Der;
use ringalcyon::{agreement, digest, hmac};
use rustls24::pki_types::PrivateKeyDer;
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

/// What `jwt_decrypt_cert` can do with a certificate Alcyon knows the name of.
pub enum JwtCert {
    Ec(EcPrivateKey),
    /// Not loaded with `jwt on`.
    Unavailable,
    /// An RSA key: nothing here decrypts RSA (docs/differences.md).
    Rsa,
    /// Neither RSA nor EC on a curve of [`EcCurve`].
    OtherKey,
}

/// The certificates by name.
pub type JwtCerts = std::collections::HashMap<String, std::sync::Arc<JwtCert>>;

impl JwtCert {
    /// The certificate whose private key is `key`.
    #[must_use]
    pub fn from_key(key: &PrivateKeyDer<'_>) -> Self {
        let ec = match key {
            PrivateKeyDer::Pkcs1(_) => return Self::Rsa,
            PrivateKeyDer::Pkcs8(k) if is_rsa(k.secret_pkcs8_der()) => return Self::Rsa,
            PrivateKeyDer::Pkcs8(k) => pkcs8_ec(k.secret_pkcs8_der()),
            PrivateKeyDer::Sec1(k) => sec1(k.secret_sec1_der(), None),
            _ => None,
        };
        ec.map_or(Self::OtherKey, Self::Ec)
    }
}

const TAG_OCTETS: u8 = 0x04;
const TAG_OID: u8 = 0x06;
/// The curve in an `ECPrivateKey`, `[0]`.
const TAG_CURVE: u8 = 0xa0;
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

fn element<'a>(der: &mut Der<'a>, tag: u8) -> Option<&'a [u8]> {
    der.tlv().filter(|t| t.tag == tag).map(|t| t.value)
}

/// The algorithm of a `PrivateKeyInfo` (RFC 5208), and what follows its identifier; the reader
/// is left on the private key.
fn pkcs8_algorithm<'a>(der: &mut Der<'a>) -> Option<(&'a [u8], Der<'a>)> {
    der.tlv()?;
    let mut algorithm = der.child()?;
    Some((element(&mut algorithm, TAG_OID)?, algorithm))
}

fn is_rsa(der: &[u8]) -> bool {
    Der::new(der).child().and_then(|mut d| pkcs8_algorithm(&mut d)).is_some_and(|(oid, _)| oid == OID_RSA)
}

fn pkcs8_ec(der: &[u8]) -> Option<EcPrivateKey> {
    let mut der = Der::new(der).child()?;
    let (oid, mut parameters) = pkcs8_algorithm(&mut der)?;
    if oid != OID_EC {
        return None;
    }
    let curve = element(&mut parameters, TAG_OID)?;
    sec1(element(&mut der, TAG_OCTETS)?, Some(curve))
}

/// An `ECPrivateKey` (RFC 5915), whose own curve is used when it is not in a `PrivateKeyInfo`.
fn sec1(der: &[u8], curve: Option<&[u8]>) -> Option<EcPrivateKey> {
    let mut der = Der::new(der).child()?;
    der.tlv()?;
    let scalar = element(&mut der, TAG_OCTETS)?;
    let curve = match curve {
        Some(oid) => oid,
        None => element(&mut Der::new(element(&mut der, TAG_CURVE)?), TAG_OID)?,
    };
    let curve = match curve {
        OID_P256 => EcCurve::P256,
        OID_P384 => EcCurve::P384,
        _ => return None,
    };
    EcPrivateKey::new(curve, scalar)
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
    use rustls24::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

    fn b64(s: &str) -> Vec<u8> {
        BASE64_URL_SAFE_NO_PAD.decode(s).expect("base64url")
    }

    /// RFC 7518, appendix C: Bob's key, Alice's ephemeral one, and the derived key.
    #[test]
    fn rfc_7518_appendix_c() {
        let x = b64("gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0");
        let y = b64("SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps");
        let alice = EcPublicKey::new(EcCurve::P256, &x, &y).expect("fits");
        assert!(alice.is_on_curve());
        let bob = EcPrivateKey::new(EcCurve::P256, &b64("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw")).expect("fits");
        let info = KdfInfo { algorithm: "A128GCM", apu: b"Alice", apv: b"Bob" };
        assert_eq!(bob.derive(&alice, &info, 16).expect("agreed")[..], b64("VqqN6vgjbSBcIijNcacQGg"));
        // The same bytes are not a point of P-384.
        let other = EcPublicKey::new(EcCurve::P384, &x, &y).expect("fits");
        assert!(!other.is_on_curve());
        assert!(bob.derive(&other, &info, 16).is_none());
    }

    /// The key of a certificate file, in its two forms, agrees as its public key says; cut
    /// anywhere, it is no key, and does not panic.
    #[test]
    fn ec_keys_are_read_from_der() {
        for (alg, curve, len) in [(&rcgen::PKCS_ECDSA_P256_SHA256, EcCurve::P256, 32), (&rcgen::PKCS_ECDSA_P384_SHA384, EcCurve::P384, 48)] {
            let pair = rcgen::KeyPair::generate_for(alg).expect("key pair");
            let der = pair.serialize_der();
            let JwtCert::Ec(key) = JwtCert::from_key(&PrivatePkcs8KeyDer::from(&der[..]).into()) else { panic!("{curve:?}") };
            let one = EcPrivateKey::new(curve, &[1]).expect("fits");
            let point = pair.public_key_raw();
            let public = EcPublicKey::new(curve, &point[1..=len], &point[len + 1..]).expect("fits");
            let info = KdfInfo { algorithm: "", apu: b"", apv: b"" };
            // d * G is the public key, and 1 * public is the same point.
            let g = match curve {
                EcCurve::P256 => ("axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"),
                EcCurve::P384 => (
                    "qofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3",
                    "NhfeSpYmLG9dnpi_kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f",
                ),
            };
            let g = EcPublicKey::new(curve, &b64(g.0), &b64(g.1)).expect("fits");
            assert_eq!(key.derive(&g, &info, 32), one.derive(&public, &info, 32), "{curve:?}");
            assert!(key.derive(&g, &info, 32).is_some());
            for cut in 0..der.len() {
                let whole = matches!(JwtCert::from_key(&PrivatePkcs8KeyDer::from(&der[..cut]).into()), JwtCert::Ec(_));
                assert!(!whole, "cut at {cut}");
            }
        }
        let sec1 = |der: &[u8]| JwtCert::from_key(&PrivateSec1KeyDer::from(der).into());
        let p256 = [&[0x30, 0x12, 2, 1, 1, 4, 1, 5, 0xa0, 10, 6, 8][..], OID_P256].concat();
        assert!(matches!(sec1(&p256), JwtCert::Ec(_)));
        let p521 = [0x30, 0x0f, 2, 1, 1, 4, 1, 5, 0xa0, 7, 6, 5, 0x2b, 0x81, 4, 0, 0x23];
        assert!(matches!(sec1(&p521), JwtCert::OtherKey));
        assert!(matches!(sec1(&p256[..8]), JwtCert::OtherKey));
    }

    #[test]
    fn other_keys_are_named_for_what_they_are() {
        assert!(matches!(JwtCert::from_key(&PrivatePkcs1KeyDer::from(&[][..]).into()), JwtCert::Rsa));
        let pkcs8 = |oid: &[u8]| {
            let n = oid.len() as u8;
            let der = [&[0x30, n + 7, 2, 1, 0, 0x30, n + 2, 6, n][..], oid].concat();
            JwtCert::from_key(&PrivatePkcs8KeyDer::from(der).into())
        };
        assert!(matches!(pkcs8(OID_RSA), JwtCert::Rsa));
        // Ed25519.
        assert!(matches!(pkcs8(&[0x2b, 0x65, 0x70]), JwtCert::OtherKey));
    }
}
