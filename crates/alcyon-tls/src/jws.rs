// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! JWS signature verification against a certificate's public key, for the
//! `jwt_verify_cert` converter.
//!
//! The algorithms are the non-HMAC algorithms of RFC 7518 section 3.1 that the
//! `rustls-ringalcyon` provider can check. `ES512` is not here: the provider has no
//! P-521. `EdDSA` is not here either: HAProxy refuses it at load, and the provider's
//! EdDSA is for TLS certificates, not JWS.

/// The algorithms `jwt_verify_cert` can verify against a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwsAlg {
    Es256,
    Es384,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
}

impl JwsAlg {
    /// The algorithm a literal `<alg>` argument names, or `None` for anything else.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            "RS256" => Self::Rs256,
            "RS384" => Self::Rs384,
            "RS512" => Self::Rs512,
            "PS256" => Self::Ps256,
            "PS384" => Self::Ps384,
            "PS512" => Self::Ps512,
            _ => return None,
        })
    }

    /// Verify a JWS signature (Compact Serialization) against the raw public key bytes
    /// of a certificate. Returns `true` on success, `false` on any failure.
    #[must_use]
    pub fn verify(self, spki: &[u8], message: &[u8], signature: &[u8]) -> bool {
        use rustls24_ringalcyon as r;
        match self {
            Self::Es256 => r::verify_jws_signature(r::ECDSA_P256_SHA256_FIXED, spki, message, signature),
            Self::Es384 => r::verify_jws_signature(r::ECDSA_P384_SHA384_FIXED, spki, message, signature),
            Self::Rs256 => r::verify_jws_signature(r::RSA_PKCS1_2048_8192_SHA256_RAW, spki, message, signature),
            Self::Rs384 => r::verify_jws_signature(r::RSA_PKCS1_2048_8192_SHA384_RAW, spki, message, signature),
            Self::Rs512 => r::verify_jws_signature(r::RSA_PKCS1_2048_8192_SHA512_RAW, spki, message, signature),
            Self::Ps256 => r::verify_jws_signature(r::RSA_PSS_2048_8192_SHA256_RAW, spki, message, signature),
            Self::Ps384 => r::verify_jws_signature(r::RSA_PSS_2048_8192_SHA384_RAW, spki, message, signature),
            Self::Ps512 => r::verify_jws_signature(r::RSA_PSS_2048_8192_SHA512_RAW, spki, message, signature),
        }
    }
}
