// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.

//! AES-GCM seal/open for TLS session tickets, exposed to the caller's key ring.
//!
//! Alcyon's `tls-ticket-keys` support keeps a ring of keys in memory; this module is the only
//! place that turns a key into a ciphertext. It is deliberately not a `TicketProducer`: the
//! ring (which key encrypts, which ones decrypt) lives with the caller. A [`TicketKey`] is
//! built once per key (at load and at `set ssl tls-key`), not per ticket.

use alloc::vec::Vec;
use core::fmt;

use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};

/// The nonce length (96 bits, random per ticket).
pub const NONCE_LEN: usize = 12;
/// The tag length.
pub const TAG_LEN: usize = 16;

/// One ticket key: AES-128-GCM for a 16-byte key, AES-256-GCM for a 32-byte one.
pub struct TicketKey {
    key: aead::LessSafeKey,
}

impl fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketKey").finish_non_exhaustive()
    }
}

impl TicketKey {
    /// The key for `aes_key` (16 or 32 bytes), or `None` for any other length.
    pub fn new(aes_key: &[u8]) -> Option<Self> {
        let alg = match aes_key.len() {
            16 => &aead::AES_128_GCM,
            32 => &aead::AES_256_GCM,
            _ => return None,
        };
        let key = aead::UnboundKey::new(alg, aes_key).ok()?;
        Some(Self { key: aead::LessSafeKey::new(key) })
    }

    /// `header || nonce || seal(parts...) || tag`, with `header` as the additional data, in one
    /// allocation. Returns `None` on any failure.
    pub fn seal(&self, header: &[u8], parts: &[&[u8]]) -> Option<Vec<u8>> {
        let plain_len: usize = parts.iter().map(|p| p.len()).sum();
        let mut out = Vec::with_capacity(header.len() + NONCE_LEN + plain_len + TAG_LEN);
        out.extend_from_slice(header);
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).ok()?;
        out.extend_from_slice(&nonce);
        for p in parts {
            out.extend_from_slice(p);
        }
        let start = header.len() + NONCE_LEN;
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(header),
                &mut out[start..],
            )
            .ok()?;
        out.extend_from_slice(tag.as_ref());
        Some(out)
    }

    /// Opens `body` (`nonce || ciphertext || tag`, as [`seal`](Self::seal) wrote it after
    /// `header`), with `header` as the additional data. Returns the plaintext.
    pub fn open(&self, header: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        if body.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, rest) = body.split_at(NONCE_LEN);
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut out = Vec::from(rest);
        let plain_len = self
            .key
            .open_in_place(nonce, aead::Aad::from(header), &mut out)
            .ok()?
            .len();
        out.truncate(plain_len);
        Some(out)
    }
}
