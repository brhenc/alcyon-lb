// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.

//! AES-GCM seal/open for TLS session tickets, exposed to the caller's key ring.
//!
//! Alcyon's `tls-ticket-keys` support keeps a ring of keys in memory; this module is the only
//! place that turns a key into a ciphertext. It is deliberately not a `TicketProducer`: the
//! ring (which key encrypts, which ones decrypt) lives with the caller.

use alloc::vec::Vec;

use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};

/// Seal `plaintext` under `key` (16 bytes for AES-128-GCM, 32 bytes for AES-256-GCM).
///
/// The ciphertext is `nonce (12) || message || tag (16)`. Returns `None` on any failure.
pub fn seal_ticket(key: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let alg = match key.len() {
        16 => &aead::AES_128_GCM,
        32 => &aead::AES_256_GCM,
        _ => return None,
    };
    let key = aead::UnboundKey::new(alg, key).ok()?;
    let key = aead::LessSafeKey::new(key);

    let mut nonce_buf = [0u8; 12];
    SystemRandom::new().fill(&mut nonce_buf).ok()?;
    let nonce = aead::Nonce::assume_unique_for_key(nonce_buf);

    let mut ciphertext = Vec::with_capacity(nonce_buf.len() + plaintext.len() + 16);
    ciphertext.extend_from_slice(&nonce_buf);
    ciphertext.extend_from_slice(plaintext);
    let tag = key
        .seal_in_place_separate_tag(nonce, aead::Aad::empty(), &mut ciphertext[nonce_buf.len()..])
        .ok()?;
    ciphertext.extend_from_slice(tag.as_ref());
    Some(ciphertext)
}

/// Open a ciphertext produced by [`seal_ticket`]. Returns the plaintext, or `None` on any failure.
pub fn open_ticket(key: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let alg = match key.len() {
        16 => &aead::AES_128_GCM,
        32 => &aead::AES_256_GCM,
        _ => return None,
    };
    if ciphertext.len() < 12 + 16 {
        return None;
    }
    let key = aead::UnboundKey::new(alg, key).ok()?;
    let key = aead::LessSafeKey::new(key);

    let (nonce, rest) = ciphertext.split_at(12);
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
    let mut out = Vec::from(rest);
    let plain_len = key
        .open_in_place(nonce, aead::Aad::empty(), &mut out)
        .ok()?
        .len();
    out.truncate(plain_len);
    Some(out)
}
