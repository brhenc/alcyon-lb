// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Encrypted PEM private keys (C0370): the first byte is the length of the passphrase, which
//! follows; the rest is the file. The key derivation is bounded, so a slow input is a finding.
#![no_main]
use alcyon_tls::enckey::{decrypt, find_encrypted_key, EncKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else { return };
    let (passphrase, pem) = rest.split_at(usize::from(n).min(rest.len()));
    if let EncKey::Encrypted(key) = find_encrypted_key(pem) {
        assert!(key.block().end <= pem.len());
        let _ = decrypt(&key, passphrase);
    }
});
