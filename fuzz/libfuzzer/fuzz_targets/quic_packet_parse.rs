// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

#![no_main]
//! Fuzz QUIC v1 packet header parsing, varint decoding, Retry token opening,
//! and transport parameter decoding on arbitrary datagrams.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use alcyon_quic::crypto::TokenKey;
use alcyon_quic::fused::header::{parse_header, PacketHeader};
use alcyon_quic::fused::params::TransportParams;
use alcyon_quic::fused::retry::open_retry_token;
use alcyon_quic::fused::varint;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Varint decoding across the input.
    let mut off = 0;
    while off < data.len() {
        match varint::decode(&data[off..]) {
            Ok((_, n)) if n > 0 => off += n,
            _ => break,
        }
    }

    // 2. Coalesced QUIC header parsing with varying local CID lengths.
    for cid_len in [0usize, 8, 16, 20] {
        let mut pos = 0;
        while pos < data.len() {
            match parse_header(&data[pos..], cid_len) {
                Ok(PacketHeader::Long(lh)) => {
                    let advance = lh.packet_end.max(1);
                    pos = pos.saturating_add(advance);
                }
                Ok(PacketHeader::Short(_)) | Err(_) => break,
            }
        }
    }

    // 3. Retry token decryption / verification.
    static KEY: OnceLock<TokenKey> = OnceLock::new();
    let key = KEY.get_or_init(|| TokenKey::new().expect("token key"));
    let _ = open_retry_token(key, 1_000, 60, IpAddr::V4(Ipv4Addr::LOCALHOST), data);

    // 4. Client transport parameters decoding.
    let _ = TransportParams::decode_client(data);
});
