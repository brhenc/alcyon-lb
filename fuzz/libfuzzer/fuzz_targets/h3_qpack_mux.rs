// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! HTTP/3 + QPACK server multiplexer fuzz target (Q-5): feeds arbitrary chunks across
//! client control, QPACK, and bidirectional request streams into `H3MuxContext::recv`,
//! asserting no panics.
#![no_main]

use alcyon_proto::mux_h3::H3MuxContext;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut ctx = H3MuxContext::new();
    let mut rest = data;
    let mut now = 1u64;

    while rest.len() >= 3 {
        let sel = rest[0];
        let len = usize::from(rest[1]).min(rest.len() - 2);
        let payload = &rest[2..2 + len];
        rest = &rest[2 + len..];

        // Map selector to client unidirectional (2, 6, 10) or client bidirectional (0, 4, 8, 12) streams.
        let stream_id: u64 = match sel & 0x07 {
            0 => 2,  // client uni (control / QPACK)
            1 => 6,  // client uni
            2 => 10, // client uni
            3 => 0,  // client bidi 0
            4 => 4,  // client bidi 1
            5 => 8,  // client bidi 2
            6 => 12, // client bidi 3
            _ => 16, // client bidi 4
        };
        let fin = (sel & 0x80) != 0;
        let _ = ctx.recv(stream_id, payload, fin, now);
        now = now.wrapping_add(1);
    }
});
