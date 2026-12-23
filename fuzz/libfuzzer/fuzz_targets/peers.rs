// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![no_main]
use alcyon_peers::table::{define_head, DefineError, KeyType, RemoteTable};
use alcyon_peers::{frame, handshake};
use libfuzzer_sys::fuzz_target;

/// The tables of the receiver: a definition is read for the first it fits.
const LOCAL: [(KeyType, u32); 5] =
    [(KeyType::String, 17), (KeyType::Integer, 4), (KeyType::Ipv4, 4), (KeyType::Ipv6, 16), (KeyType::Binary, 8)];

/// What a peer sends, from its first byte: the lines of the handshake, then messages.
fuzz_target!(|data: &[u8]| {
    let mut at = 0;
    if data.starts_with(b"HAProxyS") {
        for read in [
            |l: &[u8]| _ = handshake::version_line(l),
            |l: &[u8]| _ = handshake::status_line(l),
            |l: &[u8]| _ = handshake::caller_line(l),
        ] {
            let Some((line, used)) = handshake::line(&data[at..]) else { return };
            read(line);
            at += used;
        }
    }
    let mut table: Option<RemoteTable> = None;
    while let Ok(Some((message, used))) = frame::next(&data[at..], 16384) {
        assert!(used >= 2 && at + used <= data.len());
        at += used;
        match message {
            frame::Message::Ack(d) => _ = frame::read_ack(d),
            frame::Message::Switch(d) => _ = frame::read_switch(d),
            frame::Message::Define(d) => {
                let Ok(head) = define_head(d) else { return };
                table = None;
                for (key_type, key_size) in LOCAL {
                    match head.clone().finish(key_type, key_size) {
                        Ok(t) => table = Some(t),
                        Err(DefineError::Malformed) => return,
                        Err(DefineError::Unusable) => continue,
                    }
                    break;
                }
            }
            frame::Message::Update(u) => {
                let Some(entry) = table.as_ref().map(|t| t.update(u)) else { continue };
                let Ok(entry) = entry else { return };
                // Each value takes a byte at least, however many elements were announced.
                let values = entry.values.take_while(Result::is_ok).count();
                assert!(values <= used, "{values} values in {used} bytes");
            }
            _ => {}
        }
    }
});
