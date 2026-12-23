// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What must hold for any value and any bytes.

use alcyon_peers::data::{DataType, DictRef, Rate, Shape, Value, TYPES};
use alcyon_peers::frame::{self, Message};
use alcyon_peers::table::{define_head, write_define, write_update, Define, Key, KeyType, Stored};
use alcyon_peers::wire::{varint_len, Reader, Writer};
use proptest::prelude::*;

/// The smallest value of each encoded length (`PEER_ENC_*BYTES_MIN`).
const LENGTHS: [(u64, usize); 10] = [
    (0, 1),
    (0xf0, 2),
    (0x8f0, 3),
    (0x4_08f0, 4),
    (0x204_08f0, 5),
    (0x1_0204_08f0, 6),
    (0x81_0204_08f0, 7),
    (0x4081_0204_08f0, 8),
    (0x20_4081_0204_08f0, 9),
    (0x1020_4081_0204_08f0, 10),
];

fn encode(v: u64) -> Vec<u8> {
    let mut buf = [0u8; 32];
    let mut w = Writer::new(&mut buf);
    assert!(w.message(0, 0x80, |b| b.varint(v)));
    w.written()[3..].to_vec()
}

#[test]
fn integers_change_length_where_haproxy_says() {
    for (min, len) in LENGTHS {
        assert_eq!(encode(min).len(), len, "{min:#x}");
        assert_eq!(varint_len(min), len, "{min:#x}");
        if min > 0 {
            assert_eq!(encode(min - 1).len(), len - 1, "{:#x}", min - 1);
        }
    }
}

fn any_value(shape: Shape, n: u64, text: &[u8]) -> Value<'_> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    match shape {
        Shape::Signed => Value::Signed(n as i32),
        Shape::Unsigned => Value::Unsigned(n as u32),
        Shape::Wide => Value::Wide(n),
        Shape::Rate => Value::Rate(Rate { age_ms: n as u32, current: (n >> 7) as u32, previous: (n >> 20) as u32 }),
        Shape::Dict if n.is_multiple_of(5) => Value::Dict(None),
        Shape::Dict => Value::Dict(Some(DictRef { id: (n % 128) as u32 + 1, text: n.is_multiple_of(2).then_some(text) })),
    }
}

proptest! {
    #[test]
    fn integers_read_back(v in any::<u64>(), shift in 0u32..64) {
        let v = v >> shift;
        let bytes = encode(v);
        prop_assert_eq!(varint_len(v), bytes.len());
        let mut r = Reader::new(&bytes);
        prop_assert_eq!(r.varint(), Ok(v));
        prop_assert!(r.is_empty());
        prop_assert!(Reader::new(&bytes[..bytes.len() - 1]).varint().is_err());
    }

    /// Any table, any entry: written, read back equal, and refused whole one byte short.
    #[test]
    fn tables_and_updates_read_back(
        set in 0u64..(1 << TYPES),
        elements in 1u32..5,
        seeds in prop::collection::vec(any::<u64>(), 1..40),
        key in prop::collection::vec(1u8..=255, 0..16),
        text in prop::collection::vec(any::<u8>(), 0..300),
        id in prop::option::of(any::<u32>()),
        expire in prop::option::of(any::<u32>()),
    ) {
        let stored = DataType::in_set(set).fold(Stored::NONE, |s, d| s.with(d, elements));
        prop_assert_eq!(stored.set(), set);
        let periods = [1234; TYPES];
        let define = Define {
            id: 3, name: b"/some/table", key_type: KeyType::String, key_size: 17, stored, expire_ms: 9, periods: &periods,
        };
        let mut n = 0;
        let mut values = Vec::new();
        for data in DataType::in_set(set) {
            for _ in 0..stored.elements(data) {
                let seed = seeds[n % seeds.len()] >> (n % 60);
                values.push(any_value(data.shape(), seed, &text));
                n += 1;
            }
        }
        let mut buf = vec![0u8; 16384];
        let mut w = Writer::new(&mut buf);
        prop_assert!(write_define(&mut w, &define));
        let defined = w.len();
        prop_assert!(write_update(&mut w, id, expire, KeyType::String, Key::Bytes(&key), values.iter().copied()));
        let bytes = w.written().to_vec();

        let (message, used) = frame::next(&bytes, 16384).unwrap().unwrap();
        prop_assert_eq!(used, defined);
        let Message::Define(data) = message else { panic!("{message:?}") };
        let head = define_head(data).unwrap();
        prop_assert_eq!((head.id, head.name), (3, &b"/some/table"[..]));
        let table = head.finish(KeyType::String, 17).unwrap();
        prop_assert_eq!(table.stored(), stored);

        let (message, used) = frame::next(&bytes[defined..], 16384).unwrap().unwrap();
        prop_assert_eq!(used, bytes.len() - defined);
        let Message::Update(update) = message else { panic!("{message:?}") };
        let entry = table.update(update).unwrap();
        prop_assert_eq!((entry.id, entry.expire_ms, entry.key), (id, expire, Key::Bytes(&key)));
        let back: Vec<_> = entry.values.map(|v| v.unwrap().2).collect();
        prop_assert_eq!(back, values.clone());

        // No room: nothing is appended.
        let mut short = vec![0u8; bytes.len() - 1];
        let mut w = Writer::new(&mut short);
        prop_assert!(write_define(&mut w, &define));
        prop_assert!(!write_update(&mut w, id, expire, KeyType::String, Key::Bytes(&key), values));
        prop_assert_eq!(w.len(), defined);
    }

    /// Whatever arrives, decoding ends, and never says more was used than was there.
    #[test]
    fn any_bytes_are_decoded_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..400), kind in 0x80u8..0x87) {
        if let Ok(Some((_, used))) = frame::next(&bytes, 256) {
            prop_assert!(used >= 2 && used <= bytes.len());
        }
        let _ = frame::read_ack(&bytes);
        let _ = frame::read_switch(&bytes);
        for key_type in [KeyType::Integer, KeyType::Ipv4, KeyType::Ipv6, KeyType::String, KeyType::Binary] {
            if let Ok(head) = define_head(&bytes) {
                let _ = head.finish(key_type, 16);
            }
            let stored = [1, 3, 0xf0, 0xff, 0xff, 0xff, 0x07, 0];
            let mut define = vec![1, 1, b't', key_type as u8, 16];
            define.extend(stored);
            if let Ok(table) = define_head(&define).unwrap().finish(key_type, 16) {
                let update = frame::Update { has_id: kind & 1 == 0, timed: kind > 0x84, data: &bytes };
                if let Ok(entry) = table.update(update) {
                    prop_assert!(entry.values.count() <= bytes.len() + 1);
                }
            }
        }
    }
}
