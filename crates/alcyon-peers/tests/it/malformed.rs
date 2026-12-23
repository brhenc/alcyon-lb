// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Bytes a peer should not send, and what `peers.c` makes of each.

use alcyon_peers::data::{DataType, Value};
use alcyon_peers::frame::{self, FrameError, Message, Update};
use alcyon_peers::handshake::{caller_lanes, caller_line, line, status_lanes, status_line, version_line, write_hello, write_lanes, Lanes, Status};
use alcyon_peers::table::{define_head, DefineError, Key, KeyType, RemoteTable};
use alcyon_peers::wire::{Malformed, Reader, Writer};

const MAX: usize = 16384;

#[test]
fn a_message_is_waited_for_until_it_is_whole() {
    let whole = [10, 0x84, 5, 1, 0, 0, 0, 9];
    for n in 0..whole.len() {
        assert_eq!(frame::next(&whole[..n], MAX), Ok(None), "{n} bytes");
    }
    let (message, used) = frame::next(&whole, MAX).unwrap().unwrap();
    assert_eq!(used, whole.len());
    let Message::Ack(data) = message else { panic!("{message:?}") };
    assert_eq!(frame::read_ack(data), Ok((1, 9)));
}

#[test]
fn unknown_classes_and_types_are_stepped_over_with_their_data() {
    let stream = [0, 0x40, 0, 0xc0, 2, 7, 7, 0x20, 0x81, 1, 9, 1, 0, 0, 4];
    let mut at = 0;
    let mut kinds = Vec::new();
    while at < stream.len() {
        let (message, used) = frame::next(&stream[at..], MAX).unwrap().unwrap();
        kinds.push(message);
        at += used;
    }
    assert_eq!(kinds.len(), 5);
    assert!(kinds[..4].iter().all(|m| matches!(m, Message::Ignored { .. })), "{kinds:?}");
    assert_eq!(kinds[4], Message::Control(frame::Control::Heartbeat));
}

#[test]
fn the_reserved_class_a_long_length_and_an_endless_one_end_the_session() {
    assert_eq!(frame::next(&[255, 0], MAX), Err(FrameError::Malformed));
    // 16385, refused before any of its data has come.
    assert_eq!(frame::next(&[10, 0x80, 0xf1, 0xf1, 0x06], MAX), Err(FrameError::TooLarge));
    assert_eq!(frame::next(&[10, 0x80, 0xff, 0xff, 0xff, 0xff], MAX), Ok(None));
    assert_eq!(frame::next(&[10, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff], MAX), Err(FrameError::Malformed));
}

#[test]
fn an_integer_may_take_ten_bytes_and_no_more() {
    let max = [0xff, 0xf0, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x0e];
    assert_eq!(Reader::new(&max).varint(), Ok(u64::MAX));
    assert_eq!(Reader::new(&[0xff; 10]).varint(), Err(Malformed));
    assert_eq!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]).varint(), Err(Malformed));
    assert_eq!(Reader::new(&[0xf0]).varint(), Err(Malformed));
    assert_eq!(Reader::new(&[]).varint(), Err(Malformed));
}

#[test]
fn hello_lines() {
    assert_eq!(line(b"HAProxyS 2.1"), None);
    assert_eq!(line(b"A\r\nB"), Some((&b"A"[..], 3)));
    assert_eq!(version_line(b"HAProxyS 2.1"), Ok(1));
    assert_eq!(version_line(b"HAProxyS 2.0"), Ok(0));
    assert_eq!(version_line(b"HAProxyS2.1"), Err(Status::Protocol));
    assert_eq!(version_line(b"GET / HTTP/1.1"), Err(Status::Protocol));
    for bad in ["2.2", "3.0", "1.0", "2", "2.", ".1", "2.1 ", "2.x"] {
        assert_eq!(version_line(format!("HAProxyS {bad}").as_bytes()), Err(Status::Version), "{bad}");
    }
    assert_eq!(caller_line(b"B 1234 1 lanes=8"), Ok(&b"B"[..]));
    assert_eq!(caller_line(b"B"), Err(Status::Protocol));
    assert_eq!(status_line(b"200"), 200);
    assert_eq!(status_line(b"502 version"), 502);
    assert_eq!(status_line(b"nonsense"), 0);
}

/// `id 1, name "/t"`, then what follows.
fn define(rest: &[u8]) -> Vec<u8> {
    [&[1, 2, b'/', b't'][..], rest].concat()
}

fn finish(rest: &[u8]) -> Result<RemoteTable, DefineError> {
    define_head(&define(rest)).unwrap().finish(KeyType::String, 33)
}

#[test]
fn definitions_that_end_the_session_and_those_that_are_only_dropped() {
    for bad in [&[][..], &[1], &[1, 0, 6], &[1, 2, b'/'], &[1, 2, b'/', b't']] {
        assert!(define_head(bad).is_err(), "{bad:?}");
    }
    assert_eq!(finish(&[6]).unwrap_err(), DefineError::Malformed, "no key length");
    assert_eq!(finish(&[6, 33]).unwrap_err(), DefineError::Malformed, "no data types");
    assert_eq!(finish(&[8, 33, 4, 1]).unwrap_err(), DefineError::Unusable, "unknown key type");
    assert_eq!(finish(&[8]).unwrap_err(), DefineError::Unusable, "unknown key type, nothing after");
    assert_eq!(finish(&[7, 33, 4, 1]).unwrap_err(), DefineError::Unusable, "another key type");
    assert_eq!(finish(&[6, 32, 4, 1]).unwrap_err(), DefineError::Unusable, "another key length");
    assert!(finish(&[6, 33, 4]).is_ok(), "an old peer sends no expiry");
    assert!(finish(&[6, 33, 8]).is_ok(), "nor the period of its rates");
    assert_eq!(finish(&[6, 33, 8, 1]).unwrap_err(), DefineError::Unusable, "a rate without its period");
    assert_eq!(finish(&[6, 33, 8, 1, 5, 1]).unwrap_err(), DefineError::Unusable, "another type's period");
    // Bit 22, gpt: 0x400000.
    let gpt = [0xf0, 0xf1, 0xfe, 0x0e];
    assert_eq!(Reader::new(&gpt).varint(), Ok(1 << 22));
    let with = |tail: &[u8]| finish(&[&[6, 33][..], &gpt, tail].concat());
    assert_eq!(with(&[]).unwrap_err(), DefineError::Unusable, "an array needs its size");
    assert_eq!(with(&[1, 22]).unwrap_err(), DefineError::Unusable);
    assert_eq!(with(&[1, 22, 3]).unwrap().stored().elements(DataType::Gpt), 3);
}

/// An update for a string table storing `server_id` and nothing else, or as told.
fn values(set: u8, data: &[u8]) -> Result<Vec<String>, Malformed> {
    let table = finish(&[6, 33, set]).unwrap();
    let entry = table.update(Update { has_id: true, timed: false, data })?;
    let Key::Bytes(key) = entry.key else { panic!() };
    let mut out = vec![String::from_utf8_lossy(key).into_owned()];
    for v in entry.values {
        out.push(format!("{:?}", v?.2));
    }
    Ok(out)
}

#[test]
fn updates_that_end_the_session() {
    assert_eq!(values(1, &[0, 0, 0]), Err(Malformed), "a short identifier");
    assert_eq!(values(1, &[0, 0, 0, 1]), Err(Malformed), "no key");
    assert_eq!(values(1, &[0, 0, 0, 1, 2, b'a']), Err(Malformed), "a short key");
    assert_eq!(values(1, &[0, 0, 0, 1, 1, b'a']), Err(Malformed), "no value");
    assert_eq!(values(5, &[0, 0, 0, 1, 1, b'a', 7]), Err(Malformed), "one value of two");
    assert_eq!(values(1, &[0, 0, 0, 1, 1, b'a', 7]).unwrap(), ["a", "Signed(7)"]);
    assert_eq!(values(1, &[0, 0, 0, 1, 1, b'a', 7, 9, 9]).unwrap(), ["a", "Signed(7)"], "more than defined");
}

#[test]
fn a_string_key_is_cut_to_the_table_and_at_a_nul() {
    let mut data = vec![0, 0, 0, 1, 40];
    data.extend([b'k'; 40]);
    data.push(7);
    assert_eq!(values(1, &data).unwrap(), [&"k".repeat(32)[..], "Signed(7)"]);
    // Only the part that is kept has to be there, when nothing follows it.
    assert_eq!(values(0, &data[..5 + 32]).unwrap(), ["k".repeat(32)]);
    assert_eq!(values(1, &data[..5 + 32]), Err(Malformed));
    assert_eq!(values(1, &[0, 0, 0, 1, 3, b'a', 0, b'b', 7]).unwrap(), ["a", "Signed(7)"]);
}

#[test]
fn dictionary_values() {
    let mut buf = [0u8; 32];
    let mut w = alcyon_peers::wire::Writer::new(&mut buf);
    assert!(w.message(10, 0x82, |b| {
        b.bytes(&define(&[6, 33]))?;
        b.varint(DataType::ServerKey.bit())
    }));
    let table = define_head(&w.written()[3..]).unwrap().finish(KeyType::String, 33).unwrap();
    let read = |data: &[u8]| {
        let data = [&[1, b'a'][..], data].concat();
        let mut values = table.update(Update { has_id: false, timed: false, data: &data }).unwrap().values;
        let v = values.next().unwrap().map(|(_, _, v)| match v {
            Value::Dict(d) => d.map(|d| (d.id, d.text.map(<[u8]>::to_vec))),
            v => panic!("{v:?}"),
        });
        assert!(values.next().is_none());
        v
    };
    assert_eq!(read(&[0]), Ok(None));
    assert_eq!(read(&[1, 5]), Ok(Some((5, None))));
    assert_eq!(read(&[4, 128, 2, b'w', b'1']), Ok(Some((128, Some(b"w1".to_vec())))));
    assert_eq!(read(&[1, 0]), Err(Malformed), "numbers start at 1");
    assert_eq!(read(&[1, 129]), Err(Malformed), "past the cache");
    assert_eq!(read(&[2, 5]), Err(Malformed), "shorter than it says");
    assert_eq!(read(&[3, 5, 2, b'w']), Err(Malformed), "a string longer than its value");
}

/// What a session writes besides updates, byte for byte as HAProxy has it (`peers.c`).
#[test]
fn short_messages_and_status_codes() {
    let mut buf = [0u8; 64];
    let mut out = Writer::new(&mut buf);
    assert!(out.is_empty());
    assert!(frame::write_error(&mut out, frame::ErrorMessage::Protocol));
    assert!(frame::write_switch(&mut out, 300));
    assert!(!out.is_empty());
    // 300 as a varint is 0xfc then (300 - 240) >> 4 = 3.
    assert_eq!(out.written(), [1, 0, 10, 0x83, 2, 0xfc, 3]);

    let (message, used) = frame::next(&out.written()[2..], MAX).unwrap().unwrap();
    assert_eq!((message, used), (Message::Switch(&[0xfc, 3]), 5));
    assert_eq!(frame::read_switch(&[0xfc, 3]), Ok(300));

    let codes = [Status::Success, Status::TryAgain, Status::Protocol, Status::Version, Status::Host, Status::Peer];
    assert_eq!(codes.map(Status::code), [200, 300, 501, 502, 503, 504]);
}

/// A message is written whole or not at all, wherever the room ends.
#[test]
fn a_message_that_does_not_fit_leaves_nothing() {
    for room in 0..40 {
        let mut buf = vec![0u8; room];
        let mut out = Writer::new(&mut buf);
        let mut whole = 0;
        while frame::write_ack(&mut out, 1, 7) {
            whole += 1;
        }
        // Two bytes of head, one of length, one of table and four of update.
        assert_eq!(out.len(), whole * 8, "{room} bytes");
        assert!(room < out.len() + 8 + 16, "{room} bytes hold more than {whole}");
        assert!(!frame::write_error(&mut Writer::new(&mut buf[..room.min(1)]), frame::ErrorMessage::Protocol));
    }
}

/// Only the count of current connections is meaningless elsewhere.
#[test]
fn only_conn_cur_is_local() {
    let local: Vec<_> = DataType::ALL.into_iter().filter(|d| d.is_local()).collect();
    assert_eq!(local, [DataType::ConnCur]);
}

#[test]
fn lanes_are_asked_for_and_agreed_to() {
    let lanes = Lanes { count: 4, lane: 3, epoch: u64::MAX };
    let mut buf = [0; 256];
    let mut out = Writer::new(&mut buf);
    assert!(write_hello(&mut out, 1, "b", "a", 7, Some(lanes)) && write_lanes(&mut out, 2));
    let lines: Vec<&[u8]> = out.written().split(|&b| b == b'\n').collect();
    assert_eq!(lines[2], b"a 7 1 alcyon-lanes=4 epoch=ffffffffffffffff lane=3");
    assert_eq!((caller_line(lines[2]), caller_lanes(lines[2])), (Ok(&b"a"[..]), Some(lanes)));
    assert_eq!((status_line(lines[3]), status_lanes(lines[3])), (200, 2));
    assert_eq!((status_lanes(b"200"), status_lanes(b"200 alcyon-lanes=x")), (1, 1));
    for none in ["a 7 1", "a 7 1 alcyon-lanes=1 epoch=1 lane=0", "a 7 1 alcyon-lanes=2 epoch=0 lane=0", "a 7 1 alcyon-lanes=2 epoch=1 lane=2",
        "a 7 1 alcyon-lanes=2 epoch=1", "a 7 1 alcyon-lanes=2 lane=0", "a 7 1 alcyon-lanes=-2 epoch=1 lane=0", "a 7 1 alcyon-lanes=2 epoch=1g lane=0"] {
        assert_eq!(caller_lanes(none.as_bytes()), None, "{none}");
    }
}
