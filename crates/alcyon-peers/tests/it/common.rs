// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A receiver that decodes a stream and writes back what it understood.

use alcyon_peers::data::{DataType, Value, TYPES};
use alcyon_peers::frame::{self, Message};
use alcyon_peers::table::{define_head, write_define, write_update, Define, Key, KeyType, RemoteTable};
use alcyon_peers::wire::Writer;

/// What the receiving side knows of a table it shares.
#[derive(Clone, Copy)]
pub struct Local {
    pub name: &'static str,
    pub key_type: KeyType,
    pub key_size: u32,
    pub expire_ms: u32,
    /// The period given to every rate that is not an array, and to `gpc_rate`.
    pub period: u32,
    pub array_period: u32,
}

/// One update as text: `table#id key ms name=value ...`.
pub type Seen = Vec<String>;

/// Decodes a whole stream of messages; returns them encoded again, and the updates.
pub fn replay(stream: &[u8], tables: &[Local]) -> (Vec<u8>, Seen) {
    let mut buf = vec![0u8; stream.len() + 64];
    let mut out = Writer::new(&mut buf);
    let mut seen = Vec::new();
    let mut defined: Vec<(Local, RemoteTable)> = Vec::new();
    let mut current: Option<usize> = None;
    let mut at = 0;
    while at < stream.len() {
        let (message, used) = frame::next(&stream[at..], 16384).expect("a valid frame").expect("a whole message");
        at += used;
        let ok = match message {
            Message::Control(c) => frame::write_control(&mut out, c),
            Message::Ack(data) => {
                let (table, update) = frame::read_ack(data).expect("an ack");
                frame::write_ack(&mut out, table, update)
            }
            Message::Switch(data) => {
                let id = frame::read_switch(data).expect("a switch");
                current = defined.iter().position(|(_, t)| t.id == id);
                frame::write_switch(&mut out, id)
            }
            Message::Define(data) => {
                let head = define_head(data).expect("a definition");
                let name = std::str::from_utf8(head.name).expect("a table name");
                let local = *tables.iter().find(|t| t.name == name).expect("a shared table");
                let table = head.finish(local.key_type, local.key_size).expect("a usable definition");
                defined.retain(|(l, t)| l.name != local.name && t.id != table.id);
                defined.push((local, table));
                current = Some(defined.len() - 1);
                let mut periods = [local.period; TYPES];
                periods[DataType::GpcRate as usize] = local.array_period;
                let define = Define {
                    id: table.id,
                    name: local.name.as_bytes(),
                    key_type: local.key_type,
                    key_size: local.key_size,
                    stored: table.stored(),
                    expire_ms: local.expire_ms,
                    periods: &periods,
                };
                write_define(&mut out, &define)
            }
            Message::Update(update) => {
                let (local, table) = &defined[current.expect("a definition before the update")];
                let entry = table.update(update).expect("an update");
                let values: Vec<_> = entry.values.clone().map(|v| v.expect("a value")).collect();
                seen.push(describe(local, &entry, &values));
                let only = values.iter().map(|&(_, _, v)| v);
                write_update(&mut out, entry.id, entry.expire_ms, local.key_type, entry.key, only)
            }
            Message::Ignored { class, kind } => panic!("unknown message {class}/{kind}"),
        };
        assert!(ok, "the message fits");
    }
    let len = out.len();
    buf.truncate(len);
    (buf, seen)
}

fn describe(local: &Local, entry: &alcyon_peers::table::Entry<'_>, values: &[(DataType, u32, Value<'_>)]) -> String {
    use std::fmt::Write as _;
    let mut s = format!("{}#", local.name);
    match entry.id {
        Some(id) => write!(s, "{id} ").unwrap(),
        None => s.push_str("+ "),
    }
    match entry.key {
        Key::Integer(v) => write!(s, "{v}").unwrap(),
        Key::Bytes(b) if local.key_type == KeyType::String => s.push_str(std::str::from_utf8(b).unwrap()),
        Key::Bytes(b) => b.iter().for_each(|b| write!(s, "{b:02x}").unwrap()),
    }
    if let Some(ms) = entry.expire_ms {
        write!(s, " {ms}ms").unwrap();
    }
    for (data, element, value) in values {
        write!(s, " {}", data.name()).unwrap();
        if data.is_array() {
            write!(s, "[{element}]").unwrap();
        }
        match value {
            Value::Signed(v) => write!(s, "={v}"),
            Value::Unsigned(v) => write!(s, "={v}"),
            Value::Wide(v) => write!(s, "={v}"),
            Value::Rate(r) => write!(s, "={}/{}", r.current, r.previous),
            Value::Dict(None) => write!(s, "=-"),
            Value::Dict(Some(d)) => match d.text {
                Some(t) => write!(s, "={}:{}", d.id, std::str::from_utf8(t).unwrap()),
                None => write!(s, "={}", d.id),
            },
        }
        .unwrap();
    }
    s
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "{s}");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}
