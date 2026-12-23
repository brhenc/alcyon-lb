// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What one table offers its peers, written and read by the messages of `alcyon-peers`, is
//! what another table learns (T681).

use alcyon_peers::frame::{self, Message};
use alcyon_peers::table::{define_head, write_define, write_update, Define, RemoteTable};
use alcyon_peers::wire::Writer;
use alcyon_stick_table::table::{StickExtra, TrackFlags};
use alcyon_stick_table::{KeyType, SharedEntry, SlidingRate, StickEntryData, StickKey, StickTable, StickTableConfig};
use std::net::Ipv4Addr;
use std::time::Duration;

const HOUR_MS: u64 = 3_600_000;
const EXPIRE: Duration = Duration::from_secs(600);

fn table(key_type: KeyType, flags: TrackFlags, rates: bool, extra: StickExtra) -> StickTable {
    let rate = rates.then_some(HOUR_MS);
    StickTable::new(StickTableConfig {
        name: "t".into(),
        key_type,
        max_size: 1000,
        expire: EXPIRE,
        flags,
        track_conn_rate_ms: rate,
        track_http_req_rate_ms: rate,
        track_http_err_rate_ms: rate,
        extra,
    })
    .with_key_len(32)
    .with_sync()
}

/// The definition of `t`, as the peer that reads it keeps it.
fn announced(t: &StickTable) -> RemoteTable {
    let (mut buf, (key_type, key_size)) = ([0u8; 1024], t.wire_key());
    let mut w = Writer::new(&mut buf);
    let define = Define { id: 1, name: b"t", key_type, key_size, stored: t.stored(), expire_ms: t.expire_ms(), periods: &t.periods() };
    assert!(write_define(&mut w, &define));
    let Ok(Some((Message::Define(data), _))) = frame::next(&buf, 1024) else { panic!("no definition") };
    define_head(data).expect("head").finish(key_type, key_size).expect("the same table")
}

/// Has `to` learn `entry` through a message.
fn send(from: &StickTable, entry: &SharedEntry<'_>, to: &StickTable, timed: bool) {
    let mut buf = [0u8; 2048];
    let sent = entry.read(|key, left, values| write_update(&mut Writer::new(&mut buf), Some(7), timed.then_some(left), from.wire_key().0, key, values));
    assert_eq!(sent, Some(true));
    let Ok(Some((Message::Update(update), _))) = frame::next(&buf, 2048) else { panic!("no update") };
    let remote = announced(from);
    let got = remote.update(update).unwrap_or_else(|e| panic!("{e:?} in {update:?} for {:?}", from.wire_key()));
    to.learn(got.key, got.expire_ms, got.values).expect("learned");
}

/// Everything that changed in `from`, learned by `to`.
fn follow(from: &StickTable, to: &StickTable) -> usize {
    let mut n = 0;
    for shard in 0..StickTable::SYNC_SHARDS {
        let mut changes = Vec::new();
        assert!(from.changes(shard, 0, usize::MAX, &mut changes).is_some());
        for change in &changes {
            send(from, &from.changed(change).expect("there"), to, false);
        }
        n += changes.len();
    }
    n
}

/// An entry's values as text, but for those that stay where they were counted.
fn values(t: &StickTable, key: &StickKey) -> String {
    let mut e = t.get_entry(key).expect("table").expect("entry");
    let rates: Vec<_> = [&e.conn_rate, &e.sess_rate, &e.http_req_rate, &e.http_err_rate, &e.bytes_in_rate, &e.bytes_out_rate, &e.http_fail_rate, &e.glitch_rate, &e.gpc0_rate, &e.gpc1_rate]
        .into_iter()
        .map(|r| r.as_ref().map(SlidingRate::rate))
        .chain(e.gpc_rate.iter().map(|r| Some(r.rate())))
        .collect();
    e = StickEntryData {
        conn_cur: 0,
        trackers: 0,
        last_updated: std::time::Instant::now(),
        conn_rate: None,
        sess_rate: None,
        http_req_rate: None,
        http_err_rate: None,
        bytes_in_rate: None,
        bytes_out_rate: None,
        http_fail_rate: None,
        glitch_rate: None,
        gpc0_rate: None,
        gpc1_rate: None,
        gpc_rate: Vec::new(),
        ..e
    };
    let text = format!("{e:?}");
    format!("{} {rates:?}", text.split(", last_updated").next().expect("text"))
}

/// Every value the table stores set to a number of its own.
fn fill(e: &mut StickEntryData, legacy: bool) {
    let mut n = 0u32;
    let mut next = || {
        n += 1;
        n
    };
    e.gpc.iter_mut().for_each(|g| *g = next().into());
    e.gpt.iter_mut().for_each(|g| *g = next());
    e.gpc_rate.iter_mut().for_each(|r| r.tick(next().into()));
    if !legacy {
        return;
    }
    e.server_id = Some(next());
    e.conn_cur = next();
    for c in [&mut e.conn_cnt, &mut e.sess_cnt, &mut e.http_req_cnt, &mut e.http_err_cnt, &mut e.http_fail_cnt, &mut e.glitch_cnt, &mut e.gpc0, &mut e.gpc1] {
        *c = next().into();
    }
    // Wider than 32 bits.
    e.bytes_in_cnt = 0x1234_5678_9abc;
    e.bytes_out_cnt = u64::MAX;
    e.gpt0 = u32::MAX;
    let rates = [&mut e.conn_rate, &mut e.sess_rate, &mut e.http_req_rate, &mut e.http_err_rate, &mut e.bytes_in_rate, &mut e.bytes_out_rate, &mut e.http_fail_rate, &mut e.glitch_rate, &mut e.gpc0_rate, &mut e.gpc1_rate];
    for r in rates.into_iter().flatten() {
        r.tick(next().into());
    }
}

const ALL: TrackFlags = TrackFlags {
    conn_cnt: true,
    conn_cur: true,
    sess_cnt: true,
    http_req_cnt: true,
    http_err_cnt: true,
    bytes_in_cnt: true,
    bytes_out_cnt: true,
    gpc0: true,
    gpc1: true,
    gpt0: true,
    http_fail_cnt: true,
    glitch_cnt: true,
    server_id: true,
};

#[test]
fn every_value_is_learned() {
    let h = Some(HOUR_MS);
    let legacy = StickExtra { sess_rate_ms: h, bytes_in_rate_ms: h, bytes_out_rate_ms: h, http_fail_rate_ms: h, glitch_rate_ms: h, gpc0_rate_ms: h, gpc1_rate_ms: h, ..Default::default() };
    let arrays = StickExtra { gpc_n: 3, gpc_rate_n: 5, gpc_rate_ms: HOUR_MS, gpt_n: 2, ..Default::default() };
    for (flags, rates, extra) in [(ALL, true, legacy), (TrackFlags::default(), false, arrays)] {
        let make = || table(KeyType::Integer, flags, rates, extra);
        let (a, b, key) = (make(), make(), StickKey::Integer(9));
        a.update_entry(&key, |e| fill(e, rates)).expect("filled");
        assert_eq!(follow(&a, &b), 1);
        assert_eq!(values(&b, &key), values(&a, &key));
        assert_eq!(b.get_entry(&key).expect("table").expect("entry").conn_cur, 0, "counted where it is");
        assert_eq!(follow(&b, &a), 0, "what was learned is not sent on");
    }
}

#[test]
fn keys_of_every_type_are_learned() {
    let cases = [
        (KeyType::Ip, vec![StickKey::Ip(Ipv4Addr::new(192, 0, 2, 1).into()), StickKey::Ip(Ipv4Addr::UNSPECIFIED.into())]),
        (KeyType::Ipv6, vec![StickKey::Ip("2001:db8::1".parse().expect("address"))]),
        (KeyType::Integer, vec![StickKey::Integer(0), StickKey::Integer(u32::MAX.into())]),
        (KeyType::String, vec![StickKey::String("a".into()), StickKey::String("x".repeat(32))]),
        (KeyType::Binary, vec![StickKey::Binary(vec![0; 32]), StickKey::Binary((0..32).collect())]),
    ];
    for (key_type, keys) in cases {
        let make = || table(key_type, ALL, false, StickExtra::default());
        let (a, b) = (make(), make());
        for (n, k) in keys.iter().enumerate() {
            a.update_entry(k, |e| e.gpc0 = n as u64 + 1).expect("set");
        }
        assert_eq!(follow(&a, &b), keys.len(), "{key_type:?}");
        for (n, k) in keys.iter().enumerate() {
            assert_eq!(b.get_entry(k).expect("table").map(|e| e.gpc0), Some(n as u64 + 1), "{k:?}");
        }
        assert_eq!(b.dump_entries().expect("dump").len(), keys.len(), "{key_type:?}");
    }
}

#[test]
fn a_lesson_is_the_whole_table_with_the_time_left() {
    let make = || table(KeyType::Integer, ALL, false, StickExtra::default());
    let (a, b, c) = (make(), make(), make());
    for k in 0..200 {
        a.update_entry(&StickKey::Integer(k), |e| e.gpc0 = k).expect("set");
    }
    std::thread::sleep(Duration::from_millis(60));
    // What a table learned is taught too, though it changed nothing there.
    for (from, to) in [(&a, &b), (&b, &c)] {
        let mut at = 0;
        while let Some((next, entry)) = from.next_entry(at) {
            send(from, &entry, to, true);
            at = next;
        }
    }
    let got = c.dump_entries().expect("dump");
    assert_eq!(got.len(), 200);
    for (k, e) in got {
        assert_eq!(k, StickKey::Integer(e.gpc0));
        let age = e.last_updated.elapsed();
        assert!(age >= Duration::from_millis(59) && age < Duration::from_secs(20), "{age:?}");
    }
}

/// As in HAProxy: the end of a request changes, and so sends and keeps, only an entry of a table
/// that stores what it counts.
#[test]
fn only_what_the_table_stores_changes_an_entry() {
    type Count = fn(&StickTable, &StickKey);
    let untrack: Count = |t, k| t.untrack_entry(k).unwrap();
    let request: Count = |t, k| t.record_request_h(k, 0, 0, &mut None).unwrap();
    let bytes: Count = |t, k| t.add_bytes_h(k, 5, 7, &mut None).unwrap();
    let err: Count = |t, k| t.record_err(k).unwrap();
    let fail: Count = |t, k| t.record_fail(k).unwrap();
    let glitch: Count = |t, k| t.record_glitches(k, 1).unwrap();
    // The same through the data of the entry.
    let untrack_data: Count = |t, k| t.count(k, alcyon_stick_table::StickEntryData::untrack).unwrap();
    let request_data: Count = |t, k| t.count(k, alcyon_stick_table::StickEntryData::count_request).unwrap();
    let bytes_data: Count = |t, k| t.count(k, |d| d.add_bytes(5, 7)).unwrap();
    let err_data: Count = |t, k| t.count(k, alcyon_stick_table::StickEntryData::count_err).unwrap();
    let fail_data: Count = |t, k| t.count(k, alcyon_stick_table::StickEntryData::count_fail).unwrap();
    let glitch_data: Count = |t, k| t.count(k, |d| d.add_glitches(1)).unwrap();
    let none = TrackFlags { gpc0: true, ..TrackFlags::default() };
    let cases: [(&str, Count, TrackFlags); 14] = [
        ("conn_cur", untrack, TrackFlags { conn_cur: true, ..none }),
        ("conn_cur", untrack_data, TrackFlags { conn_cur: true, ..none }),
        ("http_req_cnt", request, TrackFlags { http_req_cnt: true, ..none }),
        ("http_req_cnt", request_data, TrackFlags { http_req_cnt: true, ..none }),
        ("bytes_in_cnt", bytes, TrackFlags { bytes_in_cnt: true, ..none }),
        ("bytes_in_cnt", bytes_data, TrackFlags { bytes_in_cnt: true, ..none }),
        ("bytes_out_cnt", bytes, TrackFlags { bytes_out_cnt: true, ..none }),
        ("bytes_out_cnt", bytes_data, TrackFlags { bytes_out_cnt: true, ..none }),
        ("http_err_cnt", err, TrackFlags { http_err_cnt: true, ..none }),
        ("http_err_cnt", err_data, TrackFlags { http_err_cnt: true, ..none }),
        ("http_fail_cnt", fail, TrackFlags { http_fail_cnt: true, ..none }),
        ("http_fail_cnt", fail_data, TrackFlags { http_fail_cnt: true, ..none }),
        ("glitch_cnt", glitch, TrackFlags { glitch_cnt: true, ..none }),
        ("glitch_cnt", glitch_data, TrackFlags { glitch_cnt: true, ..none }),
    ];
    let key = StickKey::String("k".into());
    let mut wrong = Vec::new();
    for (name, count, flags) in cases {
        for (flags, stored) in [(none, false), (flags, true)] {
            let t = table(KeyType::String, flags, false, StickExtra::default());
            t.track_entry(&key, false).unwrap();
            let last = |t: &StickTable| (0..StickTable::SYNC_SHARDS).map(|s| t.collect(s)).sum::<u64>();
            // One that waits to be sent stays where it is.
            assert_eq!(follow(&t, &table(KeyType::String, flags, false, StickExtra::default())), 1);
            let before = last(&t);
            count(&t, &key);
            if (last(&t) > before) != stored {
                wrong.push(format!("{name}, stored: {stored}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
