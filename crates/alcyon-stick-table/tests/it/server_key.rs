// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The strings servers are found by, and the entries that hold them (T684).

use alcyon_peers::data::{DataType, DictRef, Value};
use alcyon_peers::table::Key;
use alcyon_stick_table::table::{StickExtra, TrackFlags};
use alcyon_stick_table::{KeyCell, KeyId, KeyType, ServerKey, ServerKeyType, StickKey, StickTable, StickTableConfig};
use std::time::Duration;

fn table(server_key: Option<ServerKeyType>, max_size: usize, expire: Duration) -> StickTable {
    StickTable::new(StickTableConfig {
        name: "t".into(),
        key_type: KeyType::Integer,
        max_size,
        expire,
        flags: TrackFlags { server_id: true, ..TrackFlags::default() },
        track_conn_rate_ms: None,
        track_http_req_rate_ms: None,
        track_http_err_rate_ms: None,
        extra: StickExtra { server_key, ..StickExtra::default() },
    })
    .with_sync()
}

fn stores(max_size: usize) -> StickTable {
    table(Some(ServerKeyType::Name), max_size, Duration::from_secs(60))
}

fn give(t: &StickTable, k: u64, key: KeyId) {
    t.update_entry(&StickKey::Integer(k), |e| e.server_key = Some(key)).expect("stored");
}

fn kept(t: &StickTable, k: u64) -> Option<KeyId> {
    t.get_entry(&StickKey::Integer(k)).expect("table").expect("entry").server_key
}

#[test]
fn equal_strings_have_one_number() {
    let (a, b, c) = (ServerKey::intern("one-a"), ServerKey::intern("one-a"), ServerKey::intern("one-c"));
    assert_eq!(a.id(), b.id());
    assert_ne!(a.id(), c.id());
    let id = a.id();
    assert_eq!(KeyId::from_number(id.get()), Some(id));
    assert_eq!(KeyId::from_number(0), None);
    drop(a);
    assert_eq!(id.text().as_deref(), Some("one-a"), "the other uses it");
    drop(b);
    assert!(id.text().is_none() && id.retain().is_none());
    assert_ne!(ServerKey::intern("one-a").id(), id, "a number means one string for good");
}

#[test]
fn a_cell_uses_what_it_holds() {
    let cell = KeyCell::default();
    let (a, b) = (ServerKey::intern("cell-a"), ServerKey::intern("cell-b"));
    let (ia, ib) = (a.id(), b.id());
    cell.set(ia);
    cell.set(ia);
    drop(a);
    assert_eq!(cell.load().and_then(KeyId::text).as_deref(), Some("cell-a"));
    cell.put(b);
    assert!(ia.text().is_none(), "given back once, though it was set twice");
    cell.set(ia);
    assert_eq!(cell.load(), Some(ib), "a string nobody uses is not stored");
    cell.clear();
    cell.clear();
    assert!(cell.load().is_none() && ib.text().is_none());
    cell.put(ServerKey::intern("cell-c"));
    let ic = cell.load().expect("set");
    drop(cell);
    assert!(ic.text().is_none());
}

#[test]
fn a_string_goes_with_the_last_entry_that_has_it() {
    let t = stores(2);
    let (a, b) = (ServerKey::intern("entry-a"), ServerKey::intern("entry-b"));
    let (ia, ib) = (a.id(), b.id());
    give(&t, 1, ia);
    give(&t, 2, ib);
    drop((a, b));
    assert_eq!((kept(&t, 1), kept(&t, 2)), (Some(ia), Some(ib)));
    // A change of anything else keeps it.
    t.update_entry(&StickKey::Integer(1), |e| e.server_id = Some(4)).expect("stored");
    assert_eq!(kept(&t, 1), Some(ia));
    assert_eq!(t.remove_unused(&StickKey::Integer(1)), Some(true));
    assert!(ia.text().is_none());
    // The slot of the one that is gone starts without a key.
    t.update_entry(&StickKey::Integer(3), |e| e.server_id = Some(1)).expect("stored");
    assert_eq!(kept(&t, 3), None);
    t.clear().expect("cleared");
    assert!(ib.text().is_none());
    let id = {
        let c = ServerKey::intern("entry-c");
        give(&t, 1, c.id());
        c.id()
    };
    assert!(id.text().is_some());
    drop(t);
    assert!(id.text().is_none(), "with the table");
}

#[test]
fn threads_that_change_the_same_entries_lose_no_string() {
    let t = stores(8);
    let names: Vec<String> = (0..4).map(|n| format!("thread-{n}")).collect();
    std::thread::scope(|s| {
        for n in 0..4u64 {
            let (t, names) = (&t, &names);
            s.spawn(move || {
                for i in 0..5000u64 {
                    let key = ServerKey::intern(&names[((i ^ n) % 4) as usize]);
                    give(t, i % 8, key.id());
                    if i % 16 == n {
                        let _ = t.remove_unused(&StickKey::Integer(i % 8));
                    }
                }
            });
        }
    });
    let mut held: Vec<KeyId> = t.dump_entries().expect("dump").iter().filter_map(|(_, e)| e.server_key).collect();
    held.sort_by_key(|k| k.get());
    held.dedup();
    assert!(!held.is_empty() && held.iter().all(|k| k.text().is_some_and(|t| t.starts_with("thread-"))));
    drop(t);
    assert!(held.iter().all(|k| k.text().is_none()), "each was given back as often as it was taken");
}

/// What a peer sends of it: a number the caller has made this process's, or nothing.
#[test]
fn a_peer_changes_the_key_of_a_table_that_stores_one() {
    let (key, other) = (ServerKey::intern("peer-a"), ServerKey::intern("peer-b"));
    let learn = |t: &StickTable, value| t.learn(Key::Integer(1), None, [Ok((DataType::ServerKey, 0, Value::Dict(value)))]).expect("learned");
    let named = |key: &ServerKey| Some(DictRef { id: key.id().get(), text: None });
    let t = stores(10);
    learn(&t, None);
    assert_eq!(kept(&t, 1), None);
    learn(&t, named(&key));
    learn(&t, None);
    assert_eq!(kept(&t, 1), Some(key.id()), "nothing said, nothing changed");
    learn(&t, named(&other));
    assert_eq!(kept(&t, 1), Some(other.id()));
    let without = table(None, 10, Duration::from_secs(60));
    learn(&without, named(&key));
    assert_eq!(kept(&without, 1), None);
    // And what is announced and sent of it.
    assert!(t.stored().has(DataType::ServerKey) && !without.stored().has(DataType::ServerKey));
    give(&t, 2, key.id());
    let change = (0..StickTable::SYNC_SHARDS).find_map(|shard| {
        let mut changes = Vec::new();
        t.changes(shard, 0, usize::MAX, &mut changes)?;
        changes.pop()
    });
    let sent = t.changed(&change.expect("a change")).expect("there").read(|_, _, values| values.last());
    assert_eq!(sent, Some(Some(Value::Dict(named(&key)))));
}
