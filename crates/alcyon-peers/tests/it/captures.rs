// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What `HAProxy` sent, decoded, and encoded again to the same bytes (T681).

use crate::common::{replay, unhex, Local};
use alcyon_peers::handshake::{
    caller_line, line, status_line, version_line, write_hello, write_status, Status, MINOR,
};
use alcyon_peers::table::KeyType;
use alcyon_peers::wire::Writer;
use std::collections::BTreeMap;

const OCTOBER: &str = include_str!("../../../../docs/design/peers-2026-10-31-vectors.txt");
const ALL_TYPES: &str = include_str!("../data/all-types.txt");

const fn local(name: &'static str, key_type: KeyType, key_size: u32, expire_ms: u32) -> Local {
    Local { name, key_type, key_size, expire_ms, period: 10_000, array_period: 60_000 }
}

/// The two-node sessions captured in October, stream by stream: the hello or the status, then
/// every message to the end.
#[test]
fn the_october_sessions_survive_a_round_trip() {
    let tables = [local("/t", KeyType::String, 33, 600_000)];
    let mut streams: BTreeMap<(String, String, String), Vec<u8>> = BTreeMap::new();
    let mut starts = 0;
    for l in OCTOBER.lines().filter(|l| l.starts_with('V')) {
        let f: Vec<&str> = l.split_whitespace().collect();
        let [run, _, conn, dir @ (">" | "<"), size, hex, ..] = f[..] else { continue };
        let Ok(size) = size.parse::<usize>() else { continue };
        let bytes = unhex(hex);
        assert_eq!(bytes.len(), size, "{l}");
        // The connection numbers start again after a restart: a hello or a status begins one.
        let fresh = bytes.starts_with(b"HAProxyS ") || bytes.starts_with(b"200\n");
        if fresh {
            starts += 1;
        }
        let key = (run[..2].to_string(), conn.to_string(), dir.to_string());
        let stream = streams.entry(key).or_default();
        if fresh && !stream.is_empty() {
            check_session(&std::mem::take(stream), &tables);
        }
        stream.extend(bytes);
    }
    assert!(starts >= 10, "only {starts} streams found");
    let updates: usize = streams.values().map(|s| check_session(s, &tables)).sum();
    assert!(updates > 50, "only {updates} updates found");
}

/// Checks one direction of a session and returns how many updates it had.
fn check_session(stream: &[u8], tables: &[Local]) -> usize {
    let mut buf = [0u8; 256];
    let mut out = Writer::new(&mut buf);
    // Parts of the third capture were left out, and with them the start of some streams.
    if !stream.starts_with(b"HAProxyS ") && !stream.starts_with(b"200\n") {
        let (again, seen) = replay(stream, tables);
        assert_eq!(again, stream);
        return seen.len();
    }
    let (first, mut at) = line(stream).expect("a first line");
    if first.starts_with(b"HAProxyS") {
        let minor = version_line(first).expect("a version");
        assert_eq!(minor, MINOR);
        let (called, n) = line(&stream[at..]).expect("the called peer");
        at += n;
        let (from, n) = line(&stream[at..]).expect("the caller");
        at += n;
        let name = std::str::from_utf8(caller_line(from).expect("a name")).unwrap();
        let pid = std::str::from_utf8(from).unwrap().split(' ').nth(1).unwrap().parse().unwrap();
        assert!(write_hello(&mut out, minor, std::str::from_utf8(called).unwrap(), name, pid, None));
    } else {
        assert_eq!(status_line(first), 200);
        assert!(write_status(&mut out, Status::Success));
    }
    assert_eq!(out.written(), &stream[..at]);
    let (again, seen) = replay(&stream[at..], tables);
    assert_eq!(again, &stream[at..]);
    seen.len()
}

fn all_types(which: &str) -> (Vec<u8>, Vec<u8>, Vec<String>) {
    let tables = [
        local("/all", KeyType::String, 17, 600_000),
        local("/arr", KeyType::Ipv4, 4, 300_000),
        local("/v6", KeyType::Ipv6, 16, 3_600_000),
        local("/num", KeyType::Integer, 4, 30_000),
        local("/bin", KeyType::Binary, 8, 86_400_000),
    ];
    let hex = ALL_TYPES.lines().find_map(|l| l.strip_prefix(which)).expect("the capture").trim();
    let bytes = unhex(hex);
    let (again, seen) = replay(&bytes, &tables);
    (bytes, again, seen)
}

/// Every stored type and key type, as taught: the values are those `show table` gave.
#[test]
fn a_lesson_with_every_type_reads_as_show_table_has_it() {
    let (bytes, again, seen) = all_types("TEACH ");
    assert_eq!(again, bytes);
    let line = |prefix: &str| {
        let found = seen.iter().find(|l| l.contains(prefix));
        found.unwrap_or_else(|| panic!("no {prefix} in {seen:#?}")).clone()
    };
    let arr = line("7f000001 ");
    for v in ["gpt[0]=0", "gpt[1]=4000000000", "gpt[2]=0", "gpc[0]=4", "gpc[1]=0", "gpc_rate[0]=4/0", "gpc_rate[1]=0/0"] {
        assert!(arr.contains(v), "{v} in {arr}");
    }
    assert!(line("20010db8000000000000000000000001 ").ends_with(" gpt0=4294967295 gpc0=300"));
    assert!(line("/num#").contains(" 77 "));
    assert!(line("/num#").ends_with(" http_req_cnt=70000"));
    assert!(line(" neg ").contains(" server_id=-5 "));
    assert!(line(" neg ").contains(" bytes_in_cnt=5000000000 "));
    assert!(line(" neg ").contains(" server_key=- "));
    assert!(line(" /a-path-longer-t ").contains(" http_req_cnt=1 http_req_rate=1/0 "));
    assert!(line(" /one ").contains(" server_id=1 gpt0=0 gpc0=2 gpc0_rate=2/0 "));
    assert!(seen.iter().all(|l| l.contains("ms ")), "every update of a lesson is timed: {seen:#?}");
}

/// After the lesson: untimed updates, the first after a gap with its identifier.
#[test]
fn live_updates_read_back_and_number_themselves() {
    let (bytes, again, seen) = all_types("LIVE ");
    assert_eq!(again, bytes);
    assert!(seen.iter().any(|l| l.starts_with("/all#+ ")), "{seen:#?}");
    assert!(seen.iter().any(|l| l.contains(" http_req_cnt=3 ")), "{seen:#?}");
    assert!(seen.iter().all(|l| !l.contains("ms ")), "{seen:#?}");
}
