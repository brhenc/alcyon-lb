// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! The gpc/gpt array index range (0..99), as HAProxy 3.5-dev12 rejects it ("BUG/MINOR:
//! stick-table: reject invalid gpc/gpt array indexes"). The index must be below
//! `STKTABLE_MAX_DT_ARRAY_SIZE` (100); everything outside 0..99 is refused at load time, and
//! the action refusals are reworded to "Missing or invalid gpc/gpt ID ... with <GPC ID>
//! between 0 and 99". The fetches and converters (`sc_get_gpc`, `sc_get_gpt`, `sc_gpc_rate`,
//! `sc_inc_gpc`, `sc_clr_gpc`, `src_get_gpc`, `src_get_gpt`, `table_gpc`, `table_gpt`,
//! `table_gpc_rate`) refuse with "invalid args in fetch method '...' : invalid array index
//! 100, must be between 0 and 99." (and the same for converters).
//!
//! Every row is driven through `<bin> -c -f <file>`; the oracle (set via `T281_ORACLE`) is the
//! judge, and a row the oracle does not pass is a wrong row, not a pass.

use crate::common;
use std::process::Command;

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A load-check row. `rule` is the line injected after the `track-sc0` rule;
/// `expect: None` means the line loads (exit 0), `expect: Some(msg)` means it must be refused
/// and some stderr line must end with `msg` (the message HAProxy emits at the end of the line,
/// including or excluding the trailing full stop exactly as HAProxy does).
struct Row {
    rule: &'static str,
    expect: Option<&'static str>,
}

const ROWS: &[Row] = &[
    // A1: in-range gpc index loads
    Row { rule: "tcp-request connection sc-inc-gpc(1,0)", expect: None },
    // A2: the highest in-range gpc index loads
    Row { rule: "tcp-request connection sc-inc-gpc(99,0)", expect: None },
    // A3: missing gpc ID (no track ID) -> "Missing or invalid gpc ID"
    Row {
        rule: "tcp-request connection sc-inc-gpc(0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    // A4: gpc index 100 is out of range
    Row {
        rule: "tcp-request connection sc-inc-gpc(100,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(100,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    // A5: a negative gpc index is invalid
    Row {
        rule: "tcp-request connection sc-inc-gpc(-1,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(-1,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    // A6: a non-numeric gpc index is invalid
    Row {
        rule: "tcp-request connection sc-inc-gpc(abc,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(abc,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    // A7: a trailing non-digit in the gpc index is invalid
    Row {
        rule: "tcp-request connection sc-inc-gpc(1x,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(1x,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    // no digits, a sign, more than an unsigned long holds; leading zeros are fine
    Row {
        rule: "tcp-request connection sc-inc-gpc(,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    Row {
        rule: "tcp-request connection sc-inc-gpc(+1,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(+1,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    Row {
        rule: "tcp-request connection sc-inc-gpc(99999999999999999999999,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(99999999999999999999999,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    Row { rule: "tcp-request connection sc-inc-gpc(0099,0)", expect: None },
    // A8: a gpt index of 100 is out of range
    Row {
        rule: "tcp-request connection sc-set-gpt(100,0) 1",
        expect: Some("Missing or invalid gpt ID 'sc-set-gpt(100,0)'. Expects sc-set-gpt(<GPT ID>,<Track ID>) with <GPT ID> between 0 and 99"),
    },
    // A9: a negative gpt index is invalid
    Row {
        rule: "tcp-request connection sc-set-gpt(-1,0) 1",
        expect: Some("Missing or invalid gpt ID 'sc-set-gpt(-1,0)'. Expects sc-set-gpt(<GPT ID>,<Track ID>) with <GPT ID> between 0 and 99"),
    },
    // A10: `sc-add-gpc`'s refusal names the full action text (no quotes around the ID)
    Row {
        rule: "tcp-request connection sc-add-gpc(100,0) 1",
        expect: Some("Missing or invalid gpc ID. Expects sc-add-gpc(100,0)(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"),
    },
    // A11: the http-request wrapper appends a full stop after the message
    Row {
        rule: "http-request sc-inc-gpc(100,0)",
        expect: Some("Missing or invalid gpc ID 'sc-inc-gpc(100,0)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99."),
    },
    // A12: the track ID ceiling is tune.stick-counters (no trailing period, as in HAProxy)
    Row {
        rule: "tcp-request connection sc-inc-gpc(1,3)",
        expect: Some("invalid stick table track ID 'sc-inc-gpc(1,3)'. The max allowed ID is 2 (tune.stick-counters)"),
    },
    // S2: `sc_get_gpc` with an out-of-range index
    Row {
        rule: "http-request set-var(txn.x) sc_get_gpc(100,0)",
        expect: Some("invalid args in fetch method 'sc_get_gpc' : invalid array index 100, must be between 0 and 99."),
    },
    // S3: `sc_get_gpt`
    Row {
        rule: "http-request set-var(txn.x) sc_get_gpt(100,0)",
        expect: Some("invalid args in fetch method 'sc_get_gpt' : invalid array index 100, must be between 0 and 99."),
    },
    // S4: `sc_gpc_rate`
    Row {
        rule: "http-request set-var(txn.x) sc_gpc_rate(100,0)",
        expect: Some("invalid args in fetch method 'sc_gpc_rate' : invalid array index 100, must be between 0 and 99."),
    },
    // S5a: `sc_inc_gpc`
    Row {
        rule: "http-request set-var(txn.x) sc_inc_gpc(100,0)",
        expect: Some("invalid args in fetch method 'sc_inc_gpc' : invalid array index 100, must be between 0 and 99."),
    },
    // S5b: `sc_clr_gpc`
    Row {
        rule: "http-request set-var(txn.x) sc_clr_gpc(100,0)",
        expect: Some("invalid args in fetch method 'sc_clr_gpc' : invalid array index 100, must be between 0 and 99."),
    },
    // S6: `src_get_gpc`
    Row {
        rule: "http-request set-var(txn.x) src_get_gpc(100,st)",
        expect: Some("invalid args in fetch method 'src_get_gpc' : invalid array index 100, must be between 0 and 99."),
    },
    // S7: `src_get_gpt`
    Row {
        rule: "http-request set-var(txn.x) src_get_gpt(100,st)",
        expect: Some("invalid args in fetch method 'src_get_gpt' : invalid array index 100, must be between 0 and 99."),
    },
    // C1: `table_gpc`
    Row {
        rule: "http-request set-var(txn.x) src,table_gpc(100,st)",
        expect: Some("invalid args in converter 'table_gpc' : invalid array index 100, must be between 0 and 99."),
    },
    // C2a: `table_gpt`
    Row {
        rule: "http-request set-var(txn.x) src,table_gpt(100,st)",
        expect: Some("invalid args in converter 'table_gpt' : invalid array index 100, must be between 0 and 99."),
    },
    // C2b: `table_gpc_rate`
    Row {
        rule: "http-request set-var(txn.x) src,table_gpc_rate(100,st)",
        expect: Some("invalid args in converter 'table_gpc_rate' : invalid array index 100, must be between 0 and 99."),
    },
];

fn check_row(row: &Row) {
    let port = common::reserve_port();
    let cfg = format!(
        "defaults\n\
         mode http\n\
         timeout connect 1s\n\
         timeout client 1s\n\
         timeout server 1s\n\
         backend st\n\
         stick-table type ip size 10 store gpc(2),gpt(2),gpc_rate(2,10s)\n\
         frontend f\n\
         bind 127.0.0.1:{p}\n\
         tcp-request connection track-sc0 src table st\n\
         {rule}\n\
         default_backend st\n",
        p = port,
        rule = row.rule,
    );
    let dir = std::env::temp_dir().join(format!(
        "gpc-index-range-{}-{}",
        std::process::id(),
        port
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("c.cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();

    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg_path).output().unwrap();
    let txt = String::from_utf8_lossy(&out.stderr).to_string();

    if row.expect.is_none() {
        assert!(out.status.success(), "{}: expected to load, but failed\n{}", row.rule, txt);
    } else {
        assert!(!out.status.success(), "{}: expected to be refused, but loaded", row.rule);
        let expected = row.expect.as_ref().unwrap();
        assert!(
            txt.lines().any(|line| line.trim_end().ends_with(expected)),
            "{}: expected an error line ending with '{}', got:\n{}",
            row.rule,
            expected,
            txt
        );
    }
}

/// Every gpc/gpt index range refusal, as HAProxy 3.5-dev12 emits it.
#[test]
fn gpc_index_range_load_checks() {
    for row in ROWS {
        check_row(row);
    }
}
