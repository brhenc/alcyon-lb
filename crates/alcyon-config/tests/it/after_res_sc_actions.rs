// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The six `http-after-response` stick-counter actions (`sc-inc-gpc0`, `sc-inc-gpc1`,
//! `sc-inc-gpc`, `sc-add-gpc`, `sc-set-gpt0`, `sc-set-gpt`): what parses and the wording of
//! every parse error.
//!
//! Every message below is what `HAProxy` 3.5-dev11 printed for the same line on 2026-11-23
//! (`haproxy -c`, the rule inside a frontend with `stick-table type ip size 1k store
//! gpc(2),gpt(2)` and `http-request track-sc0 src`). `parse_inc_gpc`/`parse_set_gpt`
//! (`src/stick_table.c`) read the legacy track ID with `strtol`: `()` is 0, the digits stop
//! where a non-digit begins and that character only has to be `')'` (so `sc-inc-gpc0(3)x`
//! parses as 3 and is then refused for being out of range), and the `Expects` errors quote
//! the whole argument. `sc-inc-gpc0`/`sc-inc-gpc1` word the range error
//! `invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)` while
//! `sc-set-gpt0` quotes the argument and drops the tune part.

use alcyon_config::{parse_config, HttpAfterResAction};

fn load(rule: &str) -> Result<alcyon_config::Config, String> {
    let cfg = format!(
        "frontend f\n  bind 127.0.0.1:1\n  stick-table type ip size 1k store gpc(2),gpt(2)\n  http-request track-sc0 src\n  http-after-response {rule}\n"
    );
    parse_config(&cfg).map_err(|e| e.to_string())
}

#[test]
fn the_six_actions_parse_with_their_indexes_and_values() {
    let cases: &[(&str, &HttpAfterResAction)] = &[
        ("sc-inc-gpc0", &HttpAfterResAction::ScIncGpc0 { sc: 0 }),
        ("sc-inc-gpc0(1)", &HttpAfterResAction::ScIncGpc0 { sc: 1 }),
        ("sc-inc-gpc1(2)", &HttpAfterResAction::ScIncGpc1 { sc: 2 }),
        // `strtol` reads nothing from `()` and stops on the `)`: the ID is 0.
        ("sc-inc-gpc0()", &HttpAfterResAction::ScIncGpc0 { sc: 0 }),
        ("sc-set-gpt0 status", &HttpAfterResAction::ScSetGpt0 { sc: 0, expr: "status".into() }),
        ("sc-set-gpt0() 5", &HttpAfterResAction::ScSetGpt0 { sc: 0, expr: "5".into() }),
        ("sc-inc-gpc(4,2)", &HttpAfterResAction::ScIncGpc { idx: 4, sc: 2 }),
        ("sc-add-gpc(2,1)", &HttpAfterResAction::ScAddGpc { idx: 2, sc: 1, expr: "0".into() }),
        ("sc-set-gpt(3,0) 7", &HttpAfterResAction::ScSetGpt { idx: 3, sc: 0, expr: "7".into() }),
    ];
    let mut wrong = Vec::new();
    for (rule, want) in cases {
        match load(rule) {
            Ok(cfg) => {
                let got = &cfg.frontends[0].http_after_res_rules[0].action;
                if got != *want {
                    wrong.push(format!("{rule}: {got:?} != {want:?}"));
                }
            }
            Err(e) => wrong.push(format!("{rule}: refused: {e}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_legacy_track_id_errors_quote_the_whole_argument() {
    let cases: &[(&str, &str)] = &[
        ("sc-inc-gpc0(x)", "invalid stick table track ID. Expects sc-inc-gpc0(x)(<Track ID>)"),
        ("sc-inc-gpc0(x", "invalid stick table track ID. Expects sc-inc-gpc0(x(<Track ID>)"),
        ("sc-inc-gpc0(", "invalid stick table track ID. Expects sc-inc-gpc0((<Track ID>)"),
        ("sc-inc-gpc0x", "invalid stick table track ID. Expects sc-inc-gpc0x(<Track ID>)"),
        ("sc-inc-gpc1(x)", "invalid stick table track ID. Expects sc-inc-gpc1(x)(<Track ID>)"),
        ("sc-inc-gpc0(-1)", "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        ("sc-inc-gpc0(+3)", "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        // The digits stop at the `)`; the `x` after it is not looked at, so this is 3, out of range.
        ("sc-inc-gpc0(3)x", "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        ("sc-inc-gpc0(3)", "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        ("sc-set-gpt0(3)", "invalid stick table track ID 'sc-set-gpt0(3)'. The max allowed ID is 2"),
        ("sc-set-gpt0(x)", "invalid stick table track ID 'sc-set-gpt0(x)'. Expects sc-set-gpt0(<Track ID>)"),
        ("sc-set-gpt0(", "invalid stick table track ID 'sc-set-gpt0('. Expects sc-set-gpt0(<Track ID>)"),
    ];
    let mut wrong = Vec::new();
    for (rule, want) in cases {
        match load(rule) {
            Ok(_) => wrong.push(format!("{rule}: loaded")),
            Err(e) if e.contains(want) => {}
            Err(e) => wrong.push(format!("{rule}: {e} lacks {want:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_array_actions_name_the_rule_in_the_error() {
    let cases: &[(&str, &str)] = &[
        (
            "sc-inc-gpc(1,3)",
            "error detected in frontend 'f' while parsing 'http-after-response sc-inc-gpc(1,3)' rule : invalid stick table track ID 'sc-inc-gpc(1,3)'. The max allowed ID is 2 (tune.stick-counters)",
        ),
        (
            "sc-add-gpc(0,3)",
            "error detected in frontend 'f' while parsing 'http-after-response sc-add-gpc(0,3)' rule : invalid stick table track ID 'sc-add-gpc(0,3)'. The max allowed ID is 2 (tune.stick-counters)",
        ),
        (
            "sc-set-gpt(0,3) 9",
            "error detected in frontend 'f' while parsing 'http-after-response sc-set-gpt(0,3)' rule : invalid stick table track ID 'sc-set-gpt(0,3)'. The max allowed ID is 2",
        ),
    ];
    let mut wrong = Vec::new();
    for (rule, want) in cases {
        match load(rule) {
            Ok(_) => wrong.push(format!("{rule}: loaded")),
            Err(e) if e.contains(want) => {}
            Err(e) => wrong.push(format!("{rule}: {e} lacks {want:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
