// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global tune.stick-counters <n>`: the ceiling `track-sc*` and the `sc-inc-gpc*`,
//! `sc-add-gpc*` and `sc-set-gpt*` actions accept for their stick-table counter
//! (`stk_parse_stick_counters`, `cfg_parse_track_sc_num`, `parse_inc_gpc`,
//! `parse_set_gpt` and `parse_add_gpc` in `src/stick_table.c` and `src/cfgparse.c`).
//!
//! Every message below is what `HAProxy` 3.5-dev11-ce79f339c printed for the same lines on
//! 2026-11-24 (`haproxy -c`, the rule inside a frontend, the `global` line above it).
//! `HAProxy` takes up to 100 counters; Alcyon implements all of them.

use alcyon_config::parse_config;

/// One frontend with an optional `global` line above it. The `stick-table` keeps the
/// `track-sc*` rules resolvable once their number is accepted.
fn load(global: Option<&str>, rules: &[&str]) -> Result<alcyon_config::Config, String> {
    let g = global.map(|g| format!("global\n  {g}\n")).unwrap_or_default();
    let r = rules.iter().map(|l| format!("  {l}\n")).collect::<String>();
    parse_config(&format!(
        "{g}frontend fe\n  mode http\n  bind 127.0.0.1:1\n  stick-table type ip size 1 expire 30s\n{r}"
    ))
    .map_err(|e| e.to_string())
}

/// The `global` line alone: `strtol`-like parsing, `0..=100` accepted (the message says
/// `1 and 100` all the same).
#[test]
fn tune_stick_counters_value_is_checked() {
    let cases: &[(&str, Option<&str>)] = &[
        ("2", None),
        ("0", None),
        ("3", None),
        ("abc", Some("tune.stick-counters: 'abc' is an invalid number")),
        ("-1", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -1)")),
        ("101", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was 101)")),
        ("12k", Some("tune.stick-counters: '12k' is an invalid number")),
        ("3.5", Some("tune.stick-counters: '3.5' is an invalid number")),
        ("9223372036854775808", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -1)")),
        ("4294967295", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -1)")),
        ("5", None),
        ("100", None),
        ("007", None),
    ];
    let mut wrong = Vec::new();
    for (value, want) in cases {
        match load(Some(&format!("tune.stick-counters {value}")), &[]) {
            Ok(_) => {
                if want.is_some() {
                    wrong.push(format!("tune.stick-counters {value}: loaded, wanted {want:?}"));
                }
            }
            Err(e) if want.is_some_and(|w| e.contains(w)) => {}
            Err(e) => wrong.push(format!("tune.stick-counters {value}: {e:?} lacks {want:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The same line's `strtol` edges, as measured on the oracle: sign handling, overflow
/// saturating at `LONG_MIN`/`LONG_MAX` and truncating to `int`, no digits at all.
/// `value` is the whole `global` line.
#[test]
fn tune_stick_counters_strtol_edges() {
    let cases: &[(&str, Option<&str>)] = &[
        ("tune.stick-counters", None), // no argument: `strtol` reads 0, which is valid
        ("tune.stick-counters +2", None),
        ("tune.stick-counters -0", None),
        ("tune.stick-counters 4294967296", None), // `2**32` truncates to 0
        ("tune.stick-counters -9223372036854775809", None), // saturates to LONG_MIN, truncates to 0
        ("tune.stick-counters -", Some("tune.stick-counters: '-' is an invalid number")),
        ("tune.stick-counters +-2", Some("tune.stick-counters: '+-2' is an invalid number")),
        ("tune.stick-counters 9223372036854775807", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -1)")),
        ("tune.stick-counters 9223372036854775809", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -1)")),
        ("tune.stick-counters 2147483648", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -2147483648)")),
        ("tune.stick-counters -2147483649", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was 2147483647)")),
        // 20 digits: the overflow lands before the last byte, so `strtol`'s clamp leaves
        // digits to skip; `LONG_MAX`/`LONG_MIN` truncate to -1 / 0 in the `int` conversion.
        ("tune.stick-counters 92233720368547758080", Some("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -1)")),
        ("tune.stick-counters -92233720368547758080", None), // LONG_MIN truncates to 0: valid
    ];
    let mut wrong = Vec::new();
    for (value, want) in cases {
        match load(Some(value), &[]) {
            Ok(_) => {
                if want.is_some() {
                    wrong.push(format!("{value}: loaded, wanted {want:?}"));
                }
            }
            Err(e) if want.is_some_and(|w| e.contains(w)) => {}
            Err(e) => wrong.push(format!("{value}: {e:?} lacks {want:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The no-argument form disabled the counters, like `0`.
    let err = load(Some("tune.stick-counters"), &["http-request track-sc0 src"])
        .unwrap_err();
    assert!(err.contains("0 track-sc number not usable"), "{err:?}");
}

/// `track-sc*` refused for a counter at or past the ceiling: `cfg_parse_track_sc_num`.
#[test]
fn track_sc_number_is_checked() {
    let cases: &[(&str, &str)] = &[
        ("tune.stick-counters 0", "http-request track-sc0 src"),
        ("tune.stick-counters 0", "tcp-request connection track-sc0 src"),
        ("tune.stick-counters 0", "tcp-request content track-sc0 src"),
        ("tune.stick-counters 0", "tcp-request session track-sc0 src"),
        ("tune.stick-counters 0", "http-request track-sc2 src"),
        ("tune.stick-counters 1", "http-request track-sc1 src"),
        ("tune.stick-counters 1", "tcp-request session track-sc1 src"),
        ("tune.stick-counters 2", "http-request track-sc2 src"),
    ];
    let mut wrong = Vec::new();
    for (g, rule) in cases {
        let tok = rule.split_whitespace().find(|w| w.starts_with("track-sc")).unwrap();
        let (num, cnt) = (tok.strip_prefix("track-sc").unwrap(), g.split_whitespace().last().unwrap());
        let cnt: u32 = cnt.parse().unwrap();
        let want = if cnt == 0 {
            format!("{num} track-sc number not usable, stick-counters are disabled by tune.stick-counters")
        } else {
            format!("{num} track-sc number exceeding {} (tune.stick-counters-1) value", cnt - 1)
        };
        match load(Some(g), &[rule]) {
            Ok(_) => wrong.push(format!("{g} + {rule}: loaded")),
            Err(e) if e.contains(&want) => {}
            Err(e) => wrong.push(format!("{g} + {rule}: {e:?} lacks {want:?}")),
        }
    }
    // `track-sc0` stays valid under any non-zero ceiling.
    assert!(load(Some("tune.stick-counters 1"), &["http-request track-sc0 src"]).is_ok());
    assert!(load(Some("tune.stick-counters 3"), &["tcp-request connection track-sc2 src"]).is_ok());
    assert!(load(None, &["tcp-request content track-sc2 src"]).is_ok());
}

/// The `sc-*` actions: `parse_inc_gpc`, `parse_set_gpt` and `parse_add_gpc`. A disabled
/// counter ceiling refuses the `inc` and `gpt` forms before anything else (`Cannot use
/// '<token>', ...`), and the over-ceiling forms report the max allowed ID; `sc-add-gpc`
/// has no early refusal and reports the ceiling minus one, `-1` when disabled.
#[test]
fn sc_actions_respect_the_ceiling() {
    let disabled: &[&str] = &[
        "http-request sc-inc-gpc0(0)",
        "http-request sc-inc-gpc0",
        "http-request sc-inc-gpc1(0)",
        "http-request sc-set-gpt0(0) 1",
        "http-request sc-set-gpt0 1",
        "http-request sc-inc-gpc(0,0)",
        "http-request sc-set-gpt(0,0) 1",
        "tcp-request session sc-inc-gpc0(0)",
    ];
    let mut wrong = Vec::new();
    for rule in disabled {
        // The action token: the first word naming the action, not the `session` phase.
        let tok = rule
            .split_whitespace()
            .find(|w| w.starts_with("sc-inc") || w.starts_with("sc-add") || w.starts_with("sc-set"))
            .unwrap();
        let want = format!("Cannot use '{tok}', stick-counters are disabled via tune.stick-counters");
        match load(Some("tune.stick-counters 0"), &[rule]) {
            Ok(_) => wrong.push(format!("{rule}: loaded")),
            Err(e) if e.contains(&want) => {}
            Err(e) => wrong.push(format!("{rule}: {e:?} lacks {want:?}")),
        }
    }
    // `sc-add-gpc` has no early refusal: it reports the max allowed ID, `-1` when disabled.
    let add = load(Some("tune.stick-counters 0"), &["http-request sc-add-gpc(0,0) 1"]);
    match add {
        Ok(_) => wrong.push("sc-add-gpc(0,0) with the ceiling at 0: loaded".to_string()),
        Err(e) if e.contains("invalid stick table track ID 'sc-add-gpc(0,0)'. The max allowed ID is -1 (tune.stick-counters)") => {}
        Err(e) => wrong.push(format!("sc-add-gpc(0,0) with the ceiling at 0: {e:?}")),
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// One ceiling at a time, per action form: the max allowed ID is the ceiling minus one.
#[test]
fn sc_actions_report_the_max_allowed_id() {
    let cases: &[(&str, &str, &str)] = &[
        // (ceiling, rule, message)
        ("1", "http-request sc-inc-gpc0(1)", "invalid stick table track ID. The max allowed ID is 0 (tune.stick-counters)"),
        ("1", "http-request sc-set-gpt0(1) 1", "invalid stick table track ID 'sc-set-gpt0(1)'. The max allowed ID is 0"),
        ("1", "http-request sc-inc-gpc(0,1)", "invalid stick table track ID 'sc-inc-gpc(0,1)'. The max allowed ID is 0 (tune.stick-counters)"),
        ("1", "http-request sc-add-gpc(0,1) 1", "invalid stick table track ID 'sc-add-gpc(0,1)'. The max allowed ID is 0 (tune.stick-counters)"),
        ("1", "http-request sc-set-gpt(0,1) 1", "invalid stick table track ID 'sc-set-gpt(0,1)'. The max allowed ID is 0"),
        ("2", "http-request sc-inc-gpc0(2)", "invalid stick table track ID. The max allowed ID is 1 (tune.stick-counters)"),
        ("2", "http-request sc-set-gpt0(2) 1", "invalid stick table track ID 'sc-set-gpt0(2)'. The max allowed ID is 1"),
        ("2", "http-request sc-inc-gpc(5,2)", "invalid stick table track ID 'sc-inc-gpc(5,2)'. The max allowed ID is 1 (tune.stick-counters)"),
        ("2", "http-request sc-add-gpc(5,2) 1", "invalid stick table track ID 'sc-add-gpc(5,2)'. The max allowed ID is 1 (tune.stick-counters)"),
        ("2", "http-request sc-set-gpt(5,2) 1", "invalid stick table track ID 'sc-set-gpt(5,2)'. The max allowed ID is 1"),
    ];
    let mut wrong = Vec::new();
    for (ceiling, rule, want) in cases {
        match load(Some(&format!("tune.stick-counters {ceiling}")), &[rule]) {
            Ok(_) => wrong.push(format!("{rule}: loaded")),
            Err(e) if e.contains(want) => {}
            Err(e) => wrong.push(format!("{rule}: {e:?} lacks {want:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The default ceiling is 3 (Alcyon's slots): the over-ceiling legacy forms report the
/// max allowed ID, 2, and the fetches are not checked at parse time.
#[test]
fn default_ceiling_and_fetches() {
    let inc = load(None, &["http-request sc-inc-gpc0(99)"]);
    match inc {
        Ok(_) => panic!("sc-inc-gpc0(99) loaded"),
        Err(e) => assert!(e.contains("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"), "{e:?}"),
    }
    let gpt = load(None, &["http-request sc-set-gpt0(99) 1"]);
    match gpt {
        Ok(_) => panic!("sc-set-gpt0(99) loaded"),
        Err(e) => assert!(e.contains("invalid stick table track ID 'sc-set-gpt0(99)'. The max allowed ID is 2"), "{e:?}"),
    }
    // Sample fetches do not check the ceiling at parse time.
    assert!(load(Some("tune.stick-counters 1"), &["http-request deny if { sc1_conn_cnt gt 0 }"]).is_ok());
    assert!(load(Some("tune.stick-counters 0"), &["http-request deny if { sc2_conn_cnt gt 0 }"]).is_ok());
}


/// A bare `track-sc<n>` line: the `other` arm of `parse_track_rule`, which is the
/// only way a slot past 2 reaches the stick rules.
#[test]
fn stick_track_sc_any_slot_parses() {
    let cases: &[(&str, u8)] = &[
        ("track-sc0", 0),
        ("track-sc1", 1),
        ("track-sc2", 2),
        ("track-sc3", 3),
        ("track-sc9", 9),
        ("track-sc100", 100),
    ];
    for (kw, slot) in cases {
        let rule = format!("{kw} src");
        let cfg = load(Some("tune.stick-counters 100"), &[&rule])
            .unwrap_or_else(|e| panic!("{kw}: {e}"));
        let frontend = &cfg.frontends[0];
        let found = frontend.stick_rules.iter().any(|r| match r.rule_type {
            alcyon_config::ast::stick::StickRuleType::TrackSc(n) => n == *slot,
            _ => false,
        });
        assert!(found, "{kw}: no stick rule with slot {slot} in {cfg:?}");
    }
}


/// A `track-sc` keyword that is not a number is refused, like HAProxy's `unknown keyword`.
#[test]
fn garbage_track_sc_keyword_is_refused() {
    for kw in ["track-sc", "track-scabc", "track-sc3x"] {
        let rule = format!("{kw} src");
        let err = load(Some("tune.stick-counters 100"), &[&rule]).unwrap_err();
        assert!(err.contains(&format!("unknown keyword '{kw}'")), "{kw}: {err}");
    }
}
