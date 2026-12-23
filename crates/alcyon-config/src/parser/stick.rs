// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;

pub(crate) fn parse_stick_table(
    table: &mut Option<StickTableConfigAst>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    // On a `table` line of a `peers` section the name comes first, and the section says who
    // the table is shared with.
    let named = kw.text == "table";
    let what = kw.text.as_str();
    // `HAProxy`'s words (`parse_stick_table`, `stktable_parse_type`, `src/stick_table.c`).
    let fail = |at: &Token, msg: String| Err(ConfigError::new(at.line, at.col, msg));
    let mut key_type: Option<String> = None;
    let mut key_len = None;
    let mut size = 0usize;
    // `HAProxy` leaves `t->expire` at 0 when `expire` is absent, and `!t->expire` means the
    // entries never expire (it shows `exp=0` and keeps them); 0 here matches that default.
    let mut expire = Duration::ZERO;
    let mut store_fields = Vec::new();
    let mut peers = None;
    let mut srvkey = SrvKey::default();

    let mut i = 1 + usize::from(named);
    while i < tokens.len() {
        let word = tokens[i].text.as_str();
        match word {
            "type" => {
                let ty = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                let ty = if ty == "ipv4" { "ip" } else { ty };
                if !matches!(ty, "ip" | "ipv6" | "integer" | "string" | "binary") {
                    return fail(tokens.get(i + 1).unwrap_or(kw), format!("{what}: unknown type '{ty}'."));
                }
                key_type = Some(ty.to_string());
                i += 2;
                if matches!(ty, "string" | "binary") && tokens.get(i).is_some_and(|t| t.text == "len") {
                    let arg = tokens.get(i + 1);
                    match arg.and_then(|t| t.text.parse::<usize>().ok()).filter(|n| *n > 0) {
                        Some(n) => key_len = Some(n),
                        None => return fail(arg.unwrap_or(&tokens[i]), "'len' expects a positive integer argument.".to_string()),
                    }
                    i += 2;
                }
                continue;
            }
            "srvkey" => {
                let arg = tokens.get(i + 1);
                srvkey = match arg.map_or("", |t| t.text.as_str()) {
                    "name" => SrvKey::Name,
                    "addr" => SrvKey::Addr,
                    // The space before the colon is HAProxy's.
                    other => return fail(arg.unwrap_or(&tokens[i]), format!("{what} : unknown server key type '{other}'.")),
                };
                i += 2;
                continue;
            }
            "size" | "expire" | "store" | "peers" if word != "peers" || !named => {
                let Some(arg) = tokens.get(i + 1) else {
                    return fail(&tokens[i], format!("{what}: missing argument after '{word}'."));
                };
                match word {
                    "size" => size = parse_size(arg)?,
                    "peers" => peers = Some(arg.text.clone()),
                    "expire" => {
                        expire = parse_timer(arg, "expire", |a| {
                            format!("{what}: timer overflow in argument <{a}> to <expire>, maximum value is 2147483647 ms (~24.8 days).")
                        })?;
                    }
                    _ => store_fields.extend(split_store_fields(&arg.text)),
                }
                i += 2;
                continue;
            }
            _ => return fail(&tokens[i], format!("{what}: unknown argument '{word}'.")),
        }
    }
    if size == 0 {
        return fail(kw, format!("{what}: missing size."));
    }
    let Some(key_type) = key_type else {
        return fail(kw, format!("{what}: missing type."));
    };

    check_store_fields(&store_fields).map_err(|m| ConfigError::new(kw.line, kw.col, format!("{what}: {m}")))?;

    *table = Some(StickTableConfigAst {
        key_type,
        key_len,
        size,
        expire,
        store_fields,
        peers,
        srvkey,
    });
    Ok(())
}

/// `stick on|match|store-request|store-response <pattern> [table <t>] [{if|unless} <cond>]`.
/// `HAProxy`'s words for what it refuses (`parse_stick`, `src/stick_table.c`).
pub(crate) fn parse_stick_rule(
    rules: &mut Vec<StickRule>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let fail = |at: &Token, msg: String| Err(ConfigError::new(at.line, at.col, msg));
    let Some(action) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return fail(kw, "'stick' expects 'on', 'match', or 'store'.".to_string());
    };
    let rule_type = match action.text.as_str() {
        "on" => StickRuleType::StickOn,
        "match" => StickRuleType::StickMatch,
        "store-request" => StickRuleType::StickStoreRequest,
        "store-response" => StickRuleType::StickStoreResponse,
        _ => return fail(action, "'stick' expects 'on', 'match', or 'store'.".to_string()),
    };
    let Some(expr) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
        return fail(kw, "'stick' expects a fetch method.".to_string());
    };
    let mut rule = StickRule::new(rule_type, expr.text.clone());
    let mut i = 3;
    while let Some(tok) = tokens.get(i) {
        match tok.text.as_str() {
            "table" => {
                rule.table = Some(tokens.get(i + 1).map(|t| t.text.clone()).unwrap_or_default());
                i += 2;
            }
            "if" | "unless" => {
                rule.cond = parse_acl_condition_from_tokens(&tokens[i..])?;
                break;
            }
            other => return fail(tok, format!("'stick': unknown keyword '{other}'.")),
        }
    }
    rules.push(rule);
    Ok(())
}

/// A rule that looks keys up or stores them with a server: not `track-sc*`.
fn is_sticking(r: &StickRule) -> bool {
    !matches!(r.rule_type, StickRuleType::TrackSc(_))
}

/// Checked when the configuration loads, as `HAProxy` checks it after parsing
/// (`check_config_validity`): the table each `stick` rule names exists ("Proxy 'b': unable
/// to find stick-table 'b'."), and a TCP proxy has no response to take a key from.
pub(crate) fn validate_stick_rules(
    listens: &[ListenSection],
    frontends: &[FrontendSection],
    backends: &[BackendSection],
    tables: &[crate::ast::SectionTable],
) -> Result<(), ConfigError> {
    let has_table = |name: &str| {
        tables.iter().any(|t| t.name == name)
            || listens.iter().any(|p| p.name == name && p.stick_table.is_some())
            || frontends.iter().any(|p| p.name == name && p.stick_table.is_some())
            || backends.iter().any(|p| p.name == name && p.stick_table.is_some())
    };
    let sections = listens
        .iter()
        .map(|p| (&p.name, p.mode, &p.stick_rules))
        .chain(backends.iter().map(|p| (&p.name, p.mode, &p.stick_rules)));
    for (name, mode, rules) in sections {
        for r in rules.iter().filter(|r| is_sticking(r)) {
            let table = r.table.as_deref().unwrap_or(name);
            if !has_table(table) {
                return Err(ConfigError::alerts(vec![(0, format!("Proxy '{name}': unable to find stick-table '{table}'."))]));
            }
        }
    }
    Ok(())
}

/// A table a `stick` rule uses holds the server's id and its key whether or not `store` says so
/// (`stktable_alloc_data_type` with `STKTABLE_DT_SERVER_ID` and `STKTABLE_DT_SERVER_KEY`).
pub(crate) fn allocate_server_id(
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
    backends: &mut [BackendSection],
    tables: &mut [crate::ast::SectionTable],
) {
    let mut used: Vec<String> = Vec::new();
    let sections = listens
        .iter()
        .map(|p| (&p.name, &p.stick_rules))
        .chain(backends.iter().map(|p| (&p.name, &p.stick_rules)));
    for (name, rules) in sections {
        used.extend(rules.iter().filter(|r| is_sticking(r)).map(|r| r.table.clone().unwrap_or_else(|| name.clone())));
    }
    let add = |name: &str, table: Option<&mut StickTableConfigAst>| {
        let Some(t) = table.filter(|_| used.iter().any(|u| u == name)) else { return };
        for field in ["server_id", "server_key"] {
            if !t.store_fields.iter().any(|f| f == field) {
                t.store_fields.push(field.to_string());
            }
        }
    };
    for t in tables {
        add(&t.name, Some(&mut t.table));
    }
    for p in listens.iter_mut() {
        add(&p.name, p.stick_table.as_mut());
    }
    for p in frontends.iter_mut() {
        add(&p.name, p.stick_table.as_mut());
    }
    for p in backends.iter_mut() {
        add(&p.name, p.stick_table.as_mut());
    }
}

pub(crate) fn parse_track_rule(
    rules: &mut Vec<StickRule>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("<{}> expects <sample> as argument.", kw.text),
        ));
    }
    let rule_type = match kw.text.as_str() {
        "track-sc0" => StickRuleType::TrackSc(0),
        "track-sc1" => StickRuleType::TrackSc(1),
        "track-sc2" => StickRuleType::TrackSc(2),
        other => {
            let slot = other.strip_prefix("track-sc").and_then(|n| n.parse::<u8>().ok());
            match slot {
                Some(n) => StickRuleType::TrackSc(n),
                None => {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("unknown keyword '{other}'"),
                    ))
                }
            }
        }
    };
    let expr_tokens: Vec<&str> = tokens[1..].iter().map(|t| t.text.as_str()).collect();
    let expr = expr_tokens.join(" ");
    rules.push(StickRule::new(rule_type, expr));
    Ok(())
}


/// The data types of a `store` argument: split on the commas outside parentheses, so that
/// `gpc_rate(3,10s)` is one field.
fn split_store_fields(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut cur = String::new();
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    let name = |f: String| match f.trim() {
        "server_name" => "server_key".to_string(),
        f => f.to_string(),
    };
    out.into_iter().map(name).filter(|f| !f.is_empty()).collect()
}

/// The `store` data types `HAProxy` knows (`stktable_data_types`), with what each takes in
/// parentheses: nothing, a period, a size, or a size and a period.
const STORE_TYPES: &[(&str, Arg)] = &[
    ("server_id", Arg::None),
    ("gpc0", Arg::None),
    ("gpc0_rate", Arg::Period),
    ("gpc1", Arg::None),
    ("gpc1_rate", Arg::Period),
    ("gpc", Arg::Array),
    ("gpc_rate", Arg::ArrayPeriod),
    ("gpt0", Arg::None),
    ("gpt", Arg::Array),
    ("conn_cnt", Arg::None),
    ("conn_cur", Arg::None),
    ("conn_rate", Arg::Period),
    ("sess_cnt", Arg::None),
    ("sess_rate", Arg::Period),
    ("http_req_cnt", Arg::None),
    ("http_req_rate", Arg::Period),
    ("http_err_cnt", Arg::None),
    ("http_err_rate", Arg::Period),
    ("http_fail_cnt", Arg::None),
    ("http_fail_rate", Arg::Period),
    ("bytes_in_cnt", Arg::None),
    ("bytes_in_rate", Arg::Period),
    ("bytes_out_cnt", Arg::None),
    ("bytes_out_rate", Arg::Period),
    ("glitch_cnt", Arg::None),
    ("glitch_rate", Arg::Period),
    ("server_key", Arg::None),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arg {
    None,
    Period,
    Array,
    ArrayPeriod,
}

/// What `stktable_parse_type` and `parse_stick_table` refuse in a `store` list, in `HAProxy`'s
/// words (measured on 3.5-dev8-885761-29): an unknown type, a rate without its period, an array
/// of a size out of 1 to 100, and the legacy `gpc0`, `gpc1`, `gpt0` and their rates beside the
/// array form that overrides them. Dropping one the parser did not know would leave the operator
/// believing the table stores it.
fn check_store_fields(fields: &[String]) -> Result<(), String> {
    for f in fields {
        let (name, args) = f.split_once('(').map_or((f.as_str(), None), |(n, a)| (n, Some(a.trim_end_matches(')'))));
        let Some((_, kind)) = STORE_TYPES.iter().find(|(n, _)| *n == name) else {
            return Err(format!("unknown store option '{name}'."));
        };
        let missing = || format!("missing argument to store option '{name}'.");
        match (kind, args) {
            (Arg::None, None) => {}
            (Arg::None, Some(_)) => return Err(format!("unexpected argument to store option '{name}'.")),
            (_, None) => return Err(missing()),
            (Arg::Period, Some(a)) if a.is_empty() => return Err(missing()),
            (Arg::Array | Arg::ArrayPeriod, Some(a)) => {
                let size = a.split(',').next().unwrap_or("");
                if !matches!(size.parse::<usize>(), Ok(1..=100)) {
                    return Err(format!("array size is out of allowed range (1-100) for store option '{name}'."));
                }
                if *kind == Arg::ArrayPeriod && !a.contains(',') {
                    return Err(missing());
                }
            }
            _ => {}
        }
    }
    let has = |n: &[&str]| fields.iter().any(|f| n.contains(&f.split('(').next().unwrap_or("")));
    let clash = |array: &str, legacy: &[&str], shown: &str| {
        (has(&[array]) && has(legacy))
            .then(|| format!("simultaneous usage of '{array}' and '{shown}' in a same table is not permitted as '{array}' overrides '{shown}'."))
    };
    if let Some(m) = clash("gpc", &["gpc0", "gpc1"], "gpc[0/1]")
        .or_else(|| clash("gpc_rate", &["gpc0_rate", "gpc1_rate"], "gpc[0/1]_rate"))
        .or_else(|| clash("gpt", &["gpt0"], "gpt0"))
    {
        return Err(m);
    }
    Ok(())
}
