// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See the file
// LICENSE for details.

//! Preloading the `global stats-file <path>` counters at startup.
//!
//! `HAProxy` can `dump stats-file` to a file and, at the next start, preload the
//! counters listed there (see `src/stats-file.c`). Only objects that have a
//! `guid` (frontends, backends and servers) are written and preloaded. This module
//! mirrors `apply_stats_file` + `parse_header_line` + `parse_stat_line` + `load_ctr`:
//! the file is read once at startup, after the counters exist and before any traffic,
//! and the values land in the exact counters that `show stat` computes.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use crate::engine::Proxy;
use alcyon_config::Config;

/// The `guid` column names each section's counters accept. A column that is not valid
/// for the section is skipped (as `HAProxy` does with `STATS_PX_CAP_*`).
const FE_COLS: &[&str] = &[
    "stot",
    "bin",
    "bout",
    "hrsp_1xx",
    "hrsp_2xx",
    "hrsp_3xx",
    "hrsp_4xx",
    "hrsp_5xx",
    "hrsp_other",
    "req_tot",
];

const BE_COLS: &[&str] = &[
    "stot",
    "bin",
    "bout",
    "hrsp_1xx",
    "hrsp_2xx",
    "hrsp_3xx",
    "hrsp_4xx",
    "hrsp_5xx",
    "hrsp_other",
    "req_tot",
    "lbtot",
    "econ",
    "cli_abrt",
];

/// The section the current stats-file header selects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Domain {
    Unset,
    Fe,
    Be,
}

/// The object a `guid` names (resolved against the running proxies).
#[derive(Clone, Copy)]
enum Target {
    /// Proxy `i` (a frontend or a backend).
    Proxy(usize),
    /// Server `slot` of proxy `i`.
    Server(usize, usize),
    /// Listener `idx` (of `li_rows`) of proxy `i`.
    Listener(usize, usize),
}

/// Preload the counters listed in the global `stats-file` into the proxies' counters.
///
/// Runs once at startup, after the counters exist and before any traffic (see
/// `engine.rs::build_shared_state`). Mirrors `apply_stats_file`: only objects with a
/// `guid` are loaded, unknown sections are skipped, and each warning matches
/// `src/stats-file.c`.
pub fn apply(config: &Config, proxies: &mut [Proxy]) {
    let path = match config.global.as_ref().and_then(|g| g.stats_file.as_deref()) {
        Some(p) if !p.is_empty() => p,
        _ => return,
    };

    // `HAProxy` reports "cannot open file" for any unreadable path (P10).
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => {
            crate::stderr_line!(
                "[WARNING]  ({}) : config: Can't load stats-file '{}': cannot open file.",
                std::process::id(),
                path,
            );
            return;
        }
    };

    // Map each registered `guid` to the object it names, so data lines land in the
    // right counters. Built once at startup.
    let mut guids: HashMap<String, Target> = HashMap::new();
    for (i, p) in proxies.iter().enumerate() {
        if let Some(g) = &p.ids.guid {
            guids.insert(g.to_string(), Target::Proxy(i));
        }
        for (slot, g) in p.ids.srv.guids() {
            guids.insert(g.to_string(), Target::Server(i, *slot as usize));
        }
        if let Some(rows) = p.ids.li_rows.as_deref() {
            for (idx, row) in rows.iter().enumerate() {
                if let Some(g) = &row.guid {
                    guids.insert(g.to_string(), Target::Listener(i, idx));
                }
            }
        }
    }

    let mut domain = Domain::Unset;
    // Columns of the current header, by position: `Some(name)` for a column valid for
    // the section, `None` for a column that is unknown or invalid for the section.
    let mut cols: Vec<Option<&str>> = Vec::new();
    let mut valid_format = false;

    for (linenum, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }

        if line.starts_with('#') {
            match parse_header(line, &mut domain, &mut cols) {
                Ok(()) => valid_format = true,
                Err(()) => {
                    if valid_format {
                        crate::stderr_line!(
                            "[WARNING]  ({}) : config: Ignored stats-file header line '{}' in file '{}'.",
                            std::process::id(),
                            linenum + 1,
                            path,
                        );
                    } else {
                        crate::stderr_line!(
                            "[WARNING]  ({}) : config: Invalid stats-file format in file '{}'.",
                            std::process::id(),
                            path,
                        );
                        break;
                    }
                }
            }
        } else if domain != Domain::Unset {
            if parse_stat_line(line, domain, &guids, &proxies, cols.as_slice()) {
                crate::stderr_line!(
                    "[WARNING]  ({}) : config: Ignored stats-file line {} in file '{}'.",
                    std::process::id(),
                    linenum + 1,
                    path,
                );
            }
        } else if !valid_format {
            crate::stderr_line!(
                "[WARNING]  ({}) : config: Invalid stats-file format in file '{}'.",
                std::process::id(),
                path,
            );
            break;
        }
    }
}

/// Parse a header line. On success returns `Ok(())` and updates `domain`/`cols`; on a
/// malformed header (missing trailing comma, `guid` not the first column of an FE/BE
/// header) returns `Err(())` and leaves `domain` unset.
fn parse_header<'a>(
    line: &'a str,
    domain: &mut Domain,
    cols: &mut Vec<Option<&'a str>>,
) -> Result<(), ()> {
    // `line` is non-empty (the caller skips blank lines).
    let last = line.chars().last().ok_or(())?;
    let mut parts = line.splitn(2, ' ');
    let token = parts.next().unwrap_or("");
    let after_space = parts.next().unwrap_or("");

    // A header line is valid if: a space delimiter is found and the first token is
    // several chars, and the last character is a comma separator.
    if after_space.is_empty() || token.len() == 1 || last != ',' {
        *domain = Domain::Unset;
        return Err(());
    }

    let dom = if token == "#fe" {
        Domain::Fe
    } else if token == "#be" {
        Domain::Be
    } else {
        Domain::Unset
    };

    // Remove the `guid` field: the first column must be `guid` for FE/BE domains.
    let mut comma = after_space.splitn(2, ',');
    let guid_token = comma.next().unwrap_or("");
    let after_guid = comma.next().unwrap_or("");
    if guid_token != "guid" && (dom == Domain::Fe || dom == Domain::Be) {
        *domain = Domain::Unset;
        return Err(());
    }

    // Unknown domain: following lines are ignored until the next header. The current
    // domain and columns are left untouched.
    if dom == Domain::Unset {
        return Ok(());
    }

    // Build the column matrix: each name that is valid for the section is kept,
    // everything else (unknown or invalid for the section) is skipped.
    let valid = if dom == Domain::Fe { FE_COLS } else { BE_COLS };
    *cols = after_guid
        .split(',')
        .map(|name| if valid.contains(&name) { Some(name) } else { None })
        .collect();
    *domain = dom;
    Ok(())
}

/// Parse a data line. Returns `true` if it should be reported as
/// "Ignored stats-file line", `false` if it was loaded or silently skipped.
fn parse_stat_line(
    line: &str,
    domain: Domain,
    guids: &HashMap<String, Target>,
    proxies: &[Proxy],
    cols: &[Option<&str>],
) -> bool {
    let mut parts = line.splitn(2, ',');
    let guid = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");

    // A guid that is not a valid name is ignored with a warning.
    if !guid_is_valid(guid) {
        return true;
    }

    // An unknown guid is skipped silently.
    let target = match guids.get(guid) {
        Some(t) => *t,
        None => return false,
    };

    let values: Vec<&str> = rest.split(',').collect();

    match target {
        Target::Proxy(i) => {
            let p = &proxies[i];
            if domain == Domain::Fe {
                // A backend-only proxy in `#fe` is skipped silently.
                if !p.has_frontend {
                    return false;
                }
                load_proxy_counts(p, Domain::Fe, cols, &values);
            } else {
                // `domain` is always `Domain::Be` here: `parse_stat_line` is only called
                // once a valid `#fe`/`#be` header has set the domain.
                if !p.has_backend {
                    return false;
                }
                load_proxy_counts(p, Domain::Be, cols, &values);
            }
        }
        Target::Server(i, slot) => {
            // A server in a non-`#be` section is ignored with a warning.
            if domain != Domain::Be {
                return true;
            }
            load_server_counts(&proxies[i], slot, cols, &values);
        }
        Target::Listener(i, idx) => {
            // A listener in a non-`#fe` section is ignored with a warning.
            if domain != Domain::Fe {
                return true;
            }
            load_listener_counts(&proxies[i], idx, cols, &values);
        }
    }
    false
}

/// Load the matched counters of a listener's row. The listener's `stot` is derived from
/// `cum_conn` (minus failed handshakes and denied connections, see `stats.rs`), so it is
/// preloaded into `cum_conn`; `bin`/`bout` land in `req_in`/`res_in`. Columns the listener
/// does not track (the `hrsp_*` and `req_tot`) are skipped, as `HAProxy` does with
/// counters it does not keep.
fn load_listener_counts(p: &Proxy, idx: usize, cols: &[Option<&str>], values: &[&str]) {
    let Some(rows) = p.ids.li_rows.as_deref() else { return };
    let Some(row) = rows.get(idx) else { return };
    let li = &row.counters;
    for (i, value) in values.iter().enumerate() {
        let Some(col) = cols.get(i).and_then(|c| *c) else { continue };
        if value.is_empty() {
            continue;
        }
        if col == "stot" {
            if let Ok(v) = value.parse::<u64>() {
                li.cum_conn.store(v, Ordering::Relaxed);
            }
            continue;
        }
        if col == "bin" {
            if let Ok(v) = value.parse::<u64>() {
                li.req_in.store(v, Ordering::Relaxed);
            }
            continue;
        }
        if col == "bout" {
            if let Ok(v) = value.parse::<u64>() {
                li.res_in.store(v, Ordering::Relaxed);
            }
            continue;
        }
    }
}

/// Whether `guid` is a valid guid name (mirrors `guid_is_valid_fmt` in `src/guid.c`).
fn guid_is_valid(guid: &str) -> bool {
    if guid.is_empty() || guid.len() > 127 {
        return false;
    }
    guid.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-'))
}

/// Load the matched counters of a frontend/backend proxy's `fe`/`be` row.
fn load_proxy_counts(p: &Proxy, domain: Domain, cols: &[Option<&str>], values: &[&str]) {
    let c = p.txn_counters();
    let hot = if domain == Domain::Fe { &c.fe.hot } else { &c.be.hot };

    for (i, value) in values.iter().enumerate() {
        let Some(col) = cols.get(i).and_then(|c| *c) else { continue };
        if value.is_empty() {
            continue;
        }
        if domain == Domain::Fe && col == "stot" {
            // The frontend's `stot` is derived from `cum_conn` (minus failed handshakes and
            // denied connections, see `stats.rs`), not from the frontend hot row, so preload
            // it into `cum_conn`.
            if let Ok(v) = value.parse::<u64>() {
                p.counters().cum_conn.store(v, Ordering::Relaxed);
            }
            continue;
        }
        if col == "econ" {
            // The backend's `econ` is the connection-failure count.
            if domain == Domain::Be {
                if let Ok(v) = value.parse::<u64>() {
                    p.counters().failed_conn.store(v, Ordering::Relaxed);
                }
            }
            continue;
        }
        load_counter(col, value, hot);
    }
}

/// Load the matched counters of a server's row.
fn load_server_counts(p: &Proxy, slot: usize, cols: &[Option<&str>], values: &[&str]) {
    let c = p.txn_counters();
    let Some(txn) = c.srv.get(slot) else { return };
    let hot = &txn.hot;

    for (i, value) in values.iter().enumerate() {
        let Some(col) = cols.get(i).and_then(|c| *c) else { continue };
        if value.is_empty() {
            continue;
        }
        if col == "econ" {
            // The server's `econ` is its connection-failure count.
            if let Ok(v) = value.parse::<u64>() {
                p.srv_set().bump_retr(slot, (0, 0, v));
            }
            continue;
        }
        load_counter(col, value, hot);
    }
}

/// Load a single counter by column name, returning `true` when the counter was set
/// (and the value was fully numeric), `false` otherwise (mirrors `load_ctr`: the
/// whole token must be a number).
fn load_counter(col: &str, value: &str, hot: &crate::statcnt::HotRow) -> bool {
    let Ok(v) = value.parse::<u64>() else {
        return false;
    };
    match col {
        "stot" => {
            hot.stot.store(v, Ordering::Relaxed);
            true
        }
        "bin" => {
            hot.bin.store(v, Ordering::Relaxed);
            true
        }
        "bout" => {
            hot.bout.store(v, Ordering::Relaxed);
            true
        }
        "hrsp_1xx" => {
            hot.hrsp[0].store(v, Ordering::Relaxed);
            true
        }
        "hrsp_2xx" => {
            hot.hrsp[1].store(v, Ordering::Relaxed);
            true
        }
        "hrsp_3xx" => {
            hot.hrsp[2].store(v, Ordering::Relaxed);
            true
        }
        "hrsp_4xx" => {
            hot.hrsp[3].store(v, Ordering::Relaxed);
            true
        }
        "hrsp_5xx" => {
            hot.hrsp[4].store(v, Ordering::Relaxed);
            true
        }
        "hrsp_other" => {
            hot.hrsp[5].store(v, Ordering::Relaxed);
            true
        }
        "lbtot" => {
            hot.lbtot.store(v, Ordering::Relaxed);
            true
        }
        "cli_abrt" => {
            hot.cli_abrt.store(v, Ordering::Relaxed);
            true
        }
        // `econ` is handled by the caller and `req_tot` is a derived value, so neither
        // is loaded here; any other column name is ignored.
        _ => false,
    }
}
// Dump section: `dump stats-file`.

const DUMP_FE_COLS: &[&str] = &[
    "stot", "bin", "bout", "dreq", "dresp", "ereq", "rate",
    "hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other",
    "req_rate", "req_tot", "comp_in", "comp_out", "comp_byp", "comp_rsp",
    "conn_rate", "conn_tot", "intercepted", "dcon", "dses", "wrew",
    "cache_lookups", "cache_hits", "eint", "h1sess", "h2sess", "h3sess",
    "req_other", "h1req", "h2req", "h3req",
    "reqbin", "reqbout", "resbin", "resbout", "cache_hint_hits",
];

const DUMP_BE_COLS: &[&str] = &[
    "stot", "bin", "bout", "dreq", "dresp", "econ", "eresp", "wretr", "wredis",
    "chkfail", "chkdown", "lastchg", "lbtot", "rate",
    "hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other",
    "hanafail", "req_tot", "cli_abrt", "srv_abrt",
    "comp_in", "comp_out", "comp_byp", "comp_rsp",
    "lastsess", "wrew", "connect", "reuse",
    "cache_lookups", "cache_hits", "eint",
    "reqbin", "reqbout", "resbin", "resbout", "cache_hint_hits",
];

fn sum_stats(p: &Proxy, f: impl Fn(&crate::engine::ProxyStats) -> u64) -> u64 {
    p.stats.iter().map(f).sum()
}
/// Format one `#fe` row: `<guid>,<val>,...,` with a trailing comma.
fn fe_row(p: &Proxy, guid: &str) -> String {
    let n = crate::statcnt::snapshot(p, crate::statcnt::FE);
    let cum_conn = sum_stats(p, |s| s.cum_conn.load(Ordering::Relaxed));
    let failed_hs = sum_stats(p, |s| s.ssl_failed_hs.load(Ordering::Relaxed));
    let denied_conn = sum_stats(p, |s| s.denied_conn.load(Ordering::Relaxed));
    let denied_req = sum_stats(p, |s| s.denied_req.load(Ordering::Relaxed));
    let denied_resp = sum_stats(p, |s| s.denied_resp.load(Ordering::Relaxed));
    let intercepted = sum_stats(p, |s| s.intercepted_req.load(Ordering::Relaxed));
    let denied_sess = sum_stats(p, |s| s.denied_sess.load(Ordering::Relaxed));
    let rate = sum_stats(p, |s| s.fe_sess_rate.rate());
    let req_rate = sum_stats(p, |s| s.fe_req_rate.rate());
    let conn_rate = sum_stats(p, |s| s.fe_conn_rate.rate());
    let stot = cum_conn.saturating_sub(failed_hs).saturating_sub(denied_conn);
    let values = [
        stot,
        n.bin,
        n.bout,
        denied_req,
        denied_resp,
        n.ereq,
        rate,
        n.hrsp[0],
        n.hrsp[1],
        n.hrsp[2],
        n.hrsp[3],
        n.hrsp[4],
        n.hrsp[5],
        req_rate,
        n.req_tot,
        0,
        0,
        0,
        0,
        conn_rate,
        cum_conn,
        intercepted,
        denied_conn,
        denied_sess,
        0,
        0,
        0,
        n.eint,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        n.bin,
        n.bin.wrapping_add(n.req_out_d),
        n.bout,
        n.bout.wrapping_add(n.res_out_d),
        0,
    ];
    let mut row = String::with_capacity(128);
    row.push_str(guid);
    for v in values {
        row.push(',');
        row.push_str(&v.to_string());
    }
    row.push(',');
    row.push('\n');
    row
}
/// Format one `#be` row: `<guid>,<val>,...,` with a trailing comma.
fn be_row(p: &Proxy, guid: &str, n: &crate::statcnt::Snapshot, c: Option<&crate::statcnt::TxnCounters>, econ: u64, wretr: u64, wredis: u64, extra_resp: u64) -> String {
    let denied_req = sum_stats(p, |s| s.denied_req.load(Ordering::Relaxed));
    let denied_resp = sum_stats(p, |s| s.denied_resp.load(Ordering::Relaxed));
    let lastchg = c.map(|c| crate::statcnt::TxnCounters::since_secs(c.last_chg.load(Ordering::Relaxed)).unwrap_or(0)).unwrap_or(0);
    let lastsess = crate::statcnt::TxnCounters::since_secs(n.last_sess).unwrap_or(0);
    let values = [
        n.stot,
        n.bin,
        n.bout,
        denied_req,
        denied_resp.wrapping_add(extra_resp),
        econ,
        n.eresp,
        wretr,
        wredis,
        0,
        c.map(|c| c.chkdown.load(Ordering::Relaxed)).unwrap_or(0),
        lastchg,
        n.lbtot,
        n.rate,
        n.hrsp[0],
        n.hrsp[1],
        n.hrsp[2],
        n.hrsp[3],
        n.hrsp[4],
        n.hrsp[5],
        0,
        n.req_tot,
        n.cli_abrt,
        n.srv_abrt,
        0,
        0,
        0,
        0,
        lastsess,
        0,
        n.connect,
        n.reuse,
        0,
        0,
        n.eint,
        n.bin,
        n.bin.wrapping_add(n.req_out_d),
        n.bout,
        n.bout.wrapping_add(n.res_out_d),
        0,
    ];
    let mut row = String::with_capacity(128);
    row.push_str(guid);
    for v in values {
        row.push(',');
        row.push_str(&v.to_string());
    }
    row.push(',');
    row.push('\n');
    row
}
/// Emit the `#fe` section: the header, then one row per frontend that carries a `guid`.
fn dump_fe(proxies: &[&Proxy], out: &mut String) {
    out.push_str("#fe guid,");
    for col in DUMP_FE_COLS {
        out.push_str(col);
        out.push(',');
    }
    out.push('\n');
    for p in proxies {
        if !p.has_frontend {
            continue;
        }
        let Some(guid) = p.ids.guid.as_deref() else { continue };
        out.push_str(&fe_row(p, guid));
    }
}

/// Emit the `#be` section: the header, then one row per server that carries a `guid`,
/// then one row per backend that carries a `guid`.
fn dump_be(proxies: &[&Proxy], out: &mut String) {
    out.push_str("#be guid,");
    for col in DUMP_BE_COLS {
        out.push_str(col);
        out.push(',');
    }
    out.push('\n');
    for p in proxies {
        if !p.has_backend {
            continue;
        }
        for (slot, guid) in p.ids.srv.guids() {
            let n = crate::statcnt::snapshot(p, crate::statcnt::SRV + *slot as usize);
            let c = p.srv_counters_if_init(*slot as usize);
            let (wretr, wredis, econ) = p.srv_set().retr(*slot as usize);
            out.push_str(&be_row(p, guid, &n, c, econ, wretr, wredis, 0));
        }
        let Some(guid) = p.ids.guid.as_deref() else { continue };
        let c = &p.txn_counters().be;
        let n = crate::statcnt::snapshot(p, crate::statcnt::BE);
        let failed_conn = sum_stats(p, |s| s.failed_conn.load(Ordering::Relaxed));
        let retries = sum_stats(p, |s| s.retries_count.load(Ordering::Relaxed));
        let redispatches = sum_stats(p, |s| s.redispatches.load(Ordering::Relaxed));
        out.push_str(&be_row(p, guid, &n, Some(c), failed_conn, retries, redispatches, 0));
    }
}

/// Emit the `dump stats-file` output for every proxy with a `guid`.
pub fn dump(proxies: &[&Proxy]) -> String {
    let mut out = String::new();
    dump_fe(proxies, &mut out);
    out.push('\n');
    dump_be(proxies, &mut out);
    out
}
