// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `global` keywords of [`crate::threads`] (T736): `src/thread.c`, `src/cpu_topo.c` and
//! `cfg_parse_global_cpu_map` in `src/cfgparse-global.c`.

use super::warn;
use crate::ast::global::WarnStyle;
use crate::error::ConfigError;
use crate::lexer::Token;
use crate::threads::{CpuSet, KeepDrop, Shards, ThreadConf, CPU_POLICIES, MAX_TGROUPS, MAX_THREADS, MAX_THREADS_PER_GROUP};
use std::collections::BTreeSet;

/// The keywords [`parse`] takes.
pub(super) const KEYWORDS: [&str; 9] = [
    "thread-groups",
    "thread-group",
    "max-threads-per-group",
    "cpu-map",
    "cpu-policy",
    "cpu-affinity",
    "cpu-set",
    "numa-cpu-mapping",
    "tune.listener.default-shards",
];

/// `alertif_too_many_args`: at most `max` arguments.
pub(super) fn too_many(tokens: &[Token], max: usize) -> Result<(), String> {
    tokens.get(max + 1).map_or(Ok(()), |t| Err(format!("'{}' cannot handle unexpected argument '{}'.", tokens[0].text, t.text)))
}

/// A whole argument read by `strtol`: a sign, digits, and nothing else.
fn strtol(arg: &str) -> Option<i64> {
    let digits = arg.strip_prefix(['+', '-']).unwrap_or(arg);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(arg.parse().unwrap_or(if arg.starts_with('-') { i64::MIN } else { i64::MAX }))
}

/// The number that is `tokens[1]`, 1 to `max`, with `HAProxy`'s two messages; `what` is how the
/// second begins.
pub(super) fn number(tokens: &[Token], max: usize, what: &str) -> Result<u32, String> {
    let arg = tokens.get(1).map_or("", |t| t.text.as_str());
    let n = strtol(arg).ok_or_else(|| format!("'{}' passed a missing or unparsable integer value in '{arg}'", tokens[0].text))?;
    u32::try_from(n)
        .ok()
        .filter(|&n| n >= 1 && n as usize <= max)
        .ok_or_else(|| format!("'{}' {what} must be between 1 and {max} (was {n})", tokens[0].text))
}

/// The argument of `shards` (`bind_parse_shards`): `atol`, cut to an `int`.
pub(super) fn shards(arg: &str) -> Result<Shards, String> {
    match arg {
        "" => return Err("missing value".into()),
        "by-thread" => return Ok(Shards::ByThread),
        "by-group" => return Ok(Shards::ByGroup),
        _ => {}
    }
    #[allow(clippy::cast_possible_truncation)]
    let n = super::server_keywords::atol(arg) as i32;
    usize::try_from(n)
        .ok()
        .filter(|n| (1..=MAX_THREADS).contains(n))
        .map(Shards::Count)
        .ok_or_else(|| format!("invalid value {n}, allowed range is 1..{MAX_THREADS} or 'by-thread'"))
}

/// Refuses, in a `global` section after another section, the lines the sizes of everything
/// depend on.
pub(super) fn check_first(tokens: &[Token]) -> Result<(), ConfigError> {
    let kw = &tokens[0];
    let args = match kw.text.as_str() {
        "nbthread" | "thread-groups" => 1,
        "thread-group" => usize::MAX - 1,
        _ => return Ok(()),
    };
    too_many(tokens, args)
        .and_then(|()| Err(format!("'{}' not allowed if a non-global section was previously defined. This parameter must be declared in the first global section", kw.text)))
        .map_err(|msg| ConfigError::new(kw.line, kw.col, msg))
}

pub(super) fn parse(conf: &mut ThreadConf, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "thread-groups" => thread_groups(conf, tokens),
        "thread-group" => thread_group(conf, tokens, kw.line),
        "max-threads-per-group" => max_per_group(conf, tokens),
        "cpu-map" => cpu_map(conf, tokens),
        "cpu-policy" => cpu_policy(conf, tokens),
        "cpu-affinity" => cpu_affinity(conf, tokens),
        "cpu-set" => cpu_set(conf, tokens),
        "tune.listener.default-shards" => default_shards(conf, tokens),
        _ => too_many(tokens, 0).map(|()| conf.no_numa_mapping = false),
    }
    .map_err(|msg| ConfigError::new(kw.line, kw.col, msg))
}

/// `cfg_parse_tune_listener_shards`.
fn default_shards(conf: &mut ThreadConf, tokens: &[Token]) -> Result<(), String> {
    too_many(tokens, 1)?;
    conf.default_shards = Some(match tokens.get(1).map_or("", |t| t.text.as_str()) {
        "by-process" => Shards::Count(1),
        "by-group" => Shards::ByGroup,
        "by-thread" => Shards::ByThread,
        other => return Err(format!("'{}' expects either 'by-process', 'by-group', or 'by-thread' but got '{other}'.", tokens[0].text)),
    });
    Ok(())
}

fn thread_groups(conf: &mut ThreadConf, tokens: &[Token]) -> Result<(), String> {
    too_many(tokens, 1)?;
    conf.groups = Some(number(tokens, MAX_TGROUPS, "value")?);
    Ok(())
}

fn max_per_group(conf: &mut ThreadConf, tokens: &[Token]) -> Result<(), String> {
    too_many(tokens, 1)?;
    let arg = tokens.get(1).map_or("", |t| t.text.as_str());
    let n = strtol(arg).and_then(|n| u32::try_from(n).ok()).filter(|&n| n as usize <= MAX_THREADS_PER_GROUP).ok_or_else(|| {
        format!("'max-threads-per-group' value must be an integer between 1 and {MAX_THREADS_PER_GROUP},  got '{arg}'")
    })?;
    // 0 passes and is the same as no line.
    conf.max_per_group = (n > 0).then_some(n);
    Ok(())
}

/// `thread-group <group> [<thread>[-<thread>]...]`. (`HAProxy` 3.6-dev1 drops the threads of an
/// earlier line for the same group starting one too low, and counts a range below an earlier one
/// wrong; here both do what the documentation says.)
fn thread_group(conf: &mut ThreadConf, tokens: &[Token], line: usize) -> Result<(), String> {
    let group = number(tokens, MAX_TGROUPS, "thread-group number")?;
    let warn = |text: String| warn::push(line, WarnStyle::Spaced, &text);
    if conf.assigned.values().any(|&g| g == group - 1) {
        warn(format!("'thread-group {group}' was already defined and will be overridden."));
        conf.assigned.retain(|_, g| *g != group - 1);
    }
    let mut mine = BTreeSet::new();
    for t in &tokens[2..] {
        let (low, high) = t.text.split_once('-').unwrap_or((&t.text, &t.text));
        let one = |s: &str| strtol(s).and_then(|n| u32::try_from(n).ok()).filter(|&n| n >= 1 && n as usize <= MAX_THREADS);
        let (Some(low), Some(high)) = (one(low), one(high)) else {
            return Err(format!(
                "'thread-group {group}' passed an unparsable or invalid thread number '{}' (valid range is 1 to {MAX_THREADS})",
                t.text
            ));
        };
        for n in low..=high {
            if !mine.insert(n) {
                warn(format!("'thread-group {group}': thread {n} assigned more than once on the same line."));
            } else if let Some(other) = conf.assigned.insert(n - 1, group - 1) {
                warn(format!(
                    "'thread-group {group}': thread {n} was previously assigned to thread group {} and will be overridden.",
                    other + 1
                ));
            }
        }
    }
    if let (Some(first), Some(last)) = (mine.first(), mine.last()) {
        if (last - first + 1) as usize != mine.len() {
            return Err(format!("'thread-group {group}' assigned sparse threads, only contiguous supported"));
        }
    }
    Ok(())
}

/// The numbers 1 to 64 as a bit mask (`parse_process_number`): `all`, `odd`, `even`, `<n>`,
/// `<n>-<m>` or `<n>-`.
fn number_mask(arg: &str) -> Result<u64, String> {
    match arg {
        "all" => return Ok(u64::MAX),
        "odd" => return Ok(u64::MAX / 3),
        "even" => return Ok(u64::MAX / 3 * 2),
        _ => {}
    }
    let (low, high) = arg.split_once('-').map_or((arg, None), |(l, h)| (l, Some(h)));
    if ![low, high.unwrap_or("")].iter().all(|s| s.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("'{arg}' is not a valid number/range."));
    }
    let n = |s: &str| if s.is_empty() { 0 } else { s.parse::<u32>().unwrap_or(u32::MAX) };
    let low = n(low);
    let high = high.map_or(low, |h| if h.is_empty() { 64 } else { n(h) });
    let (low, high) = (low.min(high), low.max(high));
    if low < 1 || high > 64 {
        return Err(format!("'{arg}' is not a valid number/range. It supports numbers from 1 to 64.\n"));
    }
    Ok((low..=high).fold(0, |m, n| m | 1 << (n - 1)))
}

fn cpu_map(conf: &mut ThreadConf, tokens: &[Token]) -> Result<(), String> {
    let (Some(who), Some(_)) = (tokens.get(1).filter(|t| !t.text.is_empty()), tokens.get(2).filter(|t| !t.text.is_empty())) else {
        return Err("cpu-map expects a thread group number  ('all', 'odd', 'even', a number from 1 to 64 or a range),  followed by a list of CPU ranges with numbers from 0 to 63.".into());
    };
    let framed = |e: String| format!("cpu-map : {e}");
    let (group, thread) = who.text.split_once('/').map_or((who.text.as_str(), None), |(g, t)| (g, Some(t)));
    let (auto, group) = group.strip_prefix("auto:").map_or((false, group), |g| (true, g));
    let groups = number_mask(group).map_err(framed)?;
    let threads = thread.map_or(Ok(u64::MAX), number_mask).map_err(framed)?;
    let cpus = CpuSet::parse(tokens[2..].iter().map(|t| t.text.as_str())).map_err(framed)?;
    if auto && groups.count_ones() as usize != cpus.count() && threads.count_ones() as usize != cpus.count() {
        return Err("cpu-map : TGROUP/THREAD range and CPU sets must have the same size to be automatically bound".into());
    }
    // A group past the last one is ignored, so that a configuration fits every machine.
    for g in (0..MAX_TGROUPS as u32).filter(|g| groups & 1 << g != 0) {
        let mut left = cpus.iter();
        for t in (0..MAX_THREADS_PER_GROUP as u32).filter(|t| threads & 1 << t != 0) {
            let mut set = cpus;
            if auto {
                set = CpuSet::default();
                left.next().into_iter().for_each(|c| set.set(c));
            }
            if set.is_empty() {
                conf.cpu_map.remove(&(g, t));
            } else {
                conf.cpu_map.insert((g, t), set);
            }
        }
    }
    Ok(())
}

fn cpu_policy(conf: &mut ThreadConf, tokens: &[Token]) -> Result<(), String> {
    too_many(tokens, 3)?;
    let arg = |i: usize| tokens.get(i).map_or("", |t| t.text.as_str());
    match (arg(2), arg(3)) {
        ("", _) | ("threads-per-core", "auto") => {}
        ("threads-per-core", "1") => conf.one_per_core = true,
        ("threads-per-core", v) => {
            return Err(format!("'cpu-policy' passed an unknown value '{v}' to keyword 'threads-per-core', known values are 1 or auto"));
        }
        (k, _) => return Err(format!("'cpu-policy' passed an unknown keyword '{k}', the only known values are threads-per-core")),
    }
    if let Some(p) = CPU_POLICIES.iter().find(|p| p.0 == arg(1)) {
        conf.policy = Some(p.2);
        return Ok(());
    }
    let mut msg = format!("'cpu-policy' passed an unknown CPU policy '{}'. Supported values are:", arg(1));
    for (i, (name, desc, _)) in CPU_POLICIES.iter().enumerate() {
        let last = i + 1 == CPU_POLICIES.len();
        msg += if i > 0 && !last { "" } else { " and" };
        msg += &format!(" '{name}' ({desc}){}", if last { ".\n" } else { "," });
    }
    Err(msg)
}

fn cpu_affinity(conf: &mut ThreadConf, tokens: &[Token]) -> Result<(), String> {
    too_many(tokens, 2)?;
    let arg = |i: usize| tokens.get(i).map_or("", |t| t.text.as_str());
    let a = &mut conf.affinity;
    match arg(1) {
        "per-core" => a.per_core = true,
        "per-group" => a.per_group = true,
        "per-thread" => a.per_thread = true,
        "per-ccx" => a.per_ccx = true,
        "auto" => {}
        other => {
            return Err(format!(
                "'cpu-affinity' parsed an unknown directive '{other}'. Known values are : per-core per-group per-thread per-ccx auto"
            ));
        }
    }
    match (arg(1), arg(2)) {
        (_, "") | ("per-group", "auto") => {}
        ("per-group", "loose") => a.loose = true,
        (d, o) => {
            let known = if d == "per-group" { " Known values are : loose auto" } else { "" };
            return Err(format!("'{d}' provided with unknown optional argument '{o}'. {known}"));
        }
    }
    Ok(())
}

fn cpu_set(conf: &mut ThreadConf, tokens: &[Token]) -> Result<(), String> {
    const KNOWN: &str = "(only 'reset', 'only-cpu', 'drop-cpu', 'only-node', 'drop-node', 'only-cluster', 'drop-cluster', 'only-core', 'drop-core', 'only-thread', 'drop-thread' supported).";
    if tokens.len() < 2 {
        return Err(format!("'cpu-set' requires a directive and an optional value {KNOWN}"));
    }
    let mut args = tokens[1..].iter().map(|t| t.text.as_str());
    while let Some(word) = args.next() {
        let set = &mut conf.cpu_set;
        let (is_drop, kind) = match word.split_once('-') {
            Some(("drop", k)) => (true, k),
            Some(("only", k)) => (false, k),
            _ if word == "reset" => {
                set.reset = true;
                continue;
            }
            _ => (false, ""),
        };
        let (which, missing): (&mut KeepDrop, _) = match kind {
            "cpu" => (&mut set.cpus, "CPU"),
            "node" => (&mut set.nodes, "node"),
            "cluster" => (&mut set.clusters, "cluster"),
            "core" => (&mut set.cores, "core"),
            "thread" => (&mut set.threads, "thread"),
            _ => return Err(format!("'cpu-set' passed an unknown directive '{word}' {KNOWN}")),
        };
        let value = args.next().ok_or_else(|| format!("missing {missing} set")).and_then(|v| CpuSet::parse([v]));
        let value = value.map_err(|e| format!("'cpu-set {word}': {e}\n."))?;
        if is_drop {
            which.drop.add(&value);
        } else {
            which.only.keep(&value);
        }
    }
    Ok(())
}
