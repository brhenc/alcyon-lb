// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show peers`: the words of `HAProxy` without its addresses, flags and task counts.

use super::link::Numbers;
use super::{resync, sections, Info, Peer, Section};
use crate::mailbox::human_time;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

fn seconds(d: Duration) -> String {
    human_time(i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn until(at: Option<Instant>, now: Instant) -> String {
    match at.map(|at| at.checked_duration_since(now)) {
        None => "<NEVER>".to_owned(),
        Some(None) => "<PAST>".to_owned(),
        Some(Some(left)) => seconds(left),
    }
}

fn status(code: u32) -> &'static str {
    match code {
        100 => "CONN",
        110 => "HSHK",
        200 => "ESTA",
        300 => "RETR",
        501 => "PROT",
        502 => "VERS",
        503 => "NAME",
        504 => "UNKN",
        _ => "NONE",
    }
}

/// The first lane says how the session is; the others add to it.
fn together(first: Info, other: Info) -> Info {
    Info {
        learning: first.learning || other.learning,
        teaching: first.teaching || other.teaching,
        connections: first.connections + other.connections,
        protocol_errors: first.protocol_errors + other.protocol_errors,
        heartbeats_sent: first.heartbeats_sent + other.heartbeats_sent,
        heartbeats_received: first.heartbeats_received + other.heartbeats_received,
        silent: first.silent + other.silent,
        ..first
    }
}

fn section(out: &mut String, s: &Section, now: Instant) {
    let (stage, deadline) = {
        let mut r = s.resync();
        (r.stage(now), r.deadline())
    };
    let stage = match stage {
        resync::Stage::FromLocal => "FROMLOCAL",
        resync::Stage::FromRemote => "FROMREMOTE",
        resync::Stage::Finished => "FINISHED",
    };
    let _ = writeln!(out, "id={} disabled=0 resync={stage} resync_timeout={}", s.name, until(deadline, now));
    let remotes = s.used().iter().map(|p| (p, "remote"));
    for (Peer { who, addr, lanes, group, .. }, kind) in std::iter::once((&s.local, "local")).chain(remotes) {
        let i = &lanes.iter().map(|l| super::lock(&l.shown).info).reduce(together).unwrap_or_default();
        let (active, app) = if i.connected { ("active", "RUNNING") } else { ("inactive", "STOPPED") };
        // A name that has no address (yet).
        let ip = addr.get().map_or_else(|| "-".to_owned(), |a| a.ip().to_string());
        let _ = write!(out, "  id={}({kind},{active}) addr={ip}:{} app_state={app}", super::lock(who).name, addr.port());
        let learn = if i.learning { "PROCESSING" } else { "NOTASSIGNED" };
        let teach = if i.teaching { "PROCESSING" } else { "NONE" };
        let since = i.handshake.map_or("<NEVER>".to_owned(), |t| seconds(now.saturating_duration_since(t)));
        let _ = writeln!(out, " learn_state={learn} teach_state={teach} last_status={} last_hdshk={since}{}", status(i.status), match super::lock(group).count() {
            count if i.connected && count > 1 => format!(" lanes={count}"),
            _ => String::new(),
        });
        let _ = writeln!(
            out,
            "        reconnect={} heartbeat={} tx_hbt={} rx_hbt={} no_hbt={} new_conn={} proto_err={} coll={}",
            until(i.reconnect, now),
            until(i.heartbeat, now),
            i.heartbeats_sent,
            i.heartbeats_received,
            i.silent,
            i.connections,
            i.protocol_errors,
            i.collisions,
        );
        out.push_str("        shared tables:\n");
        for (at, t) in s.tables.iter().enumerate() {
            // Each lane counts for itself.
            let Numbers { remote, acknowledged, pushed, got } = lanes.iter().fold(Numbers::default(), |n, l| {
                let l = super::lock(&l.shown).tables.get(at).copied().unwrap_or_default();
                Numbers {
                    remote: n.remote.max(l.remote),
                    acknowledged: n.acknowledged.wrapping_add(l.acknowledged),
                    pushed: n.pushed.wrapping_add(l.pushed),
                    got: n.got.wrapping_add(l.got),
                }
            });
            let _ = writeln!(out, "          id={} local_id={} remote_id={remote}", t.name, at + 1);
            let _ = writeln!(out, "              last_acked={acknowledged} last_pushed={pushed} last_get={got}");
        }
    }
}

/// The answer to `show peers <args>`.
pub(crate) fn show(args: &str) -> Result<String, &'static str> {
    let mut args = args.split_whitespace().peekable();
    // `dict` asks for the strings the peers number. None is kept here: the only type that has
    // them, `server_key`, is not stored.
    args.next_if(|a| matches!(*a, "dict" | "-"));
    let wanted = args.next();
    let sections = sections();
    if wanted.is_some_and(|w| sections.iter().all(|s| s.name != w)) {
        return Err("No such peers");
    }
    let now = Instant::now();
    let mut out = String::new();
    for s in sections.iter().filter(|s| wanted.is_none_or(|w| s.name == w)) {
        if !out.is_empty() {
            out.push('\n');
        }
        section(&mut out, s, now);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_never_past_or_so_far_off() {
        let now = Instant::now();
        let at = |s| Some(now + Duration::from_secs(s));
        assert_eq!(until(None, now), "<NEVER>");
        assert_eq!(until(at(3), now), "3s");
        assert_eq!(until(at(3), now + Duration::from_secs(4)), "<PAST>");
    }
}
