// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show peers`: the words of `HAProxy` without its addresses, flags and task counts.

use super::link::Numbers;
use super::{resync, sections, Peer, Section};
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
    let remotes = s.remotes.iter().map(|p| (p, "remote"));
    for (Peer { name, addr, shown, .. }, kind) in std::iter::once((&s.local, "local")).chain(remotes) {
        let shown = super::lock(shown);
        let i = &shown.info;
        let (active, app) = if i.connected { ("active", "RUNNING") } else { ("inactive", "STOPPED") };
        let _ = write!(out, "  id={name}({kind},{active}) addr={}:{} app_state={app}", addr.ip(), addr.port());
        let learn = if i.learning { "PROCESSING" } else { "NOTASSIGNED" };
        let teach = if i.teaching { "PROCESSING" } else { "NONE" };
        let since = i.handshake.map_or("<NEVER>".to_owned(), |t| seconds(now.saturating_duration_since(t)));
        let _ = writeln!(out, " learn_state={learn} teach_state={teach} last_status={} last_hdshk={since}", status(i.status));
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
            let n = shown.tables.get(at).copied().unwrap_or_default();
            let Numbers { remote, acknowledged, pushed, got } = n;
            let _ = writeln!(out, "          id={} local_id={} remote_id={remote}", t.name, at + 1);
            let _ = writeln!(out, "              last_acked={acknowledged} last_pushed={pushed} last_get={got}");
        }
    }
}

/// The answer to `show peers <args>`.
pub(crate) fn show(args: &str) -> String {
    let mut args = args.split_whitespace().peekable();
    // `dict` asks for the strings the peers number. None is kept here: the only type that has
    // them, `server_key`, is not stored.
    args.next_if(|a| matches!(*a, "dict" | "-"));
    let wanted = args.next();
    let sections = sections();
    if wanted.is_some_and(|w| sections.iter().all(|s| s.name != w)) {
        return "No such peers\n".to_owned();
    }
    let now = Instant::now();
    let mut out = String::new();
    for s in sections.iter().filter(|s| wanted.is_none_or(|w| s.name == w)) {
        if !out.is_empty() {
            out.push('\n');
        }
        section(&mut out, s, now);
    }
    out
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
