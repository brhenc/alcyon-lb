// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The messages `HAProxy` writes when a server changes state (`_srv_update_status_op` and
//! `_srv_update_status_adm` of src/server.c, `set_backend_down` of src/backend.c).
//!
//! They are written whatever `option log-health-checks` says: on stderr (`ha_warning`, or
//! `ha_alert` for a backend with no server left) and to the proxy's `log` targets (`send_log`).
//! `track::set_raw` is the one place a server's published state changes, so it calls
//! [`note`]; the engine writes what was noted once per scheduler pass ([`drain`]), because the
//! log targets belong to it and a CLI or stats-page handler cannot reach them.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::check::{ServerCheckState, ServerStatus, DRAIN_DOWN};
use crate::engine::Proxy;
use alcyon_config::LogLevel;

/// Why the state moved.
#[derive(Clone, Copy)]
pub enum Cause<'a> {
    /// A check's verdict.
    Check(&'a ServerCheckState),
    /// `enable`/`disable server`, `set server ... state`, `set server ... health`.
    Cli,
    /// The stats page: `ready`, `drain`, `maint`, `hrunn`, `hdown`.
    Web,
    /// The server-state file read at start (`changed from server-state after a reload`).
    StateFile,
    /// The stats page's `disable` (`'disable' on stats page`).
    WebDisable,
    /// The stats page's `stop` (`'stop' on stats page`).
    WebStop,
    /// The resolver: a name that does not resolve, or resolves again. It writes its own
    /// lines (`crate::resolvers`, `srv_adm_st_chg_cause`), so [`describe`] says nothing.
    Dns,
    /// Inherited from a tracked server (`via <proxy>/<server>`).
    Track(&'a str),
}

/// What `_srv_update_status_op` or `_srv_update_status_adm` looks at.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The operational state: a check, `set server health`.
    Op,
    /// The administrative state: `disable`, `set server state`, the stats page.
    Admin,
}

/// One line to write.
#[derive(Debug)]
pub struct Event {
    /// Index of the proxy whose `log` targets get it.
    pub proxy: usize,
    /// Level of the log line.
    pub level: LogLevel,
    /// `ha_alert` (`[ALERT]`) rather than `ha_warning` (`[WARNING]`).
    pub alert: bool,
    /// The text of stderr line, without the final dot.
    pub stderr: String,
    /// The text of the log line, without the final dot.
    pub log: String,
}

/// Events noted and not yet written, over every proxy: the scheduler pass reads it and skips
/// the proxies entirely when it is zero.
static PENDING: AtomicUsize = AtomicUsize::new(0);
/// Orders the events of different proxies as they were noted.
static SEQ: AtomicU64 = AtomicU64::new(0);
/// Serializes [`drain`] across workers without blocking: a worker that finds it set returns
/// immediately and leaves the current holder to finish.
static DRAINING: AtomicBool = AtomicBool::new(false);

/// The events of one proxy that are waiting to be written; the queue is a field of the proxy's
/// counters, which every worker shares ([`note`] pushes, [`drain`] takes).
#[derive(Debug, Default)]
pub struct Queue(std::sync::Mutex<Vec<(u64, Event)>>);

impl Queue {
    fn push(&self, e: Event) {
        let mut q = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        q.push((seq, e));
        PENDING.fetch_add(1, Ordering::SeqCst);
    }
}

/// True when some event waits to be written.
#[must_use]
pub fn pending() -> bool {
    PENDING.load(Ordering::Acquire) != 0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Adm {
    Ready,
    Drain,
    Maint,
}

fn adm_of(raw: u8) -> Adm {
    if raw == ServerStatus::Maint as u8 {
        Adm::Maint
    } else if raw == ServerStatus::Drain as u8 || raw == DRAIN_DOWN {
        Adm::Drain
    } else {
        Adm::Ready
    }
}

fn down_of(raw: u8) -> bool {
    raw == ServerStatus::Down as u8 || raw == DRAIN_DOWN
}

/// `srv_append_more`: the servers left (or online) and the sessions on this one.
fn more(px: &Proxy, s: usize, going_down: bool, out: &mut String) {
    use std::fmt::Write as _;
    let (mut act, mut bck) = (0, 0);
    for srv in px.srv_set().live() {
        if srv.raw_status() != Some(ServerStatus::Up as u8) {
            continue;
        }
        if srv.backup() {
            bck += 1;
        } else {
            act += 1;
        }
    }
    let on_backup = if bck > 0 && act == 0 { " Running on backup." } else { "" };
    if going_down {
        let scur = px.srv_set().at(s).map_or(0, |v| v.actconn());
        let _ = write!(
            out,
            ". {act} active and {bck} backup servers left.{on_backup} {scur} sessions active, 0 requeued, 0 remaining in queue"
        );
    } else {
        let _ = write!(out, ". {act} active and {bck} backup servers online.{on_backup} 0 sessions requeued, 0 total in queue");
    }
}

/// The message for server `s` of `px` going from the published state `before` to `after`,
/// or `None` when `HAProxy` says nothing about it. The level is `Alert` for a server that was
/// serving and goes down, `Notice` otherwise.
#[must_use]
pub fn describe(px: &Proxy, s: usize, before: u8, after: u8, kind: Kind, cause: Cause<'_>) -> Option<(LogLevel, String)> {
    use std::fmt::Write as _;
    if matches!(cause, Cause::Dns) {
        return None;
    }
    let srv = px.srv_set().at(s)?;
    let name = srv.name();
    let backup = if srv.backup() { "Backup " } else { "" };
    let head = format!("{backup}Server {}/{name}", px.name);
    let (b, a) = (adm_of(before), adm_of(after));
    let was_stopping = b == Adm::Drain;
    let leaving = |down: bool| if down { "DOWN" } else { "UP" };
    let mut out = head;
    match kind {
        Kind::Op => {
            if a == Adm::Maint || b == Adm::Maint || down_of(before) == down_of(after) {
                return None;
            }
            let down = down_of(after);
            let _ = write!(out, " is {}", leaving(down));
            match cause {
                Cause::Check(c) => c.append_info(&mut out),
                Cause::Cli => out.push_str(", changed from CLI"),
                Cause::StateFile => out.push_str(", changed from server-state after a reload"),
                Cause::Web | Cause::WebDisable | Cause::WebStop => out.push_str(", changed from Web interface"),
                Cause::Dns => {}
                Cause::Track(via) => {
                    let _ = write!(out, " via {via}");
                }
            }
            more(px, s, down, &mut out);
            Some((if down && !was_stopping { LogLevel::Alert } else { LogLevel::Notice }, out))
        }
        Kind::Admin => {
            let (cause_p, cause_s) = match cause {
                Cause::WebDisable => (" ('disable' on stats page)", ""),
                Cause::WebStop => (" ('stop' on stats page)", ""),
                Cause::Track(via) => (" via ", via),
                _ => ("", ""),
            };
            let drain = if a == Adm::Drain { "DRAIN" } else { "READY" };
            match (b, a) {
                (x, Adm::Maint) if x != Adm::Maint => {
                    if down_of(before) {
                        let _ = write!(out, " was DOWN and now enters maintenance{cause_p}{cause_s}");
                        Some((LogLevel::Notice, out))
                    } else {
                        let _ = write!(out, " is going DOWN for maintenance{cause_p}{cause_s}");
                        more(px, s, true, &mut out);
                        Some((if was_stopping { LogLevel::Notice } else { LogLevel::Alert }, out))
                    }
                }
                (Adm::Maint, x) if x != Adm::Maint => {
                    let forced = if matches!(cause, Cause::Track(_)) { "" } else { "forced " };
                    let _ = write!(out, " is {}/{drain} (leaving {forced}maintenance)", leaving(down_of(after)));
                    Some((LogLevel::Notice, out))
                }
                (Adm::Ready, Adm::Drain) => {
                    let _ = write!(out, " enters drain state{cause_p}{cause_s}");
                    more(px, s, false, &mut out);
                    Some((LogLevel::Notice, out))
                }
                (Adm::Drain, Adm::Ready) => {
                    if let Cause::Track(via) = cause {
                        let _ = write!(out, " is {} (leaving drain) via {via}", leaving(down_of(after)));
                    } else {
                        let _ = write!(out, " is {} (leaving forced drain)", leaving(down_of(after)));
                    }
                    Some((LogLevel::Notice, out))
                }
                _ => None,
            }
        }
    }
}

/// Server `s` of proxy `p` went from `before` to `after`, and the backend went from having a
/// server to having none if `be_went_down`: queue the lines `HAProxy` writes for it.
pub fn note(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize, before: u8, after: u8, kind: Kind, cause: Cause<'_>, be_went_down: bool) {
    let Some(px) = proxies.get(p) else { return };
    if let Some((level, text)) = describe(px, s, before, after, kind, cause) {
        px.txn_counters().srv_events.push(Event { proxy: p, level, alert: false, stderr: text.clone(), log: format!("{text}.") });
    }
    if be_went_down {
        let what = if px.has_frontend && px.has_backend { "proxy" } else { "backend" };
        px.txn_counters().srv_events.push(Event {
            proxy: p,
            level: LogLevel::Emerg,
            alert: true,
            stderr: format!("{what} '{}' has no server available!", px.name),
            log: format!("{what} {} has no server available!", px.name),
        });
    }
}

/// A line about server `s` of proxy `p` that no state change describes (the admin state kept
/// under `SRV_ADMF_RMAINT` moved), queued with the others: `[{backup}Server px/srv {text}]`.
pub fn line(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize, level: LogLevel, text: &str) {
    let Some(px) = proxies.get(p) else { return };
    let Some(srv) = px.srv_set().at(s) else { return };
    let name = srv.name();
    let backup = if srv.backup() { "Backup " } else { "" };
    let text = format!("{backup}Server {}/{name} {text}", px.name);
    px.txn_counters().srv_events.push(Event { proxy: p, level, alert: false, stderr: text.clone(), log: format!("{text}.") });
}

struct DrainGuard;

impl Drop for DrainGuard {
    fn drop(&mut self) {
        DRAINING.store(false, Ordering::SeqCst);
    }
}

/// Writes the lines noted since the last call on `proxies`, in the order they were noted,
/// through `send` (the log targets of the proxy). Every line goes to stderr too.
///
/// Only one worker drains at a time so lines leave in `seq` order on both stderr and every log
/// target. Contenders do not block: if `DRAINING` is already held, they return immediately.
///
/// Why no event can be stranded when pushed just as the holder stops:
/// - A producer increments `SEQ` and `PENDING` (`SeqCst`) while holding its proxy queue lock,
///   before any subsequent `drain` call attempts `DRAINING.compare_exchange(false, true, SeqCst)`.
/// - The holder clears `DRAINING` (`SeqCst`) and then checks `PENDING` (`SeqCst`) and `SEQ`
///   (`SeqCst`) against the `SEQ` observed before its empty scan.
/// - In the `SeqCst` total order, either the holder's `DRAINING.store(false)` precedes a
///   contender's CAS (so the contender acquires `DRAINING` and drains the event), or the
///   contender's CAS precedes `DRAINING.store(false)` (so the producer's `SEQ`/`PENDING`
///   increments precede the holder's post-release loads, and the holder loops to re-acquire
///   `DRAINING`). Comparing `SEQ` against `seq_before_empty` also prevents spinning if another
///   proxy set in the same process (e.g. parallel unit tests) holds unrelated pending events.
///
/// No per-proxy queue lock is held while calling `stderr` or `send`, so if `send` itself queues
/// an event it will not double-lock, and the outer loop will drain it before returning.
pub fn drain(proxies: &(impl crate::table::ProxyList + ?Sized), mut send: impl FnMut(usize, LogLevel, &str)) {
    loop {
        if DRAINING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let guard = DrainGuard;
        let seq_before_empty = loop {
            let mut events = Vec::new();
            let mut seq_before_scan;
            // Repeat the scan until a full pass over `proxies` collects nothing. Because
            // `SEQ` is assigned while holding the target proxy's queue lock, any event with
            // `seq < max_collected_seq` on an earlier proxy is guaranteed to be swept into
            // `events` on the follow-up pass before sorting and emitting.
            loop {
                seq_before_scan = SEQ.load(Ordering::SeqCst);
                let before = events.len();
                for px in proxies.iter() {
                    let Some(tc) = px.ids.tc.get() else { continue };
                    let mut q = tc.srv_events.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !q.is_empty() {
                        PENDING.fetch_sub(q.len(), Ordering::AcqRel);
                        events.append(&mut q);
                    }
                }
                if events.len() == before {
                    break;
                }
            }
            if events.is_empty() {
                break seq_before_scan;
            }
            events.sort_by_key(|&(seq, _)| seq);
            for (_, e) in events {
                stderr(e.alert, &e.stderr);
                send(e.proxy, e.level, &e.log);
            }
        };
        drop(guard);
        if PENDING.load(Ordering::SeqCst) == 0 || SEQ.load(Ordering::SeqCst) == seq_before_empty {
            return;
        }
    }
}

/// `ha_warning`/`ha_alert` format: `[WARNING]  (pid) : text.`.
pub fn stderr(alert: bool, text: &str) {
    let tag = if alert { "[ALERT]   " } else { "[WARNING] " };
    crate::stderr_line!("{tag} ({}) : {text}{}", std::process::id(), if alert { "" } else { "." });
}
