// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `server ... track [<proxy>/]<server>`: a server with no check of its own that takes the
//! state of another (T141).
//!
//! `Proxy::server_statuses` is what every reader (load balancing, `show stat`, `show servers
//! state`) looks at, so a tracker's state is kept there too: [`set_status`] is the one writer
//! of it, and it recomputes every server that tracks the one it changed, chains included.
//! What an operator forced on the tracker itself (`disabled`, `set server ... state`) is kept
//! apart in [`Track::own`], because it must survive the target changing and be given up when
//! the operator says `ready`.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::check::ServerStatus;
use crate::mailbox;
use crate::srvlog::{Cause, Kind};
use crate::engine::Proxy;

/// This worker's mailboxes (`Engine::new` and `Engine::share_mailboxes` set them on every
/// worker thread, as `crate::resolvers::dr_set_mailboxes`): a server changing state on one
/// worker ends streams that live on every worker, and each worker owns its own.
thread_local! {
    static MARKED_MAILBOXES: RefCell<Option<Arc<mailbox::Mailboxes>>> = const { RefCell::new(None) };
}

/// Gives this worker the mailboxes it reaches when a server's state changes end streams.
pub fn set_marked_mailboxes(boxes: &Arc<mailbox::Mailboxes>) {
    MARKED_MAILBOXES.with(|m| *m.borrow_mut() = Some(Arc::clone(boxes)));
}

fn marked_mailboxes() -> Option<Arc<mailbox::Mailboxes>> {
    MARKED_MAILBOXES.with(|m| m.borrow().clone())
}

static NEXT_TRACK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Returns a strictly increasing creation sequence number for tracker ordering (newest first).
#[must_use]
pub fn next_track_seq() -> u64 {
    NEXT_TRACK_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// What a tracking server follows.
#[derive(Debug)]
pub struct Track {
    /// The tracked server: proxy index and server index.
    pub target: (usize, usize),
    /// `<proxy>/<server>` of the target, as `show stat` prints it (`tracked`, `via`).
    pub label: String,
    /// The state the operator forced on this server: `Up` for none, `Maint` or `Drain`.
    pub own: AtomicU8,
    /// Monotonic sequence assigned when attached/created so notifications run newest-first.
    pub seq: u64,
}

/// Key/retirement interface shared by [`ServerCheckState`] and [`AgentCheckState`] for [`CheckIndex`].
pub trait CheckKey {
    fn key(&self) -> (usize, usize);
    fn is_retired(&self) -> bool;
}

impl CheckKey for crate::check::ServerCheckState {
    fn key(&self) -> (usize, usize) {
        (self.proxy(), self.server())
    }
    fn is_retired(&self) -> bool {
        self.last_status_code == "RETIRED"
    }
}

impl CheckKey for crate::agent_check::AgentCheckState {
    fn key(&self) -> (usize, usize) {
        (self.proxy(), self.server())
    }
    fn is_retired(&self) -> bool {
        self.last_status_code == "RETIRED"
    }
}

/// Zero-overhead index for startup-sorted checks/agent-checks plus O(1) dynamic lookup & slot reuse.
#[derive(Debug, Default)]
pub struct CheckIndex {
    sorted_len: usize,
    by_key: std::collections::HashMap<(u32, u32), u32>,
    free: Vec<usize>,
}

impl CheckIndex {
    #[must_use]
    pub fn from_sorted(sorted_len: usize) -> Self {
        Self {
            sorted_len,
            by_key: std::collections::HashMap::new(),
            free: Vec::new(),
        }
    }

    #[must_use]
    pub fn get<T: CheckKey>(&self, p: usize, s: usize, entries: &[T]) -> Option<usize> {
        if !self.by_key.is_empty() {
            if let (Ok(p32), Ok(s32)) = (u32::try_from(p), u32::try_from(s)) {
                if let Some(&i) = self.by_key.get(&(p32, s32)) {
                    let idx = i as usize;
                    if entries.get(idx).is_some_and(|e| !e.is_retired()) {
                        return Some(idx);
                    }
                }
            }
        }
        if self.sorted_len > 0 {
            let prefix = &entries[..self.sorted_len.min(entries.len())];
            let i = prefix.partition_point(|e| e.key() < (p, s));
            if let Some(e) = prefix.get(i) {
                if e.key() == (p, s) && !e.is_retired() {
                    return Some(i);
                }
            }
        }
        None
    }

    pub fn alloc_slot<T: CheckKey>(&mut self, entries: &mut Vec<T>, item: T) -> usize {
        let key = item.key();
        let idx = if let Some(free) = self.free.pop() {
            if free < self.sorted_len {
                // Rare: reusing a deleted static slot invalidates prefix sort order; promote once.
                let limit = std::mem::take(&mut self.sorted_len).min(entries.len());
                for (i, e) in entries[..limit].iter().enumerate() {
                    if i != free && !e.is_retired() {
                        let (ep, es) = e.key();
                        if let (Ok(p32), Ok(s32), Ok(i32)) = (u32::try_from(ep), u32::try_from(es), u32::try_from(i)) {
                            self.by_key.insert((p32, s32), i32);
                        }
                    }
                }
            }
            entries[free] = item;
            free
        } else {
            entries.push(item);
            entries.len() - 1
        };
        if let (Ok(p32), Ok(s32), Ok(i32)) = (u32::try_from(key.0), u32::try_from(key.1), u32::try_from(idx)) {
            self.by_key.insert((p32, s32), i32);
        }
        idx
    }

    pub fn remove<T: CheckKey>(&mut self, p: usize, s: usize, entries: &[T]) -> Option<usize> {
        let idx = self.get(p, s, entries)?;
        if let (Ok(p32), Ok(s32)) = (u32::try_from(p), u32::try_from(s)) {
            self.by_key.remove(&(p32, s32));
        }
        Some(idx)
    }

    pub fn push_free(&mut self, idx: usize) {
        self.free.push(idx);
    }
}

/// The state of a tracker whose own forced state is `own` and whose target is `target`.
///
/// Maintenance wins, then a target that is down, then drain; otherwise the server is up.
#[must_use]
pub fn combine(own: ServerStatus, target: ServerStatus) -> ServerStatus {
    if own == ServerStatus::Maint || target == ServerStatus::Maint {
        ServerStatus::Maint
    } else if target == ServerStatus::Down {
        ServerStatus::Down
    } else if own == ServerStatus::Drain || target == ServerStatus::Drain {
        ServerStatus::Drain
    } else if own == ServerStatus::Nolb || target == ServerStatus::Nolb {
        ServerStatus::Nolb
    } else {
        ServerStatus::Up
    }
}

fn track_of(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize) -> Option<&Track> {
    proxies.get(p)?.srv_set().track(s)
}

fn load(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize) -> ServerStatus {
    proxies.get(p).and_then(|px| px.srv_set().at(s)).and_then(|v| v.raw_status()).map_or(ServerStatus::Up, ServerStatus::from)
}

/// Recomputes every server that tracks `(p, s)`, and those that track them. A chain cannot
/// loop: the load refuses it.
fn propagate(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize, log_kind: Option<Kind>) {
    let state = load(proxies, p, s);
    let mut targets: Vec<(usize, usize, u64)> = Vec::new();
    for (q, px) in proxies.iter().enumerate() {
        let Some(tracks) = px.srv_set().tracks() else { continue };
        for (t, tr) in tracks.iter().enumerate() {
            let Some(tr) = tr else { continue };
            if tr.target != (p, s) {
                continue;
            }
            // The tracker was deleted at runtime (`del server`): its slot is empty and its
            // state no longer exists, so it is out of the chain.
            if px.srv_set().at(t).is_some() {
                targets.push((q, t, tr.seq));
            }
        }
    }
    if targets.is_empty() {
        return;
    }
    targets.sort_unstable_by(|a, b| b.2.cmp(&a.2));
    for (q, t, _) in targets {
        let px = &proxies[q];
        let Some(tr) = px.srv_set().track(t) else { continue };
        let Some(tkr) = px.srv_set().at(t) else { continue };
        let before = tkr.raw_status().unwrap_or(0);
        let own = ServerStatus::from(tr.own.load(Ordering::Relaxed));
        tkr.store_status_unless_retiring(combine(own, state) as u8);
        px.fwrr.changed();
        px.chash.changed();
        let after = tkr.raw_status().unwrap_or(0);
        if let Some(kind) = log_kind {
            record_state_change(proxies, q, t, before, after, kind, Cause::Track(&tr.label));
        }
        propagate(proxies, q, t, log_kind);
    }
}

/// `srv_cleanup_connections`: server `s` of proxy `p` went into maintenance or has a new
/// address, and every worker closes the idle connections it has to it. Not waited for.
pub fn close_idle(p: usize, s: usize) {
    if let Some(boxes) = marked_mailboxes() {
        boxes.broadcast(|| mailbox::Msg::CloseIdle { be: p, srv: s });
    }
}

fn record_state_change(
    proxies: &(impl crate::table::ProxyList + ?Sized),
    p: usize,
    s: usize,
    before: u8,
    after: u8,
    kind: Kind,
    cause: Cause<'_>,
) {
    if before == after {
        return;
    }
    if ServerStatus::from(after) == ServerStatus::Maint {
        close_idle(p, s);
    }
    let px = &proxies[p];
    let down_of = |v: u8| ServerStatus::from(v) == ServerStatus::Down;
    let (was_down, down) = (down_of(before), down_of(after));
    if let Some(c) = px.srv_counters(s) {
        c.state_changed(was_down, down);
    }
    // Coming back from stopped (`Down` or `Maint`) to running starts the
    // `slowstart` warm-up (`srv_set_running` -> `STARTING`).
    let stopped_of = |v: u8| matches!(ServerStatus::from(v), ServerStatus::Down | ServerStatus::Maint);
    if stopped_of(before) && !stopped_of(after) {
        px.srv_set().mark_up_since(s);
    }
    let pc = px.txn_counters();
    // The backend is down when no server of it is up; its own `lastchg`, `downtime` and
    // `chkdown` move when that flips (measured: `disable server` on the only server
    // turns the backend `DOWN`, `chkdown` 1).
    let be_down = !px.srv_set().any_up();
    let was_be_down = pc.be.down_since.load(Ordering::Relaxed) != 0;
    if be_down != was_be_down {
        pc.be.state_changed(was_be_down, be_down);
    }
    crate::srvlog::note(proxies, p, s, before, after, kind, cause, be_down && !was_be_down);
}

/// Sets the state of server `s` of proxy `p`: a check's verdict, or what an operator asked.
/// For a tracker, the state is what the operator forced on it (`Up` for nothing), and the
/// server's own is that combined with its target's.
pub fn set_status(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize, st: ServerStatus, kind: Kind, cause: Cause<'_>) {
    set_raw(proxies, p, s, st as u8, kind, cause);
}

/// [`set_status`] with a `Proxy::server_statuses` value, [`crate::check::DRAIN_DOWN`]
/// included.
///
/// `kind` and `cause` say what `HAProxy` would write about the change ([`crate::srvlog`]).
pub fn set_raw(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize, raw: u8, kind: Kind, cause: Cause<'_>) {
    let status_of = || proxies.get(p).and_then(|px| px.srv_set().at(s)).and_then(|v| v.raw_status()).unwrap_or(0);
    let before = status_of();
    if let Some(tr) = track_of(proxies, p, s) {
        let st = ServerStatus::from(raw);
        tr.own.store(st as u8, Ordering::Relaxed);
        let (tp, ts) = tr.target;
        let eff = combine(st, load(proxies, tp, ts));
        if let Some(me) = proxies[p].srv_set().at(s) {
            me.store_status_unless_retiring(eff as u8);
        }
        proxies[p].fwrr.changed();
        proxies[p].chash.changed();
    } else if let Some(v) = proxies.get(p).and_then(|px| px.srv_set().at(s)) {
        v.store_status_unless_retiring(raw);
        proxies[p].fwrr.changed();
        proxies[p].chash.changed();
    }
    // `lastchg`, `downtime` and `chkdown` of `show stat` follow the server's state.
    let after = status_of();
    record_state_change(proxies, p, s, before, after, kind, cause);
    if before != after {
        marked_shutdown(proxies, p, s, before, after);
    }
    propagate(proxies, p, s, Some(kind));
}

/// `on-marked-down shutdown-sessions` and `on-marked-up shutdown-backup-sessions`
/// (`_srv_update_status_op`, `src/server.c`): a server marked down ends its streams at once
/// (a running one entering maintenance too), and a non-backup server with a weight > 0 marked
/// up ends the streams of every backup server of its proxy. The transition is in
/// `Proxy::server_statuses` by the time this runs, so every worker closes the streams it
/// holds itself, from a `Msg::Shutdown` on its mailbox, and no worker blocks.
fn marked_shutdown(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize, before: u8, after: u8) {
    // `SRV_ST_STOPPED` is `Down` and `Maint`; a draining server is still `SRV_ST_RUNNING`.
    let stopped = |v: u8| matches!(ServerStatus::from(v), ServerStatus::Down | ServerStatus::Maint);
    let (was_stopped, stopped) = (stopped(before), stopped(after));
    if was_stopped == stopped {
        return;
    }
    let boxes = marked_mailboxes();
    let Some(boxes) = boxes else { return };
    let Some(px) = proxies.get(p) else { return };
    let marked = px.srv_set().marked_at(s);
    if stopped {
        // `s->onmarkeddown & HANA_ONMARKEDDOWN_SHUTDOWNSESSIONS` -> `srv_shutdown_streams(s, SF_ERR_DOWN)`.
        if marked & 1 == 0 {
            return;
        }
        let f = mailbox::SessFilter::Server { be: p, srv: s };
        let g = mailbox::Gather::new(&boxes, 0, alcyon_sched::task::TaskRef::NONE);
        boxes.broadcast(move || mailbox::Msg::Shutdown(Arc::new(f), Arc::clone(&g)));
    } else if marked & 2 != 0 && !px.srv_set().backup_at(s) && px.srv_set().weight_at(s).unwrap_or(0) > 0 {
        // `s->onmarkedup & HANA_ONMARKEDUP_SHUTDOWNBACKUPSESSIONS` and it can now take traffic:
        // `srv_shutdown_backup_streams(s->proxy, SF_ERR_UP)`.
        let f = mailbox::SessFilter::Backup(p);
        let g = mailbox::Gather::new(&boxes, 0, alcyon_sched::task::TaskRef::NONE);
        boxes.broadcast(move || mailbox::Msg::Shutdown(Arc::new(f), Arc::clone(&g)));
    }
}

/// Resolves every `track` of the configuration into the proxies, and gives each tracker the
/// state of its target. The load has already refused a target that does not exist.
pub fn attach(proxies: &mut [Proxy], config: &alcyon_config::Config) {
    use alcyon_config::parser::tracked_target;
    // Nothing to resolve in the common case, and nothing allocated for it: a configuration
    // of sixty thousand backends is held to a memory bound.
    let any = |servers: &[alcyon_config::Server]| servers.iter().any(|s| s.track.is_some());
    if !config.listens.iter().any(|l| any(&l.servers)) && !config.backends.iter().any(|b| any(&b.servers)) {
        return;
    }
    let sections: Vec<(&str, &[alcyon_config::Server])> = config
        .listens
        .iter()
        .filter(|l| !l.disabled)
        .map(|l| (l.name.as_str(), l.servers.as_slice()))
        .chain(config.backends.iter().filter(|b| !b.disabled).map(|b| (b.name.as_str(), b.servers.as_slice())))
        .collect();
    let find = |px: &str, sv: &str| -> Option<(usize, usize)> {
        let p = proxies.iter().position(|x| x.name == px)?;
        Some((p, proxies[p].srv_set().find(sv)?.index()))
    };
    // Section order is proxy order: `build_shared_state` pushes listens, then backends.
    let mut tracks: Vec<Vec<Option<Track>>> = Vec::new();
    for (p, (name, servers)) in sections.iter().enumerate() {
        tracks.push(
            servers
                .iter()
                .enumerate()
                .map(|(s, server)| {
                    let spec = server.track.as_deref()?;
                    let (tpx, tsv) = tracked_target(name, spec);
                    let target = find(tpx, tsv)?;
                    // A server with no address (`init-addr none`) is in maintenance of its own.
                    let own = if server.disabled || proxies[p].server_rmaint(s) { ServerStatus::Maint } else { ServerStatus::Up };
                    Some(Track { target, label: format!("{tpx}/{tsv}"), own: AtomicU8::new(own as u8), seq: next_track_seq() })
                })
                .collect(),
        );
    }
    // T637 S4, `del server`: a tracked server is one other configuration elements point to
    // (`HAProxy`'s `SRV_F_NAME_REFD`, set here at load, never cleared): it refuses to be
    // removed at runtime, and its flag outlives its tracker.
    for t in tracks.iter().flatten().flatten() {
        proxies[t.target.0].srv_set_mut().mark_name_refd(t.target.1);
    }
    for (p, t) in tracks.into_iter().enumerate() {
        if t.iter().any(Option::is_some) {
            proxies[p].srv_set_mut().set_tracks(t);
        }
    }
    // Targets first: a chain's state flows from the server that has a check.
    let roots: Vec<(usize, usize)> = proxies
        .iter()
        .enumerate()
        .flat_map(|(p, px)| px.srv_set().live().map(move |v| (p, v.index())))
        .filter(|&(p, s)| track_of(proxies, p, s).is_none())
        .collect();
    for (p, s) in roots {
        propagate(proxies, p, s, None);
    }
}

/// The `tracked` column of `show stat`: `<proxy>/<server>`, empty for a server that tracks
/// nothing.
#[must_use]
pub fn tracked_label(proxy: &Proxy, s: usize) -> &str {
    proxy.srv_set().track(s).map_or("", |t| t.label.as_str())
}

/// Whether the maintenance or drain of server `s` comes from its target and not from the
/// operator (`show stat` prints `MAINT (via <target>)`, `show servers state` sets the `I`
/// admin flags).
#[must_use]
pub fn inherited(proxy: &Proxy, s: usize) -> bool {
    let Some(tr) = proxy.srv_set().track(s) else {
        return false;
    };
    let status = proxy.srv_set().at(s).and_then(|v| v.raw_status()).map_or(ServerStatus::Up, ServerStatus::from);
    let own = ServerStatus::from(tr.own.load(Ordering::Relaxed));
    matches!(status, ServerStatus::Maint | ServerStatus::Drain) && own != status
}

/// The operator sets the admin state of server `s` of proxy `p` to `to` (`Up` for `ready`,
/// `Drain` or `Maint`): `enable`/`disable server`, `set server state`, the stats page's
/// admin form. It moves the admin state only: what the checks found (`cur_state`) is kept,
/// so `ready` does not send traffic to a server they found dead (T274 E1).
pub fn apply_admin(proxies: &(impl crate::table::ProxyList + ?Sized), checks: &mut [crate::check::ServerCheckState], p: usize, s: usize, to: ServerStatus, cause: Cause<'_>) {
    // A server with no address stays in maintenance (`SRV_ADMF_RMAINT` outlives `enable
    // server` and `set server state ready`: "leaving forced maintenance but remains in
    // maintenance").
    // The operator's state is kept under it, taken back when the name resolves again
    // (`SRV_ADMF_FMAINT`/`FDRAIN` beside `RMAINT`; measured on HAProxy 3.5-dev8).
    if let Some(px) = proxies.get(p).filter(|px| px.server_rmaint(s)) {
        let to = if matches!(to, ServerStatus::Maint | ServerStatus::Drain) { to } else { ServerStatus::Up };
        if px.server_rmaint_kept(s) == ServerStatus::Maint && to != ServerStatus::Maint {
            crate::srvlog::line(proxies, p, s, alcyon_config::LogLevel::Notice, "is leaving forced maintenance but remains in maintenance");
        }
        px.set_server_rmaint(s, Some(to));
        return;
    }
    set_admin(proxies, checks, p, s, to, cause);
}

/// [`apply_admin`] without the `SRV_ADMF_RMAINT` guard: the resolver taking a server into
/// maintenance, or giving it back the admin state it had (`crate::resolvers`).
pub fn set_admin(proxies: &(impl crate::table::ProxyList + ?Sized), checks: &mut [crate::check::ServerCheckState], p: usize, s: usize, to: ServerStatus, cause: Cause<'_>) {
    if track_of(proxies, p, s).is_some() {
        set_status(proxies, p, s, to, Kind::Admin, cause);
        return;
    }
    let Some(px) = proxies.get(p) else { return };
    let mut ops = lock_ops(px);
    adopt(&mut ops, p, checks);
    if let Some(c) = checks.iter_mut().find(|c| c.proxy() == p && c.server() == s && c.last_status_code != "RETIRED") {
        c.set_admin_status(to);
        publish_view(px, c);
        set_raw(proxies, p, s, c.published(), Kind::Admin, cause);
    } else if let Some(cur) = px.srv_set().at(s).and_then(|v| v.raw_status()) {
        queue(&mut ops, px, s, CheckOp::Admin(to));
        set_raw(proxies, p, s, crate::check::admin_transition(cur, to), Kind::Admin, cause);
    }
}

/// An operator's change to a checked server made on a worker that does not hold its check
/// (the checks run on worker 0; the stats page answers on every worker, T593). The change is
/// applied to `Proxy::server_statuses` and logged where it is made, as `HAProxy` does under
/// the server lock whichever thread runs the applet (`srv_set_stopped`, `srv_adm_set_ready`,
/// `src/server.c`), and queued here for the owner of the check, which takes it into its
/// state before it publishes anything ([`publish_check`]), so its next step does not put
/// its stale state back.
#[derive(Debug, Clone, Copy)]
pub enum CheckOp {
    Admin(ServerStatus),
    Health(bool),
    HealthStopping,
    Enabled(bool),
    HealthAdjust {
        on_error: alcyon_config::OnErrorMode,
        status: crate::check::HanaStatus,
        consecutive: u32,
    },
}

/// The [`CheckOp`]s of one proxy waiting for the owner of the checks, a field of the proxy's
/// counters that every worker shares. Its lock is the server lock of the checked servers of
/// the proxy: whoever changes their state, the owner included, holds it.
#[derive(Debug, Default)]
pub struct CheckOps(std::sync::Mutex<Vec<(u32, CheckOp)>>);

/// The check state of each checked server of one proxy, as the owner of the checks (worker 0)
/// last published it, for the stats pages the other workers serve (T597). A slot is `None`
/// until its check has stepped once. Its lock is taken for a read per server row of a page and
/// for a write per check step, never on the request path.
#[derive(Debug, Default)]
pub struct CheckViews(std::sync::Mutex<Vec<Option<crate::check::CheckView<'static>>>>);

/// Snapshot of each server's `agent-check` published by worker 0 for stats pages on other workers.
#[derive(Debug, Default)]
pub struct AgentViews(std::sync::Mutex<Vec<Option<crate::agent_check::AgentView<'static>>>>);

/// The agent check of server `s` of `px` for a stats page.
pub fn agent_view(px: &Proxy, s: usize) -> Option<crate::agent_check::AgentView<'static>> {
    px.server_agent_config(s).filter(|a| a.enabled)?;
    let views = px.txn_counters().agent_views.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    views.get(s).and_then(Clone::clone)
}

/// Publishes the state of `agent` for [`agent_view`].
pub fn publish_agent_view(px: &Proxy, agent: &crate::agent_check::AgentCheckState) {
    let s = agent.server();
    let mut views = px.txn_counters().agent_views.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if views.len() <= s {
        views.resize(px.srv_set().len().max(s + 1), None);
    }
    match &mut views[s] {
        Some(v) => v.refresh(agent),
        slot @ None => {
            let mut v = crate::agent_check::AgentView {
                enabled: agent.enabled,
                health: agent.health,
                in_progress: agent.in_progress,
                last_status_code: agent.last_status_code,
                last_status_desc: agent.last_status_desc,
                last_status_info: None,
                duration_ms: agent.duration_ms,
                addr: agent.config.addr,
                port: agent.config.port.unwrap_or(0),
            };
            v.refresh(agent);
            *slot = Some(v);
        }
    }
}

/// The check of server `s` of `px` for a stats page: its own state when this worker holds the
/// checks, else the copy worker 0 published.
pub fn check_view<'a>(px: &Proxy, checks: &'a [crate::check::ServerCheckState], p: usize, s: usize) -> Option<crate::check::CheckView<'a>> {
    px.srv_set().checked(s).then_some(())?;
    if !checks.is_empty() {
        let i = checks.partition_point(|c| (c.proxy(), c.server()) < (p, s));
        if let Some(v) = checks
            .get(i)
            .filter(|c| c.proxy() == p && c.server() == s && c.last_status_code != "RETIRED")
            .map(crate::check::ServerCheckState::view)
        {
            return Some(v);
        }
        return checks
            .iter()
            .find(|c| c.proxy() == p && c.server() == s && c.last_status_code != "RETIRED")
            .map(crate::check::ServerCheckState::view);
    }
    let views = px.txn_counters().check_views.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    views.get(s).and_then(Clone::clone)
}

/// Clears cached check and agent views for server `s` (when deleted or reused).
pub fn clear_server_views(px: &Proxy, s: usize) {
    if let Some(tc) = px.ids.tc.get() {
        if let Some(slot) = tc.check_views.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_mut(s) {
            *slot = None;
        }
        if let Some(slot) = tc.agent_views.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_mut(s) {
            *slot = None;
        }
    }
}

/// Publishes the state of `check` for [`check_view`]; after every change of it.
pub fn publish_view(px: &Proxy, check: &crate::check::ServerCheckState) {
    let s = check.server();
    let mut views = px.txn_counters().check_views.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if views.len() <= s {
        views.resize(px.srv_set().check_slots().max(s + 1), None);
    }
    match &mut views[s] {
        Some(v) => v.refresh(check),
        slot @ None => {
            let mut v = check.view().into_owned();
            v.refresh(check);
            *slot = Some(v);
        }
    }
}

/// How many [`CheckOp`]s wait in all proxies.
static OPS_PENDING: AtomicUsize = AtomicUsize::new(0);

fn lock_ops(px: &Proxy) -> std::sync::MutexGuard<'_, Vec<(u32, CheckOp)>> {
    px.txn_counters().check_ops.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Observed errors changed a check since [`take_owner_wake`] was last asked.
static OWNER_WAKE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the worker that has the checks must be woken: it may be waiting for a check that is
/// due in a minute, and the errors another worker saw count now.
pub fn take_owner_wake() -> bool {
    OWNER_WAKE.load(Ordering::Relaxed) && OWNER_WAKE.swap(false, Ordering::AcqRel)
}

/// Queues `op` for server `s` when it has a check (held by another worker); a server with
/// no check has nothing but `Proxy::server_statuses`.
fn queue(ops: &mut Vec<(u32, CheckOp)>, px: &Proxy, s: usize, op: CheckOp) {
    if px.srv_set().checked(s) {
        ops.push((crate::engine::usize_to_u32(s), op));
        OPS_PENDING.fetch_add(1, Ordering::Release);
    }
}

/// Applies to `checks` the queued ops of proxy `p` whose check is there, in order; the
/// others stay queued.
fn adopt(ops: &mut Vec<(u32, CheckOp)>, p: usize, checks: &mut [crate::check::ServerCheckState]) {
    if ops.is_empty() || checks.is_empty() {
        return;
    }
    let before = ops.len();
    ops.retain(|&(s, op)| {
        let Some(c) = checks.iter_mut().find(|c| c.proxy() == p && c.server() == s as usize && c.last_status_code != "RETIRED") else {
            return true;
        };
        match op {
            CheckOp::Admin(to) => c.set_admin_status(to),
            CheckOp::Health(up) => c.set_health(up),
            CheckOp::HealthStopping => c.set_stopping(),
            CheckOp::Enabled(on) => c.enabled = on,
            CheckOp::HealthAdjust { on_error, status, consecutive } => {
                c.on_health_adjust(on_error, status, consecutive);
            }
        }
        false
    });
    OPS_PENDING.fetch_sub(before - ops.len(), Ordering::Release);
}

/// The owner of `check` takes the changes made elsewhere before the check runs a step, so
/// that its verdict lands on top of them, as `HAProxy`'s does (measured: a check passing
/// after `hdown` brings a `rise 1` server back up).
pub fn adopt_for(proxies: &(impl crate::table::ProxyList + ?Sized), check: &mut crate::check::ServerCheckState) {
    if OPS_PENDING.load(Ordering::Acquire) == 0 {
        return;
    }
    if let Some(px) = proxies.get(check.proxy()) {
        adopt(&mut lock_ops(px), check.proxy(), std::slice::from_mut(check));
    }
}

/// The owner of the checks takes the changes the other workers made (once per loop pass,
/// only when some wait), so `show stat` on its CLI reads them before the next check step.
///
/// A check that observed errors bring forward gets its new time in `timers`.
pub fn adopt_pending(
    proxies: &(impl crate::table::ProxyList + ?Sized),
    checks: &mut [crate::check::ServerCheckState],
    now: alcyon_sched::Tick,
    timers: &mut Vec<(alcyon_sched::TaskRef, alcyon_sched::Tick)>,
) {
    if checks.is_empty() || OPS_PENDING.load(Ordering::Acquire) == 0 {
        return;
    }
    for (p, px) in proxies.iter().enumerate() {
        if px.ids.tc.get().is_some() {
            let mut ops = lock_ops(px);
            let had = !ops.is_empty();
            adopt(&mut ops, p, checks);
            if had {
                for c in checks.iter_mut().filter(|c| c.proxy() == p && c.fastinter_due) {
                    if let Some(next) = c.bring_forward(now) {
                        timers.push((c.task, next));
                    }
                }
                for c in checks.iter().filter(|c| c.proxy() == p && c.last_status_code != "RETIRED") {
                    publish_view(px, c);
                    if c.enabled && px.srv_set().at(c.server()).is_some() {
                        set_raw(proxies, p, c.server(), c.published(), Kind::Op, Cause::Check(c));
                    }
                }
            }
            // Every check is here: what is left has none (a server added since), nothing
            // will take it, and it must not make every loop pass take the locks.
            OPS_PENDING.fetch_sub(ops.len(), Ordering::Release);
            ops.clear();
        }
    }
}

/// `enable health`/`disable health` (CLI) and the stats page's `ehlth`/`dhlth` on server
/// `s` of proxy `p`; false when it has no check.
pub fn set_check_enabled(proxies: &(impl crate::table::ProxyList + ?Sized), checks: &mut [crate::check::ServerCheckState], p: usize, s: usize, enabled: bool, now: alcyon_sched::Tick) -> bool {
    let Some(px) = proxies.get(p) else { return false };
    let mut ops = lock_ops(px);
    adopt(&mut ops, p, checks);
    if let Some(c) = checks.iter_mut().find(|c| c.proxy() == p && c.server() == s && c.last_status_code != "RETIRED") {
        c.enabled = enabled;
        if enabled {
            c.next_check = now;
        }
        publish_view(px, c);
        true
    } else if px.srv_set().checked(s) {
        queue(&mut ops, px, s, CheckOp::Enabled(enabled));
        true
    } else {
        false
    }
}

/// A check's verdict reaches `Proxy::server_statuses`: the owner of the check (worker 0)
/// after each step of it.
pub fn publish_check(proxies: &(impl crate::table::ProxyList + ?Sized), check: &mut crate::check::ServerCheckState) {
    let (p, s) = (check.proxy(), check.server());
    let Some(px) = proxies.get(p) else { return };
    // Under the lock: a change another worker makes is either taken in first, or made
    // after this publication, on top of it (T593).
    let mut ops = lock_ops(px);
    adopt(&mut ops, p, std::slice::from_mut(check));
    publish_view(px, check);
    if check.enabled && px.srv_set().at(s).is_some() {
        set_raw(proxies, p, s, check.published(), Kind::Op, Cause::Check(check));
    }
}

/// Whether server `s` of proxy `p` tracks another one.
pub fn is_tracking(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize) -> bool {
    track_of(proxies, p, s).is_some()
}

/// `set server health up|down` on server `s` of proxy `p` (not a tracker: refused before):
/// the operational state moves, the admin state stays.
pub fn apply_health(proxies: &(impl crate::table::ProxyList + ?Sized), checks: &mut [crate::check::ServerCheckState], p: usize, s: usize, up: bool, cause: Cause<'_>) {
    let Some(px) = proxies.get(p) else { return };
    let mut ops = lock_ops(px);
    adopt(&mut ops, p, checks);
    if let Some(c) = checks.iter_mut().find(|c| c.proxy() == p && c.server() == s && c.last_status_code != "RETIRED") {
        c.set_health(up);
        publish_view(px, c);
        set_raw(proxies, p, s, c.published(), Kind::Op, cause);
    } else if let Some(cur) = px.srv_set().at(s).and_then(|v| v.raw_status()) {
        queue(&mut ops, px, s, CheckOp::Health(up));
        set_raw(proxies, p, s, crate::check::health_transition(cur, up), Kind::Op, cause);
    }
}

/// `set server health stopping` on server `s` of proxy `p` (not a tracker): the operational
/// state becomes stopping (`NOLB`), the counter goes to full health, the admin state stays.
pub fn apply_health_stopping(proxies: &(impl crate::table::ProxyList + ?Sized), checks: &mut [crate::check::ServerCheckState], p: usize, s: usize, cause: Cause<'_>) {
    let Some(px) = proxies.get(p) else { return };
    let mut ops = lock_ops(px);
    adopt(&mut ops, p, checks);
    if let Some(c) = checks.iter_mut().find(|c| c.proxy() == p && c.server() == s && c.last_status_code != "RETIRED") {
        c.set_stopping();
        publish_view(px, c);
        set_raw(proxies, p, s, c.published(), Kind::Op, cause);
    } else if let Some(cur) = px.srv_set().at(s).and_then(|v| v.raw_status()) {
        queue(&mut ops, px, s, CheckOp::HealthStopping);
        set_raw(proxies, p, s, crate::check::health_transition_stopping(cur), Kind::Op, cause);
    }
}

/// Applies an observed-traffic `health_adjust` trigger (`error-limit` reached) from a worker
/// thread: queues [`CheckOp::HealthAdjust`] for the check owner, and for `mark-down` also
/// immediately marks the server down in `Proxy::server_statuses`.
pub fn apply_health_adjust(
    proxies: &(impl crate::table::ProxyList + ?Sized),
    p: usize,
    s: usize,
    on_error: alcyon_config::OnErrorMode,
    status: crate::check::HanaStatus,
    consecutive: u32,
) {
    let Some(px) = proxies.get(p) else { return };
    let mut ops = lock_ops(px);
    queue(&mut ops, px, s, CheckOp::HealthAdjust { on_error, status, consecutive });
    OWNER_WAKE.store(true, Ordering::Release);
    if on_error == alcyon_config::OnErrorMode::MarkDown {
        if let Some(cur) = px.srv_set().at(s).and_then(|v| v.raw_status()) {
            set_raw(proxies, p, s, crate::check::health_transition(cur, false), Kind::Op, Cause::Cli);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::ServerCheckState;

    /// Backend `b`: `s1` checked, `s2` a backup; the check of `s1` as worker 0 holds it.
    fn setup() -> (crate::engine::Proxies, ServerCheckState) {
        let c = "defaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1 check inter 200ms fall 1 rise 1\n    server s2 127.0.0.1:1 backup\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let proxies = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let p = proxies.iter().position(|x| x.name == "b").expect("b");
        let cfg = proxies[p].srv_set().at(0).and_then(|v| v.check_config().cloned()).expect("check");
        let addr = proxies[p].srv_set().at(0).and_then(|v| v.addr()).expect("s1");
        let check = ServerCheckState::new(p, 0, addr, cfg, alcyon_sched::Tick(1));
        (proxies, check)
    }

    fn lines(proxies: &(impl crate::table::ProxyList + ?Sized)) -> Vec<String> {
        // A process has one set of proxies and `drain` lets one caller in at a time: these tests,
        // each with proxies of its own, take turns.
        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        crate::srvlog::drain(proxies, |_, _, l| out.push(l.to_owned()));
        out
    }

    fn status(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize) -> u8 {
        proxies[p].srv_set().at(0).and_then(|v| v.raw_status()).expect("s1")
    }

    /// T593: the stats page runs on any worker, the check of the server on worker 0 only. A
    /// change made where the check is not (an empty `checks`) is applied and logged once, and
    /// the owner's next check step keeps it instead of putting its own stale state back.
    #[test]
    fn admin_change_from_a_worker_without_the_check() {
        let (proxies, mut check) = setup();
        let p = check.proxy();
        publish_check(&proxies, &mut check);
        drop(lines(&proxies));

        apply_admin(&proxies, &mut [], p, 0, ServerStatus::Maint, Cause::WebDisable);
        publish_check(&proxies, &mut check);
        assert_eq!(status(&proxies, p), ServerStatus::Maint as u8);
        let l = lines(&proxies);
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].starts_with("Server b/s1 is going DOWN for maintenance ('disable' on stats page)."), "{l:?}");

        apply_admin(&proxies, &mut [], p, 0, ServerStatus::Up, Cause::Web);
        publish_check(&proxies, &mut check);
        assert_eq!(status(&proxies, p), ServerStatus::Up as u8);
        assert_eq!(lines(&proxies), ["Server b/s1 is UP/READY (leaving forced maintenance)."]);
    }

    /// T593, the test's sequence: `hdown` and `hrunn` on the stats page of another worker,
    /// then `set server b/s1 health down` on the CLI (worker 0, the owner).
    #[test]
    fn health_change_from_a_worker_without_the_check() {
        let (proxies, mut check) = setup();
        let p = check.proxy();
        publish_check(&proxies, &mut check);
        drop(lines(&proxies));

        apply_health(&proxies, &mut [], p, 0, false, Cause::Web);
        publish_check(&proxies, &mut check);
        assert_eq!(status(&proxies, p), ServerStatus::Down as u8);
        let l = lines(&proxies);
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].starts_with("Server b/s1 is DOWN, changed from Web interface."), "{l:?}");

        apply_health(&proxies, &mut [], p, 0, true, Cause::Web);
        publish_check(&proxies, &mut check);
        assert_eq!(status(&proxies, p), ServerStatus::Up as u8);
        let l = lines(&proxies);
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].starts_with("Server b/s1 is UP, changed from Web interface."), "{l:?}");

        apply_health(&proxies, std::slice::from_mut(&mut check), p, 0, false, Cause::Cli);
        assert_eq!(status(&proxies, p), ServerStatus::Down as u8);
        let l = lines(&proxies);
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].starts_with("Server b/s1 is DOWN, changed from CLI."), "{l:?}");
    }

    /// `set server health stopping` on a server whose check the caller holds: the counter goes
    /// to full health, the operational state becomes stopping, and the published status is `NOLB`.
    #[test]
    fn health_stopping_from_the_check_owner_sets_full_health() {
        let (proxies, mut check) = setup();
        let p = check.proxy();
        publish_check(&proxies, &mut check);
        drop(lines(&proxies));

        apply_health_stopping(&proxies, std::slice::from_mut(&mut check), p, 0, Cause::Cli);
        assert_eq!(check.status, ServerStatus::Nolb);
        assert_eq!(status(&proxies, p), ServerStatus::Nolb as u8);

        // A change from another worker (empty slice) is queued and taken by the owner.
        apply_health_stopping(&proxies, &mut [], p, 0, Cause::Cli);
        assert_eq!(status(&proxies, p), ServerStatus::Nolb as u8);
        adopt_for(&proxies, &mut check);
        assert_eq!(check.status, ServerStatus::Nolb);
    }

    /// A check that passes after an `hdown` made on another worker brings a `rise 1` server
    /// back up (measured on `HAProxy` 3.5-dev8, `nbthread 4`): the owner takes the change in
    /// before the step, and the verdict lands on top of it.
    #[test]
    fn a_check_after_a_change_from_another_worker_lands_on_top() {
        let (proxies, mut check) = setup();
        let p = check.proxy();
        publish_check(&proxies, &mut check);
        apply_health(&proxies, &mut [], p, 0, false, Cause::Web);
        drop(lines(&proxies));
        adopt_for(&proxies, &mut check);
        check.on_success(0);
        publish_check(&proxies, &mut check);
        assert_eq!(status(&proxies, p), ServerStatus::Up as u8);
        let l = lines(&proxies);
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].starts_with("Server b/s1 is UP, reason: Layer4 check passed"), "{l:?}");
    }

    /// `ehlth`/`dhlth` on another worker are queued and taken in by the owner in order; an
    /// op for a check that is not in the slice the owner passes stays queued for it.
    #[test]
    fn check_enable_from_a_worker_without_the_check_and_ops_of_other_checks() {
        let c = "defaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1 check\n    server s2 127.0.0.1:1 check\n    server s3 127.0.0.1:1\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let proxies = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let p = proxies.iter().position(|x| x.name == "b").expect("b");
        let mk = |s: usize| {
            let cfg = proxies[p].srv_set().at(s).and_then(|v| v.check_config().cloned()).expect("check");
            ServerCheckState::new(p, s, proxies[p].srv_set().at(s).and_then(|v| v.addr()).expect("addr"), cfg, alcyon_sched::Tick(1))
        };
        let (mut c1, mut c2) = (mk(0), mk(1));
        assert!(!set_check_enabled(&proxies, &mut [], p, 2, false, alcyon_sched::Tick(1)), "s3 has no check");

        // `hdown` on s2 elsewhere; s1's check step leaves it queued for s2's.
        apply_health(&proxies, &mut [], p, 1, false, Cause::Web);
        publish_check(&proxies, &mut c1);
        assert_eq!(c2.status, ServerStatus::Up);
        adopt_for(&proxies, &mut c2);
        assert_eq!(c2.status, ServerStatus::Down);

        assert!(set_check_enabled(&proxies, &mut [], p, 0, false, alcyon_sched::Tick(1)));
        assert!(c1.enabled);
        adopt_for(&proxies, &mut c1);
        assert!(!c1.enabled);
        // The owner's own `enable health` takes the queue in first, then reschedules.
        assert!(set_check_enabled(&proxies, &mut [], p, 0, false, alcyon_sched::Tick(1)));
        assert!(set_check_enabled(&proxies, std::slice::from_mut(&mut c1), p, 0, true, alcyon_sched::Tick(7)));
        assert!(c1.enabled);
        assert_eq!(c1.next_check, alcyon_sched::Tick(7));
        drop(lines(&proxies));
    }

    #[test]
    fn check_index_static_prefix_dynamic_and_retired_static_reuse() {
        let c = "defaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1 check\n    server s2 127.0.0.1:2 check\n    server s3 127.0.0.1:3 check\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let proxies = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let p = proxies.iter().position(|x| x.name == "b").expect("b");
        let mk = |s: usize| {
            let cfg = proxies[p].srv_set().at(s).and_then(|v| v.check_config().cloned()).expect("check");
            ServerCheckState::new(p, s, proxies[p].srv_set().at(s).and_then(|v| v.addr()).expect("addr"), cfg, alcyon_sched::Tick(1))
        };
        let mut checks = vec![mk(0), mk(1)];
        let mut idx = CheckIndex::from_sorted(2);
        assert_eq!(idx.get(p, 0, &checks), Some(0));
        assert_eq!(idx.get(p, 1, &checks), Some(1));
        assert_eq!(idx.get(p, 2, &checks), None);

        // Appending dynamic slots out of `(proxy, server)` order exercises both `CheckIndex`
        // lookup and the non-prefix fallback in `check_view`.
        let i2 = idx.alloc_slot(&mut checks, mk(2));
        assert_eq!(i2, 2);
        let i_extra = idx.alloc_slot(&mut checks, mk(1));
        assert_eq!(i_extra, 3);
        checks[1].last_status_code = "RETIRED";
        assert_eq!(idx.get(p, 2, &checks), Some(2));
        assert!(check_view(&proxies[p], &checks, p, 1).is_some());
        assert!(check_view(&proxies[p], &checks, p, 2).is_some());
        checks[1].last_status_code = "INI";

        // Retiring static slot 0 and reusing it promotes the sorted prefix cleanly.
        let r0 = idx.remove(p, 0, &checks);
        assert_eq!(r0, Some(0));
        checks[0].last_status_code = "RETIRED";
        assert_eq!(idx.get(p, 0, &checks), None);
        idx.push_free(0);
        let reused = idx.alloc_slot(&mut checks, mk(0));
        assert_eq!(reused, 0);
        assert_eq!(idx.get(p, 0, &checks), Some(0));
        assert_eq!(idx.get(p, 1, &checks), Some(1));
    }
}

/// Whether another server's `track` names server `s` of proxy `p` (`SRV_F_NAME_REFD`).
#[must_use]
pub fn is_tracked(proxies: &(impl crate::table::ProxyList + ?Sized), p: usize, s: usize) -> bool {
    proxies.iter().any(|px| px.srv_set().tracks().is_some_and(|t| t.iter().flatten().any(|t| t.target == (p, s))))
}
