// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The servers of one backend, read through one door (T637, slices S1a and S1b).
//!
//! A server is a position in about 25 parallel arrays. They live in [`ServerArrays`] (inline in
//! [`Proxy`]) and [`ServerIdArrays`] (in [`ProxyIdInfo`]), whose fields are private to this
//! module: the compiler, not only `harness/server_set_census.py`, keeps every other file from
//! naming one. Every reader and writer goes through [`ServerSet`] (by slot, for the request
//! path, which holds a slot number for the life of a stream) and [`Srv`] (a server that
//! exists). When the set of servers can change at run time
//! (`docs/design/runtime-server-set-2026-11-16.md`) there is one place that knows what a
//! missing server looks like.
//!
//! Today the set is a *view* of the proxy's arrays: nothing is copied and nothing changes
//! behaviour. A slot is empty when its name is empty (a configured server always has one), and
//! [`ServerSet::at`], [`ServerSet::find`], [`ServerSet::by_puid`] and [`ServerSet::live`] do
//! not return an empty slot. The by-slot accessors the request path uses (`status_at`,
//! `actconn_inc`, ...) do not look at the name: they are the loads the old code made.
//!
//! The hot state several threads write (status, stream count, session rate) is one array of
//! `Cell`s in [`ServerCells`], shared by every clone of the proxy. Configured servers live in
//! `base` and the fixed arrays; servers added at run time claim an [`AddedCell`] inside
//! [`ServerCells::more`]'s doubling segments, so configured slots keep their exact fast path.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::check::{ServerCheckConfig, ServerStatus};
use alcyon_config::ast::WsProto;
use crate::engine::{Proxy, ProxyIdInfo, RateCtr, SrvPoolCfg};
use crate::track::Track;
use alcyon_stick_table::{KeyCell, KeyId, ServerKey, ServerKeyType};

type RetrCounts = std::collections::HashMap<usize, (u64, u64, u64)>;

const ADD_SEG_SHIFT: u32 = 2;
const ADD_SEG_COUNT: usize = 16;

/// Maps a 0-based added-server offset to `(segment_index, offset_in_segment)` across
/// doubling segments of size `4, 8, 16, ...`.
#[inline]
fn added_coords(off: usize) -> Option<(usize, usize)> {
    let shifted = off.checked_add(1usize << ADD_SEG_SHIFT)?;
    let b = shifted.ilog2();
    let seg = (b - ADD_SEG_SHIFT) as usize;
    if seg >= ADD_SEG_COUNT {
        return None;
    }
    let pos = shifted - (1usize << b);
    Some((seg, pos))
}

/// Whether a server can be added to `added` others.
fn room_after(added: usize) -> bool {
    added_coords(added).is_some()
}

/// The hot, shared state of one server: what several threads write (T637 section 3.1's `Cell`,
/// without the address, the weight and the `maxconn`, which keep their own types for `base`).
#[derive(Debug, Default)]
struct Cell {
    status: AtomicU8,
    actconn: AtomicU32,
    rate: RateCtr,
    /// Set by `purge server` on a server with active streams: it accepts no new requests and
    /// is deleted once its active stream count drops to zero (`hk::PURGE`).
    to_purge: std::sync::atomic::AtomicBool,
}

/// What the entries of a `stick` rule find a server by ([`ServerSet::key_at`]): its name and its
/// address. None until they are asked for, and after they changed.
#[derive(Debug, Default)]
struct ServerKeys {
    name: KeyCell,
    addr: KeyCell,
}

/// Shared runtime state of one server added after startup (`idx >= base.len()`).
#[derive(Debug)]
struct AddedCell {
    cell: Cell,
    keys: ServerKeys,
    addr: crate::srv_rt::SeqAddr,
    weight: AtomicU32,
    maxconn: AtomicU32,
    rmaint: AtomicU8,
    queue_max: AtomicU32,
    queue_len: AtomicU32,
    rename_gen: std::sync::atomic::AtomicU64,
    rename: OnceLock<crate::srv_rt::NameSlot>,
    observe: OnceLock<Box<ObserveSlot>>,
    counters: OnceLock<Box<crate::statcnt::TxnCounters>>,
    idle_count: crate::engine::SrvIdleCount,
    per_thread: OnceLock<Box<[crate::statcnt::PerThreadHotRow]>>,
    per_thread_epoch: std::sync::atomic::AtomicU64,
}

impl AddedCell {
    fn ensure_per_thread(&self, threads: usize) {
        let _ = self.per_thread.get_or_init(|| {
            (0..threads.max(1))
                .map(|_| crate::statcnt::PerThreadHotRow::default())
                .collect()
        });
    }
}

impl Default for AddedCell {
    fn default() -> Self {
        Self {
            cell: Cell::default(),
            keys: ServerKeys::default(),
            addr: crate::srv_rt::SeqAddr::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
            weight: AtomicU32::new(crate::srv_rt::ServerWeights::pack(1)),
            maxconn: AtomicU32::new(crate::srv_rt::ServerMaxconns::NONE),
            rmaint: AtomicU8::new(0),
            queue_max: AtomicU32::new(0),
            queue_len: AtomicU32::new(0),
            rename_gen: std::sync::atomic::AtomicU64::new(0),
            rename: OnceLock::new(),
            observe: OnceLock::new(),
            counters: OnceLock::new(),
            idle_count: crate::engine::SrvIdleCount::default(),
            per_thread: OnceLock::new(),
            per_thread_epoch: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Default)]
struct BaseRename {
    gen: std::sync::atomic::AtomicU64,
    name: OnceLock<crate::srv_rt::NameSlot>,
}

/// Doubling segments of [`AddedCell`]s, allocated lazily on first push and never freed while
/// the backend lives.
#[derive(Debug, Default)]
struct Added {
    segments: [OnceLock<Box<[AddedCell]>>; ADD_SEG_COUNT],
}

impl Added {
    fn get(&self, off: usize) -> Option<&AddedCell> {
        let (seg, pos) = added_coords(off)?;
        self.segments.get(seg)?.get()?.get(pos)
    }

    #[expect(clippy::expect_used, reason = "`add server` checks `ServerSet::has_room` first")]
    fn get_or_init(&self, off: usize) -> &AddedCell {
        let (seg, pos) = added_coords(off).expect("added server slot within segment capacity");
        let slice = self.segments[seg].get_or_init(|| {
            let len = (1usize << ADD_SEG_SHIFT) << seg;
            (0..len).map(|_| AddedCell::default()).collect()
        });
        &slice[pos]
    }

    fn iter_initialized(&self) -> impl Iterator<Item = &AddedCell> {
        self.segments.iter().filter_map(OnceLock::get).flat_map(|s| s.iter())
    }
}

/// The cells of the servers of the configuration (`base`). Later slices add the servers
/// created at run time next to it; one object shared by every table of the proxy.
///
/// The per-server `maxqueue` and queue length of the proxy, in one object:
///
/// - `max`: each server's load-only `maxqueue` (0 is unlimited, the default);
/// - `queue`: the requests queued on each server now (`HAProxy`'s `srv->queueslength`).
///
/// Allocated only for a proxy that has a server with a positive `maxqueue` (at load) or
/// that actually queues a request on one of its servers (on the first such queueing, at
/// run time); every other proxy keeps no array, so a configuration of 60,000 backends
/// costs nothing here. A request queued on a server keeps an [`SrvQueue`] by `Arc`, so it
/// can count itself in and out, the counter included, when the backend's arrays are gone
/// (`del backend` while it waits).
#[derive(Debug, Default)]
struct ServerQueueState {
    max: Box<[AtomicU32]>,
    queue: Box<[AtomicU32]>,
    /// Each server's `minconn` (the dynamic connection limit's floor, `srv_dynamic_maxconn`),
    /// post-`srv_minmax_conn_apply`: present only when some server's limit is dynamic
    /// (`minconn` below `maxconn`, with a `fullconn`), and then the state is made at load.
    /// Every other proxy's `minconn` is its `maxconn`, kept nowhere: a field of its own in
    /// `ServerArrays` cost 16 bytes a backend, over the 60,000-backend bound
    /// (`request_allocations.rs`).
    min: Option<Box<[AtomicU32]>>,
}

/// The cells of the servers of the configuration (`base`). Later slices add the servers
/// created at run time next to it; one object shared by every table of the proxy.
///
/// `queue_max` holds the proxy's [`ServerQueueState`]; see it for why most proxies have
/// none.
#[derive(Debug, Default)]
struct ServerCells {
    base: Box<[Cell]>,
    /// Each server's `tcp-md5sig` key, in `base` order: the RFC 2385 signature set on the
    /// outgoing socket before `connect` (`alcyon_mmsg::set_tcp_md5sig`). Built once at load
    /// and read plain; absent when no server of the backend has a key, so a backend without
    /// signatures allocates nothing here. Lives in the `Arc`'d cells (not in
    /// [`ServerArrays`]) because `ServerArrays` sits inline in `Proxy`, whose size is
    /// bounded in `struct_sizes.rs`.
    md5sig: Option<Box<[Option<Arc<str>>]>>,
    /// Each server's `cc <algo>`, in `base` order: the TCP congestion control algorithm set
    /// on the outgoing socket before `connect` (`setsockopt` `TCP_CONGESTION`). Built once at
    /// load and read plain; absent when no server of the backend has one, so a backend without
    /// one allocates nothing here (no per-connection `setsockopt`). Like `md5sig`, lives in
    /// the `Arc`'d cells, not in [`ServerArrays`].
    cc: Option<Box<[Option<Arc<str>>]>>,
    /// Each server's `tcp-ut <delay>`, in `base` order: the TCP user timeout, in ms, set on
    /// the outgoing socket before `connect` (`setsockopt` `TCP_USER_TIMEOUT`). Built once at
    /// load and read plain; absent when no server of the backend has one, so a backend without
    /// one allocates nothing here (no per-connection `setsockopt`). Like `md5sig`, lives in
    /// the `Arc`'d cells, not in [`ServerArrays`].
    tcp_ut: Option<Box<[Option<u32>]>>,
    /// How a `mode log` backend reaches each server ([`SrvSet::log_server_at`]), for those that
    /// say more than their address.
    log: Box<[(u32, alcyon_config::ast::server::LogServer)]>,
    /// Each server's `http-hardening` profile index, in `base` order: the profile whose mask
    /// applies to its responses (rows 15/16), resolved per response from the live registry.
    /// Built once at load and read plain; absent when no server of the backend has one, so a
    /// backend without profiles allocates nothing here. Like `tcp_ut`, lives in the `Arc`'d
    /// cells, not in [`ServerArrays`].
    http_hardening: Option<Box<[Option<u32>]>>,
    /// Each server's `redir <prefix>`, in `base` order: `GET`/`HEAD` requests to such a
    /// server are a `302` to `<prefix><path>`, the server never contacted. Built once at
    /// load and read plain; absent when no server of the backend has a prefix, so a backend
    /// without redirects allocates nothing here. Lives in the `Arc`'d cells (not in
    /// [`ServerArrays`]) because `ServerArrays` sits inline in `Proxy`, whose size is
    /// bounded in `struct_sizes.rs`.
    redir: Option<Box<[Option<Arc<str>>]>>,
    /// Each server's `on-marked-*` bits, in `base` order: bit 0 is `on-marked-down
    /// shutdown-sessions`, bit 1 `on-marked-up shutdown-backup-sessions`. Built once at load
    /// and read when the server's state changes; absent when no server of the backend has
    /// either, as `md5sig` is.
    marked: Option<Box<[u8]>>,
    /// Each server's `slowstart` warm-up in seconds, in `base` order (0: none), and when
    /// the server last came back from stopped (`Down` or `Maint`) to running, in
    /// [`crate::statcnt::now_ms`] (0: never since the start): the warm-up anchor
    /// (`srv->last_change` when `srv_set_running` moves it to `STARTING`). Built once at
    /// load, and only when some server of the backend has a `slowstart`; `up_since` is
    /// written by [`crate::track::record_state_change`] on that transition. Like
    /// `md5sig`, they live in the `Arc`'d cells, not in [`ServerArrays`], whose inline
    /// size is bounded in `struct_sizes.rs`.
    slowstart: Option<Box<[AtomicU32]>>,
    up_since: Option<Box<[AtomicU64]>>,
    queue_max: OnceLock<Box<ServerQueueState>>,
    /// Per-base-slot rename cells, allocated lazily only when a re-used base slot is renamed.
    base_renames: OnceLock<Box<[BaseRename]>>,
    /// The keys of the `base` slots, from the first time one is asked for: most backends have no
    /// `stick` rule.
    base_keys: OnceLock<Box<[ServerKeys]>>,
    /// Segments for servers added after startup (`idx >= base.len()`).
    more: OnceLock<Box<Added>>,
    /// The backend's `fullconn` (`srv_dynamic_maxconn`): the backend connection count at which
    /// every server takes its full `maxconn`. At least 1 for a backend; `0` for a proxy that is
    /// not a dynamic backend (a listen keeps its static `maxconn`). Kept here, not in
    /// `ServerArrays`, whose growth moved every `Proxy` to a larger allocation (60,000-backend
    /// bound, `request_allocations.rs`).
    fullconn: u32,
}

impl ServerCells {
    /// Slot `idx` finds itself by another name or address from now on. The caller wrote the new
    /// one before, or the slot is not in use yet: whoever makes a key meanwhile ([`ServerSet::make_key`]) sees it, or is seen here.
    #[cold]
    fn forget_key(&self, idx: usize, which: fn(&ServerKeys) -> &KeyCell) {
        fence(Ordering::SeqCst);
        let keys = if idx < self.base.len() {
            self.base_keys.get().map(|k| &k[idx])
        } else {
            self.added(idx).map(|a| &a.keys)
        };
        if let Some(keys) = keys {
            which(keys).forget();
        }
    }

    #[cold]
    fn added(&self, idx: usize) -> Option<&AddedCell> {
        let off = idx.checked_sub(self.base.len())?;
        self.more.get()?.get(off)
    }

    #[cold]
    #[expect(clippy::expect_used, reason = "both callers have tested `idx` against the loaded servers")]
    fn added_or_init(&self, idx: usize) -> &AddedCell {
        let off = idx.checked_sub(self.base.len()).expect("added slot past base");
        self.more.get_or_init(Box::default).get_or_init(off)
    }

    #[cold]
    fn current_rename_gen(&self, idx: usize) -> u64 {
        if idx < self.base.len() {
            self.base_renames
                .get()
                .and_then(|v| v.get(idx))
                .map_or(0, |r| r.gen.load(Ordering::Acquire))
        } else {
            self.added(idx).map_or(0, |a| a.rename_gen.load(Ordering::Acquire))
        }
    }

    #[cold]
    fn renamed_if_newer(&self, idx: usize, since_gen: u64) -> Option<&'static str> {
        if idx < self.base.len() {
            let r = self.base_renames.get()?.get(idx)?;
            (r.gen.load(Ordering::Acquire) > since_gen).then(|| r.name.get().map(crate::srv_rt::NameSlot::current))?
        } else {
            let a = self.added(idx)?;
            (a.rename_gen.load(Ordering::Acquire) > since_gen).then(|| a.rename.get().map(crate::srv_rt::NameSlot::current))?
        }
    }

    #[cold]
    fn apply_rename(&self, idx: usize, new: &str) {
        let (gen, cell) = if idx < self.base.len() {
            let slice = self.base_renames.get_or_init(|| {
                (0..self.base.len()).map(|_| BaseRename::default()).collect()
            });
            (&slice[idx].gen, &slice[idx].name)
        } else {
            let Some(a) = self.added(idx) else { return };
            (&a.rename_gen, &a.rename)
        };
        if let Some(first) = cell.get() {
            first.append(new);
        } else {
            let _ = cell.set(crate::srv_rt::NameSlot::new(new.to_owned()));
        }
        gen.fetch_add(1, Ordering::Release);
    }
}

/// One server's queue counter, by reference: the request queued on it keeps one so it can
/// count itself in and out (`HAProxy`'s `srv->queueslength`), the counter included, when
/// the backend's arrays are gone (`del backend` while it waits).
#[derive(Clone)]
pub(crate) struct SrvQueue {
    cells: Arc<ServerCells>,
    idx: usize,
}

impl SrvQueue {
    /// This server's queue counter, creating the proxy's arrays on the first queueing. The
    /// arrays cannot be derived at load time: whether any request ever queues on a server
    /// without a `maxqueue` is decided at run time by the servers reaching their `maxconn`.
    fn counter(&self) -> &AtomicU32 {
        let n = self.cells.base.len();
        if self.idx < n {
            let st = self
                .cells
                .queue_max
                .get_or_init(|| {
                    Box::new(ServerQueueState {
                        max: (0..n).map(|_| AtomicU32::new(0)).collect(),
                        queue: (0..n).map(|_| AtomicU32::new(0)).collect(),
                        min: None,
                    })
                });
            &st.queue[self.idx]
        } else {
            #[expect(clippy::expect_used, reason = "the handle is made for a server that exists; added cells are never freed")]
            let cell = self.cells.added(self.idx).expect("queued added server slot");
            &cell.queue_len
        }
    }

    /// One more request on this server's queue.
    #[inline]
    pub(crate) fn inc(&self) {
        self.counter().fetch_add(1, Ordering::Relaxed);
    }

    /// One more request on this server's queue, only if it holds fewer than `max` (`0`:
    /// unlimited), decided and counted in one step so that requests arriving together on
    /// different threads cannot all see room for one more.
    pub(crate) fn try_inc_below(&self, max: u32) -> bool {
        self.counter()
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (max == 0 || n < max).then_some(n + 1))
            .is_ok()
    }

    /// One less.
    #[inline]
    pub(crate) fn dec(&self) {
        self.counter().fetch_sub(1, Ordering::Relaxed);
    }
}

/// A slot is named by a sample fetch, a `use-server` target, or another server's `track`.
/// `set server <b>/<s> name` refuses to rename it and `del server` refuses to remove it
/// (HAProxy `SRV_F_NAME_REFD`). Load-only: set once, never cleared.
pub const NAME_REFD: u8 = 0x1;
/// A `resolvers` section resolves the slot's address at run time (HAProxy
/// `SRV_F_NON_PURGEABLE`). `del server` refuses it, but a rename is allowed. Load-only.
pub const NON_PURGEABLE: u8 = 0x2;
/// A server marked `non-stick` (HAProxy `SRV_F_NON_STICK`): a request it serves is never written
/// to a stick table, so the next one is load-balanced again. Load-only: set once, never cleared.
pub const NON_STICK: u8 = 0x4;

/// The per-server arrays of a [`Proxy`], private to this module (T637, section 4.2): the only
/// way to a server is [`ServerSet`].
#[derive(Debug, Clone)]
pub struct ServerArrays {
    cells: Arc<ServerCells>,
    /// Each server's address, shared by every worker: `set server ... addr` changes it
    /// in place (T177).
    servers: crate::srv_rt::ServerAddrs,
    server_ids: crate::srv_rt::ServerNames,
    /// Each server's persistence cookie value (`server ... cookie <value>`). A server
    /// without one is never chosen by a cookie, not even by its name.
    server_cookies: Vec<Option<Box<str>>>,
    /// Each server's dynamic cookie value (`cookie ... dynamic`): what the backend's
    /// `dynamic-cookie-key` computes for a server without a `cookie` value of its own.
    /// `None` for a server that has one, or that has no dynamic value.
    server_dyn_cookies: crate::srv_rt::ServerDynCookies,
    /// `track` of each server (`None` for one that tracks nothing; empty when none does).
    server_track: Option<Arc<Vec<Option<crate::track::Track>>>>,
    /// Each server's current weight and its configured one (`iweight`: what `set server
    /// ... weight <n>%` is a share of, and the `initial` of `get weight`), shared by every
    /// worker: `set weight` changes it in place (T177).
    server_weights: crate::srv_rt::ServerWeights,
    server_send_proxy: Vec<bool>,
    /// `tfo` per server, in `servers` order.
    server_tfo: Vec<bool>,
    server_send_proxy_v2: Vec<bool>,
    /// `proxy-v2-options` (`PPV2_*` bits), per server.
    server_pp_v2_options: Vec<u8>,
    server_backups: Vec<bool>,
    /// Each server's load-only "pointed to" flags, one byte per slot ([`NAME_REFD`],
    /// [`NON_PURGEABLE`]): a sample fetch's argument (`srv_is_up(be/s)` and the other `srv_*`),
    /// a `use-server` target, or another server's `track` names it, so `set server <b>/<s> name`
    /// refuses to rename it and `del server` refuses to remove it; a `resolvers` section resolves
    /// its address, so `del server` refuses it (a rename stays allowed). One byte per slot, not
    /// two `bool` arrays, so the flags do not grow `Proxy`'s inline size (`struct_sizes.rs`).
    /// Empty when no server has either flag.
    server_name_flags: Box<[u8]>,
    /// Each server's `maxconn`, shared by every worker: `set maxconn server` changes it in
    /// place (T177).
    server_maxconn: crate::srv_rt::ServerMaxconns,
    /// Per server `(wretr, wredis, econ)`: retries on it, redispatches away from it, and
    /// streams whose last connect attempt, out of retries, failed on it.
    server_retr: Arc<std::sync::Mutex<RetrCounts>>,
    /// Each server's check parameters, `None` for a server without `check`. The servers
    /// whose parameters are the same share one (T304: 60,000 servers of a backend hold one).
    server_check_configs: Vec<Option<Arc<ServerCheckConfig>>>,
    /// Each server's TLS (`server ... ssl`), `None` for a plaintext one (T113).
    server_tls: Vec<Option<Arc<crate::srv_tls::ServerTls>>>,
    /// Each server's health-check TLS (`check-ssl`, or `ssl` inherited), `None` for
    /// plaintext checks.
    server_check_tls: Vec<Option<Arc<crate::srv_tls::CheckTls>>>,
    /// Each server's `pool-conn-name` sample expression (`server ... pool-conn-name <expr>`),
    /// `None` for a server without one: its idle pool is shared across requests (the common
    /// case, no evaluation on the request path). `None` when no server has one: one pointer
    /// on every proxy (`struct_sizes.rs`), as `server_track`.
    server_pool_conn_name: Option<Arc<Vec<Option<Arc<alcyon_sample::Expr>>>>>,
}

/// One server's `set-proxy-v2-tlv-fmt(<id>) [<fmt>]` TLVs (`srv->pp_tlvs`), compiled once
/// and in the order `make_proxy_line_v2` sends them: the `default-server` ones first, then
/// the server's own. `fmt` is `None` for a TLV without a format, whose value is empty.
/// Per-server `observe` / `error-limit` / `on-error` runtime state.
#[derive(Debug, Default)]
pub struct ObserveSlot {
    pub observe: alcyon_config::ObserveMode,
    pub on_error: alcyon_config::OnErrorMode,
    pub error_limit: u32,
    pub consecutive_errors: std::sync::atomic::AtomicU32,
    pub failed_hana: std::sync::atomic::AtomicU64,
}

#[derive(Debug, Clone)]
pub struct SrvPpv2Tlvs {
    pub tlvs: Vec<(u8, Option<Arc<crate::logfmt::LogFormat>>)>,
}

/// Name override for a slot when slots have been deleted or added at run time (P1).
#[derive(Debug, Clone)]
enum SlotName {
    Base,
    Custom { name: Box<str>, rename_gen: u64 },
}

/// The `source` of a server (`srv->conn_src`): the address, and either a single port or a port
/// range, the proxy binds to on the connections it opens to the server. The port is taken in
/// turn from the range with a round-robin counter shared across the proxy's clones (an `Arc`),
/// so every connection to the server gets the next port and cycles through the range; a single
/// port (`port` non-zero, `range_count` 0) is always reused, with `SO_REUSEADDR` so the closed
/// connection's port comes back (S5).
#[derive(Debug, Clone)]
struct ServerSource {
    /// The address to bind to.
    addr: IpAddr,
    /// The single source port; 0 when the source is a range.
    port: u16,
    /// The low end of the range; 0 when not a range.
    range_low: u16,
    /// The number of ports in the range; 0 when not a range.
    range_count: u16,
    /// The round-robin counter, shared by every clone of this proxy; `None` when not a range.
    counter: Option<Arc<AtomicU32>>,
}

impl ServerSource {
    /// The source port for the next connection to this server, cycling through the range; or
    /// the single port.
    fn next_port(&self) -> u16 {
        match self.range_count {
            0 => self.port,
            n => self.range_low + (self.counter.as_ref().map_or(0, |c| c.fetch_add(1, Ordering::Relaxed)) as u16 % n),
        }
    }
}

/// The per-server arrays of a [`ProxyIdInfo`], private to this module for the same reason.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Default)]
pub struct ServerIdArrays {
    /// Per-slot live name/presence override, empty at load (`Base` for `0..base_len`).
    slot_names: Vec<Option<SlotName>>,
    /// Live slots in listing order (newest/re-added last); `None` at load (`0..len`).
    live_order: Option<Vec<u32>>,
    /// Each server's numeric id in this proxy (`puid`), what `srv_id`, the `sid` column of
    /// `show stat` and `show servers state` report, and where the server's points on a
    /// consistent-hash ring come from. Empty when no server has an `id` of its own: they are
    /// then 1, 2, 3...; read it with [`Proxy::server_puid`].
    server_puids: Vec<u32>,
    /// Whether each server has an `id` of its own (`srv_f_forced_id`); empty when none does
    /// (see [`Proxy::server_forced_id`]).
    server_forced_ids: Vec<bool>,
    /// What `show servers state` reports as each server's `srv_check_health` while no check
    /// runs on it; empty when that is 0 for all (see [`Proxy::server_init_health`]).
    server_init_health: Vec<u32>,
    /// Which servers the configuration disabled (`SRV_ADMF_CMAINT`, 4 in `show servers state`
    /// whatever the CLI does afterwards); empty when none (see [`Proxy::server_cmaint`]).
    server_cmaint: Vec<bool>,
    /// Which servers were given `no-ssl` (`srv_use_ssl` -1 in `show servers state`); empty
    /// when none (see [`Proxy::server_no_ssl`]).
    server_no_ssl: Vec<bool>,
    /// Which servers have no address (`init-addr none` after a name did not resolve, or a
    /// resolver took it: `SRV_ADMF_RMAINT`, 32 in `show servers state`, `MAINT
    /// (resolution)`), and the operator's admin state kept under it (`SRV_ADMF_FMAINT`,
    /// `SRV_ADMF_FDRAIN`): 0 none, else 1 + that [`ServerStatus`]; empty when no server's
    /// address is a name (see [`Proxy::server_rmaint`], [`Proxy::server_rmaint_kept`]).
    server_rmaint: Arc<Vec<std::sync::atomic::AtomicU8>>,
    /// The name each server's address was written as (`srv_fqdn`); empty when no server's
    /// was (see [`Proxy::server_fqdn`]).
    server_fqdns: Vec<Option<Box<str>>>,
    /// Which servers' `srv_fqdn` the server-state file had changed from the CLI
    /// (`SRV_ADMF_FQDN_CHANGED`, 64 in `srv_admin_state`; T490); empty when none.
    server_fqdn_changed: Vec<bool>,
    /// The slots of the servers whose name is an SRV record (`srvrecord`, T487): the target
    /// each took and `SRV_ADMF_FQDN_CHANGED`; `None` when no server's name is one.
    server_srv: Option<Arc<crate::resolvers::SrvSlots>>,
    /// Each server's `port` (`check port`, `default-server port`): `srv_agent_port`, and
    /// `srv_check_port` of a server with no check; empty when no server has one.
    server_check_ports: Vec<u16>,
    /// Each server's `addr` (`check addr`): empty when no server has one.
    server_check_addrs: Vec<Option<std::net::SocketAddr>>,
    /// Each server's `socks4 <proxy>`: the connection goes to the proxy, which dials the
    /// server; empty when no server has a tunnel (kept off `Proxy`'s inline size,
    /// `struct_sizes.rs`).
    server_socks4: Vec<Option<SocketAddr>>,
    /// Each server's `source <addr>[:<port>]`: the address (and port or range) the proxy binds
    /// to on the connections to the server; empty when no server has one (kept off `Proxy`'s
    /// inline size, `struct_sizes.rs`).
    server_source: Vec<Option<ServerSource>>,
    /// The proxy's own `source` (`px->conn_src`, `ServerExtras::proxy_source`): the servers
    /// with no `source` of their own bind to it, including those added on the CLI.
    proxy_source: Option<SocketAddr>,
    /// Each server's `check-via-socks4`: the health checks ride the tunnel; empty when none.
    server_check_via_socks4: Vec<bool>,
    /// Per-server `observe` state; `None` when no server enables `observe`.
    server_observe: Option<Arc<Vec<ObserveSlot>>>,
    /// Servers with `agent-check` (or `agent-*` options) configured.
    server_agent_checks: Vec<(u32, alcyon_config::ast::AgentCheckConfig)>,
    /// `pool-max-conn`, `pool-low-conn` and `pool-purge-delay` per server; empty when every
    /// server has the defaults (read it with [`ProxyIdInfo::server_pool`]). Read when a
    /// server connection is released, so it lives here, off `Proxy`'s inline size
    /// (`struct_sizes.rs`).
    server_pool: Vec<SrvPoolCfg>,
    /// What the server-state file gave each server (T490, [`crate::server_state`]): read
    /// by `init_checks` and by the `lastchg` columns; empty when no file was applied.
    server_restored: Vec<Option<crate::server_state::Restored>>,
    /// Each server's `set-proxy-v2-tlv-fmt(<id>) [<fmt>]` TLVs, compiled; a `None` slot
    /// has none and the outer `None` means no server of the proxy does, so a proxy without
    /// the keyword pays nothing to look (read it with [`ServerSet::pp_tlv_fmts_at`]).
    server_pp_tlv_fmts: Option<Arc<Vec<Option<Arc<SrvPpv2Tlvs>>>>>,
    /// Each server's port offset: `+N`/`-N` after the port of a `server` address (a
    /// `SRV_F_MAPPORTS` server with a non-zero offset), `0` for a fixed port or no port.
    /// The address itself keeps port 0 (it is the server's identity), so the offset lives
    /// beside it, here off `Proxy`'s inline size (`struct_sizes.rs`); read it with
    /// [`ServerSet::port_ofst_at`].
    server_port_ofst: Vec<i32>,
    /// Sparse `(slot, guid)` for servers configured with `guid <val>` (Decision P3).
    server_guids: Vec<(u32, Box<str>)>,
    /// Sparse `(slot, path)` for servers whose address is a UNIX socket (`unix@<path>` or
    /// bare `/<path>`); the server's `SocketAddr` is a placeholder and the path is what the
    /// connect path uses. Empty when no server of the section is one.
    server_unix: Vec<(u32, Box<str>)>,
    /// Each server's consistent-hash ring key (`hash-key`); empty when every server uses the
    /// default (`id`), else one per server (read with [`Proxy::server_hash_key`]).
    server_hash_keys: Vec<alcyon_config::ast::HashKey>,
}

impl Default for ServerArrays {
    fn default() -> Self {
        Self {
            cells: Arc::default(),
            servers: Vec::new().into(),
            server_ids: crate::srv_rt::ServerNames::default(),
            server_cookies: Vec::new(),
            server_dyn_cookies: crate::srv_rt::ServerDynCookies::default(),
            server_track: None,
            server_weights: std::iter::empty().collect(),
            server_send_proxy: Vec::new(),
            server_tfo: Vec::new(),
            server_send_proxy_v2: Vec::new(),
            server_pp_v2_options: Vec::new(),
            server_backups: Vec::new(),
            server_name_flags: Box::default(),
            server_maxconn: std::iter::empty().collect(),
            server_retr: Arc::default(),
            server_check_configs: Vec::new(),
            server_tls: Vec::new(),
            server_check_tls: Vec::new(),
            server_pool_conn_name: None,
        }
    }
}

impl ServerArrays {
    /// The arrays of a section's `servers`. `fullconn` is the backend's `fullconn` (at least 1
    /// for a backend, `0` for a proxy that is not a dynamic backend).
    pub(crate) fn build(servers: &[alcyon_config::Server], extras: &alcyon_config::ast::ServerExtras, check_timeout: Option<Duration>, fullconn: u32, dynamic_cookie_key: Option<&str>, dynamic_enabled: bool) -> Self {
        let status = |i: usize, s: &alcyon_config::Server| AtomicU8::new(initial_status(s, extras.unresolved(i)));
        let n = servers.len();
        // Each server's `minconn` and post-`srv_minmax_conn_apply` `maxconn`: when the
        // `minconn` is above the `maxconn` the `maxconn` rises to it; when it is 0 (and there is
        // a `maxconn`) the `minconn` takes it, so the limit is static, not dynamic. A server
        // without a `maxconn` takes one equal to its `minconn` (the fix-up sets
        // `maxconn = minconn`) and keeps no limit when it has no `minconn` either.
        let mut minconns: Vec<u32> = Vec::with_capacity(n);
        let mut maxconns: Vec<Option<u32>> = Vec::with_capacity(n);
        for (i, s) in servers.iter().enumerate() {
            let mn = extras.minconn.iter().find(|&(idx, _)| *idx == i as u32).map(|&(_, v)| v).unwrap_or(0);
            let (mn, m) = match s.maxconn {
                Some(m) if mn > m => (mn, Some(mn)),
                Some(m) if m > 0 && mn == 0 => (m, Some(m)),
                Some(m) => (mn, Some(m)),
                None if mn > 0 => (mn, Some(mn)),
                None => (0, None),
            };
            minconns.push(mn);
            maxconns.push(m);
        }
        let any_dynamic = fullconn > 0 && minconns.iter().zip(&maxconns).any(|(&mn, &m)| mn > 0 && m != Some(mn));
        let base = servers
            .iter()
            .enumerate()
            .map(|(i, s)| Cell { status: status(i, s), ..Cell::default() })
            .collect();
        // The `maxqueue` values, when any server has one: built once here, at load. A
        // proxy whose servers have no `maxqueue` and no queueing keeps no arrays at all.
        // Each server's `tcp-md5sig` key, in `base` order; `None` when no server has one.
        // `extras.md5sig` is sparse (server index, key), as `maxqueue` above is.
        let md5sig = (!extras.md5sig.is_empty()).then(|| {
            let mut keys = vec![None; n];
            for &(i, ref key) in &extras.md5sig {
                if let Some(slot) = keys.get_mut(i as usize) {
                    *slot = Some(Arc::from(key.as_ref()));
                }
            }
            keys.into_boxed_slice()
        });
        let dyn_min: Option<Box<[AtomicU32]>> = any_dynamic.then(|| minconns.iter().map(|&m| AtomicU32::new(m)).collect());
        // Each server's `cc` algorithm, in `base` order; `None` when no server has one.
        // `extras.cc` is sparse (server index, algorithm), as `md5sig` above is.
        let cc = (!extras.cc.is_empty()).then(|| {
            let mut algos = vec![None; n];
            for &(i, ref algo) in &extras.cc {
                if let Some(slot) = algos.get_mut(i as usize) {
                    *slot = Some(Arc::from(algo.as_ref()));
                }
            }
            algos.into_boxed_slice()
        });
        // Each server's `tcp-ut`, in `base` order; `None` when no server has one.
        // `extras.tcp_ut` is sparse (server index, ms), as `md5sig` above is.
        let tcp_ut = (!extras.tcp_ut.is_empty()).then(|| {
            let mut uts = vec![None; n];
            for &(i, ms) in &extras.tcp_ut {
                if let Some(slot) = uts.get_mut(i as usize) {
                    *slot = Some(ms);
                }
            }
            uts.into_boxed_slice()
        });
        // Each server's `http-hardening` profile index, in `base` order; `None` when no
        // server has one. `extras.http_hardening` is sparse (server index, profile), as
        // `md5sig` above is.
        let http_hardening = (!extras.http_hardening.is_empty()).then(|| {
            let mut profiles = vec![None; n];
            for &(i, idx) in &extras.http_hardening {
                if let Some(slot) = profiles.get_mut(i as usize) {
                    *slot = Some(idx);
                }
            }
            profiles.into_boxed_slice()
        });
        let queue_max = (extras.maxqueue.iter().any(|&(_, m)| m > 0) || dyn_min.is_some()).then(|| {
            let max: Box<[AtomicU32]> = (0..n).map(|_| AtomicU32::new(0)).collect();
            for &(i, m) in &extras.maxqueue {
                if let Some(slot) = max.get(i as usize) {
                    slot.store(m, Ordering::Relaxed);
                }
            }
            Box::new(ServerQueueState {
                max,
                queue: (0..n).map(|_| AtomicU32::new(0)).collect(),
                min: dyn_min,
            })
        });
        // Each server's `redir` prefix, in `base` order; `None` when no server has one.
        // `extras.redir` is sparse (server index, prefix), as `md5sig` above is.
        let redir = (!extras.redir.is_empty()).then(|| {
            let mut prefixes = vec![None; n];
            for &(i, ref prefix) in &extras.redir {
                if let Some(slot) = prefixes.get_mut(i as usize) {
                    *slot = Some(Arc::from(prefix.as_ref()));
                }
            }
            prefixes.into_boxed_slice()
        });
        // Each server's `on-marked-*` bits; `None` when no server of the backend keeps them.
        let marked = servers
            .iter()
            .any(|s| s.on_marked_down_shutdown || s.on_marked_up_shutdown_backup)
            .then(|| {
                servers
                    .iter()
                    .map(|s| {
                        let mut m = 0u8;
                        if s.on_marked_down_shutdown {
                            m |= 1;
                        }
                        if s.on_marked_up_shutdown_backup {
                            m |= 2;
                        }
                        m
                    })
                    .collect()
            });
        // Each server's `non-stick` bit (`SRV_F_NON_STICK`), set in `server_name_flags` when any
        // server has one; the empty box means no server is non-stick. `extras.non_stick` is
        // sparse (server index), as `maxqueue` and `redir` above are.
        let name_flags = (!extras.non_stick.is_empty()).then(|| {
            let mut flags = vec![0u8; n];
            for &i in &extras.non_stick {
                if let Some(slot) = flags.get_mut(i as usize) {
                    *slot |= NON_STICK;
                }
            }
            flags.into_boxed_slice()
        });
        // Each server's `pool-conn-name` expression, in `base` order; `None` when no server has
        // one. `extras.pool_conn_name` is sparse (server index, expression), as `redir` above.
        // The expression was already validated by `validate_config` (a bad one refuses the
        // load), so `parse` cannot fail here.
        let server_pool_conn_name = (!extras.pool_conn_name.is_empty()).then(|| {
            let mut exprs: Vec<Option<Arc<alcyon_sample::Expr>>> = vec![None; n];
            for &(i, ref expr) in &extras.pool_conn_name {
                if let Some(slot) = exprs.get_mut(i as usize) {
                    #[expect(clippy::expect_used, reason = "`validate_config` refuses the load on a bad one")]
                    let expr = alcyon_sample::Expr::parse(expr.as_ref()).expect("pool-conn-name expression validated at load");
                    *slot = Some(Arc::new(expr));
                }
            }
            exprs
        });
        // The `slowstart` warm-up of each server, and the warm-up anchor: only when some
        // server of the backend has one (`extras.slowstart` is sparse, seconds).
        let slowstart = extras.slowstart.iter().any(|&(_, v)| v > 0).then(|| {
            let mut arr: Box<[AtomicU32]> = (0..n).map(|_| AtomicU32::new(0)).collect();
            for &(i, v) in &extras.slowstart {
                if let Some(slot) = arr.get_mut(i as usize) {
                    slot.store(v, Ordering::Relaxed);
                }
            }
            arr
        });
        let up_since = slowstart.is_some().then(|| (0..n).map(|_| AtomicU64::new(0)).collect());
        Self {
            cells: Arc::new(ServerCells {
                base,
                md5sig,
                cc,
                tcp_ut,
                log: extras.log.clone().into_boxed_slice(),
                http_hardening,
                redir,
                marked,
                slowstart,
                up_since,
                queue_max: queue_max.map(OnceLock::from).unwrap_or_default(),
                base_renames: OnceLock::new(),
                base_keys: OnceLock::new(),
                more: OnceLock::new(),
                fullconn,
            }),
            servers: servers.iter().map(|s| s.addr).collect(),
            server_ids: servers.iter().map(|s| s.id.clone()).collect(),
            server_cookies: servers.iter().map(|s| s.cookie.as_deref().map(Box::from)).collect(),
            server_dyn_cookies: if dynamic_cookie_key.is_some() && dynamic_enabled {
                servers.iter().map(|s| dyn_cookie_value(dynamic_cookie_key, dynamic_enabled, s.addr, s.cookie.is_some())).collect()
            } else {
                crate::srv_rt::ServerDynCookies::default()
            },
            server_track: None,
            server_weights: servers.iter().map(|s| s.weight.unwrap_or(1)).collect(),
            server_send_proxy: servers.iter().map(|s| s.send_proxy).collect(),
            server_tfo: servers.iter().map(|s| s.tfo).collect(),
            server_send_proxy_v2: servers.iter().map(|s| s.send_proxy_v2).collect(),
            server_pp_v2_options: servers.iter().map(|s| s.proxy_v2_options).collect(),
            server_backups: servers.iter().map(|s| s.backup).collect(),
            server_name_flags: name_flags.unwrap_or_default(),
            server_maxconn: maxconns.into_iter().collect(),
            server_retr: Arc::default(),
            server_check_configs: server_check_configs(servers, check_timeout),
            server_tls: Vec::new(),
            server_check_tls: Vec::new(),
            server_pool_conn_name: server_pool_conn_name.map(Arc::new),
        }
    }

    /// Inserts or reuses a slot for a server's cold configuration and resets its shared cell,
    /// returning `(slot, rename_gen)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_at(
        &mut self,
        reuse_slot: Option<usize>,
        s: &alcyon_config::Server,
        maxqueue: u32,
        slowstart: u32,
        initial_status: u8,
        rmaint: Option<u8>,
        check_cfg: Option<Arc<ServerCheckConfig>>,
        tls: Option<Arc<crate::srv_tls::ServerTls>>,
        check_tls: Option<Arc<crate::srv_tls::CheckTls>>,
        observe: Option<ObserveSlot>,
        dynamic_cookie_key: Option<&str>,
        dynamic_enabled: bool,
    ) -> (usize, u64) {
        let len = self.server_cookies.len();
        let slot = reuse_slot.unwrap_or(len);
        let base_len = self.cells.base.len();
        if slot < base_len {
            let c = &self.cells.base[slot];
            c.status.store(initial_status, Ordering::Relaxed);
            let left = c.actconn.swap(0, Ordering::Relaxed);
            debug_assert_eq!(left, 0, "a server's place is another's with streams on it");
            c.rate.reset();
            self.cells.forget_key(slot, |k| &k.name);
            self.cells.forget_key(slot, |k| &k.addr);
            // A re-added server restarts its `slowstart` warm-up from nothing.
            if let Some(arr) = &self.cells.slowstart {
                if let Some(v) = arr.get(slot) {
                    v.store(slowstart, Ordering::Relaxed);
                }
            }
            if let Some(arr) = &self.cells.up_since {
                if let Some(v) = arr.get(slot) {
                    v.store(0, Ordering::Relaxed);
                }
            }
            let _ = self.servers.set(slot, s.addr);
            let _ = self.server_weights.reset(slot, s.weight.unwrap_or(1));
            let _ = self.server_maxconn.set(slot, s.maxconn);
            if let Some(st) = self.cells.queue_max.get() {
                // A server added in a reused slot has no `minconn` (static limit).
                if let Some(m) = st.min.as_deref().and_then(|m| m.get(slot)) {
                    m.store(s.maxconn.unwrap_or(0), Ordering::Relaxed);
                }
                st.max[slot].store(maxqueue, Ordering::Relaxed);
                st.queue[slot].store(0, Ordering::Relaxed);
            } else if maxqueue > 0 {
                let st = self.cells.queue_max.get_or_init(|| {
                    Box::new(ServerQueueState {
                        max: (0..base_len).map(|_| AtomicU32::new(0)).collect(),
                        queue: (0..base_len).map(|_| AtomicU32::new(0)).collect(),
                        min: None,
                    })
                });
                st.max[slot].store(maxqueue, Ordering::Relaxed);
                st.queue[slot].store(0, Ordering::Relaxed);
            }
        } else {
            let added = self.cells.added_or_init(slot);
            added.cell.status.store(initial_status, Ordering::Relaxed);
            let left = added.cell.actconn.swap(0, Ordering::Relaxed);
            debug_assert_eq!(left, 0, "a server's place is another's with streams on it");
            added.cell.rate.reset();
            added.addr.store(s.addr);
            added.keys.name.forget();
            added.keys.addr.forget();
            added.weight.store(crate::srv_rt::ServerWeights::pack(s.weight.unwrap_or(1)), Ordering::Relaxed);
            added.maxconn.store(s.maxconn.unwrap_or(crate::srv_rt::ServerMaxconns::NONE), Ordering::Relaxed);
            added.queue_max.store(maxqueue, Ordering::Relaxed);
            added.queue_len.store(0, Ordering::Relaxed);
            added.rmaint.store(rmaint.unwrap_or(0), Ordering::Relaxed);
            added.idle_count.reset();
            if let Some(c) = added.counters.get() {
                c.clear_for_reuse();
            }
            let next_ep = added
                .per_thread_epoch
                .fetch_add(crate::statcnt::CLEAR_ALL, Ordering::Release)
                .wrapping_add(crate::statcnt::CLEAR_ALL);
            if let Some(rows) = added.per_thread.get() {
                for pt in rows {
                    pt.row.clear();
                    pt.row.sess_rate.reset();
                    pt.seen.store(next_ep, Ordering::Relaxed);
                }
            }
            if let Some(obs) = observe {
                if let Some(existing) = added.observe.get() {
                    existing.consecutive_errors.store(0, Ordering::Relaxed);
                    existing.failed_hana.store(0, Ordering::Relaxed);
                } else {
                    let _ = added.observe.set(Box::new(obs));
                }
            } else if let Some(existing) = added.observe.get() {
                existing.consecutive_errors.store(0, Ordering::Relaxed);
                existing.failed_hana.store(0, Ordering::Relaxed);
            }
        }

        let rename_gen = self.cells.current_rename_gen(slot);
        set_or_push(&mut self.server_cookies, slot, s.cookie.as_deref().map(Box::from));
        let dyn_val = dyn_cookie_value(dynamic_cookie_key, dynamic_enabled, s.addr, s.cookie.is_some());
        self.server_dyn_cookies.set_or_push(slot, dyn_val.as_deref());
        set_track_slot(&mut self.server_track, slot, None);
        set_or_push(&mut self.server_send_proxy, slot, s.send_proxy);
        set_or_push(&mut self.server_tfo, slot, s.tfo);
        set_or_push(&mut self.server_send_proxy_v2, slot, s.send_proxy_v2);
        set_or_push(&mut self.server_pp_v2_options, slot, s.proxy_v2_options);
        set_or_push(&mut self.server_backups, slot, s.backup);
        if slot < self.server_name_flags.len() {
            self.server_name_flags[slot] = 0;
        }
        set_or_push(&mut self.server_check_configs, slot, check_cfg);
        let has_tls = tls.is_some();
        set_or_push_sparse(&mut self.server_tls, slot, tls, None, has_tls);
        let has_check_tls = check_tls.is_some();
        set_or_push_sparse(&mut self.server_check_tls, slot, check_tls, None, has_check_tls);
        (slot, rename_gen)
    }
}

fn set_track_slot(tracks: &mut Option<Arc<Vec<Option<Track>>>>, slot: usize, val: Option<Track>) {
    if val.is_none() && tracks.as_ref().is_none_or(|t| t.get(slot).is_none_or(Option::is_none)) {
        return;
    }
    let mut v: Vec<Option<Track>> = tracks
        .as_ref()
        .map(|arc| {
            arc.iter()
                .map(|opt| {
                    opt.as_ref().map(|t| Track {
                        target: t.target,
                        label: t.label.clone(),
                        own: AtomicU8::new(t.own.load(Ordering::Relaxed)),
                        seq: t.seq,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if v.len() <= slot {
        v.resize_with(slot + 1, || None);
    }
    v[slot] = val;
    *tracks = Some(Arc::new(v));
}

fn set_or_push<T>(vec: &mut Vec<T>, slot: usize, val: T) {
    if slot < vec.len() {
        vec[slot] = val;
    } else {
        debug_assert_eq!(slot, vec.len());
        vec.push(val);
    }
}

fn set_or_push_sparse<T: Clone>(vec: &mut Vec<T>, slot: usize, val: T, default: T, keep: bool) {
    if slot < vec.len() {
        vec[slot] = val;
    } else if keep || !vec.is_empty() {
        vec.resize(slot, default);
        vec.push(val);
    }
}

impl ServerIdArrays {
    /// Inserts or appends one server's cold id/metadata configuration at `slot`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_at(
        &mut self,
        slot: usize,
        old_len: usize,
        base_len: usize,
        rename_gen: u64,
        s: &alcyon_config::Server,
        puid: Option<u32>,
        fqdn: Option<&str>,
        socks4: Option<SocketAddr>,
        source: Option<alcyon_config::ast::ServerSource>,
        check_via_socks4: bool,
        agent_check: Option<alcyon_config::ast::AgentCheckConfig>,
        init_health: u32,
        cmaint: bool,
        no_ssl: bool,
        ppv2_tlvs: Option<Arc<SrvPpv2Tlvs>>,
        mode_http: bool,
        port_ofst: i32,
        hash_key: alcyon_config::ast::HashKey,
    ) {
        if self.slot_names.is_empty() {
            self.slot_names = (0..old_len)
                .map(|i| Some(if i < base_len { SlotName::Base } else { SlotName::Custom { name: Box::from(""), rename_gen: 0 } }))
                .collect();
        }
        set_or_push(
            &mut self.slot_names,
            slot,
            Some(SlotName::Custom { name: Box::from(s.id.as_str()), rename_gen }),
        );
        let order = self.live_order.get_or_insert_with(|| (0..u32::try_from(old_len).unwrap_or(u32::MAX)).collect());
        let slot32 = u32::try_from(slot).unwrap_or(u32::MAX);
        order.retain(|&x| x != slot32);
        order.push(slot32);

        let default_puid = u32::try_from(slot + 1).unwrap_or(u32::MAX);
        let eff_puid = puid.unwrap_or(default_puid);
        if slot < self.server_puids.len() {
            self.server_puids[slot] = eff_puid;
        } else if !self.server_puids.is_empty() || eff_puid != default_puid {
            if self.server_puids.is_empty() {
                self.server_puids = (1..=old_len).map(|i| u32::try_from(i).unwrap_or(u32::MAX)).collect();
            }
            self.server_puids.resize(slot, default_puid);
            self.server_puids.push(eff_puid);
        }
        set_or_push_sparse(&mut self.server_forced_ids, slot, puid.is_some(), false, puid.is_some());
        set_or_push_sparse(&mut self.server_init_health, slot, init_health, 0, init_health != 0);
        set_or_push_sparse(&mut self.server_cmaint, slot, cmaint, false, cmaint);
        set_or_push_sparse(&mut self.server_no_ssl, slot, no_ssl, false, no_ssl);
        set_or_push_sparse(&mut self.server_fqdns, slot, fqdn.map(Box::from), None, fqdn.is_some());
        set_or_push_sparse(&mut self.server_fqdn_changed, slot, false, false, false);
        set_or_push_sparse(&mut self.server_check_ports, slot, s.check_port.unwrap_or(0), 0, s.check_port.is_some());
        set_or_push_sparse(&mut self.server_check_addrs, slot, s.check_addr(), None, s.check_addr().is_some());
        set_or_push_sparse(&mut self.server_socks4, slot, socks4, None, socks4.is_some());
        set_or_push_sparse(&mut self.server_source, slot, source.map(ServerSource::from_config), None, source.is_some());
        set_or_push_sparse(&mut self.server_check_via_socks4, slot, check_via_socks4, false, check_via_socks4);
        self.server_agent_checks.retain(|(i, _)| *i as usize != slot);
        if let Some(cfg) = agent_check {
            self.server_agent_checks.push((slot32, cfg));
        }
        let pool = pool_cfg(s, mode_http);
        set_or_push_sparse(&mut self.server_pool, slot, pool, SrvPoolCfg::DEFAULT, pool != SrvPoolCfg::DEFAULT);
        set_or_push_sparse(&mut self.server_restored, slot, None, None, false);
        set_or_push_sparse(&mut self.server_port_ofst, slot, port_ofst, 0, port_ofst != 0);
        if ppv2_tlvs.is_some() || self.server_pp_tlv_fmts.is_some() {
            let new_len = old_len.max(slot + 1);
            let vec = Arc::make_mut(self.server_pp_tlv_fmts.get_or_insert_with(|| Arc::new(vec![None; new_len])));
            if vec.len() < new_len {
                vec.resize(new_len, None);
            }
            vec[slot] = ppv2_tlvs;
        }
        if !self.server_hash_keys.is_empty() || hash_key != alcyon_config::ast::HashKey::Id {
            if self.server_hash_keys.is_empty() {
                self.server_hash_keys = (0..old_len).map(|_| alcyon_config::ast::HashKey::Id).collect();
            }
            if slot < self.server_hash_keys.len() {
                self.server_hash_keys[slot] = hash_key;
            } else {
                self.server_hash_keys.resize(slot, alcyon_config::ast::HashKey::Id);
                self.server_hash_keys.push(hash_key);
            }
        }
    }

    /// The `ServerIdArrays` constructor fields.
    pub(crate) fn build(servers: &[alcyon_config::Server], extras: &alcyon_config::ast::ServerExtras, mode_http: bool) -> Self {
        Self {
            slot_names: Vec::new(),
            live_order: None,
            server_puids: server_puids(servers.len(), extras),
            server_forced_ids: server_forced_ids(servers.len(), extras),
            server_init_health: server_init_health(servers.len(), extras),
            server_cmaint: server_cmaint(servers),
            server_no_ssl: server_no_ssl(servers),
            server_rmaint: server_rmaint(servers, extras),
            server_fqdns: server_fqdns(servers.len(), extras),
            server_fqdn_changed: server_fqdn_changed(servers.len(), extras),
            server_srv: crate::resolvers::SrvSlots::new(servers.len(), extras),
            server_check_ports: server_check_ports(servers),
            server_check_addrs: server_check_addrs(servers),
            server_socks4: server_socks4(servers.len(), extras),
            server_source: server_source(servers.len(), extras),
            proxy_source: extras.proxy_source.map(|s| SocketAddr::new(s.addr, s.port)),
            server_check_via_socks4: server_check_via_socks4(servers.len(), extras),
            server_observe: server_observe(servers),
            server_agent_checks: extras.agent_checks.clone(),
            server_pool: pool_cfgs(servers, mode_http),
            server_restored: Vec::new(),
            server_pp_tlv_fmts: pp_tlv_fmts(servers.len(), extras),
            // `extras.port_ofst` is sparse (server index, offset); the set keeps one per
            // server, or none when no server of the section has an offset.
            server_port_ofst: if extras.port_ofst.is_empty() {
                Vec::new()
            } else {
                let mut ofst = vec![0; servers.len()];
                for &(i, o) in &extras.port_ofst {
                    if let Some(slot) = ofst.get_mut(i as usize) {
                        *slot = o;
                    }
                }
                ofst
            },
            server_guids: extras.guid.clone(),
            server_unix: extras.unix.clone(),
            // `extras.hash_key` is sparse (server index, key); the set keeps one per server, or
            // none when no server of the section sets a non-default key.
            server_hash_keys: if extras.hash_key.is_empty() {
                Vec::new()
            } else {
                let mut keys = vec![alcyon_config::ast::HashKey::Id; servers.len()];
                for &(i, k) in &extras.hash_key {
                    if let Some(slot) = keys.get_mut(i as usize) {
                        *slot = k;
                    }
                }
                keys
            },
        }
    }

    /// The UNIX socket path of server `slot`, if its address is one.
    #[must_use]
    pub fn unix_path_at(&self, slot: usize) -> Option<&str> {
        let s32 = u32::try_from(slot).ok()?;
        self.server_unix.iter().find(|(i, _)| *i == s32).map(|(_, p)| &**p)
    }

    /// The `guid` of server `slot`, if configured.

    /// The `guid` of server `slot`, if configured.
    #[must_use]
    pub fn server_guid(&self, slot: usize) -> Option<&str> {
        let s32 = u32::try_from(slot).ok()?;
        self.server_guids.iter().find(|(i, _)| *i == s32).map(|(_, g)| &**g)
    }

    /// All `(slot, guid)` pairs stored on this proxy's servers.
    #[must_use]
    pub fn guids(&self) -> &[(u32, Box<str>)] {
        &self.server_guids
    }
}

/// The `set-proxy-v2-tlv-fmt` formats of [`ServerIdArrays`], compiled once; `None` when no
/// server of the proxy has one.
fn pp_tlv_fmts(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Option<Arc<Vec<Option<Arc<SrvPpv2Tlvs>>>>> {
    if extras.ppv2_tlvs.is_empty() {
        return None;
    }
    let mut slots = vec![None; count];
    for (idx, tlvs) in &extras.ppv2_tlvs {
        // A format the configuration passed: `validate_config` refused the proxy otherwise,
        // as `HAProxy` does at load.
        let compiled: Vec<(u8, Option<Arc<crate::logfmt::LogFormat>>)> = tlvs
            .iter()
            .map(|t| {
                let fmt = (!t.fmt.is_empty())
                    .then(|| crate::logfmt::LogFormat::compile_tlv(&t.fmt, &crate::engine::sample_registry()).ok())
                    .flatten()
                    .map(Arc::new);
                (t.id, fmt)
            })
            .collect();
        let idx = *idx as usize;
        if idx < count {
            slots[idx] = Some(Arc::new(SrvPpv2Tlvs { tlvs: compiled }));
        }
    }
    Some(Arc::new(slots))
}

fn pool_cfg(s: &alcyon_config::Server, mode_http: bool) -> SrvPoolCfg {
    let p = s.pool.as_deref().copied().unwrap_or_default();
    let h2 = mode_http && s.proto_h2;
    // `srv_check_reuse_ws`: without `proto`, what `alpn` says counts, one protocol and no more.
    // Under `ws auto` `HAProxy` always takes an idle connection, whatever `alpn` lists
    // (measured on 3.6-dev1).
    let alpn = s.ssl.as_deref().filter(|t| t.ssl && !s.proto_h2).map_or(&[][..], |t| &t.alpn);
    let (ws_h2, own) = match p.ws {
        WsProto::Auto => (h2, true),
        WsProto::H1 => (false, if alpn.is_empty() { !h2 } else { alpn == ["http/1.1"] }),
        WsProto::H2 => (true, if alpn.is_empty() { h2 } else { alpn == ["h2"] }),
    };
    SrvPoolCfg { max_conn: p.max_conn, low_conn: p.low_conn, purge_delay_ms: p.purge_delay, h2, max_reuse: p.max_reuse, ws_h2: mode_http && ws_h2, ws_apart: mode_http && !own }
}

/// The idle connection settings of each server of a proxy, and its `proto h2` in `mode http`
/// (`mode_http`); empty when all are the defaults.
fn pool_cfgs(servers: &[alcyon_config::Server], mode_http: bool) -> Vec<SrvPoolCfg> {
    if servers.iter().all(|s| pool_cfg(s, mode_http) == SrvPoolCfg::DEFAULT) {
        Vec::new()
    } else {
        servers.iter().map(|s| pool_cfg(s, mode_http)).collect()
    }
}

/// The dynamic cookie value for `s`: `XXH64(key || addr || htonl(port), 0)` as 16 hex digits,
/// or `None` when the backend has no dynamic cookie (`dynamic` not set, or no key), when the
/// server has its own `cookie` value, or when the address is not IPv4/IPv6. Load-time and
/// CLI-time only: never on the request path.
pub(crate) fn dyn_cookie_value(key: Option<&str>, enabled: bool, addr: SocketAddr, has_own_cookie: bool) -> Option<String> {
    if !enabled {
        return None;
    }
    let key = key?;
    if has_own_cookie {
        return None;
    }
    let (addr_bytes, addr_len) = match addr.ip() {
        IpAddr::V4(a) => {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&a.octets());
            (b, 4)
        }
        IpAddr::V6(a) => (a.octets(), 16),
    };
    let mut buf = Vec::with_capacity(key.len() + addr_len + 4);
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(&addr_bytes[..addr_len]);
    buf.extend_from_slice(&u32::from(addr.port()).to_be_bytes());
    let hash = alcyon_sample::hash::hash_xxh64(&buf, 0);
    Some(format!("{hash:016x}"))
}

#[allow(clippy::too_many_lines)] // a field-by-field mirror of the section
/// The state a server starts in: `disabled` is maintenance, which the CLI's `enable
/// server` ends; `init-state down` and `fully-down` take no traffic until a check raises
/// them (`srv_set_init_state` leaves them `SRV_ST_STOPPED`); the rest take it.
fn initial_status(s: &alcyon_config::Server, unresolved: bool) -> u8 {
    // A server whose name did not resolve (`init-addr none`) has no address to send to.
    if s.disabled || unresolved {
        ServerStatus::Maint as u8
    } else if matches!(s.init_state, alcyon_config::InitState::Down | alcyon_config::InitState::FullyDown) {
        ServerStatus::Down as u8
    } else {
        ServerStatus::Up as u8
    }
}

/// The ids of the servers for [`Proxy::server_puids`]: empty when none asked for one.
fn server_puids(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<u32> {
    if extras.puid.is_empty() { Vec::new() } else { alcyon_config::ast::server_puids(count, &extras.puid) }
}

/// The values for [`Proxy::server_init_health`]: empty when all are 0.
fn server_init_health(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<u32> {
    let mut health = Vec::new();
    for &(i, h) in &extras.init_health {
        health.resize(count, 0);
        if let Some(slot) = health.get_mut(i as usize) {
            *slot = h;
        }
    }
    health
}

/// The flags for [`Proxy::server_cmaint`]: empty when no server is `disabled` in the file.
fn server_cmaint(servers: &[alcyon_config::Server]) -> Vec<bool> {
    if servers.iter().any(|s| s.disabled) { servers.iter().map(|s| s.disabled).collect() } else { Vec::new() }
}

/// The flags for [`Proxy::server_no_ssl`]: empty when no server says `no-ssl`.
fn server_no_ssl(servers: &[alcyon_config::Server]) -> Vec<bool> {
    let no_ssl = |s: &alcyon_config::Server| s.ssl.as_deref().is_some_and(|x| x.no_ssl);
    if servers.iter().any(no_ssl) { servers.iter().map(no_ssl).collect() } else { Vec::new() }
}

/// The flags for [`Proxy::server_rmaint`]: one per server when an address was written as a
/// name (a resolver may take it away at run time), else empty. A `disabled` server keeps
/// `Maint` under it.
fn server_rmaint(servers: &[alcyon_config::Server], extras: &alcyon_config::ast::ServerExtras) -> Arc<Vec<std::sync::atomic::AtomicU8>> {
    if extras.names.is_empty() {
        Arc::default()
    } else {
        let kept = |i: usize| if servers.get(i).is_some_and(|s| s.disabled) { ServerStatus::Maint } else { ServerStatus::Up };
        Arc::new((0..servers.len()).map(|i| std::sync::atomic::AtomicU8::new(if extras.unresolved(i) { kept(i) as u8 + 1 } else { 0 })).collect())
    }
}

/// The names for [`Proxy::server_fqdn`]: empty when no address was written as one.
/// An SRV record's name is no `srv_fqdn`: the slot's target is (see [`Proxy::server_srv_fqdn`]).
fn server_fqdns(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<Option<Box<str>>> {
    if extras.names.is_empty() { Vec::new() } else { (0..count).map(|i| extras.fqdn(i).filter(|f| !f.starts_with('_')).map(Box::from)).collect() }
}

/// [`ProxyIdInfo::server_fqdn_changed`].
fn server_fqdn_changed(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<bool> {
    let mut out = Vec::new();
    for n in extras.names.iter().filter(|n| n.fqdn_changed) {
        out.resize(count, false);
        if let Some(slot) = out.get_mut(n.index as usize) {
            *slot = true;
        }
    }
    out
}

/// [`ProxyIdInfo::server_check_ports`].
fn server_check_ports(servers: &[alcyon_config::ast::Server]) -> Vec<u16> {
    if servers.iter().all(|s| s.check_port.is_none()) {
        return Vec::new();
    }
    servers.iter().map(|s| s.check_port.unwrap_or(0)).collect()
}

fn server_check_addrs(servers: &[alcyon_config::ast::Server]) -> Vec<Option<std::net::SocketAddr>> {
    if servers.iter().all(|s| s.check_addr().is_none()) {
        return Vec::new();
    }
    servers.iter().map(alcyon_config::ast::Server::check_addr).collect()
}

/// Each server's `socks4 <proxy>`, from the sparse `ServerExtras::socks4`: `None` for a
/// server without a tunnel; empty when no server has one.
fn server_socks4(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<Option<SocketAddr>> {
    if extras.socks4.is_empty() {
        return Vec::new();
    }
    let mut slots = vec![None; count];
    for &(idx, addr) in &extras.socks4 {
        let idx = idx as usize;
        if idx < count {
            slots[idx] = Some(addr);
        }
    }
    slots
}

/// Each server's `source`, from the sparse `ServerExtras::source`: the runtime [`ServerSource`],
/// with the range's round-robin counter allocated here, once, at load. `None` for a server
/// without a source; empty when no server has one.
fn server_source(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<Option<ServerSource>> {
    if extras.source.is_empty() {
        return Vec::new();
    }
    let mut slots = vec![None; count];
    for &(idx, src) in &extras.source {
        let idx = idx as usize;
        if idx < count {
            slots[idx] = Some(ServerSource::from_config(src));
        }
    }
    slots
}

impl ServerSource {
    /// The runtime source of a parsed one, with the range's round-robin counter allocated
    /// here, at load (or at `add server`), never per connection.
    fn from_config(src: alcyon_config::ast::ServerSource) -> Self {
        let is_range = src.range_low != 0;
        Self {
            addr: src.addr,
            port: src.port,
            range_low: src.range_low,
            range_count: if is_range { src.range_high - src.range_low + 1 } else { 0 },
            counter: is_range.then(|| Arc::new(AtomicU32::new(0))),
        }
    }
}

/// Each server's `check-via-socks4`, from the sparse `ServerExtras::check_via_socks4`;
/// empty when no server sets it.
fn server_check_via_socks4(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<bool> {
    if extras.check_via_socks4.is_empty() {
        return Vec::new();
    }
    let mut slots = vec![false; count];
    for &idx in &extras.check_via_socks4 {
        let idx = idx as usize;
        if idx < count {
            slots[idx] = true;
        }
    }
    slots
}

fn make_observe_slot(s: &alcyon_config::ast::Server) -> ObserveSlot {
    ObserveSlot {
        observe: if s.check { s.observe() } else { alcyon_config::ObserveMode::None },
        on_error: s.on_error(),
        error_limit: s.error_limit(),
        consecutive_errors: AtomicU32::new(0),
        failed_hana: std::sync::atomic::AtomicU64::new(0),
    }
}

fn server_observe(servers: &[alcyon_config::ast::Server]) -> Option<Arc<Vec<ObserveSlot>>> {
    if servers.iter().all(|s| !s.check || s.observe() == alcyon_config::ObserveMode::None) {
        return None;
    }
    Some(Arc::new(servers.iter().map(make_observe_slot).collect()))
}

impl ServerIdArrays {
    /// Whether any server in this proxy enables `observe`.
    #[inline]
    #[must_use]
    pub fn has_observe(&self) -> bool {
        self.server_observe.is_some()
    }

    /// The `observe` slot for server `idx`, or `None` if `observe` is disabled.
    #[inline]
    #[must_use]
    pub fn observe_slot(&self, idx: usize) -> Option<&ObserveSlot> {
        let slots = self.server_observe.as_deref()?;
        slots.get(idx).filter(|s| s.observe != alcyon_config::ObserveMode::None)
    }
}

/// The flags for [`Proxy::server_forced_ids`]: empty when none asked for an id.
fn server_forced_ids(count: usize, extras: &alcyon_config::ast::ServerExtras) -> Vec<bool> {
    let mut forced = Vec::new();
    for &(i, _) in &extras.puid {
        forced.resize(count, false);
        if let Some(slot) = forced.get_mut(i as usize) {
            *slot = true;
        }
    }
    forced
}

fn build_check_config(s: &alcyon_config::ast::Server, check_timeout: Option<Duration>) -> Option<ServerCheckConfig> {
    if !s.check {
        return None;
    }
    let mut cfg = ServerCheckConfig::default();
    if let Some(inter) = s.inter {
        cfg.inter = inter;
    }
    cfg.check_port = s.check_port;
    cfg.check_addr = s.check_addr();
    cfg.h2 = s.check_proto.map_or(s.proto_h2, |p| p == "h2");
    cfg.init_state = s.init_state;
    cfg.fastinter_ms = s.fastinter_ms();
    cfg.downinter_ms = s.downinter_ms();
    if let Some(fall) = s.fall {
        cfg.fall = fall;
    }
    if let Some(rise) = s.rise {
        cfg.rise = rise;
    }
    if let Some(chk_timeout) = check_timeout {
        cfg.timeout = chk_timeout;
    } else if let Some(inter) = s.inter {
        cfg.timeout = inter;
    }
    Some(cfg)
}

/// The check parameters of each server of a section (`inter`, `fastinter`, `downinter`,
/// `rise`, `fall`, and `timeout check` or else `inter`): one shared copy for each run of
/// servers that have the same, which is every server of a backend whose `server` lines
/// differ only by name and address.
fn server_check_configs(servers: &[alcyon_config::ast::Server], check_timeout: Option<Duration>) -> Vec<Option<Arc<ServerCheckConfig>>> {
    let mut last: Option<Arc<ServerCheckConfig>> = None;
    servers
        .iter()
        .map(|s| {
            let cfg = build_check_config(s, check_timeout)?;
            let shared = match last.take() {
                Some(prev) if *prev == cfg => prev,
                _ => Arc::new(cfg),
            };
            last = Some(Arc::clone(&shared));
            Some(shared)
        })
        .collect()
}

/// The servers of a proxy.
#[derive(Clone, Copy)]
pub struct ServerSet<'a>(&'a Proxy);
/// The warm-up factor `w` of `server_recalc_eweight` at `elapsed_s` seconds into
/// a `slowstart_s` warm-up: 1 at the start, 16 (`BE_WEIGHT_SCALE`) at the end.
/// `None` when the warm-up is not running (no `slowstart`, never came back, or
/// the warm-up has elapsed).
fn ramp_factor(slowstart_s: u32, up_since_ms: u64, now_ms: u64) -> Option<u64> {
    if slowstart_s == 0 || up_since_ms == 0 {
        return None;
    }
    let elapsed = now_ms.saturating_sub(up_since_ms) / 1000;
    (elapsed < u64::from(slowstart_s))
        .then(|| (16 * elapsed + u64::from(slowstart_s)) / u64::from(slowstart_s))
}

/// The `slowstart` throttling ratio of `srv_dynamic_maxconn`: `100 * elapsed_s /
/// slowstart_s` while the warm-up runs, `None` outside one.
fn slowstart_ratio(slowstart_s: u32, up_since_ms: u64, now_ms: u64) -> Option<u32> {
    if slowstart_s == 0 || up_since_ms == 0 {
        return None;
    }
    let elapsed = now_ms.saturating_sub(up_since_ms) / 1000;
    (elapsed < u64::from(slowstart_s)).then(|| u32::try_from(100 * elapsed / u64::from(slowstart_s)).unwrap_or(100))
}

/// The effective (ramped) weight for user weight `user`, `srv_weight`'s scaling.
#[must_use]
pub(crate) fn ramp_weight(user: u32, slowstart_s: u32, up_since_ms: u64, now_ms: u64) -> u32 {
    match ramp_factor(slowstart_s, up_since_ms, now_ms) {
        Some(w) => u32::try_from((u64::from(user) * w + 15) / 16).unwrap_or(u32::MAX),
        None => user,
    }
}

/// The throttling ratio for user weight `user` (`srv_get_throttle`): 100
/// outside a warm-up (and for a weight-0 server), else
/// `(100 * cur_eweight + 15) / (16 * user)` with `cur_eweight = user * w` --
/// 6 at the first second of any warm-up.
#[must_use]
pub(crate) fn ramp_throttle(user: u32, slowstart_s: u32, up_since_ms: u64, now_ms: u64) -> u32 {
    if user == 0 {
        return 100;
    }
    match ramp_factor(slowstart_s, up_since_ms, now_ms) {
        Some(w) => u32::try_from((100 * u64::from(user) * w + 15) / (16 * u64::from(user))).unwrap_or(100),
        None => 100,
    }
}


/// One server of a [`ServerSet`]. Only the set makes one.
#[derive(Clone, Copy)]
pub struct Srv<'a> {
    px: &'a Proxy,
    i: usize,
}

impl Proxy {
    /// `srv_check_health` of the server at `idx` while no check runs on it.
    #[must_use]
    pub fn server_init_health(&self, idx: usize) -> u32 {
        self.ids.srv.server_init_health.get(idx).copied().unwrap_or(0)
    }

    /// The numeric id of the server at `idx` (`puid`).
    #[must_use]
    pub fn server_puid(&self, idx: usize) -> u32 {
        self.ids.srv.server_puids.get(idx).copied().unwrap_or_else(|| u32::try_from(idx + 1).unwrap_or(u32::MAX))
    }

    /// The server's consistent-hash ring key (`hash-key`), defaulting to `Id` when not set.
    #[must_use]
    pub fn server_hash_key(&self, idx: usize) -> alcyon_config::ast::HashKey {
        self.ids.srv.server_hash_keys.get(idx).copied().unwrap_or(alcyon_config::ast::HashKey::Id)
    }

    /// The server's guid at `idx`, if configured.
    #[must_use]
    pub fn server_guid(&self, idx: usize) -> Option<&str> {
        self.ids.srv.server_guid(idx)
    }


    /// Whether the configuration disabled the server at `idx` (`SRV_ADMF_CMAINT`).
    #[must_use]
    pub fn server_cmaint(&self, idx: usize) -> bool {
        self.ids.srv.server_cmaint.get(idx).copied().unwrap_or(false)
    }

    /// Whether the server at `idx` was given `no-ssl`.
    #[must_use]
    pub fn server_no_ssl(&self, idx: usize) -> bool {
        self.ids.srv.server_no_ssl.get(idx).copied().unwrap_or(false)
    }

    /// Whether the server at `idx` is `non-stick` (`SRV_F_NON_STICK`): a request it serves is
    /// never written to a stick table.
    #[must_use]
    pub fn server_non_stick(&self, idx: usize) -> bool {
        self.srv.server_name_flags.get(idx).copied().unwrap_or(0) & NON_STICK != 0
    }

    fn rmaint_cell(&self, idx: usize) -> Option<&AtomicU8> {
        if idx < self.srv_set().base_len() {
            self.ids.srv.server_rmaint.get(idx)
        } else {
            self.srv_set().added_cell(idx).map(|a| &a.rmaint)
        }
    }

    /// Whether the server at `idx` has no address (`SRV_ADMF_RMAINT`): it stays in
    /// maintenance whatever the CLI asks, until its resolver gives it one (`crate::resolvers`).
    #[must_use]
    pub fn server_rmaint(&self, idx: usize) -> bool {
        self.rmaint_cell(idx).is_some_and(|f| f.load(Ordering::Relaxed) != 0)
    }

    /// The admin state the operator (or `disabled`) gave the server at `idx` while it is in
    /// `SRV_ADMF_RMAINT`: `Maint`, `Drain` or `Up`, the one it takes back when its name
    /// resolves again. `Up` when it is not in `RMAINT`.
    #[must_use]
    pub fn server_rmaint_kept(&self, idx: usize) -> ServerStatus {
        match self.rmaint_cell(idx).map_or(0, |f| f.load(Ordering::Relaxed)) {
            0 => ServerStatus::Up,
            v => ServerStatus::from(v - 1),
        }
    }

    /// Puts the server at `idx` in `SRV_ADMF_RMAINT`, keeping the admin state `kept`, or takes
    /// it out with `None` (a server whose address is a name: the others have no flag).
    pub fn set_server_rmaint(&self, idx: usize, kept: Option<ServerStatus>) {
        if let Some(f) = self.rmaint_cell(idx) {
            f.store(kept.map_or(0, |k| k as u8 + 1), Ordering::Relaxed);
        }
        self.srv_set().forget_addr_key(idx);
    }

    /// Server `idx`'s transaction counters, initializing on first use.
    #[must_use]
    pub fn srv_counters(&self, idx: usize) -> Option<&crate::statcnt::TxnCounters> {
        let pc = self.txn_counters();
        if let Some(c) = pc.srv.get(idx) {
            return Some(c);
        }
        self.srv_set().added_counters(idx)
    }

    /// Server `idx`'s transaction counters if already initialized.
    #[must_use]
    pub fn srv_counters_if_init(&self, idx: usize) -> Option<&crate::statcnt::TxnCounters> {
        if idx < self.srv.cells.base.len() {
            self.ids.tc.get().and_then(|c| c.srv.get(idx))
        } else {
            self.srv_set().added_counters_if_init(idx)
        }
    }

    /// The name the address of the server at `idx` was written as, if it was one.
    #[must_use]
    pub fn server_fqdn(&self, idx: usize) -> Option<&str> {
        self.ids.srv.server_fqdns.get(idx).and_then(Option::as_deref)
    }

    /// Whether the server-state file kept `SRV_ADMF_FQDN_CHANGED` for the server at `idx`.
    #[must_use]
    pub fn server_fqdn_changed(&self, idx: usize) -> bool {
        self.ids.srv.server_fqdn_changed.get(idx).copied().unwrap_or(false)
            || self.ids.srv.server_srv.as_ref().is_some_and(|v| v.changed.get(idx).is_some_and(|c| c.load(Ordering::Relaxed)))
    }

    /// The SRV record the server at `idx` is a slot of (`srvrecord`), if any.
    #[must_use]
    pub fn server_srv_record(&self, idx: usize) -> Option<&str> {
        self.ids.srv.server_srv.as_ref().and_then(|v| v.record.get(idx)).and_then(Option::as_deref)
    }

    /// The target the SRV slot at `idx` took (`srv->hostname`), if it took one.
    #[must_use]
    pub fn server_srv_fqdn(&self, idx: usize) -> Option<Box<str>> {
        self.ids.srv.server_srv.as_ref().and_then(|v| v.fqdn(idx))
    }

    /// Sets (or clears) the target of the SRV slot at `idx`; setting one raises
    /// `SRV_ADMF_FQDN_CHANGED`. A server that is no slot has no target to set.
    pub fn set_server_srv_fqdn(&self, idx: usize, v: Option<&str>) {
        if let Some(slots) = &self.ids.srv.server_srv {
            slots.set_fqdn(idx, v);
        }
    }

    /// The `resolvers` section the server at `idx` names, if any (`srv->resolvers`).
    #[must_use]
    pub fn server_resolvers(&self, idx: usize) -> Option<&str> {
        self.ids.srv.server_srv.as_ref().and_then(|v| v.section.get(idx)).and_then(Option::as_deref)
    }

    /// The name the server at `idx` resolves now (`srv->hostname`): the one `set server fqdn`
    /// or an SRV record gave it, else the configuration's.
    #[must_use]
    pub fn server_hostname(&self, idx: usize) -> Option<Box<str>> {
        self.server_srv_fqdn(idx).or_else(|| self.server_fqdn(idx).map(Box::from))
    }

    /// `set server fqdn`: the name `srv_fqdn` shows from now on (no flag yet).
    pub fn set_server_hostname(&self, idx: usize, v: &str) {
        if let Some(slots) = &self.ids.srv.server_srv {
            slots.set_name(idx, Some(v));
        }
    }

    /// Raises `SRV_ADMF_FQDN_CHANGED` for the server at `idx`.
    pub fn mark_server_fqdn_changed(&self, idx: usize) {
        if let Some(c) = self.ids.srv.server_srv.as_ref().and_then(|v| v.changed.get(idx)) {
            c.store(true, Ordering::Relaxed);
        }
    }

    /// The `port` keyword of the server at `idx`, 0 without one (`srv_agent_port`).
    #[must_use]
    pub fn server_check_port(&self, idx: usize) -> u16 {
        self.ids.srv.server_check_ports.get(idx).copied().unwrap_or(0)
    }

    pub fn server_check_addr(&self, idx: usize) -> Option<std::net::SocketAddr> {
        self.ids.srv.server_check_addrs.get(idx).copied().flatten()
    }

    /// Agent check configuration for server `idx`, if any.
    #[must_use]
    pub fn server_agent_config(&self, idx: usize) -> Option<&alcyon_config::ast::AgentCheckConfig> {
        self.ids
            .srv
            .server_agent_checks
            .iter()
            .find(|(i, _)| *i as usize == idx)
            .map(|(_, a)| a)
    }

    /// Whether the server at `idx` has an `id` of its own (`SRV_F_FORCED_ID`).
    #[must_use]
    pub fn server_forced_id(&self, idx: usize) -> bool {
        self.ids.srv.server_forced_ids.get(idx).copied().unwrap_or(false)
    }

    /// This proxy's servers.
    #[must_use]
    pub fn srv_set(&self) -> ServerSet<'_> {
        ServerSet(self)
    }

    /// Server `idx`'s configured weight, whatever it is now.
    #[must_use]
    pub fn initial_weight(&self, idx: usize) -> u32 {
        self.srv_set().at(idx).and_then(|s| s.initial_weight()).unwrap_or(1)
    }

    /// Changes server `idx`'s current weight, keeping the configured one for
    /// [`Self::initial_weight`]. The weights are shared: every worker's next balancing
    /// decision sees it.
    pub fn set_weight(&self, idx: usize, weight: u32) {
        if let Some(s) = self.srv_set().at(idx) {
            s.set_weight(weight);
        }
        self.fwrr.changed();
        self.chash.changed();
    }

    /// The places where the load writes into the set (the proxy is not shared yet).
    pub fn srv_set_mut(&mut self) -> ServerSetMut<'_> {
        ServerSetMut(self)
    }

    /// Recomputes every server's dynamic cookie from `key` and `enabled` (the CLI's
    /// `set dynamic-cookie-key` and `enable|disable dynamic-cookie`). A server with its own
    /// `cookie` value keeps it; a server whose address is not IPv4/IPv6 gets none.
    pub fn set_dynamic_cookie_key(&mut self, key: Option<&str>) {
        let enabled = self.dynamic_cookie_enabled.load(std::sync::atomic::Ordering::Acquire);
        let key = key.map(str::to_owned);
        *self.dynamic_cookie_key.write().unwrap_or_else(std::sync::PoisonError::into_inner) = key.clone().map(Into::into);
        self.recompute_dynamic_cookies(enabled, key.as_deref());
    }

    /// Turns the dynamic cookie on or off, then recomputes every server's value.
    pub fn set_dynamic_cookie_enabled(&mut self, enabled: bool) {
        self.dynamic_cookie_enabled.store(enabled, std::sync::atomic::Ordering::Release);
        let key = self.dynamic_cookie_key.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        self.recompute_dynamic_cookies(enabled, key.as_deref());
    }

    /// Rebuilds every server's dynamic cookie value from `key` and `enabled`. Called by the
    /// CLI's `set dynamic-cookie-key` and `enable|disable dynamic-cookie`, on the clone that
    /// the CLI publishes.
    fn recompute_dynamic_cookies(&mut self, enabled: bool, key: Option<&str>) {
        let mut vals: Vec<Option<String>> = Vec::new();
        for i in 0..self.srv_set().len() {
            let Some(addr) = self.srv_set().addr_get(i) else { vals.push(None); continue };
            vals.push(dyn_cookie_value(key, enabled, addr, self.srv_set().own_cookie_at(i).is_some()));
        }
        self.srv.server_dyn_cookies = vals.into_iter().collect();
    }
}

impl<'a> ServerSet<'a> {
    /// Number of configured slots (`base`).
    #[inline]
    #[must_use]
    pub(crate) fn base_len(&self) -> usize {
        self.0.srv.cells.base.len()
    }

    /// Number of slots visible in this `Proxy`, empty ones included.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.srv.server_cookies.len()
    }

    /// No slot at all (a frontend, or a backend without servers).
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.srv.server_cookies.is_empty()
    }

    #[cold]
    fn added_cell(self, i: usize) -> Option<&'a AddedCell> {
        if i >= self.len() {
            return None;
        }
        self.0.srv.cells.added(i)
    }

    #[cold]
    fn added_weight(self, i: usize) -> Option<u32> {
        self.added_cell(i).map(|a| crate::srv_rt::ServerWeights::unpack_current(a.weight.load(Ordering::Relaxed)))
    }

    #[cold]
    fn added_initial_weight(self, i: usize) -> Option<u32> {
        self.added_cell(i).map(|a| crate::srv_rt::ServerWeights::unpack_initial(a.weight.load(Ordering::Relaxed)))
    }

    #[cold]
    fn set_added_weight(self, i: usize, w: u32) {
        if let Some(a) = self.added_cell(i) {
            crate::srv_rt::ServerWeights::store_current(&a.weight, w);
        }
    }

    #[cold]
    fn added_maxconn(self, i: usize) -> Option<u32> {
        let v = self.added_cell(i)?.maxconn.load(Ordering::Relaxed);
        (v != crate::srv_rt::ServerMaxconns::NONE).then_some(v)
    }

    #[cold]
    fn set_added_maxconn(self, i: usize, v: Option<u32>) -> bool {
        let Some(a) = self.added_cell(i) else { return false };
        a.maxconn.store(v.unwrap_or(crate::srv_rt::ServerMaxconns::NONE), Ordering::Relaxed);
        true
    }

    #[cold]
    fn added_name_at(self, i: usize) -> Option<&'a str> {
        match self.0.ids.srv.slot_names.get(i)?.as_ref()? {
            SlotName::Base => self.0.srv.server_ids.get(i),
            SlotName::Custom { name, rename_gen } => {
                if let Some(renamed) = self.0.srv.cells.renamed_if_newer(i, *rename_gen) {
                    Some(renamed)
                } else {
                    Some(name.as_ref())
                }
            }
        }
    }

    #[cold]
    fn rename_slot(self, i: usize, new: &str) {
        self.0.srv.cells.apply_rename(i, new);
    }

    #[cold]
    #[expect(clippy::expect_used, reason = "the caller's index is a server's; added cells are never freed")]
    fn added_addr_at(self, i: usize) -> SocketAddr {
        self.added_cell(i).expect("server index in range").addr.load()
    }

    #[cold]
    fn added_addr_get(self, i: usize) -> Option<SocketAddr> {
        self.added_cell(i).map(|a| a.addr.load())
    }

    #[cold]
    fn set_added_addr(self, i: usize, addr: SocketAddr) -> bool {
        let Some(a) = self.added_cell(i) else { return false };
        a.addr.store(addr);
        true
    }

    #[cold]
    fn added_observe(self, i: usize) -> Option<&'a ObserveSlot> {
        self.added_cell(i)?.observe.get().map(Box::as_ref).filter(|s| s.observe != alcyon_config::ObserveMode::None)
    }

    #[cold]
    pub(crate) fn added_counters(self, i: usize) -> Option<&'a crate::statcnt::TxnCounters> {
        Some(self.added_cell(i)?.counters.get_or_init(Box::default))
    }

    #[cold]
    pub(crate) fn added_counters_if_init(self, i: usize) -> Option<&'a crate::statcnt::TxnCounters> {
        self.added_cell(i)?.counters.get().map(Box::as_ref)
    }

    #[cold]
    pub(crate) fn clear_added_counters(self) {
        if let Some(more) = self.0.srv.cells.more.get() {
            for a in more.iter_initialized() {
                if let Some(c) = a.counters.get() {
                    c.clear();
                }
                a.per_thread_epoch.fetch_add(crate::statcnt::CLEAR_ALL, Ordering::Release);
            }
        }
    }

    #[cold]
    pub(crate) fn clear_added_counters_max(self) {
        if let Some(more) = self.0.srv.cells.more.get() {
            for a in more.iter_initialized() {
                if let Some(c) = a.counters.get() {
                    c.clear_max();
                }
                a.per_thread_epoch.fetch_add(1, Ordering::Release);
            }
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn added_idle_count(&self, i: usize) -> Option<&'a crate::engine::SrvIdleCount> {
        self.added_cell(i).map(|a| &a.idle_count)
    }

    #[cold]
    pub(crate) fn added_per_thread_row(
        self,
        i: usize,
        wid: usize,
    ) -> Option<(&'a crate::statcnt::PerThreadHotRow, &'a std::sync::atomic::AtomicU64)> {
        let a = self.added_cell(i)?;
        let pt = a.per_thread.get()?.get(wid)?;
        Some((pt, &a.per_thread_epoch))
    }

    #[cold]
    pub(crate) fn added_per_thread_rows(
        self,
        i: usize,
    ) -> Option<(&'a [crate::statcnt::PerThreadHotRow], &'a std::sync::atomic::AtomicU64)> {
        let a = self.added_cell(i)?;
        let rows = a.per_thread.get()?;
        Some((rows, &a.per_thread_epoch))
    }

    #[cold]
    pub(crate) fn clear_added_per_thread_row(self, i: usize) {
        if let Some(a) = self.added_cell(i) {
            a.per_thread_epoch.fetch_add(crate::statcnt::CLEAR_ALL, Ordering::Release);
        }
    }

    /// The cell of slot `i`, whether or not a server is in it: the hot paths hold a slot
    /// number across the life of a stream, and book it by number.
    #[inline]
    fn cell(self, i: usize) -> Option<&'a Cell> {
        if let Some(c) = self.0.srv.cells.base.get(i) {
            return Some(c);
        }
        self.added_cell(i).map(|a| &a.cell)
    }

    /// The cell holding slot `i`'s status.
    #[inline]
    #[must_use]
    pub fn status_cell(&self, i: usize) -> Option<&'a AtomicU8> {
        self.cell(i).map(|c| &c.status)
    }

    /// Slot `i`'s status as stored.
    #[inline]
    #[must_use]
    pub fn status_at(&self, i: usize) -> Option<u8> {
        self.cell(i).map(|c| c.status.load(Ordering::Relaxed))
    }

    /// Whether server `i`, closed to new streams, is still in use once every worker has said
    /// how many streams and queued requests it `held` (`srv_in_use`). The count of streams is
    /// read after them: a stream that has its place there, and is not on the server yet, is
    /// in none of the answers (one taken from the queue by another worker).
    #[must_use]
    pub fn still_used(&self, i: usize, held: &[u64]) -> bool {
        held.iter().any(|&n| n != 0) || self.actconn_at(i) != 0
    }

    /// Streams on slot `i` now, 0 for a slot that is not one.
    #[inline]
    #[must_use]
    pub fn actconn_at(&self, i: usize) -> u32 {
        self.cell(i).map_or(0, |c| c.actconn.load(Ordering::Relaxed))
    }

    /// Slot `i`'s stream count, to take a slot in it or give one back.
    #[inline]
    #[must_use]
    pub fn actconn_cell(&self, i: usize) -> Option<&'a AtomicU32> {
        self.cell(i).map(|c| &c.actconn)
    }

    /// Books one more stream on slot `i`.
    #[inline]
    pub fn actconn_inc(&self, i: usize) {
        if let Some(a) = self.actconn_cell(i) {
            a.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Books one stream less on slot `i`.
    #[inline]
    pub fn actconn_dec(&self, i: usize) {
        if let Some(a) = self.actconn_cell(i) {
            give_back(a);
        }
    }

    /// Whether slot `i` is flagged for purge (`purge server` on an active server).
    #[inline]
    #[must_use]
    pub fn to_purge(&self, i: usize) -> bool {
        self.cell(i).is_some_and(|c| c.to_purge.load(Ordering::Acquire))
    }

    /// Flags slot `i` for purge: it accepts no new requests and is deleted once its active
    /// stream count drops to zero.
    #[inline]
    pub fn set_to_purge(&self, i: usize, on: bool) {
        if let Some(c) = self.cell(i) {
            c.to_purge.store(on, Ordering::Release);
        }
    }

    /// Slot `i`'s current weight.
    #[inline]
    #[must_use]
    pub fn weight_at(&self, i: usize) -> Option<u32> {
        if let Some(w) = self.0.srv.server_weights.get(i) {
            return Some(w);
        }
        self.added_weight(i)
    }

    /// Slot `i`'s `slowstart` warm-up in seconds (0: none).
    #[inline]
    #[must_use]
    pub fn slowstart_at(&self, i: usize) -> u32 {
        self.0
            .srv
            .cells
            .slowstart
            .as_deref()
            .and_then(|a| a.get(i))
            .map_or(0, |v| v.load(Ordering::Relaxed))
    }

    /// When slot `i` last came back from stopped to running, in `now_ms`
    /// (0: never since the start, so no warm-up is running).
    #[inline]
    #[must_use]
    fn up_since_at(&self, i: usize) -> u64 {
        self.0
            .srv
            .cells
            .up_since
            .as_deref()
            .and_then(|a| a.get(i))
            .map_or(0, |v| v.load(Ordering::Relaxed))
    }

    /// Starts slot `i`'s `slowstart` warm-up now, when the backend has one
    /// (a no-op for servers added at run time, which refuse `slowstart`).
    pub(crate) fn mark_up_since(&self, i: usize) {
        if let Some(arr) = self.0.srv.cells.up_since.as_deref().and_then(|a| a.get(i)) {
            arr.store(crate::statcnt::now_ms(), Ordering::Relaxed);
        }
    }

    /// Slot `i`'s effective weight: the user weight, ramped while a `slowstart`
    /// warm-up runs (`server_recalc_eweight`, src/server.c): with `wdiv` 16,
    /// `w = (16 * elapsed_s + slowstart) / slowstart`, and the effective weight
    /// is `uweight * w` scaled back by 16, rounded up as `srv_weight` reads it.
    /// At `elapsed_s` 0 this is `ceil(uweight / 16)`, at the end of the warm-up
    /// the full user weight.
    #[must_use]
    pub fn effective_weight_at(&self, i: usize) -> Option<u32> {
        let user = self.weight_at(i)?;
        let slowstart = self.slowstart_at(i);
        if slowstart == 0 {
            return Some(user);
        }
        Some(ramp_weight(user, slowstart, self.up_since_at(i), crate::statcnt::now_ms()))
    }

    /// Slot `i`'s throttling ratio, 0..=100 (`srv_get_throttle`, include/haproxy/server.h):
    /// 100 outside a warm-up, and 7 at its first second for any weight.
    #[must_use]
    pub fn throttle_at(&self, i: usize) -> u32 {
        let user = self.weight_at(i).unwrap_or(1);
        ramp_throttle(user, self.slowstart_at(i), self.up_since_at(i), crate::statcnt::now_ms())
    }

    /// Slot `i`'s `maxconn`, `None` when it has none.
    #[inline]
    #[must_use]
    pub fn maxconn_at(&self, i: usize) -> Option<u32> {
        if let Some(v) = self.0.srv.server_maxconn.get_raw(i) {
            return (v != crate::srv_rt::ServerMaxconns::NONE).then_some(v);
        }
        self.added_maxconn(i)
    }

    /// Slot `i`'s `minconn` (the dynamic connection limit's floor): 0 when the server has no
    /// limit.
    #[inline]
    #[must_use]
    pub fn minconn_at(&self, i: usize) -> u32 {
        match self.dyn_minconns().and_then(|m| m.get(i)) {
            Some(m) => m.load(Ordering::Relaxed),
            // No dynamic limit: `minconn` is the `maxconn` (`srv_minmax_conn_apply`).
            None => self.maxconn_at(i).unwrap_or(0),
        }
    }

    /// The `minconn` array of a proxy with a dynamic limit ([`ServerQueueState::min`]).
    #[inline]
    fn dyn_minconns(&self) -> Option<&[AtomicU32]> {
        self.0.srv.cells.queue_max.get().and_then(|st| st.min.as_deref())
    }

    /// The backend's `fullconn` (at least 1 for a dynamic backend; 0 for a proxy that is not
    /// one, such as a listen).
    #[inline]
    #[must_use]
    pub fn fullconn(&self) -> u32 {
        self.0.srv.cells.fullconn
    }

    /// The dynamic connection limit of slot `i` now (`srv_dynamic_maxconn`): with `minconn`
    /// unset or equal to `maxconn` the limit is the static `maxconn`; otherwise it grows from
    /// `minconn` toward `maxconn` as the backend's connection count `beconn` approaches
    /// `fullconn`, reaching `maxconn` once `beconn` is at least `fullconn`. `None` when the
    /// server has no `maxconn` or the proxy is not a dynamic backend (a listen keeps its
    /// static limit).
    #[inline]
    #[must_use]
    pub fn dynamic_maxconn(&self, i: usize) -> Option<u32> {
        let mc = self.maxconn_at(i)?;
        if mc == 0 {
            return None;
        }
        self.dynamic_maxconn_of(i, mc)
    }

    /// [`Self::dynamic_maxconn`] of a slot whose `maxconn` is `mc`, out of line: most servers
    /// have none.
    #[inline(never)]
    fn dynamic_maxconn_of(&self, i: usize, mc: u32) -> Option<u32> {
        let max = match self.dyn_minconns() {
            None => mc,
            Some(mins) => {
                let minconn = mins.get(i).map_or(mc, |m| m.load(Ordering::Relaxed));
                let fullconn = self.0.srv.cells.fullconn;
                // `minconn` unset or equal to `maxconn`: static, and the backend count is not read.
                if minconn == 0 || minconn == mc || fullconn == 0 {
                    mc
                } else {
                    // `beconn` counts the backend's streams, queued ones included
                    // (`be_streams`, what `show stat` prints in the BACKEND row's `scur`).
                    let beconn = self.0.counters().be_streams.load(Ordering::Relaxed);
                    if beconn >= fullconn {
                        mc
                    } else {
                        minconn.max(beconn.saturating_mul(mc) / fullconn)
                    }
                }
            }
        };
        // During a `slowstart` warm-up the limit is throttled by the fraction of
        // the warm-up elapsed (`srv_dynamic_maxconn`, src/queue.c).
        let Some(ratio) = slowstart_ratio(self.slowstart_at(i), self.up_since_at(i), crate::statcnt::now_ms()) else {
            return Some(max);
        };
        Some((max * ratio / 100).max(1))
    }

    /// Slot `i`'s `maxqueue`: 0 when it is unlimited (the default) or the proxy keeps no
    /// arrays (no server has a `maxqueue` and none of them has queued a request yet).
    #[inline]
    #[must_use]
    pub fn maxqueue_at(&self, i: usize) -> u32 {
        if i < self.base_len() {
            self.0.srv.cells.queue_max.get().and_then(|st| st.max.get(i)).map_or(0, |m| m.load(Ordering::Relaxed))
        } else {
            self.added_cell(i).map_or(0, |a| a.queue_max.load(Ordering::Relaxed))
        }
    }

    /// The requests queued on slot `i` now (`HAProxy`'s `srv->queueslength`).
    #[inline]
    #[must_use]
    pub fn queue_len(&self, i: usize) -> u32 {
        if i < self.base_len() {
            self.0.srv.cells.queue_max.get().and_then(|st| st.queue.get(i)).map_or(0, |q| q.load(Ordering::Relaxed))
        } else {
            self.added_cell(i).map_or(0, |a| a.queue_len.load(Ordering::Relaxed))
        }
    }

    /// The reference a request queued on slot `i` keeps to count itself in and out;
    /// `None` for a slot that is not a server.
    #[must_use]
    pub fn queue_ref(&self, i: usize) -> Option<SrvQueue> {
        Some(SrvQueue {
            cells: Arc::clone(&self.0.srv.cells),
            idx: i,
        })
        .filter(|_| self.cell(i).is_some())
    }

    /// Counts one more request on slot `i`'s queue if it holds fewer than its `maxqueue`
    /// (`0`: unlimited); the caller then passes `counted` to `QueueWait::enter`.
    pub(crate) fn try_reserve_queue(&self, i: usize) -> bool {
        let max = self.maxqueue_at(i);
        self.queue_ref(i).is_some_and(|q| q.try_inc_below(max))
    }

    /// Whether slot `i` is a `backup` server.
    #[inline]
    #[must_use]
    pub fn backup_at(&self, i: usize) -> bool {
        self.0.srv.server_backups.get(i).copied().unwrap_or(false)
    }

    /// Slot `i`'s `on-marked-*` bits: 0 when it has neither keyword (or the backend keeps no
    /// array of them).
    #[inline]
    #[must_use]
    pub fn marked_at(&self, i: usize) -> u8 {
        self.0.srv.cells.marked.as_deref().and_then(|m| m.get(i)).copied().unwrap_or(0)
    }

    /// The name in slot `i`, whether or not a server is in it (the log line and the messages
    /// name the server a stream holds by its slot).
    #[inline]
    #[must_use]
    pub fn name_at(&self, i: usize) -> Option<&'a str> {
        if self.0.ids.srv.slot_names.is_empty() {
            return self.0.srv.server_ids.get(i);
        }
        self.added_name_at(i)
    }

    /// Slot `i`'s address (`Proxy::servers`), which a stream books by number; panics when
    /// there is no such slot, as indexing does.
    #[inline]
    #[must_use]
    pub fn addr_at(&self, i: usize) -> SocketAddr {
        if let Some(a) = self.0.srv.servers.get(i) {
            return a;
        }
        self.added_addr_at(i)
    }

    /// Changes slot `i`'s address in place for every worker; false when there is no such slot.
    /// Recomputes the slot's dynamic cookie for the new address (`srv_set_dyncookie` in
    /// HAProxy): the value is derived from the address, so it moves with it. An explicit
    /// server `cookie`, a disabled dynamic cookie, or a missing key leaves the slot empty,
    /// as `dyn_cookie_value` says.
    #[must_use]
    pub fn set_addr_at(&self, i: usize, a: SocketAddr) -> bool {
        let old = self.addr_get(i);
        let ok = if i < self.base_len() {
            self.0.srv.servers.set(i, a)
        } else {
            self.set_added_addr(i, a)
        };
        if ok {
            self.forget_addr_key(i);
            let key = self.0.dynamic_cookie_key.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            let enabled = self.0.dynamic_cookie_enabled.load(std::sync::atomic::Ordering::Acquire);
            let val = dyn_cookie_value(key.as_deref(), enabled, a, self.own_cookie_at(i).is_some());
            self.0.srv.server_dyn_cookies.set(i, val.as_deref());
            // The consistent-hash ring keys off the address (`hash-key addr`/`addr-port`):
            // any address change, from the CLI, DNS or anywhere else, must mark the ring
            // stale so the next pick rebuilds it from the new address.
            if old != Some(a) {
                self.0.chash.changed();
            }
        }
        ok
    }

    /// What the entries of a table with `srvkey` `kind` find slot `i` by: `srv->id` or
    /// `srv->addr_key`. `None` for one that has no address yet. It is written once, and read by
    /// every request that a `stick` rule stores.
    #[must_use]
    pub(crate) fn key_at(&self, i: usize, kind: ServerKeyType) -> Option<KeyId> {
        let cells = &self.0.srv.cells;
        let keys = if i < cells.base.len() {
            let all = cells.base_keys.get_or_init(|| cells.base.iter().map(|_| ServerKeys::default()).collect());
            &all[i]
        } else {
            &self.added_cell(i)?.keys
        };
        let cell = match kind {
            ServerKeyType::Name => &keys.name,
            ServerKeyType::Addr => &keys.addr,
        };
        cell.load().or_else(|| self.make_key(i, kind, cell))
    }

    #[cold]
    fn make_key(&self, i: usize, kind: ServerKeyType, cell: &KeyCell) -> Option<KeyId> {
        fill_key(cell, || match kind {
            ServerKeyType::Name => self.name_at(i).map(str::to_owned),
            ServerKeyType::Addr => self.addr_key(i),
        })
    }

    /// Slot `i`'s address as `HAProxy` writes it (`srv_addr_updated`, `sa2str`): with the offset
    /// where the port is the client's, and no port at all for an offset of -1.
    fn addr_key(&self, i: usize) -> Option<String> {
        if let Some(path) = self.unix_path_at(i) {
            return Some(path.to_owned());
        }
        let addr = self.addr_get(i)?;
        let ip = addr.ip();
        if ip.is_unspecified() && self.0.server_rmaint(i) {
            return None;
        }
        Some(match (addr.port(), self.port_ofst_at(i)) {
            (0, -1) => ip.to_string(),
            (0, ofst) => format!("{ip}:{ofst:+}"),
            (port, _) => format!("{ip}:{port}"),
        })
    }

    fn forget_addr_key(&self, i: usize) {
        self.0.srv.cells.forget_key(i, |k| &k.addr);
    }

    /// The address of every slot, in order.
    pub fn addrs(&self) -> impl Iterator<Item = SocketAddr> + 'a {
        let set = *self;
        (0..set.len()).map(move |i| set.addr_at(i))
    }

    /// Slot `i`'s address, `None` when there is no such slot.
    #[inline]
    #[must_use]
    pub fn addr_get(&self, i: usize) -> Option<SocketAddr> {
        if let Some(a) = self.0.srv.servers.get(i) {
            return Some(a);
        }
        self.added_addr_get(i)
    }

    /// The first slot whose address is `a` and that is not gone. A slot is gone when its
    /// state is `Retiring`: that is set when a `del server` closes the door and stays set
    /// under the emptied name once the delete commits, so one load of the state byte
    /// rejects both an in-flight and a committed delete (the request is load-balanced, not
    /// assigned to the slot).
    #[must_use]
    pub fn slot_of_addr(&self, a: SocketAddr) -> Option<usize> {
        (0..self.len()).find(|&i| self.addr_get(i) == Some(a) && self.status_at(i) != Some(crate::check::RETIRING))
    }

    /// Slot `i`'s TLS, `None` for a plaintext server.
    #[must_use]
    pub fn tls_at(&self, i: usize) -> Option<&'a Arc<crate::srv_tls::ServerTls>> {
        self.0.srv.server_tls.get(i).and_then(Option::as_ref)
    }

    /// Slot `i`'s health-check TLS.
    #[must_use]
    pub fn check_tls_at(&self, i: usize) -> Option<&'a Arc<crate::srv_tls::CheckTls>> {
        self.0.srv.server_check_tls.get(i).and_then(Option::as_ref)
    }

    /// Slot `i`'s `pool-conn-name` expression, `None` when the server has no such expression.
    #[must_use]
    pub fn pool_conn_name_at(&self, i: usize) -> Option<&'a Arc<alcyon_sample::Expr>> {
        self.0.srv.server_pool_conn_name.as_deref().and_then(|v| v.get(i)).and_then(Option::as_ref)
    }

    /// Slot `i`'s persistence cookie value: the server's own `cookie` value, or the dynamic
    /// one the backend's `cookie ... dynamic` line computed for a server without one.
    #[inline]
    #[must_use]
    pub fn cookie_at(&self, i: usize) -> Option<&'a str> {
        self.0
            .srv
            .server_cookies
            .get(i)
            .and_then(Option::as_deref)
            .or_else(|| self.0.srv.server_dyn_cookies.get(i))
    }

    /// Slot `i`'s own `cookie` value (`server ... cookie <value>`), never the dynamic one.
    #[inline]
    #[must_use]
    pub fn own_cookie_at(&self, i: usize) -> Option<&'a str> {
        self.0.srv.server_cookies.get(i).and_then(Option::as_deref)
    }

    /// Slot `i`'s redirect prefix (`server ... redir <prefix>`), `None` for a server without
    /// one. By slot, not by address: only the picked server's slot carries its prefix. For a
    /// backend whose servers have no prefix the lookup touches only the empty `Option`.
    #[inline]
    #[must_use]
    pub fn redir_at(&self, i: usize) -> Option<&'a str> {
        self.0
            .srv
            .cells
            .redir
            .as_ref()
            .and_then(|v| v.get(i))
            .and_then(Option::as_deref)
    }

    /// Whether slot `i` sends a PROXY protocol v1 header.
    #[must_use]
    pub fn send_proxy_at(&self, i: usize) -> bool {
        self.0.srv.server_send_proxy.get(i).copied().unwrap_or(false)
    }

    /// Whether slot `i` sends a PROXY protocol v2 header.
    #[must_use]
    pub fn send_proxy_v2_at(&self, i: usize) -> bool {
        self.0.srv.server_send_proxy_v2.get(i).copied().unwrap_or(false)
    }

    /// Slot `i`'s UNIX socket path (`unix@<path>` or bare `/<path>`), `None` for a server
    /// whose address is not one. The connect path uses it instead of the placeholder
    /// `SocketAddr`.
    #[must_use]
    pub fn unix_path_at(&self, i: usize) -> Option<&'a str> {
        self.0.ids.srv.unix_path_at(i)
    }

    /// Slot `i`'s SOCKS4 proxy (`socks4 <addr>:<port>`), `None` for a server without one.
    #[must_use]
    pub fn socks4_at(&self, i: usize) -> Option<SocketAddr> {
        self.0.ids.srv.server_socks4.get(i).copied().flatten()
    }

    /// Slot `i`'s `source` address (and port), the local address to bind before connecting to
    /// the server: `None` for a server without one. For a port range the next port is taken in
    /// turn (round-robin); for a single port the same port is returned every time.
    #[must_use]
    pub fn source_addr_at(&self, i: usize) -> Option<SocketAddr> {
        match self.0.ids.srv.server_source.get(i) {
            Some(Some(s)) => Some(SocketAddr::new(s.addr, s.next_port())),
            _ => self.0.ids.srv.proxy_source,
        }
    }

    /// Whether slot `i`'s health checks ride its SOCKS4 tunnel (`check-via-socks4`).
    #[must_use]
    pub fn check_via_socks4_at(&self, i: usize) -> bool {
        self.0.ids.srv.server_check_via_socks4.get(i).copied().unwrap_or(false)
    }

    /// Slot `i`'s `proxy-v2-options` (`alcyon_config::ast::server::PPV2_*` bits).
    #[must_use]
    pub fn pp_v2_options_at(&self, i: usize) -> u8 {
        self.0.srv.server_pp_v2_options.get(i).copied().unwrap_or(0)
    }

    /// Slot `i`'s port offset: a `server` address written `:+N` or `:-N` connects to the
    /// client's destination port plus this; `0` for a fixed port or no port.
    #[must_use]
    pub fn port_ofst_at(&self, i: usize) -> i32 {
        self.0.ids.srv.server_port_ofst.get(i).copied().unwrap_or(0)
    }

    /// Slot `i`'s `set-proxy-v2-tlv-fmt(<id>) [<fmt>]` TLVs, in send order, `None` when
    /// the server has none.
    #[must_use]
    pub fn pp_tlv_fmts_at(&self, i: usize) -> Option<&'a SrvPpv2Tlvs> {
        self.0.ids.srv.server_pp_tlv_fmts.as_ref().and_then(|slots| slots.get(i)).and_then(Option::as_ref).map(Arc::as_ref)
    }

    /// Slot `i`'s session-rate counter.
    #[inline]
    #[must_use]
    pub fn sess_rate_at(&self, i: usize) -> Option<&'a RateCtr> {
        self.cell(i).map(|c| &c.rate)
    }

    /// Adds `(wretr, wredis, econ)` to slot `i`'s counts.
    pub fn bump_retr(&self, i: usize, d: (u64, u64, u64)) {
        let mut m = self.0.srv.server_retr.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let c = m.entry(i).or_default();
        c.0 += d.0;
        c.1 += d.1;
        c.2 += d.2;
    }

    /// Forgets every slot's retry counts (`clear counters all`).
    pub fn retr_clear(&self) {
        self.0.srv.server_retr.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }

    /// Forgets slot `i`'s retry counts.
    pub fn retr_remove(&self, i: usize) {
        self.0.srv.server_retr.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&i);
    }

    /// Whether a panic left the retry counts half-changed.
    #[must_use]
    pub fn retr_poisoned(&self) -> bool {
        self.0.srv.server_retr.is_poisoned()
    }

    /// Changes slot `i`'s `maxconn`; false when there is no such slot.
    #[must_use]
    pub fn set_maxconn(&self, i: usize, v: Option<u32>) -> bool {
        if i < self.base_len() {
            self.0.srv.server_maxconn.set(i, v)
        } else {
            self.set_added_maxconn(i, v)
        }
    }

    /// Changes slot `i`'s `minconn` (the dynamic limit's floor); false when there is no such
    /// slot. Only base servers have a `minconn` (it is set at load); a server added at run time
    /// keeps a static limit, so there is nothing to change on it.
    pub fn set_minconn(&self, i: usize, v: u32) -> bool {
        if i < self.base_len() {
            // A proxy with no dynamic limit keeps none: its `minconn` follows its `maxconn`.
            if let Some(m) = self.dyn_minconns().and_then(|m| m.get(i)) {
                m.store(v, Ordering::Relaxed);
            }
            true
        } else {
            i < self.len()
        }
    }

    /// The `observe` slot for server `i`, or `None` if `observe` is disabled.
    #[inline]
    #[must_use]
    pub fn observe_slot(&self, i: usize) -> Option<&'a ObserveSlot> {
        if i < self.base_len() {
            self.0.ids.srv.observe_slot(i)
        } else {
            self.added_observe(i)
        }
    }

    /// How many slots have a health check.
    #[must_use]
    pub fn checked_count(&self) -> usize {
        self.0.srv.server_check_configs.iter().flatten().count()
    }

    /// Whether server `i` has `tfo`.
    #[must_use]
    pub fn tfo_at(&self, i: usize) -> bool {
        self.0.srv.server_tfo.get(i).copied().unwrap_or(false)
    }

    /// Slot `i`'s server's `tcp-md5sig` key, set on the outgoing socket before `connect`;
    /// `None` for a server without one (and for a backend whose servers have none, where
    /// the lookup touches only the empty `Option`). By slot, not by address: two servers
    /// may share an address with different keys, the `use-server` case of the reg-test,
    /// and only the picked server's slot says which key is its own.
    #[must_use]
    pub fn md5sig_at(&self, i: usize) -> Option<&str> {
        if matches!(self.0.ids.srv.slot_names.get(i), Some(Some(SlotName::Custom { .. }))) {
            return None;
        }
        self.0
            .srv
            .cells
            .md5sig
            .as_ref()
            .and_then(|v| v.get(i))
            .and_then(Option::as_deref)
    }

    /// Slot `i`'s server's `cc` algorithm, set on the outgoing socket before `connect`;
    /// `None` for a server without one (and for a backend whose servers have none, where
    /// the lookup touches only the empty `Option`). By slot, not by address: two servers
    /// may share an address with different algorithms, the `use-server` case, and only the
    /// picked server's slot says which algorithm is its own.
    #[must_use]
    pub fn cc_at(&self, i: usize) -> Option<&str> {
        if matches!(self.0.ids.srv.slot_names.get(i), Some(Some(SlotName::Custom { .. }))) {
            return None;
        }
        self.0
            .srv
            .cells
            .cc
            .as_ref()
            .and_then(|v| v.get(i))
            .and_then(Option::as_deref)
    }

    /// How a `mode log` backend reaches slot `i`'s server.
    #[must_use]
    pub fn log_server_at(&self, i: usize) -> alcyon_config::ast::server::LogServer {
        let log = &self.0.srv.cells.log;
        log.iter().find(|(s, _)| *s as usize == i).map(|(_, l)| *l).unwrap_or_default()
    }

    /// Slot `i`'s server's `tcp-ut`, in ms, set on the outgoing socket before `connect`;
    /// `None` for a server without one (and for a backend whose servers have none, where
    /// the lookup touches only the empty `Option`). By slot, not by address, as `md5sig_at`.
    #[must_use]
    pub fn tcp_ut_at(&self, i: usize) -> Option<u32> {
        if matches!(self.0.ids.srv.slot_names.get(i), Some(Some(SlotName::Custom { .. }))) {
            return None;
        }
        self.0
            .srv
            .cells
            .tcp_ut
            .as_ref()
            .and_then(|v| v.get(i))
            .and_then(|o| *o)
    }

    /// Slot `i`'s server's `http-hardening` profile index; `None` for a server without one
    /// (and for a backend whose servers have none, where the lookup touches only the empty
    /// `Option`). By slot, not by address, as `tcp_ut_at`.
    #[must_use]
    pub fn http_hardening_at(&self, i: usize) -> Option<u32> {
        if matches!(self.0.ids.srv.slot_names.get(i), Some(Some(SlotName::Custom { .. }))) {
            return None;
        }
        self.0
            .srv
            .cells
            .http_hardening
            .as_ref()
            .and_then(|v| v.get(i))
            .and_then(|o| *o)
    }

    /// The server in slot `i`; `None` when there is no such slot or it is empty.
    #[must_use]
    pub fn at(&self, i: usize) -> Option<Srv<'a>> {
        self.name_at(i).filter(|n| !n.is_empty()).map(|_| Srv { px: self.0, i })
    }

    /// Number of entries in listing order (`live_order` when materialized, else `len`).
    #[inline]
    #[must_use]
    pub fn listing_len(&self) -> usize {
        self.0.ids.srv.live_order.as_ref().map_or_else(|| self.len(), Vec::len)
    }

    /// Slot index at position `pos` in listing order.
    #[inline]
    #[must_use]
    pub fn listing_slot(&self, pos: usize) -> Option<usize> {
        match &self.0.ids.srv.live_order {
            None => (pos < self.len()).then_some(pos),
            Some(v) => v.get(pos).map(|&x| x as usize),
        }
    }

    /// Whether one more server can be added: a deleted one's slot, or a new one.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.free_slot().is_some() || room_after(self.len() - self.base_len())
    }

    /// Lowest free server slot index, if any deleted slot exists.
    #[must_use]
    pub fn free_slot(&self) -> Option<usize> {
        (0..self.len()).find(|&i| self.at(i).is_none())
    }

    /// Lowest unused numeric `puid` (`>= 1`).
    #[must_use]
    pub fn lowest_free_puid(&self) -> u32 {
        let mut used: Vec<u32> = self.live().map(|s| s.puid()).collect();
        used.sort_unstable();
        used.dedup();
        let mut next = 1u32;
        for id in used {
            if id < next {
                continue;
            }
            if id == next {
                next = next.saturating_add(1);
            } else {
                break;
            }
        }
        next
    }

    /// The server called `name`.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<Srv<'a>> {
        self.live().find(|s| s.name() == name)
    }

    /// The slot of the server called `name`, `None` when no live server has that name. A linear
    /// scan, as `HAProxy`'s `server_find_by_name` (`src/server.c`); it runs once per request
    /// for a dynamic `use-server` rule whose condition matched.
    #[must_use]
    pub fn find_by_name(&self, name: &str) -> Option<usize> {
        self.live().find(|s| s.name() == name).map(|s| s.index())
    }

    /// The server whose `puid` is `id`.
    #[must_use]
    pub fn by_puid(&self, id: u32) -> Option<Srv<'a>> {
        self.live().find(|s| s.puid() == id)
    }

    /// The servers that exist, in the order they are listed.
    pub fn live(&self) -> impl Iterator<Item = Srv<'a>> + 'a {
        let set = *self;
        (0..set.listing_len()).filter_map(move |pos| set.listing_slot(pos).and_then(|i| set.at(i)))
    }

    /// Whether any server is up (`Up` itself: a draining server is not).
    #[must_use]
    pub fn any_up(&self) -> bool {
        self.0.srv.cells.base.iter().any(|c| c.status.load(Ordering::Relaxed) == ServerStatus::Up as u8)
            || (self.len() > self.base_len() && (self.base_len()..self.len()).any(|i| self.status_at(i) == Some(ServerStatus::Up as u8)))
    }

    /// `(slot, status)` of every status cell, for the page that totals them.
    pub fn raw_statuses(&self) -> impl Iterator<Item = u8> + 'a {
        let set = *self;
        self.0
            .srv
            .cells
            .base
            .iter()
            .map(|c| c.status.load(Ordering::Relaxed))
            .chain((set.base_len()..set.len()).filter_map(move |i| set.status_at(i)))
    }

    /// Whether slot `i` has a health-check configuration.
    #[must_use]
    pub fn checked(&self, i: usize) -> bool {
        self.0.srv.server_check_configs.get(i).is_some_and(Option::is_some)
    }

    /// How many slots have a check configuration vector (the length views are sized to).
    #[must_use]
    pub fn check_slots(&self) -> usize {
        self.0.srv.server_check_configs.len()
    }

    /// Slot `i`'s check configuration.
    #[must_use]
    pub fn check_config(&self, i: usize) -> Option<&'a Arc<ServerCheckConfig>> {
        self.0.srv.server_check_configs.get(i).and_then(Option::as_ref)
    }

    /// Slot `i`'s tracking, `None` when it tracks nothing.
    #[must_use]
    pub fn track(&self, i: usize) -> Option<&'a Track> {
        self.0.srv.server_track.as_ref()?.get(i)?.as_ref()
    }

    /// What each slot tracks, `None` when no server tracks anything.
    #[must_use]
    pub fn tracks(&self) -> Option<&'a [Option<Track>]> {
        self.0.srv.server_track.as_ref().map(|t| t.as_slice())
    }

    /// The `(wretr, wredis, econ)` of slot `i`.
    #[must_use]
    pub fn retr(&self, i: usize) -> (u64, u64, u64) {
        self.0.srv.server_retr.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&i).copied().unwrap_or_default()
    }
}

impl<'a> Srv<'a> {
    /// The slot, which streams, checks and messages hold.
    #[must_use]
    pub fn index(&self) -> usize {
        self.i
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &'a str {
        self.px.srv_set().name_at(self.i).unwrap_or("")
    }

    /// Renames it (the CLI; allocates).
    pub fn rename(&self, new: &str) {
        let base_slot = self.px.ids.srv.slot_names.is_empty()
            || matches!(self.px.ids.srv.slot_names.get(self.i), Some(Some(SlotName::Base)));
        if base_slot && self.i < self.px.srv_set().base_len() {
            self.px.srv.server_ids.set(self.i, new);
        } else {
            self.px.srv_set().rename_slot(self.i, new);
        }
        self.px.srv.cells.forget_key(self.i, |k| &k.name);
    }

    /// Whether this server was added dynamically at runtime (`add server`).
    #[must_use]
    pub fn is_dynamic(&self) -> bool {
        matches!(self.px.ids.srv.slot_names.get(self.i), Some(Some(SlotName::Custom { .. })))
    }

    /// Its numeric id in the backend.
    #[must_use]
    pub fn puid(&self) -> u32 {
        self.px.server_puid(self.i)
    }

    /// Its address; `None` when the address array has no such slot.
    #[must_use]
    pub fn addr(&self) -> Option<SocketAddr> {
        self.px.srv_set().addr_get(self.i)
    }

    /// Changes its address, in place for every worker.
    pub fn set_addr(&self, a: SocketAddr) {
        let _ = self.px.srv_set().set_addr_at(self.i, a);
    }

    /// The cell holding its status.
    #[must_use]
    pub fn status_cell(&self) -> Option<&'a AtomicU8> {
        self.px.srv_set().status_cell(self.i)
    }

    /// Its status as stored.
    #[must_use]
    pub fn raw_status(&self) -> Option<u8> {
        self.status_cell().map(|a| a.load(Ordering::Relaxed))
    }

    /// Stores its status and returns the one it had.
    #[must_use]
    pub fn swap_status(&self, v: u8) -> Option<u8> {
        self.status_cell().map(|a| a.swap(v, Ordering::Relaxed))
    }

    /// Stores its status.
    pub fn store_status(&self, v: u8) {
        if let Some(a) = self.status_cell() {
            a.store(v, Ordering::Relaxed);
        }
    }

    /// Stores `v` unless the current status is `RETIRING` (`del server` in flight).
    pub fn store_status_unless_retiring(&self, v: u8) -> bool {
        let Some(a) = self.status_cell() else { return false };
        a.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            (cur != crate::check::RETIRING).then_some(v)
        })
        .is_ok()
    }

    /// Its current weight.
    #[must_use]
    pub fn weight(&self) -> Option<u32> {
        self.px.srv_set().weight_at(self.i)
    }

    /// Its effective weight, ramped while a `slowstart` warm-up runs.
    #[must_use]
    pub fn effective_weight(&self) -> Option<u32> {
        self.px.srv_set().effective_weight_at(self.i)
    }

    /// Its throttling ratio, 0..=100 (`throttle` in `show stat`).
    #[must_use]
    pub fn throttle(&self) -> u32 {
        self.px.srv_set().throttle_at(self.i)
    }

    /// Its configured weight.
    #[must_use]
    pub fn initial_weight(&self) -> Option<u32> {
        if self.i < self.px.srv_set().base_len() {
            self.px.srv.server_weights.initial(self.i)
        } else {
            self.px.srv_set().added_initial_weight(self.i)
        }
    }

    /// Sets its current weight, keeping the configured one.
    pub fn set_weight(&self, w: u32) {
        if self.i < self.px.srv_set().base_len() {
            self.px.srv.server_weights.set(self.i, w);
        } else {
            self.px.srv_set().set_added_weight(self.i, w);
        }
    }

    /// Its `maxconn`, `None` when it has none.
    #[must_use]
    pub fn maxconn(&self) -> Option<u32> {
        self.px.srv_set().maxconn_at(self.i)
    }

    /// Streams on it now.
    #[must_use]
    pub fn actconn(&self) -> u32 {
        self.px.srv_set().actconn_at(self.i)
    }

    /// Its session-rate counter.
    #[must_use]
    pub fn sess_rate(&self) -> Option<&'a RateCtr> {
        self.px.srv_set().sess_rate_at(self.i)
    }

    /// Whether it is a `backup` server.
    #[must_use]
    pub fn backup(&self) -> bool {
        self.px.srv.server_backups.get(self.i).copied().unwrap_or(false)
    }

    /// Whether it has TLS (`ssl`).
    #[must_use]
    pub fn has_tls(&self) -> bool {
        self.px.srv.server_tls.get(self.i).is_some_and(Option::is_some)
    }

    /// Whether a sample fetch, a `use-server` target, or another server's `track` names it
    /// ([`NAME_REFD`]), so it cannot be renamed or removed.
    #[must_use]
    pub fn name_refd(&self) -> bool {
        self.px.srv.server_name_flags.get(self.i).copied().unwrap_or(0) & NAME_REFD != 0
    }

    /// Whether it has a `resolvers` section ([`NON_PURGEABLE`]), so `del server` cannot remove it
    /// at runtime (a rename is still allowed).
    #[must_use]
    pub fn non_purgeable(&self) -> bool {
        self.px.srv.server_name_flags.get(self.i).copied().unwrap_or(0) & NON_PURGEABLE != 0
    }

    /// Its check configuration.
    #[must_use]
    pub fn check_config(&self) -> Option<&'a Arc<ServerCheckConfig>> {
        self.px.srv_set().check_config(self.i)
    }

    /// Whether it has no address (`SRV_ADMF_RMAINT`).
    #[must_use]
    pub fn rmaint(&self) -> bool {
        self.px.server_rmaint(self.i)
    }
}

/// Sets one bit of a slot's load-only name flags, allocating the per-slot byte array on the
/// first mark.
fn set_name_flag(flags: &mut Box<[u8]>, n: usize, i: usize, bit: u8) {
    if flags.is_empty() {
        *flags = vec![0; n].into_boxed_slice();
    }
    flags[i] |= bit;
}

/// What the load writes into a proxy's server arrays while it still owns the proxy.
pub struct ServerSetMut<'a>(&'a mut Proxy);

impl ServerSetMut<'_> {
    /// Builds the TLS of every server of `proxy` from its section (`servers`). Done once per
    /// proxy at load, as `ssl_sock_prepare_srv_ctx` is, so a missing `ca-file` or `crt` is
    /// a load error and `alcyon -c` reports it.
    ///
    /// # Errors
    /// The first server whose TLS cannot be set up.
    pub fn attach_tls(&mut self, servers: &[alcyon_config::Server], mode_http: bool, section: &str) -> std::io::Result<()> {
        self.0.srv.server_tls.clear();
        self.0.srv.server_check_tls.clear();
        // A backend with no TLS server anywhere keeps both maps empty; indexing is by
        // `.get(i)`, which reads an empty map as "all plaintext". So 60,000 plaintext
        // servers cost nothing here -- the memory-bound tests stay where they were.
        if !servers.iter().any(|s| s.ssl.as_deref().is_some_and(|x| x.ssl || x.check_uses_tls(s.check_port, s.check_addr()))) {
            return Ok(());
        }
        self.0.srv.server_tls.resize_with(servers.len(), || None);
        self.0.srv.server_check_tls.resize_with(servers.len(), || None);
        for (i, s) in servers.iter().enumerate() {
            if !s.ssl.as_deref().is_some_and(|x| x.ssl || x.check_uses_tls(s.check_port, s.check_addr())) {
                continue;
            }
            let who = format!("'server {}/{}'", section, s.id);
            // `validate_tls` built them once already, and said which line an error is on.
            self.0.srv.server_tls[i] = crate::srv_tls::ServerTls::from_server(s, mode_http, &who)?.map(Arc::new);
            self.0.srv.server_check_tls[i] = crate::srv_tls::CheckTls::from_server(s, &who)?.map(Arc::new);
        }
        Ok(())
    }


    /// Appends one server's cold configuration and claims its shared [`AddedCell`], returning
    /// its slot index.
    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        s: &alcyon_config::Server,
        extras: &alcyon_config::ast::ServerExtras,
        mode_http: bool,
        check_timeout: Option<Duration>,
        puid: Option<u32>,
        tls: Option<Arc<crate::srv_tls::ServerTls>>,
        check_tls: Option<Arc<crate::srv_tls::CheckTls>>,
    ) -> usize {
        self.insert_impl(None, s, extras, mode_http, check_timeout, puid, None, tls, check_tls, None, false)
    }

    /// Adds a runtime dynamic server in forced maintenance (`ServerStatus::Maint`), reusing
    /// the lowest deleted slot when one exists or appending otherwise (P1).
    pub fn insert_dynamic(
        &mut self,
        s: &alcyon_config::Server,
        extras: &alcyon_config::ast::ServerExtras,
        mode_http: bool,
        puid: u32,
        tls: Option<Arc<crate::srv_tls::ServerTls>>,
    ) -> usize {
        self.insert_dynamic_with(s, extras, mode_http, puid, tls, None, None)
    }

    /// Adds a runtime dynamic server with optional `check_tls` and `track` configuration (T637 S5d).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_dynamic_with(
        &mut self,
        s: &alcyon_config::Server,
        extras: &alcyon_config::ast::ServerExtras,
        mode_http: bool,
        puid: u32,
        tls: Option<Arc<crate::srv_tls::ServerTls>>,
        check_tls: Option<Arc<crate::srv_tls::CheckTls>>,
        track: Option<Track>,
    ) -> usize {
        let reuse = self.0.srv_set().free_slot();
        let check_timeout = (self.0.ids.check_timeout_ms != 0).then(|| Duration::from_millis(u64::from(self.0.ids.check_timeout_ms)));
        self.insert_impl(
            reuse,
            s,
            extras,
            mode_http,
            check_timeout,
            Some(puid),
            Some(ServerStatus::Maint as u8),
            tls,
            check_tls,
            track,
            true,
        )
    }

    /// Marks `slot` as deleted (absent from `slot_names` and `live_order`) and clears its
    /// counters/views so it is ready for clean re-use (P1).
    pub fn remove(&mut self, slot: usize) {
        let len = self.0.srv_set().len();
        let base_len = self.0.srv_set().base_len();
        if self.0.ids.srv.slot_names.is_empty() {
            self.0.ids.srv.slot_names = (0..len)
                .map(|i| Some(if i < base_len { SlotName::Base } else { SlotName::Custom { name: Box::from(""), rename_gen: 0 } }))
                .collect();
        }
        if let Some(entry) = self.0.ids.srv.slot_names.get_mut(slot) {
            *entry = None;
        }
        let order = self
            .0
            .ids
            .srv
            .live_order
            .get_or_insert_with(|| (0..u32::try_from(len).unwrap_or(u32::MAX)).collect());
        let slot32 = u32::try_from(slot).unwrap_or(u32::MAX);
        order.retain(|&x| x != slot32);
        if let Some(ck) = self.0.srv.server_cookies.get_mut(slot) {
            *ck = None;
        }
        self.0.srv.server_dyn_cookies.set(slot, None);
        // Its TLS keeps the CA and CRL files it names in use.
        if let Some(tls) = self.0.srv.server_tls.get_mut(slot) {
            *tls = None;
        }
        if let Some(tls) = self.0.srv.server_check_tls.get_mut(slot) {
            *tls = None;
        }
        self.0.ids.srv.server_guids.retain(|(i, _)| *i != slot32);
        if let Some(entry) = self.0.ids.srv.server_hash_keys.get_mut(slot) {
            *entry = alcyon_config::ast::HashKey::Id;
        }
        set_track_slot(&mut self.0.srv.server_track, slot, None);
        self.0.srv_set().retr_remove(slot);
        crate::track::clear_server_views(self.0, slot);
        if let Some(c) = self.0.srv_counters_if_init(slot) {
            c.clear_for_reuse();
        }
        if let Some(t) = self.0.ids.rows.as_deref() {
            t.clear_row(self.0.id as usize, crate::statcnt::SRV + slot);
        }
        if slot >= base_len {
            if let Some(a) = self.0.srv.cells.added(slot) {
                a.per_thread_epoch.fetch_add(crate::statcnt::CLEAR_ALL, Ordering::Release);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_impl(
        &mut self,
        reuse_slot: Option<usize>,
        s: &alcyon_config::Server,
        extras: &alcyon_config::ast::ServerExtras,
        mode_http: bool,
        check_timeout: Option<Duration>,
        puid: Option<u32>,
        forced_status: Option<u8>,
        tls: Option<Arc<crate::srv_tls::ServerTls>>,
        check_tls: Option<Arc<crate::srv_tls::CheckTls>>,
        track: Option<Track>,
        dynamic: bool,
    ) -> usize {
        let old_len = self.0.srv_set().len();
        let base_len = self.0.srv_set().base_len();
        // `redir` and `on-marked-*` live in `ServerCells`' load-time arrays, which an added
        // server has no slot in: the dynamic keyword table (S5b) must refuse them, as it must
        // refuse any keyword whose state `push` does not carry.
        debug_assert!(extras.redir.is_empty() && !s.on_marked_down_shutdown && !s.on_marked_up_shutdown_backup);
        let unresolved = extras.unresolved(0);
        let init_status = forced_status.unwrap_or_else(|| initial_status(s, unresolved));
        // A server whose name did not resolve has no address to connect to: it stays in
        // maintenance whatever the CLI asks. This includes dynamic servers added with a name but
        // no family prefix (no address), which have no resolver to give one back.
        let rmaint = unresolved.then(|| {
            let kept = if s.disabled { ServerStatus::Maint } else { ServerStatus::Up };
            kept as u8 + 1
        });
        let observe = (s.check && s.observe() != alcyon_config::ObserveMode::None).then(|| make_observe_slot(s));
        if observe.is_some() {
            self.0.has_observe = true;
        }
        let check_cfg = build_check_config(s, check_timeout).map(Arc::new);
        let (dyn_key, dyn_enabled) = (self.0.dynamic_cookie_key.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone(), self.0.dynamic_cookie_enabled.load(std::sync::atomic::Ordering::Acquire));
        let (slot, rename_gen) = self.0.srv.insert_at(
            reuse_slot,
            s,
            extras.maxqueue(0),
            extras.slowstart.first().map_or(0, |&(_, v)| v),
            init_status,
            rmaint,
            check_cfg,
            tls,
            check_tls,
            observe,
            dyn_key.as_deref(),
            dyn_enabled,
        );
        if track.is_some() {
            set_track_slot(&mut self.0.srv.server_track, slot, track);
        }
        let fqdn = extras.fqdn(0).filter(|f| !f.starts_with('_'));
        let socks4 = extras.socks4.first().map(|&(_, a)| a);
        let source = extras.source.first().map(|&(_, s)| s);
        let check_via_socks4 = !extras.check_via_socks4.is_empty();
        let mut agent_check = extras.agent_checks.first().map(|(_, a)| a.clone());
        if dynamic {
            if let Some(ref mut a) = agent_check {
                if a.enabled && a.port.is_none() {
                    a.port = s.check_port;
                }
            }
        }
        let init_health = extras.init_health.first().map_or(0, |&(_, h)| h);
        let port_ofst = extras.port_ofst.first().map_or(0, |&(_, o)| o);
        let ppv2 = pp_tlv_fmts(1, extras).and_then(|arc| arc.first().cloned().flatten());
        let hash_key = extras.hash_key.first().map_or(alcyon_config::ast::HashKey::Id, |&(_, k)| k);
        let cmaint = if dynamic { false } else { s.disabled };
        self.0.ids.srv.insert_at(
            slot,
            old_len,
            base_len,
            rename_gen,
            s,
            puid,
            fqdn,
            socks4,
            source,
            check_via_socks4,
            agent_check,
            init_health,
            cmaint,
            s.ssl.as_deref().is_some_and(|x| x.no_ssl),
            ppv2,
            mode_http,
            port_ofst,
            hash_key,
        );
        // Every added server is given a number; `srv_f_forced_id` is about the `id` keyword.
        if dynamic && extras.puid.is_empty() {
            if let Some(f) = self.0.ids.srv.server_forced_ids.get_mut(slot) {
                *f = false;
            }
        }
        if slot >= base_len {
            if let Some(t) = self.0.ids.rows.as_deref() {
                self.0.srv.cells.added_or_init(slot).ensure_per_thread(t.threads());
            }
        }
        if reuse_slot.is_some() {
            self.0.srv_set().retr_remove(slot);
            crate::track::clear_server_views(self.0, slot);
            if let Some(c) = self.0.srv_counters_if_init(slot) {
                c.clear_for_reuse();
            }
            if let Some(t) = self.0.ids.rows.as_deref() {
                t.clear_row(self.0.id as usize, crate::statcnt::SRV + slot);
            }
        }
        slot
    }

    /// Marks slot `i` as named by a sample fetch, a `use-server` target, or a `track`, so it
    /// cannot be renamed or removed.
    pub fn mark_name_refd(&mut self, i: usize) {
        let n = self.0.srv_set().len();
        set_name_flag(&mut self.0.srv.server_name_flags, n, i, NAME_REFD);
    }

    /// Marks slot `i` as addressed by a `resolvers` section, so `del server` refuses it.
    pub fn mark_non_purgeable(&mut self, i: usize) {
        let n = self.0.srv_set().len();
        set_name_flag(&mut self.0.srv.server_name_flags, n, i, NON_PURGEABLE);
    }

    /// Gives each server what it tracks.
    pub fn set_tracks(&mut self, t: Vec<Option<Track>>) {
        self.0.srv.server_track = Some(Arc::new(t));
    }

    /// What `show servers state` prints as slot `i`'s health when it has no check.
    pub fn set_init_health(&mut self, i: usize, health: u32) {
        let n = self.0.srv_set().len();
        let h = &mut self.0.ids.srv.server_init_health;
        if h.len() < n {
            h.resize(n, 0);
        }
        h[i] = health;
    }

    /// What the server-state file gave slot `i`.
    pub fn set_restored(&mut self, i: usize, r: crate::server_state::Restored) {
        let n = self.0.srv_set().len();
        let slots = &mut self.0.ids.srv.server_restored;
        if slots.len() < n {
            slots.resize(n, None);
        }
        slots[i] = Some(r);
    }

    /// Points slot `i`'s checks at `port`, when it has a check.
    pub fn set_check_port(&mut self, i: usize, port: u16) {
        if let Some(slot) = self.0.srv.server_check_configs.get_mut(i) {
            if let Some(cfg) = slot.as_deref() {
                *slot = Some(Arc::new(ServerCheckConfig { check_port: Some(port), ..cfg.clone() }));
            }
        }
    }
}

impl ProxyIdInfo {
    /// What the server-state file gave server `i`, if anything.
    #[must_use]
    pub fn restored(&self, i: usize) -> Option<&crate::server_state::Restored> {
        self.srv.server_restored.get(i).and_then(Option::as_ref)
    }

    /// Seconds since server `i` last changed state (`lastchg`, `srv_time_since_last_change`):
    /// from its last change, or else from the start plus the age the server-state file gave.
    #[must_use]
    pub fn server_lastchg(&self, i: usize, last_chg: u64) -> u64 {
        crate::statcnt::TxnCounters::since_secs(last_chg)
            .unwrap_or_else(|| crate::statcnt::now_ms() / 1000 + self.restored(i).map_or(0, |r| r.age_s))
    }

    /// The idle connection settings of server `i`.
    #[must_use]
    pub fn server_pool(&self, i: usize) -> SrvPoolCfg {
        self.srv.server_pool.get(i).copied().unwrap_or(SrvPoolCfg::DEFAULT)
    }
}

/// Has `cell` hold what `text` says, unless that changes meanwhile.
fn fill_key(cell: &KeyCell, mut text: impl FnMut() -> Option<String>) -> Option<KeyId> {
    let now = text()?;
    cell.put(ServerKey::intern(&now));
    fence(Ordering::SeqCst);
    // One that changes meanwhile is written first and forgotten next: either it is seen here,
    // or it is forgotten after this.
    if text().as_ref() != Some(&now) {
        cell.forget();
    }
    cell.load()
}

/// Books one stream less in a server's count of streams.
#[inline]
pub(crate) fn give_back(count: &AtomicU32) {
    let was = count.fetch_sub(1, Ordering::Relaxed);
    debug_assert_ne!(was, 0, "a stream gave back a place it did not hold");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_that_changes_while_it_is_written_is_not_kept() {
        let cell = KeyCell::default();
        let mut moving = ["10.9.8.1:1", "10.9.8.2:1"].into_iter();
        assert_eq!(fill_key(&cell, || moving.next().map(str::to_owned)), None);
        assert_eq!(cell.load(), None);
        let id = fill_key(&cell, || Some("10.9.8.2:1".to_owned())).expect("a key");
        assert_eq!((cell.load(), id.text().as_deref()), (Some(id), Some("10.9.8.2:1")));
    }

    fn proxies() -> crate::engine::Proxies {
        let c = "defaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1 id 7\n    server s2 127.0.0.1:2 backup\n    server s3 127.0.0.1:3\nfrontend f\n    bind 127.0.0.1:1\n";
        let config = alcyon_config::parse_str(c).expect("config");
        crate::engine::Engine::build_shared_state(&config).expect("proxies")
    }

    fn backend(proxies: &crate::engine::Proxies) -> &Proxy {
        proxies.iter().find(|p| p.name == "b").expect("b")
    }

    /// T725: a panic elsewhere while a lock is held must not make every later user panic too.
    #[test]
    fn a_poisoned_dynamic_cookie_key_still_works() {
        let mut all: Vec<Proxy> = proxies().into_vec();
        let p = all.iter_mut().find(|p| p.name == "b").expect("b");
        let lock = Arc::clone(&p.dynamic_cookie_key);
        let held = std::thread::spawn(move || {
            let _held = lock.write().expect("not poisoned yet");
            panic!("poison the lock");
        });
        assert!(held.join().is_err() && p.dynamic_cookie_key.is_poisoned());
        p.set_dynamic_cookie_key(Some("k"));
        p.set_dynamic_cookie_enabled(true);
        let before = p.srv.server_dyn_cookies.get(0).map(str::to_owned);
        p.srv_set().set_addr_at(0, "127.0.0.9:1".parse().expect("addr"));
        assert_ne!(p.srv.server_dyn_cookies.get(0).map(str::to_owned), before);
    }

    #[test]
    fn a_backend_has_room_until_the_last_segment_is_full() {
        let last = (1usize << (ADD_SEG_SHIFT + 16)) - (1 << ADD_SEG_SHIFT) - 1;
        assert!(room_after(0) && room_after(last));
        assert!(!room_after(last + 1));
        assert!(proxies().iter().find(|p| p.name == "b").expect("b").srv_set().has_room());
    }

    #[test]
    fn a_check_port_reaches_the_check_of_a_checked_server_only() {
        let c = "defaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1 check\n    server s2 127.0.0.1:2\nfrontend f\n    bind 127.0.0.1:1\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let mut all = crate::engine::Engine::build_shared_state(&config).expect("proxies").into_vec();
        let p = all.iter_mut().find(|p| p.name == "b").expect("b");
        p.srv_set_mut().set_check_port(0, 9999);
        p.srv_set_mut().set_check_port(1, 9999);
        assert_eq!(p.srv_set().check_config(0).and_then(|c| c.check_port), Some(9999));
        assert!(p.srv_set().check_config(1).is_none());
        p.srv_set_mut().set_check_port(7, 9999);
    }

    #[test]
    fn a_server_without_an_address_keeps_the_admin_state_under_its_maintenance() {
        let c = "defaults\n    mode http\nbackend b\n    server s1 a.test:80 init-addr none\n    server s2 127.0.0.1:2\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let all = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let p = backend(&all);
        assert!(p.server_rmaint(0));
        assert!(!p.server_rmaint(1));
        assert_eq!(p.server_rmaint_kept(0), ServerStatus::Up);
        p.set_server_rmaint(0, Some(ServerStatus::Drain));
        assert_eq!(p.server_rmaint_kept(0), ServerStatus::Drain);
        p.set_server_rmaint(0, None);
        assert!(!p.server_rmaint(0));
        p.set_server_rmaint(9, Some(ServerStatus::Maint));
        assert_eq!(p.server_rmaint_kept(9), ServerStatus::Up);
    }

    /// As measured on HAProxy 3.6-dev1 (`show table` with `srvkey addr`).
    #[test]
    fn a_server_has_a_key_for_its_name_and_one_for_its_address() {
        let addrs = ["127.0.0.2:18402", "[::1]:18405", "[::ffff:127.0.0.1]:18402", "127.0.0.1:+1", "127.0.0.2", "127.0.0.2:-1", "unix@/tmp/u.sock", "none.test:80 init-addr none"];
        let servers: String = addrs.iter().enumerate().map(|(i, a)| format!("    server s{i} {a}\n")).collect();
        let config = alcyon_config::parse_str(&format!("defaults\n    mode http\nbackend b\n{servers}")).expect("config");
        let all = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let p = backend(&all);
        let set = p.srv_set();
        let key = |i, kind| set.key_at(i, kind).and_then(KeyId::text).map(|t| t.to_string());
        let shown: Vec<_> = (0..addrs.len()).map(|i| key(i, ServerKeyType::Addr)).collect();
        let want = ["127.0.0.2:18402", "::1:18405", "::ffff:127.0.0.1:18402", "127.0.0.1:+1", "127.0.0.2:+0", "127.0.0.2", "/tmp/u.sock"];
        assert_eq!(shown, want.map(|w| Some(w.to_owned())).into_iter().chain([None]).collect::<Vec<_>>());
        assert_eq!(set.key_at(99, ServerKeyType::Name), None);
        // Asked for again it is the same; changed, the next one is another.
        let before = set.key_at(0, ServerKeyType::Addr);
        assert_eq!(set.key_at(0, ServerKeyType::Addr), before);
        assert!(set.set_addr_at(0, "127.0.0.3:1".parse().expect("address")));
        assert_eq!(key(0, ServerKeyType::Addr).as_deref(), Some("127.0.0.3:1"));
        assert!(set.set_addr_at(3, "127.0.0.1:18402".parse().expect("address")));
        assert_eq!(key(3, ServerKeyType::Addr).as_deref(), Some("127.0.0.1:18402"), "it has a port now");
        assert_eq!(key(1, ServerKeyType::Name).as_deref(), Some("s1"));
        set.at(1).expect("server").rename("new");
        assert_eq!(key(1, ServerKeyType::Name).as_deref(), Some("new"));
        // The name server answers.
        assert!(set.set_addr_at(7, "192.0.2.1:80".parse().expect("address")));
        p.set_server_rmaint(7, None);
        assert_eq!(key(7, ServerKeyType::Addr).as_deref(), Some("192.0.2.1:80"));
    }

    #[test]
    fn a_server_is_found_by_name_by_slot_and_by_id() {
        let all = proxies();
        let p = backend(&all);
        let set = p.srv_set();
        assert_eq!(set.len(), 3);
        assert_eq!(set.find("s2").map(|s| s.index()), Some(1));
        assert!(set.find("nobody").is_none());
        assert_eq!(set.at(2).map(|s| s.name()), Some("s3"));
        assert!(set.at(3).is_none());
        assert_eq!(set.by_puid(7).map(|s| s.name()), Some("s1"));
        assert!(set.by_puid(99).is_none());
        assert!(set.at(1).expect("s2").backup());
        assert!(!set.at(0).expect("s1").backup());
    }

    #[test]
    fn live_skips_an_empty_slot_and_so_do_the_lookups() {
        let all = proxies();
        let p = backend(&all);
        p.srv_set().at(1).expect("s2").rename("");
        let set = p.srv_set();
        assert_eq!(set.len(), 3, "the slot is still there");
        assert_eq!(set.live().map(|s| s.name()).collect::<Vec<_>>(), ["s1", "s3"]);
        assert!(set.at(1).is_none());
        assert!(set.find("").is_none());
        assert_eq!(set.live().map(|s| s.index()).collect::<Vec<_>>(), [0, 2]);
    }

    #[test]
    fn a_rename_and_an_address_are_seen_through_the_set() {
        let all = proxies();
        let p = backend(&all);
        let s = p.srv_set().find("s3").expect("s3");
        s.rename("three");
        assert!(p.srv_set().find("s3").is_none());
        let s = p.srv_set().find("three").expect("three");
        let a: SocketAddr = "10.0.0.1:80".parse().expect("addr");
        s.set_addr(a);
        assert_eq!(p.srv_set().at(2).and_then(|s| s.addr()), Some(a));
        s.set_weight(5);
        assert_eq!((s.weight(), p.initial_weight(2)), (Some(5), 1));
        assert_eq!(s.actconn(), 0);
        assert_eq!(s.maxconn(), None);
    }

    #[test]
    fn a_stream_is_booked_on_a_slot_by_number_and_a_missing_slot_books_nothing() {
        let all = proxies();
        let set = backend(&all).srv_set();
        set.actconn_inc(1);
        set.actconn_inc(1);
        set.actconn_dec(1);
        set.actconn_inc(9);
        set.actconn_dec(9);
        assert_eq!((set.actconn_at(0), set.actconn_at(1), set.actconn_at(9)), (0, 1, 0));
        assert!(set.actconn_cell(9).is_none());
        assert_eq!(set.status_at(0), Some(ServerStatus::Up as u8));
        assert_eq!(set.status_at(9), None);
        assert!(set.sess_rate_at(2).is_some() && set.sess_rate_at(3).is_none());
    }

    #[test]
    fn retry_counts_are_kept_by_slot_until_they_are_cleared() {
        let all = proxies();
        let set = backend(&all).srv_set();
        set.bump_retr(0, (1, 0, 0));
        set.bump_retr(0, (0, 1, 1));
        set.bump_retr(2, (0, 0, 1));
        assert_eq!((set.retr(0), set.retr(2)), ((1, 1, 1), (0, 0, 1)));
        set.retr_remove(0);
        assert_eq!((set.retr(0), set.retr(2)), ((0, 0, 0), (0, 0, 1)));
        set.retr_clear();
        assert_eq!(set.retr(2), (0, 0, 0));
        assert!(!set.retr_poisoned());
    }

    #[test]
    fn addresses_maxconn_and_the_name_marks_are_read_and_written_by_slot() {
        let mut all = proxies().into_vec();
        let p = all.iter_mut().find(|p| p.name == "b").expect("b");
        let a2: SocketAddr = "127.0.0.1:2".parse().expect("addr");
        assert_eq!(p.srv_set().addr_at(1), a2);
        assert_eq!(p.srv_set().addr_get(1), Some(a2));
        assert_eq!(p.srv_set().addr_get(7), None);
        assert_eq!(p.srv_set().slot_of_addr(a2), Some(1));
        assert_eq!(p.srv_set().addrs().count(), 3);
        let b: SocketAddr = "10.0.0.9:9".parse().expect("addr");
        assert!(p.srv_set().set_addr_at(1, b));
        assert!(!p.srv_set().set_addr_at(7, b));
        assert_eq!(p.srv_set().slot_of_addr(b), Some(1));
        assert!(p.srv_set().set_maxconn(0, Some(4)));
        assert_eq!((p.srv_set().maxconn_at(0), p.srv_set().maxconn_at(1)), (Some(4), None));
        assert_eq!(p.srv_set().name_at(2), Some("s3"));
        assert!(!p.srv_set().at(0).expect("s1").name_refd());
        p.srv_set_mut().mark_name_refd(0);
        p.srv_set_mut().mark_name_refd(2);
        assert!(p.srv_set().at(0).expect("s1").name_refd());
        assert!(!p.srv_set().at(1).expect("s2").name_refd());
        assert!(p.srv_set().at(2).expect("s3").name_refd());
        assert_eq!(p.srv_set().checked_count(), 0);
        assert!(!p.srv_set().tfo_at(1));
        let s0 = p.srv_set().at(0).expect("s1");
        s0.store_status(crate::check::RETIRING);
        assert!(!s0.store_status_unless_retiring(crate::check::ServerStatus::Up as u8));
        s0.store_status(crate::check::ServerStatus::Maint as u8);
        assert!(s0.store_status_unless_retiring(crate::check::ServerStatus::Up as u8));
    }

    #[test]
    fn cloned_proxy_with_pushed_server_shares_configured_state_and_keeps_original_len() {
        let all = proxies();
        let orig = backend(&all);
        let mut cloned = orig.clone();
        let mut s4 = alcyon_config::Server::new("s4".to_string(), "127.0.0.1:4".parse().expect("addr"));
        s4.weight = Some(3);
        s4.maxconn = Some(12);
        let slot = cloned
            .srv_set_mut()
            .push(&s4, &alcyon_config::ast::ServerExtras::default(), true, None, None, None, None);
        assert_eq!(slot, 3);
        assert_eq!(orig.srv_set().len(), 3, "original proxy keeps its configured length");
        assert_eq!(cloned.srv_set().len(), 4);
        assert!(orig.srv_set().at(3).is_none(), "original proxy must not see the pushed slot");

        // Shared configured servers: status, actconn, weight, maxconn, address, name.
        orig.srv_set().at(0).expect("s1").store_status(ServerStatus::Maint as u8);
        orig.srv_set().actconn_inc(0);
        orig.srv_set().at(0).expect("s1").set_weight(9);
        assert!(orig.srv_set().set_maxconn(0, Some(22)));
        let new_addr: SocketAddr = "10.0.0.10:8080".parse().expect("addr");
        assert!(orig.srv_set().set_addr_at(0, new_addr));
        orig.srv_set().at(0).expect("s1").rename("s1_renamed");

        let c0 = cloned.srv_set().at(0).expect("s1 on clone");
        assert_eq!(c0.raw_status(), Some(ServerStatus::Maint as u8));
        assert_eq!(c0.actconn(), 1);
        assert_eq!(c0.weight(), Some(9));
        assert_eq!(c0.maxconn(), Some(22));
        assert_eq!(c0.addr(), Some(new_addr));
        assert_eq!(c0.name(), "s1_renamed");

        // Pushed server reads back its initial state.
        let c3 = cloned.srv_set().at(3).expect("s4 on clone");
        assert_eq!(c3.name(), "s4");
        assert_eq!(c3.weight(), Some(3));
        assert_eq!(c3.maxconn(), Some(12));
        assert_eq!(c3.addr(), Some("127.0.0.1:4".parse().expect("addr")));
        assert_eq!(c3.puid(), 4);
    }

    #[test]
    fn srv_queue_of_pushed_slot_counts_in_and_out_without_panicking() {
        let all = proxies();
        let mut p = backend(&all).clone();
        let s4 = alcyon_config::Server::new("s4".to_string(), "127.0.0.1:4".parse().expect("addr"));
        let mut extras = alcyon_config::ast::ServerExtras::default();
        extras.maxqueue.push((0, 5));
        let slot = p.srv_set_mut().push(&s4, &extras, true, None, None, None, None);
        assert_eq!(p.srv_set().maxqueue_at(slot), 5);
        assert_eq!(p.srv_set().queue_len(slot), 0);
        let q = p.srv_set().queue_ref(slot).expect("queue_ref for pushed slot");
        q.inc();
        q.inc();
        assert_eq!(p.srv_set().queue_len(slot), 2);
        q.dec();
        assert_eq!(p.srv_set().queue_len(slot), 1);
        q.dec();
        assert_eq!(p.srv_set().queue_len(slot), 0);
    }

    #[test]
    fn pushing_1100_servers_across_segments_reads_back_every_slot() {
        let c = "defaults\n    mode http\nbackend b\n    server s0 127.0.0.1:1000\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let all = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let mut p = backend(&all).clone();
        for i in 1..=1100u32 {
            let port = u16::try_from(1000 + i).expect("port");
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
            let mut s = alcyon_config::Server::new(format!("dyn_{i}"), addr);
            s.weight = Some((i % 200) + 1);
            s.maxconn = Some(i * 2);
            s.backup = i % 7 == 0;
            let slot = p.srv_set_mut().push(&s, &alcyon_config::ast::ServerExtras::default(), true, None, None, None, None);
            assert_eq!(slot, i as usize);
        }
        let set = p.srv_set();
        assert_eq!(set.len(), 1101);
        assert_eq!(set.at(0).expect("s0").name(), "s0");
        for i in 1..=1100usize {
            let srv = set.at(i).expect("pushed server");
            assert_eq!(srv.name(), format!("dyn_{i}"));
            let port = u16::try_from(1000 + i).expect("port");
            assert_eq!(srv.addr(), Some(format!("127.0.0.1:{port}").parse().expect("addr")));
            assert_eq!(srv.weight(), Some((u32::try_from(i).expect("i") % 200) + 1));
            assert_eq!(srv.maxconn(), Some(u32::try_from(i).expect("i") * 2));
            assert_eq!(srv.backup(), i % 7 == 0);
            assert_eq!(set.find(&format!("dyn_{i}")).map(|s| s.index()), Some(i));
        }
    }

    #[test]
    fn txn_counters_of_a_clone_before_first_call_share_the_same_arc() {
        let all = proxies();
        let orig = backend(&all);
        let cloned = orig.clone();
        assert!(orig.ids.tc.get().is_none(), "before first call");
        let orig_tc = orig.txn_counters();
        let cloned_tc = cloned.txn_counters();
        assert!(std::ptr::eq(orig_tc, cloned_tc), "clones share the same ProxyCounters");
        assert!(Arc::ptr_eq(orig.ids.tc.get().expect("init"), cloned.ids.tc.get().expect("init")));
    }

    #[test]
    fn added_server_metadata_counters_rmaint_and_observe_work_across_clones() {
        use crate::statcnt::{Rows as _, Write as _};

        let c = "defaults\n    mode http\nbackend b\n    server s0 a.example.test:1000 init-addr none\n";
        let mut config = alcyon_config::parse_str(c).expect("config");
        config.backends[0].server_extras.names[0].fqdn_changed = true;
        let all = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let mut p = backend(&all).clone();
        p.srv_set_mut().set_restored(0, crate::server_state::Restored {
            health: 0,
            admin: ServerStatus::Up,
            check_disabled: false,
            check_code: None,
            age_s: 5,
        });

        let mut s1 = alcyon_config::Server::new("s1".to_string(), "127.0.0.1:1001".parse().expect("addr"));
        s1.check = true;
        s1.check_port = Some(2001);
        s1.weight = Some(5);
        s1.disabled = true;
        s1.pool = Some(Box::new(alcyon_config::ast::ServerPool {
            max_conn: 12,
            check_addr: Some("127.0.0.2:0".parse().expect("ip")),
            observe: alcyon_config::ObserveMode::Layer7,
            error_limit: 3,
            on_error: alcyon_config::OnErrorMode::FastInter,
            ..Default::default()
        }));
        let mut extras = alcyon_config::ast::ServerExtras::default();
        extras.init_health.push((0, 42));
        extras.socks4.push((0, "127.0.0.1:9050".parse().expect("socks4")));
        extras.check_via_socks4.push(0);
        extras.agent_checks.push((0, alcyon_config::ast::AgentCheckConfig::default()));
        extras.names.push(alcyon_config::ast::ServerName {
            index: 0,
            line: 1,
            fqdn: "dyn.example.test".into(),
            init_addr: alcyon_config::ast::InitAddr::default(),
            unresolved: true,
            resolvers: None,
            resolve: alcyon_config::ast::ResolveOpts::default(),
            last_addr: None,
            fqdn_changed: false,
            template: None,
            family: None,
        });

        let slot = p.srv_set_mut().push(&s1, &extras, true, Some(Duration::from_secs(2)), Some(77), None, None);
        assert_eq!(slot, 1);
        assert!(p.has_observe);
        assert_eq!(p.server_puid(slot), 77);
        assert!(p.server_forced_id(slot));
        assert_eq!(p.server_init_health(slot), 42);
        assert!(p.server_cmaint(slot));
        assert_eq!(p.server_fqdn(slot), Some("dyn.example.test"));
        assert_eq!(p.server_check_port(slot), 2001);
        assert_eq!(p.server_check_addr(slot), Some("127.0.0.2:0".parse().expect("addr")));
        assert_eq!(p.srv_set().socks4_at(slot), Some("127.0.0.1:9050".parse().expect("socks4")));
        assert!(p.srv_set().check_via_socks4_at(slot));
        assert!(p.server_agent_config(slot).is_some());
        assert_eq!(p.ids.server_pool(slot).max_conn, 12);
        assert!(p.srv_set().observe_slot(slot).is_some());
        assert!(p.srv_set().observe_slot(99).is_none());
        assert!(added_coords(usize::MAX).is_none());
        assert!(added_coords(1usize << (ADD_SEG_SHIFT + 16)).is_none());

        // rmaint on added server
        assert!(p.server_rmaint(slot));
        assert_eq!(p.server_rmaint_kept(slot), ServerStatus::Maint);
        p.set_server_rmaint(slot, Some(ServerStatus::Drain));
        assert_eq!(p.server_rmaint_kept(slot), ServerStatus::Drain);
        p.set_server_rmaint(slot, None);
        assert!(!p.server_rmaint(slot));

        // runtime mutations on added server
        let srv = p.srv_set().at(slot).expect("s1");
        srv.rename("s1_new");
        assert_eq!(p.srv_set().name_at(slot), Some("s1_new"));
        assert_eq!(p.srv_set().by_puid(77).map(|s| s.index()), Some(slot));
        srv.set_weight(10);
        assert_eq!((srv.weight(), srv.initial_weight()), (Some(10), Some(5)));
        assert!(p.srv_set().set_maxconn(slot, Some(33)));
        assert_eq!(p.srv_set().maxconn_at(slot), Some(33));
        let new_a: SocketAddr = "10.1.2.3:4444".parse().expect("addr");
        srv.set_addr(new_a);
        assert_eq!(p.srv_set().addr_at(slot), new_a);
        assert_eq!(p.srv_set().addr_get(slot), Some(new_a));
        assert_eq!(p.srv_set().addrs().collect::<Vec<_>>(), vec!["0.0.0.0:1000".parse().expect("addr"), new_a]);
        assert_eq!(p.srv_set().slot_of_addr(new_a), Some(slot));
        assert!(srv.sess_rate().is_some());

        // any_up and raw_statuses include added servers
        p.srv_set().at(0).expect("s0").store_status(ServerStatus::Maint as u8);
        assert!(!p.srv_set().any_up());
        srv.store_status(ServerStatus::Up as u8);
        assert!(p.srv_set().any_up());
        assert_eq!(p.srv_set().raw_statuses().collect::<Vec<_>>(), vec![ServerStatus::Maint as u8, ServerStatus::Up as u8]);

        // counters on added servers
        assert!(p.srv_counters_if_init(slot).is_none());
        let direct_c = p.srv_counters(slot).expect("direct added srv_counters");
        direct_c.hot.req_tot.fetch_add(1, Ordering::Relaxed);
        let (row, cold) = crate::statcnt::SharedRows.obj(&p, crate::statcnt::SRV + slot).expect("added row");
        crate::statcnt::SharedRows.w().add(&row.stot, 5);
        crate::statcnt::SharedRows.w().max(&cold.smax, 3);
        assert_eq!(crate::statcnt::snapshot(&p, crate::statcnt::SRV + slot).stot, 5);
        assert_eq!(p.srv_counters_if_init(slot).map(|c| c.smax.load(Ordering::Relaxed)), Some(3));
        crate::engine::clear_server_counters(&p, slot);
        assert_eq!(crate::statcnt::snapshot(&p, crate::statcnt::SRV + slot).stot, 0);

        crate::statcnt::SharedRows.w().add(&row.req_tot, 7);
        crate::statcnt::SharedRows.w().max(&cold.smax, 4);
        let table = crate::table::Table::new(vec![p]);
        crate::engine::clear_proxy_maxima(&table);
        assert_eq!(table[0].srv_counters_if_init(slot).map(|c| c.smax.load(Ordering::Relaxed)), Some(0));
        assert_eq!(crate::statcnt::snapshot(&table[0], crate::statcnt::SRV + slot).req_tot, 7);
        assert!(crate::engine::clear_proxy_counters(&table, Some("b")));
        assert_eq!(crate::statcnt::snapshot(&table[0], crate::statcnt::SRV + slot).req_tot, 0);

        // pushing TLS / check_tls extends sparse TLS arrays
        let tls_cfg = alcyon_config::parse_str("defaults\n    mode http\nbackend bt\n    server s_tls 127.0.0.1:1002 ssl verify none check check-ssl\n").expect("tls cfg");
        let s_tls = &tls_cfg.backends[0].servers[0];
        let tls = crate::srv_tls::ServerTls::from_server(s_tls, true, "test").expect("tls").map(Arc::new);
        let check_tls = crate::srv_tls::CheckTls::from_server(s_tls, "test").expect("check_tls").map(Arc::new);
        let mut p_tls = table[0].clone();
        let tls_slot = p_tls.srv_set_mut().push(s_tls, &alcyon_config::ast::ServerExtras::default(), true, None, None, tls, check_tls);
        assert!(p_tls.srv_set().tls_at(tls_slot).is_some());
        assert!(p_tls.srv_set().check_tls_at(tls_slot).is_some());

        // out-of-bounds added queries return None / false / 0
        assert!(!table[0].srv_set().set_addr_at(99, new_a));
        assert!(!table[0].srv_set().set_maxconn(99, Some(1)));
        assert_eq!(table[0].srv_set().maxqueue_at(99), 0);
        assert_eq!(table[0].srv_set().queue_len(99), 0);
        assert!(table[0].srv_set().addr_get(99).is_none());
        assert!(table[0].srv_set().weight_at(99).is_none());
        assert!(table[0].srv_set().maxconn_at(99).is_none());
        assert!(table[0].srv_set().name_at(99).is_none());
        assert!(table[0].srv_set().queue_ref(99).is_none());
    }

    #[test]
    fn p1_slot_reuse_listing_order_counter_reset_and_1100_cycles_bounded() {
        use crate::statcnt::{Rows as _, Write as _};

        let c = "global\n    tune.alcyon.counters per-thread\ndefaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1001 weight 5 maxqueue 4\n    server s2 127.0.0.1:1002\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let all = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let mut p = backend(&all).clone();

        // Populate counters on slot 0 (s1) before deleting it.
        let (row, _) = crate::statcnt::SharedRows.obj(&p, crate::statcnt::SRV).expect("s1 row");
        crate::statcnt::SharedRows.w().add(&row.stot, 9);
        assert_eq!(crate::statcnt::snapshot(&p, crate::statcnt::SRV).stot, 9);

        // Delete s1 (slot 0) and re-add s1_new -> reuses slot 0, listed AFTER s2, counters 0, queue_max reset.
        p.srv_set_mut().remove(0);
        assert_eq!(p.srv_set().live().map(|s| s.name()).collect::<Vec<_>>(), ["s2"]);
        let mut s1_new = alcyon_config::Server::new("s1_new".to_string(), "127.0.0.1:2001".parse().expect("addr"));
        s1_new.weight = Some(3);
        let mut s1_ex = alcyon_config::ast::ServerExtras::default();
        s1_ex.maxqueue.push((0, 8));
        let slot = p.srv_set_mut().insert_dynamic(&s1_new, &s1_ex, true, 1, None);
        assert_eq!(slot, 0, "reused freed slot 0");
        assert_eq!(p.srv_set().maxqueue_at(0), 8);

        // Exercise runtime rename on a dynamic server occupying a base slot (`base_renames`).
        p.srv_set().at(0).expect("s1_new").rename("s1_renamed");
        assert_eq!(p.srv_set().name_at(0), Some("s1_renamed"));
        assert_eq!(p.srv_set().0.srv.cells.current_rename_gen(0), 1);
        assert_eq!(p.srv_set().0.srv.cells.renamed_if_newer(0, 0), Some("s1_renamed"));
        p.srv_set().at(0).expect("s1_new").rename("s1_new");
        assert_eq!(p.srv_set().name_at(0), Some("s1_new"));
        // Re-insert into base slot without existing queue_max init.
        let mut p_nq = crate::engine::Engine::build_shared_state(
            &alcyon_config::parse_str("defaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1001\n").unwrap(),
        ).unwrap()[0].clone();
        p_nq.srv_set_mut().remove(0);
        let _ = p_nq.srv_set_mut().insert_dynamic(&s1_new, &s1_ex, true, 1, None);
        assert_eq!(p_nq.srv_set().maxqueue_at(0), 8);
        assert_eq!(p.srv_set().live().map(|s| s.name()).collect::<Vec<_>>(), ["s2", "s1_new"]);
        assert_eq!(p.srv_set().at(0).expect("s1_new").raw_status(), Some(ServerStatus::Maint as u8));
        assert_eq!(p.srv_set().at(0).expect("s1_new").weight(), Some(3));
        assert_eq!(p.initial_weight(0), 3);
        assert_eq!(crate::statcnt::snapshot(&p, crate::statcnt::SRV).stot, 0);

        // Exercise push with observe + track + ppv2_tlvs + remove + insert_dynamic slot reuse.
        let cfg_obs = "defaults\n    mode http\nbackend b\n    server base 127.0.0.1:1000 check\n    server obs 127.0.0.1:1010 check observe layer4 error-limit 1 on-error mark-down set-proxy-v2-tlv-fmt(0x20) %[src]\n    server trk 127.0.0.1:1011 track b/base\n";
        let parsed_obs = alcyon_config::parse_str(cfg_obs).expect("parse obs");
        let obs_be = &parsed_obs.backends[0];
        let obs_s = &obs_be.servers[1];
        let trk_s = &obs_be.servers[2];
        let mut obs_ex = obs_be.server_extras.clone();
        obs_ex.ppv2_tlvs.retain(|(i, _)| *i == 1);
        for (i, _) in &mut obs_ex.ppv2_tlvs {
            *i = 0;
        }
        let mut p_obs = crate::engine::Engine::build_shared_state(&alcyon_config::parse_str("defaults\n    mode http\nbackend b\n    server base 127.0.0.1:1000\n").unwrap()).unwrap()[0].clone();
        let obs_slot = p_obs.srv_set_mut().push(obs_s, &obs_ex, true, None, Some(10), None, None);
        p_obs.srv_set().at(obs_slot).expect("obs").set_weight(4);
        assert_eq!(p_obs.srv_set().weight_at(obs_slot), Some(4));
        p_obs.srv_set_mut().remove(obs_slot);
        let reused_obs = p_obs.srv_set_mut().push(obs_s, &obs_ex, true, None, Some(10), None, None);
        assert_eq!(reused_obs, 2);
        p_obs.srv_set_mut().remove(reused_obs);
        let trk_slot = p_obs.srv_set_mut().push(trk_s, &alcyon_config::ast::ServerExtras::default(), true, None, Some(11), None, None);
        assert_eq!(trk_slot, 3);
        p_obs.srv_set_mut().remove(trk_slot);
        let plain = alcyon_config::Server::new("plain".to_string(), "127.0.0.1:1012".parse().unwrap());
        assert_eq!(p_obs.srv_set_mut().insert_dynamic(&plain, &alcyon_config::ast::ServerExtras::default(), true, 10, None), obs_slot);
        // Exercise slot-reuse on `insert_impl` with both observe and track state already populated.
        p_obs.srv_set_mut().remove(obs_slot);
        let re_obs = p_obs.srv_set_mut().insert_impl(Some(obs_slot), obs_s, &obs_ex, true, None, Some(12), None, None, None, None, false);
        assert_eq!(re_obs, obs_slot);
        let re_trk = p_obs.srv_set_mut().insert_impl(Some(trk_slot), trk_s, &alcyon_config::ast::ServerExtras::default(), true, None, Some(13), None, None, None, None, false);
        assert_eq!(re_trk, trk_slot);
        p_obs.srv_set_mut().remove(re_trk);
        let re_plain = p_obs.srv_set_mut().insert_impl(Some(re_trk), &plain, &alcyon_config::ast::ServerExtras::default(), true, None, Some(14), None, None, None, None, true);
        assert_eq!(re_plain, re_trk);
        // Reusing a configured slot that had `server_track` clears its old tracking entry.
        let mut p_trk = crate::engine::Engine::build_shared_state(&parsed_obs).expect("parsed_obs")[0].clone();
        p_trk.srv_set_mut().remove(2);
        let trk_reused = p_trk.srv_set_mut().insert_dynamic(&plain, &alcyon_config::ast::ServerExtras::default(), true, 15, None);
        assert_eq!(trk_reused, 2);
        assert_eq!(p.srv_set().lowest_free_puid(), 3);

        // Exercise `lowest_free_puid` when a slot carries puid 0 (`id < next` continue branch).
        let mut p_puid0 = p.clone();
        p_puid0.ids.srv.server_puids = vec![0, 2];
        assert_eq!(p_puid0.srv_set().lowest_free_puid(), 1);

        // 1,100 add/remove cycles reuse slot 2 without growing `len()` past 3.
        for i in 0..1_100u32 {
            let dyn_s = alcyon_config::Server::new(format!("d{i}"), "127.0.0.1:3000".parse().expect("addr"));
            let puid = p.srv_set().lowest_free_puid();
            let s = p.srv_set_mut().insert_dynamic(&dyn_s, &alcyon_config::ast::ServerExtras::default(), true, puid, None);
            assert_eq!(s, 2, "always reuses slot 2 on cycle {i}");
            assert_eq!(p.srv_set().len(), 3);
            p.srv_set_mut().remove(s);
        }
        assert_eq!(p.srv_set().len(), 3);
        assert_eq!(p.srv_set().live().map(|s| s.name()).collect::<Vec<_>>(), ["s2", "s1_new"]);
    }

    #[test]
    fn added_server_per_thread_counters_clear_maxima_and_leastconn_empty() {
        use crate::statcnt::{Rows as _, Write as _};

        // `leastconn` on an empty backend returns `None` cleanly.
        let empty_cfg = alcyon_config::parse_str("defaults\n    mode http\nbackend empty\n    balance leastconn\n").expect("cfg");
        let empty_px = crate::engine::Engine::build_shared_state(&empty_cfg).expect("px");
        assert_eq!(crate::lb::leastconn(&empty_px[0]), None);

        // `per-thread` mode added server row: write, snapshot, clear maxima, clear server, clear all.
        let c = "global\n    tune.alcyon.counters per-thread\ndefaults\n    mode http\nbackend b\n    server s1 127.0.0.1:1001\n";
        let config = alcyon_config::parse_str(c).expect("cfg");
        let shared = crate::engine::Engine::build_shared_state(&config).expect("shared");
        let table_arc = shared[0].ids.rows.as_ref().expect("CounterTable").clone();
        table_arc.start_worker(0).expect("worker 0 slab");

        let mut p = shared[0].clone();
        let s2 = alcyon_config::Server::new("s2".to_string(), "127.0.0.1:1002".parse().expect("addr"));
        let slot = p.srv_set_mut().insert_dynamic(&s2, &alcyon_config::ast::ServerExtras::default(), true, 2, None);
        assert_eq!(slot, 1);

        let own = crate::statcnt::own_rows(&p).expect("own_rows");
        let (row, _cold) = own.obj(&p, crate::statcnt::SRV + slot).expect("added per-thread row");
        own.w().add(&row.stot, 4);
        own.w().max(&row.sess_rate.peak, 9);
        let snap = crate::statcnt::snapshot(&p, crate::statcnt::SRV + slot);
        assert_eq!((snap.stot, snap.rate_max), (4, 9));

        // Clear maxima only -> triggers `had >> 32 == want >> 32` branch on next `own_rows` write.
        let tbl = crate::table::Table::new(vec![p.clone()]);
        crate::engine::clear_proxy_maxima(&tbl);
        assert_eq!(crate::statcnt::snapshot(&tbl[0], crate::statcnt::SRV + slot).rate_max, 0);
        assert_eq!(crate::statcnt::snapshot(&tbl[0], crate::statcnt::SRV + slot).stot, 4);
        let row2 = own.row(&tbl[0], crate::statcnt::SRV + slot).expect("row after maxima clear");
        own.w().add(&row2.stot, 1);
        assert_eq!(crate::statcnt::snapshot(&tbl[0], crate::statcnt::SRV + slot).stot, 5);

        // Clear single server counters -> triggers full `pt.row.clear()` branch on next write.
        crate::engine::clear_server_counters(&tbl[0], slot);
        assert_eq!(crate::statcnt::snapshot(&tbl[0], crate::statcnt::SRV + slot).stot, 0);
        let row3 = own.row(&tbl[0], crate::statcnt::SRV + slot).expect("row after server clear");
        own.w().add(&row3.stot, 2);
        assert_eq!(crate::statcnt::snapshot(&tbl[0], crate::statcnt::SRV + slot).stot, 2);
    }

    #[test]
    fn a_pushed_server_keeps_its_port_offset_and_the_pre_existing_sparse_arrays_stay_aligned() {
        let c = "defaults\n    mode http\nbackend b\n    server s0 127.0.0.1:1000\n    server s1 127.0.0.1:+5\n";
        let config = alcyon_config::parse_str(c).expect("config");
        let all = crate::engine::Engine::build_shared_state(&config).expect("proxies");
        let mut p = backend(&all).clone();
        assert_eq!(p.srv_set().port_ofst_at(1), 5, "the configured offset is read by slot");
        let s = alcyon_config::Server::new("d".to_string(), "127.0.0.1:0".parse().expect("addr"));
        let mut extras = alcyon_config::ast::ServerExtras::default();
        extras.port_ofst.push((0, -3));
        let slot = p.srv_set_mut().push(&s, &extras, true, None, None, None, None);
        assert_eq!(p.srv_set().port_ofst_at(slot), -3);
        // `set_init_health` extends the sparse array to the clone's own length, pushed slot included.
        p.srv_set_mut().set_init_health(slot, 9);
        assert_eq!((p.server_init_health(0), p.server_init_health(slot)), (0, 9));
        assert_eq!(p.srv_set().port_ofst_at(1), 5, "the configured slot keeps its offset");
        assert_eq!(p.srv_set().port_ofst_at(0), 0);
    }
}

#[cfg(test)]
mod dyn_cookie_tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};

    #[test]
    fn disabled_or_keyless_or_own_cookie_give_no_value() {
        let addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)), 18661);
        assert_eq!(dyn_cookie_value(Some("secret"), false, addr, false), None);
        assert_eq!(dyn_cookie_value(None, true, addr, false), None);
        assert_eq!(dyn_cookie_value(Some("secret"), true, addr, true), None);
    }

    #[test]
    fn slowstart_ramps_the_effective_weight_over_the_warm_up() {
        // `server_recalc_eweight` with wdiv 16: w = (16*elapsed + ss) / ss,
        // effective weight = ceil(uweight * w / 16).
        assert_eq!(ramp_weight(100, 0, 10_000, 10_000), 100, "no slowstart");
        assert_eq!(ramp_weight(100, 10, 0, 10_000), 100, "never came back");
        assert_eq!(ramp_weight(100, 10, 10_000, 10_000), 7, "first second: w = 1 -> ceil(100/16)");
        assert_eq!(ramp_weight(100, 10, 10_000, 15_000), 57, "5 s in: w = (80+10)/10 = 9 -> ceil(900/16)");
        assert_eq!(ramp_weight(100, 10, 10_000, 19_999), 94, "9 s in: w = (144+10)/10 = 15 -> ceil(1500/16)");
        assert_eq!(ramp_weight(100, 10, 10_000, 20_000), 100, "warm-up over");
        assert_eq!(ramp_throttle(100, 10, 10_000, 10_000), 6, "first second: (100*100+15)/(16*100)");
        assert_eq!(ramp_throttle(100, 10, 10_000, 15_000), 56, "5 s in: (100*900+15)/(16*100)");
        assert_eq!(ramp_throttle(100, 10, 10_000, 20_000), 100, "warm-up over");
        assert_eq!(ramp_throttle(0, 10, 10_000, 10_000), 100, "weight 0 is always 100");
        assert_eq!(slowstart_ratio(10, 10_000, 10_000), Some(0));
        assert_eq!(slowstart_ratio(10, 10_000, 15_000), Some(50));
        assert_eq!(slowstart_ratio(10, 10_000, 20_000), None, "warm-up over");
    }

    #[test]
    fn v4_and_v6_values_are_16_hex_digits() {
        let v4 = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)), 18661);
        let v4_value = dyn_cookie_value(Some("secret"), true, v4, false).expect("a value");
        assert_eq!(v4_value.len(), 16);
        assert!(v4_value.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let v6 = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::new(0x7f00, 0, 0, 0, 0, 0, 0, 1)), 18661);
        let v6_value = dyn_cookie_value(Some("secret"), true, v6, false).expect("a value");
        assert_eq!(v6_value.len(), 16);
        assert_ne!(v4_value, v6_value);
    }
}
