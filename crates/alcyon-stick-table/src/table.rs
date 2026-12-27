// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Sharded Stick Table storage engine backed by per-shard `ebtree` key/expiry indexes,
//! pre-allocated generational slab slots, and lock-free atomic counters/expiry.

use crate::entry::{EncodeKey, KeyBytes, StickEntryData, StickKey};
use crate::rate::SlidingRate;
use crate::server_key::{KeyCell, ServerKeyType};
use ebtree::{Eb32Tree, EbMbTree};
use std::collections::VecDeque;
#[cfg(loom)]
use crate::sync_types::Poison as _;
use crate::sync_types::{now, AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Mutex, RwLock, RwLockWriteGuard};
use std::sync::atomic::Ordering;
use std::sync::{OnceLock, PoisonError};
use std::time::{Duration, Instant};

mod sync;
pub use sync::{Change, LearnError, SharedEntry};

const SHARDS: usize = if cfg!(loom) { 2 } else { 32 };
/// Slots are allocated by chunks of 256, when the first entry of a chunk is created.
const CHUNK_SHIFT: usize = if cfg!(loom) { 1 } else { 8 };
const CHUNK_SIZE: usize = 1 << CHUNK_SHIFT;
/// From this many slots on a shard takes them by the chunk: what the shards then hold unused is a
/// small part of the table.
const CLAIM_FROM: u32 = 1 << 16;
const NO_NODE: u32 = u32::MAX;
const REF_MASK: u64 = 0xFFFF_FFFF;
const RETIRED_BIT: u64 = 1u64 << 32;
const LIVE_BIT: u64 = 1u64 << 33;
const GEN_SHIFT: u32 = 34;
const GEN_MASK: u32 = (1u32 << 30) - 1;
const NO_SERVER_ID: u64 = u64::MAX;
const TOUCH_COALESCE_NS: u64 = 100_000;

/// Generation-checked slot handle for O(1) fast-path operations within a rule pass or session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryHandle {
    slot: u32,
    gen: u32,
}

/// Errors returned by stick table operations.
#[derive(Debug, thiserror::Error)]
pub enum StickTableError {
    #[error("Stick table lock poisoned: {0}")]
    LockPoisoned(String),
    #[error("Stick table capacity exceeded: max_size={0}")]
    CapacityExceeded(usize),
}

/// Key type specification for stick table configuration
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Ip,
    Ipv6,
    Integer,
    String,
    Binary,
}

/// Tracked metrics configuration flags.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrackFlags {
    pub conn_cnt: bool,
    pub conn_cur: bool,
    pub sess_cnt: bool,
    pub http_req_cnt: bool,
    pub http_err_cnt: bool,
    pub bytes_in_cnt: bool,
    pub bytes_out_cnt: bool,
    pub gpc0: bool,
    pub gpc1: bool,
    pub gpt0: bool,
    pub http_fail_cnt: bool,
    pub glitch_cnt: bool,
    pub server_id: bool,
}

/// The rate periods and array sizes of the data types the flags do not cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StickExtra {
    pub sess_rate_ms: Option<u64>,
    pub bytes_in_rate_ms: Option<u64>,
    pub bytes_out_rate_ms: Option<u64>,
    pub http_fail_rate_ms: Option<u64>,
    pub glitch_rate_ms: Option<u64>,
    pub gpc0_rate_ms: Option<u64>,
    pub gpc1_rate_ms: Option<u64>,
    /// `gpc(<n>)`: the number of general purpose counters.
    pub gpc_n: usize,
    /// `gpc_rate(<n>,<period>)`: the number of counters with a rate, and its period.
    pub gpc_rate_n: usize,
    pub gpc_rate_ms: u64,
    /// `gpt(<n>)`: the number of general purpose tags.
    pub gpt_n: usize,
    /// What the `server_key` of an entry is; `None` where the table does not store one.
    pub server_key: Option<ServerKeyType>,
}

/// A general purpose counter: the legacy `gpc0` and `gpc1`, or an element of the array of
/// `gpc(<n>)`; and, for the tags, `Zero` is `gpt0` and `Idx` an element of `gpt(<n>)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gpc {
    Zero,
    One,
    Idx(usize),
}

/// What a rule, a fetch or a converter does to a general purpose counter or tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpcOp {
    /// `inc_gpc`: one more, and a tick of its rate; gives the new value.
    Inc,
    /// `sc-add-gpc`: `n` more, and `n` ticks of its rate; gives the new value.
    Add(u64),
    /// `clr_gpc`: back to zero; gives the previous value.
    Clr,
    /// `sc-set-gpt`: the tag set; gives the value.
    SetTag(u32),
}

/// Stick Table configuration options
#[derive(Debug, Clone)]
pub struct StickTableConfig {
    pub name: String,
    pub key_type: KeyType,
    pub max_size: usize,
    pub expire: Duration,
    pub flags: TrackFlags,
    pub track_conn_rate_ms: Option<u64>,
    pub track_http_req_rate_ms: Option<u64>,
    pub track_http_err_rate_ms: Option<u64>,
    pub extra: StickExtra,
}

impl StickTableConfig {
    /// Whether an entry last updated at `last_updated` has expired at `now`. An `expire` of
    /// zero means the entries never expire (`HAProxy` shows `exp=0` and keeps them).
    #[must_use]
    pub fn is_expired(&self, now: Instant, last_updated: Instant) -> bool {
        !self.expire.is_zero() && now.duration_since(last_updated) >= self.expire
    }

    #[must_use]
    fn needs_fine_state(&self) -> bool {
        let x = &self.extra;
        self.track_conn_rate_ms.is_some()
            || self.track_http_req_rate_ms.is_some()
            || self.track_http_err_rate_ms.is_some()
            || x.sess_rate_ms.is_some()
            || x.bytes_in_rate_ms.is_some()
            || x.bytes_out_rate_ms.is_some()
            || x.http_fail_rate_ms.is_some()
            || x.glitch_rate_ms.is_some()
            || x.gpc0_rate_ms.is_some()
            || x.gpc1_rate_ms.is_some()
            || x.gpc_n > 0
            || x.gpc_rate_n > 0
            || x.gpt_n > 0
    }

    #[must_use]
    fn has_req_or_byte_rates(&self) -> bool {
        self.track_http_req_rate_ms.is_some()
            || self.extra.bytes_in_rate_ms.is_some()
            || self.extra.bytes_out_rate_ms.is_some()
    }

    #[must_use]
    fn has_track_rates(&self) -> bool {
        self.track_conn_rate_ms.is_some() || self.extra.sess_rate_ms.is_some()
    }
}

impl Default for StickTableConfig {
    fn default() -> Self {
        Self {
            name: "default_table".to_string(),
            key_type: KeyType::Ip,
            max_size: 100_000,
            // No `expire` means the entries never expire (`HAProxy` shows `exp=0` and keeps
            // them); keep it consistent with the config parser's default.
            expire: Duration::ZERO,
            flags: TrackFlags {
                conn_cnt: true,
                conn_cur: true,
                sess_cnt: true,
                http_req_cnt: true,
                http_err_cnt: true,
                bytes_in_cnt: true,
                bytes_out_cnt: true,
                gpc0: true,
                gpc1: true,
                gpt0: true,
                http_fail_cnt: true,
                glitch_cnt: true,
                server_id: true,
            },
            track_conn_rate_ms: Some(10_000),
            track_http_req_rate_ms: Some(10_000),
            track_http_err_rate_ms: Some(10_000),
            extra: StickExtra::default(),
        }
    }
}

#[inline]
fn shard_for(enc: &[u8]) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in enc {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    #[allow(clippy::cast_possible_truncation)]
    {
        (h as usize) & (SHARDS - 1)
    }
}

#[inline]
fn state_gen(s: u64) -> u32 {
    #[allow(clippy::cast_possible_truncation)]
    {
        ((s >> GEN_SHIFT) as u32) & GEN_MASK
    }
}

#[inline]
fn next_gen(g: u32) -> u32 {
    let ng = g.wrapping_add(1) & GEN_MASK;
    if ng == 0 { 1 } else { ng }
}

#[inline]
fn ns_to_ms_u32(ns: u64) -> u32 {
    #[allow(clippy::cast_possible_truncation)]
    {
        ((ns / 1_000_000) & u64::from(u32::MAX)) as u32
    }
}

#[cold]
#[allow(clippy::needless_pass_by_value)]
fn map_lock_err<T>(e: PoisonError<T>) -> StickTableError {
    StickTableError::LockPoisoned(e.to_string())
}

#[inline]
fn atomic_sat_dec_u32(atom: &AtomicU32) {
    let _ = atom.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        (cur > 0).then_some(cur - 1)
    });
}

#[inline]
fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

#[derive(Debug, Clone)]
struct EntryFine {
    conn_rate: Option<SlidingRate>,
    sess_rate: Option<SlidingRate>,
    http_req_rate: Option<SlidingRate>,
    http_err_rate: Option<SlidingRate>,
    bytes_in_rate: Option<SlidingRate>,
    bytes_out_rate: Option<SlidingRate>,
    http_fail_rate: Option<SlidingRate>,
    glitch_rate: Option<SlidingRate>,
    gpc0_rate: Option<SlidingRate>,
    gpc1_rate: Option<SlidingRate>,
    gpc: Vec<u64>,
    gpc_rate: Vec<SlidingRate>,
    gpt: Vec<u32>,
}

impl EntryFine {
    fn new_for(cfg: &StickTableConfig, now: Instant) -> Self {
        let rate = |ms: Option<u64>| ms.map(|p| SlidingRate::new_at(p, now));
        let x = &cfg.extra;
        Self {
            conn_rate: rate(cfg.track_conn_rate_ms),
            sess_rate: rate(x.sess_rate_ms),
            http_req_rate: rate(cfg.track_http_req_rate_ms),
            http_err_rate: rate(cfg.track_http_err_rate_ms),
            bytes_in_rate: rate(x.bytes_in_rate_ms),
            bytes_out_rate: rate(x.bytes_out_rate_ms),
            http_fail_rate: rate(x.http_fail_rate_ms),
            glitch_rate: rate(x.glitch_rate_ms),
            gpc0_rate: rate(x.gpc0_rate_ms),
            gpc1_rate: rate(x.gpc1_rate_ms),
            gpc: vec![0; x.gpc_n],
            gpc_rate: (0..x.gpc_rate_n)
                .map(|_| SlidingRate::new_at(x.gpc_rate_ms, now))
                .collect(),
            gpt: vec![0; x.gpt_n],
        }
    }

    fn tick_tracker(&mut self, session: bool, now: Instant) {
        if let Some(r) = self.conn_rate.as_mut() { r.tick_at(1, now); }
        if session {
            if let Some(r) = self.sess_rate.as_mut() { r.tick_at(1, now); }
        }
    }

    fn tick_request(&mut self, bytes_in: u64, bytes_out: u64, now: Instant) {
        if let Some(r) = self.http_req_rate.as_mut() { r.tick_at(1, now); }
        self.tick_bytes(bytes_in, bytes_out, now);
    }

    fn tick_bytes(&mut self, bytes_in: u64, bytes_out: u64, now: Instant) {
        if let Some(r) = self.bytes_in_rate.as_mut() { r.tick_at(bytes_in, now); }
        if let Some(r) = self.bytes_out_rate.as_mut() { r.tick_at(bytes_out, now); }
    }

    fn reset_in_place(&mut self, now: Instant) {
        let reset_opt = |opt: &mut Option<SlidingRate>| {
            if let Some(r) = opt {
                r.reset_at(now);
            }
        };
        reset_opt(&mut self.conn_rate);
        reset_opt(&mut self.sess_rate);
        reset_opt(&mut self.http_req_rate);
        reset_opt(&mut self.http_err_rate);
        reset_opt(&mut self.bytes_in_rate);
        reset_opt(&mut self.bytes_out_rate);
        reset_opt(&mut self.http_fail_rate);
        reset_opt(&mut self.glitch_rate);
        reset_opt(&mut self.gpc0_rate);
        reset_opt(&mut self.gpc1_rate);
        self.gpc.fill(0);
        for r in &mut self.gpc_rate {
            r.reset_at(now);
        }
        self.gpt.fill(0);
    }
}

#[repr(C, align(64))]
#[derive(Debug)]
struct StickSlot {
    state: AtomicU64,
    shard_idx: AtomicU8,
    exp_node: AtomicU32,
    key_node: AtomicU32,
    last_touch_ns: AtomicU64,
    server_id: AtomicU64,
    server_key: KeyCell,
    conn_cnt: AtomicU64,
    conn_cur: AtomicU32,
    sess_cnt: AtomicU64,
    http_req_cnt: AtomicU64,
    http_err_cnt: AtomicU64,
    bytes_in_cnt: AtomicU64,
    bytes_out_cnt: AtomicU64,
    http_fail_cnt: AtomicU64,
    glitch_cnt: AtomicU64,
    gpc0: AtomicU64,
    gpc1: AtomicU64,
    gpt0: AtomicU32,
    trackers: AtomicU32,
    sync: sync::SlotSync,
    /// Apart from the slot: in it, it would be three quarters of what an entry of a table without
    /// rates or arrays takes, and pages nobody reads.
    fine: Mutex<Option<Box<EntryFine>>>,
}

impl StickSlot {
    fn new_free(cfg: &StickTableConfig, needs_fine: bool, now: Instant) -> Self {
        let fine = needs_fine.then(|| Box::new(EntryFine::new_for(cfg, now)));
        Self {
            state: AtomicU64::new((1u64 << GEN_SHIFT) | RETIRED_BIT),
            shard_idx: AtomicU8::new(0),
            exp_node: AtomicU32::new(NO_NODE),
            key_node: AtomicU32::new(NO_NODE),
            last_touch_ns: AtomicU64::new(0),
            server_id: AtomicU64::new(NO_SERVER_ID),
            server_key: KeyCell::default(),
            conn_cnt: AtomicU64::new(0),
            conn_cur: AtomicU32::new(0),
            sess_cnt: AtomicU64::new(0),
            http_req_cnt: AtomicU64::new(0),
            http_err_cnt: AtomicU64::new(0),
            bytes_in_cnt: AtomicU64::new(0),
            bytes_out_cnt: AtomicU64::new(0),
            http_fail_cnt: AtomicU64::new(0),
            glitch_cnt: AtomicU64::new(0),
            gpc0: AtomicU64::new(0),
            gpc1: AtomicU64::new(0),
            gpt0: AtomicU32::new(0),
            trackers: AtomicU32::new(0),
            sync: sync::SlotSync::new(),
            fine: Mutex::new(fine),
        }
    }

    #[inline]
    fn count_tracker(&self, session: bool) {
        self.conn_cnt.fetch_add(1, Ordering::Relaxed);
        self.conn_cur.fetch_add(1, Ordering::Relaxed);
        if session {
            self.sess_cnt.fetch_add(1, Ordering::Relaxed);
        }
        self.trackers.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn count_request(&self, bytes_in: u64, bytes_out: u64) {
        self.http_req_cnt.fetch_add(1, Ordering::Relaxed);
        self.count_bytes(bytes_in, bytes_out);
    }

    #[inline]
    fn count_bytes(&self, bytes_in: u64, bytes_out: u64) {
        if bytes_in > 0 {
            self.bytes_in_cnt.fetch_add(bytes_in, Ordering::Relaxed);
        }
        if bytes_out > 0 {
            self.bytes_out_cnt.fetch_add(bytes_out, Ordering::Relaxed);
        }
    }

    #[inline]
    fn touch_ns(&self, now_ns: u64) {
        let prev = self.last_touch_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(prev) >= TOUCH_COALESCE_NS {
            self.last_touch_ns.store(now_ns, Ordering::Release);
        }
    }

    fn reset_for_reuse(&self, shard_idx: u8, now_ns: u64, now: Instant) {
        self.shard_idx.store(shard_idx, Ordering::Relaxed);
        self.exp_node.store(NO_NODE, Ordering::Relaxed);
        self.key_node.store(NO_NODE, Ordering::Relaxed);
        self.last_touch_ns.store(now_ns, Ordering::Relaxed);
        self.server_id.store(NO_SERVER_ID, Ordering::Relaxed);
        self.conn_cnt.store(0, Ordering::Relaxed);
        self.conn_cur.store(0, Ordering::Relaxed);
        self.sess_cnt.store(0, Ordering::Relaxed);
        self.http_req_cnt.store(0, Ordering::Relaxed);
        self.http_err_cnt.store(0, Ordering::Relaxed);
        self.bytes_in_cnt.store(0, Ordering::Relaxed);
        self.bytes_out_cnt.store(0, Ordering::Relaxed);
        self.http_fail_cnt.store(0, Ordering::Relaxed);
        self.glitch_cnt.store(0, Ordering::Relaxed);
        self.gpc0.store(0, Ordering::Relaxed);
        self.gpc1.store(0, Ordering::Relaxed);
        self.gpt0.store(0, Ordering::Relaxed);
        self.trackers.store(0, Ordering::Relaxed);
        self.sync.reset();
        let mut fine = self.fine.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = fine.as_mut() {
            f.reset_in_place(now);
        }
    }

    fn snapshot_data(&self, epoch: Instant, needs_fine: bool) -> Result<StickEntryData, StickTableError> {
        let srv_raw = self.server_id.load(Ordering::Relaxed);
        let server_id = if srv_raw == NO_SERVER_ID {
            None
        } else {
            u32::try_from(srv_raw).ok()
        };
        let last_updated = epoch + Duration::from_nanos(self.last_touch_ns.load(Ordering::Acquire));
        let mut data = StickEntryData {
            server_id,
            server_key: self.server_key.load(),
            conn_cnt: self.conn_cnt.load(Ordering::Relaxed),
            conn_cur: self.conn_cur.load(Ordering::Relaxed),
            conn_rate: None,
            sess_cnt: self.sess_cnt.load(Ordering::Relaxed),
            sess_rate: None,
            http_req_cnt: self.http_req_cnt.load(Ordering::Relaxed),
            http_req_rate: None,
            http_err_cnt: self.http_err_cnt.load(Ordering::Relaxed),
            http_err_rate: None,
            bytes_in_cnt: self.bytes_in_cnt.load(Ordering::Relaxed),
            bytes_in_rate: None,
            bytes_out_cnt: self.bytes_out_cnt.load(Ordering::Relaxed),
            bytes_out_rate: None,
            http_fail_cnt: self.http_fail_cnt.load(Ordering::Relaxed),
            http_fail_rate: None,
            glitch_cnt: self.glitch_cnt.load(Ordering::Relaxed),
            glitch_rate: None,
            gpc0: self.gpc0.load(Ordering::Relaxed),
            gpc0_rate: None,
            gpc1: self.gpc1.load(Ordering::Relaxed),
            gpc1_rate: None,
            gpt0: self.gpt0.load(Ordering::Relaxed),
            gpc: Vec::new(),
            gpc_rate: Vec::new(),
            gpt: Vec::new(),
            trackers: self.trackers.load(Ordering::Relaxed),
            last_updated,
        };
        if needs_fine {
            let guard = self.fine.lock().map_err(map_lock_err)?;
            if let Some(f) = guard.as_ref() {
                data.conn_rate.clone_from(&f.conn_rate);
                data.sess_rate.clone_from(&f.sess_rate);
                data.http_req_rate.clone_from(&f.http_req_rate);
                data.http_err_rate.clone_from(&f.http_err_rate);
                data.bytes_in_rate.clone_from(&f.bytes_in_rate);
                data.bytes_out_rate.clone_from(&f.bytes_out_rate);
                data.http_fail_rate.clone_from(&f.http_fail_rate);
                data.glitch_rate.clone_from(&f.glitch_rate);
                data.gpc0_rate.clone_from(&f.gpc0_rate);
                data.gpc1_rate.clone_from(&f.gpc1_rate);
                data.gpc.clone_from(&f.gpc);
                data.gpc_rate.clone_from(&f.gpc_rate);
                data.gpt.clone_from(&f.gpt);
            }
        }
        Ok(data)
    }
}

// Three cache lines: a table of millions of entries is mostly this.
#[cfg(not(loom))]
const _: () = assert!(std::mem::size_of::<StickSlot>() <= 192);

#[repr(C, align(64))]
#[derive(Debug)]
struct FreeBag {
    slots: Mutex<VecDeque<u32>>,
    /// How many `slots` holds, changed under its lock.
    free: AtomicUsize,
    /// How many entries were made less how many ended, as counted here: only the sum over all
    /// bags means something. One counter for the table was most of the work of threads that
    /// insert at the same time.
    live: AtomicUsize,
}

#[derive(Debug)]
struct SlotSlab {
    cap: usize,
    chunks: Box<[OnceLock<Box<[StickSlot]>>]>,
    free_bags: Box<[FreeBag]>,
    next_uninit: AtomicU32,
    needs_fine: bool,
}

impl SlotSlab {
    fn new(config: &StickTableConfig) -> Self {
        let cap = config.max_size.min(NO_NODE as usize);
        let num_chunks = cap.div_ceil(CHUNK_SIZE);
        let mut chunks = Vec::with_capacity(num_chunks);
        for _ in 0..num_chunks {
            chunks.push(OnceLock::new());
        }
        let needs_fine = config.needs_fine_state();
        let mut bags = Vec::with_capacity(SHARDS);
        for _ in 0..SHARDS {
            bags.push(FreeBag {
                slots: Mutex::new(VecDeque::new()),
                free: AtomicUsize::new(0),
                live: AtomicUsize::new(0),
            });
        }
        Self {
            cap,
            chunks: chunks.into_boxed_slice(),
            free_bags: bags.into_boxed_slice(),
            next_uninit: AtomicU32::new(0),
            needs_fine,
        }
    }

    #[inline]
    fn slot(&self, idx: u32, cfg: &StickTableConfig) -> &StickSlot {
        let c = (idx as usize) >> CHUNK_SHIFT;
        let off = (idx as usize) & (CHUNK_SIZE - 1);
        let chunk = self.chunks[c].get_or_init(|| Self::init_chunk(c, self.cap, cfg, self.needs_fine));
        &chunk[off]
    }

    #[inline]
    fn slot_if_inited(&self, idx: u32) -> Option<&StickSlot> {
        let c = (idx as usize) >> CHUNK_SHIFT;
        let off = (idx as usize) & (CHUNK_SIZE - 1);
        let chunk = self.chunks.get(c)?.get()?;
        chunk.get(off)
    }

    #[cold]
    fn init_chunk(c: usize, cap: usize, cfg: &StickTableConfig, needs_fine: bool) -> Box<[StickSlot]> {
        let start = c * CHUNK_SIZE;
        let len = CHUNK_SIZE.min(cap - start);
        let now = now();
        let mut slots = Vec::with_capacity(len);
        for _ in 0..len {
            slots.push(StickSlot::new_free(cfg, needs_fine, now));
        }
        slots.into_boxed_slice()
    }

    #[inline]
    fn high_water(&self) -> usize {
        self.next_uninit.load(Ordering::Acquire) as usize
    }

    #[inline]
    fn live_count(&self) -> usize {
        let sum = self.free_bags.iter().fold(0, |n: usize, b| n.wrapping_add(b.live.load(Ordering::Relaxed)));
        // Read while others count, it may have seen an end and not the beginning.
        usize::try_from(sum.cast_signed()).unwrap_or(0)
    }

    #[inline]
    fn count_live(&self, slot: &StickSlot, by: isize) {
        let shard = usize::from(slot.shard_idx.load(Ordering::Relaxed));
        self.free_bags[shard & (SHARDS - 1)].live.fetch_add(by.cast_unsigned(), Ordering::Relaxed);
    }

    #[inline]
    fn push_free(&self, idx: u32, hint: usize) {
        let bag = &self.free_bags[hint & (SHARDS - 1)];
        let mut guard = bag.slots.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push_back(idx);
        bag.free.store(guard.len(), Ordering::Release);
    }

    #[inline]
    fn pop_bag(&self, bag: usize) -> Option<u32> {
        let bag = &self.free_bags[bag];
        if bag.free.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut guard = bag.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.pop_front()?;
        bag.free.store(guard.len(), Ordering::Release);
        Some(idx)
    }

    /// Takes a chunk no slot was taken of for one shard, in a table that is large already. Threads
    /// that fill different shards then build and write different memory; taking slot after slot
    /// they all came to the next chunk at once, and waited for the one that built it.
    fn claim_chunk(&self, bag: usize) -> Option<u32> {
        const CHUNK: u32 = 1 << CHUNK_SHIFT;
        // What is free elsewhere is used first when it is more than the shards keep by the way.
        if self.free_bags.iter().map(|b| b.free.load(Ordering::Relaxed)).sum::<usize>() > SHARDS * CHUNK_SIZE {
            return None;
        }
        let cap = u32::try_from(self.cap).unwrap_or(u32::MAX);
        let end = |first: u32| first.checked_next_multiple_of(CHUNK)?.checked_add(CHUNK);
        let claim = |first| end(first).filter(|&end| first >= CLAIM_FROM && end <= cap);
        let first = self.next_uninit.try_update(Ordering::AcqRel, Ordering::Relaxed, claim).ok()?;
        let end = end(first)?;
        let start = end - CHUNK;
        let bag = &self.free_bags[bag];
        let mut guard = bag.slots.lock().unwrap_or_else(PoisonError::into_inner);
        // Those before the chunk come along: nothing else would find them.
        guard.extend((first..end).filter(|&i| i != start));
        bag.free.store(guard.len(), Ordering::Release);
        Some(start)
    }

    fn pop_free(&self, hint: usize) -> Option<u32> {
        let own = hint & (SHARDS - 1);
        let others = || (1..SHARDS).find_map(|off| self.pop_bag((own + off) & (SHARDS - 1)));
        if let Some(idx) = self.pop_bag(own).or_else(|| self.claim_chunk(own)).or_else(others) {
            return Some(idx);
        }
        let cap_u32 = u32::try_from(self.cap).unwrap_or(u32::MAX);
        self.next_uninit
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                (cur < cap_u32).then_some(cur + 1)
            })
            .ok()
    }

    fn alloc_pinned<'a>(
        &'a self,
        shard_idx: usize,
        now_ns: u64,
        now: Instant,
        cfg: &'a StickTableConfig,
    ) -> Option<(u32, EntryPin<'a>)> {
        let idx = self.pop_free(shard_idx)?;
        let slot = self.slot(idx, cfg);
        let old_state = slot.state.load(Ordering::Acquire);
        let new_gen = next_gen(state_gen(old_state));
        #[allow(clippy::cast_possible_truncation)]
        slot.reset_for_reuse(shard_idx as u8, now_ns, now);
        let new_state = (u64::from(new_gen) << GEN_SHIFT) | LIVE_BIT | 1;
        slot.state.store(new_state, Ordering::Release);
        self.count_live(slot, 1);
        Some((
            idx,
            EntryPin {
                changed: None,
                slab: self,
                slot,
                idx,
                gen: new_gen,
            },
        ))
    }

    fn cancel_alloc(&self, pin: &EntryPin<'_>) {
        pin.slot.state.fetch_and(!LIVE_BIT, Ordering::AcqRel);
        self.count_live(pin.slot, -1);
    }

    #[inline]
    fn pin_slot_cas<'a>(
        &'a self,
        idx: u32,
        slot: &'a StickSlot,
        expected_gen: Option<u32>,
    ) -> Option<EntryPin<'a>> {
        let mut pinned_gen = 0u32;
        let ok = slot
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if (cur & LIVE_BIT) == 0 || (cur & REF_MASK) == REF_MASK {
                    return None;
                }
                let gen = state_gen(cur);
                if expected_gen.is_some_and(|want| want != gen) {
                    return None;
                }
                pinned_gen = gen;
                Some(cur + 1)
            })
            .is_ok();
        // Made only when it pins: dropping one gives a reference back.
        ok.then(|| EntryPin {
            changed: None,
            slab: self,
            slot,
            idx,
            gen: pinned_gen,
        })
    }

    #[inline]
    fn pin_under_lock<'a>(&'a self, idx: u32, cfg: &'a StickTableConfig) -> Option<EntryPin<'a>> {
        let slot = self.slot(idx, cfg);
        self.pin_slot_cas(idx, slot, None)
    }

    #[inline]
    fn try_pin_live(&self, idx: u32) -> Option<EntryPin<'_>> {
        let slot = self.slot_if_inited(idx)?;
        self.pin_slot_cas(idx, slot, None)
    }

    #[inline]
    fn try_pin_handle(&self, h: EntryHandle) -> Option<EntryPin<'_>> {
        let slot = self.slot_if_inited(h.slot)?;
        self.pin_slot_cas(h.slot, slot, Some(h.gen))
    }

    #[inline]
    fn mark_unlinked(&self, idx: u32, gen: u32, cfg: &StickTableConfig) -> bool {
        let slot = self.slot(idx, cfg);
        let ok = slot
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                ((cur & LIVE_BIT) != 0 && state_gen(cur) == gen).then_some(cur & !LIVE_BIT)
            })
            .is_ok();
        if ok {
            self.count_live(slot, -1);
        }
        ok
    }

    /// Unlinks the slot unless it is pinned or tracked. The caller holds the shard's write lock.
    #[inline]
    fn try_mark_unlinked_if_unused(&self, idx: u32, gen: u32, cfg: &StickTableConfig) -> bool {
        let slot = self.slot(idx, cfg);
        let live = (u64::from(gen) << GEN_SHIFT) | LIVE_BIT;
        if slot.trackers.load(Ordering::Acquire) > 0 {
            return false;
        }
        #[cfg(test)]
        tests::before_unlink();
        if slot.state.compare_exchange(live, live & !LIVE_BIT, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        // Nobody can pin the slot from here on. A session that pinned it, started tracking it and
        // unpinned it since the check above is seen now: the slot is given back its life.
        if slot.trackers.load(Ordering::Acquire) > 0 {
            slot.state.store(live, Ordering::Release);
            return false;
        }
        self.count_live(slot, -1);
        true
    }

    #[inline]
    fn try_free_slot(&self, idx: u32, gen: u32, slot: &StickSlot) -> bool {
        let expected = u64::from(gen) << GEN_SHIFT;
        let retired = expected | RETIRED_BIT;
        if slot
            .state
            .compare_exchange(expected, retired, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            slot.server_key.clear();
            self.push_free(idx, usize::from(slot.shard_idx.load(Ordering::Relaxed)));
            true
        } else {
            false
        }
    }

    #[inline]
    fn try_free_unlinked(&self, idx: u32, gen: u32, cfg: &StickTableConfig) -> bool {
        self.try_free_slot(idx, gen, self.slot(idx, cfg))
    }

    #[inline]
    fn unpin_slot(&self, idx: u32, gen: u32, slot: &StickSlot) {
        let prev = slot.state.fetch_sub(1, Ordering::AcqRel);
        if (prev & LIVE_BIT) == 0 && (prev & REF_MASK) == 1 {
            let _ = self.try_free_slot(idx, gen, slot);
        }
    }
}

struct EntryPin<'a> {
    /// Told that the entry changed when its user is done with it; peers are only then sent it.
    changed: Option<&'a sync::SyncState>,
    slab: &'a SlotSlab,
    slot: &'a StickSlot,
    idx: u32,
    gen: u32,
}

impl<'a> EntryPin<'a> {
    #[inline]
    fn slot(&self) -> &'a StickSlot {
        self.slot
    }

    #[inline]
    fn handle(&self) -> EntryHandle {
        EntryHandle {
            slot: self.idx,
            gen: self.gen,
        }
    }
}

impl Drop for EntryPin<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(sync) = self.changed {
            sync.mark(self.idx, self.slot);
        }
        self.slab.unpin_slot(self.idx, self.gen, self.slot);
    }
}

#[derive(Debug)]
struct ShardInner {
    keys: EbMbTree,
    exps: Eb32Tree,
}

impl ShardInner {
    fn new(hint_cap: usize) -> Self {
        Self {
            keys: EbMbTree::with_capacity(hint_cap),
            exps: Eb32Tree::with_capacity(hint_cap),
        }
    }
}

#[repr(C, align(64))]
#[derive(Debug)]
struct Shard {
    lock: RwLock<ShardInner>,
}

impl Shard {
    fn new(hint_cap: usize) -> Self {
        Self {
            lock: RwLock::new(ShardInner::new(hint_cap)),
        }
    }
}

struct PoisonGuard<'a>(&'a AtomicBool, bool);

impl Drop for PoisonGuard<'_> {
    fn drop(&mut self) {
        if !self.1 && std::thread::panicking() {
            self.0.store(true, Ordering::Release);
        }
    }
}

/// High-performance sharded Stick Table engine backed by per-shard `ebtree`s and
/// pre-allocated generational slab slots.
#[derive(Debug)]
pub struct StickTable {
    config: StickTableConfig,
    /// The longest `string` or `binary` key kept (`len`); longer ones are cut to it.
    key_len: usize,
    epoch: Instant,
    shards: Box<[Shard]>,
    slab: SlotSlab,
    evict_cursor: AtomicUsize,
    /// Which entries changed, for a table shared with peers.
    sync: Option<Box<sync::SyncState>>,
    /// When the last [`Self::purge_due`] ran, in ns since `epoch`.
    last_purge_ns: AtomicU64,
    poisoned: AtomicBool,
}

impl StickTable {
    /// Whether a panic unwound through a change of the table: its lock is poisoned and its
    /// tree may be half-updated (T447), or the order of the changes for peers is (T622).
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
            || self.shards.iter().any(|s| s.lock.is_poisoned())
            || self.sync.as_ref().is_some_and(|s| s.is_poisoned())
    }

    /// Creates a new stick table with configuration.
    #[must_use]
    pub fn new(config: StickTableConfig) -> Self {
        let hint = (config.max_size / SHARDS).min(4096);
        let mut shards = Vec::with_capacity(SHARDS);
        for _ in 0..SHARDS {
            shards.push(Shard::new(hint));
        }
        let slab = SlotSlab::new(&config);
        Self {
            config,
            key_len: usize::MAX,
            epoch: now(),
            shards: shards.into_boxed_slice(),
            slab,
            evict_cursor: AtomicUsize::new(0),
            sync: None,
            last_purge_ns: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
        }
    }

    /// The table keeping `string` and `binary` keys to at most `len` bytes (`stick-table ...
    /// len`; `HAProxy` cuts the key, it does not refuse it).
    #[must_use]
    pub fn with_key_len(mut self, len: usize) -> Self {
        self.key_len = len;
        self
    }

    /// The length of a `binary` key, and the most a `string` one keeps (`len`).
    #[must_use]
    pub fn key_len(&self) -> usize {
        self.key_len
    }

    /// `key` as this table keeps it: cut to its `len`, encoded. What a tracker holds, so that no
    /// later use of the entry encodes the key again.
    #[must_use]
    #[inline]
    pub fn encode_key(&self, key: &StickKey) -> KeyBytes {
        key.encode_cut(self.key_len)
    }

    /// [`Self::encode_key`] of the string key `text`, which must be ASCII, without making the
    /// `String`.
    #[must_use]
    #[inline]
    pub fn encode_ascii(&self, text: &[u8]) -> KeyBytes {
        debug_assert!(text.is_ascii());
        StickKey::encode_ascii(text, self.key_len)
    }

    /// Whether a key of this table is one of `other` as it is: the same type and, for the
    /// types that have one, the same `len` (`smp_fetch_sc_stkctr`).
    #[must_use]
    pub fn same_keys(&self, other: &Self) -> bool {
        let sized = matches!(self.config.key_type, KeyType::String | KeyType::Binary);
        self.config.key_type == other.config.key_type && (!sized || self.key_len == other.key_len)
    }

    #[inline]
    fn now_pair(&self) -> (Instant, u64) {
        self.pair_at(now())
    }

    /// `now` with its distance in ns to the table's epoch, by which the entries are dated.
    #[inline]
    fn pair_at(&self, now: Instant) -> (Instant, u64) {
        let d = now.saturating_duration_since(self.epoch);
        (now, d.as_secs().saturating_mul(1_000_000_000).saturating_add(u64::from(d.subsec_nanos())))
    }

    #[inline]
    fn is_expired_ns(&self, now: Instant, last_touch_ns: u64) -> bool {
        if self.config.expire.is_zero() {
            return false;
        }
        let last_updated = self.epoch + Duration::from_nanos(last_touch_ns);
        self.config.is_expired(now, last_updated)
    }

    fn pin_existing(&self, enc_key: &[u8]) -> Result<Option<EntryPin<'_>>, StickTableError> {
        let s_idx = shard_for(enc_key);
        let guard = self.shards[s_idx].lock.read().map_err(map_lock_err)?;
        let Some(node_idx) = guard.keys.lookup_node(enc_key) else {
            return Ok(None);
        };
        let slot_idx = guard.keys.data_of(node_idx);
        Ok(self.slab.pin_under_lock(slot_idx, &self.config))
    }

    fn pin_or_insert_at(
        &self,
        enc_key: &[u8],
        now: Instant,
        now_ns: u64,
    ) -> Result<EntryPin<'_>, StickTableError> {
        let s_idx = shard_for(enc_key);

        // 1. Read-lock fast path: lookup + atomic ref_cnt pin, zero shard write lock.
        {
            let guard = self.shards[s_idx].lock.read().map_err(map_lock_err)?;
            if let Some(node_idx) = guard.keys.lookup_node(enc_key) {
                let slot_idx = guard.keys.data_of(node_idx);
                if let Some(pin) = self.slab.pin_under_lock(slot_idx, &self.config) {
                    return Ok(pin);
                }
            }
        }

        // 2. Miss path: acquire a free slab slot (reclaiming oldest/expired in one shard if full).
        if self.config.max_size == 0 {
            return Err(StickTableError::CapacityExceeded(0));
        }
        let (new_idx, pin) = loop {
            if let Some(res) = self.slab.alloc_pinned(s_idx, now_ns, now, &self.config) {
                break res;
            }
            let start = self.evict_cursor.fetch_add(1, Ordering::Relaxed) & (SHARDS - 1);
            if self.reclaim_room(start, now, now_ns, true)? > 0 {
                continue;
            }
            return Err(StickTableError::CapacityExceeded(self.config.max_size));
        };

        // 3. Re-check under shard write lock against racing inserters.
        let guard = self.shards[s_idx].lock.write().map_err(map_lock_err)?;
        Ok(self.finish_insert_locked(guard, enc_key, new_idx, now_ns, pin))
    }

    fn finish_insert_locked<'a>(
        &'a self,
        mut guard: RwLockWriteGuard<'_, ShardInner>,
        enc_key: &[u8],
        new_idx: u32,
        now_ns: u64,
        pin: EntryPin<'a>,
    ) -> EntryPin<'a> {
        let key_node = guard.keys.insert_new(enc_key, new_idx);
        if let Err(node_idx) = key_node {
            let existing_idx = guard.keys.data_of(node_idx);
            if let Some(existing_pin) = self.slab.pin_under_lock(existing_idx, &self.config) {
                drop(guard);
                self.cancel_alloc(pin);
                return existing_pin;
            }
        }
        // One that cannot be pinned any more makes way for the new one.
        let key_node = key_node.unwrap_or_else(|_| guard.keys.insert(enc_key, new_idx));
        let exp_node = guard.exps.insert(ns_to_ms_u32(now_ns), new_idx);
        let slot = self.slab.slot(new_idx, &self.config);
        slot.key_node.store(key_node, Ordering::Relaxed);
        slot.exp_node.store(exp_node, Ordering::Release);
        pin
    }

    fn pin_or_insert(&self, enc_key: &[u8]) -> Result<(EntryPin<'_>, Instant, u64), StickTableError> {
        let (now, now_ns) = self.now_pair();
        let pin = self.pin_or_insert_at(enc_key, now, now_ns)?;
        Ok((pin, now, now_ns))
    }

    #[inline]
    fn pin_handle_or_key<K: EncodeKey>(
        &self,
        key: &K,
        handle: &mut Option<EntryHandle>,
    ) -> Result<(EntryPin<'_>, Instant, u64), StickTableError> {
        self.pin_handle_or_key_at(key, handle, now())
    }

    #[inline]
    fn pin_handle_or_key_at<K: EncodeKey>(
        &self,
        key: &K,
        handle: &mut Option<EntryHandle>,
        now: Instant,
    ) -> Result<(EntryPin<'_>, Instant, u64), StickTableError> {
        let (now, now_ns) = self.pair_at(now);
        if let Some(h) = *handle {
            if let Some(pin) = self.slab.try_pin_handle(h) {
                return Ok((pin, now, now_ns));
            }
        }
        let enc = key.encoded(self.key_len);
        let pin = self.pin_or_insert_at(enc.as_slice(), now, now_ns)?;
        *handle = Some(pin.handle());
        Ok((pin, now, now_ns))
    }

    /// The caller is about to change the entry it pinned: it is touched, and a table shared with
    /// peers sends it once the pin is dropped.
    #[inline]
    fn change<'a>(&'a self, pin: &mut EntryPin<'a>, now_ns: u64) -> &'a StickSlot {
        pin.changed = self.sync.as_deref();
        pin.slot.touch_ns(now_ns);
        pin.slot
    }

    /// [`Self::change`] when the table stores what is counted. As in `HAProxy`, an entry is
    /// neither kept longer nor sent for a value that is not there.
    #[inline]
    fn change_stored<'a>(&'a self, pin: &mut EntryPin<'a>, now_ns: u64, stored: bool) -> &'a StickSlot {
        if stored {
            self.change(pin, now_ns)
        } else {
            pin.slot
        }
    }

    fn stores_bytes(&self, bytes_in: u64, bytes_out: u64) -> bool {
        let (f, x) = (&self.config.flags, &self.config.extra);
        (bytes_in > 0 && (f.bytes_in_cnt || x.bytes_in_rate_ms.is_some()))
            || (bytes_out > 0 && (f.bytes_out_cnt || x.bytes_out_rate_ms.is_some()))
    }

    /// Gives back a slot whose entry was never in a tree.
    fn cancel_alloc(&self, pin: EntryPin<'_>) {
        if let Some(sync) = &self.sync {
            let shard = usize::from(pin.slot.shard_idx.load(Ordering::Relaxed));
            sync.unlinking(shard, pin.slot, || {
                self.slab.cancel_alloc(&pin);
                true
            });
        } else {
            self.slab.cancel_alloc(&pin);
        }
        drop(pin);
    }

    /// Removes the entry of slot `slot_idx`, of generation `gen`, from the trees of its shard and
    /// gives the slot back, now or when its last user lets go of it. With `unused_only`, an entry
    /// that is pinned or tracked is left alone (`false`).
    fn unlink_and_free_locked(
        &self,
        guard: &mut RwLockWriteGuard<'_, ShardInner>,
        slot_idx: u32,
        gen: u32,
        unused_only: bool,
    ) -> bool {
        let slot = self.slab.slot(slot_idx, &self.config);
        // Read first: once unlinked, the slot is free as soon as its last user drops it, and may
        // already hold another shard's entry. Nothing of the slot is read or written after.
        let exp_node = slot.exp_node.load(Ordering::Acquire);
        let key_node = slot.key_node.load(Ordering::Relaxed);
        let unlink = || {
            if unused_only {
                self.slab.try_mark_unlinked_if_unused(slot_idx, gen, &self.config)
            } else {
                self.slab.mark_unlinked(slot_idx, gen, &self.config)
            }
        };
        let unlinked = match &self.sync {
            // The caller holds the shard's lock: the live entry it found there is in this shard.
            Some(sync) => sync.unlinking(usize::from(slot.shard_idx.load(Ordering::Relaxed)), slot, unlink),
            None => unlink(),
        };
        if !unlinked {
            return false;
        }
        #[cfg(test)]
        tests::after_unlink();
        if exp_node != NO_NODE {
            guard.exps.delete(exp_node);
        }
        if key_node != NO_NODE {
            guard.keys.delete(key_node);
        }
        // Fails when a user still holds the slot (it frees it) or has already freed it.
        let _ = self.slab.try_free_unlinked(slot_idx, gen, &self.config);
        true
    }

    /// The oldest entry of a shard. The keys of `exps` are a 32-bit clock that wraps: the order
    /// starts half a turn before now, as `HAProxy`'s timers do (`TIMER_LOOK_BACK`).
    fn oldest(exps: &Eb32Tree, now_ms: u32) -> Option<u32> {
        exps.lookup_ge(now_ms.wrapping_sub(1 << 31)).or_else(|| exps.first())
    }

    /// Removes up to `budget` entries of a shard, oldest first: the expired ones, or with
    /// `force_oldest` any that no session tracks. An entry touched since it was queued is queued
    /// again, but only once its old date is due.
    fn purge_shard_locked(
        &self,
        guard: &mut RwLockWriteGuard<'_, ShardInner>,
        now: Instant,
        now_ns: u64,
        budget: usize,
        force_oldest: bool,
    ) -> usize {
        let clock = ns_to_ms_u32(now_ns);
        let expire_ms = u32::try_from(self.config.expire.as_millis()).unwrap_or(u32::MAX);
        let mut freed = 0usize;
        // Each entry is seen at most twice: queued again, then removed or passed over.
        let mut steps = guard.exps.len().saturating_mul(2);
        let mut cur = Self::oldest(&guard.exps, clock);

        while let Some(exp_node) = cur {
            if freed >= budget || steps == 0 {
                break;
            }
            steps -= 1;
            let slot_idx = guard.exps.data_of(exp_node);
            let queued = guard.exps.key_of(exp_node);
            // Queued at a date that is not due: neither is any entry after it. A date after `now`
            // (touched since it was read) is not due either.
            let age = clock.wrapping_sub(queued);
            if !force_oldest && (age < expire_ms || age >= 1 << 31) {
                break;
            }
            let slot = self.slab.slot(slot_idx, &self.config);
            let touched = slot.last_touch_ns.load(Ordering::Acquire);
            let touched_clock = ns_to_ms_u32(touched);
            if touched_clock != queued {
                Self::requeue(guard, slot, slot_idx, exp_node, touched_clock);
                cur = Self::oldest(&guard.exps, clock);
                continue;
            }
            if !force_oldest && !self.is_expired_ns(now, touched) {
                break;
            }
            if !force_oldest && slot.trackers.load(Ordering::Acquire) > 0 {
                // An entry a session still tracks stays, its time renewed (`HAProxy` keeps an
                // entry that has references and arms its expiry again).
                slot.last_touch_ns.store(now_ns, Ordering::Release);
                Self::requeue(guard, slot, slot_idx, exp_node, clock);
                cur = Self::oldest(&guard.exps, clock);
                continue;
            }
            let gen = state_gen(slot.state.load(Ordering::Acquire));
            // The order is a circle: after the last key comes the first.
            let next = guard.exps.next(exp_node).or_else(|| guard.exps.first()).filter(|&n| n != exp_node);
            if self.unlink_and_free_locked(guard, slot_idx, gen, true) {
                freed += 1;
            }
            cur = next;
        }
        freed
    }

    /// Moves a slot's expiry node to the date `ms`.
    fn requeue(guard: &mut RwLockWriteGuard<'_, ShardInner>, slot: &StickSlot, slot_idx: u32, exp_node: u32, ms: u32) {
        guard.exps.delete(exp_node);
        slot.exp_node.store(guard.exps.insert(ms, slot_idx), Ordering::Release);
    }

    fn reclaim_room(
        &self,
        start_shard: usize,
        now: Instant,
        now_ns: u64,
        force_oldest: bool,
    ) -> Result<usize, StickTableError> {
        let mut total = 0usize;
        let budget = (self.config.max_size / 64).clamp(1, 8);
        for step in 0..SHARDS {
            let s = (start_shard + step) & (SHARDS - 1);
            let mut guard = self.shards[s].lock.write().map_err(map_lock_err)?;
            total += self.purge_shard_locked(&mut guard, now, now_ns, budget, force_oldest);
            if total >= budget {
                return Ok(total);
            }
        }
        Ok(total)
    }

    /// Touches `key` (or its cached `handle`), inserting if absent without a shard write lock on hit.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn touch_h(&self, key: &StickKey, handle: &mut Option<EntryHandle>) -> Result<(), StickTableError> {
        let (mut pin, _, now_ns) = self.pin_handle_or_key(key, handle)?;
        self.change(&mut pin, now_ns);
        Ok(())
    }

    /// Touches an entry (inserting if absent), updating its last-updated timestamp without
    /// acquiring any shard write lock on a hit.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn touch(&self, key: &StickKey) -> Result<(), StickTableError> {
        let mut handle = None;
        self.touch_h(key, &mut handle)
    }

    /// Records a stream starting to track `key` (`conn_cnt`, `conn_cur`, `trackers`, and
    /// `sess_cnt` when `session`), updating `handle` for subsequent O(1) CAS ops.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn track_entry_h<K: EncodeKey>(
        &self,
        key: &K,
        session: bool,
        handle: &mut Option<EntryHandle>,
    ) -> Result<(), StickTableError> {
        let (mut pin, now, now_ns) = self.pin_handle_or_key(key, handle)?;
        let slot = self.change(&mut pin, now_ns);
        slot.count_tracker(session);
        if self.config.has_track_rates() {
            let mut fine = slot.fine.lock().map_err(map_lock_err)?;
            if let Some(f) = fine.as_mut() {
                f.tick_tracker(session, now);
            }
        }
        Ok(())
    }

    /// [`Self::track_entry_h`] (not of a session) then [`Self::record_request_h`], as one change of
    /// the entry at `now`: what an `http-request track-sc` rule does. The entry's handle, for
    /// [`Self::release_entry_h`].
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn track_request<K: EncodeKey>(&self, key: &K, bytes_in: u64, bytes_out: u64, now: Instant) -> Result<EntryHandle, StickTableError> {
        let (now, now_ns) = self.pair_at(now);
        let mut pin = self.pin_or_insert_at(key.encoded(self.key_len).as_slice(), now, now_ns)?;
        let slot = self.change(&mut pin, now_ns);
        slot.count_tracker(false);
        slot.count_request(bytes_in, bytes_out);
        if self.config.has_track_rates() || self.config.has_req_or_byte_rates() {
            let mut fine = slot.fine.lock().map_err(map_lock_err)?;
            if let Some(f) = fine.as_mut() {
                f.tick_tracker(false, now);
                f.tick_request(bytes_in, bytes_out, now);
            }
        }
        Ok(pin.handle())
    }

    /// Records a stream starting to track `key` (`conn_cnt`, `conn_cur`, `trackers`, and
    /// `sess_cnt` when `session`), using lock-free atomics when rates are not stored.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn track_entry(&self, key: &StickKey, session: bool) -> Result<(), StickTableError> {
        let mut handle = None;
        self.track_entry_h(key, session, &mut handle)
    }

    /// Records a stream stopping tracking of `key`, using `handle` when available.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn untrack_entry_h<K: EncodeKey>(
        &self,
        key: &K,
        mut handle: Option<EntryHandle>,
    ) -> Result<(), StickTableError> {
        let (mut pin, _, now_ns) = self.pin_handle_or_key(key, &mut handle)?;
        let stored = self.config.flags.conn_cur;
        let slot = self.change_stored(&mut pin, now_ns, stored);
        atomic_sat_dec_u32(&slot.conn_cur);
        atomic_sat_dec_u32(&slot.trackers);
        Ok(())
    }

    /// [`Self::add_bytes_h`] then [`Self::untrack_entry_h`], as one change of the entry at `now`: the end
    /// of a request that tracked `key`.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn release_entry_h<K: EncodeKey>(
        &self,
        key: &K,
        bytes_in: u64,
        bytes_out: u64,
        mut handle: Option<EntryHandle>,
        now: Instant,
    ) -> Result<(), StickTableError> {
        let (mut pin, now, now_ns) = self.pin_handle_or_key_at(key, &mut handle, now)?;
        let stored = self.config.flags.conn_cur || self.stores_bytes(bytes_in, bytes_out);
        let slot = self.change_stored(&mut pin, now_ns, stored);
        self.credit_bytes(slot, bytes_in, bytes_out, now)?;
        atomic_sat_dec_u32(&slot.conn_cur);
        atomic_sat_dec_u32(&slot.trackers);
        Ok(())
    }

    /// Records a stream stopping tracking of `key` (`conn_cur`, `trackers`), without shard write lock.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn untrack_entry(&self, key: &StickKey) -> Result<(), StickTableError> {
        self.untrack_entry_h(key, None)
    }

    /// Credits one HTTP request and `(bytes_in, bytes_out)` to `key` (or cached `handle`).
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn record_request_h<K: EncodeKey>(
        &self,
        key: &K,
        bytes_in: u64,
        bytes_out: u64,
        handle: &mut Option<EntryHandle>,
    ) -> Result<(), StickTableError> {
        let (mut pin, now, now_ns) = self.pin_handle_or_key(key, handle)?;
        let stored = self.config.flags.http_req_cnt
            || self.config.track_http_req_rate_ms.is_some()
            || self.stores_bytes(bytes_in, bytes_out);
        let slot = self.change_stored(&mut pin, now_ns, stored);
        slot.count_request(bytes_in, bytes_out);
        if self.config.has_req_or_byte_rates() {
            let mut fine = slot.fine.lock().map_err(map_lock_err)?;
            if let Some(f) = fine.as_mut() {
                f.tick_request(bytes_in, bytes_out, now);
            }
        }
        Ok(())
    }

    /// Credits one HTTP request and `(bytes_in, bytes_out)` to `key` without shard write lock.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn record_request(&self, key: &StickKey, bytes_in: u64, bytes_out: u64) -> Result<(), StickTableError> {
        let mut handle = None;
        self.record_request_h(key, bytes_in, bytes_out, &mut handle)
    }

    /// Credits `(bytes_in, bytes_out)` to `key` without shard write lock.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn add_bytes(&self, key: &StickKey, bytes_in: u64, bytes_out: u64) -> Result<(), StickTableError> {
        self.add_bytes_h(key, bytes_in, bytes_out, &mut None)
    }

    /// [`Self::add_bytes`] through the cached `handle`.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn add_bytes_h<K: EncodeKey>(
        &self,
        key: &K,
        bytes_in: u64,
        bytes_out: u64,
        handle: &mut Option<EntryHandle>,
    ) -> Result<(), StickTableError> {
        let (mut pin, now, now_ns) = self.pin_handle_or_key(key, handle)?;
        let stored = self.stores_bytes(bytes_in, bytes_out);
        let slot = self.change_stored(&mut pin, now_ns, stored);
        self.credit_bytes(slot, bytes_in, bytes_out, now)
    }

    fn credit_bytes(&self, slot: &StickSlot, bytes_in: u64, bytes_out: u64, now: Instant) -> Result<(), StickTableError> {
        slot.count_bytes(bytes_in, bytes_out);
        if self.config.extra.bytes_in_rate_ms.is_some() || self.config.extra.bytes_out_rate_ms.is_some() {
            let mut fine = slot.fine.lock().map_err(map_lock_err)?;
            if let Some(f) = fine.as_mut() {
                f.tick_bytes(bytes_in, bytes_out, now);
            }
        }
        Ok(())
    }

    /// Credits one HTTP request error (`http_err_cnt` and `http_err_rate`) to `key`.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn record_err(&self, key: &StickKey) -> Result<(), StickTableError> {
        let enc = self.encode_key(key);
        let (mut pin, now, now_ns) = self.pin_or_insert(enc.as_slice())?;
        let stored = self.config.flags.http_err_cnt
            || self.config.track_http_err_rate_ms.is_some();
        let slot = self.change_stored(&mut pin, now_ns, stored);
        slot.http_err_cnt.fetch_add(1, Ordering::Relaxed);
        if self.config.track_http_err_rate_ms.is_some() {
            let mut fine = slot.fine.lock().map_err(map_lock_err)?;
            if let Some(r) = fine.as_mut().and_then(|f| f.http_err_rate.as_mut()) { r.tick_at(1, now); }
        }
        Ok(())
    }

    /// Credits one server-side HTTP failure (`http_fail_cnt` and `http_fail_rate`) to `key`.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn record_fail(&self, key: &StickKey) -> Result<(), StickTableError> {
        let enc = self.encode_key(key);
        let (mut pin, now, now_ns) = self.pin_or_insert(enc.as_slice())?;
        let stored = self.config.flags.http_fail_cnt
            || self.config.extra.http_fail_rate_ms.is_some();
        let slot = self.change_stored(&mut pin, now_ns, stored);
        slot.http_fail_cnt.fetch_add(1, Ordering::Relaxed);
        if self.config.extra.http_fail_rate_ms.is_some() {
            let mut fine = slot.fine.lock().map_err(map_lock_err)?;
            if let Some(r) = fine.as_mut().and_then(|f| f.http_fail_rate.as_mut()) { r.tick_at(1, now); }
        }
        Ok(())
    }

    /// Credits `n` glitches (`glitch_cnt` and `glitch_rate`) to `key`.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn record_glitches(&self, key: &StickKey, n: u64) -> Result<(), StickTableError> {
        let enc = self.encode_key(key);
        let (mut pin, now, now_ns) = self.pin_or_insert(enc.as_slice())?;
        let stored = self.config.flags.glitch_cnt
            || self.config.extra.glitch_rate_ms.is_some();
        let slot = self.change_stored(&mut pin, now_ns, stored);
        slot.glitch_cnt.fetch_add(n, Ordering::Relaxed);
        if self.config.extra.glitch_rate_ms.is_some() {
            let mut fine = slot.fine.lock().map_err(map_lock_err)?;
            if let Some(r) = fine.as_mut().and_then(|f| f.glitch_rate.as_mut()) { r.tick_at(n, now); }
        }
        Ok(())
    }

    /// Increments `conn_cnt` for `key` (`src_updt_conn_cnt`), returning the new value.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError`] if lock acquisition fails or capacity is exceeded.
    pub fn updt_conn_cnt<K: EncodeKey>(&self, key: &K) -> Result<u64, StickTableError> {
        let enc = key.encoded(self.key_len);
        let (mut pin, _, now_ns) = self.pin_or_insert(enc.as_slice())?;
        let slot = self.change(&mut pin, now_ns);
        Ok(slot.conn_cnt.fetch_add(1, Ordering::Relaxed).saturating_add(1))
    }

    /// Accesses or creates an entry for the given key and applies a mutation closure.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError::LockPoisoned`] if lock acquisition fails, or
    /// [`StickTableError::CapacityExceeded`] if max size is exceeded and no entries can be evicted.
    pub fn update_entry<K: EncodeKey, F>(&self, key: &K, f: F) -> Result<(), StickTableError>
    where
        F: FnMut(&mut StickEntryData),
    {
        self.update(key, true, f)
    }

    /// [`Self::update_entry`] for what a connection or a request counts: the entry is touched
    /// only if the table stores one of the counters `f` changed ([`Self::change_stored`]).
    ///
    /// # Errors
    ///
    /// Those of [`Self::update_entry`].
    pub fn count<K: EncodeKey, F>(&self, key: &K, f: F) -> Result<(), StickTableError>
    where
        F: FnMut(&mut StickEntryData),
    {
        self.update(key, false, f)
    }

    fn update<K: EncodeKey, F>(&self, key: &K, always: bool, mut f: F) -> Result<(), StickTableError>
    where
        F: FnMut(&mut StickEntryData),
    {
        let enc = key.encoded(self.key_len);
        let (mut pin, _, now_ns) = self.pin_or_insert(enc.as_slice())?;
        let slot = pin.slot;

        let mut fine = slot.fine.lock().map_err(map_lock_err)?;

        let srv_raw = slot.server_id.load(Ordering::Relaxed);
        let prev_server_id = if srv_raw == NO_SERVER_ID {
            None
        } else {
            u32::try_from(srv_raw).ok()
        };
        let prev_conn_cnt = slot.conn_cnt.load(Ordering::Relaxed);
        let prev_conn_cur = slot.conn_cur.load(Ordering::Relaxed);
        let prev_sess_cnt = slot.sess_cnt.load(Ordering::Relaxed);
        let prev_http_req_cnt = slot.http_req_cnt.load(Ordering::Relaxed);
        let prev_http_err_cnt = slot.http_err_cnt.load(Ordering::Relaxed);
        let prev_bytes_in_cnt = slot.bytes_in_cnt.load(Ordering::Relaxed);
        let prev_bytes_out_cnt = slot.bytes_out_cnt.load(Ordering::Relaxed);
        let prev_http_fail_cnt = slot.http_fail_cnt.load(Ordering::Relaxed);
        let prev_glitch_cnt = slot.glitch_cnt.load(Ordering::Relaxed);
        let prev_gpc0 = slot.gpc0.load(Ordering::Relaxed);
        let prev_gpc1 = slot.gpc1.load(Ordering::Relaxed);
        let prev_tag0 = slot.gpt0.load(Ordering::Relaxed);
        let prev_trackers = slot.trackers.load(Ordering::Relaxed);

        let mut data = StickEntryData {
            server_id: prev_server_id,
            server_key: slot.server_key.load(),
            conn_cnt: prev_conn_cnt,
            conn_cur: prev_conn_cur,
            conn_rate: fine.as_mut().and_then(|x| x.conn_rate.take()),
            sess_cnt: prev_sess_cnt,
            sess_rate: fine.as_mut().and_then(|x| x.sess_rate.take()),
            http_req_cnt: prev_http_req_cnt,
            http_req_rate: fine.as_mut().and_then(|x| x.http_req_rate.take()),
            http_err_cnt: prev_http_err_cnt,
            http_err_rate: fine.as_mut().and_then(|x| x.http_err_rate.take()),
            bytes_in_cnt: prev_bytes_in_cnt,
            bytes_in_rate: fine.as_mut().and_then(|x| x.bytes_in_rate.take()),
            bytes_out_cnt: prev_bytes_out_cnt,
            bytes_out_rate: fine.as_mut().and_then(|x| x.bytes_out_rate.take()),
            http_fail_cnt: prev_http_fail_cnt,
            http_fail_rate: fine.as_mut().and_then(|x| x.http_fail_rate.take()),
            glitch_cnt: prev_glitch_cnt,
            glitch_rate: fine.as_mut().and_then(|x| x.glitch_rate.take()),
            gpc0: prev_gpc0,
            gpc0_rate: fine.as_mut().and_then(|x| x.gpc0_rate.take()),
            gpc1: prev_gpc1,
            gpc1_rate: fine.as_mut().and_then(|x| x.gpc1_rate.take()),
            gpt0: prev_tag0,
            gpc: fine.as_mut().map_or_else(Vec::new, |x| std::mem::take(&mut x.gpc)),
            gpc_rate: fine.as_mut().map_or_else(Vec::new, |x| std::mem::take(&mut x.gpc_rate)),
            gpt: fine.as_mut().map_or_else(Vec::new, |x| std::mem::take(&mut x.gpt)),
            trackers: prev_trackers,
            last_updated: self.epoch + Duration::from_nanos(now_ns),
        };

        let mut pg = PoisonGuard(&self.poisoned, false);
        f(&mut data);
        pg.1 = true;

        let (c, x) = (&self.config, &self.config.extra);
        let stored = always
            || (data.conn_cur != prev_conn_cur && c.flags.conn_cur)
            || (data.http_req_cnt != prev_http_req_cnt && (c.flags.http_req_cnt || c.track_http_req_rate_ms.is_some()))
            || (data.http_err_cnt != prev_http_err_cnt && (c.flags.http_err_cnt || c.track_http_err_rate_ms.is_some()))
            || (data.http_fail_cnt != prev_http_fail_cnt && (c.flags.http_fail_cnt || x.http_fail_rate_ms.is_some()))
            || (data.glitch_cnt != prev_glitch_cnt && (c.flags.glitch_cnt || x.glitch_rate_ms.is_some()))
            || self.stores_bytes(data.bytes_in_cnt.wrapping_sub(prev_bytes_in_cnt), data.bytes_out_cnt.wrapping_sub(prev_bytes_out_cnt));
        self.change_stored(&mut pin, now_ns, stored);

        if data.server_id != prev_server_id {
            slot.server_id.store(
                data.server_id.map_or(NO_SERVER_ID, u64::from),
                Ordering::Relaxed,
            );
        }
        if let Some(key) = data.server_key {
            slot.server_key.set(key);
        }
        Self::apply_counter_deltas(
            slot,
            &data,
            prev_conn_cnt,
            prev_conn_cur,
            prev_sess_cnt,
            prev_http_req_cnt,
            prev_http_err_cnt,
            prev_bytes_in_cnt,
            prev_bytes_out_cnt,
            prev_http_fail_cnt,
            prev_glitch_cnt,
            prev_gpc0,
            prev_gpc1,
            prev_tag0,
            prev_trackers,
        );

        if let Some(x) = fine.as_mut() {
            x.conn_rate = data.conn_rate;
            x.sess_rate = data.sess_rate;
            x.http_req_rate = data.http_req_rate;
            x.http_err_rate = data.http_err_rate;
            x.bytes_in_rate = data.bytes_in_rate;
            x.bytes_out_rate = data.bytes_out_rate;
            x.http_fail_rate = data.http_fail_rate;
            x.glitch_rate = data.glitch_rate;
            x.gpc0_rate = data.gpc0_rate;
            x.gpc1_rate = data.gpc1_rate;
            x.gpc = data.gpc;
            x.gpc_rate = data.gpc_rate;
            x.gpt = data.gpt;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_counter_deltas(
        slot: &StickSlot,
        data: &StickEntryData,
        prev_conn_cnt: u64,
        prev_conn_cur: u32,
        prev_sess_cnt: u64,
        prev_http_req_cnt: u64,
        prev_http_err_cnt: u64,
        prev_bytes_in_cnt: u64,
        prev_bytes_out_cnt: u64,
        prev_http_fail_cnt: u64,
        prev_glitch_cnt: u64,
        prev_gpc0: u64,
        prev_gpc1: u64,
        prev_tag0: u32,
        prev_trackers: u32,
    ) {
        let apply_u64 = |atom: &AtomicU64, new: u64, prev: u64| {
            let delta = new.wrapping_sub(prev);
            if delta != 0 {
                atom.fetch_add(delta, Ordering::Relaxed);
            }
        };
        let apply_u32 = |atom: &AtomicU32, new: u32, prev: u32| {
            let delta = new.wrapping_sub(prev);
            if delta != 0 {
                atom.fetch_add(delta, Ordering::Relaxed);
            }
        };
        apply_u64(&slot.conn_cnt, data.conn_cnt, prev_conn_cnt);
        apply_u32(&slot.conn_cur, data.conn_cur, prev_conn_cur);
        apply_u64(&slot.sess_cnt, data.sess_cnt, prev_sess_cnt);
        apply_u64(&slot.http_req_cnt, data.http_req_cnt, prev_http_req_cnt);
        apply_u64(&slot.http_err_cnt, data.http_err_cnt, prev_http_err_cnt);
        apply_u64(&slot.bytes_in_cnt, data.bytes_in_cnt, prev_bytes_in_cnt);
        apply_u64(&slot.bytes_out_cnt, data.bytes_out_cnt, prev_bytes_out_cnt);
        apply_u64(&slot.http_fail_cnt, data.http_fail_cnt, prev_http_fail_cnt);
        apply_u64(&slot.glitch_cnt, data.glitch_cnt, prev_glitch_cnt);
        apply_u64(&slot.gpc0, data.gpc0, prev_gpc0);
        apply_u64(&slot.gpc1, data.gpc1, prev_gpc1);
        if data.gpt0 != prev_tag0 {
            slot.gpt0.store(data.gpt0, Ordering::Relaxed);
        }
        apply_u32(&slot.trackers, data.trackers, prev_trackers);
    }

    /// Reads an entry for a given key, returning None if not found or expired.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError::LockPoisoned`] if lock acquisition fails.
    pub fn get_entry<K: EncodeKey>(&self, key: &K) -> Result<Option<StickEntryData>, StickTableError> {
        let enc = key.encoded(self.key_len);
        let Some(pin) = self.pin_existing(enc.as_slice())? else {
            return Ok(None);
        };
        let slot = pin.slot();
        let now = now();
        let touch_ns = slot.last_touch_ns.load(Ordering::Acquire);
        if self.is_expired_ns(now, touch_ns) {
            return Ok(None);
        }
        slot.snapshot_data(self.epoch, self.slab.needs_fine).map(Some)
    }

    /// Purges expired entries from the stick table across all shards.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError::LockPoisoned`] if lock acquisition fails.
    pub fn purge_expired(&self) -> Result<usize, StickTableError> {
        if self.config.expire.is_zero() {
            return Ok(0);
        }
        let (now, now_ns) = self.now_pair();
        let mut purged = 0usize;
        for shard in &self.shards {
            let mut guard = shard.lock.write().map_err(map_lock_err)?;
            let budget = guard.exps.len();
            purged += self.purge_shard_locked(&mut guard, now, now_ns, budget, false);
        }
        Ok(purged)
    }

    /// [`Self::purge_expired`], unless a purge ran less than `period` ago: every worker's timer
    /// calls this, and one of them does the work.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError::LockPoisoned`] if lock acquisition fails.
    pub fn purge_due(&self, period: Duration) -> Result<usize, StickTableError> {
        if self.config.expire.is_zero() {
            return Ok(0);
        }
        let (_, now_ns) = self.now_pair();
        let last = self.last_purge_ns.load(Ordering::Relaxed);
        if u128::from(now_ns.saturating_sub(last)) < period.as_nanos()
            || self.last_purge_ns.compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed).is_err()
        {
            return Ok(0);
        }
        self.purge_expired()
    }

    /// Clears all entries in the stick table.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError::LockPoisoned`] if lock acquisition fails.
    pub fn clear(&self) -> Result<(), StickTableError> {
        for shard in &self.shards {
            let mut guard = shard.lock.write().map_err(map_lock_err)?;
            let mut removed = true;
            while removed {
                removed = guard.exps.first().is_some_and(|exp_node| {
                    let slot_idx = guard.exps.data_of(exp_node);
                    let gen = state_gen(self.slab.slot(slot_idx, &self.config).state.load(Ordering::Acquire));
                    self.unlink_and_free_locked(&mut guard, slot_idx, gen, false)
                });
            }
        }
        Ok(())
    }

    /// Deletes a specific entry by key from the stick table.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError::LockPoisoned`] if lock acquisition fails.
    pub fn delete_entry(&self, key: &StickKey) -> Result<bool, StickTableError> {
        let enc = self.encode_key(key);
        let s_idx = shard_for(enc.as_slice());
        let mut guard = self.shards[s_idx].lock.write().map_err(map_lock_err)?;
        let Some(node_idx) = guard.keys.lookup_node(enc.as_slice()) else {
            return Ok(false);
        };
        let slot_idx = guard.keys.data_of(node_idx);
        let slot = self.slab.slot(slot_idx, &self.config);
        let gen = state_gen(slot.state.load(Ordering::Acquire));
        Ok(self.unlink_and_free_locked(&mut guard, slot_idx, gen, false))
    }

    /// Removes the entry `key` unless a session tracks it (`clear table`): `Some(true)` when
    /// removed, `Some(false)` when it is in use, `None` when there is no such entry.
    #[must_use]
    pub fn remove_unused(&self, key: &StickKey) -> Option<bool> {
        let enc = self.encode_key(key);
        let s_idx = shard_for(enc.as_slice());
        let mut guard = self.shards[s_idx].lock.write().ok()?;
        let node_idx = guard.keys.lookup_node(enc.as_slice())?;
        let slot_idx = guard.keys.data_of(node_idx);
        let slot = self.slab.slot(slot_idx, &self.config);
        let gen = state_gen(slot.state.load(Ordering::Acquire));
        Some(self.unlink_and_free_locked(&mut guard, slot_idx, gen, true))
    }

    /// Returns the number of entries currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slab.live_count()
    }

    /// Returns true if the table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Dumps all active (non-expired) entries across shards.
    ///
    /// # Errors
    ///
    /// Returns [`StickTableError::LockPoisoned`] if lock acquisition fails.
    pub fn dump_entries(&self) -> Result<Vec<(StickKey, StickEntryData)>, StickTableError> {
        let now = now();
        let mut result = Vec::new();
        for shard in &self.shards {
            let guard = shard.lock.read().map_err(map_lock_err)?;
            for node_idx in &guard.keys {
                let slot_idx = guard.keys.data_of(node_idx);
                let slot = self.slab.slot(slot_idx, &self.config);
                let touch_ns = slot.last_touch_ns.load(Ordering::Acquire);
                if !self.is_expired_ns(now, touch_ns) {
                    if let Some(key) = StickKey::decode_bytes(guard.keys.key_of(node_idx)) {
                        let data = slot.snapshot_data(self.epoch, self.slab.needs_fine)?;
                        result.push((key, data));
                    }
                }
            }
        }
        Ok(result)
    }

    /// Up to `max` live entries of the slots from `from` on, and the slot to continue from
    /// (`None` once the end is reached). The lock is taken per slot only: an entry
    /// created or removed between two calls may be missed, none is given twice.
    #[must_use]
    pub fn dump_from(&self, from: usize, max: usize) -> (Vec<(StickKey, StickEntryData)>, Option<usize>) {
        let now = now();
        let high = self.slab.high_water();
        let mut out = Vec::new();
        let mut i = from;
        while i < high && out.len() < max {
            if let Ok(idx_u32) = u32::try_from(i) {
                if let Some(pin) = self.slab.try_pin_live(idx_u32) {
                    let slot = pin.slot();
                    let touch_ns = slot.last_touch_ns.load(Ordering::Acquire);
                    if !self.is_expired_ns(now, touch_ns) {
                        let s_idx = usize::from(slot.shard_idx.load(Ordering::Acquire));
                        if let Ok(guard) = self.shards[s_idx].lock.read() {
                            let s = slot.state.load(Ordering::Acquire);
                            if (s & LIVE_BIT) != 0 && state_gen(s) == pin.gen {
                                let kn = slot.key_node.load(Ordering::Relaxed);
                                if kn != NO_NODE {
                                    if let Some(key) = StickKey::decode_bytes(guard.keys.key_of(kn)) {
                                        if let Ok(data) = slot.snapshot_data(self.epoch, self.slab.needs_fine) {
                                            out.push((key, data));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        (out, (i < high).then_some(i))
    }

    /// Handle-accelerated variant of [`Self::gpc_op`] using O(1) CAS pinning when `handle` is live.
    #[must_use]
    pub fn gpc_op_h<K: EncodeKey>(
        &self,
        key: &K,
        create: bool,
        which: Gpc,
        op: GpcOp,
        handle: &mut Option<EntryHandle>,
    ) -> Option<i64> {
        let x = &self.config.extra;
        let f = self.config.flags;
        // `gpc0`, `gpc1` and `gpt0` of a table that stores the array form are its elements 0 and
        // 1; a stored scalar *rate* keeps the legacy field even without the scalar counter
        // (`HAProxy` updates `gpc0_rate` from `sc-inc-gpc0` where only it is stored).
        let tag = matches!(op, GpcOp::SetTag(_));
        let which = match which {
            Gpc::Zero if !(if tag { f.gpt0 } else { f.gpc0 || x.gpc0_rate_ms.is_some() }) => Gpc::Idx(0),
            Gpc::One if !(f.gpc1 || x.gpc1_rate_ms.is_some()) => Gpc::Idx(1),
            w => w,
        };
        let stored = match (op, which) {
            (GpcOp::SetTag(_), Gpc::Zero) => f.gpt0,
            (GpcOp::SetTag(_), Gpc::Idx(i)) => i < x.gpt_n,
            (GpcOp::SetTag(_), Gpc::One) => false,
            (_, Gpc::Zero) => f.gpc0 || x.gpc0_rate_ms.is_some(),
            (_, Gpc::One) => f.gpc1 || x.gpc1_rate_ms.is_some(),
            (_, Gpc::Idx(i)) => i < x.gpc_n,
        };
        if !stored {
            return None;
        }

        let (mut pin, now, now_ns) = if create {
            self.pin_handle_or_key(key, handle).ok()?
        } else {
            let (now, now_ns) = self.now_pair();
            let pin = if let Some(p) = (*handle).and_then(|h| self.slab.try_pin_handle(h)) {
                p
            } else {
                let enc = key.encoded(self.key_len);
                let Some(p) = self.pin_existing(enc.as_slice()).ok().flatten() else {
                    return Some(0);
                };
                *handle = Some(p.handle());
                p
            };
            if self.is_expired_ns(now, pin.slot().last_touch_ns.load(Ordering::Acquire)) {
                return Some(0);
            }
            (pin, now, now_ns)
        };

        let slot = self.change(&mut pin, now_ns);

        // Lock-free atomic fast path for legacy scalars without a rate tracker.
        match (which, op) {
            (Gpc::Zero, GpcOp::SetTag(v)) => {
                slot.gpt0.store(v, Ordering::Relaxed);
                return Some(i64::from(v));
            }
            (Gpc::Zero, GpcOp::Inc) if x.gpc0_rate_ms.is_none() => {
                let v = slot.gpc0.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                return Some(to_i64(v));
            }
            (Gpc::Zero, GpcOp::Add(n)) if x.gpc0_rate_ms.is_none() => {
                let v = slot.gpc0.fetch_add(n, Ordering::Relaxed).saturating_add(n);
                return Some(to_i64(v));
            }
            (Gpc::Zero, GpcOp::Clr) if x.gpc0_rate_ms.is_none() => {
                return Some(to_i64(slot.gpc0.swap(0, Ordering::Relaxed)));
            }
            (Gpc::One, GpcOp::Inc) if x.gpc1_rate_ms.is_none() => {
                let v = slot.gpc1.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                return Some(to_i64(v));
            }
            (Gpc::One, GpcOp::Add(n)) if x.gpc1_rate_ms.is_none() => {
                let v = slot.gpc1.fetch_add(n, Ordering::Relaxed).saturating_add(n);
                return Some(to_i64(v));
            }
            (Gpc::One, GpcOp::Clr) if x.gpc1_rate_ms.is_none() => {
                return Some(to_i64(slot.gpc1.swap(0, Ordering::Relaxed)));
            }
            _ => {}
        }

        // Per-entry fine lock path when SlidingRate or array gpc/gpt is involved.
        Self::gpc_fine_op(slot, f, which, op, now)
    }

    fn gpc_fine_op(slot: &StickSlot, f: TrackFlags, which: Gpc, op: GpcOp, now: Instant) -> Option<i64> {
        let mut fine = slot.fine.lock().ok()?;
        let f_ref = fine.as_mut()?;
        if let GpcOp::SetTag(v) = op {
            if let Gpc::Idx(i) = which {
                f_ref.gpt[i] = v;
            }
            return Some(i64::from(v));
        }
        let n = if let GpcOp::Add(n) = op { n } else { 1 };
        let clr = matches!(op, GpcOp::Clr);
        let out = match which {
            Gpc::Zero => {
                if clr {
                    slot.gpc0.swap(0, Ordering::Relaxed)
                } else {
                    // The rate first, then the counter, each where the table stores it. Without a
                    // stored counter the value is the rate's (`HAProxy`'s `action_inc_gpc0`).
                    let mut rate = 0;
                    if let Some(r) = f_ref.gpc0_rate.as_mut() {
                        r.tick_at(n, now);
                        rate = r.rate();
                    }
                    if f.gpc0 { slot.gpc0.fetch_add(n, Ordering::Relaxed).saturating_add(n) } else { rate }
                }
            }
            Gpc::One => {
                if clr {
                    slot.gpc1.swap(0, Ordering::Relaxed)
                } else {
                    // The rate first, then the counter, each where the table stores it. Without a
                    // stored counter the value is the rate's (`HAProxy`'s `action_inc_gpc1`).
                    let mut rate = 0;
                    if let Some(r) = f_ref.gpc1_rate.as_mut() {
                        r.tick_at(n, now);
                        rate = r.rate();
                    }
                    if f.gpc1 { slot.gpc1.fetch_add(n, Ordering::Relaxed).saturating_add(n) } else { rate }
                }
            }
            Gpc::Idx(i) => {
                if clr {
                    std::mem::take(&mut f_ref.gpc[i])
                } else {
                    let cnt = &mut f_ref.gpc[i];
                    *cnt = cnt.saturating_add(n);
                    if let Some(r) = f_ref.gpc_rate.get_mut(i) { r.tick_at(n, now); }
                    *cnt
                }
            }
        };
        Some(to_i64(out))
    }

    /// Applies `op` to the counter or tag `which` of the entry `key`, which is created when
    /// `create` (`stktable_get_entry`; a lookup otherwise). `None` where the table does not
    /// store that counter, `Some(0)` where the entry is not there and is not created.
    #[must_use]
    pub fn gpc_op<K: EncodeKey>(&self, key: &K, create: bool, which: Gpc, op: GpcOp) -> Option<i64> {
        let mut handle = None;
        self.gpc_op_h(key, create, which, op, &mut handle)
    }

    /// The data types this table stores, with `d`'s values, in the order `show table`
    /// prints them (`stktable_data_types`): the name, the period of a rate in ms, and the
    /// value. The arrays come after `http_fail_rate`, `glitch_*` last.
    #[must_use]
    pub fn data_fields(&self, d: &StickEntryData) -> Vec<(String, Option<u64>, u64)> {
        let (f, x, c) = (&self.config.flags, &self.config.extra, &self.config);
        let rate = |r: &Option<SlidingRate>| r.as_ref().map_or(0, SlidingRate::rate);
        // Each is a counter (stored when its flag is set) or a rate (when it has a period).
        let scalar = x.gpc_n == 0;
        let types: [(&str, bool, Option<u64>, u64); 22] = [
            // A table a `stick` rule fills keeps the server whether or not `store` says so.
            ("server_id", f.server_id || d.server_id.is_some(), None, u64::from(d.server_id.unwrap_or(0))),
            ("gpt0", f.gpt0 && x.gpt_n == 0, None, u64::from(d.gpt0)),
            ("gpc0", f.gpc0 && scalar, None, d.gpc0),
            ("gpc0_rate", false, x.gpc0_rate_ms, rate(&d.gpc0_rate)),
            ("conn_cnt", f.conn_cnt, None, d.conn_cnt),
            ("conn_rate", false, c.track_conn_rate_ms, rate(&d.conn_rate)),
            ("conn_cur", f.conn_cur, None, u64::from(d.conn_cur)),
            ("sess_cnt", f.sess_cnt, None, d.sess_cnt),
            ("sess_rate", false, x.sess_rate_ms, rate(&d.sess_rate)),
            ("http_req_cnt", f.http_req_cnt, None, d.http_req_cnt),
            ("http_req_rate", false, c.track_http_req_rate_ms, rate(&d.http_req_rate)),
            ("http_err_cnt", f.http_err_cnt, None, d.http_err_cnt),
            ("http_err_rate", false, c.track_http_err_rate_ms, rate(&d.http_err_rate)),
            ("bytes_in_cnt", f.bytes_in_cnt, None, d.bytes_in_cnt),
            ("bytes_in_rate", false, x.bytes_in_rate_ms, rate(&d.bytes_in_rate)),
            ("bytes_out_cnt", f.bytes_out_cnt, None, d.bytes_out_cnt),
            ("bytes_out_rate", false, x.bytes_out_rate_ms, rate(&d.bytes_out_rate)),
            ("gpc1", f.gpc1 && scalar, None, d.gpc1),
            ("gpc1_rate", false, x.gpc1_rate_ms, rate(&d.gpc1_rate)),
            // A string: as a number it is 0, and `show table` writes the string itself.
            ("server_key", x.server_key.is_some(), None, 0),
            ("http_fail_cnt", f.http_fail_cnt, None, d.http_fail_cnt),
            ("http_fail_rate", false, x.http_fail_rate_ms, rate(&d.http_fail_rate)),
        ];
        let mut out: Vec<(String, Option<u64>, u64)> = Vec::new();
        for (name, counter, period, v) in types {
            if counter {
                out.push((name.to_string(), None, v));
            } else if let Some(p) = period {
                out.push((name.to_string(), Some(p), v));
            }
        }
        for i in 0..x.gpt_n {
            out.push((format!("gpt{i}"), None, u64::from(d.gpt.get(i).copied().unwrap_or(0))));
        }
        for i in 0..x.gpc_n {
            out.push((format!("gpc{i}"), None, d.gpc.get(i).copied().unwrap_or(0)));
        }
        for i in 0..x.gpc_rate_n {
            out.push((format!("gpc{i}_rate"), Some(x.gpc_rate_ms), d.gpc_rate.get(i).map_or(0, SlidingRate::rate)));
        }
        if f.glitch_cnt {
            out.push(("glitch_cnt".to_string(), None, d.glitch_cnt));
        }
        if let Some(p) = x.glitch_rate_ms {
            out.push(("glitch_rate".to_string(), Some(p), rate(&d.glitch_rate)));
        }
        out
    }

    /// Table configuration.
    #[must_use]
    pub fn config(&self) -> &StickTableConfig {
        &self.config
    }

    /// `key` converted to this table's key type, as `HAProxy` converts the sample that
    /// tracks or looks up a key (`smp_to_stkey`, through the sample casts): the table
    /// decides the key's type, not the sample. `None` where the cast does not exist or
    /// fails: no key, so nothing is tracked and nothing is found.
    ///
    /// The conversions are the ones measured on `HAProxy` 3.5-dev8-885761-29: an integer
    /// to a string table is its decimal text, to an `ip` table the address with that
    /// 32-bit value, to a `binary` table its eight bytes (never the bytes of its text); a
    /// string to an integer table is its leading number (0 if it has none), to an `ip`
    /// table an IPv4 address and to an `ipv6` table an IPv6 address (`"10.0.0.1"` is not
    /// one); an IPv4 address to an `ipv6` table is its `::ffff:` form, to a string table
    /// its text and to a `binary` table its four bytes. An address to an integer table is
    /// refused when the configuration loads.
    #[must_use]
    pub fn coerce_key(&self, key: StickKey) -> Option<StickKey> {
        coerce_key(self.config.key_type, key)
    }
}

/// The IPv4 address an IPv6 one carries (`v6tov4`; `alcyon_sample::cast::v6tov4`, a crate
/// this one does not use): `::ffff:a.b.c.d`, `::a.b.c.d`, or the 6to4 `2002:abcd:efgh::/48`.
#[allow(clippy::cast_possible_truncation)]
fn v6tov4(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let v = u128::from(ip);
    if matches!(v >> 32, 0xffff | 0) {
        return Some(std::net::Ipv4Addr::from(v as u32));
    }
    (v >> 112 == 0x2002).then(|| std::net::Ipv4Addr::from((v >> 80) as u32))
}

/// [`StickTable::coerce_key`] for a table of key type `ty`.
#[must_use]
// `i as u32` is the cast `HAProxy` makes (`htonl((uint32_t)sint)`): the low 32 bits.
#[allow(clippy::cast_possible_truncation)]
pub fn coerce_key(ty: KeyType, key: StickKey) -> Option<StickKey> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    match (ty, key) {
        (KeyType::Ip, k @ StickKey::Ip(IpAddr::V4(_)))
        | (KeyType::Ipv6, k @ StickKey::Ip(IpAddr::V6(_)))
        | (KeyType::Integer, k @ StickKey::Integer(_))
        | (KeyType::String, k @ StickKey::String(_))
        | (KeyType::Binary, k @ StickKey::Binary(_)) => Some(k),
        (KeyType::Ip, StickKey::Ip(IpAddr::V6(v6))) => v6tov4(v6).map(|v4| StickKey::Ip(IpAddr::V4(v4))),
        (KeyType::Ip, StickKey::Integer(i)) => {
            // The low 32 bits, as `htonl((uint32_t)sint)` takes them.
            Some(StickKey::Ip(IpAddr::V4(Ipv4Addr::from(i as u32))))
        }
        (KeyType::Ip, StickKey::String(s)) => s.parse::<Ipv4Addr>().ok().map(|v4| StickKey::Ip(IpAddr::V4(v4))),
        (KeyType::Ip, StickKey::Binary(b)) => <[u8; 4]>::try_from(b.as_slice()).ok().map(|o| StickKey::Ip(IpAddr::V4(Ipv4Addr::from(o)))),
        (KeyType::Ipv6, StickKey::Ip(IpAddr::V4(v4))) => Some(StickKey::Ip(IpAddr::V6(v4.to_ipv6_mapped()))),
        (KeyType::Ipv6, StickKey::Integer(i)) => Some(StickKey::Ip(IpAddr::V6(Ipv4Addr::from(i as u32).to_ipv6_mapped()))),
        (KeyType::Ipv6, StickKey::String(s)) => s.parse::<Ipv6Addr>().ok().map(|v6| StickKey::Ip(IpAddr::V6(v6))),
        (KeyType::Ipv6, StickKey::Binary(b)) => <[u8; 16]>::try_from(b.as_slice()).ok().map(|o| StickKey::Ip(IpAddr::V6(Ipv6Addr::from(o)))),
        (KeyType::Integer, StickKey::String(s)) => Some(StickKey::Integer(leading_number(&s).cast_unsigned())),
        (KeyType::Integer, _) => None,
        (KeyType::String, StickKey::Integer(i)) => Some(StickKey::String(i.cast_signed().to_string())),
        (KeyType::String, StickKey::Ip(ip)) => Some(StickKey::String(ip.to_string())),
        (KeyType::String, StickKey::Binary(b)) => Some(StickKey::String(String::from_utf8_lossy(&b).into_owned())),
        (KeyType::Binary, StickKey::String(s)) => Some(StickKey::Binary(s.into_bytes())),
        (KeyType::Binary, StickKey::Integer(i)) => Some(StickKey::Binary(i.to_ne_bytes().to_vec())),
        (KeyType::Binary, StickKey::Ip(IpAddr::V4(v4))) => Some(StickKey::Binary(v4.octets().to_vec())),
        (KeyType::Binary, StickKey::Ip(IpAddr::V6(v6))) => Some(StickKey::Binary(v6.octets().to_vec())),
    }
}

/// The number a string starts with (`c_str2int`): an optional sign and the digits that
/// follow, 0 if there are none.
fn leading_number(s: &str) -> i64 {
    let t = s.trim_start();
    let (neg, digits) = t.strip_prefix('-').map_or((false, t.strip_prefix('+').unwrap_or(t)), |d| (true, d));
    let n = digits.bytes().take_while(u8::is_ascii_digit).fold(0i64, |n, d| n.wrapping_mul(10).wrapping_add(i64::from(d - b'0')));
    if neg { n.wrapping_neg() } else { n }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// Threads that fill different shards of a large table are given different chunks, and every
    /// slot of the table can still be used, once.
    #[test]
    fn shards_of_a_large_table_take_slots_by_the_chunk() {
        let max_size = CLAIM_FROM as usize + 5 * CHUNK_SIZE + 7;
        let slab = SlotSlab::new(&StickTableConfig { max_size, ..Default::default() });
        let mut taken: Vec<u32> = (0..CLAIM_FROM as usize).map(|i| slab.pop_free(i).expect("a slot")).collect();
        assert!(taken.iter().copied().eq(0..CLAIM_FROM), "one after the other while it is small");
        for _ in 0..3 {
            for shard in 0..2 {
                let slot = slab.pop_free(shard).expect("a slot");
                assert_eq!(slot as usize / CHUNK_SIZE, CLAIM_FROM as usize / CHUNK_SIZE + shard, "a chunk for each shard");
                taken.push(slot);
            }
        }
        taken.extend(std::iter::from_fn(|| slab.pop_free(9)));
        taken.sort_unstable();
        assert!(taken.into_iter().eq(0..max_size as u32), "every slot, once");
    }

    /// A shard takes what the others left before it begins a chunk, once that is much.
    #[test]
    fn a_large_table_uses_what_is_free_before_a_new_chunk() {
        let max_size = CLAIM_FROM as usize + 4 * CHUNK_SIZE;
        let slab = SlotSlab::new(&StickTableConfig { max_size, ..Default::default() });
        let taken: Vec<u32> = (0..CLAIM_FROM as usize).map(|i| slab.pop_free(i).expect("a slot")).collect();
        let much = SHARDS * CHUNK_SIZE + 1;
        taken[..much].iter().for_each(|&slot| slab.push_free(slot, 1));
        assert!(slab.pop_free(0).expect("a slot") < CLAIM_FROM, "one that was free");
        assert!(slab.pop_free(0).expect("a slot") >= CLAIM_FROM, "few are left: a chunk");
    }

    /// An entry past its expiry is not dumped, though not purged yet; the purge then
    /// takes it.
    #[test]
    fn an_expired_entry_is_not_dumped_and_is_purged() {
        let config = StickTableConfig { key_type: KeyType::Ip, expire: Duration::from_millis(30), ..Default::default() };
        let table = StickTable::new(config);
        let key = StickKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        table.update_entry(&key, |e| e.conn_cnt += 1).expect("update");
        assert_eq!(table.dump_from(0, 10).0.len(), 1);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(table.len(), 1, "not purged yet");
        let (dumped, next) = table.dump_from(0, 10);
        assert!(dumped.is_empty() && next.is_none(), "{dumped:?}");
        assert_eq!(table.purge_expired().expect("purge"), 1);
        assert_eq!(table.len(), 0);
    }

    /// A panic inside a change of the table poisons it, and `is_poisoned` says so: a stream
    /// that panicked there must not let the process go on with that table (T447).
    #[test]
    fn a_panic_inside_an_update_leaves_the_table_poisoned() {
        let table = StickTable::new(StickTableConfig { key_type: KeyType::Ip, ..Default::default() });
        let key = StickKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!table.is_poisoned());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = table.update_entry(&key, |_| panic!("half-updated"));
        }));
        assert!(r.is_err());
        assert!(table.is_poisoned());
    }

    /// A deleted entry leaves an empty slot; a dump passes over it and still gives the
    /// entries after it.
    #[test]
    fn a_dump_skips_the_slot_a_deleted_entry_left() {
        let table = StickTable::new(StickTableConfig { key_type: KeyType::Ip, ..Default::default() });
        let first = StickKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let second = StickKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        table.update_entry(&first, |e| e.conn_cnt += 1).expect("update");
        table.update_entry(&second, |e| e.conn_cnt += 1).expect("update");
        assert!(table.delete_entry(&first).expect("delete"));
        let (dumped, next) = table.dump_from(0, 10);
        assert_eq!(dumped.iter().map(|(k, _)| k).collect::<Vec<_>>(), [&second]);
        assert!(next.is_none());
    }

    #[test]
    fn test_stick_table_tracking() {
        let config = StickTableConfig {
            name: "test_ip_table".to_string(),
            key_type: KeyType::Ip,
            ..Default::default()
        };
        let table = StickTable::new(config);
        let key = StickKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));

        table
            .update_entry(&key, |entry| {
                entry.conn_cnt += 1;
                entry.conn_cur += 1;
                if let Some(ref mut rate) = entry.conn_rate {
                    rate.tick(1);
                }
            })
            .expect("update succeeds");

        let entry = table.get_entry(&key).expect("lookup succeeds").unwrap();
        assert_eq!(entry.conn_cnt, 1);
        assert_eq!(entry.conn_cur, 1);
        assert!(entry.conn_rate.unwrap().rate() >= 1);
    }

    #[test]
    fn test_stick_table_expiry() {
        let config = StickTableConfig {
            name: "expiring_table".to_string(),
            key_type: KeyType::String,
            expire: Duration::from_millis(10),
            ..Default::default()
        };
        let table = StickTable::new(config);
        let key = StickKey::String("user-123".to_string());

        table.update_entry(&key, |e| e.conn_cnt = 5).unwrap();
        assert_eq!(table.get_entry(&key).unwrap().unwrap().conn_cnt, 5);

        std::thread::sleep(Duration::from_millis(25));
        assert!(table.get_entry(&key).unwrap().is_none());
        let purged = table.purge_expired().unwrap();
        assert_eq!(purged, 1);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn keys_are_cut_to_len_and_dumped_whole() {
        let table = StickTable::new(StickTableConfig { key_type: KeyType::String, ..Default::default() }).with_key_len(4);
        table.update_entry(&StickKey::String("abcdefgh".into()), |e| e.conn_cnt = 1).unwrap();
        // a multi-byte character that straddles the limit is dropped whole
        table.update_entry(&StickKey::String("abc\u{e9}x".into()), |e| e.conn_cnt = 1).unwrap();
        assert_eq!(table.get_entry(&StickKey::String("abcd".into())).unwrap().map(|e| e.conn_cnt), Some(1));
        assert_eq!(table.get_entry(&StickKey::String("abcdzzz".into())).unwrap().map(|e| e.conn_cnt), Some(1));
        assert!(table.delete_entry(&StickKey::String("abcdq".into())).unwrap());
        let bin = StickTable::new(StickTableConfig { key_type: KeyType::Binary, ..Default::default() }).with_key_len(2);
        bin.update_entry(&StickKey::Binary(vec![1, 2, 3]), |e| e.conn_cnt = 1).unwrap();
        bin.update_entry(&StickKey::Binary(vec![1, 2, 9]), |e| e.conn_cnt += 1).unwrap();
        let dump = bin.dump_entries().unwrap();
        assert_eq!(dump.len(), 1);
        assert_eq!(dump[0].0, StickKey::Binary(vec![1, 2]));
        assert_eq!(dump[0].1.conn_cnt, 2);
    }

    /// T342: a renewed (tracked) entry must not make `purge_expired` loop for ever, and
    /// `expire 0` means no expiry (`HAProxy` shows `exp=0` and keeps the entry).
    #[test]
    fn purge_terminates_with_tracked_entries() {
        for (n, expire) in [(1, Duration::from_millis(1)), (3, Duration::from_millis(1)), (1, Duration::ZERO), (3, Duration::ZERO)] {
            let config = StickTableConfig { key_type: KeyType::Integer, expire, ..Default::default() };
            let table = std::sync::Arc::new(StickTable::new(config));
            for k in 0..n {
                table.update_entry(&StickKey::Integer(k), |e| e.track(false)).unwrap();
            }
            std::thread::sleep(Duration::from_millis(5));
            let t = table.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(t.purge_expired().unwrap());
            });
            let purged = rx.recv_timeout(Duration::from_secs(2)).expect("purge_expired must terminate");
            assert_eq!(purged, 0);
            assert_eq!(table.len(), usize::try_from(n).unwrap());
        }
    }

    #[test]
    fn expire_zero_never_expires() {
        let config = StickTableConfig { key_type: KeyType::Integer, expire: Duration::ZERO, ..Default::default() };
        let table = StickTable::new(config);
        table.update_entry(&StickKey::Integer(1), |e| e.conn_cnt = 1).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(table.get_entry(&StickKey::Integer(1)).unwrap().is_some());
        assert_eq!(table.dump_entries().unwrap().len(), 1);
        assert_eq!(table.purge_expired().unwrap(), 0);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn purge_keeps_an_expired_entry_a_session_tracks() {
        let config = StickTableConfig { key_type: KeyType::Integer, expire: Duration::from_millis(10), ..Default::default() };
        let table = StickTable::new(config);
        table.update_entry(&StickKey::Integer(1), |e| e.track(false)).unwrap();
        table.update_entry(&StickKey::Integer(2), |e| e.conn_cnt = 1).unwrap();
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(table.purge_expired().unwrap(), 1);
        assert_eq!(table.len(), 1);
        assert!(table.get_entry(&StickKey::Integer(1)).unwrap().is_some());
    }

    /// `HAProxy` shards eviction across `CONFIG_HAP_TBL_BUCKETS`; within a shard, oldest-touched
    /// entries are evicted first (`stktable_trash_oldest`).
    /// The trees and the slots agree: every key node names a live slot of its shard that names
    /// it back, and each shard has one expiry node per key. Only valid with no thread running.
    fn check_structure(t: &StickTable) {
        let mut live = 0;
        for (s_idx, shard) in t.shards.iter().enumerate() {
            let g = shard.lock.read().unwrap();
            let mut keys = 0;
            for node in &g.keys {
                keys += 1;
                let idx = g.keys.data_of(node);
                let slot = t.slab.slot_if_inited(idx).unwrap();
                let st = slot.state.load(Ordering::Acquire);
                assert_ne!(st & LIVE_BIT, 0, "a key names slot {idx}, which is not live");
                assert_eq!(st & REF_MASK, 0, "slot {idx} is still pinned");
                assert_eq!(usize::from(slot.shard_idx.load(Ordering::Relaxed)), s_idx, "slot {idx} is another shard's");
                assert_eq!(slot.key_node.load(Ordering::Relaxed), node, "slot {idx} names another key");
                let exp = slot.exp_node.load(Ordering::Relaxed);
                assert_ne!(exp, NO_NODE, "slot {idx} has no expiry node");
                assert_eq!(g.exps.data_of(exp), idx, "the expiry node of slot {idx} is another's");
            }
            assert_eq!(g.exps.len(), keys, "expiry nodes and keys of shard {s_idx}");
            live += keys;
        }
        assert_eq!(live, t.len(), "live slots and keys");
    }

    fn int_table(max_size: usize, expire: Duration) -> StickTable {
        StickTable::new(StickTableConfig { key_type: KeyType::Integer, max_size, expire, ..Default::default() })
    }

    std::thread_local! {
        /// Run once by this thread between the unlinking of a slot and the removal of its nodes.
        static AFTER_UNLINK: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
        /// Run once by this thread between finding an entry unused and unlinking it.
        static BEFORE_UNLINK: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    pub(super) fn before_unlink() {
        if let Some(f) = BEFORE_UNLINK.take() {
            f();
        }
    }

    std::thread_local! {
        /// Run once by this thread between the sender's taking note of an entry and its reading it.
        static AFTER_PENDING_CLEARED: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    pub(super) fn set_after_pending_cleared(f: impl FnOnce() + 'static) {
        AFTER_PENDING_CLEARED.set(Some(Box::new(f)));
    }

    pub(super) fn after_pending_cleared() {
        if let Some(f) = AFTER_PENDING_CLEARED.take() {
            f();
        }
    }

    pub(super) fn after_unlink() {
        if let Some(f) = AFTER_UNLINK.take() {
            f();
        }
    }

    /// The last user of an entry lets go of it in the middle of its deletion, and another shard's
    /// key takes the slot at once: the deletion must not touch the new entry's nodes.
    #[test]
    fn a_slot_reused_during_its_deletion_keeps_the_new_entry() {
        let t: &'static StickTable = Box::leak(Box::new(int_table(1, Duration::ZERO)));
        let k = StickKey::Integer(1);
        let shard = |k: &StickKey| shard_for(t.encode_key(k).as_slice());
        let other = (2..100).map(StickKey::Integer).find(|o| shard(o) != shard(&k)).unwrap();
        t.touch(&k).unwrap();
        let pin = t.pin_existing(t.encode_key(&k).as_slice()).unwrap().unwrap();
        let o = other.clone();
        AFTER_UNLINK.set(Some(Box::new(move || {
            drop(pin);
            t.touch(&o).unwrap();
        })));
        assert!(t.delete_entry(&k).unwrap());
        assert!(t.get_entry(&k).unwrap().is_none());
        assert!(t.get_entry(&other).unwrap().is_some());
        check_structure(t);
    }

    /// A session starts tracking an entry, and lets go of its pin, just after the entry was found
    /// unused: the entry stays.
    #[test]
    fn an_entry_tracked_while_it_is_being_removed_stays() {
        let t: &'static StickTable = Box::leak(Box::new(int_table(4, Duration::ZERO)));
        let k = StickKey::Integer(1);
        // Only a session that has the entry's handle gets to it without the shard's lock.
        let (tracked, mut handle) = (k.clone(), None);
        t.touch_h(&k, &mut handle).unwrap();
        BEFORE_UNLINK.set(Some(Box::new(move || t.track_entry_h(&tracked, false, &mut handle).unwrap())));
        assert_eq!(t.remove_unused(&k), Some(false));
        assert_eq!(t.get_entry(&k).unwrap().unwrap().trackers, 1);
        t.untrack_entry(&k).unwrap();
        assert_eq!(t.remove_unused(&k), Some(true));
        check_structure(t);
    }

    /// The queue counts in milliseconds, an entry's life in nanoseconds: one that is due by the
    /// first and not by the second stays until it is.
    #[test]
    fn an_entry_lives_its_last_fraction_of_a_millisecond() {
        let t = int_table(4, Duration::from_millis(10));
        let k = StickKey::Integer(1);
        let at = |ns: u64| (t.epoch + Duration::from_nanos(ns), ns);
        let (now, now_ns) = at(1_900_000);
        drop(t.pin_or_insert_at(t.encode_key(&k).as_slice(), now, now_ns).unwrap());
        let purge = |ns| {
            let (now, now_ns) = at(ns);
            let shard = &t.shards[shard_for(t.encode_key(&k).as_slice())];
            t.purge_shard_locked(&mut shard.lock.write().unwrap(), now, now_ns, 10, false)
        };
        assert_eq!(purge(11_800_000), 0);
        assert_eq!(purge(11_900_000), 1);
        check_structure(&t);
    }

    /// Deleting an entry another thread has just let go of: the slot may be reused before the
    /// delete is over, and the nodes it removes must still be the deleted entry's.
    #[test]
    fn a_delete_racing_with_the_last_user_leaves_the_trees_whole() {
        // Two slots for five keys: a freed slot is taken again at once, by another shard's key.
        let t = int_table(2, Duration::ZERO);
        std::thread::scope(|s| {
            for tid in 0..8u64 {
                let t = &t;
                s.spawn(move || {
                    for i in 0..100_000u64 {
                        let k = StickKey::Integer((i * 7 + tid) % 5);
                        if tid % 2 == 0 {
                            let _ = t.touch(&k);
                        } else {
                            let _ = t.delete_entry(&k);
                        }
                    }
                });
            }
        });
        check_structure(&t);
    }

    /// An entry that starts being tracked while a full table looks for room stays: it would
    /// lose its `conn_cur`, which is how a connection limit is bypassed.
    #[test]
    fn an_entry_tracked_during_an_eviction_is_kept() {
        let t = int_table(8, Duration::ZERO);
        let lost = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for tid in 0..4u64 {
                let (t, lost) = (&t, &lost);
                s.spawn(move || {
                    let k = StickKey::Integer(tid);
                    for _ in 0..60_000 {
                        if t.track_entry(&k, false).is_ok() {
                            let gone = t.get_entry(&k).unwrap().is_none_or(|e| e.trackers == 0);
                            lost.fetch_add(gone.into(), Ordering::Relaxed);
                            t.untrack_entry(&k).unwrap();
                        }
                    }
                });
                s.spawn(move || {
                    for i in 0..60_000 {
                        let _ = t.touch(&StickKey::Integer(100 + tid * 1_000_000 + i));
                    }
                });
            }
        });
        assert_eq!(lost.load(Ordering::Relaxed), 0, "tracked entries evicted");
        check_structure(&t);
    }

    /// A purge leaves alone the entries that are not due, touched since their last one or not:
    /// it runs four times a second under each shard's lock.
    #[test]
    fn a_purge_does_not_requeue_what_is_not_due() {
        let t = int_table(64, Duration::from_secs(60));
        let k = StickKey::Integer(1);
        t.touch(&k).unwrap();
        let node = || {
            let g = t.shards[shard_for(t.encode_key(&k).as_slice())].lock.read().unwrap();
            let n = g.exps.first().unwrap();
            g.exps.key_of(n)
        };
        let before = node();
        std::thread::sleep(Duration::from_millis(5));
        t.touch(&k).unwrap();
        assert_eq!(t.purge_expired().unwrap(), 0);
        assert_eq!(node(), before, "requeued 60 s early");
    }

    /// The workers' timers purge a table once per period, not once each.
    #[test]
    fn one_worker_purges_per_period() {
        let t = int_table(64, Duration::from_millis(1));
        let period = Duration::from_millis(50);
        std::thread::sleep(period);
        t.touch(&StickKey::Integer(1)).unwrap();
        std::thread::sleep(Duration::from_millis(3));
        assert_eq!(t.purge_due(period).unwrap(), 1);
        t.touch(&StickKey::Integer(2)).unwrap();
        std::thread::sleep(Duration::from_millis(3));
        assert_eq!(t.purge_due(Duration::from_secs(60)).unwrap(), 0, "another worker has just done it");
        std::thread::sleep(period);
        assert_eq!(t.purge_due(period).unwrap(), 1);
    }

    /// The expiry order holds when the 32-bit millisecond clock of the table wraps (49.7 days).
    #[test]
    fn expiry_survives_the_wrap_of_the_clock() {
        let mut t = int_table(64, Duration::from_millis(80));
        t.epoch = Instant::now().checked_sub(Duration::from_millis((1 << 32) - 40)).unwrap();
        let old: Vec<u64> = (0..64).collect();
        let shard = |k: u64| shard_for(t.encode_key(&StickKey::Integer(k)).as_slice());
        let (a, b) = old.iter().flat_map(|&a| old.iter().map(move |&b| (a, b))).find(|&(a, b)| a < b && shard(a) == shard(b)).unwrap();
        t.touch(&StickKey::Integer(a)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        t.touch(&StickKey::Integer(b)).unwrap();
        assert_eq!(t.purge_expired().unwrap(), 1, "the entry from before the wrap is due");
        assert!(t.get_entry(&StickKey::Integer(b)).unwrap().is_some());
        check_structure(&t);
    }

    /// The size is the configured one, and a table nothing uses holds no slots.
    #[test]
    fn a_large_table_keeps_its_size_and_an_idle_one_no_slots() {
        let t = int_table(100_000_000, Duration::ZERO);
        assert_eq!(t.slab.cap, 100_000_000);
        assert!(t.slab.chunks.iter().all(|c| c.get().is_none()), "slots before the first entry");
    }

    #[test]
    fn test_stick_table_lru_eviction() {
        let config = StickTableConfig {
            name: "bounded_table".to_string(),
            key_type: KeyType::Integer,
            max_size: 2,
            expire: Duration::from_secs(60),
            ..Default::default()
        };
        let table = StickTable::new(config);
        let s0 = shard_for(StickKey::Integer(1).encode_cut(usize::MAX).as_slice());
        let mut same_shard = vec![StickKey::Integer(1)];
        let mut candidate = 2u64;
        while same_shard.len() < 3 {
            let k = StickKey::Integer(candidate);
            if shard_for(k.encode_cut(usize::MAX).as_slice()) == s0 {
                same_shard.push(k);
            }
            candidate += 1;
        }
        let [k1, k2, k3] = same_shard.try_into().unwrap();

        table.update_entry(&k1, |e| e.conn_cnt = 10).unwrap();
        std::thread::sleep(Duration::from_millis(2));
        table.update_entry(&k2, |e| e.conn_cnt = 20).unwrap();
        assert_eq!(table.len(), 2);

        // Touch k1 so k2 is the oldest in this shard.
        std::thread::sleep(Duration::from_millis(2));
        table.update_entry(&k1, |e| e.conn_cnt = 11).unwrap();

        // Insert k3 in the same shard -> must evict k2.
        table.update_entry(&k3, |e| e.conn_cnt = 30).unwrap();
        assert_eq!(table.len(), 2);

        assert!(table.get_entry(&k1).unwrap().is_some());
        assert!(table.get_entry(&k2).unwrap().is_none());
        assert!(table.get_entry(&k3).unwrap().is_some());
    }

    /// A request keeps the handle of an entry that is deleted meanwhile, and whose slot another
    /// key has by then: that key's entry loses nothing.
    #[test]
    fn a_stale_handle_leaves_the_new_entry_of_its_slot_alone() {
        let t = int_table(1, Duration::from_secs(60));
        let (old, new) = (StickKey::Integer(1), StickKey::Integer(2));
        let mut handle = None;
        t.touch_h(&old, &mut handle).unwrap();
        assert!(t.delete_entry(&old).unwrap());
        assert_eq!(t.gpc_op_h(&new, true, Gpc::Zero, GpcOp::Inc, &mut None), Some(1));
        assert_eq!(t.gpc_op_h(&old, false, Gpc::Zero, GpcOp::Inc, &mut handle), Some(0));
        assert_eq!(t.gpc_op_h(&new, true, Gpc::Zero, GpcOp::Inc, &mut None), Some(2));
        assert!(t.delete_entry(&new).unwrap());
        t.touch(&old).unwrap();
    }

    #[test]
    fn handle_hits_and_recovers_after_eviction() {
        let config = StickTableConfig {
            key_type: KeyType::Integer,
            max_size: 2,
            expire: Duration::from_secs(60),
            ..Default::default()
        };
        let table = StickTable::new(config);
        let s0 = shard_for(StickKey::Integer(1).encode_cut(usize::MAX).as_slice());
        let mut same_shard = vec![StickKey::Integer(1)];
        let mut c = 2u64;
        while same_shard.len() < 3 {
            let k = StickKey::Integer(c);
            if shard_for(k.encode_cut(usize::MAX).as_slice()) == s0 {
                same_shard.push(k);
            }
            c += 1;
        }
        let [k1, k2, k3] = same_shard.try_into().unwrap();

        let mut h1 = None;
        table.track_entry_h(&k1, false, &mut h1).unwrap();
        assert!(h1.is_some());
        table.record_request_h(&k1, 10, 20, &mut h1).unwrap();
        assert_eq!(table.gpc_op_h(&k1, true, Gpc::Zero, GpcOp::Inc, &mut h1), Some(1));
        assert_eq!(table.gpc_op_h(&k1, false, Gpc::Zero, GpcOp::Inc, &mut h1), Some(2));
        table.untrack_entry_h(&k1, h1).unwrap();

        std::thread::sleep(Duration::from_millis(2));
        table.touch(&k2).unwrap();
        std::thread::sleep(Duration::from_millis(2));
        // Inserting k3 when full evicts oldest untracked (k1 in s0, or another oldest if cursor differs);
        // deleting k1 explicitly guarantees stale handle recovery is tested.
        table.touch(&k3).unwrap();
        let _ = table.delete_entry(&k1);

        // Stale handle recovers seamlessly via key fallback and issues a fresh generation handle.
        let prev_h1 = h1;
        table.touch_h(&k1, &mut h1).unwrap();
        assert_ne!(h1, prev_h1);
        let mut h_lookup = None;
        assert_eq!(table.gpc_op_h(&k1, false, Gpc::Zero, GpcOp::Inc, &mut h_lookup), Some(1));
        assert!(h_lookup.is_some());
        assert_eq!(table.gpc_op_h(&StickKey::Integer(99999), false, Gpc::Zero, GpcOp::Inc, &mut None), Some(0));

        // Held EntryPin defers physical free across delete_entry / purge_expired until drop.
        let expiring = StickTable::new(StickTableConfig {
            key_type: KeyType::Integer,
            max_size: 4,
            expire: Duration::from_millis(5),
            ..Default::default()
        });
        let kp = StickKey::Integer(77);
        expiring.update_entry(&kp, |d| d.gpt0 = 42).unwrap();
        std::thread::sleep(Duration::from_millis(12));
        {
            let enc = expiring.encode_key(&kp);
            let _held = expiring.pin_existing(enc.as_slice()).unwrap().unwrap();
            assert_eq!(expiring.purge_expired().unwrap(), 0);
            assert!(expiring.delete_entry(&kp).unwrap());
            assert!(!expiring.slab.mark_unlinked(0, 999, &expiring.config));
            assert!(!expiring.slab.try_free_unlinked(0, 999, &expiring.config));
        }
        assert_eq!(expiring.len(), 0);
        let (_, spare_pin) = expiring
            .slab
            .alloc_pinned(0, 0, Instant::now(), &expiring.config)
            .unwrap();
        expiring.cancel_alloc(spare_pin);
        assert_eq!(expiring.len(), 0);
        expiring.touch(&kp).unwrap();
        let enc_kp = expiring.encode_key(&kp);
        let s_kp = shard_for(enc_kp.as_slice());
        let (dup_idx, dup_pin) = expiring
            .slab
            .alloc_pinned(s_kp, 0, Instant::now(), &expiring.config)
            .unwrap();
        let g = expiring.shards[s_kp].lock.write().unwrap();
        let resolved = expiring.finish_insert_locked(g, enc_kp.as_slice(), dup_idx, 0, dup_pin);
        drop(resolved);
        assert_eq!(expiring.len(), 1);
        expiring.delete_entry(&kp).unwrap();

        // Poisoned shard lock propagates StickTableError::LockPoisoned cleanly.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = expiring.shards[0].lock.write().unwrap();
            panic!("poison shard");
        }));
        assert!(matches!(expiring.clear(), Err(StickTableError::LockPoisoned(_))));
    }

    #[test]
    fn fast_atomic_methods_work_with_and_without_rates() {
        // Without rates: purely atomic fast paths.
        let no_rates = StickTable::new(StickTableConfig {
            key_type: KeyType::String,
            max_size: 8,
            track_conn_rate_ms: None,
            track_http_req_rate_ms: None,
            track_http_err_rate_ms: None,
            extra: StickExtra::default(),
            ..Default::default()
        });
        let k = StickKey::String("long_string_exceeding_inline_64_bytes_for_heap_key_fallback_coverage_test".into());
        no_rates.track_entry(&k, true).unwrap();
        no_rates.record_request(&k, 100, 200).unwrap();
        no_rates.add_bytes(&k, 10, 20).unwrap();
        no_rates.record_err(&k).unwrap();
        no_rates.record_fail(&k).unwrap();
        no_rates.record_glitches(&k, 3).unwrap();
        assert_eq!(no_rates.updt_conn_cnt(&k).unwrap(), 2);
        assert_eq!(no_rates.gpc_op(&k, true, Gpc::Zero, GpcOp::Add(2)), Some(2));
        assert_eq!(no_rates.gpc_op(&k, true, Gpc::Zero, GpcOp::Clr), Some(2));
        assert_eq!(no_rates.gpc_op(&k, true, Gpc::Zero, GpcOp::SetTag(7)), Some(7));
        no_rates.touch(&k).unwrap();
        no_rates.untrack_entry(&k).unwrap();
        let e = no_rates.get_entry(&k).unwrap().unwrap();
        assert_eq!(e.conn_cnt, 2);
        assert_eq!(e.sess_cnt, 1);
        assert_eq!(e.http_req_cnt, 1);
        assert_eq!(e.bytes_in_cnt, 110);
        assert_eq!(e.bytes_out_cnt, 220);
        assert_eq!(e.http_err_cnt, 1);
        assert_eq!(e.http_fail_cnt, 1);
        assert_eq!(e.glitch_cnt, 3);
        assert_eq!(e.conn_cur, 0);
        assert_eq!(e.trackers, 0);

        // With all rates enabled: exercises per-entry fine lock paths.
        let with_rates = StickTable::new(StickTableConfig {
            key_type: KeyType::Ip,
            max_size: 8,
            extra: StickExtra {
                sess_rate_ms: Some(10_000),
                bytes_in_rate_ms: Some(10_000),
                bytes_out_rate_ms: Some(10_000),
                http_fail_rate_ms: Some(10_000),
                glitch_rate_ms: Some(10_000),
                gpc0_rate_ms: Some(10_000),
                gpc1_rate_ms: Some(10_000),
                ..Default::default()
            },
            ..Default::default()
        });
        let kip = StickKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        with_rates.track_entry(&kip, true).unwrap();
        with_rates.record_request(&kip, 50, 60).unwrap();
        with_rates.add_bytes(&kip, 5, 6).unwrap();
        with_rates.record_err(&kip).unwrap();
        with_rates.record_fail(&kip).unwrap();
        with_rates.record_glitches(&kip, 2).unwrap();
        assert_eq!(with_rates.gpc_op(&kip, true, Gpc::Zero, GpcOp::Inc), Some(1));
        assert_eq!(with_rates.gpc_op(&kip, true, Gpc::One, GpcOp::Add(4)), Some(4));
        assert_eq!(with_rates.gpc_op(&kip, true, Gpc::One, GpcOp::Clr), Some(4));
        with_rates.untrack_entry(&kip).unwrap();
        let e2 = with_rates.get_entry(&kip).unwrap().unwrap();
        assert_eq!(e2.conn_rate.unwrap().rate(), 1);
        assert_eq!(e2.sess_rate.unwrap().rate(), 1);
        assert_eq!(e2.http_req_rate.unwrap().rate(), 1);
        assert_eq!(e2.bytes_in_rate.unwrap().rate(), 55);
        assert_eq!(e2.bytes_out_rate.unwrap().rate(), 66);
        assert_eq!(e2.http_err_rate.unwrap().rate(), 1);
        assert_eq!(e2.http_fail_rate.unwrap().rate(), 1);
        assert_eq!(e2.glitch_rate.unwrap().rate(), 2);
        assert_eq!(e2.gpc0_rate.unwrap().rate(), 1);

        // Zero-capacity table refuses inserts cleanly.
        let empty = StickTable::new(StickTableConfig { max_size: 0, ..Default::default() });
        assert!(matches!(empty.touch(&kip), Err(StickTableError::CapacityExceeded(0))));
    }

    /// Counters and tags are written where the table stores them: not elsewhere, nothing is
    /// created by a lookup-only write, and the legacy names reach the array's first elements.
    #[test]
    fn gpc_op_writes_what_the_table_stores() {
        let key = StickKey::Integer(1);
        let flags = TrackFlags { gpc0: true, gpt0: true, ..TrackFlags::default() };
        let legacy = StickTable::new(StickTableConfig {
            key_type: KeyType::Integer,
            flags,
            extra: StickExtra { gpc0_rate_ms: Some(1000), ..StickExtra::default() },
            ..Default::default()
        });
        assert_eq!(legacy.gpc_op(&key, false, Gpc::Zero, GpcOp::Inc), Some(0), "not created by a lookup");
        assert!(legacy.is_empty());
        assert_eq!(legacy.gpc_op(&key, true, Gpc::Zero, GpcOp::Add(5)), Some(5));
        assert_eq!(legacy.gpc_op(&key, true, Gpc::Zero, GpcOp::SetTag(9)), Some(9));
        assert_eq!(legacy.get_entry(&key).unwrap().unwrap().gpt0, 9);
        assert_eq!(legacy.gpc_op(&key, true, Gpc::Zero, GpcOp::Clr), Some(5));
        // gpc1, an array element and a tag one of them is not stored.
        assert_eq!(legacy.gpc_op(&key, true, Gpc::One, GpcOp::Inc), None);
        assert_eq!(legacy.gpc_op(&key, true, Gpc::Idx(0), GpcOp::Inc), None);
        assert_eq!(legacy.gpc_op(&key, true, Gpc::Idx(0), GpcOp::SetTag(1)), None);
        assert_eq!(legacy.gpc_op(&key, true, Gpc::One, GpcOp::SetTag(1)), None);
        let with_gpc1 = StickTable::new(StickTableConfig {
            key_type: KeyType::Integer,
            flags: TrackFlags { gpc1: true, ..TrackFlags::default() },
            ..Default::default()
        });
        assert_eq!(with_gpc1.gpc_op(&key, true, Gpc::One, GpcOp::SetTag(1)), None, "gpc1 is no tag");
        assert_eq!(with_gpc1.gpc_op(&key, true, Gpc::One, GpcOp::Inc), Some(1));
        assert_eq!(with_gpc1.gpc_op(&key, true, Gpc::One, GpcOp::Add(2)), Some(3));
        assert_eq!(with_gpc1.gpc_op(&key, true, Gpc::One, GpcOp::Clr), Some(3));
        let array = StickTable::new(StickTableConfig {
            key_type: KeyType::Integer,
            flags: TrackFlags::default(),
            extra: StickExtra { gpc_n: 2, gpt_n: 2, gpc_rate_n: 2, gpc_rate_ms: 1000, ..StickExtra::default() },
            ..Default::default()
        });
        assert_eq!(array.gpc_op(&key, true, Gpc::Zero, GpcOp::Inc), Some(1), "gpc0 is element 0");
        assert_eq!(array.gpc_op(&key, true, Gpc::One, GpcOp::Add(3)), Some(3), "gpc1 is element 1");
        assert_eq!(array.gpc_op(&key, true, Gpc::Zero, GpcOp::SetTag(4)), Some(4), "gpt0 is element 0");
        let e = array.get_entry(&key).unwrap().unwrap();
        assert_eq!((e.gpc.clone(), e.gpt.clone()), (vec![1, 3], vec![4, 0]));
        assert_eq!(e.gpc_rate[1].rate(), 3);
        assert_eq!(array.gpc_op(&key, true, Gpc::Idx(2), GpcOp::Inc), None, "past the end");
        // A stored scalar rate moves without the scalar counter: the rate ticks, the counter
        // does not, and the value is the rate's current one (`HAProxy`'s `action_inc_gpc0`).
        let rate_only = StickTable::new(StickTableConfig {
            key_type: KeyType::Integer,
            flags: TrackFlags::default(),
            extra: StickExtra {
                gpc0_rate_ms: Some(1000),
                gpc1_rate_ms: Some(1000),
                ..StickExtra::default()
            },
            ..Default::default()
        });
        assert_eq!(rate_only.gpc_op(&key, true, Gpc::Zero, GpcOp::Inc), Some(1), "the rate's value");
        assert_eq!(rate_only.gpc_op(&key, true, Gpc::Zero, GpcOp::Add(2)), Some(3), "the rate's value");
        assert_eq!(rate_only.gpc_op(&key, true, Gpc::One, GpcOp::Inc), Some(1));
        let e = rate_only.get_entry(&key).unwrap().unwrap();
        assert_eq!((e.gpc0, e.gpc1), (0, 0), "the counters are not stored");
        assert_eq!(e.gpc0_rate.as_ref().unwrap().rate(), 3);
        assert_eq!(e.gpc1_rate.as_ref().unwrap().rate(), 1);
        // No counter, no rate: nothing happens.
        assert_eq!(rate_only.gpc_op(&key, true, Gpc::Idx(0), GpcOp::Inc), None);
    }

    /// A table that stores `gpt(<n>)` and no `gpc` array: the tag write must not index the
    /// (empty) counter array (`http-response sc-set-gpt(1,0)` on `store gpt(2)` panicked).
    #[test]
    fn gpc_op_sets_a_tag_of_a_table_with_no_gpc_array() {
        let key = StickKey::Integer(1);
        let tags = StickTable::new(StickTableConfig {
            key_type: KeyType::Integer,
            flags: TrackFlags::default(),
            extra: StickExtra { gpt_n: 2, ..StickExtra::default() },
            ..Default::default()
        });
        assert_eq!(tags.gpc_op(&key, true, Gpc::Idx(1), GpcOp::SetTag(5)), Some(5));
        assert_eq!(tags.get_entry(&key).unwrap().unwrap().gpt, vec![0, 5]);
    }

    /// The conversions measured on `HAProxy` 3.5-dev8-885761-29 (see `tests/stick_key_types.rs`
    /// in `alcyon-rt` for the traffic they were measured with).
    #[test]
    fn coerce_key_converts_to_the_type_of_the_table() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let v4 = |a: [u8; 4]| StickKey::Ip(IpAddr::V4(Ipv4Addr::from(a)));
        let s = |t: &str| StickKey::String(t.into());
        // Same type: unchanged.
        assert_eq!(coerce_key(KeyType::Integer, StickKey::Integer(7)), Some(StickKey::Integer(7)));
        // To a string table: an integer is its decimal text, an address its text.
        assert_eq!(coerce_key(KeyType::String, StickKey::Integer(1)), Some(s("1")));
        assert_eq!(coerce_key(KeyType::String, v4([127, 0, 0, 1])), Some(s("127.0.0.1")));
        // To an integer table: a string is its leading number (0 without one); an address has no cast.
        assert_eq!(coerce_key(KeyType::Integer, s("2")), Some(StickKey::Integer(2)));
        assert_eq!(coerce_key(KeyType::Integer, s("abc")), Some(StickKey::Integer(0)));
        assert_eq!(coerce_key(KeyType::Integer, s("12ab")), Some(StickKey::Integer(12)));
        assert_eq!(coerce_key(KeyType::Integer, v4([1, 2, 3, 4])), None);
        // To an ip table: the 32 bits of an integer, a dotted string; not a binary of another length.
        assert_eq!(coerce_key(KeyType::Ip, StickKey::Integer(3)), Some(v4([0, 0, 0, 3])));
        assert_eq!(coerce_key(KeyType::Ip, s("10.0.0.9")), Some(v4([10, 0, 0, 9])));
        assert_eq!(coerce_key(KeyType::Ip, s("nope")), None);
        assert_eq!(coerce_key(KeyType::Ip, StickKey::Binary(vec![1, 2, 3])), None);
        // To an ipv6 table: an IPv4 address is mapped; a dotted string is not an IPv6 address.
        let mapped = StickKey::Ip(IpAddr::V6(Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1])));
        assert_eq!(coerce_key(KeyType::Ipv6, v4([127, 0, 0, 1])), Some(mapped));
        assert_eq!(coerce_key(KeyType::Ipv6, s("10.0.0.11")), None);
        assert!(coerce_key(KeyType::Ipv6, s("2001:db8::1")).is_some());
        // An IPv4-mapped IPv6 address is an IPv4 key for an `ip` table.
        let mapped_v6 = |last: [u8; 4]| {
            StickKey::Ip(IpAddr::V6(Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, last[0], last[1], last[2], last[3]])))
        };
        assert_eq!(coerce_key(KeyType::Ip, mapped_v6([1, 2, 3, 4])), Some(v4([1, 2, 3, 4])));
        // So are `::a.b.c.d`, `::1` with them, and the address of a 6to4 network (`v6tov4`;
        // measured on 3.6-dev1).
        let v6 = |t: &str| StickKey::Ip(IpAddr::V6(t.parse().unwrap()));
        assert_eq!(coerce_key(KeyType::Ip, v6("::1")), Some(v4([0, 0, 0, 1])));
        assert_eq!(coerce_key(KeyType::Ip, v6("::1.2.3.4")), Some(v4([1, 2, 3, 4])));
        assert_eq!(coerce_key(KeyType::Ip, v6("2002:102:304::1")), Some(v4([1, 2, 3, 4])));
        assert_eq!(coerce_key(KeyType::Ip, v6("2001:db8::1")), None);
        // An integer or 16 raw bytes make an ipv6 key.
        assert_eq!(coerce_key(KeyType::Ipv6, StickKey::Integer(0x0a00_0001)), Some(mapped_v6([10, 0, 0, 1])));
        assert_eq!(
            coerce_key(KeyType::Ipv6, StickKey::Binary(vec![0; 16])),
            Some(StickKey::Ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)))
        );
        assert_eq!(coerce_key(KeyType::Ipv6, StickKey::Binary(vec![0; 4])), None);
        // Binary to a string table is its text.
        assert_eq!(coerce_key(KeyType::String, StickKey::Binary(b"abc".to_vec())), Some(s("abc")));
        assert_eq!(
            coerce_key(KeyType::Binary, StickKey::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            Some(StickKey::Binary(Ipv6Addr::LOCALHOST.octets().to_vec()))
        );
        // To a binary table: text bytes, never the text of an integer; an address's octets.
        assert_eq!(coerce_key(KeyType::Binary, s("4")), Some(StickKey::Binary(vec![b'4'])));
        assert_ne!(coerce_key(KeyType::Binary, StickKey::Integer(7)), Some(StickKey::Binary(vec![b'7'])));
        assert_eq!(coerce_key(KeyType::Binary, v4([1, 2, 3, 4])), Some(StickKey::Binary(vec![1, 2, 3, 4])));
    }
}
