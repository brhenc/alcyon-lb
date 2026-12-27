// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a table shared with peers keeps besides its entries (T681): which entries changed
//! here since they were last sent, in an order each peer walks at its own pace; and the way in
//! for what a peer teaches.
//!
//! **Marking.** A request thread that changed an entry sets [`PENDING`] on its slot. When it was
//! clear, the slot is pushed on the *stack* of its shard: one compare-and-swap, linked through
//! the slots, so it neither allocates nor overflows. An entry that changes a thousand times
//! between two sends is pushed once.
//!
//! **Order.** [`StickTable::collect`] moves a shard's stack to its *log*, where every entry has
//! one position, the newest last. A peer keeps the last position it was sent and asks for those
//! after it, several at a time ([`StickTable::changes`]). Each shard counts its positions for
//! itself: nothing is shared between two shards. A shard with nothing new is passed without its
//! lock: [`SyncShard::last`] tells.
//!
//! **No change is lost.** The thread writes the counters, then sets `PENDING`; the sender clears
//! `PENDING`, then reads the counters. Both are read-modify-writes of one word, so they are
//! ordered: either the sender sees the thread's counters, or the thread finds `PENDING` clear
//! and pushes the entry again. Hence the one rule for the users of this module: **a peer's
//! position moves past an entry only by reading it** ([`SharedEntry::read`]), or `PENDING` could
//! stay set on an entry nobody is going to send. And as one peer's sender may clear it before the
//! entry has its new position, [`UNFILED`] is what has [`StickTable::collect`] give it one.
//!
//! **Lives of a slot.** A slot goes on the stack of the shard its key is in, and may be freed and
//! hold a key of another shard before that stack is collected: [`STACKED`] therefore belongs to
//! the slot and outlives the entry, and a slot found on the wrong stack is passed on. An entry
//! stops being live under the lock of its shard's log, which takes it out of the log: every
//! position in a log is that of a live entry.

use super::{
    map_lock_err, shard_for, state_gen, EntryFine, EntryHandle, EntryPin, KeyType, SlotSlab, StickKey, StickSlot, StickTable, StickTableError, LIVE_BIT, NO_NODE,
    NO_SERVER_ID, SHARDS,
};
use crate::entry::KeyBytes;
use crate::rate::SlidingRate;
use crate::server_key::KeyId;
#[cfg(loom)]
use crate::sync_types::Poison as _;
use crate::sync_types::{AtomicBool, AtomicU32, AtomicU64, Mutex, MutexGuard};
use alcyon_peers::data::{DataType, DictRef, Rate, Value, TYPES};
use alcyon_peers::table::{Key, KeyType as WireKeyType, Stored};
use alcyon_peers::wire::Malformed;
use ebtree::Eb32Tree;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// The entry changed here since it was last read for a peer.
const PENDING: u32 = 1;
/// The slot is on a stack.
const STACKED: u32 = 2;
/// The entry changed and has no position for that yet. Not the same as [`PENDING`], which any
/// peer that reads the entry clears: the others have yet to be sent it.
const UNFILED: u32 = 4;

/// What a slot holds for [`SyncState`].
#[derive(Debug)]
pub(super) struct SlotSync {
    flags: AtomicU32,
    /// The next slot of the stack; written by whoever set [`STACKED`].
    next: AtomicU32,
    /// The entry's node in its shard's log, under the log's lock.
    node: AtomicU32,
}

impl SlotSync {
    pub(super) fn new() -> Self {
        Self { flags: AtomicU32::new(0), next: AtomicU32::new(NO_NODE), node: AtomicU32::new(NO_NODE) }
    }

    /// The slot is about to hold a new entry, which has not changed yet. It may still be stacked.
    pub(super) fn reset(&self) {
        self.flags.fetch_and(!(PENDING | UNFILED), Ordering::AcqRel);
    }
}

#[repr(align(64))]
#[derive(Debug)]
struct SyncShard {
    /// The last slot pushed.
    stack: AtomicU32,
    /// The sender was told there is something to collect here, and has not started to.
    told: AtomicBool,
    /// The last position of the log, or [`FILING`].
    last: AtomicU64,
    /// The last entry a peer sent for this shard was new here, so the next one may be: a lesson is
    /// mostly one or the other. Only a guess, which decides where [`StickTable::learn`] begins.
    fresh: AtomicBool,
    log: Mutex<Log>,
}

/// The stack was taken and is not in the log yet: only the lock tells the last position. A peer
/// that finds the stack empty would otherwise take it that nothing changed, and sleep.
const FILING: u64 = u64::MAX;

#[derive(Debug)]
struct Log {
    /// Slots by the low 32 bits of their position, which tell it whole: it is at most `window`
    /// and a bit behind `last`.
    order: Eb32Tree,
    last: u64,
    window: u64,
}

/// An entry this far behind the last position takes a new one: it is sent once more to peers that
/// have it.
const WINDOW: u64 = 1 << 31;

#[cfg(test)]
mod tests;

type Wake = Box<dyn Fn(usize) + Send + Sync>;

pub(super) struct SyncState {
    /// The values of an entry in wire order: the type, and which one of an array.
    values: Box<[(DataType, usize)]>,
    shards: Box<[SyncShard]>,
    wake: OnceLock<Wake>,
}

impl std::fmt::Debug for SyncState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncState").field("shards", &self.shards).finish_non_exhaustive()
    }
}

impl SyncState {
    fn new(first: u64, window: u64, stored: Stored) -> Self {
        let shard = || SyncShard {
            stack: AtomicU32::new(NO_NODE),
            told: AtomicBool::new(false),
            last: AtomicU64::new(first),
            fresh: AtomicBool::new(false),
            log: Mutex::new(Log { order: Eb32Tree::with_capacity(0), last: first, window }),
        };
        let values = DataType::ALL.into_iter().flat_map(|d| (0..stored.elements(d) as usize).map(move |i| (d, i))).collect();
        Self { values, shards: (0..SHARDS).map(|_| shard()).collect(), wake: OnceLock::new() }
    }

    /// Whether a panic unwound through a change of a log: a change may be missing from it.
    pub(super) fn is_poisoned(&self) -> bool {
        self.shards.iter().any(|s| s.log.is_poisoned())
    }

    fn log(&self, shard: usize) -> MutexGuard<'_, Log> {
        // After a panic under the lock the process aborts ([`Self::is_poisoned`]); until it
        // does, others may still read the log.
        self.shards[shard].log.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The entry of `slot`, which the caller has pinned, was changed by this process.
    #[inline]
    pub(super) fn mark(&self, idx: u32, slot: &StickSlot) {
        if slot.sync.flags.fetch_or(PENDING | UNFILED, Ordering::AcqRel) & PENDING == 0 {
            self.push(idx, slot);
        }
    }

    fn push(&self, idx: u32, slot: &StickSlot) {
        if slot.sync.flags.fetch_or(STACKED, Ordering::AcqRel) & STACKED != 0 {
            return;
        }
        let shard = usize::from(slot.shard_idx.load(Ordering::Relaxed));
        let SyncShard { stack, told, .. } = &self.shards[shard];
        let mut head = stack.load(Ordering::Relaxed);
        loop {
            slot.sync.next.store(head, Ordering::Relaxed);
            match stack.compare_exchange_weak(head, idx, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => head = now,
            }
        }
        if !told.swap(true, Ordering::AcqRel) {
            if let Some(wake) = self.wake.get() {
                wake(shard);
            }
        }
    }

    /// Runs `unlink`, which ends the life of an entry of `shard`; when it did (`true`), the entry
    /// leaves the log.
    pub(super) fn unlinking(&self, shard: usize, slot: &StickSlot, unlink: impl FnOnce() -> bool) -> bool {
        let mut log = self.log(shard);
        // Read first: the slot may be another entry's as soon as it is unlinked. Only this lock's
        // holder changes the node of an entry of this shard.
        let node = slot.sync.node.load(Ordering::Relaxed);
        if node != NO_NODE {
            slot.sync.node.store(NO_NODE, Ordering::Relaxed);
        }
        let unlinked = unlink();
        if node != NO_NODE {
            if unlinked {
                log.order.delete(node);
            } else {
                slot.sync.node.store(node, Ordering::Relaxed);
            }
        }
        unlinked
    }

    fn collect(&self, shard: usize, slab: &SlotSlab) {
        let SyncShard { stack, last, .. } = &self.shards[shard];
        // With the exchange below: whoever sees it empty sees `FILING`, or what came after.
        if stack.load(Ordering::Acquire) == NO_NODE {
            return;
        }
        let mut log = self.log(shard);
        last.store(FILING, Ordering::Relaxed);
        // Oldest first: the links are turned round while the slots are still stacked, which keeps
        // everyone else off them.
        let mut idx = stack.swap(NO_NODE, Ordering::AcqRel);
        let mut oldest = NO_NODE;
        while let Some(slot) = slab.slot_if_inited(idx) {
            let next = slot.sync.next.swap(oldest, Ordering::Relaxed);
            oldest = idx;
            idx = next;
        }
        idx = oldest;
        while let Some(slot) = slab.slot_if_inited(idx) {
            let this = idx;
            idx = slot.sync.next.load(Ordering::Relaxed);
            let flags = slot.sync.flags.fetch_and(!STACKED, Ordering::AcqRel);
            // The slot may be pushed again from here on.
            let state = slot.state.load(Ordering::Acquire);
            if flags & UNFILED == 0 || state & LIVE_BIT == 0 {
                continue;
            }
            let here = usize::from(slot.shard_idx.load(Ordering::Acquire)) == shard;
            // The same entry before and after its shard was read: that is its shard.
            if !here || (slot.state.load(Ordering::Acquire) ^ state) & !u64::from(u32::MAX) != 0 {
                self.push(this, slot);
                continue;
            }
            // Live in this shard, and so until the lock is released. A change from before this is
            // in what is read at the new position.
            slot.sync.flags.fetch_and(!UNFILED, Ordering::AcqRel);
            log.append(this, slot);
        }
        while let Some((node, old)) = log.outdated() {
            let Some(slot) = slab.slot_if_inited(old) else { break };
            debug_assert_eq!(slot.sync.node.load(Ordering::Relaxed), node);
            log.append(old, slot);
        }
        last.store(log.last, Ordering::Release);
    }

    /// The last position of `shard`.
    fn last(&self, shard: usize) -> u64 {
        match self.shards[shard].last.load(Ordering::Acquire) {
            FILING => self.log(shard).last,
            last => last,
        }
    }
}

impl Log {
    /// Gives the entry of `slot` the last position.
    fn append(&mut self, idx: u32, slot: &StickSlot) {
        let node = slot.sync.node.load(Ordering::Relaxed);
        if node != NO_NODE {
            self.order.delete(node);
        }
        self.last += 1;
        slot.sync.node.store(self.order.insert(low(self.last), idx), Ordering::Relaxed);
    }

    /// The first node after `after`, going round, and how far it is behind the last position.
    fn after(&self, after: u64) -> Option<(u32, u64)> {
        let node = self.order.lookup_ge(low(after).wrapping_add(1)).or_else(|| self.order.first())?;
        Some((node, low(self.last).wrapping_sub(self.order.key_of(node)).into()))
    }

    /// The oldest node and its slot, when it is about to be out of reach.
    fn outdated(&self) -> Option<(u32, u32)> {
        let (node, behind) = self.after(self.last)?;
        (behind > self.window).then(|| (node, self.order.data_of(node)))
    }

    /// The positions after `after` and their slots, in order.
    fn from(&self, after: u64) -> impl Iterator<Item = (u64, u32)> + '_ {
        // Nothing is further behind, and the low bits would not tell.
        let mut after = after.max(self.last.saturating_sub(self.window + 1));
        let mut node = self.after(after).map(|(node, _)| node);
        std::iter::from_fn(move || {
            let this = node?;
            let behind = low(self.last).wrapping_sub(self.order.key_of(this));
            let position = self.last.checked_sub(behind.into()).filter(|&p| p > after)?;
            after = position;
            node = self.order.next(this).or_else(|| self.order.first());
            Some((position, self.order.data_of(this)))
        })
    }
}

#[allow(clippy::cast_possible_truncation)]
fn low(position: u64) -> u32 {
    position as u32
}

/// An entry that changed, by its position in its shard's log.
#[derive(Debug, Clone, Copy)]
pub struct Change {
    pub position: u64,
    entry: EntryHandle,
}

/// An entry to send. Holding it does not keep the entry from changing.
pub struct SharedEntry<'a> {
    table: &'a StickTable,
    pin: EntryPin<'a>,
}

impl StickTable {
    /// The table shared with peers: it remembers which entries changed.
    #[must_use]
    pub fn with_sync(self) -> Self {
        self.with_sync_from(0, WINDOW)
    }

    fn with_sync_from(mut self, first: u64, window: u64) -> Self {
        // An entry learned with little time left was last updated long ago, maybe before the
        // table existed.
        self.epoch = self.epoch.checked_sub(self.config.expire).unwrap_or(self.epoch);
        self.sync = Some(Box::new(SyncState::new(first, window, self.stored())));
        self
    }

    /// How many shards the changes are kept by.
    pub const SYNC_SHARDS: usize = SHARDS;

    /// Has `wake` called with the shard of an entry that changes, once until [`Self::heard`] for
    /// that shard. It is called on the request path, by any thread and maybe under a lock of the table: it must not use the table.
    /// Only the first call counts.
    pub fn on_change(&self, wake: impl Fn(usize) + Send + Sync + 'static) {
        if let Some(sync) = &self.sync {
            let _ = sync.wake.set(Box::new(wake));
        }
    }

    /// The sender is about to collect the changes of `shard`: the next one wakes it again.
    pub fn heard(&self, shard: usize) {
        if let Some(sync) = &self.sync {
            sync.shards[shard].told.swap(false, Ordering::AcqRel);
        }
    }

    /// Gives the entries of `shard` that changed their place after all the others. Returns the
    /// last position.
    pub fn collect(&self, shard: usize) -> u64 {
        let Some(sync) = &self.sync else { return 0 };
        sync.collect(shard, &self.slab);
        sync.last(shard)
    }

    /// Fills `changes` with the first `max` entries of `shard` that changed after position
    /// `after`, in order; a peer that was sent nothing yet is at 0. Returns the position a peer
    /// is at once it has read them all, or `None` when there are more.
    pub fn changes(&self, shard: usize, after: u64, max: usize, changes: &mut Vec<Change>) -> Option<u64> {
        changes.clear();
        let sync = self.sync.as_ref()?;
        if self.collect(shard) <= after {
            return Some(after);
        }
        let log = sync.log(shard);
        let mut from = log.from(after);
        for (position, slot) in from.by_ref().take(max) {
            // Live, as all that is in the log.
            let gen = state_gen(self.slab.slot_if_inited(slot)?.state.load(Ordering::Acquire));
            changes.push(Change { position, entry: EntryHandle { slot, gen } });
        }
        from.next().is_none().then_some(log.last)
    }

    /// The entry of `change`, unless it is gone.
    #[must_use]
    pub fn changed(&self, change: &Change) -> Option<SharedEntry<'_>> {
        Some(SharedEntry { table: self, pin: self.slab.try_pin_handle(change.entry)? })
    }

    /// The first entry at or after `from`, and where to go on: a walk over the whole table, for
    /// a peer that asks for all of it. An entry created meanwhile may be missed; it changed, so
    /// it has a position after those the walk began with.
    #[must_use]
    pub fn next_entry(&self, from: u32) -> Option<(u32, SharedEntry<'_>)> {
        self.next_entry_of(from, 0, 1)
    }

    /// The same for one of `lanes` that share the shards out: shard `s` is for lane `s % lanes`.
    #[must_use]
    pub fn next_entry_of(&self, from: u32, lane: usize, lanes: usize) -> Option<(u32, SharedEntry<'_>)> {
        let high = u32::try_from(self.slab.high_water()).unwrap_or(u32::MAX);
        (from..high).find_map(|i| {
            let slot = self.slab.slot_if_inited(i)?;
            let ours = || usize::from(slot.shard_idx.load(Ordering::Acquire)) % lanes == lane;
            // The slot may become another entry's until it is pinned.
            let pin = if ours() { self.slab.try_pin_live(i)? } else { return None };
            ours().then_some((i + 1, SharedEntry { table: self, pin }))
        })
    }

    /// What the table stores, as a definition announces it.
    #[must_use]
    pub fn stored(&self) -> Stored {
        let elements = |d: DataType| {
            let x = &self.config.extra;
            u32::try_from(match d {
                DataType::Gpt => x.gpt_n,
                DataType::Gpc => x.gpc_n,
                DataType::GpcRate => x.gpc_rate_n,
                _ => 1,
            })
            .unwrap_or(u32::MAX)
        };
        DataType::ALL.into_iter().filter(|&d| self.stores(d)).fold(Stored::NONE, |s, d| s.with(d, elements(d)))
    }

    fn stores(&self, data: DataType) -> bool {
        let (f, x) = (self.config.flags, &self.config.extra);
        match data {
            DataType::ServerId => f.server_id,
            DataType::Gpt0 => f.gpt0 && x.gpt_n == 0,
            DataType::Gpc0 => f.gpc0 && x.gpc_n == 0,
            DataType::ConnCnt => f.conn_cnt,
            DataType::ConnCur => f.conn_cur,
            DataType::SessCnt => f.sess_cnt,
            DataType::HttpReqCnt => f.http_req_cnt,
            DataType::HttpErrCnt => f.http_err_cnt,
            DataType::BytesInCnt => f.bytes_in_cnt,
            DataType::BytesOutCnt => f.bytes_out_cnt,
            DataType::Gpc1 => f.gpc1 && x.gpc_n == 0,
            DataType::HttpFailCnt => f.http_fail_cnt,
            DataType::GlitchCnt => f.glitch_cnt,
            DataType::Gpt => x.gpt_n > 0,
            DataType::Gpc => x.gpc_n > 0,
            DataType::ServerKey => x.server_key.is_some(),
            _ => self.period(data).is_some(),
        }
    }

    fn period(&self, data: DataType) -> Option<u64> {
        let (c, x) = (&self.config, &self.config.extra);
        match data {
            DataType::Gpc0Rate => x.gpc0_rate_ms,
            DataType::ConnRate => c.track_conn_rate_ms,
            DataType::SessRate => x.sess_rate_ms,
            DataType::HttpReqRate => c.track_http_req_rate_ms,
            DataType::HttpErrRate => c.track_http_err_rate_ms,
            DataType::BytesInRate => x.bytes_in_rate_ms,
            DataType::BytesOutRate => x.bytes_out_rate_ms,
            DataType::Gpc1Rate => x.gpc1_rate_ms,
            DataType::HttpFailRate => x.http_fail_rate_ms,
            DataType::GlitchRate => x.glitch_rate_ms,
            DataType::GpcRate => (x.gpc_rate_n > 0).then_some(x.gpc_rate_ms),
            _ => None,
        }
    }

    /// The period of each rate the table stores, 0 for the other types.
    #[must_use]
    pub fn periods(&self) -> [u32; TYPES] {
        DataType::ALL.map(|d| self.period(d).map_or(0, |ms| u32::try_from(ms).unwrap_or(u32::MAX)))
    }

    /// How long an entry is kept, as a definition announces it: 0 for ever.
    #[must_use]
    pub fn expire_ms(&self) -> u32 {
        u32::try_from(self.config.expire.as_millis()).unwrap_or(u32::MAX)
    }

    /// The type and the size of the keys, as a definition announces them.
    #[must_use]
    pub fn wire_key(&self) -> (WireKeyType, u32) {
        let len = u32::try_from(self.key_len).unwrap_or(u32::MAX);
        match self.config.key_type {
            KeyType::Ip => (WireKeyType::Ipv4, 4),
            KeyType::Ipv6 => (WireKeyType::Ipv6, 16),
            KeyType::Integer => (WireKeyType::Integer, 4),
            KeyType::String => (WireKeyType::String, len.saturating_add(1)),
            KeyType::Binary => (WireKeyType::Binary, len),
        }
    }

    /// Stores what a peer sent: every value replaces the entry's own, but those that only mean
    /// something where they were counted. The entry does not become one that changed here.
    /// The number of a `server_key` is the one it has in this process ([`KeyId`]).
    /// `expire_ms` is the time it has left, the table's own when absent and at most that.
    /// An entry that is there for longer stays for longer: `HAProxy` leaves it where it is among
    /// its expiries, and finds it until then.
    ///
    /// # Errors
    /// The values are truncated ([`LearnError::Malformed`]; those before are stored), or the
    /// table has no room.
    pub fn learn<'v>(
        &self,
        key: Key<'_>,
        expire_ms: Option<u32>,
        values: impl IntoIterator<Item = Result<(DataType, u32, Value<'v>), Malformed>>,
    ) -> Result<(), LearnError> {
        let key = match (self.config.key_type, key) {
            // Most strings, without making a `String` of them.
            (KeyType::String, Key::Bytes(text)) if text.is_ascii() => self.encode_ascii(text),
            _ => self.encode_key(&self.key_from_wire(key).ok_or(LearnError::Key)?),
        };
        let (now, now_ns) = self.now_pair();
        let left = expire_ms.map_or(self.config.expire, |ms| Duration::from_millis(ms.into()).min(self.config.expire));
        let elapsed = u64::try_from(self.config.expire.saturating_sub(left).as_nanos()).unwrap_or(u64::MAX);
        let updated_ns = now_ns.saturating_sub(elapsed);
        // A new entry takes its place among the expiries from `updated_ns`; one that is there
        // keeps its own until the purge comes to it, as in `HAProxy`.
        let pin = self.pin_learned(key.as_slice(), now, updated_ns).map_err(LearnError::Table)?;
        let slot = pin.slot();
        let mut fine = slot.fine.lock().unwrap_or_else(PoisonError::into_inner);
        let mut result = Ok(());
        for value in values {
            let Ok((data, element, value)) = value else {
                result = Err(LearnError::Malformed);
                break;
            };
            if !data.is_local() && self.stores(data) {
                store(slot, fine.as_deref_mut(), now, data, element as usize, value);
            }
        }
        // Never sooner than it would have: the peer's copy may be older than what is here.
        slot.last_touch_ns.fetch_max(updated_ns, Ordering::AcqRel);
        result
    }

    /// [`Self::pin_or_insert_at`] for a peer's entry. A new one is not looked for before it is
    /// inserted, when the one before it was new too.
    fn pin_learned(&self, enc_key: &[u8], now: Instant, now_ns: u64) -> Result<EntryPin<'_>, StickTableError> {
        let shard = shard_for(enc_key);
        let unknown = AtomicBool::new(false);
        let fresh = self.sync.as_ref().map_or(&unknown, |s| &s.shards[shard].fresh);
        if !fresh.load(Ordering::Relaxed) {
            if let Some(pin) = self.pin_existing(enc_key)? {
                return Ok(pin);
            }
            fresh.store(true, Ordering::Relaxed);
        }
        let Some((idx, pin)) = self.slab.alloc_pinned(shard, now_ns, now, &self.config) else {
            // Full: whether another entry has to go depends on whether this one is there.
            return self.pin_or_insert_at(enc_key, now, now_ns);
        };
        let guard = self.shards[shard].lock.write().map_err(map_lock_err)?;
        let pin = self.finish_insert_locked(guard, enc_key, idx, now_ns, pin);
        if pin.idx != idx {
            fresh.store(false, Ordering::Relaxed);
        }
        Ok(pin)
    }

    /// Hands over `key` as the protocol has it.
    pub fn with_wire_key<R>(&self, key: &StickKey, f: impl FnOnce(Key<'_>) -> R) -> Option<R> {
        self.key_to_wire(&self.encode_key(key), f)
    }

    fn key_to_wire<R>(&self, key: &KeyBytes, f: impl FnOnce(Key<'_>) -> R) -> Option<R> {
        // After the byte that tells the key types apart.
        let bytes = key.as_slice().get(1..)?;
        Some(match self.config.key_type {
            // Kept on 32 bits by the protocol.
            KeyType::Integer => f(Key::Integer(u32::from_be_bytes(*bytes.last_chunk()?))),
            KeyType::Binary if bytes.len() < self.key_len && self.key_len < usize::MAX => {
                let mut padded = bytes.to_vec();
                padded.resize(self.key_len, 0);
                f(Key::Bytes(&padded))
            }
            _ => f(Key::Bytes(bytes)),
        })
    }

    fn key_from_wire(&self, key: Key<'_>) -> Option<StickKey> {
        Some(match (self.config.key_type, key) {
            (KeyType::Integer, Key::Integer(v)) => StickKey::Integer(v.into()),
            (KeyType::Ip, Key::Bytes(b)) => StickKey::Ip(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
            (KeyType::Ipv6, Key::Bytes(b)) => StickKey::Ip(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
            (KeyType::String, Key::Bytes(b)) => StickKey::String(String::from_utf8_lossy(b).into_owned()),
            (KeyType::Binary, Key::Bytes(b)) => StickKey::Binary(b.to_vec()),
            _ => return None,
        })
    }
}

/// Why an update was not stored.
#[derive(Debug, thiserror::Error)]
pub enum LearnError {
    #[error("the update is truncated")]
    Malformed,
    #[error("the key is not one of this table's")]
    Key,
    #[error(transparent)]
    Table(StickTableError),
}

impl SharedEntry<'_> {
    /// Hands the entry over as it is now: its key, the time it has left and its values in wire
    /// order. `None` when it is gone or has expired. The number of a `server_key` is the one it
    /// has in this process ([`KeyId`]), and it comes without its string. Whatever changes from here on is a new
    /// change.
    pub fn read<R>(&self, send: impl FnOnce(Key<'_>, u32, &mut dyn Iterator<Item = Value<'static>>) -> R) -> Option<R> {
        let slot = self.pin.slot();
        slot.sync.flags.fetch_and(!PENDING, Ordering::AcqRel);
        #[cfg(test)]
        super::tests::after_pending_cleared();
        let (now, now_ns) = self.table.now_pair();
        let touched_ns = slot.last_touch_ns.load(Ordering::Acquire);
        if self.table.is_expired_ns(now, touched_ns) {
            return None;
        }
        let left = self.table.config.expire.saturating_sub(Duration::from_nanos(now_ns.saturating_sub(touched_ns)));
        let key = self.key()?;
        let fine = slot.fine.lock().unwrap_or_else(PoisonError::into_inner);
        let stored = &self.table.sync.as_ref()?.values;
        let mut values = stored.iter().map(|&(d, i)| load(slot, fine.as_deref(), now, d, i));
        self.table.key_to_wire(&key, |key| send(key, u32::try_from(left.as_millis()).unwrap_or(u32::MAX), &mut values))
    }

    fn key(&self) -> Option<KeyBytes> {
        let slot = self.pin.slot();
        let shard = self.table.shards[usize::from(slot.shard_idx.load(Ordering::Acquire))].lock.read().ok()?;
        // Pinned, the slot keeps its entry; unlinked, the entry has no key any more.
        if slot.state.load(Ordering::Acquire) & LIVE_BIT == 0 {
            return None;
        }
        let node = slot.key_node.load(Ordering::Relaxed);
        (node != NO_NODE).then(|| KeyBytes::from_encoded(shard.keys.key_of(node)))
    }
}

/// The counters are 32 bits wide on the wire, but those of bytes.
#[allow(clippy::cast_possible_truncation)]
fn load(slot: &StickSlot, fine: Option<&EntryFine>, now: Instant, data: DataType, i: usize) -> Value<'static> {
    let count = |a: &AtomicU64| Value::Unsigned(a.load(Ordering::Relaxed) as u32);
    let rate = |of: fn(&EntryFine) -> Option<&SlidingRate>| Value::Rate(fine.and_then(of).map_or_else(Rate::default, |r| r.to_wire(now)));
    match data {
        DataType::ServerId => {
            let id = slot.server_id.load(Ordering::Relaxed);
            Value::Signed(if id == NO_SERVER_ID { 0 } else { id as i32 })
        }
        DataType::Gpt0 => Value::Unsigned(slot.gpt0.load(Ordering::Relaxed)),
        DataType::Gpc0 => count(&slot.gpc0),
        DataType::Gpc0Rate => rate(|f| f.gpc0_rate.as_ref()),
        DataType::ConnCnt => count(&slot.conn_cnt),
        DataType::ConnRate => rate(|f| f.conn_rate.as_ref()),
        DataType::ConnCur => Value::Unsigned(slot.conn_cur.load(Ordering::Relaxed)),
        DataType::SessCnt => count(&slot.sess_cnt),
        DataType::SessRate => rate(|f| f.sess_rate.as_ref()),
        DataType::HttpReqCnt => count(&slot.http_req_cnt),
        DataType::HttpReqRate => rate(|f| f.http_req_rate.as_ref()),
        DataType::HttpErrCnt => count(&slot.http_err_cnt),
        DataType::HttpErrRate => rate(|f| f.http_err_rate.as_ref()),
        DataType::BytesInCnt => Value::Wide(slot.bytes_in_cnt.load(Ordering::Relaxed)),
        DataType::BytesInRate => rate(|f| f.bytes_in_rate.as_ref()),
        DataType::BytesOutCnt => Value::Wide(slot.bytes_out_cnt.load(Ordering::Relaxed)),
        DataType::BytesOutRate => rate(|f| f.bytes_out_rate.as_ref()),
        DataType::Gpc1 => count(&slot.gpc1),
        DataType::Gpc1Rate => rate(|f| f.gpc1_rate.as_ref()),
        DataType::ServerKey => Value::Dict(slot.server_key.load().map(|key| DictRef { id: key.get(), text: None })),
        DataType::HttpFailCnt => count(&slot.http_fail_cnt),
        DataType::HttpFailRate => rate(|f| f.http_fail_rate.as_ref()),
        DataType::Gpt => Value::Unsigned(fine.and_then(|f| f.gpt.get(i)).copied().unwrap_or(0)),
        DataType::Gpc => Value::Unsigned(fine.and_then(|f| f.gpc.get(i)).map_or(0, |&v| v as u32)),
        DataType::GpcRate => Value::Rate(fine.and_then(|f| f.gpc_rate.get(i)).map_or_else(Rate::default, |r| r.to_wire(now))),
        DataType::GlitchCnt => count(&slot.glitch_cnt),
        DataType::GlitchRate => rate(|f| f.glitch_rate.as_ref()),
    }
}

fn store(slot: &StickSlot, fine: Option<&mut EntryFine>, now: Instant, data: DataType, i: usize, value: Value<'_>) {
    let counter = match data {
        DataType::Gpc0 => &slot.gpc0,
        DataType::ConnCnt => &slot.conn_cnt,
        DataType::SessCnt => &slot.sess_cnt,
        DataType::HttpReqCnt => &slot.http_req_cnt,
        DataType::HttpErrCnt => &slot.http_err_cnt,
        DataType::BytesInCnt => &slot.bytes_in_cnt,
        DataType::BytesOutCnt => &slot.bytes_out_cnt,
        DataType::Gpc1 => &slot.gpc1,
        DataType::HttpFailCnt => &slot.http_fail_cnt,
        DataType::GlitchCnt => &slot.glitch_cnt,
        DataType::ServerId => {
            // 0 is no server: ids start at 1.
            if let Value::Signed(id) = value {
                let id = u64::try_from(id).ok().filter(|&id| id != 0).unwrap_or(NO_SERVER_ID);
                slot.server_id.store(id, Ordering::Relaxed);
            }
            return;
        }
        DataType::ServerKey => {
            // Without one, the entry keeps the one it has.
            if let Value::Dict(Some(DictRef { id, .. })) = value {
                if let Some(key) = KeyId::from_number(id) {
                    slot.server_key.set(key);
                }
            }
            return;
        }
        DataType::Gpt0 => {
            if let Value::Unsigned(v) = value {
                slot.gpt0.store(v, Ordering::Relaxed);
            }
            return;
        }
        _ => {
            if let Some(fine) = fine {
                store_fine(fine, now, data, i, value);
            }
            return;
        }
    };
    match value {
        Value::Unsigned(v) => counter.store(v.into(), Ordering::Relaxed),
        Value::Wide(v) => counter.store(v, Ordering::Relaxed),
        _ => {}
    }
}

fn store_fine(fine: &mut EntryFine, now: Instant, data: DataType, i: usize, value: Value<'_>) {
    let rate = match data {
        DataType::Gpc0Rate => fine.gpc0_rate.as_mut(),
        DataType::ConnRate => fine.conn_rate.as_mut(),
        DataType::SessRate => fine.sess_rate.as_mut(),
        DataType::HttpReqRate => fine.http_req_rate.as_mut(),
        DataType::HttpErrRate => fine.http_err_rate.as_mut(),
        DataType::BytesInRate => fine.bytes_in_rate.as_mut(),
        DataType::BytesOutRate => fine.bytes_out_rate.as_mut(),
        DataType::Gpc1Rate => fine.gpc1_rate.as_mut(),
        DataType::HttpFailRate => fine.http_fail_rate.as_mut(),
        DataType::GlitchRate => fine.glitch_rate.as_mut(),
        DataType::GpcRate => fine.gpc_rate.get_mut(i),
        _ => None,
    };
    match (data, value) {
        (DataType::Gpt, Value::Unsigned(v)) => {
            if let Some(tag) = fine.gpt.get_mut(i) {
                *tag = v;
            }
        }
        (DataType::Gpc, Value::Unsigned(v)) => {
            if let Some(counter) = fine.gpc.get_mut(i) {
                *counter = v.into();
            }
        }
        (_, Value::Rate(r)) => {
            if let Some(rate) = rate {
                rate.set_from_wire(now, r);
            }
        }
        _ => {}
    }
}
