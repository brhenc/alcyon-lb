// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Load balancing algorithms implementation (leastconn, static-rr, URI consistent hashing).

use crate::engine::Proxy;
use crate::check::ServerStatus;
use alcyon_config::{HashFunction, HashMethod, HashPreserveAffinity, UriHash};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

thread_local! {
    /// The server a redispatch steers this worker's next selection away from (the one a
    /// retry just left), as `(proxy id, server index)`. Per worker and set only around that
    /// selection, so it is not on the `Proxy` the workers share (T160).
    static AVOID: std::cell::Cell<Option<(u32, usize)>> = const { std::cell::Cell::new(None) };
}

#[cfg(debug_assertions)]
thread_local! {
    /// How many times the hash picks (the `balance uri` map and the consistent-hash ring)
    /// took one of their locks on this thread. The request path takes none of them in
    /// steady state (T633); a change of a server's state or weight is what takes them.
    static HASH_PICK_LOCKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };

    /// How many times the hash picks passed over the proxy's servers comparing each one's
    /// state and weight with what the map or the ring was built from (T633).
    static HASH_PICK_SCANS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
#[must_use]
pub fn hash_pick_locks_on_this_thread() -> u64 {
    HASH_PICK_LOCKS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
#[must_use]
pub fn hash_pick_scans_on_this_thread() -> u64 {
    HASH_PICK_SCANS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
fn count_hash_pick_lock() {
    HASH_PICK_LOCKS.with(|c| c.set(c.get() + 1));
}

#[cfg(not(debug_assertions))]
#[inline]
fn count_hash_pick_lock() {}

#[cfg(debug_assertions)]
fn count_hash_pick_scan() {
    HASH_PICK_SCANS.with(|c| c.set(c.get() + 1));
}

#[cfg(not(debug_assertions))]
#[inline]
fn count_hash_pick_scan() {}

/// Whether the server at `idx` is the one this worker's current selection avoids.
#[inline]
#[must_use]
pub fn avoided(proxy: &Proxy, idx: usize) -> bool {
    AVOID.with(|a| a.get() == Some((proxy.id, idx)))
}

/// Runs `select` while the server `avoid` of `proxy` is not eligible (`None`: every
/// server is).
pub fn with_avoided<T>(proxy: &Proxy, avoid: Option<usize>, select: impl FnOnce() -> T) -> T {
    AVOID.with(|a| a.set(avoid.map(|i| (proxy.id, i))));
    let t = select();
    AVOID.with(|a| a.set(None));
    t
}

/// Forgets the server a selection avoided, after a panic cut [`with_avoided`] short (T447).
pub(crate) fn clear_avoided() {
    AVOID.with(|a| a.set(None));
}

/// Whether a lock of the balancing state of a backend was poisoned: a panic unwound
/// through a change of it (T447).
pub(crate) fn lb_poisoned(fwrr: &Fwrr, chash: &ChashRing) -> bool {
    fwrr.0.is_poisoned() || chash.0.is_poisoned()
}

/// Determines whether a server at `idx` in `proxy` is eligible to receive traffic.
#[inline]
#[must_use]
pub fn is_server_available(proxy: &Proxy, idx: usize) -> bool {
    // The server a retry has just left, while a redispatch looks for another one.
    if idx >= proxy.srv_set().len() || avoided(proxy, idx) {
        return false;
    }
    if let Some(status) = proxy.srv_set().status_cell(idx) {
        if status.load(Ordering::Relaxed) != ServerStatus::Up as u8 {
            return false;
        }
    } else {
        return false;
    }
    // The dynamic limit: with `minconn` set, the server takes its `maxconn` only once the
    // backend's connection count reaches `fullconn` (`srv_dynamic_maxconn`).
    if let Some(mc) = proxy.srv_set().dynamic_maxconn(idx) {
        if mc > 0 {
            let act = proxy.srv_set().actconn_at(idx);
            if act >= mc {
                return false;
            }
        }
    }
    true
}

/// [`is_server_available`] and a weight above zero: the balancing algorithms never pick a
/// server whose weight is 0 (`set server ... weight 0`, `weight 0` on the line), as in
/// HAProxy, where it takes only what persistence or `use-server` sends it.
#[inline]
#[must_use]
fn is_selectable(proxy: &Proxy, idx: usize) -> bool {
    is_server_available(proxy, idx) && proxy.srv_set().effective_weight_at(idx).unwrap_or(1) > 0
}

/// Determines whether a server at `idx` is UP, ignoring its connection load. Used to build
/// the hash ring's candidate set: a consistent hash ring includes every UP server regardless
/// of `maxconn`, and only `hash-preserve-affinity` decides whether a saturated server is
/// skipped afterwards.
#[inline]
fn is_server_up(proxy: &Proxy, idx: usize) -> bool {
    proxy.srv_set().status_at(idx) == Some(ServerStatus::Up as u8)
}

/// Whether a hash may name the server at `idx`: it takes balanced traffic, full or not, and is
/// not the one a redispatch leaves.
#[inline]
fn is_hash_target(proxy: &Proxy, idx: usize) -> bool {
    is_server_up(proxy, idx) && !avoided(proxy, idx) && proxy.srv_set().effective_weight_at(idx).unwrap_or(1) > 0
}

/// The backup a hash falls back to: [`first_backup`], full or not.
fn first_hash_backup(proxy: &Proxy) -> Option<usize> {
    (0..proxy.srv_set().len()).find(|&idx| proxy.srv_set().backup_at(idx) && is_hash_target(proxy, idx))
}

/// Whether some server is UP, not avoided and taking balanced traffic, but at its `maxconn`.
#[must_use]
pub fn any_full(proxy: &Proxy) -> bool {
    (0..proxy.srv_set().len()).any(|idx| {
        is_server_up(proxy, idx)
            && !avoided(proxy, idx)
            && proxy.srv_set().effective_weight_at(idx).unwrap_or(1) > 0
            && proxy.srv_set().dynamic_maxconn(idx)
                .is_some_and(|mc| mc > 0 && proxy.srv_set().actconn_at(idx) >= mc)
    })
}

/// The backup that takes the traffic when no active server is usable: the first one in
/// declaration order that is UP and under its `maxconn` (`lbprm.fbck`, set by
/// `recount_servers`). With `option allbackups` [`round_robin`] balances over all of them.
#[must_use]
pub fn first_backup(proxy: &Proxy) -> Option<usize> {
    (0..proxy.srv_set().len()).find(|&idx| proxy.srv_set().backup_at(idx) && is_selectable(proxy, idx))
}

/// `balance roundrobin`: HAProxy's fast weighted round-robin (`fwrr_get_next_server`,
/// `src/lb_fwrr.c`), for one thread group. Each server owns positions in a window of
/// `sum(weights)` slots (`npos`), the servers wait in the `curr` tree sorted by position,
/// or in the `next`/`init` trees sorted by weight, and a window ends when `curr` is empty.
/// The order is not the nginx smooth round-robin's, so it is a port, not a look-alike.
///
/// The state is shared by the workers, as the thread group's is in `HAProxy`, and is built
/// from the servers' weights on first use. When the weight or state of one server that
/// takes balanced traffic changes (down, up, `set server ... weight`) only that server is
/// moved, as `HAProxy` does (`fwrr_update_server_weight`, `fwrr_set_server_status_up` and
/// `_down`), and the window goes on.
///
/// Per request it costs one uncontended mutex, one compare of a generation (bumped by
/// [`Fwrr::changed`] where a weight or status is written; the trees are synced only then,
/// `O(servers)` once per change) and, in `HAProxy`'s own terms,
/// a handful of `eb32` operations, here pops and inserts on small sorted vectors whose
/// capacity is reserved at the rebuild: no allocation either.
#[derive(Debug, Default)]
pub struct Fwrr(std::sync::Mutex<Option<Box<FwrrPair>>>, std::sync::atomic::AtomicU32, AtomicU64);

/// `lbprm.fwrr.act` and `lbprm.fwrr.bck`: the active servers' trees and the backups' ones.
/// The backups' are only built and synced under `option allbackups`; without it they stay
/// empty (no allocation).
#[derive(Debug, Default)]
struct FwrrPair {
    act: FwrrState,
    bck: FwrrState,
}

impl Fwrr {
    /// A server's weight or state changed: the next pick moves it in the trees
    /// ([`round_robin`] compares this generation, not every server, per pick).
    pub fn changed(&self) {
        self.1.fetch_add(1, Ordering::Release);
    }

    /// The greatest weight among the servers (a warm-up only lowers one): found once per
    /// change of a weight, whose generation it is kept with.
    fn top_weight(&self, proxy: &Proxy) -> u32 {
        // One past the generation, so that a fresh `Fwrr` has none.
        let generation = self.1.load(Ordering::Acquire).wrapping_add(1);
        let kept = self.2.load(Ordering::Relaxed);
        if (kept >> 32) as u32 == generation {
            return kept as u32;
        }
        let set = proxy.srv_set();
        let top = (0..set.len()).filter_map(|i| set.weight_at(i)).max().unwrap_or(1).max(1);
        self.2.store(u64::from(generation) << 32 | u64::from(top), Ordering::Relaxed);
        top
    }
}

/// One server's place in the window (`struct srv_per_tgroup`).
#[derive(Debug, Clone, Copy, Default)]
struct FwrrSlot {
    npos: u32,
    /// The position it was last served at (`lpos`), where a weight change goes on from.
    lpos: u32,
    rweight: u32,
    /// The tree its node is in (`lb_tree`).
    tree: FwrrTree,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum FwrrTree {
    #[default]
    None,
    Init,
    Curr,
    Next,
}

#[derive(Debug, Default)]
struct FwrrState {
    /// Effective weight each server was built with: weight * 16, 0 when it takes no
    /// balanced traffic (backup, not UP, weight 0).
    built_from: Vec<u32>,
    slots: Vec<FwrrSlot>,
    /// The three trees, as `(key, server)` sorted by decreasing key so that the first
    /// node of an `eb32` tree is the last of the vector; a node inserted with an existing
    /// key goes after the ones that have it, as in `eb32_insert`.
    curr: Vec<(u32, usize)>,
    init: Vec<(u32, usize)>,
    next: Vec<(u32, usize)>,
    /// Servers taken out of the trees for being unavailable, put back after the pick.
    full: Vec<usize>,
    curr_pos: u32,
    curr_weight: u32,
    next_weight: u32,
    /// The [`Fwrr::changed`] generation the trees were synced at.
    generation: u32,
}

/// `BE_WEIGHT_SCALE`, and `SRV_EWGHT_MAX` (`SRV_UWGHT_MAX` * `BE_WEIGHT_SCALE`).
const FWRR_EWGHT_MAX: u32 = 256 * BE_WEIGHT_SCALE;

fn tree_insert(tree: &mut Vec<(u32, usize)>, key: u32, idx: usize) {
    let at = tree.partition_point(|n| n.0 > key);
    tree.insert(at, (key, idx));
}

impl FwrrState {
    /// The weight server `idx` counts for in the window of the group `backup` (the backups'
    /// or the actives'): 0 for a server of the other group.
    fn eweight(proxy: &Proxy, idx: usize, backup: bool) -> u32 {
        let is_backup = proxy.srv_set().backup_at(idx);
        let up = proxy.srv_set().status_cell(idx).is_some_and(|s| s.load(Ordering::Relaxed) == ServerStatus::Up as u8);
        let w = proxy.srv_set().effective_weight_at(idx).unwrap_or(1).min(256);
        if is_backup != backup || !up { 0 } else { w * BE_WEIGHT_SCALE }
    }

    /// Rebuild when a server's effective weight is not the one the trees were built with
    /// (`fwrr_init_server_groups`: every usable server in `init`, in declaration order).
    fn sync(&mut self, proxy: &Proxy, backup: bool) {
        alcyon_sample::work::note(alcyon_sample::work::Op::LbSync, 1);
        let n = proxy.srv_set().len();
        if self.built_from.len() != n {
            self.rebuild((0..n).map(|i| Self::eweight(proxy, i, backup)));
            return;
        }
        // A server whose weight or state changed is moved where `HAProxy` moves it, and the
        // window goes on (`fwrr_update_server_weight`, `fwrr_set_server_status_up/down`).
        for i in 0..n {
            let new = Self::eweight(proxy, i, backup);
            let old = self.built_from[i];
            match (old > 0, new > 0) {
                (false, false) => self.built_from[i] = new,
                (false, true) => self.status_up(i, new),
                (true, false) => self.status_down(i),
                (true, true) if old != new => self.weight_change(i, new),
                (true, true) => {}
            }
        }
    }

    /// Takes the server's node out of whichever tree it is in.
    fn dequeue(&mut self, s: usize) {
        for tree in [&mut self.curr, &mut self.init, &mut self.next] {
            tree.retain(|n| n.1 != s);
        }
    }

    /// `fwrr_set_server_status_down`.
    fn status_down(&mut self, s: usize) {
        self.dequeue(s);
        self.slots[s].tree = FwrrTree::None;
        self.next_weight -= self.built_from[s];
        self.built_from[s] = 0;
    }

    /// `fwrr_set_server_status_up`, for a server whose weight is now `ew`.
    fn status_up(&mut self, s: usize, ew: u32) {
        self.next_weight += ew;
        self.built_from[s] = ew;
        self.get_srv(s);
        self.slots[s].npos = self.curr_pos.wrapping_add(self.next_weight.wrapping_add(self.curr_weight).wrapping_sub(self.curr_pos) / ew);
        self.queue(s);
    }

    /// `fwrr_update_server_weight` for a server that stays usable with the weight `ew`.
    ///
    /// `HAProxy` tests `srv->lb_tree`, a field `fwrr` no longer sets (the trees are per thread
    /// group now), so the branch for a server that is in no tree is the one every weight
    /// change takes, whatever tree the server is in: it is taken out, prepared for the tree
    /// it was in (`fwrr_get_srv`), and given a position from the new total
    /// (measured: thirty sequences with weight changes at every point of the window all
    /// follow this and none the branches written for a server in `init`, `curr` or `next`).
    fn weight_change(&mut self, s: usize, ew: u32) {
        let old = self.built_from[s];
        self.next_weight = self.next_weight - old + ew;
        self.built_from[s] = ew;
        self.dequeue(s);
        self.get_srv(s);
        self.slots[s].npos = self.curr_pos.wrapping_add(self.next_weight.wrapping_add(self.curr_weight).wrapping_sub(self.curr_pos) / ew);
        self.queue(s);
    }

    /// `fwrr_queue_by_weight` into `init`.
    fn queue_by_weight_init(&mut self, s: usize) {
        tree_insert(&mut self.init, FWRR_EWGHT_MAX - self.built_from[s], s);
        self.slots[s].tree = FwrrTree::Init;
    }

    /// `fwrr_get_srv`: prepares a server taken out of its tree.
    fn get_srv(&mut self, s: usize) {
        let slot = &mut self.slots[s];
        match slot.tree {
            FwrrTree::Init => {
                slot.npos = 0;
                slot.rweight = 0;
            }
            FwrrTree::Next => slot.npos = slot.npos.wrapping_add(self.curr_weight),
            FwrrTree::None => slot.npos = self.curr_pos,
            FwrrTree::Curr => {}
        }
    }

    /// `fwrr_init_server_groups` for these effective weights.
    fn rebuild(&mut self, eweights: impl Iterator<Item = u32>) {
        self.built_from.clear();
        self.built_from.extend(eweights);
        let n = self.built_from.len();
        self.slots.clear();
        self.slots.resize(n, FwrrSlot::default());
        for tree in [&mut self.curr, &mut self.init, &mut self.next] {
            tree.clear();
            tree.reserve(n);
        }
        self.full.clear();
        self.full.reserve(n);
        self.next_weight = self.built_from.iter().sum();
        self.curr_pos = self.next_weight;
        self.curr_weight = self.next_weight;
        for i in 0..n {
            if self.built_from[i] > 0 {
                self.queue_by_weight_init(i);
            }
        }
    }

    /// `fwrr_get_server_from_group`: the first server of `curr` if its position has come,
    /// else the first of `init`, else (a hole in the window, nothing new) the one of `curr`.
    fn get_from_group(&mut self) -> Option<usize> {
        if let Some(&(_, s1)) = self.curr.last() {
            if self.slots[s1].npos <= self.curr_pos {
                self.curr.pop();
                return Some(s1);
            }
        }
        if let Some((_, s2)) = self.init.pop() {
            self.slots[s2] = FwrrSlot::default();
            return Some(s2);
        }
        self.curr.pop().map(|(_, s1)| s1)
    }

    /// `fwrr_update_position`.
    fn update_position(&mut self, s: usize) {
        let ew = self.built_from[s];
        let slot = &mut self.slots[s];
        if slot.npos == 0 {
            slot.npos = self.curr_pos;
        }
        slot.lpos = slot.npos;
        slot.npos = slot.npos.wrapping_add(self.next_weight / ew);
        slot.rweight += self.next_weight % ew;
        if slot.rweight >= ew {
            slot.rweight -= ew;
            slot.npos = slot.npos.wrapping_add(1);
        }
    }

    /// `fwrr_queue_srv`: back into the window, or into the next one.
    fn queue(&mut self, s: usize) {
        let ew = self.built_from[s];
        let slot = &mut self.slots[s];
        if slot.npos >= self.curr_weight.wrapping_mul(2) || slot.npos >= self.curr_weight.wrapping_add(self.next_weight) {
            slot.npos = slot.npos.wrapping_sub(self.curr_weight);
            slot.tree = FwrrTree::Next;
            tree_insert(&mut self.next, FWRR_EWGHT_MAX - ew, s);
        } else {
            slot.tree = FwrrTree::Curr;
            let key = 256u32
                .wrapping_mul(slot.npos)
                .wrapping_add(FWRR_EWGHT_MAX.wrapping_add(slot.rweight).wrapping_sub(ew) / BE_WEIGHT_SCALE);
            tree_insert(&mut self.curr, key, s);
        }
    }

    /// `fwrr_get_next_server` for the active servers: the next one for which `usable` holds.
    /// The others are taken out, then queued back as if they had been served, so that they
    /// keep their place (or, if the window ended meanwhile, by weight).
    fn pick(&mut self, usable: impl Fn(usize) -> bool) -> Option<usize> {
        let mut switched = false;
        self.full.clear();
        let chosen = loop {
            let s = loop {
                if let Some(s) = self.get_from_group() {
                    break Some(s);
                }
                if switched {
                    break None;
                }
                switched = true;
                std::mem::swap(&mut self.init, &mut self.next);
                for k in 0..self.init.len() {
                    self.slots[self.init[k].1].tree = FwrrTree::Init;
                }
                self.curr_weight = self.next_weight;
                self.curr_pos = self.curr_weight;
            };
            let Some(s) = s else { break None };
            self.update_position(s);
            self.curr_pos = self.curr_pos.wrapping_add(1);
            if usable(s) {
                break Some(s);
            }
            self.full.push(s);
        };
        if let Some(s) = chosen {
            self.queue(s);
        }
        while let Some(f) = self.full.pop() {
            if switched {
                self.queue_by_weight_init(f);
            } else {
                self.queue(f);
            }
        }
        chosen
    }
}

/// The server `balance roundrobin` picks: the next of the active ones in the weighted
/// order, else the first usable backup alone, or, with `option allbackups`, the next of the
/// backups in their own weighted order (`fwrr_get_next_server` on `fwrr.bck`).
#[must_use]
pub fn round_robin(proxy: &Proxy) -> Option<usize> {
    let mut guard = proxy.fwrr.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // Built on first use: a configuration of tens of thousands of backends pays for the
    // ones that balance only.
    let pair = guard.get_or_insert_with(Box::default);
    let generation = proxy.fwrr.1.load(Ordering::Acquire);
    if pair.act.generation != generation || pair.act.built_from.len() != proxy.srv_set().len() {
        pair.act.generation = generation;
        pair.act.sync(proxy, false);
    }
    if let Some(i) = pair.act.pick(|i| is_server_available(proxy, i)) {
        return Some(i);
    }
    if !proxy.allbackups {
        return first_backup(proxy);
    }
    if pair.bck.generation != generation || pair.bck.built_from.len() != proxy.srv_set().len() {
        pair.bck.generation = generation;
        pair.bck.sync(proxy, true);
    }
    pair.bck.pick(|i| is_server_available(proxy, i))
}

/// First Available Server (`balance first`).
/// Picks the first server, in declaration order, that is UP and has a free `maxconn` slot.
/// Falls back to backup servers, in declaration order, if no primary server qualifies:
/// [`first_backup`] is exactly the `option allbackups` rule for this algorithm, since
/// the first usable backup with a free slot is the same pick either way.
#[must_use]
pub fn first(proxy: &Proxy) -> Option<usize> {
    for idx in 0..proxy.srv_set().len() {
        let is_backup = proxy.srv_set().backup_at(idx);
        if !is_backup && is_selectable(proxy, idx) {
            return Some(idx);
        }
    }
    first_backup(proxy)
}

thread_local! {
    /// The state of this thread's non-cryptographic generator (`statistical_prng_state`), its
    /// first value from process-local entropy: a draw is no system call, and writes nothing
    /// another thread reads.
    static RANDOM_STATE: std::cell::Cell<u64> = std::cell::Cell::new(initial_seed());
}

/// The clock and an address of this thread's own; odd, so never the zero state xorshift
/// cannot leave.
fn initial_seed() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let addr = std::ptr::addr_of!(nanos) as u64;
    (nanos ^ addr.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15) | 1
}

pub(crate) fn next_random_u64() -> u64 {
    RANDOM_STATE.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        x
    })
}

/// A random number in `0..range` (`statistical_prng_range`).
#[allow(clippy::cast_possible_truncation)]
fn random_below(range: u32) -> u32 {
    ((next_random_u64() >> 32) * u64::from(range) >> 32) as u32
}

/// The usable servers of one class (`backup` false: the actives) and their weights
/// (at least 1), in declaration order: what `random` and `static-rr` draw from. Walked
/// in place on each pick, never collected: a pick allocates nothing. With `option
/// allbackups`, both draw from the backups when no active server is usable.
fn usable(proxy: &Proxy, backup: bool) -> impl Iterator<Item = (usize, u32)> + '_ {
    (0..proxy.srv_set().len())
        .filter(move |&idx| proxy.srv_set().backup_at(idx) == backup && is_selectable(proxy, idx))
        .map(|idx| (idx, proxy.srv_set().effective_weight_at(idx).unwrap_or(1).max(1)))
}

/// The server holding position `pos` when the usable servers of one class are laid end
/// to end, each as wide as its weight. A server can leave between the pass that summed
/// the weights and this one; the position then falls past the end and the last usable
/// server takes it.
fn at(proxy: &Proxy, pos: u32, backup: bool) -> Option<usize> {
    let mut acc = 0u32;
    let mut at = None;
    for (idx, w) in usable(proxy, backup) {
        acc = acc.saturating_add(w);
        at = Some(idx);
        if pos < acc {
            break;
        }
    }
    at
}

/// The most servers [`draw`] tries before it adds the weights up.
const RANDOM_TRIES: u32 = 16;

/// A usable server of one class, drawn by weight; never `not`, unless it is the only one.
///
/// A server drawn evenly is kept with the odds of its weight to the greatest one, which is
/// exact and, where most servers are usable, costs the same for two servers and for thousands.
/// When that finds none, the usable ones are added up and the draw is made over them.
fn draw(proxy: &Proxy, backup: bool, not: Option<usize>) -> Option<usize> {
    let set = proxy.srv_set();
    if !backup {
        let n = u32::try_from(set.len()).unwrap_or(u32::MAX);
        let top = proxy.fwrr.top_weight(proxy);
        for _ in 0..RANDOM_TRIES {
            let idx = random_below(n) as usize;
            if Some(idx) == not || set.backup_at(idx) || !is_selectable(proxy, idx) {
                continue;
            }
            let w = set.effective_weight_at(idx).unwrap_or(1);
            if w >= top || random_below(top) < w {
                return Some(idx);
            }
        }
    }
    let others = || usable(proxy, backup).filter(|&(i, _)| Some(i) != not);
    let total = others().fold(0u32, |t, (_, w)| t.saturating_add(w));
    if total == 0 {
        return not;
    }
    let mut pos = random_below(total);
    let mut at = None;
    for (idx, w) in others() {
        at = Some(idx);
        if pos < w {
            break;
        }
        pos -= w;
    }
    at
}

/// Random draw over the weighted server set (`balance random`, `balance random(N)`, and with one
/// draw a backend without a `balance` line), as `HAProxy`'s `get_server_rnd`: `draws` candidates,
/// each other than the one kept so far; of two, the one with fewer streams for its weight is
/// kept, at the same load the one with the lower rate. A server at `maxconn` is not a
/// candidate, so the queue is never picked for a request another server can take.
#[must_use]
pub fn random(proxy: &Proxy, draws: u32) -> Option<usize> {
    // The only server, usable: nothing to draw.
    if proxy.srv_set().len() == 1 && !proxy.srv_set().backup_at(0) && is_selectable(proxy, 0) {
        return Some(0);
    }
    // With `option allbackups`, no usable active server means the draw runs over the
    // backups instead of taking the first one alone (`lbprm.fbck`); without it the
    // first usable backup alone takes it.
    let (mut best, backup) = match draw(proxy, false, None) {
        Some(i) => (i, false),
        None if proxy.allbackups => (draw(proxy, true, None)?, true),
        None => return first_backup(proxy),
    };
    let set = proxy.srv_set();
    let weight = |i| u64::from(set.effective_weight_at(i).unwrap_or(1).max(1));
    let load = |i| u64::from(set.actconn_at(i));
    let rate = |i| set.sess_rate_at(i).map_or(0, crate::engine::RateCtr::rate);
    for _ in 1..draws {
        let Some(next) = draw(proxy, backup, Some(best)).filter(|&i| i != best) else { break };
        let (wb, wn) = (weight(best), weight(next));
        let keep = (load(best) * wn).cmp(&(load(next) * wb)).then_with(|| (rate(best) * wn).cmp(&(rate(next) * wb)));
        if keep != std::cmp::Ordering::Less {
            best = next;
        }
    }
    Some(best)
}

/// Weighted Least Connections (`balance leastconn`).
/// Selects the server with the lowest connection load relative to its configured weight,
/// rotating the scan start across picks so equal-load ties (e.g. `actconn == 0`) distribute
/// across all eligible servers rather than starving later/added slots, matching `HAProxy` `fwlc`.
/// The least-loaded usable server of one class (`backup` false: the actives), scanning
/// from `start` so equal-load ties rotate across picks. `None` when the class has no
/// usable server.
fn leastconn_scan(proxy: &Proxy, start: usize, backup: bool) -> Option<usize> {
    let n = proxy.srv_set().len();
    let mut best_idx = None;
    let mut best_load_metric = (u64::MAX, 1u64); // (numerator, weight) of the load metric
    for step in 0..n {
        let idx = (start + step) % n;
        if proxy.srv_set().backup_at(idx) == backup && is_selectable(proxy, idx) {
            let conn = u64::from(proxy.srv_set().actconn_at(idx));
            let weight = u64::from(proxy.srv_set().effective_weight_at(idx).unwrap_or(1).max(1));
            // HAProxy's fwlc key: 0 when idle, `(conn + 1) / weight` when loaded.
            // The idle 0 is what makes idle ties rotate (by the scan start) instead
            // of always taking the heaviest server.
            let num = if conn == 0 { 0 } else { conn.saturating_add(1) };

            // Load metric comparison, cross-multiplied: num * best_weight vs
            // best_num * weight.
            if best_idx.is_none() {
                best_idx = Some(idx);
                best_load_metric = (num, weight);
            } else {
                let (best_num, best_w) = best_load_metric;
                let lhs = num.saturating_mul(best_w);
                let rhs = best_num.saturating_mul(weight);

                // Strict: on a tie the first server in scan order keeps it, and the
                // rotating `start` distributes ties across the servers.
                if lhs < rhs {
                    best_idx = Some(idx);
                    best_load_metric = (num, weight);
                }
            }
        }
    }
    best_idx
}

#[must_use]
pub fn leastconn(proxy: &Proxy) -> Option<usize> {
    let n = proxy.srv_set().len();
    if n == 0 {
        return first_backup(proxy);
    }
    let start = proxy.next_server_idx.fetch_add(1, Ordering::Relaxed) % n;
    if let Some(idx) = leastconn_scan(proxy, start, false) {
        return Some(idx);
    }
    // No usable active server: with `option allbackups` the same scan runs over the
    // backups; without it the first usable backup alone takes it.
    if proxy.allbackups {
        if let Some(idx) = leastconn_scan(proxy, start, true) {
            return Some(idx);
        }
    }
    first_backup(proxy)
}

/// Weighted Round Robin with static weights (`balance static-rr`).
/// Produces an interleaved distribution matching HAProxy map-based round-robin.
#[must_use]
pub fn static_rr(proxy: &Proxy) -> Option<usize> {
    let mut total_weight = usable(proxy, false).fold(0u32, |t, (_, w)| t.saturating_add(w));
    // With `option allbackups`, no usable active server means the same counter runs
    // over the backups (one `static_ctr` for the actives and the backups alike);
    // without it the first usable backup alone takes it.
    let backup = total_weight == 0 && proxy.allbackups;
    if backup {
        total_weight = usable(proxy, true).fold(0u32, |t, (_, w)| t.saturating_add(w));
    }
    if total_weight == 0 {
        return first_backup(proxy);
    }
    let counter = proxy.next_server_idx.fetch_add(1, Ordering::Relaxed);
    at(proxy, (counter % (total_weight as usize)) as u32, backup)
}

/// Deterministic URI Hash (`balance uri`), `map-based` as HAProxy defaults it.
///
/// HAProxy's `get_server_uh` (`src/backend.c`) hashes the URI with `gen_hash` -- the
/// `hash-type` function over the slice its options select (default `sdbm`, default no
/// avalanche unless `hash-type` names one or the method is bare `consistent`) -- and
/// `map_get_server_hash` takes that modulo the backend's `tot_weight` into the interleaved
/// weighted map ([`WeightMap`]). Both the hash and the map matter: hashing the query
/// string, or laying the weights out in contiguous blocks, sends the same URI to another
/// server than HAProxy does.
///
/// For HTTP/2 and HTTP/3 requests whose `:authority` was present, `req_uri` keeps `:path`
/// while `H2Child::req_abs` holds `scheme://authority`; [`balance_uri_with_abs`] hashes the
/// two parts sequentially without joining unless `path-only` is set (`OPTIONS *` with
/// `req_abs` hashes `req_abs` alone without `*`).
#[must_use]
pub fn balance_uri(proxy: &Proxy, uri: &str, cache: &mut LbSnapCache) -> Option<usize> {
    balance_uri_with_abs(proxy, uri, None, cache)
}

/// [`balance_uri`] with an optional `scheme://authority` prefix (`H2Child::req_abs`).
#[must_use]
pub fn balance_uri_with_abs(proxy: &Proxy, uri: &str, abs: Option<&str>, cache: &mut LbSnapCache) -> Option<usize> {
    // `hash-preserve-affinity` only has an effect
    // on a consistent-hash ring (HAProxy gates
    // it the same way: the option is read only from `chash_get_server_hash`).
    if proxy.hash_type.method == HashMethod::Consistent {
        return balance_uri_consistent(proxy, uri, abs, cache);
    }
    let hash = hash_uri(proxy, uri, abs);
    if let Some(idx) = proxy.chash.map_pick(proxy, hash, cache) {
        return Some(idx);
    }

    // Backup failover: the first usable backup alone.
    first_hash_backup(proxy)
}

/// The key `balance uri` selections are made with, as `gen_hash` (`src/backend.c`) computes
/// it for the slice [`uri_hash_parts`] selects: the `hash-type` function over the bytes,
/// then the `avalanche` modifier as `full_hash`. The two slices are folded from the
/// function's start state, the same bytes `get_server_uh` hashes in one run.
fn hash_uri(proxy: &Proxy, uri: &str, abs: Option<&str>) -> u32 {
    let (head, tail) = uri_hash_parts(uri, abs, proxy.chash.2);
    let hash = hash_key(proxy.hash_type.function, head, tail);
    if proxy.hash_type.avalanche {
        full_hash(hash)
    } else {
        hash
    }
}

/// The `hash-type` function (`gen_hash`'s switch, `src/backend.c`) over the key bytes,
/// folded from the function's start state so the two slices hash as their concatenation.
/// `none` hashes nothing: the key is read as a decimal integer.
fn hash_key(function: HashFunction, head: &[u8], tail: &[u8]) -> u32 {
    match function {
        HashFunction::Sdbm => hash_sdbm_step(hash_sdbm_step(0, head), tail),
        HashFunction::Djb2 => hash_djb2_step(hash_djb2_step(5381, head), tail),
        HashFunction::Wt6 => {
            let mut state = Wt6 { h0: 0xa53c_965a, h1: 0x5ca6_953a, step0: 6, step1: 18 };
            state.feed(head);
            state.feed(tail);
            state.h0 ^ state.h1
        }
        HashFunction::Crc32 => !hash_crc32_step(hash_crc32_step(0xffff_ffff, head), tail),
        // `read_int64` of the key, as `gen_hash` does for `BE_LB_HFCN_NONE`.
        HashFunction::None => hash_none(head, tail),
    }
}

/// The slices of `uri` (and `abs`, when `Some`) that `balance uri` hashes, as `get_server_uh`
/// (`src/backend.c`) and its caller cut them: with `path-only` the scheme and authority are
/// dropped first; `len` keeps the first bytes across the remaining parts; then the walk
/// stops before the `?` unless `whole` is set, and before the slash that ends `depth`
/// directories (that slash is the `depth + 1`-th, which is what `depth_end` holds). `OPTIONS *`
/// with `abs` has an empty path (`""`, not `*`).
fn uri_hash_parts<'a>(uri: &'a str, abs: Option<&'a str>, opts: UriHash) -> (&'a [u8], &'a [u8]) {
    let (mut head, mut tail) = match abs.filter(|a| !a.is_empty()) {
        Some(_) if opts.path_only => (uri_path(uri.as_bytes()), &[][..]),
        Some(abs) => (abs.as_bytes(), if uri == "*" { &[][..] } else { uri.as_bytes() }),
        None => (if opts.path_only { uri_path(uri.as_bytes()) } else { uri.as_bytes() }, &[][..]),
    };
    if opts.len > 0 {
        let cap = opts.len as usize;
        head = &head[..head.len().min(cap)];
        tail = &tail[..tail.len().min(cap - head.len())];
    }
    let mut slashes = 0i32;
    let mut cut = |bytes: &'a [u8]| -> Option<usize> {
        bytes.iter().position(|&c| {
            if c == b'/' {
                slashes += 1;
                slashes == opts.depth_end
            } else {
                c == b'?' && !opts.whole
            }
        })
    };
    if let Some(end) = cut(head) {
        return (&head[..end], &[]);
    }
    match cut(tail) {
        Some(end) => (head, &tail[..end]),
        None => (head, tail),
    }
}

/// `http_parse_path` (`src/http.c`) for `path-only`: an absolute path as it is, what
/// follows the authority of an absolute URI, and nothing for `*` or an authority alone.
fn uri_path(uri: &[u8]) -> &[u8] {
    if uri.first() == Some(&b'/') {
        return uri;
    }
    let Some(scheme_end) = uri.windows(3).position(|w| w == b"://") else {
        return &[];
    };
    let rest = &uri[scheme_end + 3..];
    rest.iter().position(|&c| c == b'/').map_or(&[], |at| &rest[at..])
}

/// HAProxy's weighted server map (`recalc_server_map` with `init_server_map`,
/// `src/lb_map.c`) over the usable primary servers: `tot_weight` slots, the sum of the
/// usable servers' reduced weights, and a hash picks slot `hash % tot_weight`.
///
/// Each server holds `next_eweight` slots -- its user weight divided by the greatest
/// common divisor of every configured weight, rounded up -- handed out one at a time to
/// whoever leads on the weighted counter `wscore`. That is what spreads a heavy server
/// over the whole range instead of in one block, and it keeps the declaration order on
/// ties, so the first declared server holds slot 0. A server a health check takes out
/// holds no slot at all: the map is rebuilt over the rest and every hash re-lands
/// somewhere else, which is what HAProxy does too.
///
/// It is built when the usable servers or their weights change, not per request
/// ([`ChashRing::map_pick`]), and rebuilt into the buffers of the previous build, so a
/// rebuild allocates only when the map grows.
#[derive(Debug, Default)]
struct WeightMap {
    /// Per server, the user weight it was built with, 0 when it held no slot (a backup,
    /// unusable, or weight 0). A request compares the servers against this, and nothing else.
    built_from: Vec<u32>,
    /// `tot_weight` slots, each a server index.
    slots: Vec<u32>,
    /// `wscore` per server, kept only to reuse its buffer.
    score: Vec<i64>,
}

impl WeightMap {
    fn rebuild(&mut self, proxy: &Proxy, in_map: impl Fn(usize) -> u32) {
        let n = proxy.srv_set().len();
        self.built_from.clear();
        self.built_from.extend((0..n).map(&in_map));
        let gcd = weight_gcd(proxy);
        // HAProxy's `(uweight * wdiv + wmult - 1) / wmult`, `wdiv` being 1 for the map.
        let eweight = |w: u32| -> u32 { if w == 0 { 0 } else { w.saturating_add(gcd - 1) / gcd } };
        let tot_weight: u32 = self.built_from.iter().map(|&w| eweight(w)).fold(0, u32::saturating_add);
        self.slots.clear();
        self.score.clear();
        self.score.resize(n, 0);
        let tot = i64::from(tot_weight);
        for _ in 0..tot_weight {
            let mut best = 0usize;
            let mut max = i64::MIN;
            for (idx, &w) in self.built_from.iter().enumerate() {
                let w = eweight(w);
                if w == 0 {
                    continue;
                }
                self.score[idx] += i64::from(w);
                // `(wscore + tot) / tot`, the integer lead HAProxy compares.
                let v = (self.score[idx] + tot) / tot;
                if v > max {
                    max = v;
                    best = idx;
                }
            }
            self.score[best] -= tot;
            self.slots.push(u32::try_from(best).unwrap_or(u32::MAX));
        }
    }

    fn pick(&self, hash: u32) -> Option<usize> {
        let len = u32::try_from(self.slots.len()).ok().filter(|&l| l > 0)?;
        self.slots.get((hash % len) as usize).map(|&i| i as usize)
    }
}

/// The greatest common divisor of every configured server weight -- `init_server_map`'s
/// `wmult`, taken over all servers including backups and checked-down ones because it is
/// computed from the user weights once at config time. Zero-weight servers are skipped,
/// as HAProxy skips them looking for the first non-zero one.
fn weight_gcd(proxy: &Proxy) -> u32 {
    let mut g = 0u32;
    for idx in 0..proxy.srv_set().len() {
        let w = proxy.srv_set().weight_at(idx).unwrap_or(0);
        if w == 0 {
            continue;
        }
        g = if g == 0 { w } else { gcd2(g, w) };
    }
    g.max(1)
}

/// Euclid's algorithm, as `init_server_map` runs it in place.
fn gcd2(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// `balance uri` with `hash-type consistent` (`get_server_uh` + `chash_get_server_hash`,
/// `src/backend.c` and `src/lb_chash.c`).
///
/// The key is the `hash-type` function of the same slice of the URI ([`hash_uri`]),
/// avalanched by `full_hash` when the modifier is on -- `hash-type consistent` alone means
/// `sdbm avalanche` (`cfgparse-listen.c`) -- and the server is the one owning the ring point
/// nearest to it. A server at `maxconn` is passed over for the next point round the ring:
/// that is `hash-preserve-affinity maxconn`. `HAProxy`'s default, `always`, queues the
/// request on the full server only when persistence assigned it (`SF_DIRECT`); a hash is
/// not such an assignment, and the hash itself never picks a full server, so `always` walks
/// the same way once the server is full. `None` when no server is up, or every candidate is
/// full.
fn balance_uri_consistent(proxy: &Proxy, uri: &str, abs: Option<&str>, cache: &mut LbSnapCache) -> Option<usize> {
    let hash = hash_uri(proxy, uri, abs);
    consistent_pick(proxy, |_| hash, cache)
}

/// Source IP hash (`balance source`), `map-based` as `HAProxy` defaults it (`get_server_sh`
/// and `map_get_server_hash`, `src/backend.c` and `src/lb_map.c`), or `hash-type consistent`
/// ([`balance_source_consistent`]).
///
/// The key is the XOR of the address' 32-bit big-endian words (`ntohl`), and
/// `map_get_server_hash` indexes the interleaved [`WeightMap`] modulo `tot_weight`.
#[must_use]
pub fn balance_source(proxy: &Proxy, ip: std::net::IpAddr, cache: &mut LbSnapCache) -> Option<usize> {
    if proxy.hash_type.method == HashMethod::Consistent {
        return balance_source_consistent(proxy, ip, cache);
    }
    let hash = source_hash(proxy, ip);
    if let Some(idx) = proxy.chash.map_pick(proxy, hash, cache) {
        return Some(idx);
    }

    // Backup failover: the first usable backup alone.
    first_hash_backup(proxy)
}

/// The key `balance source` selections are made with, as `get_server_sh` (`src/backend.c`)
/// computes it: the XOR of the address' 32-bit big-endian words, then the `hash-type`
/// modifier as `full_hash` when it is on. The `hash-type` function is not applied --
/// `get_server_sh`'s own FIXME.
fn source_hash(proxy: &Proxy, ip: std::net::IpAddr) -> u32 {
    let key = source_hash_key(ip);
    if proxy.hash_type.avalanche {
        full_hash(key)
    } else {
        key
    }
}

fn source_hash_key(ip: std::net::IpAddr) -> u32 {
    match ip {
        std::net::IpAddr::V4(a) => u32::from(a),
        std::net::IpAddr::V6(a) => {
            a.octets().as_chunks::<4>().0.iter().fold(0, |h, &c| h ^ u32::from_be_bytes(c))
        }
    }
}

/// `balance source` with `hash-type consistent` (`get_server_sh`, `src/backend.c`): the
/// key is the XOR of the address' 32-bit words (host order), avalanched by `full_hash`
/// when the modifier is on, and 0 when only one server is left to choose from, then the
/// ring as for `balance uri`.
#[must_use]
pub fn balance_source_consistent(proxy: &Proxy, ip: std::net::IpAddr, cache: &mut LbSnapCache) -> Option<usize> {
    let hash = source_hash(proxy, ip);
    consistent_pick(proxy, |servers_in_ring| if servers_in_ring <= 1 { 0 } else { hash }, cache)
}

/// The server owning the ring point nearest to the key `hash(n)`, `n` being how many
/// servers the ring holds (`tot_used`), through the worker's snapshot ([`LbSnapCache`]).
fn consistent_pick(proxy: &Proxy, hash: impl FnOnce(usize) -> u32, cache: &mut LbSnapCache) -> Option<usize> {
    let ring = &proxy.chash.sync(proxy, cache).ring;
    let points = match &ring.members {
        RingMembers::Active => &ring.points,
        RingMembers::FirstBackup(idx) => {
            return is_hash_target(proxy, *idx).then_some(*idx);
        }
        RingMembers::None => return None,
    };

    // The point at or after the key, or the first one past the end of the ring; then
    // whichever of it and the point before is closer, the earlier one on a tie.
    let hash = hash(ring.servers);
    let next = points.partition_point(|&(k, _)| k < hash) % points.len();
    let prev = (next + points.len() - 1) % points.len();
    let dp = hash.wrapping_sub(points[prev].0);
    let dn = points[next].0.wrapping_sub(hash);
    let start = if dp <= dn { prev } else { next };

    match proxy.hash_preserve_affinity {
        affinity @ (HashPreserveAffinity::MaxConn | HashPreserveAffinity::Always) => {
            // `always` (the default) keeps the key on its server, whose queue the request joins
            // when it is full; `maxconn` goes on to the next one.
            let full_too = affinity == HashPreserveAffinity::Always;
            // At factor 0 (the default) every server is eligible: the walk is the plain
            // available-only one, no count is read.
            let factor = proxy.hash_balance_factor;
            (0..points.len())
                .map(|step| points[(start + step) % points.len()].1 as usize)
                .find(|&idx| {
                    (if full_too { is_hash_target(proxy, idx) } else { is_server_available(proxy, idx) }) && (factor == 0 || chash_server_is_eligible(ring, proxy, idx))
                })
        }
        HashPreserveAffinity::MaxQueue => {
            // `chash_get_server_hash` (`PR_O3_HASHAFNTY_MAXQUEUE`): a server is skipped only
            // once both its `maxconn` and its `maxqueue` are full -- `served + queueslength`
            // at or past `srv_dynamic_maxconn + maxqueue`. A server with no `maxconn` or no
            // `maxqueue` is never skipped by this rule.
            let factor = proxy.hash_balance_factor;
            (0..points.len())
                .map(|step| points[(start + step) % points.len()].1 as usize)
                .find(|&idx| {
                    if !is_server_up(proxy, idx) || avoided(proxy, idx) {
                        return false;
                    }
                    if factor != 0 && !chash_server_is_eligible(ring, proxy, idx) {
                        return false;
                    }
                    let srv_set = proxy.srv_set();
                    let mc = srv_set.maxconn_at(idx).unwrap_or(0);
                    let mq = srv_set.maxqueue_at(idx);
                    if mc > 0 && mq > 0 {
                        let dyn_mc = srv_set.dynamic_maxconn(idx).unwrap_or(mc);
                        let used = u64::from(srv_set.actconn_at(idx)) + u64::from(srv_set.queue_len(idx));
                        if used >= u64::from(dyn_mc) + u64::from(mq) {
                            return false;
                        }
                    }
                    true
                })
        }
    }
}

/// The slots a server may hold under `hash-balance-factor` (`src/lb_chash.c` `chash_server_is_eligible`):
/// the backend's current `served` count (the request being placed included) times the factor,
/// rounded up, split over the ring's total weight, the remainder distributed proportionally to
/// each server's weight, and never left at zero.
fn chash_slots(be_served: u64, factor: u32, ew: u64, cum: u64, tot_weight: u64) -> u64 {
    let tot_slots = (be_served * u64::from(factor) + 99) / 100;
    let slots_per_weight = tot_slots / tot_weight;
    let remainder = tot_slots % tot_weight;
    let mut slots = ew * slots_per_weight;
    slots += ((cum + ew) * remainder) / tot_weight - (cum * remainder) / tot_weight;
    if slots == 0 {
        slots = 1;
    }
    slots
}

/// With `hash-balance-factor <f>` (`f` above 0), a server whose share of the backend's current
/// connections is full is skipped, so the ring walk tries the next server on the ring. The
/// caller only invokes this when the factor is non-zero; at factor 0 (the default) every server
/// is eligible and no count is read.
fn chash_server_is_eligible(ring: &Ring, proxy: &Proxy, idx: usize) -> bool {
    // The backend's `served` excludes the request being placed; in Alcyon `be_streams` was
    // already incremented for it by `enter_backend` before the pick, so it already equals
    // HAProxy's `served + 1`.
    let be_served = proxy.counters().be_streams.load(Ordering::Relaxed) as u64;
    let slots =
        chash_slots(be_served, proxy.hash_balance_factor, ring.eweight[idx], ring.cumulative_weight[idx], ring.tot_weight);
    (proxy.srv_set().actconn_at(idx) as u64) < slots
}

/// `hash_sdbm` (`src/hash.c`), `HAProxy`'s default hash function for `balance uri`, folded
/// from `init` so two slices hash identically to their concatenation.
fn hash_sdbm_step(init: u32, bytes: &[u8]) -> u32 {
    bytes.iter().fold(init, |h, &c| {
        u32::from(c).wrapping_add(h << 6).wrapping_add(h << 16).wrapping_sub(h)
    })
}

/// `hash_djb2` (`src/hash.c`), folded from `init` (`5381` for a whole key).
fn hash_djb2_step(init: u32, bytes: &[u8]) -> u32 {
    bytes.iter().fold(init, |h, &c| h.wrapping_mul(33).wrapping_add(u32::from(c)))
}

/// `hash_wt6` (`src/hash.c`) state, as the loop carries it between bytes: the two hashes
/// and the rotation steps derived from them.
struct Wt6 {
    h0: u32,
    h1: u32,
    step0: u32,
    step1: u32,
}

impl Wt6 {
    /// One byte of `hash_wt6`'s loop; feeding two slices in order runs the same loop as
    /// their concatenation.
    fn feed(&mut self, bytes: &[u8]) {
        for &c in bytes {
            let t = u32::from(c);
            self.h0 = !(self.h0 ^ t);
            self.h1 = !(self.h1.wrapping_add(t));
            let r0 = self.h1.rotate_left(self.step0);
            self.h1 = self.h0.rotate_left(self.step1);
            self.h0 = r0;
            let m = ((self.h0 >> 16) ^ self.h1) & 0xffff;
            self.step0 = m & 0x1f;
            self.step1 = m >> 11;
        }
    }
}

/// `hash_crc32` (`src/hash.c`), the running CRC folded from `init` (`~0` for a whole key);
/// the caller applies the final `~`.
fn hash_crc32_step(init: u32, bytes: &[u8]) -> u32 {
    let mut crc = init;
    for &c in bytes {
        crc ^= u32::from(c);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

/// The `none` function of `gen_hash` (`src/backend.c`): the key read as a decimal integer,
/// as `read_int64` (`src/tools.c`) runs it -- an optional sign, decimal digits, saturation
/// at 64 bits -- clamped to the signed range, the low 32 bits of the result the hash. No
/// digits is 0.
fn hash_none(head: &[u8], tail: &[u8]) -> u32 {
    let mut bytes = head.iter().chain(tail.iter()).copied().peekable();
    let neg = match bytes.peek().copied() {
        Some(b'-') => {
            bytes.next();
            true
        }
        Some(b'+') => {
            bytes.next();
            false
        }
        _ => false,
    };
    let mut i: u64 = 0;
    let mut overflowed = false;
    for c in bytes {
        if !c.is_ascii_digit() {
            break;
        }
        if overflowed {
            continue;
        }
        // `read_uint64`'s `tmp / 10 != i` overflow check, saturated.
        let digit = u64::from(c - b'0');
        if i > u64::MAX / 10 {
            overflowed = true;
        } else {
            i *= 10;
            if i > u64::MAX - digit {
                overflowed = true;
            } else {
                i += digit;
            }
        }
    }
    let v: i64 = if neg {
        if i > 0x8000_0000_0000_0000 {
            i64::MIN
        } else {
            -(i as i128) as i64
        }
    } else if i > i64::MAX as u64 {
        i64::MAX
    } else {
        i as i64
    };
    v as u32
}

/// `full_hash` (`include/haproxy/intops.h`): Bob Jenkins' integer avalanche, spread by a
/// large prime. It places the ring's points.
fn full_hash(mut a: u32) -> u32 {
    a = a.wrapping_add(0x7ed5_5d16).wrapping_add(a << 12);
    a = (a ^ 0xc761_c23c) ^ (a >> 19);
    a = a.wrapping_add(0x1656_67b1).wrapping_add(a << 5);
    a = a.wrapping_add(0xd3a2_646c) ^ (a << 9);
    a = a.wrapping_add(0xfd70_46c5).wrapping_add(a << 3);
    a = (a ^ 0xb55a_4f09) ^ (a >> 16);
    a.wrapping_mul(3_221_225_473)
}

/// Points per unit of weight (`BE_WEIGHT_SCALE`), and the spacing of each server's point
/// keys (`SRV_EWGHT_RANGE` = 256 * 16).
const BE_WEIGHT_SCALE: u32 = 16;
const SRV_EWGHT_RANGE: u32 = 256 * BE_WEIGHT_SCALE;

/// The server's base key for the consistent-hash ring, as `chash_compute_server_key`
/// (src/lb_chash.c) computes it: what `hash-key` selects determines the key, and `addr`/
/// `addr-port` fall back to `id` when the server has no IPv4/IPv6 address.
fn chash_server_key(proxy: &Proxy, idx: usize) -> u32 {
    let puid = proxy.server_puid(idx);
    match proxy.server_hash_key(idx) {
        alcyon_config::ast::HashKey::Id => puid.wrapping_mul(SRV_EWGHT_RANGE),
        // `full_hash(htonl(puid))`: the id in network byte order.
        alcyon_config::ast::HashKey::Id32 => full_hash(puid.to_be()),
        alcyon_config::ast::HashKey::Guid => match proxy.server_guid(idx) {
            Some(guid) => alcyon_sample::hash::hash_xxh32(guid.as_bytes(), 0),
            None => puid.wrapping_mul(SRV_EWGHT_RANGE),
        },
        // `addr`/`addr-port` fall back to `id` when the server has no address: its name did
        // not resolve (`SRV_ADMF_RMAINT`, so `server_rmaint`), which is how HAProxy tells
        // `AF_UNSPEC` apart from `AF_INET`/`AF_INET6` (`chash_compute_server_key`).
        alcyon_config::ast::HashKey::Addr => match proxy.srv_set().addr_get(idx).filter(|_| !proxy.server_rmaint(idx)) {
            Some(addr) => server_addr_key(addr, 0),
            None => puid.wrapping_mul(SRV_EWGHT_RANGE),
        },
        alcyon_config::ast::HashKey::AddrPort => match proxy.srv_set().addr_get(idx).filter(|_| !proxy.server_rmaint(idx)) {
            Some(addr) => {
                // `server_get_inetaddr` (src/server.c): a server with a port offset has
                // `svc_port` equal to the offset itself (`+10` -> `10`, `-10` -> the offset
                // cast to `unsigned int`); every other server has the port, or `0` for no
                // port.
                let ofst = proxy.srv_set().port_ofst_at(idx);
                let svc = if ofst != 0 { ofst as u32 } else { addr.port() as u32 };
                server_addr_key(addr, full_hash(svc))
            },
            None => puid.wrapping_mul(SRV_EWGHT_RANGE),
        },
    }
}

/// The IPv4 address bytes in network byte order, read as a host-ordered u32, as
/// `in_addr.s_addr` is (src/lb_chash.c): on a little-endian host that is the byte-swap of
/// the natural value.
fn v4_s_addr(octets: [u8; 4]) -> u32 {
    #[cfg(target_endian = "little")]
    { u32::from_le_bytes(octets) }

    #[cfg(target_endian = "big")]
    { u32::from_be_bytes(octets) }
}

/// The address part of the server key, seeded at `0` for `addr` and `full_hash(port)` for
/// `addr-port`. For IPv4 the address folds into the seed with `full_hash`; for IPv6 with
/// XXH32 (seeded). In both cases the address bytes are in network byte order, read as a
/// host-ordered value (as `in_addr.s_addr` is, src/lb_chash.c).
fn server_addr_key(addr: std::net::SocketAddr, seed: u32) -> u32 {
    match addr {
        std::net::SocketAddr::V4(a) => full_hash(seed.wrapping_add(v4_s_addr(a.ip().octets()))),
        std::net::SocketAddr::V6(a) => alcyon_sample::hash::hash_xxh32(&a.ip().octets(), seed),
    }
}

/// Who the ring serves, as `chash_get_server_hash` decides it.
#[derive(Debug, Default)]
enum RingMembers {
    /// The active servers that are up, placed on the ring.
    Active,
    /// None is up: the first backup that is (`lbprm.fbck`; Alcyon has no `option
    /// allbackups`, which would put every backup on a ring of their own).
    FirstBackup(usize),
    #[default]
    None,
}

#[derive(Debug, Default)]
struct Ring {
    /// Which servers this ring was built from, by index; rebuilt when that changes.
    built_from: Vec<bool>,
    members: RingMembers,
    /// `(key, server index)`, sorted by key.
    points: Vec<(u32, u32)>,
    /// How many servers hold points (`tot_used`), counted when the ring is built so that
    /// a request does not count them.
    servers: usize,
    /// `hash-balance-factor`: the sum of the ring members' effective weights
    /// (`cur_eweight`), and, per server index, the member's own effective weight and the
    /// sum of the weights of the members before it (`cumulative_weight`), in the same
    /// units as HAProxy's `recount_servers`. Built once per generation; per request the
    /// pick only reads them.
    tot_weight: u64,
    eweight: Vec<u64>,
    cumulative_weight: Vec<u64>,
}

impl Ring {
    /// (Re)builds, in place, from the servers' states: the up primaries with a weight, each
    /// with `weight * 16` points keyed by its `puid` (T633: called only when a server's
    /// state or weight moves the generation, under the builder's lock). A server's points
    /// depend only on its id and weight, so the rebuilt ring is the one `HAProxy` holds,
    /// and keys move only to and from the server that changed.
    fn rebuild(&mut self, proxy: &Proxy) {
        let in_ring = |idx: usize| {
            !proxy.srv_set().backup_at(idx)
                && is_server_up(proxy, idx)
                && proxy.srv_set().effective_weight_at(idx).unwrap_or(1) > 0
        };
        self.built_from.clear();
        self.built_from.extend((0..proxy.srv_set().len()).map(in_ring));
        self.points.clear();
        self.servers = 0;
        self.tot_weight = 0;
        self.eweight = vec![0; proxy.srv_set().len()];
        self.cumulative_weight = vec![0; proxy.srv_set().len()];
        let mut cum = 0u64;
        for idx in (0..proxy.srv_set().len()).filter(|&i| self.built_from[i]) {
            // `chash_compute_server_key`: the server's base key, keyed by what `hash-key`
            // selects (`id` the default); see `chash_server_key`.
            let base = chash_server_key(proxy, idx);
            let nodes = proxy.srv_set().effective_weight_at(idx).unwrap_or(1) * BE_WEIGHT_SCALE;
            let server = u32::try_from(idx).unwrap_or(u32::MAX);
            self.points.extend((0..nodes).map(|j| (full_hash(base.wrapping_add(j)), server)));
            self.servers += usize::from(nodes > 0);
            // `hash-balance-factor`: the member's effective weight and the sum of the
            // members' weights before it (`cumulative_weight`), the same units as
            // HAProxy's `recount_servers`; weight-0 members are not on the ring and add
            // nothing to the cumulative sum, so the members cover them.
            let ew = u64::from(nodes);
            self.eweight[idx] = ew;
            self.cumulative_weight[idx] = cum;
            cum += ew;
        }
        self.tot_weight = cum;
        // Stable, so equal keys keep HAProxy's insertion order.
        self.points.sort_by_key(|&(k, _)| k);
        self.members = if !self.points.is_empty() {
            RingMembers::Active
        } else if let Some(b) = (0..proxy.srv_set().len()).find(|&i| {
            proxy.srv_set().backup_at(i) && is_server_up(proxy, i)
        }) {
            RingMembers::FirstBackup(b)
        } else {
            RingMembers::None
        };
    }
}

/// The immutable snapshot of a proxy's hash-pick state (T633): the weighted map and the
/// consistent-hash ring, both built from one generation of the servers' states and weights.
/// Built once per generation change, read by every worker afterwards, never written.
#[derive(Debug, Default)]
pub struct ChashSnap {
    /// The map of the usable primary servers: the `balance uri`/`balance source` picks.
    pub map: WeightMap,
    /// The ring of the up primary servers: the `hash-type consistent` picks.
    pub ring: Ring,
}

/// What the builder holds while the workers hold the published [`ChashSnap`]s (T633): the
/// snapshot the last build published and the generation it was built from.
#[derive(Debug, Default)]
struct SnapPub {
    snap: Option<Arc<ChashSnap>>,
    generation: u32,
}

/// One worker's view of the snapshots its hash picks are reading (T633): per hash-balanced
/// backend the worker has picked on, the generation it last saw and the `Arc` of the
/// snapshot built from it. The worker writes only its own slots; a pick takes no lock and
/// scans no server while the generation it holds is the current one. One `Arena` slot per
/// backend per worker (`show pools`, pool `lbsnap`).
#[derive(Debug, Default)]
pub struct LbSnapCache {
    slots: Vec<LbSnapSlot>,
    published: alcyon_alloc::arena::Published,
}

/// One [`LbSnapCache`] slot: the proxy's id, the generation the worker's snapshot was built
/// from, and the snapshot.
#[derive(Debug)]
pub struct LbSnapSlot {
    key: u32,
    generation: u32,
    snap: Arc<ChashSnap>,
}

/// Slots of every worker's [`LbSnapCache`], for `show pools` (pool `lbsnap`).
pub static LB_SNAP_POOL: alcyon_alloc::ArenaStats = alcyon_alloc::ArenaStats::new(
    "lbsnap",
    std::mem::size_of::<LbSnapSlot>(),
    std::mem::align_of::<LbSnapSlot>(),
    file!(),
    line!(),
);

/// `show pools` provider for the `lbsnap` pool: the slots ever created, those in use.
#[allow(clippy::unnecessary_wraps)]
pub fn lbsnap_pool_stats() -> Option<alcyon_alloc::PoolHead> {
    Some(LB_SNAP_POOL.head())
}

impl LbSnapCache {
    /// The worker's empty cache: the first pick on a hash-balanced backend makes its slot
    /// (the tests use it; the engine's cache is pre-sized, [`Self::with_hash_proxies`]).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The worker's cache for an engine holding `hash_proxies` hash-balanced proxies: the
    /// slots are reserved at creation, so a pick never grows them.
    #[must_use]
    pub fn with_hash_proxies(hash_proxies: usize) -> Self {
        let mut slots = Vec::new();
        slots.reserve(hash_proxies);
        Self { slots, ..Default::default() }
    }

    /// Ensures `slots` can hold every hash-balanced proxy in `table` without allocating on a
    /// request pick, pruning slots whose backend was deleted (`Msg::Table` worker swap).
    pub fn reserve_for_table(&mut self, table: &crate::table::Table) {
        let hash_proxies = table.hash_proxies();
        if hash_proxies == 0 && self.slots.is_empty() {
            return;
        }
        self.slots.retain(|s| {
            table.get(s.key as usize).is_some_and(|p| {
                p.has_backend
                    && matches!(
                        p.balance,
                        alcyon_config::BalanceAlgorithm::Uri | alcyon_config::BalanceAlgorithm::Source
                    )
            })
        });
        if self.slots.capacity() < hash_proxies {
            self.slots.reserve(hash_proxies - self.slots.len());
        }
    }

    /// Publishes the slot counts to `show pools` (once per loop pass, only when moved).
    pub fn publish(&mut self) {
        let mut last = self.published;
        LB_SNAP_POOL.publish_arena::<LbSnapSlot>(&mut last, self);
        self.published = last;
    }
}

impl alcyon_alloc::Arena<LbSnapSlot> for LbSnapCache {
    fn slots(&self) -> usize {
        self.slots.len()
    }

    /// Every slot is in use for the worker's lifetime: nothing to give back.
    fn live(&self) -> usize {
        self.slots.len()
    }

    fn compact(&mut self) -> usize {
        0
    }
}

impl Drop for LbSnapCache {
    fn drop(&mut self) {
        LB_SNAP_POOL.retire(&mut self.published);
    }
}

/// The hash-pick state of one proxy, shared by its workers (the `Proxy` clones).
///
/// `HAProxy` updates its map or tree only where a server changes state (`lb_map.c`,
/// `lb_chash.c`): here the map and the ring are immutable once built ([`ChashSnap`]), the
/// one current snapshot sits behind one mutex taken only when the generation has moved,
/// and each worker keeps its own `Arc` of it in its [`LbSnapCache`] (design 2026-11-16,
/// section 3.5). A pick reads the generation -- one `Acquire` load, no lock, no pass over
/// the servers -- and follows the snapshot it already holds.
///
/// The third field is the proxy's `balance uri` options, set when the proxy is built and
/// never written again: they sit here, with the rest of what a hash pick reads, because
/// `Proxy` is paid for by every proxy and must not grow (`struct_sizes`).
#[derive(Debug, Default)]
pub struct ChashRing(Mutex<SnapPub>, AtomicU32, UriHash);

impl ChashRing {
    /// The balancing state of a proxy whose `balance uri` line had the options `uri`.
    #[must_use]
    pub fn new(uri: UriHash) -> Self {
        ChashRing(Mutex::default(), AtomicU32::new(0), uri)
    }

    /// A server's state or weight was written, or the set of servers moved: the next pick
    /// from a worker holding the older snapshot takes the lock and rebuilds (like
    /// [`Fwrr::changed`]).
    pub fn changed(&self) {
        self.1.fetch_add(1, Ordering::Release);
    }

    /// The generation the current snapshot was built from.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.1.load(Ordering::Acquire)
    }

    /// The snapshot of `proxy`'s hash state at the current generation, through the worker's
    /// cache: the worker's own if its slot's generation is the current one, else the one
    /// just built (or built by another worker since the load), into the slot. Per pick in
    /// steady state: one `Acquire` load and one read through the worker's own slot -- no
    /// lock, no scan.
    fn sync<'c>(&self, proxy: &Proxy, cache: &'c mut LbSnapCache) -> &'c ChashSnap {
        let gen = self.1.load(Ordering::Acquire);
        let key = proxy.id;
        if let Some(i) = cache.slots.iter().position(|s| s.key == key) {
            let slot = &mut cache.slots[i];
            if slot.generation != gen {
                slot.snap = self.build_if_changed(proxy, gen);
                slot.generation = gen;
            }
            return &slot.snap;
        }
        // The worker's first pick on this backend: make the slot. In the engine's
        // pre-sized cache the push grows nothing.
        let snap = self.build_if_changed(proxy, gen);
        let at = cache.slots.len();
        cache.slots.push(LbSnapSlot { key, generation: gen, snap });
        &cache.slots[at].snap
    }

    /// The snapshot at generation `gen`, under the builder's lock: rebuilt only when no
    /// worker has yet built for it (a worker that lost the race reads the other's build).
    /// One pass over the servers, on the way.
    fn build_if_changed(&self, proxy: &Proxy, gen: u32) -> Arc<ChashSnap> {
        count_hash_pick_lock();
        let mut pub_ = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(snap) = pub_.snap.as_ref().filter(|_| pub_.generation == gen) {
            Arc::clone(snap)
        } else {
            count_hash_pick_scan();
            // By state and weight only: a server at its `maxconn`, or the one this worker's
            // redispatch avoids, moves no generation, so leaving it out here would keep it out
            // of every worker's map until the next state change. The pick walks past it.
            let in_map = |idx: usize| -> u32 {
                if proxy.srv_set().backup_at(idx) || !is_server_up(proxy, idx) || proxy.srv_set().effective_weight_at(idx).unwrap_or(1) == 0 {
                    0
                } else {
                    proxy.srv_set().effective_weight_at(idx).unwrap_or(1)
                }
            };
            let mut snap = ChashSnap::default();
            snap.map.rebuild(proxy, in_map);
            snap.ring.rebuild(proxy);
            let snap = Arc::new(snap);
            pub_.snap = Some(Arc::clone(&snap));
            pub_.generation = gen;
            snap
        }
    }

    /// The server `balance uri` or `balance source` (map-based) picks for `hash`, from the
    /// [`WeightMap`] of the usable primary servers; `None` when none is usable. Per request,
    /// in steady state: one `Acquire` load of the generation and one read through the
    /// worker's own snapshot -- no lock, no scan. The map is rebuilt, under the lock, only
    /// when a server's state or weight moves the generation.
    fn map_pick(&self, proxy: &Proxy, hash: u32, cache: &mut LbSnapCache) -> Option<usize> {
        let map = &self.sync(proxy, cache).map;
        // The slot's server has the key, full or not: the request waits in that server's queue
        // (`map_get_server_hash` looks at no load), as another one would have to fetch what
        // this one holds. Passed over: the server a redispatch leaves, and one whose state
        // has changed since the map was built.
        let len = u32::try_from(map.slots.len()).ok()?;
        (0..len).find_map(|off| {
            let idx = map.slots[(hash.wrapping_add(off) % len) as usize] as usize;
            is_hash_target(proxy, idx).then_some(idx)
        })
    }
}

/// Whether a failed connect is retried on a newly balanced server instead of the one that
/// failed: `stream_choose_redispatch` (`include/haproxy/stream.h`), given that
/// `option redispatch` is set and the stream is not `force-persist`.
///
/// * `after` is `redispatch_after`: `> 0` redispatches every `after`-th retry, `< 0` counts
///   back from the last one (`-1`: on it).
/// * `retries_done` is `s->conn_retries` after the failure being retried, `max_retries`
///   the stream's budget.
/// * `srv_running`: the failed server is still `SRV_ST_RUNNING`; one that is not goes at once.
/// * `direct`: the server was chosen by persistence (`SF_DIRECT`).
/// * `active_servers`: usable active servers (`srv_act`); `hash_kind`: a hash algorithm,
///   which would choose the same server again.
#[must_use]
pub fn redispatch_due(
    after: i32,
    max_retries: u16,
    retries_done: u16,
    srv_running: bool,
    direct: bool,
    active_servers: usize,
    hash_kind: bool,
) -> bool {
    if !srv_running {
        return true;
    }
    let done = i32::from(retries_done);
    if after > 0 && done % after == 0 {
        return true;
    }
    // C's `%` with a zero divisor would fault; `checked_rem` makes that "no".
    if after < 0 && done.checked_rem(i32::from(max_retries) + 1 + after) == Some(0) {
        return true;
    }
    !direct && active_servers > 1 && !hash_kind
}

#[cfg(test)]
mod fwrr_tests {
    use super::FwrrState;

    fn state(weights: &[u32]) -> FwrrState {
        let mut st = FwrrState::default();
        st.rebuild(weights.iter().map(|w| w * 16));
        st
    }

    #[test]
    fn an_unavailable_server_is_skipped_and_keeps_its_share_when_it_comes_back() {
        let mut st = state(&[1, 1, 1]);
        // s1 is full for six picks, over two windows: the others alternate...
        let skipped: Vec<usize> = (0..6).filter_map(|_| st.pick(|i| i != 1)).collect();
        assert_eq!(skipped, [0, 2, 0, 2, 0, 2]);
        // ...and it is served again as soon as it can be, without a burst.
        let after: Vec<usize> = (0..6).filter_map(|_| st.pick(|_| true)).collect();
        assert_eq!(after.iter().filter(|&&i| i == 1).count(), 2, "{after:?}");
    }

    /// A weight change before the first pick (the server is in `init`) and one that takes a
    /// server out of the trees and back (`status_down`, `status_up`).
    #[test]
    fn weight_changes_before_any_pick_and_a_server_going_away_and_back() {
        let mut st = state(&[1, 1]);
        st.weight_change(1, 3 * 16);
        let got: Vec<usize> = (0..8).filter_map(|_| st.pick(|_| true)).collect();
        assert_eq!(got.iter().filter(|&&i| i == 1).count(), 6, "{got:?}");
        st.status_down(1);
        let alone: Vec<usize> = (0..3).filter_map(|_| st.pick(|_| true)).collect();
        assert_eq!(alone, [0, 0, 0]);
        st.status_up(1, 16);
        let back: Vec<usize> = (0..6).filter_map(|_| st.pick(|_| true)).collect();
        assert_eq!(back.iter().filter(|&&i| i == 1).count(), 3, "{back:?}");
    }

    /// A weight change for a server that was queued for the next window (`Next`).
    #[test]
    fn a_weight_change_for_a_server_in_the_next_window() {
        let mut st = state(&[3, 1]);
        let mut picks = 0;
        while st.next.is_empty() {
            st.pick(|_| true).expect("a server");
            picks += 1;
            assert!(picks < 64, "no server ever queued for the next window");
        }
        let next: Vec<usize> = st.next.iter().map(|n| n.1).collect();
        for s in next {
            st.weight_change(s, 2 * 16);
        }
        let got: Vec<usize> = (0..12).filter_map(|_| st.pick(|_| true)).collect();
        assert_eq!(got.len(), 12);
    }

    #[test]
    fn nothing_usable_gives_none_and_loses_no_server() {
        let mut st = state(&[2, 1]);
        assert_eq!(st.pick(|_| false), None);
        let got: Vec<usize> = (0..6).filter_map(|_| st.pick(|_| true)).collect();
        assert_eq!(got.iter().filter(|&&i| i == 0).count(), 4, "{got:?}");
    }
}

#[cfg(test)]
mod chash_factor_tests {
    use super::chash_slots;

    /// A server whose weight range holds none of the remainder and whose `slots_per_weight` is
    /// zero would compute zero slots; HAProxy clamps to one ("But never leave a server with 0."),
    /// so the server is never dropped.
    #[test]
    fn a_server_never_drops_below_one_slot() {
        // tot_slots = (1 * 1 + 99) / 100 = 1 < tot_weight = 1000, so slots_per_weight = 0 and
        // the single remainder slot lands on another server: this one gets 0 before the clamp.
        assert_eq!(chash_slots(1, 1, 1, 0, 1000), 1);
    }

    /// The whole-slot and remainder parts add up, matching HAProxy's formula.
    #[test]
    fn slots_split_whole_and_remainder() {
        // 10 served, factor 150: tot_slots = (10 * 150 + 99) / 100 = 15, whole 5, no remainder.
        assert_eq!(chash_slots(10, 150, 1, 0, 3), 5);
        // 15 served: tot_slots = 23, whole 7, remainder 2 -> the last server (cum 2, ew 1)
        // takes the remainder (6/3 - 4/3 = 1), so 8.
        assert_eq!(chash_slots(15, 150, 1, 2, 3), 8);
    }
}

#[cfg(test)]
mod uri_tests {
    use super::{full_hash, hash_key, hash_none, uri_hash_parts};
    use alcyon_config::{HashFunction, UriHash};

    /// The fold over the two slices must hash as the joined single run, for every
    /// `hash-type` function and the `avalanche` modifier (the H2 `req_abs` + `:path` case).
    #[test]
    fn split_abs_and_path_hashes_match_joined_uri() {
        let cases = [
            ("http://h", "/"),
            ("http://h", "/a/b/c?x=1"),
            ("https://example.test:8443", "//a//b?q=1&r=2"),
            ("http://h", "*"),
        ];
        let functions = [
            HashFunction::Sdbm,
            HashFunction::Djb2,
            HashFunction::Wt6,
            HashFunction::Crc32,
            HashFunction::None,
        ];
        for (abs, path) in cases {
            let joined = if path == "*" { abs.to_string() } else { format!("{abs}{path}") };
            for whole in [false, true] {
                for path_only in [false, true] {
                    for len in [0, 1, 4, 8, 10, 15, 64] {
                        for depth_end in [0, 2, 3, 4, 5, i32::MAX] {
                            let opts = UriHash { len, depth_end, whole, path_only };
                            let (h1, t1) = uri_hash_parts(path, Some(abs), opts);
                            let (h2, t2) = uri_hash_parts(&joined, None, opts);
                            for function in functions {
                                for avalanche in [false, true] {
                                    let a = if avalanche { full_hash(hash_key(function, h1, t1)) } else { hash_key(function, h1, t1) };
                                    let b = if avalanche { full_hash(hash_key(function, h2, t2)) } else { hash_key(function, h2, t2) };
                                    assert_eq!(
                                        a,
                                        b,
                                        "function={function:?} avalanche={avalanche} abs={abs:?} path={path:?} opts={opts:?}",
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// The `hash-type` functions against `HAProxy`'s `src/hash.c` on fixed keys (measured
    /// with `hash_sdbm`/`hash_djb2`/`hash_wt6`/`hash_crc32` run as C).
    #[test]
    fn each_function_matches_haproxy_on_fixed_keys() {
        for (key, sdbm, djb2, wt6, crc32) in [
            (&b"/p0"[..], 395_637_871u32, 193_431_924, 2_327_879_945, 3_317_076_373),
            (&b"abc"[..], 807_794_786, 193_485_963, 2_483_038_440, 891_568_578),
            (&b"123"[..], 408_093_746, 193_432_059, 997_306_101, 2_286_445_522),
            (&b"/q?n=0"[..], 3_071_336_868, 2_107_814_687, 1_110_594_593, 632_990_192),
        ] {
            assert_eq!(hash_key(HashFunction::Sdbm, key, &[]), sdbm);
            assert_eq!(hash_key(HashFunction::Djb2, key, &[]), djb2);
            assert_eq!(hash_key(HashFunction::Wt6, key, &[]), wt6);
            assert_eq!(hash_key(HashFunction::Crc32, key, &[]), crc32);
        }
    }

    /// The `none` function is `read_int64` (`src/tools.c`): an optional sign, decimal
    /// digits stopping at the first other byte, saturation at 64 bits, the signed result
    /// clamped to its range, the low 32 bits the hash.
    #[test]
    fn none_reads_the_key_as_a_signed_decimal_integer() {
        assert_eq!(hash_none(b"/p0", &[]), 0, "no leading digit is 0");
        assert_eq!(hash_none(b"123", &[]), 123);
        assert_eq!(hash_none(b"", b"42"), 42, "an empty head, digits in the tail");
        assert_eq!(hash_none(b"", b"-5"), 0xffff_fffb, "empty head, negative tail");
        assert_eq!(hash_none(b"", b"+7"), 7, "empty head, plus tail");
        assert_eq!(hash_none(b"-", b"5"), 0xffff_fffb, "-5 as u32");
        assert_eq!(hash_none(b"+7", &[]), 7);
        assert_eq!(hash_none(b"12x", b"34"), 12, "stops at the first non-digit");
        assert_eq!(hash_none(b"99999999999999999999", &[]), i64::MAX as u32, "overflows to LLONG_MAX");
        assert_eq!(hash_none(b"-99999999999999999999", &[]), i64::MIN as u32, "underflows to LLONG_MIN");
        assert_eq!(hash_none(b"9223372036854775808", &[]), i64::MAX as u32, "2^63 is LLONG_MAX");
        assert_eq!(hash_none(b"-9223372036854775808", &[]), i64::MIN as u32, "-2^63 is exact");
        assert_eq!(hash_none(b"18446744073709551615", &[]), i64::MAX as u32, "2^64-1 is LLONG_MAX");
        assert_eq!(hash_none(b"18446744073709551619", &[]), i64::MAX as u32, "overflow at the add, not the multiply");
        assert_eq!(hash_none(b"999999999999999999999", &[]), i64::MAX as u32, "digits after the overflow are eaten");
        assert_eq!(hash_none(b"", b""), 0, "an empty key");
    }

    #[test]
    fn reserve_for_table_grows_capacity_and_prunes_deleted_backend() {
        use super::LbSnapCache;
        let cfg = alcyon_config::parse_str(
            "defaults\n  mode http\nbackend h1\n  balance uri\n  hash-type consistent\n  server s1 127.0.0.1:80\n",
        )
        .expect("parse");
        let tbl = crate::engine::Engine::build_shared_state(&cfg).expect("proxies").arc();
        let mut cache = LbSnapCache::with_hash_proxies(0);
        assert_eq!(cache.slots.capacity(), 0);
        cache.reserve_for_table(&tbl);
        assert!(cache.slots.capacity() >= 1);
        let _ = tbl[0].select_server_with_key_idx(None, Some("/a"), &mut cache);
        assert_eq!(cache.slots.len(), 1);
        let gone = tbl.remove(0);
        cache.reserve_for_table(&gone);
        assert!(cache.slots.is_empty());
    }
}

#[cfg(test)]
mod chash_tests {
    use super::{chash_server_key, full_hash, server_addr_key, SRV_EWGHT_RANGE};

    /// A server with no address (an unresolvable `init-addr none`, in `SRV_ADMF_RMAINT`)
    /// falls back to the `id` key for `addr` and `addr-port`, as `chash_compute_server_key`
    /// does when the family is neither `AF_INET` nor `AF_INET6`.
    #[test]
    fn addr_and_addr_port_fall_back_to_id_without_an_address() {
        let cfg = alcyon_config::parse_str(
            "defaults\n  mode http\nbackend b\n  balance uri\n  hash-type consistent\n\
             server s1 a.test:80 init-addr none hash-key addr\n\
             server s2 127.0.0.1:2 hash-key addr\n\
             server s3 127.0.0.2:3 hash-key addr-port\n\
             server s4 a.test:81 init-addr none hash-key addr-port\n",
        )
        .expect("parse");
        let tbl = crate::engine::Engine::build_shared_state(&cfg).expect("proxies").arc();
        let p = &tbl[0];
        // No address: the `id` fallback.
        assert_eq!(chash_server_key(p, 0), p.server_puid(0).wrapping_mul(SRV_EWGHT_RANGE));
        assert_eq!(chash_server_key(p, 3), p.server_puid(3).wrapping_mul(SRV_EWGHT_RANGE));
        // Has an address: keyed by the address, not the id.
        assert_ne!(chash_server_key(p, 1), p.server_puid(1).wrapping_mul(SRV_EWGHT_RANGE));
        assert_ne!(chash_server_key(p, 2), p.server_puid(2).wrapping_mul(SRV_EWGHT_RANGE));
    }

    /// An IPv6 address is folded with XXH32 (seeded by the port for `addr-port`), not by the
    /// IPv4 `full_hash` path.
    #[test]
    fn ipv6_addresses_are_xxh32() {
        let v6: std::net::SocketAddr = "[::1]:80".parse().unwrap();
        let addr = server_addr_key(v6, 0);
        let addr_port = server_addr_key(v6, full_hash(80));
        assert_ne!(addr, addr_port, "the port seed distinguishes addr from addr-port");
    }
}
