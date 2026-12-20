// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/vars.c and src/sample.c (`sample_conv_var2smp`).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The variable store: what `set-var` keeps and `var()` gives back (T364).
//!
//! A variable holds a whole [`Sample`], its type included, as `HAProxy`'s `struct var` holds a
//! `struct sample` (`var_set` / `smp_fetch_var`, src/vars.c). Whatever reads it casts from that
//! type with the cast table (`cast.rs`), as it would straight from the fetch: a `bin` variable
//! into a string converter stops at its first NUL, an `int` into `hex` is its 8 bytes.
//!
//! Every read and write of a variable goes through this module.
//!
//! # Storage, and why a request allocates nothing for it (T364 S6)
//!
//! - **Names are interned** once per process ([`intern`]): `vars_check` interns every name the
//!   configuration checks at load, and a name first seen at run time is interned on its first
//!   set (warm-up). A name is a `u32` index from then on.
//! - **A [`VarStore`] is a slot vector** indexed by that number. A slot holds a scalar inline,
//!   or the bytes of a `str`/`bin`/unusual method in its own buffer. Clearing a slot keeps the
//!   buffer's capacity, so the next transaction's value of the same variable is copied into it:
//!   a keep-alive connection sets its variables with no allocation once the first request has
//!   sized the buffers. A value bigger than the buffer adopts the sample's own allocation (a
//!   move, no copy); a value copied from a constant reserves with `try_reserve`, and a failed
//!   reservation is `HAProxy`'s failed `malloc` in `var_set`: the variable becomes a `bool`.
//! - **One store per stream** holds its `sess.`, `txn.`, `req.` and `res.` variables. While the
//!   stream runs, the store is swapped into the thread's [`CURRENT_VARS`] ([`enter`]/[`leave`],
//!   a `mem::swap`: nothing is copied or allocated) so the fetches and converters, which get no
//!   stream, read it. The end of a transaction clears the `txn`/`req`/`res` slots.
//! - **Spare stores** of ended sessions are kept per thread ([`VarStore::new`] takes one, `Drop`
//!   gives it back), so a new connection reuses the slots and buffers of an old one. This is the
//!   only cache of stores in the tree; T372 P0 replaces it with `alcyon_alloc::Pool<T>`
//!   (docs/design/pools-2026-10-18.md §4.1): see [`VARS`].
//! - Reading a `str`/`bin` variable still copies it into an owned [`Sample`] (one allocation):
//!   a borrowed sample in the evaluator is tradeoff.md §6.13 work, not this store's.
//!
//! `proc.` variables are one store per process ([`GLOBAL_PROC_VARS`]), a health check's run has
//! its own (`check.`).
//!
//! The thread store is a `RefCell`. Every borrow is a `try_borrow*` held inside one function of
//! this module: a nested borrow reads as "no variable" or writes nothing, never a panic.

use crate::cast::cast;
use crate::sample::{Sample, SampleType, Smp};
use std::borrow::Cow;
use alcyon_proto::htx::HttpMethod;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{LazyLock, RwLock};

// ---------------------------------------------------------------------------------------------
// Names

/// The scope a variable name starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    Proc,
    Sess,
    Txn,
    Req,
    Res,
    Check,
    /// `psess.`/`ptxn.`/... (no sub-streams in Alcyon) or anything else.
    #[default]
    Other,
}

impl Scope {
    /// The scope of the full name `name`.
    #[must_use]
    pub fn of(name: &str) -> Self {
        match name.split('.').next() {
            Some("proc") => Self::Proc,
            Some("sess") => Self::Sess,
            Some("txn") => Self::Txn,
            Some("req") => Self::Req,
            Some("res") => Self::Res,
            Some("check") => Self::Check,
            _ => Self::Other,
        }
    }

    /// The scopes a transaction owns: they end with it.
    const fn of_txn(self) -> bool {
        matches!(self, Self::Txn | Self::Req | Self::Res)
    }
}

/// Every variable name the process has seen, and its number.
#[derive(Default)]
struct Names {
    ids: HashMap<Box<str>, u32>,
    names: Vec<Box<str>>,
}

/// The names only grow; a configuration has a few dozen. The cap keeps a runaway (a name built
/// at run time) from growing every store without bound.
const MAX_NAMES: usize = 1 << 16;

static NAMES: LazyLock<RwLock<Names>> = LazyLock::new(|| RwLock::new(Names::default()));

thread_local! {
    static LOOKUPS: Cell<u64> = const { Cell::new(0) };
}

/// How many by-name lookups of a variable (`NAMES` read + hash) this thread has made (debug
/// builds only; always 0 in release): a test reads it around requests to show that a name the
/// configuration gives is resolved at load (T595).
#[must_use]
pub fn name_lookups_on_this_thread() -> u64 {
    LOOKUPS.with(Cell::get)
}

/// The number of `name`, if it has one.
fn lookup(name: &str) -> Option<u32> {
    #[cfg(debug_assertions)]
    LOOKUPS.with(|n| n.set(n.get() + 1));
    NAMES.read().ok()?.ids.get(name).copied()
}

/// The number of `name`, given it on first sight: at load for the names the configuration
/// checks (`vars_check`), else on the first set. `None` past [`MAX_NAMES`].
pub fn intern(name: &str) -> Option<u32> {
    if let Some(id) = lookup(name) {
        return Some(id);
    }
    let mut w = NAMES.write().ok()?;
    intern_locked(&mut w, name)
}

/// [`intern`] under the write lock: another thread may have given `name` its number between
/// the read that missed and the write lock.
fn intern_locked(w: &mut Names, name: &str) -> Option<u32> {
    if let Some(&id) = w.ids.get(name) {
        return Some(id);
    }
    if w.names.len() >= MAX_NAMES {
        return None;
    }
    let id = u32::try_from(w.names.len()).ok()?;
    w.names.push(name.into());
    w.ids.insert(name.into(), id);
    Some(id)
}

/// Makes `slots` at least `len` long; `None` (and `slots` as it was) when the memory is not there.
fn grow_to(slots: &mut Vec<Slot>, len: usize) -> Option<()> {
    if slots.len() < len {
        reserve_more(slots, len - slots.len())?;
        slots.resize_with(len, Slot::default);
    }
    Some(())
}

/// What runs when a reservation is refused, before it is tried once more: the runtime's
/// `pool_gc` (T445), which empties the caches and trims the heap.
static ALLOC_FAILURE_HOOK: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// Sets the collector a refused reservation runs before its one retry (the first call wins).
pub fn set_alloc_failure_hook(f: fn()) {
    let _ = ALLOC_FAILURE_HOOK.set(f);
}

/// Room for `extra` more elements in `v`; `None` when the memory is not there (the allocator
/// refuses, or the size cannot be addressed). A refusal runs the collector and is tried once
/// more, as `HAProxy` retries `SSL_new` after `pool_gc` (`src/ssl_sock.c:6074`).
fn reserve_more<T>(v: &mut Vec<T>, extra: usize) -> Option<()> {
    if v.try_reserve(extra).is_ok() {
        return Some(());
    }
    (ALLOC_FAILURE_HOOK.get()?)();
    v.try_reserve(extra).ok()
}

// ---------------------------------------------------------------------------------------------
// Slots

/// The known methods, as a slot keeps them (an unusual one is its bytes).
const METHODS: [HttpMethod; 9] = [
    HttpMethod::Get,
    HttpMethod::Head,
    HttpMethod::Post,
    HttpMethod::Put,
    HttpMethod::Delete,
    HttpMethod::Connect,
    HttpMethod::Options,
    HttpMethod::Trace,
    HttpMethod::Patch,
];

/// What a slot holds; the bytes of `Str`/`Bin`/`MethOther` are in the slot's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Val {
    #[default]
    Absent,
    Bool(bool),
    Sint(i64),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Meth(u8),
    Str,
    Bin,
    MethOther,
}

#[derive(Debug, Clone, Default)]
struct Slot {
    val: Val,
    scope: Scope,
    /// The value's bytes for a `Str` (its UTF-8: bytetext), `Bin` or `MethOther`; empty
    /// otherwise. Its capacity outlives the value.
    buf: Vec<u8>,
}

impl Slot {
    fn clear(&mut self) {
        self.val = Val::Absent;
        self.buf.clear();
    }

    fn sample(&self) -> Option<Sample> {
        Some(match self.val {
            Val::Absent => return None,
            Val::Bool(b) => Sample::Bool(b),
            Val::Sint(n) => Sample::Sint(n),
            Val::Ipv4(a) => Sample::Ipv4(a),
            Val::Ipv6(a) => Sample::Ipv6(a),
            Val::Meth(m) => Sample::Meth(METHODS.get(usize::from(m))?.clone()),
            // The one copy of a read (module doc): borrowed samples are §6.13 work.
            Val::Str => Sample::Str(String::from_utf8(self.buf.clone()).ok()?),
            Val::Bin => Sample::Bin(self.buf.clone()),
            Val::MethOther => Sample::Meth(HttpMethod::Other(String::from_utf8(self.buf.clone()).ok()?)),
        })
    }

    /// The bytes the value holds beyond its `struct var` (accounting): a `str` counts a
    /// character per byte of bytetext.
    fn extra_bytes(&self) -> u64 {
        let n = match self.val {
            Val::Str => self.buf.iter().filter(|&&b| b & 0xC0 != 0x80).count(),
            Val::Bin | Val::MethOther => self.buf.len(),
            _ => 0,
        };
        n as u64
    }

    fn same_value(&self, other: &Slot) -> bool {
        self.val == other.val && self.buf == other.buf
    }

    /// What a failed allocation leaves (`var_set`): a `bool` of what the variable held.
    fn as_bool(&self) -> bool {
        match self.val {
            Val::Sint(n) => n != 0,
            Val::Bool(b) => b,
            Val::Ipv4(a) => !a.is_unspecified(),
            _ => false,
        }
    }

    /// Sets a `str` value from the ASCII bytes `b`, copied into the buffer (no `String`, no
    /// UTF-8 check: an ASCII text is its own bytetext).
    fn set_ascii(&mut self, b: &[u8]) {
        self.buf.clear();
        let Some(()) = reserve_more(&mut self.buf, b.len()) else { return self.val = Val::Bool(self.as_bool()) };
        self.buf.extend_from_slice(b);
        self.val = Val::Str;
    }

    /// Sets the value from `v`. Bytes go into the buffer when it has the room; else an owned
    /// sample's own allocation becomes the buffer, and a borrowed one is copied after a
    /// `try_reserve` (on failure the variable becomes a `bool`).
    fn set(&mut self, v: In<'_>) {
        // A text sample is copied in like a borrowed one, and its string given back for the
        // next fetch (T437): the buffer keeps its capacity from one value to the next.
        if let In::Owned(smp @ Sample::Str(_)) = v {
            self.set(In::Ref(&smp));
            crate::spare::give_sample(smp);
            return;
        }
        let (val, bytes): (Val, Bytes<'_>) = match v {
            In::Owned(s) => match s {
                Sample::Bool(b) => (Val::Bool(b), Bytes::None),
                Sample::Sint(n) => (Val::Sint(n), Bytes::None),
                Sample::Ipv4(a) => (Val::Ipv4(a), Bytes::None),
                Sample::Ipv6(a) => (Val::Ipv6(a), Bytes::None),
                Sample::Str(t) => (Val::Str, Bytes::Owned(t.into_bytes())),
                Sample::Bin(b) => (Val::Bin, Bytes::Owned(b)),
                Sample::Meth(HttpMethod::Other(m)) => (Val::MethOther, Bytes::Owned(m.into_bytes())),
                Sample::Meth(m) => (Val::Meth(meth_code(&m)), Bytes::None),
            },
            In::Ref(s) => match s {
                Sample::Bool(b) => (Val::Bool(*b), Bytes::None),
                Sample::Sint(n) => (Val::Sint(*n), Bytes::None),
                Sample::Ipv4(a) => (Val::Ipv4(*a), Bytes::None),
                Sample::Ipv6(a) => (Val::Ipv6(*a), Bytes::None),
                Sample::Str(t) => (Val::Str, Bytes::Ref(t.as_bytes())),
                Sample::Bin(b) => (Val::Bin, Bytes::Ref(b)),
                Sample::Meth(HttpMethod::Other(m)) => (Val::MethOther, Bytes::Ref(m.as_bytes())),
                Sample::Meth(m) => (Val::Meth(meth_code(m)), Bytes::None),
            },
        };
        match bytes {
            Bytes::None => self.buf.clear(),
            Bytes::Owned(b) if b.len() > self.buf.capacity() => self.buf = b,
            Bytes::Owned(b) => {
                self.buf.clear();
                self.buf.extend_from_slice(&b);
            }
            Bytes::Ref(b) => {
                self.buf.clear();
                let Some(()) = reserve_more(&mut self.buf, b.len()) else { return self.val = Val::Bool(self.as_bool()) };
                self.buf.extend_from_slice(b);
            }
        }
        self.val = val;
    }
}

fn meth_code(m: &HttpMethod) -> u8 {
    METHODS.iter().position(|k| k == m).and_then(|i| u8::try_from(i).ok()).unwrap_or(0)
}

enum Bytes<'a> {
    None,
    Owned(Vec<u8>),
    Ref(&'a [u8]),
}

/// A value to store: a sample that is the store's to keep, or one it copies (a constant of the
/// configuration, which then costs no allocation at all).
pub enum In<'a> {
    Owned(Sample),
    Ref(&'a Sample),
}

impl In<'_> {
    fn is_bytes(&self) -> bool {
        let s = match self {
            In::Owned(s) => s,
            In::Ref(s) => *s,
        };
        matches!(s, Sample::Str(_) | Sample::Bin(_) | Sample::Meth(HttpMethod::Other(_)))
    }

    fn extra_bytes(&self) -> u64 {
        let s = match self {
            In::Owned(s) => s,
            In::Ref(s) => *s,
        };
        let n = match s {
            Sample::Str(t) => t.chars().count(),
            Sample::Bin(b) => b.len(),
            Sample::Meth(HttpMethod::Other(m)) => m.len(),
            _ => 0,
        };
        n as u64
    }
}

// ---------------------------------------------------------------------------------------------
// The store

/// The variables of one owner: a stream (all its `sess.`/`txn.`/`req.`/`res.` ones), the
/// process (`proc.`) or a health check's run (`check.`). See the module doc.
#[derive(Debug, Default)]
pub struct VarStore {
    slots: Vec<Slot>,
}

/// The spare stores of this thread (module doc), at most [`SPARE_MAX`]: the `vars` pool
/// (`HAProxy`'s name for the same objects), each a [`SlotVec`].
const SPARE_MAX: usize = 256;
/// The bytes of value buffers a spare store keeps; past it, its buffers are freed on return.
const SPARE_KEEP_BYTES: usize = 4096;

alcyon_alloc::declare_pool!(
    /// `show pools` `vars`. The values held request data: wiped when given back under
    /// `tune.alcyon.zero-spares`.
    static VARS: Pool<SlotVec> = alcyon_alloc::PoolSpec::new("vars").max_count(SPARE_MAX).spares();
);

/// Lists the pool in `show pools` from the start.
pub fn register_pools() {
    VARS.register();
}

/// The slots of a spare store, as the pool keeps them.
#[derive(Debug, Default)]
struct SlotVec(Vec<Slot>);

impl alcyon_alloc::Poolable for SlotVec {
    fn footprint(&self) -> usize {
        self.0.capacity() * std::mem::size_of::<Slot>() + self.0.iter().map(|s| s.buf.capacity()).sum::<usize>()
    }

    /// Values gone, buffers kept up to [`SPARE_KEEP_BYTES`] in all (the used bytes wiped first
    /// when `wipe`).
    fn reset(&mut self, wipe: bool) {
        let mut kept = 0;
        for s in &mut self.0 {
            if wipe {
                alcyon_alloc::wipe_bytes(&mut s.buf);
            }
            s.clear();
            kept += s.buf.capacity();
            if kept > SPARE_KEEP_BYTES {
                s.buf = Vec::new();
            }
        }
    }

    fn keep(&self, max_footprint: usize) -> bool {
        self.0.capacity() != 0 && self.footprint() <= max_footprint
    }

    fn try_new() -> Option<Self> {
        Some(SlotVec(Vec::new()))
    }
}

thread_local! {
    /// Whether a stream runs on this thread ([`enter`]/[`leave`]): its store is then in
    /// [`CURRENT_VARS`], and the session's own is empty.
    static RUNNING: Cell<bool> = const { Cell::new(false) };
}

impl VarStore {
    /// An empty store, with nothing allocated.
    #[must_use]
    pub const fn empty() -> Self {
        Self { slots: Vec::new() }
    }

    /// An empty store, the slots and buffers of a spare one if this thread has one.
    #[must_use]
    pub fn new() -> Self {
        Self { slots: VARS.take_raw(<SlotVec as alcyon_alloc::Poolable>::try_new).unwrap_or_default().0 }
    }

    /// A copy of this store, in the slots of a spare one if this thread has one: the variables
    /// as they are now (a `do-log` line is sent later, with these).
    #[must_use]
    pub fn snapshot(&self) -> Self {
        let mut s = Self::new();
        s.slots.truncate(self.slots.len());
        s.slots.resize_with(self.slots.len(), Slot::default);
        for (d, o) in s.slots.iter_mut().zip(&self.slots) {
            d.val = o.val;
            d.scope = o.scope;
            d.buf.clear();
            d.buf.extend_from_slice(&o.buf);
        }
        s
    }

    fn slot(&self, name: &str) -> Option<&Slot> {
        self.slot_id(lookup(name)?)
    }

    fn slot_id(&self, id: u32) -> Option<&Slot> {
        let s = self.slots.get(id as usize)?;
        (s.val != Val::Absent).then_some(s)
    }

    /// [`Self::get`] of a variable whose number is known (T595).
    #[must_use]
    pub fn get_id(&self, id: u32) -> Option<Sample> {
        self.slot_id(id)?.sample()
    }

    /// [`Self::int`] of a variable whose number is known.
    #[must_use]
    pub fn int_id(&self, id: u32) -> Option<i64> {
        match self.slot_id(id)?.val {
            Val::Sint(n) => Some(n),
            _ => None,
        }
    }

    /// [`Self::contains_key`] of a variable whose number is known.
    #[must_use]
    pub fn contains_id(&self, id: u32) -> bool {
        self.slot_id(id).is_some()
    }

    /// [`Self::remove`] of a variable whose number is known.
    pub fn remove_id(&mut self, id: u32) {
        if let Some(s) = self.slots.get_mut(id as usize) {
            s.clear();
        }
    }

    /// The value of `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Sample> {
        self.slot(name)?.sample()
    }

    /// The value of `name` when it is an integer (`ifgt`/`iflt` compare only those).
    #[must_use]
    pub fn int(&self, name: &str) -> Option<i64> {
        match self.slot(name)?.val {
            Val::Sint(n) => Some(n),
            _ => None,
        }
    }

    /// Whether `name` has a value.
    #[must_use]
    pub fn contains_key(&self, name: &str) -> bool {
        self.slot(name).is_some()
    }

    /// Whether no variable has a value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(|s| s.val == Val::Absent)
    }

    /// Sets `name` with no accounting (a test, or a value already admitted). Nothing is stored
    /// past [`MAX_NAMES`] names or when the slots cannot grow.
    pub fn insert(&mut self, name: impl AsRef<str>, smp: Sample) {
        let name = name.as_ref();
        if let Some(id) = intern(name) {
            self.write(id, Scope::of(name), In::Owned(smp));
        }
    }

    fn write(&mut self, id: u32, scope: Scope, v: In<'_>) -> bool {
        let i = id as usize;
        // Grows only for a name this store has not held yet: on warm-up.
        let Some(()) = grow_to(&mut self.slots, i + 1) else { return false };
        let slot = &mut self.slots[i];
        slot.scope = scope;
        slot.set(v);
        true
    }

    /// [`Self::write`] of the text `b`, all ASCII.
    fn write_ascii(&mut self, id: u32, scope: Scope, b: &[u8]) -> bool {
        debug_assert!(b.is_ascii());
        let i = id as usize;
        let Some(()) = grow_to(&mut self.slots, i + 1) else { return false };
        let slot = &mut self.slots[i];
        slot.scope = scope;
        slot.set_ascii(b);
        true
    }

    /// Removes `name` (its buffer stays for the next value).
    pub fn remove(&mut self, name: &str) {
        if let Some(s) = lookup(name).and_then(|id| self.slots.get_mut(id as usize)) {
            s.clear();
        }
    }

    /// Removes every variable.
    pub fn clear(&mut self) {
        self.slots.iter_mut().for_each(Slot::clear);
    }

    /// Removes the variables of `scope`.
    pub fn clear_scope(&mut self, scope: Scope) {
        self.slots.iter_mut().filter(|s| s.scope == scope).for_each(Slot::clear);
    }

    /// Removes the variables of the transaction (`txn.`, `req.`, `res.`): the session's stay.
    pub fn clear_txn(&mut self) {
        self.slots.iter_mut().filter(|s| s.scope.of_txn()).for_each(Slot::clear);
    }

    /// Every variable, named, sorted by number (for `dump_all_vars`, which sorts by name).
    #[must_use]
    pub fn entries(&self) -> Vec<(String, Sample)> {
        let Ok(names) = NAMES.read() else { return Vec::new() };
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| Some((names.names.get(i)?.to_string(), s.sample()?)))
            .collect()
    }

    /// Makes this store's `scope` variables those of `from` (an H2 stream whose connection
    /// is gone keeps a copy of its `sess.` variables; a session adopts its connection rules').
    pub fn copy_scope_from(&mut self, from: &VarStore, scope: Scope) {
        self.clear_scope(scope);
        for (i, s) in from.slots.iter().enumerate() {
            if s.scope == scope && s.val != Val::Absent {
                let Some(()) = grow_to(&mut self.slots, i + 1) else { return };
                self.slots[i].clone_from(s);
            }
        }
    }

    /// The accounting sizes of the variables held.
    fn sizes(&self) -> Sizes {
        let mut z = Sizes::default();
        for s in self.slots.iter().filter(|s| s.val != Val::Absent) {
            let c = VAR_STRUCT_COST + s.extra_bytes();
            z.all += c;
            match s.scope {
                Scope::Req | Scope::Res => {
                    z.reqres += c;
                    z.txn += c;
                    z.sess += c;
                }
                Scope::Txn => {
                    z.txn += c;
                    z.sess += c;
                }
                Scope::Sess => z.sess += c,
                Scope::Check => {
                    z.check += c;
                    z.sess += c;
                }
                Scope::Proc | Scope::Other => {}
            }
        }
        z
    }
}

impl Clone for VarStore {
    fn clone(&self) -> Self {
        let mut c = Self::new();
        c.clone_from(self);
        c
    }

    fn clone_from(&mut self, from: &Self) {
        self.clear();
        let Some(()) = grow_to(&mut self.slots, from.slots.len()) else { return };
        for (d, s) in self.slots.iter_mut().zip(&from.slots) {
            if s.val != Val::Absent {
                d.clone_from(s);
            }
        }
    }
}

impl Drop for VarStore {
    fn drop(&mut self) {
        if self.slots.capacity() != 0 {
            VARS.give(SlotVec(std::mem::take(&mut self.slots)));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The thread's store and the process's

thread_local! {
    /// The variables of the stream running on this thread, for the fetches and converters,
    /// which get no stream. [`enter`] swaps a stream's store in for each run, [`leave`] back.
    pub static CURRENT_VARS: RefCell<VarStore> = const { RefCell::new(VarStore::empty()) };
    /// The `sess.` variables of the stream running on this thread when they are its
    /// connection's, not its own: an HTTP/2 or HTTP/3 stream's ([`enter_sess`]). Its streams
    /// read and write the connection's one store, live, as `HAProxy`'s read `sess->vars`
    /// (E3-1): what one sets, another still served sees at once. An HTTP/1 stream's session
    /// is its own: its `sess.` variables stay in [`CURRENT_VARS`] and this is not used.
    pub static SESS_VARS: RefCell<VarStore> = const { RefCell::new(VarStore::empty()) };
    /// Whether [`SESS_VARS`] holds the running stream's connection's store.
    static SESS_BOUND: Cell<bool> = const { Cell::new(false) };
}

/// Whether the running stream's `sess.` variables are in [`SESS_VARS`].
fn sess_bound() -> bool {
    SESS_BOUND.try_with(Cell::get).unwrap_or(false)
}

/// The thread's store that holds the running stream's variables of `scope`: [`SESS_VARS`]
/// for `sess.` ones while it is bound, else [`CURRENT_VARS`]. Only a `sess.` name looks at
/// the flag: an HTTP/1 stream's `txn.` variables cost what they did.
fn store_of(scope: Scope) -> &'static std::thread::LocalKey<RefCell<VarStore>> {
    if scope == Scope::Sess && sess_bound() {
        &SESS_VARS
    } else {
        &CURRENT_VARS
    }
}

/// [`with_current`] for the store of `scope` ([`store_of`]).
fn with_scope<R>(scope: Scope, f: impl FnOnce(&VarStore) -> R) -> Option<R> {
    store_of(scope).try_with(|v| v.try_borrow().ok().map(|m| f(&m))).ok().flatten()
}

/// [`with_current_mut`] for the store of `scope` ([`store_of`]).
fn with_scope_mut<R>(scope: Scope, f: impl FnOnce(&mut VarStore) -> R) -> Option<R> {
    store_of(scope).try_with(|v| v.try_borrow_mut().ok().map(|mut m| f(&mut m))).ok().flatten()
}

/// [`with_stream`] for the variables of `scope`: those of the stream's connection for a
/// `sess.` one while an HTTP/2 or HTTP/3 stream runs ([`enter_sess`]).
pub fn with_stream_scope<R>(own: &mut VarStore, scope: Scope, f: impl FnOnce(&mut VarStore) -> R) -> Option<R> {
    if RUNNING.try_with(Cell::get).unwrap_or(false) {
        with_scope_mut(scope, f)
    } else {
        Some(f(own))
    }
}

/// The accounting sizes of the running stream's store that is not `scope`'s, while the
/// `sess.` one is bound: the session's total counts both (`var_accounting_add`).
fn other_sizes(scope: Scope) -> Sizes {
    if !sess_bound() {
        return Sizes::default();
    }
    let other = if scope == Scope::Sess { &CURRENT_VARS } else { &SESS_VARS };
    other.try_with(|v| v.try_borrow().ok().map(|m| m.sizes())).ok().flatten().unwrap_or_default()
}

/// An HTTP/2 or HTTP/3 stream's run starts ([`enter`] first): `conn`, its connection's
/// store, becomes the thread's [`SESS_VARS`] (a swap: `conn` holds the thread's empty one
/// until [`leave_sess`]), where every `sess.` variable of the run is read and written.
pub fn enter_sess(conn: &mut VarStore) {
    let _ = SESS_VARS.try_with(|c| {
        if let Ok(mut c) = c.try_borrow_mut() {
            std::mem::swap(&mut *c, conn);
            conn.clear();
        }
    });
    let _ = SESS_BOUND.try_with(|b| b.set(true));
}

/// The run of [`enter_sess`] ends: the connection's store goes back to `conn`, or, for a
/// connection that is gone (`None`), is emptied. Nothing to do when none was bound.
pub fn leave_sess(conn: Option<&mut VarStore>) {
    if !sess_bound() {
        return;
    }
    let _ = SESS_VARS.try_with(|c| {
        if let Ok(mut c) = c.try_borrow_mut() {
            if let Some(conn) = conn {
                std::mem::swap(&mut *c, conn);
            }
            c.clear();
        }
    });
    let _ = SESS_BOUND.try_with(|b| b.set(false));
}

/// A copy of the running stream's variables, its connection's `sess.` ones included when
/// they are bound ([`enter_sess`]): what a `do-log` line sent later prints.
#[must_use]
pub fn snapshot_running() -> VarStore {
    let mut s = with_current(VarStore::snapshot).unwrap_or_default();
    if sess_bound() {
        let _ = SESS_VARS.try_with(|v| v.try_borrow().map(|m| s.copy_scope_from(&m, Scope::Sess)));
    }
    s
}

/// Sets whether the running stream's `sess.` variables are read in [`SESS_VARS`], and says
/// whether they were: a `do-log` line sent from a [`snapshot_running`], which holds them,
/// reads them there and not in the live store.
#[must_use]
pub fn set_sess_bound(bound: bool) -> bool {
    SESS_BOUND.try_with(|b| b.replace(bound)).unwrap_or(false)
}

/// Every variable of the running stream, named: its own and, while they are bound, its
/// connection's `sess.` ones (for `dump_all_vars`).
#[must_use]
pub fn running_entries() -> Vec<(String, Sample)> {
    let mut e = with_current(VarStore::entries).unwrap_or_default();
    if sess_bound() {
        e.extend(with_scope(Scope::Sess, VarStore::entries).unwrap_or_default());
    }
    e
}

/// The `proc.` variables, shared by every thread.
pub static GLOBAL_PROC_VARS: LazyLock<RwLock<VarStore>> = LazyLock::new(|| RwLock::new(VarStore::empty()));

/// Whether a panic unwound through a change of the variable names or the `proc.` variables
/// (T447).
pub(crate) fn poisoned() -> bool {
    NAMES.is_poisoned() || GLOBAL_PROC_VARS.is_poisoned()
}

/// A stream's run starts: its store `vars` becomes the thread's (a swap), and `vars` holds the
/// thread's empty one until [`leave`].
pub fn enter(vars: &mut VarStore) {
    let _ = CURRENT_VARS.try_with(|c| {
        if let Ok(mut c) = c.try_borrow_mut() {
            std::mem::swap(&mut *c, vars);
            vars.clear();
        }
    });
    let _ = RUNNING.try_with(|r| r.set(true));
}

/// A stream's run ends: the thread's store goes back to `vars`, or, for a stream that is
/// gone (`None`), is emptied.
pub fn leave(vars: Option<&mut VarStore>) {
    let _ = CURRENT_VARS.try_with(|c| {
        if let Ok(mut c) = c.try_borrow_mut() {
            if let Some(vars) = vars {
                std::mem::swap(&mut *c, vars);
            }
            c.clear();
        }
    });
    let _ = RUNNING.try_with(|r| r.set(false));
}

/// Runs `f` on the store of the stream whose own is `own`: the thread's while the stream runs
/// ([`enter`]), `own` otherwise. `None` when the thread's is already borrowed.
pub fn with_stream<R>(own: &mut VarStore, f: impl FnOnce(&mut VarStore) -> R) -> Option<R> {
    if RUNNING.try_with(Cell::get).unwrap_or(false) {
        with_current_mut(f)
    } else {
        Some(f(own))
    }
}

fn is_proc(name: &str) -> bool {
    name.starts_with("proc.")
}

/// Runs `f` on the thread's stream variables; `None` when they are already borrowed.
pub fn with_current<R>(f: impl FnOnce(&VarStore) -> R) -> Option<R> {
    CURRENT_VARS.try_with(|v| v.try_borrow().ok().map(|m| f(&m))).ok().flatten()
}

/// Runs `f` on the thread's stream variables, to change them; `None` when they are borrowed.
pub fn with_current_mut<R>(f: impl FnOnce(&mut VarStore) -> R) -> Option<R> {
    CURRENT_VARS.try_with(|v| v.try_borrow_mut().ok().map(|mut m| f(&mut m))).ok().flatten()
}

/// The value of `proc.<name>`.
#[must_use]
pub fn get_proc(name: &str) -> Option<Sample> {
    GLOBAL_PROC_VARS.read().ok()?.get(name)
}

/// Sets `proc.<name>`, unless it does not fit `tune.vars.proc-max-size` / `global-max-size`.
pub fn set_proc(name: &str, smp: Sample) {
    set_proc_in(name, In::Owned(smp));
}

fn set_proc_in(name: &str, v: In<'_>) {
    // The running stream's variables count in the process total too (see [`admit`]).
    let stream = if limits_set() { with_current(|m| m.sizes().sess).unwrap_or(0) + other_sizes(Scope::Txn).sess } else { 0 };
    if let Ok(mut lock) = GLOBAL_PROC_VARS.write() {
        put(&mut lock, name, v, stream);
    }
}

/// The `proc.` variables, copied out (for `dump_all_vars`).
#[must_use]
pub fn proc_snapshot() -> Vec<(String, Sample)> {
    GLOBAL_PROC_VARS.read().map(|m| m.entries()).unwrap_or_default()
}

/// The value of the variable `name` (scope prefix included): `vars_get_by_desc`. A `proc.`
/// name reads the process's, any other the running stream's.
#[must_use]
pub fn get(name: &str) -> Option<Sample> {
    if is_proc(name) {
        return get_proc(name);
    }
    with_scope(Scope::of(name), |m| m.get(name)).flatten()
}

/// Whether the variable `name` has a value.
#[must_use]
pub fn is_set(name: &str) -> bool {
    if is_proc(name) {
        return GLOBAL_PROC_VARS.read().is_ok_and(|m| m.contains_key(name));
    }
    with_scope(Scope::of(name), |m| m.contains_key(name)).unwrap_or(false)
}

/// Sets the variable `name` to `smp`, with no condition, in the running stream's store.
pub fn set(name: &str, smp: Sample) {
    if is_proc(name) {
        set_proc(name, smp);
        return;
    }
    let procs = if limits_set() { proc_size() } else { 0 };
    with_scope_mut(Scope::of(name), |m| put(m, name, In::Owned(smp), procs));
}

/// Sets the variable `name` of the stream store `vars` (or of the process, for `proc.`),
/// with the accounting of `tune.vars.*`. Says whether it set it.
pub fn set_in(vars: &mut VarStore, name: &str, v: In<'_>) -> bool {
    if is_proc(name) {
        set_proc_in(name, v);
        return true;
    }
    let procs = if limits_set() { proc_size() } else { 0 };
    put(vars, name, v, procs)
}

/// Stores `v` in `store` if it fits the limits: `var_set`.
fn put(store: &mut VarStore, name: &str, v: In<'_>, procs: u64) -> bool {
    let Some(id) = intern(name) else { return false };
    put_id(store, id, Scope::of(name), v, procs)
}

/// [`put`] of a variable whose number and scope are known.
fn put_id(store: &mut VarStore, id: u32, scope: Scope, v: In<'_>, procs: u64) -> bool {
    let v = match admit(store, procs, id, scope, v.is_bytes().then(|| v.extra_bytes())) {
        Admit::Refuse => return false,
        Admit::Bool(b) => In::Owned(Sample::Bool(b)),
        Admit::Store => v,
    };
    store.write(id, scope, v)
}

/// [`put_id`] of the text `b`, every byte of it ASCII (so its text form is itself): copied
/// into the slot's buffer as it is (R4).
fn put_ascii(store: &mut VarStore, id: u32, scope: Scope, b: &[u8], procs: u64) -> bool {
    match admit(store, procs, id, scope, Some(b.len() as u64)) {
        Admit::Refuse => false,
        Admit::Bool(v) => store.write(id, scope, In::Owned(Sample::Bool(v))),
        Admit::Store => store.write_ascii(id, scope, b),
    }
}

// ---------------------------------------------------------------------------------------------
// Names resolved at load (T595)

/// A variable a rule or an expression names in the configuration, resolved once at load as
/// `HAProxy` keeps the hash of the name in the `act_rule` / `sample_expr` (`vars_hash_name`):
/// the data path looks up no name (no `NAMES` lock, no hash). A `proc.` name, and a name past
/// [`MAX_NAMES`], keep the by-name path. A name built at run time never has a `VarRef`: it
/// goes through [`intern`] and the same hasher as before.
#[derive(Debug, Clone)]
pub struct VarRef {
    /// `name[,<cond>...]` as `set-var(...)` gave it.
    spec: Box<str>,
    /// The end of the name in `spec`.
    name_len: usize,
    id: Option<u32>,
    scope: Scope,
    conds: bool,
}

impl VarRef {
    /// Resolves `spec` (`name[,<cond>...]`), giving the name its number now.
    #[must_use]
    pub fn resolve(spec: &str) -> Self {
        let name = spec.split(',').next().unwrap_or("");
        Self {
            spec: spec.into(),
            name_len: name.len(),
            id: if is_proc(name) { None } else { intern(name) },
            scope: Scope::of(name),
            conds: name.len() != spec.len(),
        }
    }

    /// The variable's full name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.spec[..self.name_len]
    }

    /// The value of the variable: the running stream's `own` first when given, else the
    /// thread's (as `var()` reads it).
    #[must_use]
    pub fn get(&self, own: Option<&VarStore>) -> Option<Sample> {
        match self.id {
            Some(id) => own.and_then(|m| m.get_id(id)).or_else(|| with_scope(self.scope, |m| m.get_id(id)).flatten()),
            None => get(self.name()),
        }
    }

    /// `set-var(<spec>)` of `val` in the stream `vars`: the conditions, the limits, the store.
    pub fn store(&self, vars: &mut VarStore, val: In<'_>) {
        let Some(id) = self.id else { return store_by_name(vars, &self.spec, val) };
        if self.conds {
            let new = match &val {
                In::Owned(s) => s,
                In::Ref(s) => *s,
            };
            // Only an integer is compared (`ifgt`/`iflt`): the stored value is not copied to look at it.
            let (is_set, stored) = with_stream_scope(vars, self.scope, |m| (m.contains_id(id), m.int_id(id).map(Sample::Sint))).unwrap_or((false, None));
            if !conds_hold(&self.spec, is_set, is_set, stored.as_ref(), new) {
                return;
            }
        }
        let procs = if limits_set() { proc_size() } else { 0 };
        with_stream_scope(vars, self.scope, |m| put_id(m, id, self.scope, val, procs));
    }

    /// [`Self::store`] of a sample in its bytes form. An ASCII text with no condition goes
    /// from the bytes it borrows into the slot's buffer as they are: no spare string taken,
    /// no UTF-8 check (R4). Any other sample is stored in its text form.
    pub fn store_smp(&self, vars: &mut VarStore, smp: Smp<'_>) {
        if let (Some(id), false, Smp::Str(b)) = (self.id, self.conds, &smp) {
            if b.is_ascii() {
                let procs = if limits_set() { proc_size() } else { 0 };
                with_stream_scope(vars, self.scope, |m| put_ascii(m, id, self.scope, b, procs));
                // An owned text is a spare string's buffer, usually: given back for the next fetch.
                if let Smp::Str(Cow::Owned(v)) = smp {
                    if let Ok(t) = String::from_utf8(v) {
                        crate::spare::give(t);
                    }
                }
                return;
            }
        }
        self.store(vars, In::Owned(smp.into_sample()));
    }

    /// `unset-var(<name>)`.
    pub fn unset(&self, vars: &mut VarStore) {
        match self.id {
            Some(id) => {
                with_stream_scope(vars, self.scope, |m| m.remove_id(id));
            }
            None => unset_in(vars, self.name()),
        }
    }
}

/// [`VarRef::unset`] by name.
pub fn unset_in(vars: &mut VarStore, name: &str) {
    if is_proc(name) {
        unset(name);
        return;
    }
    with_stream_scope(vars, Scope::of(name), |m| m.remove(name));
}

/// [`VarRef::store`] by name: `spec` is `name[,<cond>...]`.
pub fn store_by_name(vars: &mut VarStore, spec: &str, val: In<'_>) {
    let name = spec.split(',').next().unwrap_or("");
    let new = match &val {
        In::Owned(s) => s,
        In::Ref(s) => *s,
    };
    // Only an integer is compared (`ifgt`/`iflt`): the stored value is not copied to look at it.
    let (is_set, stored) = if is_proc(name) {
        (is_set(name), get_proc(name).filter(|s| matches!(s, Sample::Sint(_))))
    } else {
        with_stream_scope(vars, Scope::of(name), |m| (m.contains_key(name), m.int(name).map(Sample::Sint))).unwrap_or((false, None))
    };
    let exists = is_proc(name) || is_set;
    if !conds_hold(spec, exists, is_set, stored.as_ref(), new) {
        return;
    }
    with_stream_scope(vars, Scope::of(name), |m| set_in(m, name, val));
}

// Accounting: `var_accounting_add` / `var_accounting_diff` (src/vars.c).

/// What `sizeof(struct var)` is in the x86-64 build of `HAProxy` 3.5-dev8 (measured: a limit of 87
/// refuses one `int` variable, 88 takes it). Alcyon's own entries are smaller (design §2.5); the
/// accounting uses `HAProxy`'s number so that a limit means the same.
pub const VAR_STRUCT_COST: u64 = 88;

/// The limits, in the order global, proc, sess, txn, reqres, check; 0 is none.
static LIMITS: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];

/// Sets `tune.vars.{global,proc,sess,txn,reqres,check}-max-size`.
pub fn set_limits(global: u32, proc_: u32, sess: u32, txn: u32, reqres: u32, check: u32) {
    for (a, v) in LIMITS.iter().zip([global, proc_, sess, txn, reqres, check]) {
        a.store(v, Ordering::Relaxed);
    }
}

static SVFM_MAX: AtomicU32 = AtomicU32::new(100);

/// Sets `tune.vars.from-map.max` (default 100).
pub fn set_from_map_max(max: u32) {
    SVFM_MAX.store(max, Ordering::Relaxed);
}

/// The `tune.vars.from-map.max` limit.
#[must_use]
pub fn from_map_max() -> u32 {
    SVFM_MAX.load(Ordering::Relaxed)
}

fn limit(i: usize) -> u64 {
    u64::from(LIMITS[i].load(Ordering::Relaxed))
}

fn limits_set() -> bool {
    (0..6).any(|i| limit(i) != 0)
}

#[derive(Default, Clone, Copy)]
struct Sizes {
    /// `sess.`, `txn.`, `req.`, `res.` and `check.`: what a session's counter holds.
    sess: u64,
    txn: u64,
    reqres: u64,
    check: u64,
    /// Every variable of the store (the `proc.` store's total).
    all: u64,
}

/// The size of the `proc.` variables.
fn proc_size() -> u64 {
    GLOBAL_PROC_VARS.read().map_or(0, |m| m.sizes().all)
}

enum Admit {
    Refuse,
    Store,
    Bool(bool),
}

/// Whether setting the variable `id` (of `scope`) to `new` fits the limits: `var_set` with its
/// two `var_accounting_add` calls. `store` holds the variables of the scope's owner (the
/// stream, the check run, or the `proc.` store), `procs` the bytes of the rest of the process
/// that the `proc` and `global` limits also count.
///
/// - The variable does not exist: its `struct var` must fit, or nothing is created (`Refuse`).
/// - A `str`, `bin` or unusual method replaces what the variable held (its bytes are given back)
///   and must fit its bytes too; if not the variable stays, as a `bool` that takes no memory.
///   `HAProxy`'s keeps the integer it held in the union, so that `int(7)` then a string that does
///   not fit still prints `7`; Alcyon stores `Bool(old != 0)` (T364 Q1, tradeoff.md).
///
/// Counted per scope as `HAProxy` does: `req`/`res` in `reqres`, `txn` and `sess`, `txn` in `sess`,
/// `check` in `check` and `sess`, and every one in `proc`. Not counted: sessions other than
/// this one (a process total is this process's `proc.` variables and the running stream's; S7
/// brings the rest) and the 88 bytes `HAProxy` charges for each `proc.` name the configuration only
/// mentions (it creates them at load).
fn admit(store: &VarStore, procs: u64, id: u32, scope: Scope, new_bytes: Option<u64>) -> Admit {
    if !limits_set() {
        return Admit::Store;
    }
    let old = store.slots.get(id as usize).filter(|s| s.val != Val::Absent);
    let mut z = store.sizes();
    // An HTTP/2 or HTTP/3 stream's session total counts its connection's store and its own.
    z.sess += other_sizes(scope).sess;
    let proc_total = procs + if scope == Scope::Proc { z.all } else { z.sess };
    // Whether `size - minus + add` fits every limit `scope` counts in.
    let fits = |add: u64, minus: u64| {
        let over = |size: u64, lim: u64| lim != 0 && (size + add).saturating_sub(minus) > lim;
        let (reqres, txn, sess, check) = (z.reqres, z.txn, z.sess, z.check);
        match scope {
            Scope::Req | Scope::Res if over(reqres, limit(4)) || over(txn, limit(3)) => return false,
            Scope::Txn if over(txn, limit(3)) => return false,
            Scope::Check if over(check, limit(5)) => return false,
            Scope::Req | Scope::Res | Scope::Txn | Scope::Sess | Scope::Check if over(sess, limit(2)) => {
                return false
            }
            _ => {}
        }
        !(over(proc_total, limit(1)) || over(proc_total, limit(0)))
    };
    let created = old.is_none();
    if created && !fits(VAR_STRUCT_COST, 0) {
        return Admit::Refuse;
    }
    let held = old.map_or(0, Slot::extra_bytes);
    if new_bytes.is_some_and(|extra| !fits(if created { VAR_STRUCT_COST } else { 0 } + extra, held)) {
        return Admit::Bool(old.is_some_and(Slot::as_bool));
    }
    Admit::Store
}

/// Removes the variable `name` (`var_unset`). A `proc.` variable stays declared, with no value.
pub fn unset(name: &str) {
    if is_proc(name) {
        if let Ok(mut lock) = GLOBAL_PROC_VARS.write() {
            lock.remove(name);
        }
        return;
    }
    with_scope_mut(Scope::of(name), |m| m.remove(name));
}

/// Whether a sample is empty for `ifempty`/`ifnotempty` (`var_set`, src/vars.c): only a
/// string or a binary of no bytes is; an integer, a boolean or an address never is.
#[must_use]
pub fn is_empty(smp: &Sample) -> bool {
    match smp {
        Sample::Str(s) => s.is_empty(),
        Sample::Bin(b) => b.is_empty(),
        _ => false,
    }
}

/// The conditions of `set-var(<name>,<cond>...)` against what is known of the variable and the
/// sample (`var_set`, src/vars.c): `exists`/`is_set` describe the variable, `stored` is its
/// value, `new` the sample. `ifgt` holds when the stored value is greater than the sample's,
/// `iflt` when it is less, but only when both are `sint`; with any other pair of types (or no
/// stored value) the comparison is ignored, as in `HAProxy`.
#[must_use]
pub fn conds_hold(spec: &str, exists: bool, is_set: bool, stored: Option<&Sample>, new: &Sample) -> bool {
    let empty = is_empty(new);
    let ints = match (stored, new) {
        (Some(Sample::Sint(a)), Sample::Sint(b)) => Some((*a, *b)),
        _ => None,
    };
    spec.split(',').skip(1).all(|c| {
        (c != "ifexists" || exists)
            && (c != "ifnotexists" || !exists)
            && (c != "ifset" || is_set)
            && (c != "ifnotset" || !is_set)
            && (c != "ifempty" || empty)
            && (c != "ifnotempty" || !empty)
            && (c != "ifgt" || ints.is_none_or(|(a, b)| a > b))
            && (c != "iflt" || ints.is_none_or(|(a, b)| a < b))
    })
}


/// `set-var(<name>[,<cond>...])` from a converter, where only the thread's variables are at
/// hand: sets the variable when the conditions hold, and says whether it did. A `proc.`
/// variable always exists (the configuration declares it) and is set once it has a value.
#[allow(clippy::must_use_candidate)] // the rule form ignores it; S3 may not
pub fn set_cond(spec: &str, smp: Sample) -> bool {
    let name = spec.split(',').next().unwrap_or("");
    let set_now = is_set(name);
    // Only an integer is compared (`ifgt`/`iflt`): no copy of a string to look at it.
    let stored = if is_proc(name) {
        GLOBAL_PROC_VARS.read().ok().and_then(|m| m.int(name))
    } else {
        with_scope(Scope::of(name), |m| m.int(name)).flatten()
    }
    .map(Sample::Sint);
    if !conds_hold(spec, is_proc(name) || set_now, set_now, stored.as_ref(), &smp) {
        return false;
    }
    set(name, smp);
    true
}

/// A converter argument naming a variable, cast to `ty`: `sample_conv_var2smp` (src/sample.c).
/// No variable, or no cast from its type to `ty`, is no sample; `str -> sint` is the lenient
/// `c_str2int` (`Abc` is 0, an empty string fails).
#[must_use]
pub fn var_arg(name: &str, ty: SampleType) -> Option<Sample> {
    cast(get(name)?, ty)
}

/// [`var_arg`] to `sint`, as the integer.
#[must_use]
pub fn var_arg_int(name: &str) -> Option<i64> {
    let Sample::Sint(n) = var_arg(name, SampleType::Sint)? else { return None };
    Some(n)
}

/// [`var_arg`] to `str`, as the text (bytetext: a byte from 0x80 is the char of that value).
#[must_use]
pub fn var_arg_str(name: &str) -> Option<String> {
    let Sample::Str(s) = var_arg(name, SampleType::Str)? else { return None };
    Some(s)
}

/// [`var_arg`] to `bin`, as the bytes.
#[must_use]
pub fn var_arg_bin(name: &str) -> Option<Vec<u8>> {
    let Sample::Bin(b) = var_arg(name, SampleType::Bin)? else { return None };
    Some(b)
}


// The `String` shims, for the CLI and the tests written against the untyped store
// (crates/alcyon-sample/tests/sample_semantics.rs is frozen).

/// The text of `proc.<name>`, as a log-format prints it.
#[must_use]
pub fn get_proc_var(name: &str) -> Option<String> {
    get_proc(name).map(|s| crate::registry::sample_to_string(&s))
}

/// Sets `proc.<name>` to the string `val`.
pub fn set_proc_var(name: &str, val: String) {
    set_proc(name, Sample::Str(val));
}

/// `unset-var` of a process variable: it stays declared but has no value.
pub fn unset_proc_var(name: &str) {
    unset(name);
}

/// Replaces the thread's stream variables with `vars`, each a string (a test adapter).
// Not generalised over the hasher: the map is converted anyway.
#[allow(clippy::implicit_hasher)]
pub fn set_current_vars(vars: HashMap<String, String>) {
    with_current_mut(|m| {
        m.clear();
        for (k, v) in vars {
            m.insert(k, Sample::Str(v));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// E3-1: while an h2/h3 stream runs with its connection's store bound (`enter_sess`),
    /// every `sess.` read and write goes to that store, live, and every other one to the
    /// stream's own; unbound, everything is the stream's own, as for HTTP/1.
    #[test]
    fn a_bound_connection_store_holds_the_sess_variables_of_the_run() {
        let (mut own, mut conn) = (VarStore::new(), VarStore::new());
        conn.insert("sess.e31old", Sample::Sint(7));
        // Not running: the stream's own store, whatever the scope.
        assert_eq!(with_stream_scope(&mut own, Scope::Sess, |m| m.is_empty()), Some(true));
        enter(&mut own);
        enter_sess(&mut conn);
        assert!(conn.is_empty(), "the connection's store is the thread's while bound");
        assert_eq!(get("sess.e31old"), Some(Sample::Sint(7)));
        set("sess.e31a", Sample::Str("a".into()));
        set("txn.e31t", Sample::Sint(1));
        let a = VarRef::resolve("sess.e31b");
        a.store(&mut own, In::Owned(Sample::Sint(2)));
        assert_eq!(a.get(None), Some(Sample::Sint(2)));
        assert!(is_set("sess.e31b"));
        assert!(set_cond("sess.e31c,ifnotexists", Sample::Sint(3)));
        assert!(!set_cond("sess.e31c,ifnotexists", Sample::Sint(4)));
        store_by_name(&mut own, "sess.e31d,ifnotexists", In::Owned(Sample::Sint(5)));
        set_from_map(&mut own, "sess", [("e31m", "9")].into_iter(), "int", 10);
        unset("sess.e31old");
        unset_in(&mut own, "sess.e31a");
        VarRef::resolve("sess.e31d").unset(&mut own);
        // A `do-log` snapshot and `dump_all_vars` see both stores.
        let snap = snapshot_running();
        assert_eq!((snap.get("sess.e31b"), snap.get("txn.e31t")), (Some(Sample::Sint(2)), Some(Sample::Sint(1))));
        let names: Vec<String> = running_entries().into_iter().map(|e| e.0).collect();
        assert!(names.iter().any(|n| n == "sess.e31m") && names.iter().any(|n| n == "txn.e31t"), "{names:?}");
        // Unbound for a while, `sess.` reads go to the stream's own store.
        assert!(set_sess_bound(false));
        assert_eq!(get("sess.e31b"), None);
        assert!(!set_sess_bound(true));
        leave_sess(Some(&mut conn));
        leave(Some(&mut own));
        assert_eq!(conn.get("sess.e31b"), Some(Sample::Sint(2)));
        assert_eq!(conn.get("sess.e31c"), Some(Sample::Sint(3)));
        assert_eq!(conn.get("sess.e31m"), Some(Sample::Sint(9)));
        assert!(!conn.contains_key("sess.e31old") && !conn.contains_key("sess.e31a") && !conn.contains_key("sess.e31d"));
        assert!(!conn.contains_key("txn.e31t"));
        assert_eq!(own.get("txn.e31t"), Some(Sample::Sint(1)));
        assert!(!own.contains_key("sess.e31b"), "no sess. variable in the stream's own store");
        // Nothing bound: leaving changes nothing.
        leave_sess(Some(&mut conn));
        assert_eq!(conn.get("sess.e31b"), Some(Sample::Sint(2)));
    }

    /// A connection gone in the run (`leave_sess(None)`): its store is emptied, not kept for
    /// the next stream of the thread.
    #[test]
    fn a_connection_gone_in_the_run_leaves_no_variable_behind() {
        let (mut own, mut conn) = (VarStore::new(), VarStore::new());
        conn.insert("sess.e31g", Sample::Sint(1));
        enter(&mut own);
        enter_sess(&mut conn);
        leave_sess(None);
        assert_eq!(get("sess.e31g"), None);
        leave(Some(&mut own));
        let mut next = VarStore::new();
        enter_sess(&mut next);
        assert!(SESS_VARS.with(|v| v.borrow().is_empty()));
        leave_sess(Some(&mut next));
    }

    #[test]
    fn a_variable_keeps_its_type_and_an_argument_casts_from_it() {
        set("txn.t364i", Sample::Ipv4(std::net::Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(get("txn.t364i"), Some(Sample::Ipv4(std::net::Ipv4Addr::new(10, 1, 2, 3))));
        assert_eq!(var_arg_int("txn.t364i"), Some(167_838_211));
        set("txn.t364s", Sample::Str("Abc".to_string()));
        assert_eq!(var_arg_int("txn.t364s"), Some(0));
        set("txn.t364e", Sample::Str(String::new()));
        assert_eq!(var_arg_int("txn.t364e"), None);
        set("txn.t364b", Sample::Bin(vec![b'A', 0, b'B']));
        assert_eq!(var_arg_str("txn.t364b").as_deref(), Some("A"));
        assert_eq!(var_arg_int("txn.t364b"), None);
        unset("txn.t364b");
        assert!(!is_set("txn.t364b"));
    }

    #[test]
    fn a_text_stored_from_bytes_is_the_text_stored_from_a_sample() {
        let mut s = VarStore::new();
        let v = VarRef::resolve("txn.r4a");
        v.store_smp(&mut s, Smp::str(b"/api/x"));
        assert_eq!(s.get("txn.r4a"), Some(Sample::Str("/api/x".into())));
        // An owned ASCII text: copied, its string given back.
        v.store_smp(&mut s, Smp::Str(Cow::Owned(b"owned".to_vec())));
        assert_eq!(s.get("txn.r4a"), Some(Sample::Str("owned".into())));
        // A byte 0x80-0xFF is held as the text of that byte, the form `req.hdr` gives it.
        v.store_smp(&mut s, Smp::str(b"caf\xe9"));
        assert_eq!(s.get("txn.r4a"), Some(Sample::Str(alcyon_regex::bytetext::bytes_to_text(b"caf\xe9"))));
        // A scalar, and a name with a condition (`ifnotempty`): the text form's rules.
        v.store_smp(&mut s, Smp::Sint(7));
        assert_eq!(s.get("txn.r4a"), Some(Sample::Sint(7)));
        let cond = VarRef::resolve("txn.r4a,ifempty");
        cond.store_smp(&mut s, Smp::str(b"no"));
        assert_eq!(s.get("txn.r4a"), Some(Sample::Sint(7)), "ifempty: the new value is not empty");
        cond.store_smp(&mut s, Smp::str(b""));
        assert_eq!(s.get("txn.r4a"), Some(Sample::Str(String::new())));
        // The buffer a value was copied into is the next value's.
        v.store_smp(&mut s, Smp::str(b"0123456789"));
        let cap = s.slot("txn.r4a").map(|x| x.buf.capacity());
        v.store_smp(&mut s, Smp::str(b"abc"));
        assert_eq!(s.slot("txn.r4a").map(|x| x.buf.capacity()), cap);
    }

    #[test]
    fn a_nested_borrow_reads_no_variable_rather_than_panicking() {
        set("txn.t364n", Sample::Sint(1));
        let inner = with_current_mut(|_| get("txn.t364n"));
        assert_eq!(inner, Some(None));
        let inner = with_current(|_| with_current_mut(VarStore::clear));
        assert_eq!(inner, Some(None));
        assert_eq!(get("txn.t364n"), Some(Sample::Sint(1)));
    }

    /// S6: a slot keeps its buffer when cleared, so the next value of the same variable is
    /// copied into it; every type comes back as it went in.
    #[test]
    fn a_slot_reuses_its_buffer_and_keeps_every_type() {
        let mut s = VarStore::new();
        let meth = Sample::Meth(HttpMethod::Other("PURGE".to_string()));
        for v in [
            Sample::Bool(true),
            Sample::Sint(-3),
            Sample::Ipv6(std::net::Ipv6Addr::LOCALHOST),
            Sample::Meth(HttpMethod::Patch),
            meth.clone(),
            Sample::Bin(vec![0, 0xff]),
            Sample::Str("h\u{e9}llo".to_string()),
        ] {
            s.insert("txn.t364r", v.clone());
            assert_eq!(s.get("txn.t364r"), Some(v));
        }
        let cap = s.slot("txn.t364r").map(|x| x.buf.capacity());
        s.clear_txn();
        assert!(!s.contains_key("txn.t364r"));
        assert!(set_in(&mut s, "txn.t364r", In::Ref(&Sample::Str("abc".to_string()))));
        assert_eq!(s.slots[lookup("txn.t364r").unwrap() as usize].buf.capacity(), cap.unwrap());
        assert_eq!(s.get("txn.t364r"), Some(Sample::Str("abc".to_string())));
        s.insert("sess.t364r", Sample::Sint(1));
        s.clear_txn();
        assert_eq!(s.get("sess.t364r"), Some(Sample::Sint(1)));
        assert!(s.get("txn.t364r").is_none());
    }

    /// S6: a store given back is taken again by the next session of the thread.
    #[test]
    fn a_dropped_store_is_reused_by_the_next() {
        let mut a = VarStore::new();
        a.insert("txn.t364d", Sample::Str("x".repeat(100)));
        let ptr = a.slots.as_ptr();
        drop(a);
        let b = VarStore::new();
        assert_eq!(b.slots.as_ptr(), ptr);
        assert!(b.is_empty());
    }
    /// T445: `pool_gc` frees the spare stores and leaves none for the next store.
    #[test]
    fn draining_the_spare_stores_frees_them() {
        let _ = alcyon_alloc::drain_local_pools();
        let mut a = VarStore::new();
        a.insert("txn.t445", Sample::Str("secret".repeat(10)));
        let ptr = a.slots.as_ptr();
        drop(a);
        assert!(alcyon_alloc::drain_local_pools() >= 1, "the spare store (and the string behind its value)");
        assert_eq!(alcyon_alloc::drain_local_pools(), 0);
        assert_ne!(VarStore::new().slots.as_ptr(), ptr, "the store was freed, not kept");
    }

    /// S3: a store given back is emptied; its value bytes are wiped first when asked, and a
    /// store holding more than [`SPARE_KEEP_BYTES`] of buffers keeps none of the surplus.
    #[test]
    fn a_reset_store_is_empty_and_wipes_on_request() {
        use alcyon_alloc::Poolable;
        for wipe in [false, true] {
            let mut v = SlotVec::default();
            v.0.resize_with(3, Slot::default);
            for s in &mut v.0 {
                s.val = Val::Sint(1);
                s.buf.resize(SPARE_KEEP_BYTES, 0xAA);
            }
            assert!(v.footprint() >= 3 * SPARE_KEEP_BYTES);
            v.reset(wipe);
            assert!(v.0.iter().all(|s| s.val == Val::Absent && s.buf.is_empty()));
            assert_eq!(v.0.iter().map(|s| s.buf.capacity()).filter(|&c| c != 0).count(), 1, "only the first buffer fits the keep");
            assert!(v.keep(usize::MAX) && !SlotVec::default().keep(usize::MAX));
        }
    }

    /// T445: a reservation the allocator refuses runs the runtime's `pool_gc` and is tried
    /// once more, as `ssl_sock.c` retries `SSL_new` (the hook is process-wide: set once).
    #[test]
    fn a_refused_reservation_collects_and_retries_once() {
        // Counted per thread: another test's refusals run the same hook on its own thread.
        thread_local! {
            static RUNS: Cell<u32> = const { Cell::new(0) };
        }
        fn hook() {
            RUNS.with(|r| r.set(r.get() + 1));
        }
        set_alloc_failure_hook(hook);
        let mut v: Vec<u8> = Vec::new();
        assert_eq!(reserve_more(&mut v, usize::MAX), None);
        assert_eq!(RUNS.with(Cell::get), 1, "one collection for one failure");
        assert_eq!(reserve_more(&mut v, 8), Some(()));
        assert_eq!(RUNS.with(Cell::get), 1, "no collection when it succeeds");
    }

    /// The paths of the stores that cannot grow: no memory, or a size nothing can address.
    #[test]
    fn a_store_that_cannot_grow_is_left_as_it_is() {
        let mut v: Vec<u8> = Vec::new();
        assert_eq!(reserve_more(&mut v, usize::MAX), None);
        assert_eq!(reserve_more(&mut v, 8), Some(()));
        let mut slots: Vec<Slot> = Vec::new();
        assert_eq!(grow_to(&mut slots, usize::MAX / 2), None);
        assert!(slots.is_empty());
        assert_eq!(grow_to(&mut slots, 3), Some(()));
        assert_eq!(slots.len(), 3);
        assert_eq!(grow_to(&mut slots, 2), Some(()));
        assert_eq!(slots.len(), 3);
    }

    /// The thread's store is borrowed while a stream's run ends: `leave` empties nothing and
    /// goes on; with no stream running, `with_stream` runs on the store it is given.
    #[test]
    fn leave_while_borrowed_and_a_stream_not_running() {
        assert_eq!(with_current(|_| leave(None)), Some(()));
        let mut own = VarStore::new();
        assert_eq!(with_stream(&mut own, |s| s.is_empty()), Some(true));
        assert_eq!(In::Owned(Sample::Sint(1)).extra_bytes(), 0);
        assert_eq!(In::Ref(&Sample::Str("h\u{e9}".into())).extra_bytes(), 2);
    }

    /// Another thread may name a variable between the read that missed and the write lock;
    /// the names stop at `MAX_NAMES`.
    #[test]
    fn a_name_is_numbered_once_and_the_table_is_capped() {
        let mut w = Names::default();
        assert_eq!(intern_locked(&mut w, "txn.a"), Some(0));
        assert_eq!(intern_locked(&mut w, "txn.a"), Some(0));
        for i in 1..MAX_NAMES {
            assert_eq!(intern_locked(&mut w, &format!("txn.n{i}")), u32::try_from(i).ok());
        }
        assert_eq!(intern_locked(&mut w, "txn.one-too-many"), None);
        assert_eq!(intern_locked(&mut w, "txn.a"), Some(0));
    }

    /// A value set by reference keeps its type for every kind, an unusual method included,
    /// and is counted by its bytes.
    #[test]
    fn a_value_set_by_reference_keeps_every_type() {
        let mut s = VarStore::new();
        for v in [
            Sample::Bin(vec![1, 2, 3]),
            Sample::Meth(HttpMethod::Other("PURGE".to_string())),
            Sample::Meth(HttpMethod::Patch),
        ] {
            assert!(set_in(&mut s, "txn.t363ref", In::Ref(&v)));
            assert_eq!(s.get("txn.t363ref"), Some(v.clone()));
        }
        assert!(set_in(&mut s, "txn.t363ref2", In::Ref(&Sample::Meth(HttpMethod::Other("PURGE".to_string())))));
        let z = s.sizes();
        assert_eq!(z.all, 2 * VAR_STRUCT_COST + 5);
    }
}


// -------------------------------------------------------------------------------------------------
// `set-vars-from-map`

/// `HAProxy`'s `var_name_is_valid`: the part following the scope, `[A-Za-z0-9_.]`, non-empty.
fn valid_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// `HAProxy`'s `read_uint64`/`read_int64` with full-string consumption: optional `-`/`+`, then
/// decimal digits, all of them consumed.
fn parse_int_strict(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let neg = if bytes.first() == Some(&b'-') {
        i = 1;
        true
    } else if bytes.first() == Some(&b'+') {
        i = 1;
        false
    } else {
        false
    };
    let mut value: u64 = 0;
    while i < bytes.len() {
        let j = bytes[i].wrapping_sub(b'0');
        if j > 9 {
            return None;
        }
        let tmp = value.saturating_mul(10);
        if tmp / 10 != value || u64::MAX - tmp < u64::from(j) {
            value = u64::MAX;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            break;
        }
        value = tmp + u64::from(j);
        i += 1;
    }
    if neg {
        if value >= 0x8000_0000_0000_0000u64 {
            return Some(i64::MIN);
        }
        return Some(-(value as i64));
    }
    if value > 0x7fff_ffff_ffff_ffffu64 {
        return Some(i64::MAX);
    }
    Some(value as i64)
}

/// `HAProxy`'s `c_str2bool`: `true`/`false` (any case), else a strict integer that is 0 or 1.
fn parse_bool_strict(s: &str) -> Option<bool> {
    if s.eq_ignore_ascii_case("true") {
        return Some(true);
    }
    if s.eq_ignore_ascii_case("false") {
        return Some(false);
    }
    let i = parse_int_strict(s)?;
    if i != 0 && i != 1 {
        return None;
    }
    Some(i == 1)
}

/// `set-vars-from-map(<scope>,<file>[,<type>])`: stores one variable per entry, in `scope`,
/// with the value converted as `type_` (`str` default, `int`, `bool`), up to `max` entries.
/// Entries with an invalid variable name and entries whose value does not parse are silently
/// skipped, as `HAProxy` does, and the count is taken before the validity check.
pub fn set_from_map<'a>(
    vars: &mut VarStore,
    scope: &str,
    entries: impl Iterator<Item = (&'a str, &'a str)>,
    type_: &str,
    max: u32,
) {
    let mut count = 0u32;
    let mut buf = [0u8; 256];
    for (key, val) in entries {
        if count >= max {
            break;
        }
        count += 1;
        if !valid_var_name(key) {
            continue;
        }
        let total = scope.len() + 1 + key.len();
        let name: Cow<'_, str> = if total <= buf.len() {
            buf[..scope.len()].copy_from_slice(scope.as_bytes());
            buf[scope.len()] = b'.';
            buf[scope.len() + 1..total].copy_from_slice(key.as_bytes());
            // Scope and key are both ASCII by construction, so the bytes are valid UTF-8.
            String::from_utf8_lossy(&buf[..total])
        } else {
            Cow::Owned(format!("{scope}.{key}"))
        };
        let Some(id) = intern(&name) else { continue };
        let scope_enum = Scope::of(&name);
        let procs = if limits_set() { proc_size() } else { 0 };
        match type_ {
            "int" => {
                let Some(i) = parse_int_strict(val) else { continue };
                with_stream_scope(vars, scope_enum, |m| put_id(m, id, scope_enum, In::Owned(Sample::Sint(i)), procs));
            }
            "bool" => {
                let Some(b) = parse_bool_strict(val) else { continue };
                with_stream_scope(vars, scope_enum, |m| put_id(m, id, scope_enum, In::Owned(Sample::Bool(b)), procs));
            }
            _ => {
                if val.is_ascii() {
                    with_stream_scope(vars, scope_enum, |m| put_ascii(m, id, scope_enum, val.as_bytes(), procs));
                } else {
                    with_stream_scope(vars, scope_enum, |m| put_id(m, id, scope_enum, In::Owned(Sample::Str(val.to_string())), procs));
                }
            }
        }
    }
}
