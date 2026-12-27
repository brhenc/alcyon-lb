// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The keys servers are found by: a server's name or its address, kept beside its id in the
//! entries of a `stick` rule (`server_key`, `srvkey`, T684).
//!
//! There are as many as there are servers, and entries by the million: an entry holds the number
//! of a string that all of them share (`server_key_dict` in `HAProxy`). Equal numbers are equal
//! strings, in this process, so a lookup compares numbers. A string goes away with the last that
//! uses it: the servers of a cluster come and go.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::sync_types::{fence, AtomicU32};

/// What `srvkey` has an entry keep of its server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKeyType {
    Name,
    Addr,
}

/// The number of a string, which it keeps for as long as somebody uses it. This is not a use:
/// see [`ServerKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(u32);

#[derive(Debug)]
struct Known {
    text: Arc<str>,
    /// How many use it. It becomes 0, and the string is forgotten, under the write lock only.
    uses: AtomicU32,
}

#[derive(Debug, Default)]
struct Dict {
    ids: HashMap<Arc<str>, u32>,
    known: HashMap<u32, Known>,
    last: u32,
}

/// Locked last: nothing else is locked with it held.
static DICT: LazyLock<RwLock<Dict>> = LazyLock::new(RwLock::default);

fn read() -> RwLockReadGuard<'static, Dict> {
    DICT.read().unwrap_or_else(PoisonError::into_inner)
}

fn write() -> RwLockWriteGuard<'static, Dict> {
    DICT.write().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a panic unwound through a change of the names: the two maps may disagree (T622).
#[must_use]
pub fn poisoned() -> bool {
    DICT.is_poisoned()
}

impl Dict {
    fn retain(&self, id: u32) -> Option<ServerKey> {
        self.known.get(&id)?.uses.fetch_add(1, Ordering::Relaxed);
        Some(ServerKey(KeyId(id)))
    }

    fn find(&self, text: &str) -> Option<ServerKey> {
        self.ids.get(text).and_then(|&id| self.retain(id))
    }
}

fn release(id: u32) {
    let shared = |k: &Known| k.uses.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n > 1).then(|| n - 1)).is_ok();
    if read().known.get(&id).is_none_or(shared) {
        return;
    }
    let mut dict = write();
    // Somebody may have found it in between.
    if dict.known.get(&id).is_some_and(|k| k.uses.fetch_sub(1, Ordering::Relaxed) == 1) {
        if let Some(known) = dict.known.remove(&id) {
            dict.ids.remove(&known.text);
        }
    }
}

impl KeyId {
    /// The number as such: never 0.
    #[must_use]
    pub fn get(self) -> u32 {
        self.0
    }

    /// Of what [`Self::get`] gave.
    #[must_use]
    pub fn from_number(id: u32) -> Option<Self> {
        (id != 0).then_some(Self(id))
    }

    /// Uses the string, if somebody else still does.
    #[must_use]
    pub fn retain(self) -> Option<ServerKey> {
        read().retain(self.0)
    }

    /// The string, if somebody still uses it.
    #[must_use]
    pub fn text(self) -> Option<Arc<str>> {
        read().known.get(&self.0).map(|k| Arc::clone(&k.text))
    }
}

/// A string in use.
#[derive(Debug)]
pub struct ServerKey(KeyId);

impl ServerKey {
    /// The one for `text`; allocates when nobody uses it yet.
    #[must_use]
    pub fn intern(text: &str) -> Self {
        // One statement, so that the lock is given back before the other is taken.
        let found = read().find(text);
        found.unwrap_or_else(|| Self::add(text))
    }

    /// Adds `text`, unless another thread did since it was not found.
    fn add(text: &str) -> Self {
        let mut dict = write();
        if let Some(found) = dict.find(text) {
            return found;
        }
        let id = number_after(dict.last, |id| dict.known.contains_key(&id));
        dict.last = id;
        let text: Arc<str> = text.into();
        dict.ids.insert(Arc::clone(&text), id);
        dict.known.insert(id, Known { text, uses: AtomicU32::new(1) });
        Self(KeyId(id))
    }

    #[must_use]
    pub fn id(&self) -> KeyId {
        self.0
    }
}

impl Drop for ServerKey {
    fn drop(&mut self) {
        release(self.0 .0);
    }
}

/// A place for a string in use, or for none, that threads share.
#[derive(Debug, Default)]
pub struct KeyCell(AtomicU32);

impl KeyCell {
    #[inline]
    #[must_use]
    pub fn load(&self) -> Option<KeyId> {
        KeyId::from_number(self.0.load(Ordering::Acquire))
    }

    /// Uses `key` from here on. Nothing is written if it already does, nor if nobody uses `key`
    /// any more.
    #[inline]
    pub fn set(&self, key: KeyId) {
        if self.load() != Some(key) {
            self.change(key);
        }
    }

    #[cold]
    fn change(&self, key: KeyId) {
        if let Some(key) = key.retain() {
            self.put(key);
        }
    }

    /// The same with a string that is in use, which this takes over.
    pub fn put(&self, key: ServerKey) {
        // The cell is what gives it back.
        let id = std::mem::ManuallyDrop::new(key).0 .0;
        self.swap(id);
    }

    #[inline]
    pub fn clear(&self) {
        if self.load().is_some() {
            self.swap(0);
        }
    }

    /// Holds what `text` says, unless that changes meanwhile.
    pub fn fill(&self, mut text: impl FnMut() -> Option<String>) -> Option<KeyId> {
        let now = text()?;
        self.put(ServerKey::intern(&now));
        fence(Ordering::SeqCst);
        // One that changes meanwhile is written first and forgotten next: either it is seen here,
        // or it is forgotten after this.
        if text().as_ref() != Some(&now) {
            self.forget();
        }
        self.load()
    }

    /// Between the writing of a new text and [`Self::forget`]: also where the cell is looked
    /// for only then, and may not be there yet.
    pub fn before_forget() {
        fence(Ordering::SeqCst);
    }

    /// Uses none, for certain: whoever reads or changes this after sees what was written before,
    /// also when it already used none.
    pub fn forget(&self) {
        self.swap(0);
    }

    fn swap(&self, id: u32) {
        // Whoever takes a number out gives it back, once.
        let old = self.0.swap(id, Ordering::AcqRel);
        if old != 0 {
            release(old);
        }
    }
}

impl Drop for KeyCell {
    fn drop(&mut self) {
        self.clear();
    }
}

/// The next number that is not `used`; 0 is none.
fn number_after(last: u32, used: impl Fn(u32) -> bool) -> u32 {
    let mut id = last.wrapping_add(1);
    while id == 0 || used(id) {
        id = id.wrapping_add(1);
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_start_again_after_the_last_one_and_skip_those_in_use() {
        assert_eq!(number_after(7, |_| false), 8);
        assert_eq!(number_after(7, |id| id < 10), 10);
        assert_eq!(number_after(u32::MAX, |_| false), 1);
        assert_eq!(number_after(u32::MAX - 1, |id| id == u32::MAX || id < 3), 3);
    }

    /// A panic while the names change may leave one map without what the other has: the
    /// process must not go on with them (T622).
    #[test]
    fn a_panic_inside_a_change_of_the_names_is_seen() {
        assert!(!poisoned());
        let r = std::panic::catch_unwind(|| {
            let _dict = write();
            panic!("half-updated");
        });
        assert!(r.is_err());
        let seen = poisoned();
        DICT.clear_poison();
        assert!(seen);
    }

    /// Two threads that both did not find it.
    #[test]
    fn a_string_added_twice_has_one_number() {
        let (a, b) = (ServerKey::add("added-twice"), ServerKey::add("added-twice"));
        assert_eq!(a.id(), b.id());
        let id = a.id();
        drop(a);
        assert_eq!(id.text().as_deref(), Some("added-twice"));
        drop(b);
        assert!(id.text().is_none());
    }
}
