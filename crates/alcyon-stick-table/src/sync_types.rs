// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The atomics and locks of the table: `std`'s, or `loom`'s in a build with `--cfg loom`, whose
//! tests (`tests/loom.rs`) run every order the threads can take (T751).

#[cfg(not(loom))]
pub(crate) use std::sync::{
    atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize},
    Mutex, MutexGuard, RwLock, RwLockWriteGuard,
};

#[cfg(loom)]
pub(crate) use loom::sync::{
    atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize},
    Mutex, MutexGuard, RwLock, RwLockWriteGuard,
};

/// `loom`'s locks are never poisoned.
#[cfg(loom)]
pub(crate) trait Poison {
    fn is_poisoned(&self) -> bool {
        false
    }
}
#[cfg(loom)]
impl<T> Poison for Mutex<T> {}
#[cfg(loom)]
impl<T> Poison for RwLock<T> {}

/// The time, which stands still under `loom`: every run of a model must do the same.
#[inline]
pub(crate) fn now() -> std::time::Instant {
    #[cfg(not(loom))]
    return std::time::Instant::now();
    #[cfg(loom)]
    {
        static START: std::sync::LazyLock<std::time::Instant> = std::sync::LazyLock::new(std::time::Instant::now);
        *START
    }
}
