// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `http-hardening` profile registry: the profiles a bind can reference, and the
//! mask of options each one currently has on.
//!
//! Built once at engine start (`build_shared_state`) from the config's
//! `http-hardening` sections plus the two implicit profiles (`trusted`/`untrusted`), and
//! read per request by the H1 parser through the listener's index. `set http-hardening`
//! flips a bit of a profile's mask at run time; the next request on a bind that uses the
//! profile sees the new mask. Reads are a plain (write-free) atomic load, writes are a
//! single atomic store from the CLI handler.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

/// One profile in the registry. `mask` is the live mask of on-options, in
/// `alcyon_proto::HTTP_HRD_*` bits; `initial` is the mask the config built it with, kept
/// so tests can restore it.
pub struct ProfileEntry {
    pub name: String,
    pub implicit: AtomicBool,
    pub mask: AtomicU32,
    pub initial: AtomicU32,
}

/// The index stored on a listener/session when it references no profile.
pub const NO_PROFILE: u32 = u32::MAX;

static REGISTRY: OnceLock<Arc<Vec<ProfileEntry>>> = OnceLock::new();

/// Build the registry from the config. Called once per engine; in a process that builds
/// more than one engine (the tests) the registry is shared, so the same-shape case is
/// updated in place. A different shape (a different number of profiles or a different
/// name) is a bug: the registry cannot hold two profile sets and a test that does that
/// must spawn its own process.
pub fn init(profiles: Vec<(String, bool, u32)>) {
    if let Some(reg) = REGISTRY.get() {
        assert_eq!(reg.len(), profiles.len(), "http-hardening registry shape changed");
        for (entry, (name, implicit, mask)) in reg.iter().zip(profiles) {
            assert_eq!(entry.name, name, "http-hardening registry shape changed");
            entry.implicit.store(implicit, Ordering::Relaxed);
            entry.initial.store(mask, Ordering::Relaxed);
            entry.mask.store(mask, Ordering::Relaxed);
        }
        return;
    }
    let entries: Vec<ProfileEntry> = profiles
        .into_iter()
        .map(|(name, implicit, mask)| ProfileEntry {
            name,
            implicit: AtomicBool::new(implicit),
            mask: AtomicU32::new(mask),
            initial: AtomicU32::new(mask),
        })
        .collect();
    let _ = REGISTRY.set(Arc::new(entries));
}

/// Restore every profile's mask to the one the config built it with. Test-only: the
/// engine never calls this.
pub fn reset_masks() {
    // A test may call this before any engine built the registry: nothing to restore.
    if let Some(reg) = registry() {
        for e in reg.iter() {
            e.mask.store(e.initial.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

/// The registry. The engine builds it before any listener or CLI command exists, so a
/// caller always has it; a session built by a test that never went through
/// `build_shared_state` panics here instead of answering with an empty profile.
pub fn registry() -> Option<&'static [ProfileEntry]> {
    REGISTRY.get().map(|reg| reg.as_slice())
}

/// The live mask of profile `idx` (0 when `idx` is out of range). Per-request read: one
/// plain load.
pub fn mask_at(idx: u32) -> u32 {
    registry().and_then(|reg| reg.get(idx as usize)).map_or(0, |e| e.mask.load(Ordering::Relaxed))
}

/// Store a whole mask (the `set ... all on|off` case).
pub fn set_mask(idx: u32, mask: u32) {
    let entry = registry().and_then(|reg| reg.get(idx as usize)).expect("profile index is in range");
    entry.mask.store(mask, Ordering::Relaxed);
}

/// The options of profile `idx`, as `(number, name, on)` rows in option order.
pub fn options_at(idx: u32) -> Vec<(u32, &'static str, bool)> {
    let entry = registry().and_then(|reg| reg.get(idx as usize)).expect("profile index is in range");
    let mask = entry.mask.load(Ordering::Relaxed);
    let mut rows = Vec::new();
    for opt in alcyon_proto::HTTP_HARDENING_OPTIONS.iter() {
        rows.push((opt.number, opt.name, mask & opt.bit != 0));
    }
    rows
}


/// The `show http-hardening <name>` row for one option: `"<n> <name>"` padded to column 44,
/// then the direction (`req` for the two request-direction reject checks, `-` for the rest),
/// then the state.
pub fn row(number: u32, name: &str, on: bool) -> String {
    let dir = if number <= 2 { "req" } else { "-" };
    let label = format!("{number:2} {name}");
    let mut out = String::with_capacity(64);
    out.push_str(&label);
    while out.len() < 45 {
        out.push(' ');
    }
    out.push_str(dir);
    while out.len() < 50 {
        out.push(' ');
    }
    out.push_str(if on { "on" } else { "off" });
    out
}
