// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! # `alcyon-stick-table`
//!
//! Stick Table engine compatible with `HAProxy` semantics.
//! Provides key-indexed connection tracking, sliding-window rate limiters,
//! general-purpose counters, and soft-realtime memory allocation.

#![forbid(unsafe_code)]

pub mod bwlim;
pub mod entry;
pub mod rate;
pub mod server_key;
mod sync_types;
pub mod table;

pub use entry::{EncodeKey, KeyBytes, StickEntryData, StickKey};
pub use rate::SlidingRate;
pub use server_key::{KeyCell, KeyId, ServerKey, ServerKeyType};
pub use table::{coerce_key, Change, EntryHandle, Gpc, GpcOp, KeyType, LearnError, SharedEntry, StickTable, StickTableConfig, StickTableError};
