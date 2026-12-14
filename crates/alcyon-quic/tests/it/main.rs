// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! alcyon-quic's integration tests, one binary (T260). Each former `tests/<name>.rs` is the
//! module `<name>` here: run one file's tests with `cargo test -p alcyon-quic --test it <name>::`.
//!
//! A new test file is a module listed below, not a new binary, unless it needs its own
//! process (a `#[global_allocator]`, allocation/RSS counting of the test process, rlimits,
//! signal handlers, cwd, environment changes, other process-wide state); then it gets its
//! own `[[test]]` in Cargo.toml and says why in its header. `harness/test_layout.py` fails on
//! a test file no target compiles.

mod quic_transport_tests;
mod config_windows;
mod dependency_graph;
mod quic_resumption;
mod stack_scrub;
mod retry;
mod timers;
mod quic_client;
mod handle_hasher;
mod quic_pools;
mod owner_close;
mod padding_scan;
