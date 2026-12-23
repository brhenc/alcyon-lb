// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `HAProxy`'s peers protocol, version 2.1: stick-table entries exchanged between load
//! balancers (T681).
//!
//! This crate reads and writes the bytes and does nothing else: no socket, no table, no
//! allocation. A decoder borrows from the bytes it is given; an encoder appends to a buffer
//! the caller owns, and leaves it untouched when the message does not fit. `HAProxy`'s
//! `src/peers.c` is the specification.
//!
//! * [`wire`]: the variable-length integer, and the writer of whole messages;
//! * [`handshake`]: the three text lines that open a session, and the status that answers;
//! * [`frame`]: where one message ends and the next begins;
//! * [`data`]: what each stored data type looks like on the wire;
//! * [`progress`]: which changes a peer acknowledged;
//! * [`table`]: table definitions, switches, acknowledgements and updates.

pub mod data;
pub mod frame;
pub mod handshake;
pub mod progress;
pub mod table;
pub mod wire;
