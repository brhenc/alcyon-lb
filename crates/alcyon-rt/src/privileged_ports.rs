// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `harden.reject-privileged-ports.{tcp,quic}`: clients whose source port is 1 to 1023 (RFC
//! 6335) are not served: as the source of a client it is suspect, and over QUIC, where the
//! address is not proven yet, an answer to it may be what a DNS or NTP server is made to receive.
//! Port 0 passes, as on HAProxy (`port_is_restricted`, include/haproxy/tools.h).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};

pub const TCP: u8 = 1;
pub const QUIC: u8 = 2;

/// The protocols that refuse them. Written once, when the configuration is read.
static REFUSED: AtomicU8 = AtomicU8::new(QUIC);

pub fn configure(tcp: Option<bool>, quic: Option<bool>) {
    let on = |set: Option<bool>, default: bool, bit| if set.unwrap_or(default) { bit } else { 0 };
    REFUSED.store(on(tcp, false, TCP) | on(quic, true, QUIC), Ordering::Relaxed);
}

/// Whether a client at `from` is refused on `proto` ([`TCP`] or [`QUIC`]).
#[inline]
pub fn refused(from: &SocketAddr, proto: u8) -> bool {
    (1..1024).contains(&from.port()) && REFUSED.load(Ordering::Relaxed) & proto != 0
}
