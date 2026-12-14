// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! # `alcyon-quic`
//!
//! Pure memory-safe QUIC transport layer for Project Alcyon.
//!
//! Features:
//! - Pure `#![forbid(unsafe_code)]` with `quinn-proto 0.11` and `rustls 0.24` (T461, [`crypto`]).
//! - Pure sans-IO architecture: operates on datagram buffers and clocks without async runtimes.
//! - Transport seam: [`QuicTransport`] encapsulates the underlying state machine.
//! - Connection table keyed by Destination Connection ID (DCID), supporting client migration.
//! - ALPN `h3` negotiation and certificate loading with `alcyon-tls`.
//! - Timer wheel integration via explicit timeout polling.

#![forbid(unsafe_code)]

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
pub mod config;
pub mod connection;
pub mod crypto;
pub mod endpoint;
pub mod error;
pub mod fused;
pub mod listener;
pub mod table;
pub mod transport;

pub use quinn_proto;
pub use config::{load_pem_cert_and_key, QuicConfig, ALPN_H3};
pub use connection::{
    ConnHandle, ConnectionId, QuicConnectionState, ReadStreamResult, StreamDirection, StreamId, MAX_CID_LEN,
};
pub use endpoint::{AckTotals, ConnInfo, ConnPhase, QuicEndpoint, ACK_TOTALS};
pub use error::{QuicError, Result};
pub use fused::FusedEndpoint;
pub use listener::QuicListener;
pub use table::ConnectionTable;
pub use transport::{
    DatagramOutcome, EcnCodepoint, QuicTransport, TransportEvent, Transmit,
};
