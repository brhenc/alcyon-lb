// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Zero-allocation QUIC v1 wire codec and in-place packet protection (Q-Own).
//!
//! Purely additive module implementing RFC 9000 wire framing/headers/varints, RFC 9001
//! in-place header protection + AEAD open/seal directly over `rustls24::quic` keys, and
//! a fused server endpoint (`FusedEndpoint`).
//!
//! # `QuicConfig` field coverage (tracked for Q-4 / Q-5 closure)
//!
//! - Honoured in Q-2 / Q-3: `max_idle_timeout`, `max_concurrent_bidi_streams`,
//!   `max_concurrent_uni_streams`, `stream_receive_window`, `receive_window`,
//!   `send_window`, `initial_rtt`, `initial_mtu`, `min_mtu`, `require_retry`,
//!   `retry_threshold`, `anti_amplification_factor`.
//! - `alpn_protocols`: harmless — the config parser already defaults `quic` binds to
//!   `alpn h3` and `BindTls` carries the negotiated ALPN list directly into `rustls`.
//! - `enable_gso`: out of scope by decision (single-datagram UDP send path).
//! - `packet_threshold`, `ack_frequency`: deferred to Q-4 (loss recovery & ACK frequency).

pub mod crypto_stream;
pub mod endpoint;
pub mod frame;
pub mod header;
pub mod params;
pub mod protect;
pub mod retry;
pub mod streams;
pub mod varint;

pub use endpoint::FusedEndpoint;

#[cfg(test)]
mod tests;

/// Wire decoding, encoding, and packet-protection errors (RFC 9000 / RFC 9001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Input ended before the expected field completed.
    Truncated,
    /// Output buffer is too small for the encoded representation.
    BufferTooShort,
    /// Integer exceeds the 62-bit QUIC varint maximum (`(1 << 62) - 1`).
    VarIntOverflow,
    /// Fixed bit (`0x40`) is not set on a non-Version-Negotiation packet.
    InvalidFixedBit,
    /// Reserved bits in an unprotected header are non-zero (RFC 9000 §17.2 / §17.3.1).
    ReservedBitsNonZero,
    /// Connection ID length exceeds 20 bytes (RFC 9000 §17.2).
    InvalidCidLen,
    /// Packet number length is not in `1..=4`.
    InvalidPacketNumberLen,
    /// Header protection removal/application or AEAD open/seal failed.
    CryptoFailed,
    /// Malformed or unknown frame encoding (`FRAME_ENCODING_ERROR`, 0x07).
    FrameEncodingError,
    /// Protocol-level framing violation (`PROTOCOL_VIOLATION`, 0x0a).
    ProtocolViolation,
}

impl WireError {
    /// QUIC transport error code (RFC 9000 §20.1) if this error maps directly to one.
    #[must_use]
    pub const fn transport_error_code(self) -> Option<u64> {
        match self {
            Self::FrameEncodingError => Some(0x07),
            Self::ProtocolViolation | Self::ReservedBitsNonZero => Some(0x0a),
            _ => None,
        }
    }
}
