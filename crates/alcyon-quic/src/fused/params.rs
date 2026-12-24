// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! QUIC v1 transport parameters codec (RFC 9000 §18).

use crate::config::QuicConfig;
use crate::connection::{ConnectionId, MAX_CID_LEN};
use crate::fused::path::PEER_CIDS;
use crate::fused::varint;

/// Transport parameter IDs (RFC 9000 §18.2).
const TP_ORIGINAL_DCID: u64 = 0x00;
const TP_MAX_IDLE_TIMEOUT: u64 = 0x01;
const TP_STATELESS_RESET_TOKEN: u64 = 0x02;
const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const TP_INITIAL_MAX_DATA: u64 = 0x04;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const TP_ACK_DELAY_EXPONENT: u64 = 0x0a;
const TP_MAX_ACK_DELAY: u64 = 0x0b;
const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const TP_PREFERRED_ADDRESS: u64 = 0x0d;
const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const TP_INITIAL_SCID: u64 = 0x0f;
const TP_RETRY_SCID: u64 = 0x10;
const TP_MIN_ACK_DELAY: u64 = 0xff04_de1b;

/// Default RFC 9000 §18.2 values.
pub const DEFAULT_MAX_UDP_PAYLOAD_SIZE: u64 = 65527;
pub const MIN_MAX_UDP_PAYLOAD_SIZE: u64 = 1200;
pub const DEFAULT_ACK_DELAY_EXPONENT: u64 = 3;
pub const MAX_ACK_DELAY_EXPONENT: u64 = 20;
pub const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;
pub const MAX_MAX_ACK_DELAY_MS: u64 = 16383;
pub const DEFAULT_ACTIVE_CID_LIMIT: u64 = 2;

/// QUIC transport parameter validation errors (map to `TRANSPORT_PARAMETER_ERROR`, 0x08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamError {
    /// Truncated varint or parameter value.
    Truncated,
    /// Duplicate parameter ID.
    Duplicate(u64),
    /// Server-only parameter sent by a client.
    ServerOnly(u64),
    /// Out-of-range or malformed parameter value.
    InvalidValue(u64),
}

/// Decoded/encoded QUIC v1 transport parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportParams {
    pub original_destination_connection_id: Option<ConnectionId>,
    pub max_idle_timeout_ms: u64,
    pub stateless_reset_token: Option<[u8; 16]>,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    pub max_ack_delay_ms: u64,
    pub disable_active_migration: bool,
    pub active_connection_id_limit: u64,
    pub initial_source_connection_id: Option<ConnectionId>,
    pub retry_source_connection_id: Option<ConnectionId>,
    /// `min_ack_delay` in microseconds (draft-ietf-quic-ack-frequency-07, ID `0xff04de1b`).
    pub min_ack_delay_us: Option<u64>,
}

impl Default for TransportParams {
    fn default() -> Self {
        Self {
            original_destination_connection_id: None,
            max_idle_timeout_ms: 0,
            stateless_reset_token: None,
            max_udp_payload_size: DEFAULT_MAX_UDP_PAYLOAD_SIZE,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            max_ack_delay_ms: DEFAULT_MAX_ACK_DELAY_MS,
            disable_active_migration: false,
            active_connection_id_limit: DEFAULT_ACTIVE_CID_LIMIT,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
            min_ack_delay_us: None,
        }
    }
}

impl TransportParams {
    /// Builds server transport parameters from [`QuicConfig`] and connection IDs.
    #[must_use]
    pub fn for_server(
        config: &QuicConfig,
        odcid: ConnectionId,
        scid: ConnectionId,
        rscid: Option<ConnectionId>,
        reset_token: [u8; 16],
    ) -> Self {
        let idle_ms = config
            .max_idle_timeout
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).min(varint::MAX_VARINT));
        Self {
            original_destination_connection_id: Some(odcid),
            max_idle_timeout_ms: idle_ms,
            stateless_reset_token: Some(reset_token),
            max_udp_payload_size: u64::from(config.initial_mtu.max(1200)).max(1452),
            initial_max_data: config.receive_window.min(varint::MAX_VARINT),
            initial_max_stream_data_bidi_local: config.stream_receive_window.min(varint::MAX_VARINT),
            initial_max_stream_data_bidi_remote: config.stream_receive_window.min(varint::MAX_VARINT),
            initial_max_stream_data_uni: config.stream_receive_window.min(varint::MAX_VARINT),
            initial_max_streams_bidi: config.max_concurrent_bidi_streams.min(1 << 60),
            initial_max_streams_uni: config.max_concurrent_uni_streams.min(1 << 60),
            ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            max_ack_delay_ms: DEFAULT_MAX_ACK_DELAY_MS,
            // Q-2 does not support connection migration.
            disable_active_migration: !config.migration,
            active_connection_id_limit: PEER_CIDS as u64,
            initial_source_connection_id: Some(scid),
            retry_source_connection_id: rscid,
            min_ack_delay_us: config.ack_frequency.map(|_| 1_000),
        }
    }

    /// Encodes transport parameters into wire format (RFC 9000 §18).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        if let Some(cid) = self.original_destination_connection_id {
            put_bytes(&mut out, TP_ORIGINAL_DCID, cid.as_bytes());
        }
        if self.max_idle_timeout_ms != 0 {
            put_varint(&mut out, TP_MAX_IDLE_TIMEOUT, self.max_idle_timeout_ms);
        }
        if let Some(tok) = self.stateless_reset_token {
            put_bytes(&mut out, TP_STATELESS_RESET_TOKEN, &tok);
        }
        if self.max_udp_payload_size != DEFAULT_MAX_UDP_PAYLOAD_SIZE {
            put_varint(&mut out, TP_MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size);
        }
        if self.initial_max_data != 0 {
            put_varint(&mut out, TP_INITIAL_MAX_DATA, self.initial_max_data);
        }
        if self.initial_max_stream_data_bidi_local != 0 {
            put_varint(&mut out, TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, self.initial_max_stream_data_bidi_local);
        }
        if self.initial_max_stream_data_bidi_remote != 0 {
            put_varint(&mut out, TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, self.initial_max_stream_data_bidi_remote);
        }
        if self.initial_max_stream_data_uni != 0 {
            put_varint(&mut out, TP_INITIAL_MAX_STREAM_DATA_UNI, self.initial_max_stream_data_uni);
        }
        if self.initial_max_streams_bidi != 0 {
            put_varint(&mut out, TP_INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi);
        }
        if self.initial_max_streams_uni != 0 {
            put_varint(&mut out, TP_INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni);
        }
        if self.ack_delay_exponent != DEFAULT_ACK_DELAY_EXPONENT {
            put_varint(&mut out, TP_ACK_DELAY_EXPONENT, self.ack_delay_exponent);
        }
        if self.max_ack_delay_ms != DEFAULT_MAX_ACK_DELAY_MS {
            put_varint(&mut out, TP_MAX_ACK_DELAY, self.max_ack_delay_ms);
        }
        if self.disable_active_migration {
            put_bytes(&mut out, TP_DISABLE_ACTIVE_MIGRATION, &[]);
        }
        if self.active_connection_id_limit != DEFAULT_ACTIVE_CID_LIMIT {
            put_varint(&mut out, TP_ACTIVE_CONNECTION_ID_LIMIT, self.active_connection_id_limit);
        }
        if let Some(cid) = self.initial_source_connection_id {
            put_bytes(&mut out, TP_INITIAL_SCID, cid.as_bytes());
        }
        if let Some(cid) = self.retry_source_connection_id {
            put_bytes(&mut out, TP_RETRY_SCID, cid.as_bytes());
        }
        if let Some(us) = self.min_ack_delay_us {
            put_varint(&mut out, TP_MIN_ACK_DELAY, us);
        }
        out
    }

    /// Decodes client transport parameters (RFC 9000 §18.2), rejecting server-only parameters
    /// and duplicate IDs.
    ///
    /// # Errors
    /// Returns [`ParamError`] if the buffer is truncated, contains duplicate or server-only
    /// parameters, or has out-of-range values.
    pub fn decode_client(mut buf: &[u8]) -> Result<Self, ParamError> {
        let mut tp = Self::default();
        let mut seen_known: u32 = 0;

        while !buf.is_empty() {
            let (id, n) = varint::decode(buf).map_err(|_| ParamError::Truncated)?;
            buf = &buf[n..];
            let (len, n) = varint::decode(buf).map_err(|_| ParamError::Truncated)?;
            buf = &buf[n..];
            let len = usize::try_from(len).map_err(|_| ParamError::Truncated)?;
            if buf.len() < len {
                return Err(ParamError::Truncated);
            }
            let val = &buf[..len];
            buf = &buf[len..];

            if id <= 0x10 {
                let bit = 1u32 << id;
                if (seen_known & bit) != 0 {
                    return Err(ParamError::Duplicate(id));
                }
                seen_known |= bit;
            }

            match id {
                TP_ORIGINAL_DCID | TP_STATELESS_RESET_TOKEN | TP_PREFERRED_ADDRESS | TP_RETRY_SCID => {
                    return Err(ParamError::ServerOnly(id));
                }
                TP_MAX_IDLE_TIMEOUT => tp.max_idle_timeout_ms = decode_exact_varint(val, id)?,
                TP_MAX_UDP_PAYLOAD_SIZE => {
                    let v = decode_exact_varint(val, id)?;
                    if v < MIN_MAX_UDP_PAYLOAD_SIZE {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.max_udp_payload_size = v;
                }
                TP_INITIAL_MAX_DATA => tp.initial_max_data = decode_exact_varint(val, id)?,
                TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    tp.initial_max_stream_data_bidi_local = decode_exact_varint(val, id)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    tp.initial_max_stream_data_bidi_remote = decode_exact_varint(val, id)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_UNI => {
                    tp.initial_max_stream_data_uni = decode_exact_varint(val, id)?;
                }
                TP_INITIAL_MAX_STREAMS_BIDI => {
                    let v = decode_exact_varint(val, id)?;
                    if v > (1 << 60) {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.initial_max_streams_bidi = v;
                }
                TP_INITIAL_MAX_STREAMS_UNI => {
                    let v = decode_exact_varint(val, id)?;
                    if v > (1 << 60) {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.initial_max_streams_uni = v;
                }
                TP_ACK_DELAY_EXPONENT => {
                    let v = decode_exact_varint(val, id)?;
                    if v > MAX_ACK_DELAY_EXPONENT {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.ack_delay_exponent = v;
                }
                TP_MAX_ACK_DELAY => {
                    let v = decode_exact_varint(val, id)?;
                    if v > MAX_MAX_ACK_DELAY_MS {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.max_ack_delay_ms = v;
                }
                TP_DISABLE_ACTIVE_MIGRATION => {
                    if !val.is_empty() {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.disable_active_migration = true;
                }
                TP_ACTIVE_CONNECTION_ID_LIMIT => {
                    let v = decode_exact_varint(val, id)?;
                    if v < 2 {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.active_connection_id_limit = v;
                }
                TP_INITIAL_SCID => {
                    if val.len() > MAX_CID_LEN {
                        return Err(ParamError::InvalidValue(id));
                    }
                    tp.initial_source_connection_id = Some(ConnectionId::new(val));
                }
                TP_MIN_ACK_DELAY => {
                    if tp.min_ack_delay_us.is_some() {
                        return Err(ParamError::Duplicate(id));
                    }
                    tp.min_ack_delay_us = Some(decode_exact_varint(val, id)?);
                }
                _ => {
                    // RFC 9000 §18.1: unknown transport parameters MUST be ignored.
                }
            }
        }
        if let Some(min_us) = tp.min_ack_delay_us {
            if min_us > tp.max_ack_delay_ms.saturating_mul(1_000) {
                return Err(ParamError::InvalidValue(TP_MIN_ACK_DELAY));
            }
        }
        Ok(tp)
    }
}

fn push_varint(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 8];
    if let Ok(n) = varint::encode(v, &mut tmp) {
        out.extend_from_slice(&tmp[..n]);
    }
}

fn put_bytes(out: &mut Vec<u8>, id: u64, val: &[u8]) {
    push_varint(out, id);
    push_varint(out, val.len() as u64);
    out.extend_from_slice(val);
}

fn put_varint(out: &mut Vec<u8>, id: u64, v: u64) {
    let mut tmp = [0u8; 8];
    if let Ok(n) = varint::encode(v, &mut tmp) {
        put_bytes(out, id, &tmp[..n]);
    }
}

fn decode_exact_varint(val: &[u8], id: u64) -> Result<u64, ParamError> {
    let (v, n) = varint::decode(val).map_err(|_| ParamError::InvalidValue(id))?;
    if n != val.len() {
        return Err(ParamError::InvalidValue(id));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_decode_client_params_roundtrip() {
        let mut raw = Vec::new();
        put_varint(&mut raw, TP_MAX_IDLE_TIMEOUT, 30_000);
        put_varint(&mut raw, TP_MAX_UDP_PAYLOAD_SIZE, 1452);
        put_varint(&mut raw, TP_INITIAL_MAX_DATA, 1_048_576);
        put_varint(&mut raw, TP_INITIAL_MAX_STREAMS_BIDI, 100);
        put_bytes(&mut raw, TP_INITIAL_SCID, b"\x01\x02\x03\x04");
        put_bytes(&mut raw, TP_DISABLE_ACTIVE_MIGRATION, &[]);
        // Unknown parameter must be ignored.
        put_bytes(&mut raw, 0x3127, b"ignored");

        let tp = TransportParams::decode_client(&raw).expect("decode");
        assert_eq!(tp.max_idle_timeout_ms, 30_000);
        assert_eq!(tp.max_udp_payload_size, 1452);
        assert_eq!(tp.initial_max_data, 1_048_576);
        assert_eq!(tp.initial_max_streams_bidi, 100);
        assert_eq!(tp.initial_source_connection_id, Some(ConnectionId::new(b"\x01\x02\x03\x04")));
        assert!(tp.disable_active_migration);
    }

    #[test]
    fn client_sending_server_only_param_is_rejected() {
        let mut raw = Vec::new();
        put_bytes(&mut raw, TP_ORIGINAL_DCID, b"\xaa\xbb");
        assert_eq!(TransportParams::decode_client(&raw), Err(ParamError::ServerOnly(TP_ORIGINAL_DCID)));

        // Duplicate min_ack_delay and min_ack_delay > max_ack_delay are rejected.
        let mut dup = Vec::new();
        put_varint(&mut dup, TP_MIN_ACK_DELAY, 1_000);
        put_varint(&mut dup, TP_MIN_ACK_DELAY, 1_000);
        assert_eq!(TransportParams::decode_client(&dup), Err(ParamError::Duplicate(TP_MIN_ACK_DELAY)));

        let mut bad = Vec::new();
        put_varint(&mut bad, TP_MAX_ACK_DELAY, 10);
        put_varint(&mut bad, TP_MIN_ACK_DELAY, 20_000);
        assert_eq!(
            TransportParams::decode_client(&bad),
            Err(ParamError::InvalidValue(TP_MIN_ACK_DELAY))
        );
    }
}
