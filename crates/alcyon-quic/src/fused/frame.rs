// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Zero-allocation QUIC frame parser, encoder, and payload iterator (RFC 9000 §19 + `ACK_FREQUENCY`).

use super::header::MAX_CID_LEN;
use super::varint;
use super::WireError;

/// Maximum value allowed in a `MAX_STREAMS` frame (`2^60`, RFC 9000 §19.11).
pub const MAX_STREAMS_LIMIT: u64 = 1u64 << 60;

/// Frame type code for `IMMEDIATE_ACK` (draft-ietf-quic-ack-frequency).
pub const FRAME_TYPE_IMMEDIATE_ACK: u64 = 0x1f;

/// Frame type code for `ACK_FREQUENCY` (draft-ietf-quic-ack-frequency).
pub const FRAME_TYPE_ACK_FREQUENCY: u64 = 0xaf;

/// ECN counts carried in an `ACK` frame with type `0x03` (RFC 9000 §19.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcnCounts {
    pub ect0: u64,
    pub ect1: u64,
    pub ecn_ce: u64,
}

/// Borrowed `ACK` frame (types `0x02` and `0x03`, RFC 9000 §19.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckFrame<'a> {
    pub largest_acked: u64,
    pub ack_delay: u64,
    pub first_ack_range: u64,
    pub range_count: usize,
    /// Validated wire bytes of the `range_count` `(gap, ack_range_len)` varint pairs.
    pub ranges_bytes: &'a [u8],
    pub ecn: Option<EcnCounts>,
}

/// Iterator over inclusive `(start, end)` packet number ranges in descending order from an [`AckFrame`].
#[derive(Debug, Clone)]
pub struct AckRangesIter<'a> {
    first_emitted: bool,
    largest_acked: u64,
    first_ack_range: u64,
    smallest: u64,
    remaining_ranges: usize,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> AckFrame<'a> {
    /// Iterates over all acknowledged inclusive packet number ranges `(start, end)` in descending order.
    #[must_use]
    pub fn ranges(&self) -> AckRangesIter<'a> {
        AckRangesIter {
            first_emitted: false,
            largest_acked: self.largest_acked,
            first_ack_range: self.first_ack_range,
            smallest: self.largest_acked.saturating_sub(self.first_ack_range),
            remaining_ranges: self.range_count,
            bytes: self.ranges_bytes,
            pos: 0,
        }
    }
}

impl Iterator for AckRangesIter<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        if !self.first_emitted {
            self.first_emitted = true;
            let start = self.largest_acked.checked_sub(self.first_ack_range)?;
            self.smallest = start;
            return Some((start, self.largest_acked));
        }
        if self.remaining_ranges == 0 {
            return None;
        }
        let (gap, n1) = varint::decode(self.bytes.get(self.pos..)?).ok()?;
        self.pos += n1;
        let (range_len, n2) = varint::decode(self.bytes.get(self.pos..)?).ok()?;
        self.pos += n2;
        self.remaining_ranges -= 1;

        let end = self.smallest.checked_sub(gap.checked_add(2)?)?;
        let start = end.checked_sub(range_len)?;
        self.smallest = start;
        Some((start, end))
    }
}

/// Borrowed `STREAM` frame (types `0x08..=0x0f`, RFC 9000 §19.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFrame<'a> {
    pub stream_id: u64,
    pub offset: u64,
    pub fin: bool,
    /// Whether the `LEN` bit (`0x02`) was set on the wire.
    pub has_len: bool,
    pub data: &'a [u8],
}

/// Borrowed `CONNECTION_CLOSE` frame (types `0x1c` transport and `0x1d` application, RFC 9000 §19.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionCloseFrame<'a> {
    pub error_code: u64,
    /// `Some(frame_type)` for transport close (`0x1c`); `None` for application close (`0x1d`).
    pub frame_type: Option<u64>,
    pub reason: &'a [u8],
}

/// Borrowed QUIC frame yielded by [`FrameIter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// One or more contiguous `PADDING` (`0x00`) bytes collapsed into a single entry.
    Padding { len: usize },
    /// `PING` (`0x01`).
    Ping,
    /// `ACK` (`0x02` / `0x03`).
    Ack(AckFrame<'a>),
    /// `RESET_STREAM` (`0x04`).
    ResetStream { stream_id: u64, error_code: u64, final_size: u64 },
    /// `STOP_SENDING` (`0x05`).
    StopSending { stream_id: u64, error_code: u64 },
    /// `CRYPTO` (`0x06`).
    Crypto { offset: u64, data: &'a [u8] },
    /// `STREAM` (`0x08..=0x0f`).
    Stream(StreamFrame<'a>),
    /// `MAX_DATA` (`0x10`).
    MaxData(u64),
    /// `MAX_STREAM_DATA` (`0x11`).
    MaxStreamData { stream_id: u64, max_data: u64 },
    /// `MAX_STREAMS` (`0x12` bidi / `0x13` uni).
    MaxStreams { bidi: bool, max_streams: u64 },
    /// `DATA_BLOCKED` (`0x14`).
    DataBlocked(u64),
    /// `STREAM_DATA_BLOCKED` (`0x15`).
    StreamDataBlocked { stream_id: u64, limit: u64 },
    /// `STREAMS_BLOCKED` (`0x16` bidi / `0x17` uni).
    StreamsBlocked { bidi: bool, limit: u64 },
    /// `NEW_CONNECTION_ID` (`0x18`).
    NewConnectionId {
        sequence: u64,
        retire_prior_to: u64,
        cid: &'a [u8],
        reset_token: [u8; 16],
    },
    /// `RETIRE_CONNECTION_ID` (`0x19`).
    RetireConnectionId(u64),
    /// `PATH_CHALLENGE` (`0x1a`).
    PathChallenge([u8; 8]),
    /// `PATH_RESPONSE` (`0x1b`).
    PathResponse([u8; 8]),
    /// `CONNECTION_CLOSE` (`0x1c` / `0x1d`).
    ConnectionClose(ConnectionCloseFrame<'a>),
    /// `HANDSHAKE_DONE` (`0x1e`).
    HandshakeDone,
    /// `IMMEDIATE_ACK` (`0x1f`, draft-ietf-quic-ack-frequency).
    ImmediateAck,
    /// `ACK_FREQUENCY` (`0xaf`, draft-ietf-quic-ack-frequency).
    AckFrequency {
        sequence: u64,
        ack_eliciting_threshold: u64,
        request_max_ack_delay: u64,
        reorder_threshold: u64,
    },
}

/// Zero-allocation iterator over QUIC frames in a decrypted packet payload.
#[derive(Debug, Clone)]
pub struct FrameIter<'a> {
    buf: &'a [u8],
    pos: usize,
    failed: bool,
}

impl<'a> FrameIter<'a> {
    /// Creates a new frame iterator over `payload`.
    #[must_use]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { buf: payload, pos: 0, failed: false }
    }

    /// Remaining unconsumed bytes.
    #[must_use]
    pub fn remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    #[inline]
    fn take_varint(&mut self) -> Result<u64, WireError> {
        // One byte is what most are, several to a packet.
        if let Some(&b) = self.buf.get(self.pos).filter(|b| **b < 0x40) {
            self.pos += 1;
            return Ok(u64::from(b));
        }
        self.take_long_varint()
    }

    fn take_long_varint(&mut self) -> Result<u64, WireError> {
        let rest = self.buf.get(self.pos..).ok_or(WireError::Truncated)?;
        let (v, n) = varint::decode(rest)?;
        self.pos += n;
        Ok(v)
    }

    fn take_bytes(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_next(&mut self) -> Result<Frame<'a>, WireError> {
        let frame_type = self.take_varint()?;
        match frame_type {
            0x00 => {
                let mut len = 1usize;
                while self.buf.get(self.pos) == Some(&0x00) {
                    self.pos += 1;
                    len += 1;
                }
                Ok(Frame::Padding { len })
            }
            0x01 => Ok(Frame::Ping),
            0x02 | 0x03 => self.parse_ack(frame_type == 0x03),
            0x04 => {
                let stream_id = self.take_varint()?;
                let error_code = self.take_varint()?;
                let final_size = self.take_varint()?;
                Ok(Frame::ResetStream { stream_id, error_code, final_size })
            }
            0x05 => {
                let stream_id = self.take_varint()?;
                let error_code = self.take_varint()?;
                Ok(Frame::StopSending { stream_id, error_code })
            }
            0x06 => {
                let offset = self.take_varint()?;
                let len_u64 = self.take_varint()?;
                let len = usize::try_from(len_u64).map_err(|_| WireError::Truncated)?;
                let data = self.take_bytes(len)?;
                Ok(Frame::Crypto { offset, data })
            }
            0x08..=0x0f => {
                let has_off = (frame_type & 0x04) != 0;
                let has_len = (frame_type & 0x02) != 0;
                let fin = (frame_type & 0x01) != 0;
                let stream_id = self.take_varint()?;
                let offset = if has_off { self.take_varint()? } else { 0 };
                let data = if has_len {
                    let len_u64 = self.take_varint()?;
                    let len = usize::try_from(len_u64).map_err(|_| WireError::Truncated)?;
                    self.take_bytes(len)?
                } else {
                    let rest = self.buf.get(self.pos..).ok_or(WireError::Truncated)?;
                    self.pos = self.buf.len();
                    rest
                };
                Ok(Frame::Stream(StreamFrame { stream_id, offset, fin, has_len, data }))
            }
            0x10 => Ok(Frame::MaxData(self.take_varint()?)),
            0x11 => {
                let stream_id = self.take_varint()?;
                let max_data = self.take_varint()?;
                Ok(Frame::MaxStreamData { stream_id, max_data })
            }
            0x12 | 0x13 => {
                let max_streams = self.take_varint()?;
                if max_streams > MAX_STREAMS_LIMIT {
                    return Err(WireError::FrameEncodingError);
                }
                Ok(Frame::MaxStreams { bidi: frame_type == 0x12, max_streams })
            }
            0x14 => Ok(Frame::DataBlocked(self.take_varint()?)),
            0x15 => {
                let stream_id = self.take_varint()?;
                let limit = self.take_varint()?;
                Ok(Frame::StreamDataBlocked { stream_id, limit })
            }
            0x16 | 0x17 => {
                let limit = self.take_varint()?;
                if limit > MAX_STREAMS_LIMIT {
                    return Err(WireError::FrameEncodingError);
                }
                Ok(Frame::StreamsBlocked { bidi: frame_type == 0x16, limit })
            }
            0x18 => {
                let sequence = self.take_varint()?;
                let retire_prior_to = self.take_varint()?;
                if retire_prior_to > sequence {
                    return Err(WireError::FrameEncodingError);
                }
                let cid_len_byte = *self.buf.get(self.pos).ok_or(WireError::Truncated)?;
                self.pos += 1;
                let cid_len = usize::from(cid_len_byte);
                if cid_len == 0 || cid_len > MAX_CID_LEN {
                    return Err(WireError::FrameEncodingError);
                }
                let cid = self.take_bytes(cid_len)?;
                let token_slice = self.take_bytes(16)?;
                let mut reset_token = [0u8; 16];
                reset_token.copy_from_slice(token_slice);
                Ok(Frame::NewConnectionId { sequence, retire_prior_to, cid, reset_token })
            }
            0x19 => Ok(Frame::RetireConnectionId(self.take_varint()?)),
            0x1a | 0x1b => {
                let mut data = [0u8; 8];
                data.copy_from_slice(self.take_bytes(8)?);
                Ok(if frame_type == 0x1a { Frame::PathChallenge(data) } else { Frame::PathResponse(data) })
            }
            0x1c | 0x1d => {
                let error_code = self.take_varint()?;
                let trigger_frame_type = if frame_type == 0x1c {
                    Some(self.take_varint()?)
                } else {
                    None
                };
                let reason_len_u64 = self.take_varint()?;
                let reason_len = usize::try_from(reason_len_u64).map_err(|_| WireError::Truncated)?;
                let reason = self.take_bytes(reason_len)?;
                Ok(Frame::ConnectionClose(ConnectionCloseFrame {
                    error_code,
                    frame_type: trigger_frame_type,
                    reason,
                }))
            }
            0x1e => Ok(Frame::HandshakeDone),
            FRAME_TYPE_IMMEDIATE_ACK => Ok(Frame::ImmediateAck),
            FRAME_TYPE_ACK_FREQUENCY => {
                let sequence = self.take_varint()?;
                let ack_eliciting_threshold = self.take_varint()?;
                let request_max_ack_delay = self.take_varint()?;
                let reorder_threshold = self.take_varint()?;
                Ok(Frame::AckFrequency {
                    sequence,
                    ack_eliciting_threshold,
                    request_max_ack_delay,
                    reorder_threshold,
                })
            }
            _ => Err(WireError::FrameEncodingError),
        }
    }

    fn parse_ack(&mut self, has_ecn: bool) -> Result<Frame<'a>, WireError> {
        let largest_acked = self.take_varint()?;
        let ack_delay = self.take_varint()?;
        let range_count_u64 = self.take_varint()?;
        let first_ack_range = self.take_varint()?;

        let mut smallest = largest_acked
            .checked_sub(first_ack_range)
            .ok_or(WireError::FrameEncodingError)?;

        let range_count = usize::try_from(range_count_u64).map_err(|_| WireError::Truncated)?;
        let ranges_start = self.pos;
        for _ in 0..range_count {
            let gap = self.take_varint()?;
            let range_len = self.take_varint()?;
            let end = smallest
                .checked_sub(gap.checked_add(2).ok_or(WireError::FrameEncodingError)?)
                .ok_or(WireError::FrameEncodingError)?;
            smallest = end.checked_sub(range_len).ok_or(WireError::FrameEncodingError)?;
        }
        let ranges_bytes = &self.buf[ranges_start..self.pos];

        let ecn = if has_ecn {
            let ect0 = self.take_varint()?;
            let ect1 = self.take_varint()?;
            let ecn_ce = self.take_varint()?;
            Some(EcnCounts { ect0, ect1, ecn_ce })
        } else {
            None
        };

        Ok(Frame::Ack(AckFrame {
            largest_acked,
            ack_delay,
            first_ack_range,
            range_count,
            ranges_bytes,
            ecn,
        }))
    }
}

impl<'a> Iterator for FrameIter<'a> {
    type Item = Result<Frame<'a>, WireError>;

    // Into the loop over a packet's frames, which every request runs; the other caller is cold.
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.pos >= self.buf.len() {
            return None;
        }
        match self.parse_next() {
            Ok(frame) => Some(Ok(frame)),
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

/// Cursor helper for zero-allocation frame encoding.
struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    fn put_u8(&mut self, b: u8) -> Result<(), WireError> {
        let slot = self.out.get_mut(self.pos).ok_or(WireError::BufferTooShort)?;
        *slot = b;
        self.pos += 1;
        Ok(())
    }

    #[inline]
    fn put_varint(&mut self, v: u64) -> Result<(), WireError> {
        // As `FrameIter::take_varint`.
        match u8::try_from(v) {
            Ok(b) if b < 0x40 => self.put_u8(b),
            _ => self.put_long_varint(v),
        }
    }

    fn put_long_varint(&mut self, v: u64) -> Result<(), WireError> {
        let rest = self.out.get_mut(self.pos..).ok_or(WireError::BufferTooShort)?;
        let n = varint::encode(v, rest)?;
        self.pos += n;
        Ok(())
    }

    fn put_bytes(&mut self, data: &[u8]) -> Result<(), WireError> {
        let end = self.pos.checked_add(data.len()).ok_or(WireError::BufferTooShort)?;
        let dst = self.out.get_mut(self.pos..end).ok_or(WireError::BufferTooShort)?;
        dst.copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    fn put_zeros(&mut self, len: usize) -> Result<(), WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::BufferTooShort)?;
        let dst = self.out.get_mut(self.pos..end).ok_or(WireError::BufferTooShort)?;
        dst.fill(0);
        self.pos = end;
        Ok(())
    }
}

/// Encodes `frame` into `out`, returning the number of bytes written.
///
/// For `Frame::Ack`, encodes `ranges_bytes` verbatim (for constructing a new ACK from
/// `(gap, range_len)` pairs, see [`encode_ack`]).
///
/// # Errors
/// Returns a [`WireError`] on invalid field values or insufficient output space.
#[allow(clippy::too_many_lines)]
pub fn encode_frame(frame: &Frame<'_>, out: &mut [u8]) -> Result<usize, WireError> {
    let mut w = Writer::new(out);
    match *frame {
        Frame::Padding { len } => {
            w.put_zeros(len)?;
        }
        Frame::Ping => {
            w.put_u8(0x01)?;
        }
        Frame::Ack(ack) => {
            if ack.first_ack_range > ack.largest_acked {
                return Err(WireError::FrameEncodingError);
            }
            w.put_u8(if ack.ecn.is_some() { 0x03 } else { 0x02 })?;
            w.put_varint(ack.largest_acked)?;
            w.put_varint(ack.ack_delay)?;
            w.put_varint(ack.range_count as u64)?;
            w.put_varint(ack.first_ack_range)?;
            w.put_bytes(ack.ranges_bytes)?;
            if let Some(ecn) = ack.ecn {
                w.put_varint(ecn.ect0)?;
                w.put_varint(ecn.ect1)?;
                w.put_varint(ecn.ecn_ce)?;
            }
        }
        Frame::ResetStream { stream_id, error_code, final_size } => {
            w.put_u8(0x04)?;
            w.put_varint(stream_id)?;
            w.put_varint(error_code)?;
            w.put_varint(final_size)?;
        }
        Frame::StopSending { stream_id, error_code } => {
            w.put_u8(0x05)?;
            w.put_varint(stream_id)?;
            w.put_varint(error_code)?;
        }
        Frame::Crypto { offset, data } => {
            w.put_u8(0x06)?;
            w.put_varint(offset)?;
            w.put_varint(data.len() as u64)?;
            w.put_bytes(data)?;
        }
        Frame::Stream(sf) => {
            let mut ty = 0x08u8;
            if sf.offset > 0 {
                ty |= 0x04;
            }
            if sf.has_len {
                ty |= 0x02;
            }
            if sf.fin {
                ty |= 0x01;
            }
            w.put_u8(ty)?;
            w.put_varint(sf.stream_id)?;
            if sf.offset > 0 {
                w.put_varint(sf.offset)?;
            }
            if sf.has_len {
                w.put_varint(sf.data.len() as u64)?;
            }
            w.put_bytes(sf.data)?;
        }
        Frame::MaxData(max_data) => {
            w.put_u8(0x10)?;
            w.put_varint(max_data)?;
        }
        Frame::MaxStreamData { stream_id, max_data } => {
            w.put_u8(0x11)?;
            w.put_varint(stream_id)?;
            w.put_varint(max_data)?;
        }
        Frame::MaxStreams { bidi, max_streams } => {
            if max_streams > MAX_STREAMS_LIMIT {
                return Err(WireError::FrameEncodingError);
            }
            w.put_u8(if bidi { 0x12 } else { 0x13 })?;
            w.put_varint(max_streams)?;
        }
        Frame::DataBlocked(limit) => {
            w.put_u8(0x14)?;
            w.put_varint(limit)?;
        }
        Frame::StreamDataBlocked { stream_id, limit } => {
            w.put_u8(0x15)?;
            w.put_varint(stream_id)?;
            w.put_varint(limit)?;
        }
        Frame::StreamsBlocked { bidi, limit } => {
            w.put_u8(if bidi { 0x16 } else { 0x17 })?;
            w.put_varint(limit)?;
        }
        Frame::NewConnectionId { sequence, retire_prior_to, cid, reset_token } => {
            if retire_prior_to > sequence || cid.is_empty() || cid.len() > MAX_CID_LEN {
                return Err(WireError::FrameEncodingError);
            }
            w.put_u8(0x18)?;
            w.put_varint(sequence)?;
            w.put_varint(retire_prior_to)?;
            let cid_len_u8 = u8::try_from(cid.len()).map_err(|_| WireError::FrameEncodingError)?;
            w.put_u8(cid_len_u8)?;
            w.put_bytes(cid)?;
            w.put_bytes(&reset_token)?;
        }
        Frame::RetireConnectionId(seq) => {
            w.put_u8(0x19)?;
            w.put_varint(seq)?;
        }
        Frame::PathChallenge(data) => {
            w.put_u8(0x1a)?;
            w.put_bytes(&data)?;
        }
        Frame::PathResponse(data) => {
            w.put_u8(0x1b)?;
            w.put_bytes(&data)?;
        }
        Frame::ConnectionClose(cc) => {
            w.put_u8(if cc.frame_type.is_some() { 0x1c } else { 0x1d })?;
            w.put_varint(cc.error_code)?;
            if let Some(ft) = cc.frame_type {
                w.put_varint(ft)?;
            }
            w.put_varint(cc.reason.len() as u64)?;
            w.put_bytes(cc.reason)?;
        }
        Frame::HandshakeDone => {
            w.put_u8(0x1e)?;
        }
        Frame::ImmediateAck => {
            w.put_u8(0x1f)?;
        }
        Frame::AckFrequency {
            sequence,
            ack_eliciting_threshold,
            request_max_ack_delay,
            reorder_threshold,
        } => {
            w.put_varint(FRAME_TYPE_ACK_FREQUENCY)?;
            w.put_varint(sequence)?;
            w.put_varint(ack_eliciting_threshold)?;
            w.put_varint(request_max_ack_delay)?;
            w.put_varint(reorder_threshold)?;
        }
    }
    Ok(w.pos)
}

/// Encodes an `ACK` frame (`0x02` or `0x03`) from `additional_ranges` of `(gap, ack_range_len)`
/// pairs into `out`, returning the number of bytes written.
///
/// # Errors
/// Returns a [`WireError`] on invalid values or insufficient output space.
pub fn encode_ack(
    largest_acked: u64,
    ack_delay: u64,
    first_ack_range: u64,
    additional_ranges: &[(u64, u64)],
    ecn: Option<EcnCounts>,
    out: &mut [u8],
) -> Result<usize, WireError> {
    let mut smallest = largest_acked
        .checked_sub(first_ack_range)
        .ok_or(WireError::FrameEncodingError)?;
    for &(gap, range_len) in additional_ranges {
        let end = smallest
            .checked_sub(gap.checked_add(2).ok_or(WireError::FrameEncodingError)?)
            .ok_or(WireError::FrameEncodingError)?;
        smallest = end.checked_sub(range_len).ok_or(WireError::FrameEncodingError)?;
    }

    let mut w = Writer::new(out);
    w.put_u8(if ecn.is_some() { 0x03 } else { 0x02 })?;
    w.put_varint(largest_acked)?;
    w.put_varint(ack_delay)?;
    w.put_varint(additional_ranges.len() as u64)?;
    w.put_varint(first_ack_range)?;
    for &(gap, range_len) in additional_ranges {
        w.put_varint(gap)?;
        w.put_varint(range_len)?;
    }
    if let Some(ecn) = ecn {
        w.put_varint(ecn.ect0)?;
        w.put_varint(ecn.ect1)?;
        w.put_varint(ecn.ecn_ce)?;
    }
    Ok(w.pos)
}
