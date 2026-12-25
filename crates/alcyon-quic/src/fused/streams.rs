// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! 1-RTT QUIC stream table, flow control, and direct frame emission (Q-3).
//!
//! Client-initiated bidirectional streams (`id & 3 == 0`) live in a fixed-size
//! power-of-two ring indexed by `(id >> 2) & RING_MASK` for O(1) lookup with no
//! hashing. Server-initiated and unidirectional streams (HTTP/3 control, QPACK)
//! and any ring collision live in a small sparse `Vec`.

use std::collections::VecDeque;

use crate::connection::{StreamDirection, StreamId};
use crate::error::{QuicError, Result};
use crate::fused::frame::{encode_frame, Frame, StreamFrame};
use crate::fused::params::TransportParams;
use crate::fused::recovery::{
    SentPacket, SentStreamFrame, CTRL_MAX_DATA, CTRL_MAX_STREAMS_BIDI, CTRL_MAX_STREAMS_UNI,
    MAX_STREAM_FRAMES_PER_PKT,
};
use crate::fused::varint;

/// Power-of-two capacity of the dense ring-indexed client bidi stream table.
const CLIENT_BIDI_RING_CAP: usize = 128;
const CLIENT_BIDI_RING_MASK: usize = CLIENT_BIDI_RING_CAP - 1;

/// Maximum buffered out-of-order segments per stream.
const MAX_OOO_SEGMENTS: usize = 64;
/// Largest out-of-order segment that data directly behind it is still appended to.
const MAX_OOO_SEGMENT_LEN: usize = 64 * 1024;

alcyon_alloc::declare_pool!(
    /// Pool of reusable stream RX/TX/OOO buffers so steady-state HTTP/3 requests
    /// on `FusedEndpoint` perform zero heap allocations per stream (Q-5 / N2).
    static QUIC_STREAM_BUF: Pool<Vec<u8>> =
        alcyon_alloc::PoolSpec::new("quic_stream_buf").max_item(64 * 1024).max_count(64);
);

#[inline]
fn take_stream_buf() -> Vec<u8> {
    QUIC_STREAM_BUF
        .take_raw(|| Some(Vec::with_capacity(4096)))
        .unwrap_or_default()
}

#[inline]
fn give_stream_buf(mut buf: Vec<u8>) {
    if buf.capacity() > 0 {
        buf.clear();
        QUIC_STREAM_BUF.give(buf);
    }
}

#[inline]
fn ensure_stream_buf(buf: &mut Vec<u8>) {
    if buf.capacity() == 0 {
        *buf = take_stream_buf();
    }
}

/// Transport error codes for stream / flow-control violations (RFC 9000 §20.1).
pub const ERR_FLOW_CONTROL: u64 = 0x03;
pub const ERR_STREAM_LIMIT: u64 = 0x04;
pub const ERR_STREAM_STATE: u64 = 0x05;
pub const ERR_FINAL_SIZE: u64 = 0x06;

#[inline]
pub const fn is_client_bidi(id: u64) -> bool {
    (id & 3) == 0
}

#[inline]
pub const fn is_client_initiated(id: u64) -> bool {
    (id & 1) == 0
}

#[inline]
pub const fn is_uni(id: u64) -> bool {
    (id & 2) != 0
}

#[inline]
fn compact_buf(buf: &mut Vec<u8>, head: &mut usize) {
    if *head == buf.len() {
        buf.clear();
        *head = 0;
    } else if *head >= buf.len() / 2 {
        let rem = buf.len() - *head;
        buf.copy_within(*head.., 0);
        buf.truncate(rem);
        *head = 0;
    }
}

/// Per-stream receive and transmit state.
pub struct StreamState {
    pub id: u64,
    // --- Receive side ---
    rx_buf: Vec<u8>,
    rx_head: usize,
    rx_read_off: u64,
    rx_contig_end: u64,
    rx_highest_off: u64,
    rx_ooo: Vec<(u64, Vec<u8>)>,
    rx_fin_off: Option<u64>,
    rx_fin_delivered: bool,
    rx_reset: Option<u64>,
    rx_max_data: u64,
    rx_window: u64,
    rx_notified: bool,
    // --- Transmit side ---
    tx_buf: Vec<u8>,
    /// Stream offset of `tx_buf[0]`.
    tx_base_off: u64,
    /// Highest contiguous acknowledged stream offset (`>= tx_base_off`).
    tx_acked_off: u64,
    /// Highest stream offset transmitted so far (`>= tx_acked_off`).
    tx_sent_off: u64,
    /// Out-of-order acknowledged half-open ranges `[start, end)` above `tx_acked_off`.
    tx_acked_ooo: Vec<(u64, u64)>,
    /// Lost `(offset, len, fin)` slices queued for retransmission.
    tx_retransmit: Vec<(u64, u32, bool)>,
    tx_fin: bool,
    tx_fin_sent: bool,
    tx_fin_acked: bool,
    tx_max_data: u64,
    tx_reset: bool,
    tx_queued: bool,
    tx_blocked: bool,
}

impl Drop for StreamState {
    fn drop(&mut self) {
        give_stream_buf(std::mem::take(&mut self.rx_buf));
        give_stream_buf(std::mem::take(&mut self.tx_buf));
        for (_, seg) in self.rx_ooo.drain(..) {
            give_stream_buf(seg);
        }
    }
}

impl StreamState {
    fn new(id: u64, rx_window: u64, tx_max_data: u64) -> Self {
        let rx_done = !is_client_initiated(id) && is_uni(id);
        let tx_done = is_client_initiated(id) && is_uni(id);
        Self {
            id,
            rx_buf: Vec::new(),
            rx_head: 0,
            rx_read_off: 0,
            rx_contig_end: 0,
            rx_highest_off: 0,
            rx_ooo: Vec::new(),
            rx_fin_off: None,
            rx_fin_delivered: rx_done,
            rx_reset: None,
            rx_max_data: rx_window,
            rx_window,
            rx_notified: false,
            tx_buf: Vec::new(),
            tx_base_off: 0,
            tx_acked_off: 0,
            tx_sent_off: 0,
            tx_acked_ooo: Vec::new(),
            tx_retransmit: Vec::new(),
            tx_fin: tx_done,
            tx_fin_sent: tx_done,
            tx_fin_acked: tx_done,
            tx_max_data,
            tx_reset: false,
            tx_queued: false,
            tx_blocked: false,
        }
    }

    #[inline]
    fn rx_pending(&self) -> &[u8] {
        &self.rx_buf[self.rx_head..]
    }

    #[inline]
    fn tx_unsent_len(&self) -> usize {
        let sent_idx = usize::try_from(self.tx_sent_off.saturating_sub(self.tx_base_off)).unwrap_or(self.tx_buf.len());
        self.tx_buf.len().saturating_sub(sent_idx)
    }

    #[inline]
    fn tx_compact(&mut self) {
        let acked_idx = usize::try_from(self.tx_acked_off.saturating_sub(self.tx_base_off))
            .unwrap_or(self.tx_buf.len())
            .min(self.tx_buf.len());
        if acked_idx == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_base_off = self.tx_acked_off;
        } else if acked_idx >= self.tx_buf.len() / 2 {
            let rem = self.tx_buf.len() - acked_idx;
            self.tx_buf.copy_within(acked_idx.., 0);
            self.tx_buf.truncate(rem);
            self.tx_base_off = self.tx_acked_off;
        }
    }

    fn mark_tx_acked(&mut self, offset: u64, len: u64) -> u64 {
        let end = offset.saturating_add(len);
        if end <= self.tx_acked_off {
            return 0;
        }
        let prev_acked = self.tx_acked_off;
        if offset <= self.tx_acked_off {
            // In-order ACK fast path: zero allocation!
            self.tx_acked_off = end;
            if !self.tx_acked_ooo.is_empty() {
                let mut i = 0;
                while i < self.tx_acked_ooo.len() {
                    let (s, e) = self.tx_acked_ooo[i];
                    if s <= self.tx_acked_off {
                        self.tx_acked_off = self.tx_acked_off.max(e);
                        i += 1;
                    } else {
                        break;
                    }
                }
                if i > 0 {
                    self.tx_acked_ooo.drain(..i);
                }
            }
            self.tx_compact();
            self.tx_acked_off.saturating_sub(prev_acked)
        } else {
            // Out-of-order ACK: insert and merge into `tx_acked_ooo`.
            self.tx_acked_ooo.push((offset, end));
            self.tx_acked_ooo.sort_unstable_by_key(|r| r.0);
            let mut w = 0usize;
            for i in 0..self.tx_acked_ooo.len() {
                let (s, e) = self.tx_acked_ooo[i];
                if w > 0 && s <= self.tx_acked_ooo[w - 1].1 {
                    self.tx_acked_ooo[w - 1].1 = self.tx_acked_ooo[w - 1].1.max(e);
                } else {
                    self.tx_acked_ooo[w] = (s, e);
                    w += 1;
                }
            }
            self.tx_acked_ooo.truncate(w);
            0
        }
    }

    #[inline]
    fn tx_unacked_len(&self) -> u64 {
        let acked_idx = usize::try_from(self.tx_acked_off.saturating_sub(self.tx_base_off))
            .unwrap_or(self.tx_buf.len())
            .min(self.tx_buf.len());
        (self.tx_buf.len() - acked_idx) as u64
    }

    fn queue_retransmit(&mut self, offset: u64, len: u32, fin: bool) {
        if self.tx_reset {
            return;
        }
        let end = offset.saturating_add(u64::from(len));
        let start = offset.max(self.tx_acked_off);
        let eff_len = u32::try_from(end.saturating_sub(start)).unwrap_or(0);
        let eff_fin = fin && !self.tx_fin_acked;
        if eff_len > 0 || eff_fin {
            self.tx_retransmit.push((start, eff_len, eff_fin));
        }
    }

    /// The next range to send again, without what was acknowledged since it was queued: those
    /// bytes may have left the buffer (T687).
    fn next_retransmit(&mut self) -> Option<(u64, u32, bool)> {
        while let Some((offset, len, fin)) = self.tx_retransmit.pop() {
            let end = offset.saturating_add(u64::from(len));
            let start = offset.max(self.tx_acked_off);
            let len = u32::try_from(end.saturating_sub(start)).unwrap_or(0);
            let fin = fin && !self.tx_fin_acked;
            if len > 0 || fin {
                return Some((start, len, fin));
            }
        }
        None
    }

    #[inline]
    fn rx_complete(&self) -> bool {
        // A reset the owner has not read yet keeps the stream: reaped as the response's FIN
        // was acknowledged, it was never heard of (T682).
        self.rx_fin_delivered || (self.rx_reset.is_some() && !self.rx_notified)
    }

    #[inline]
    fn tx_complete(&self) -> bool {
        // An acknowledged FIN says nothing of the bytes before it: they may be lost (T687).
        (self.tx_fin_acked && self.tx_unacked_len() == 0) || self.tx_reset
    }

    #[inline]
    fn is_reapable(&self) -> bool {
        self.rx_complete() && self.tx_complete()
    }

    #[inline]
    fn has_tx_work(&self) -> bool {
        !self.tx_reset
            && (!self.tx_retransmit.is_empty()
                || self.tx_unsent_len() > 0
                || (self.tx_fin && !self.tx_fin_sent))
    }

    /// Pushes an incoming `STREAM` frame into this stream.
    /// Returns `(new_connection_bytes, became_readable)` or a QUIC transport error code.
    fn on_stream_frame(&mut self, offset: u64, data: &[u8], fin: bool) -> std::result::Result<(u64, bool), u64> {
        if self.rx_reset.is_some() {
            return Ok((0, false));
        }
        let end = offset.checked_add(data.len() as u64).ok_or(ERR_FINAL_SIZE)?;
        if let Some(known_fin) = self.rx_fin_off {
            if (fin && end != known_fin) || end > known_fin {
                return Err(ERR_FINAL_SIZE);
            }
        } else if fin {
            if end < self.rx_highest_off {
                return Err(ERR_FINAL_SIZE);
            }
            self.rx_fin_off = Some(end);
        }

        let new_conn_bytes = end.saturating_sub(self.rx_highest_off);
        if end > self.rx_highest_off {
            self.rx_highest_off = end;
        }

        if end <= self.rx_contig_end {
            // Duplicate / already buffered data; check if FIN just arrived at contiguous end.
            let fin_ready = self.rx_fin_off == Some(self.rx_contig_end) && !self.rx_fin_delivered;
            let notify = fin_ready && !self.rx_notified;
            if notify {
                self.rx_notified = true;
            }
            return Ok((new_conn_bytes, notify));
        }

        if offset <= self.rx_contig_end {
            // Fast path: in-order contiguous append.
            let skip = usize::try_from(self.rx_contig_end - offset).unwrap_or(data.len());
            let slice = &data[skip..];
            compact_buf(&mut self.rx_buf, &mut self.rx_head);
            if !slice.is_empty() {
                ensure_stream_buf(&mut self.rx_buf);
                self.rx_buf.extend_from_slice(slice);
            }
            self.rx_contig_end += slice.len() as u64;
            if !self.rx_ooo.is_empty() {
                self.drain_ooo();
            }
        } else {
            // Out-of-order segment.
            self.push_ooo(offset, data);
        }

        let has_ready = !self.rx_pending().is_empty()
            || (self.rx_fin_off == Some(self.rx_contig_end) && !self.rx_fin_delivered);
        let notify = has_ready && !self.rx_notified;
        if notify {
            self.rx_notified = true;
        }
        Ok((new_conn_bytes, notify))
    }

    /// The segment data at `offset` belongs to: the last one that starts at or before it, when it
    /// reaches `offset` and has room for `len` more bytes.
    fn ooo_segment_before(&self, offset: u64, len: usize) -> Option<usize> {
        let i = self.rx_ooo.partition_point(|(o, _)| *o <= offset).checked_sub(1)?;
        let (o, seg) = &self.rx_ooo[i];
        (o.saturating_add(seg.len() as u64) >= offset && seg.len() + len <= MAX_OOO_SEGMENT_LEN).then_some(i)
    }

    /// Whether data at `offset` would be one segment more than a stream keeps. `HAProxy` drops
    /// such a frame without acknowledging its packet (`NCB_RET_GAP_SIZE` in `qcc_recv`).
    fn has_no_room_for(&self, offset: u64, len: usize) -> bool {
        self.rx_ooo.len() >= MAX_OOO_SEGMENTS
            && self.rx_reset.is_none()
            && len > 0
            && offset > self.rx_contig_end
            && self.ooo_segment_before(offset, len).is_none()
    }

    /// Keeps data that arrived ahead of a gap. Data right behind a segment extends it, so that one
    /// lost packet costs one segment, however many packets follow it.
    fn push_ooo(&mut self, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(i) = self.ooo_segment_before(offset, data.len()) {
            let (o, seg) = &mut self.rx_ooo[i];
            let known = usize::try_from(*o + seg.len() as u64 - offset).unwrap_or(data.len());
            if let Some(new) = data.get(known..) {
                seg.extend_from_slice(new);
            }
            return;
        }
        let pos = self.rx_ooo.partition_point(|(o, _)| *o < offset);
        let mut seg = take_stream_buf();
        seg.extend_from_slice(data);
        self.rx_ooo.insert(pos, (offset, seg));
    }

    fn drain_ooo(&mut self) {
        while let Some((off, seg)) = self.rx_ooo.first() {
            if *off > self.rx_contig_end {
                break;
            }
            let seg_end = off.saturating_add(seg.len() as u64);
            if seg_end > self.rx_contig_end {
                let skip = usize::try_from(self.rx_contig_end - *off).unwrap_or(seg.len());
                ensure_stream_buf(&mut self.rx_buf);
                self.rx_buf.extend_from_slice(&seg[skip..]);
                self.rx_contig_end = seg_end;
            }
            let (_, seg) = self.rx_ooo.remove(0);
            give_stream_buf(seg);
        }
    }
}

/// Number of 64-bit words in [`ClosedSeqSet`] (1024 concurrent stream window).
const CLOSED_SEQ_WORDS: usize = 16;
const CLOSED_SEQ_BITS: u64 = (CLOSED_SEQ_WORDS * 64) as u64;

/// Allocation-free sliding bitset tracking closed/reaped peer-initiated stream sequences.
///
/// All sequences `< base` are closed; bit `i` in `bits` is 1 iff sequence `base + i`
/// has been closed. This lets out-of-order lower-numbered peer streams (implicitly
/// opened per RFC 9000 §2.1) open lazily while preventing closed streams from ever
/// being resurrected by late frames.
///
/// Bound: when a closed sequence exceeds `base + 1023` (for example while one long-lived
/// stream pins `base`), `base` slides forward so the new sequence fits. Still-open streams
/// below the new `base` remain in the stream table and continue delivering data normally
/// (their eventual `mark_closed` becomes a no-op); any *never-opened* sequence more than
/// 1024 behind the newest closed sequence is treated as closed.
#[derive(Default)]
struct ClosedSeqSet {
    base: u64,
    bits: [u64; CLOSED_SEQ_WORDS],
}

impl ClosedSeqSet {
    #[inline]
    fn is_closed(&self, seq: u64) -> bool {
        let Some(off) = seq.checked_sub(self.base) else {
            return true;
        };
        let word = (off / 64) as usize;
        word < CLOSED_SEQ_WORDS && (self.bits[word] & (1u64 << (off % 64))) != 0
    }

    fn shift_right(&mut self, shift: u64) {
        self.base = self.base.saturating_add(shift);
        let word_shift = (shift / 64) as usize;
        if word_shift >= CLOSED_SEQ_WORDS {
            self.bits = [0; CLOSED_SEQ_WORDS];
            return;
        }
        let bit_shift = (shift % 64) as u32;
        if word_shift > 0 {
            let keep = CLOSED_SEQ_WORDS - word_shift;
            for i in 0..keep {
                self.bits[i] = self.bits[i + word_shift];
            }
            for i in keep..CLOSED_SEQ_WORDS {
                self.bits[i] = 0;
            }
        }
        if bit_shift > 0 {
            let inv = 64 - bit_shift;
            for i in 0..CLOSED_SEQ_WORDS - 1 {
                self.bits[i] = (self.bits[i] >> bit_shift) | (self.bits[i + 1] << inv);
            }
            self.bits[CLOSED_SEQ_WORDS - 1] >>= bit_shift;
        }
    }

    fn mark_closed(&mut self, seq: u64) {
        let Some(mut off) = seq.checked_sub(self.base) else {
            return;
        };
        if off >= CLOSED_SEQ_BITS {
            self.shift_right(off - (CLOSED_SEQ_BITS - 1));
            off = CLOSED_SEQ_BITS - 1;
        }
        let word = (off / 64) as usize;
        self.bits[word] |= 1u64 << (off % 64);
        while self.bits[0] == u64::MAX {
            self.shift_right(64);
        }
        let tz = u64::from((!self.bits[0]).trailing_zeros());
        if tz > 0 {
            self.shift_right(tz);
        }
    }
}

/// Result of encoding 1-RTT stream & flow-control frames into a packet payload.
#[derive(Debug, Default)]
pub struct EncodedStreamMeta {
    pub bytes_written: usize,
    pub ctrl_flags: u16,
    pub max_stream_data_id: Option<u64>,
    pub reset_stream: Option<(u64, u64, u64)>,
    pub stop_sending: Option<(u64, u64)>,
    pub stream_frames: [SentStreamFrame; MAX_STREAM_FRAMES_PER_PKT],
    pub stream_frame_count: u8,
}

/// Actions produced by incoming stream / flow-control frames.
#[derive(Default)]
pub struct RxStreamOutcome {
    pub opened: Option<(StreamId, StreamDirection)>,
    pub readable: Option<StreamId>,
    pub stopped: Option<(StreamId, u64)>,
    pub writable: Vec<StreamId>,
    /// The frame was dropped, its packet must not be acknowledged.
    pub dropped: bool,
}

/// Per-connection 1-RTT stream table and flow-control coordinator.
pub struct StreamTable {
    /// Dense ring for client-initiated bidirectional streams (`id & 3 == 0`).
    client_bidi: Vec<Option<StreamState>>,
    /// Sparse table for server-initiated, unidirectional, or ring-overflow streams.
    sparse: Vec<StreamState>,
    /// Round-robin queue of stream IDs with pending TX bytes or FIN.
    tx_queue: VecDeque<u64>,
    /// Next server-initiated stream IDs.
    next_server_bidi: u64,
    next_server_uni: u64,
    /// Highest client-initiated stream sequence seen (+1), for `MAX_STREAMS` validation.
    highest_client_bidi_count: u64,
    highest_client_uni_count: u64,
    /// Allocation-free sliding bitsets of closed/reaped client-initiated stream sequences.
    closed_client_bidi: ClosedSeqSet,
    closed_client_uni: ClosedSeqSet,
    /// Local (server-advertised) limits.
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    local_bidi_window_count: u64,
    local_uni_window_count: u64,
    completed_client_bidi: u64,
    completed_client_uni: u64,
    local_stream_rx_window_bidi: u64,
    local_stream_rx_window_uni: u64,
    /// Peer (client-advertised) initial limits.
    peer_max_stream_data_bidi_local: u64,
    peer_max_stream_data_bidi_remote: u64,
    peer_max_stream_data_uni: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    /// Connection-level flow control.
    rx_max_data: u64,
    rx_window: u64,
    rx_data_highest: u64,
    rx_data_consumed: u64,
    tx_max_data: u64,
    tx_data_sent: u64,
    tx_send_window: u64,
    tx_buffered: u64,
    /// Pending control frames to emit on the next 1-RTT packet.
    max_data_to_send: Option<u64>,
    max_streams_bidi_to_send: Option<u64>,
    max_streams_uni_to_send: Option<u64>,
    pending_max_stream_data: Vec<u64>,
    pending_resets: Vec<(u64, u64, u64)>,
    pending_stop_sending: Vec<(u64, u64)>,
}

impl StreamTable {
    /// Creates a new stream table initialized with the server's advertised transport parameters.
    #[must_use]
    pub fn new(local_tp: &TransportParams) -> Self {
        let mut client_bidi = Vec::with_capacity(CLIENT_BIDI_RING_CAP);
        client_bidi.resize_with(CLIENT_BIDI_RING_CAP, || None);
        Self {
            client_bidi,
            sparse: Vec::new(),
            tx_queue: VecDeque::new(),
            next_server_bidi: 1,
            next_server_uni: 3,
            highest_client_bidi_count: 0,
            highest_client_uni_count: 0,
            closed_client_bidi: ClosedSeqSet::default(),
            closed_client_uni: ClosedSeqSet::default(),
            local_max_streams_bidi: local_tp.initial_max_streams_bidi,
            local_max_streams_uni: local_tp.initial_max_streams_uni,
            local_bidi_window_count: local_tp.initial_max_streams_bidi,
            local_uni_window_count: local_tp.initial_max_streams_uni,
            completed_client_bidi: 0,
            completed_client_uni: 0,
            local_stream_rx_window_bidi: local_tp.initial_max_stream_data_bidi_remote,
            local_stream_rx_window_uni: local_tp.initial_max_stream_data_uni,
            peer_max_stream_data_bidi_local: 0,
            peer_max_stream_data_bidi_remote: 0,
            peer_max_stream_data_uni: 0,
            peer_max_streams_bidi: 0,
            peer_max_streams_uni: 0,
            rx_max_data: local_tp.initial_max_data,
            rx_window: local_tp.initial_max_data,
            rx_data_highest: 0,
            rx_data_consumed: 0,
            tx_max_data: 0,
            tx_data_sent: 0,
            tx_send_window: u64::MAX,
            tx_buffered: 0,
            max_data_to_send: None,
            max_streams_bidi_to_send: None,
            max_streams_uni_to_send: None,
            pending_max_stream_data: Vec::new(),
            pending_resets: Vec::new(),
            pending_stop_sending: Vec::new(),
        }
    }

    /// Configures the connection-wide TX buffering cap (`QuicConfig::send_window`).
    pub fn set_send_window(&mut self, send_window: u64) {
        self.tx_send_window = send_window;
    }

    /// Applies the peer (client) transport parameters once validated during handshake.
    pub fn apply_peer_params(&mut self, peer: &TransportParams) {
        self.tx_max_data = peer.initial_max_data;
        self.peer_max_stream_data_bidi_local = peer.initial_max_stream_data_bidi_local;
        self.peer_max_stream_data_bidi_remote = peer.initial_max_stream_data_bidi_remote;
        self.peer_max_stream_data_uni = peer.initial_max_stream_data_uni;
        self.peer_max_streams_bidi = peer.initial_max_streams_bidi;
        self.peer_max_streams_uni = peer.initial_max_streams_uni;
    }

    #[inline]
    fn get_mut(&mut self, id: u64) -> Option<&mut StreamState> {
        if is_client_bidi(id) {
            let slot = ((id >> 2) as usize) & CLIENT_BIDI_RING_MASK;
            if self.client_bidi[slot].as_ref().is_some_and(|s| s.id == id) {
                return self.client_bidi[slot].as_mut();
            }
        }
        self.sparse.iter_mut().find(|s| s.id == id)
    }

    #[inline]
    fn contains(&self, id: u64) -> bool {
        if is_client_bidi(id) {
            let slot = ((id >> 2) as usize) & CLIENT_BIDI_RING_MASK;
            if self.client_bidi[slot].as_ref().is_some_and(|s| s.id == id) {
                return true;
            }
        }
        self.sparse.iter().any(|s| s.id == id)
    }

    fn insert_stream(&mut self, st: StreamState) {
        let id = st.id;
        if is_client_bidi(id) {
            let slot = ((id >> 2) as usize) & CLIENT_BIDI_RING_MASK;
            if self.client_bidi[slot].is_none() {
                self.client_bidi[slot] = Some(st);
                return;
            }
        }
        self.sparse.push(st);
    }

    fn remove_if_reapable(&mut self, id: u64) {
        let mut reaped = false;
        if is_client_bidi(id) {
            let slot = ((id >> 2) as usize) & CLIENT_BIDI_RING_MASK;
            if self.client_bidi[slot].as_ref().is_some_and(|s| s.id == id && s.is_reapable()) {
                self.client_bidi[slot] = None;
                reaped = true;
            }
        }
        if !reaped {
            if let Some(pos) = self.sparse.iter().position(|s| s.id == id && s.is_reapable()) {
                self.sparse.swap_remove(pos);
                reaped = true;
            }
        }
        if reaped && is_client_initiated(id) {
            let seq = id >> 2;
            if is_uni(id) {
                self.closed_client_uni.mark_closed(seq);
                self.completed_client_uni = self.completed_client_uni.saturating_add(1);
                let target = self.completed_client_uni.saturating_add(self.local_uni_window_count);
                if target >= self.local_max_streams_uni.saturating_add(self.local_uni_window_count / 2) {
                    self.local_max_streams_uni = target;
                    self.max_streams_uni_to_send = Some(target);
                }
            } else {
                self.closed_client_bidi.mark_closed(seq);
                self.completed_client_bidi = self.completed_client_bidi.saturating_add(1);
                let target = self.completed_client_bidi.saturating_add(self.local_bidi_window_count);
                if target >= self.local_max_streams_bidi.saturating_add((self.local_bidi_window_count / 2).max(1)) {
                    self.local_max_streams_bidi = target;
                    self.max_streams_bidi_to_send = Some(target);
                }
            }
        }
    }

    fn enqueue_tx(&mut self, id: u64) {
        if let Some(st) = self.get_mut(id) {
            if !st.tx_queued {
                st.tx_queued = true;
                self.tx_queue.push_back(id);
            }
        }
    }

    fn ensure_peer_stream(&mut self, id: u64) -> std::result::Result<bool, u64> {
        if self.contains(id) {
            return Ok(false);
        }
        if !is_client_initiated(id) {
            return Err(ERR_STREAM_STATE);
        }
        let seq = id >> 2;
        let count = seq.saturating_add(1);
        let (rx_win, tx_win) = if is_uni(id) {
            if self.closed_client_uni.is_closed(seq) {
                return Ok(false);
            }
            if count > self.local_max_streams_uni {
                return Err(ERR_STREAM_LIMIT);
            }
            self.highest_client_uni_count = self.highest_client_uni_count.max(count);
            (self.local_stream_rx_window_uni, 0)
        } else {
            if self.closed_client_bidi.is_closed(seq) {
                return Ok(false);
            }
            if count > self.local_max_streams_bidi {
                return Err(ERR_STREAM_LIMIT);
            }
            self.highest_client_bidi_count = self.highest_client_bidi_count.max(count);
            (self.local_stream_rx_window_bidi, self.peer_max_stream_data_bidi_local)
        };
        let st = StreamState::new(id, rx_win, tx_win);
        self.insert_stream(st);
        Ok(true)
    }

    /// Opens a server-initiated stream (e.g. HTTP/3 control stream `3`).
    pub fn open_server_stream(&mut self, dir: StreamDirection) -> Result<StreamId> {
        let (id, tx_win) = match dir {
            StreamDirection::Bidirectional => {
                let seq = self.next_server_bidi >> 2;
                if seq >= self.peer_max_streams_bidi {
                    return Err(QuicError::StreamLimit);
                }
                let id = self.next_server_bidi;
                self.next_server_bidi += 4;
                (id, self.peer_max_stream_data_bidi_remote)
            }
            StreamDirection::Unidirectional => {
                let seq = self.next_server_uni >> 2;
                if seq >= self.peer_max_streams_uni {
                    return Err(QuicError::StreamLimit);
                }
                let id = self.next_server_uni;
                self.next_server_uni += 4;
                (id, self.peer_max_stream_data_uni)
            }
        };
        let rx_win = if matches!(dir, StreamDirection::Bidirectional) {
            self.local_stream_rx_window_bidi
        } else {
            0
        };
        self.insert_stream(StreamState::new(id, rx_win, tx_win));
        Ok(StreamId(id))
    }

    /// Processes an incoming `STREAM` frame.
    pub fn on_stream(&mut self, sf: StreamFrame<'_>) -> std::result::Result<RxStreamOutcome, u64> {
        if !is_client_initiated(sf.stream_id) && is_uni(sf.stream_id) {
            return Err(ERR_STREAM_STATE);
        }
        let is_new = self.ensure_peer_stream(sf.stream_id)?;
        let (mut new_bytes, mut notify) = (0u64, false);
        let mut dropped = false;
        if let Some(st) = self.get_mut(sf.stream_id) {
            // The window goes first: data beyond it is an error, room or not.
            if st.rx_reset.is_none() && sf.offset.saturating_add(sf.data.len() as u64) > st.rx_max_data {
                return Err(ERR_FLOW_CONTROL);
            }
            dropped = st.has_no_room_for(sf.offset, sf.data.len());
            if !dropped {
                (new_bytes, notify) = st.on_stream_frame(sf.offset, sf.data, sf.fin)?;
            }
        }
        let new_total = self.rx_data_highest.saturating_add(new_bytes);
        if new_total > self.rx_max_data {
            return Err(ERR_FLOW_CONTROL);
        }
        self.rx_data_highest = new_total;

        let mut out = RxStreamOutcome { dropped, ..RxStreamOutcome::default() };
        if is_new {
            let dir = if is_uni(sf.stream_id) {
                StreamDirection::Unidirectional
            } else {
                StreamDirection::Bidirectional
            };
            out.opened = Some((StreamId(sf.stream_id), dir));
        }
        if notify {
            out.readable = Some(StreamId(sf.stream_id));
        }
        Ok(out)
    }

    /// Processes an incoming `RESET_STREAM` frame.
    pub fn on_reset_stream(
        &mut self,
        stream_id: u64,
        error_code: u64,
        final_size: u64,
    ) -> std::result::Result<RxStreamOutcome, u64> {
        if !is_client_initiated(stream_id) && is_uni(stream_id) {
            return Err(ERR_STREAM_STATE);
        }
        let is_new = self.ensure_peer_stream(stream_id)?;
        let (mut new_bytes, mut notify) = (0u64, false);
        if let Some(st) = self.get_mut(stream_id) {
            if final_size < st.rx_highest_off {
                return Err(ERR_FINAL_SIZE);
            }
            if let Some(known) = st.rx_fin_off {
                if final_size != known {
                    return Err(ERR_FINAL_SIZE);
                }
            }
            new_bytes = final_size.saturating_sub(st.rx_highest_off);
            st.rx_highest_off = final_size;
            st.rx_reset = Some(error_code);
            st.rx_buf.clear();
            st.rx_head = 0;
            st.rx_ooo.clear();
            notify = !st.rx_notified;
            st.rx_notified = true;
        }

        let new_total = self.rx_data_highest.saturating_add(new_bytes);
        if new_total > self.rx_max_data {
            return Err(ERR_FLOW_CONTROL);
        }
        self.rx_data_highest = new_total;

        let mut out = RxStreamOutcome::default();
        if is_new {
            let dir = if is_uni(stream_id) {
                StreamDirection::Unidirectional
            } else {
                StreamDirection::Bidirectional
            };
            out.opened = Some((StreamId(stream_id), dir));
        }
        if notify {
            out.readable = Some(StreamId(stream_id));
        }
        Ok(out)
    }

    /// Processes an incoming `STOP_SENDING` frame.
    pub fn on_stop_sending(
        &mut self,
        stream_id: u64,
        error_code: u64,
    ) -> std::result::Result<RxStreamOutcome, u64> {
        if is_client_initiated(stream_id) && is_uni(stream_id) {
            return Err(ERR_STREAM_STATE);
        }
        let mut out = RxStreamOutcome::default();
        if is_client_initiated(stream_id) {
            let is_new = self.ensure_peer_stream(stream_id)?;
            if is_new {
                out.opened = Some((StreamId(stream_id), StreamDirection::Bidirectional));
            }
        }
        let mut dropped = 0u64;
        if let Some(st) = self.get_mut(stream_id) {
            if !st.tx_reset && !st.tx_fin_sent {
                let final_size = st.tx_sent_off;
                dropped = st.tx_unacked_len();
                st.tx_reset = true;
                st.tx_buf.clear();
                st.tx_base_off = st.tx_sent_off;
                st.tx_acked_off = st.tx_sent_off;
                st.tx_retransmit.clear();
                self.pending_resets.push((stream_id, error_code, final_size));
            }
            out.stopped = Some((StreamId(stream_id), error_code));
        }
        self.tx_buffered = self.tx_buffered.saturating_sub(dropped);
        self.remove_if_reapable(stream_id);
        Ok(out)
    }

    /// Processes an incoming `MAX_DATA` frame.
    pub fn on_max_data(&mut self, max_data: u64) -> Vec<StreamId> {
        if max_data <= self.tx_max_data {
            return Vec::new();
        }
        self.tx_max_data = max_data;
        let mut wake = Vec::new();
        let mut requeue = Vec::new();
        for st in self.client_bidi.iter_mut().flatten().chain(self.sparse.iter_mut()) {
            if st.tx_blocked && !st.tx_reset {
                st.tx_blocked = false;
                wake.push(StreamId(st.id));
                if st.has_tx_work() && !st.tx_queued {
                    st.tx_queued = true;
                    requeue.push(st.id);
                }
            }
        }
        for id in requeue {
            self.tx_queue.push_back(id);
        }
        wake
    }

    /// Processes an incoming `MAX_STREAM_DATA` frame.
    pub fn on_max_stream_data(&mut self, stream_id: u64, max_data: u64) -> Option<StreamId> {
        let mut wake = None;
        let mut requeue = false;
        if let Some(st) = self.get_mut(stream_id) {
            if max_data > st.tx_max_data {
                st.tx_max_data = max_data;
                if st.tx_blocked && !st.tx_reset {
                    st.tx_blocked = false;
                    wake = Some(StreamId(stream_id));
                }
                if st.has_tx_work() && !st.tx_queued {
                    st.tx_queued = true;
                    requeue = true;
                }
            }
        }
        if requeue {
            self.tx_queue.push_back(stream_id);
        }
        wake
    }

    /// Processes an incoming `MAX_STREAMS` frame.
    pub fn on_max_streams(&mut self, bidi: bool, max_streams: u64) {
        if bidi {
            self.peer_max_streams_bidi = self.peer_max_streams_bidi.max(max_streams);
        } else {
            self.peer_max_streams_uni = self.peer_max_streams_uni.max(max_streams);
        }
    }

    /// Zero-copy direct RX delivery: borrows contiguous stream bytes and invokes `deliver(slice, fin)`.
    /// Returns `(bytes_delivered, fin_delivered)` or `Err(QuicError::StreamReset(code))`.
    pub fn drain_stream_direct(
        &mut self,
        stream_id: StreamId,
        max_bytes: usize,
        mut deliver: impl FnMut(&[u8], bool),
    ) -> Result<(usize, bool)> {
        let id = stream_id.0;
        let (delivered, fin, need_stream_fc) = {
            let Some(st) = self.get_mut(id) else {
                return Err(QuicError::StreamClosed);
            };
            if let Some(code) = st.rx_reset {
                st.rx_notified = false;
                self.remove_if_reapable(id);
                return Err(QuicError::StreamReset(code));
            }
            let avail = st.rx_buf.len() - st.rx_head;
            let take = avail.min(max_bytes);
            let reaches_end = take == avail;
            let fin = reaches_end
                && st.rx_fin_off == Some(st.rx_contig_end)
                && !st.rx_fin_delivered;
            if take > 0 || fin {
                let slice = &st.rx_buf[st.rx_head..st.rx_head + take];
                deliver(slice, fin);
                st.rx_head += take;
                st.rx_read_off += take as u64;
                compact_buf(&mut st.rx_buf, &mut st.rx_head);
                if fin {
                    st.rx_fin_delivered = true;
                }
            }
            if st.rx_head == st.rx_buf.len() && (st.rx_fin_delivered || st.rx_fin_off != Some(st.rx_contig_end)) {
                st.rx_notified = false;
            }
            let mut need_stream_fc = false;
            if !st.rx_fin_delivered && st.rx_fin_off.is_none() && st.rx_window > 0 {
                let target = st.rx_read_off.saturating_add(st.rx_window);
                if target >= st.rx_max_data.saturating_add(st.rx_window / 2) {
                    st.rx_max_data = target;
                    need_stream_fc = true;
                }
            }
            (take, fin, need_stream_fc)
        };

        if need_stream_fc && !self.pending_max_stream_data.contains(&id) {
            self.pending_max_stream_data.push(id);
        }
        if delivered > 0 {
            self.rx_data_consumed = self.rx_data_consumed.saturating_add(delivered as u64);
            if self.rx_window > 0 {
                let target = self.rx_data_consumed.saturating_add(self.rx_window);
                if target >= self.rx_max_data.saturating_add(self.rx_window / 2) {
                    self.rx_max_data = target;
                    self.max_data_to_send = Some(target);
                }
            }
        }
        if fin {
            self.remove_if_reapable(id);
        }
        Ok((delivered, fin))
    }

    /// Writes `data` (and optionally `fin`) to `stream_id`.
    pub fn write_stream(&mut self, stream_id: StreamId, data: &[u8], fin: bool) -> Result<usize> {
        let id = stream_id.0;
        let conn_avail = self.tx_max_data.saturating_sub(self.tx_data_sent);
        let send_win_avail = self.tx_send_window.saturating_sub(self.tx_buffered);
        let (written, should_enqueue) = {
            let Some(st) = self.get_mut(id) else {
                return Err(QuicError::StreamClosed);
            };
            if st.tx_reset || st.tx_fin {
                return Err(QuicError::StreamClosed);
            }
            let queued_len = st.tx_unsent_len() as u64;
            let stream_avail = st.tx_max_data.saturating_sub(st.tx_sent_off.saturating_add(queued_len));
            // Bound buffered bytes per stream to the stream's flow-control window (plus at least 16 KiB
            // headroom only if peer already granted it) and the connection's `send_window` so
            // backpressure propagates cleanly to H3MuxContext.
            let max_accept = usize::try_from(stream_avail.min(conn_avail.max(16384)).min(send_win_avail))
                .unwrap_or(usize::MAX);
            let take = data.len().min(max_accept);
            if take > 0 {
                st.tx_compact();
                ensure_stream_buf(&mut st.tx_buf);
                st.tx_buf.extend_from_slice(&data[..take]);
            }
            if take < data.len() {
                st.tx_blocked = true;
            }
            if fin && take == data.len() {
                st.tx_fin = true;
            }
            let enq = st.has_tx_work() && !st.tx_queued;
            (take, enq)
        };
        self.tx_buffered = self.tx_buffered.saturating_add(written as u64);
        if should_enqueue {
            self.enqueue_tx(id);
        }
        Ok(written)
    }

    /// Marks the send side of `stream_id` finished (FIN).
    pub fn finish_stream(&mut self, stream_id: StreamId) -> Result<()> {
        let id = stream_id.0;
        let should_enqueue = {
            let Some(st) = self.get_mut(id) else {
                return Err(QuicError::StreamClosed);
            };
            if st.tx_reset {
                return Err(QuicError::StreamClosed);
            }
            st.tx_fin = true;
            st.has_tx_work() && !st.tx_queued
        };
        if should_enqueue {
            self.enqueue_tx(id);
        }
        Ok(())
    }

    /// Resets the send side of `stream_id` with `error_code` (`RESET_STREAM`).
    pub fn reset_stream(&mut self, stream_id: StreamId, error_code: u64) -> Result<()> {
        let id = stream_id.0;
        let (final_size, dropped) = {
            let Some(st) = self.get_mut(id) else {
                return Err(QuicError::StreamClosed);
            };
            if st.tx_reset {
                return Ok(());
            }
            let dropped = st.tx_unacked_len();
            st.tx_reset = true;
            st.tx_buf.clear();
            st.tx_base_off = st.tx_sent_off;
            st.tx_acked_off = st.tx_sent_off;
            st.tx_retransmit.clear();
            (st.tx_sent_off, dropped)
        };
        self.tx_buffered = self.tx_buffered.saturating_sub(dropped);
        self.pending_resets.push((id, error_code, final_size));
        self.remove_if_reapable(id);
        Ok(())
    }

    /// Sends a `STOP_SENDING` frame for `stream_id`.
    pub fn stop_sending(&mut self, stream_id: StreamId, error_code: u64) {
        self.pending_stop_sending.push((stream_id.0, error_code));
    }

    /// Whether any stream control or STREAM data frame is ready to transmit.
    #[must_use]
    pub fn has_pending_tx(&self) -> bool {
        if self.max_data_to_send.is_some()
            || self.max_streams_bidi_to_send.is_some()
            || self.max_streams_uni_to_send.is_some()
            || !self.pending_max_stream_data.is_empty()
            || !self.pending_resets.is_empty()
            || !self.pending_stop_sending.is_empty()
        {
            return true;
        }
        // Check if at least one queued stream can actually send data or FIN under current flow control.
        let conn_room = self.tx_max_data.saturating_sub(self.tx_data_sent);
        for &id in &self.tx_queue {
            let st = if is_client_bidi(id) {
                let slot = ((id >> 2) as usize) & CLIENT_BIDI_RING_MASK;
                self.client_bidi[slot]
                    .as_ref()
                    .filter(|s| s.id == id)
                    .or_else(|| self.sparse.iter().find(|s| s.id == id))
            } else {
                self.sparse.iter().find(|s| s.id == id)
            };
            if let Some(s) = st {
                if s.tx_reset {
                    continue;
                }
                if !s.tx_retransmit.is_empty() {
                    return true;
                }
                if s.tx_unsent_len() == 0 && s.tx_fin && !s.tx_fin_sent {
                    return true;
                }
                if s.tx_unsent_len() > 0
                    && conn_room > 0
                    && s.tx_max_data > s.tx_sent_off
                {
                    return true;
                }
            }
        }
        false
    }

    /// Encodes pending flow-control, reset, stop-sending, and `STREAM` frames (retransmits first)
    /// directly into `out`, returning exact metadata for RFC 9002 loss/ACK tracking with zero
    /// heap allocation.
    pub fn encode_frames_tracked(&mut self, out: &mut [u8]) -> EncodedStreamMeta {
        let mut meta = EncodedStreamMeta::default();
        let mut pos = 0usize;

        if let Some(limit) = self.max_data_to_send {
            if let Ok(n) = encode_frame(&Frame::MaxData(limit), &mut out[pos..]) {
                pos += n;
                self.max_data_to_send = None;
                meta.ctrl_flags |= CTRL_MAX_DATA;
            }
        }
        if let Some(limit) = self.max_streams_bidi_to_send {
            if let Ok(n) = encode_frame(&Frame::MaxStreams { bidi: true, max_streams: limit }, &mut out[pos..]) {
                pos += n;
                self.max_streams_bidi_to_send = None;
                meta.ctrl_flags |= CTRL_MAX_STREAMS_BIDI;
            }
        }
        if let Some(limit) = self.max_streams_uni_to_send {
            if let Ok(n) = encode_frame(&Frame::MaxStreams { bidi: false, max_streams: limit }, &mut out[pos..]) {
                pos += n;
                self.max_streams_uni_to_send = None;
                meta.ctrl_flags |= CTRL_MAX_STREAMS_UNI;
            }
        }

        while meta.max_stream_data_id.is_none() {
            let Some(id) = self.pending_max_stream_data.last().copied() else {
                break;
            };
            let limit = self.get_mut(id).map(|s| s.rx_max_data);
            if let Some(max_data) = limit {
                if let Ok(n) = encode_frame(&Frame::MaxStreamData { stream_id: id, max_data }, &mut out[pos..]) {
                    pos += n;
                    self.pending_max_stream_data.pop();
                    meta.max_stream_data_id = Some(id);
                } else {
                    break;
                }
            } else {
                self.pending_max_stream_data.pop();
            }
        }

        if let Some(&(stream_id, error_code, final_size)) = self.pending_resets.last() {
            if let Ok(n) = encode_frame(
                &Frame::ResetStream { stream_id, error_code, final_size },
                &mut out[pos..],
            ) {
                pos += n;
                self.pending_resets.pop();
                meta.reset_stream = Some((stream_id, error_code, final_size));
            }
        }

        if let Some(&(stream_id, error_code)) = self.pending_stop_sending.last() {
            if let Ok(n) = encode_frame(&Frame::StopSending { stream_id, error_code }, &mut out[pos..]) {
                pos += n;
                self.pending_stop_sending.pop();
                meta.stop_sending = Some((stream_id, error_code));
            }
        }

        // Round-robin STREAM framing directly into `out[pos..]` (retransmits first, then new data).
        let mut remaining_rounds = self.tx_queue.len();
        while remaining_rounds > 0
            && usize::from(meta.stream_frame_count) < MAX_STREAM_FRAMES_PER_PKT
            && out.len().saturating_sub(pos) >= 12
        {
            remaining_rounds -= 1;
            if let Some(id) = self.tx_queue.pop_front() {
                let rem = out.len().saturating_sub(pos);
                let conn_room = self.tx_max_data.saturating_sub(self.tx_data_sent);
                let mut keep_in_queue = false;
                let mut bytes_sent = 0usize;
                let mut recorded: Option<SentStreamFrame> = None;

                if let Some(st) = self.get_mut(id) {
                    st.tx_queued = false;
                    if !st.tx_reset {
                        if let Some((r_off, r_len, r_fin)) = st.next_retransmit() {
                            // Retransmit lost slice from `tx_buf`.
                            let hdr_base = 1
                                + varint::encoded_len(id).unwrap_or(8)
                                + if r_off > 0 { varint::encoded_len(r_off).unwrap_or(8) } else { 0 };
                            let payload_cap = rem.saturating_sub(hdr_base + 2);
                            let avail_start = usize::try_from(r_off.saturating_sub(st.tx_base_off))
                                .unwrap_or(st.tx_buf.len())
                                .min(st.tx_buf.len());
                            let avail_len = (r_len as usize).min(st.tx_buf.len().saturating_sub(avail_start));
                            let take = avail_len.min(payload_cap);
                            let fin_now = r_fin && take == avail_len;
                            if take > 0 || (fin_now && rem > hdr_base) {
                                let data = &st.tx_buf[avail_start..avail_start + take];
                                let frame = Frame::Stream(StreamFrame {
                                    stream_id: id,
                                    offset: r_off,
                                    fin: fin_now,
                                    has_len: true,
                                    data,
                                });
                                if let Ok(n) = encode_frame(&frame, &mut out[pos..]) {
                                    pos += n;
                                    recorded = Some(SentStreamFrame {
                                        stream_id: id,
                                        offset: r_off,
                                        len: take as u32,
                                        fin: fin_now,
                                    });
                                    let left = avail_len - take;
                                    if left > 0 || (r_fin && !fin_now) {
                                        st.tx_retransmit.push((r_off + take as u64, left as u32, r_fin));
                                    }
                                }
                            } else {
                                st.tx_retransmit.push((r_off, r_len, r_fin));
                            }
                        } else {
                            // Transmit new bytes from `tx_sent_off`.
                            let sent_idx = usize::try_from(st.tx_sent_off.saturating_sub(st.tx_base_off))
                                .unwrap_or(st.tx_buf.len())
                                .min(st.tx_buf.len());
                            let pending_len = st.tx_buf.len().saturating_sub(sent_idx);
                            let stream_room = st.tx_max_data.saturating_sub(st.tx_sent_off);
                            let fc_room = usize::try_from(conn_room.min(stream_room)).unwrap_or(usize::MAX);

                            let hdr_base = 1
                                + varint::encoded_len(id).unwrap_or(8)
                                + if st.tx_sent_off > 0 { varint::encoded_len(st.tx_sent_off).unwrap_or(8) } else { 0 };
                            let payload_cap = rem.saturating_sub(hdr_base + 2);
                            let take = pending_len.min(fc_room).min(payload_cap);
                            let fin = st.tx_fin && !st.tx_fin_sent && take == pending_len;

                            if take > 0 || fin {
                                let off = st.tx_sent_off;
                                let data = &st.tx_buf[sent_idx..sent_idx + take];
                                let frame = Frame::Stream(StreamFrame {
                                    stream_id: id,
                                    offset: off,
                                    fin,
                                    has_len: true,
                                    data,
                                });
                                if let Ok(n) = encode_frame(&frame, &mut out[pos..]) {
                                    pos += n;
                                    st.tx_sent_off += take as u64;
                                    bytes_sent = take;
                                    if fin {
                                        st.tx_fin_sent = true;
                                    }
                                    recorded = Some(SentStreamFrame {
                                        stream_id: id,
                                        offset: off,
                                        len: take as u32,
                                        fin,
                                    });
                                }
                            } else if pending_len > 0 && fc_room == 0 {
                                st.tx_blocked = true;
                            }
                        }

                        if st.has_tx_work() {
                            st.tx_queued = true;
                            keep_in_queue = true;
                        }
                    }
                }

                if let Some(sf) = recorded {
                    meta.stream_frames[usize::from(meta.stream_frame_count)] = sf;
                    meta.stream_frame_count += 1;
                }
                if bytes_sent > 0 {
                    self.tx_data_sent = self.tx_data_sent.saturating_add(bytes_sent as u64);
                }
                if keep_in_queue {
                    self.tx_queue.push_back(id);
                }
            }
        }

        meta.bytes_written = pos;
        meta
    }

    /// Processes an acknowledged `STREAM` frame from a 1-RTT packet (zero allocation).
    ///
    /// Releases `send_window` credit (`tx_buffered`) as bytes are acknowledged (N5).
    pub fn on_stream_frame_acked(&mut self, sf: SentStreamFrame, fin_acked_out: &mut Vec<StreamId>) {
        let mut finished_now = false;
        let mut released = 0u64;
        if let Some(st) = self.get_mut(sf.stream_id) {
            let before = st.tx_complete();
            released = st.mark_tx_acked(sf.offset, u64::from(sf.len));
            st.tx_fin_acked |= sf.fin;
            finished_now = st.tx_fin_acked && !before && st.tx_complete();
        }
        if released > 0 {
            self.tx_buffered = self.tx_buffered.saturating_sub(released);
        }
        if finished_now {
            self.remove_if_reapable(sf.stream_id);
            fin_acked_out.push(StreamId(sf.stream_id));
        }
    }

    /// Re-queues a lost `STREAM` frame for retransmission.
    pub fn on_stream_frame_lost(&mut self, sf: SentStreamFrame) {
        let mut should_enqueue = false;
        if let Some(st) = self.get_mut(sf.stream_id) {
            st.queue_retransmit(sf.offset, sf.len, sf.fin);
            if st.has_tx_work() && !st.tx_queued {
                st.tx_queued = true;
                should_enqueue = true;
            }
        }
        if should_enqueue {
            self.tx_queue.push_back(sf.stream_id);
        }
    }

    /// Re-queues any stream or flow-control control frames carried in a lost 1-RTT packet.
    pub fn on_control_lost(&mut self, pkt: &SentPacket) {
        if (pkt.ctrl_flags & CTRL_MAX_DATA) != 0 {
            self.max_data_to_send = Some(self.rx_max_data);
        }
        if (pkt.ctrl_flags & CTRL_MAX_STREAMS_BIDI) != 0 {
            self.max_streams_bidi_to_send = Some(self.local_max_streams_bidi);
        }
        if (pkt.ctrl_flags & CTRL_MAX_STREAMS_UNI) != 0 {
            self.max_streams_uni_to_send = Some(self.local_max_streams_uni);
        }
        if let Some(sid) = pkt.max_stream_data_id {
            if self.get_mut(sid).is_some() && !self.pending_max_stream_data.contains(&sid) {
                self.pending_max_stream_data.push(sid);
            }
        }
        if let Some(r) = pkt.reset_stream {
            self.pending_resets.push(r);
        }
        if let Some(ss) = pkt.stop_sending {
            self.pending_stop_sending.push(ss);
        }
    }

    #[cfg(test)]
    pub fn encode_frames(&mut self, _pn: u64, out: &mut [u8]) -> usize {
        self.encode_frames_tracked(out).bytes_written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_params() -> TransportParams {
        TransportParams {
            initial_max_data: 65536,
            initial_max_stream_data_bidi_local: 32768,
            initial_max_stream_data_bidi_remote: 32768,
            initial_max_stream_data_uni: 16384,
            initial_max_streams_bidi: 4,
            initial_max_streams_uni: 4,
            ..TransportParams::default()
        }
    }

    fn piece(offset: u64, data: &[u8]) -> StreamFrame<'_> {
        StreamFrame { stream_id: 0, offset, fin: false, has_len: true, data }
    }

    /// The data of a stream comes out right whatever the order, size and overlap of its pieces,
    /// and a piece that found no room is taken when it is sent again.
    #[test]
    fn pieces_in_any_order_make_the_same_stream() {
        let body: Vec<u8> = (0..3000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        let mut seed = 0x9e37_79b9u32;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as usize % n
        };
        let mut dropped = 0;
        for round in 0..200 {
            let mut tbl = StreamTable::new(&test_params());
            let mut todo: Vec<(usize, usize)> = Vec::new();
            let mut at = 0;
            while at < body.len() {
                let len = 1 + next(20);
                let end = (at + len + next(6)).min(body.len());
                todo.push((at, end));
                at += len;
            }
            let mut got = Vec::new();
            while !todo.is_empty() {
                let i = next(todo.len());
                let (from, to) = todo[i];
                let out = tbl.on_stream(piece(from as u64, &body[from..to])).expect("no error");
                if out.dropped {
                    dropped += 1;
                } else {
                    todo.swap_remove(i);
                }
                let _ = tbl.drain_stream_direct(StreamId(0), 4096, |b, _| got.extend_from_slice(b));
            }
            assert!(got == body, "round {round}: {} bytes of {}", got.len(), body.len());
        }
        assert!(dropped > 0, "no round ran out of room");
    }

    /// Data beyond the window is an error even when there is no room for it.
    #[test]
    fn a_piece_beyond_the_window_is_an_error_without_room_too() {
        let mut tbl = StreamTable::new(&test_params());
        for i in 0..MAX_OOO_SEGMENTS as u64 {
            assert!(!tbl.on_stream(piece(2 + 2 * i, b"x")).expect("kept").dropped);
        }
        assert!(tbl.on_stream(piece(1000, b"x")).expect("dropped").dropped);
        assert_eq!(tbl.on_stream(piece(32768, b"x")).err(), Some(ERR_FLOW_CONTROL));
    }

    #[test]
    fn client_bidi_ring_in_order_and_ooo_reassembly() {
        let tp = test_params();
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);

        // Out-of-order second chunk first.
        let r1 = tbl
            .on_stream(StreamFrame { stream_id: 0, offset: 5, fin: true, has_len: true, data: b"world" })
            .expect("ooo");
        assert_eq!(r1.opened, Some((StreamId(0), StreamDirection::Bidirectional)));
        assert_eq!(r1.readable, None);

        // In-order first chunk completes contiguous stream + FIN.
        let r2 = tbl
            .on_stream(StreamFrame { stream_id: 0, offset: 0, fin: false, has_len: true, data: b"hello" })
            .expect("in-order");
        assert_eq!(r2.opened, None);
        assert_eq!(r2.readable, Some(StreamId(0)));

        let mut got = Vec::new();
        let mut saw_fin = false;
        let (n, fin) = tbl
            .drain_stream_direct(StreamId(0), 64, |chunk, f| {
                got.extend_from_slice(chunk);
                saw_fin = f;
            })
            .expect("drain");
        assert_eq!(n, 10);
        assert!(fin && saw_fin);
        assert_eq!(&got, b"helloworld");
    }

    #[test]
    fn flow_control_write_encode_and_fin_ack_reaps_slot() {
        let tp = test_params();
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);

        let _ = tbl
            .on_stream(StreamFrame { stream_id: 0, offset: 0, fin: true, has_len: true, data: b"req" })
            .expect("rx");
        let _ = tbl.drain_stream_direct(StreamId(0), 16, |_, _| {}).expect("drain");

        let n = tbl.write_stream(StreamId(0), b"resp", true).expect("write");
        assert_eq!(n, 4);
        assert!(tbl.has_pending_tx());

        let mut wire = [0u8; 256];
        let meta = tbl.encode_frames_tracked(&mut wire);
        assert!(meta.bytes_written > 0);
        assert_eq!(meta.stream_frame_count, 1);
        assert!(!tbl.has_pending_tx());

        let mut finished = Vec::new();
        tbl.on_stream_frame_acked(meta.stream_frames[0], &mut finished);
        assert_eq!(finished, vec![StreamId(0)]);
        // Slot should be reaped now.
        assert!(tbl.client_bidi[0].is_none());
    }

    /// The packet with the FIN is acknowledged while an earlier one is lost: the stream was
    /// forgotten then with the lost bytes, and the client waited for them for ever (T687).
    #[test]
    fn a_fin_acknowledged_before_the_data_does_not_end_the_stream() {
        let tp = test_params();
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);
        let _ = tbl.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: true, has_len: true, data: b"req" }).expect("rx");
        let _ = tbl.drain_stream_direct(StreamId(0), 16, |_, _| {}).expect("drain");
        let mut wire = [0u8; 256];
        let _ = tbl.write_stream(StreamId(0), b"lost", false).expect("write");
        let first = tbl.encode_frames_tracked(&mut wire).stream_frames[0];
        let _ = tbl.write_stream(StreamId(0), b"last", true).expect("write");
        let last = tbl.encode_frames_tracked(&mut wire).stream_frames[0];
        assert!(!first.fin && last.fin);

        let mut finished = Vec::new();
        tbl.on_stream_frame_acked(last, &mut finished);
        assert!(finished.is_empty(), "the client lacks the first bytes");
        tbl.on_stream_frame_lost(first);
        assert!(tbl.has_pending_tx(), "they are sent again");
        let again = tbl.encode_frames_tracked(&mut wire).stream_frames[0];
        assert_eq!((again.offset, again.len, again.fin), (0, 4, false));
        tbl.on_stream_frame_acked(again, &mut finished);
        assert_eq!(finished, vec![StreamId(0)]);
        assert!(tbl.client_bidi[0].is_none());
        // An acknowledgement of the first copy after all: nothing ends twice.
        tbl.on_stream_frame_acked(first, &mut finished);
        assert_eq!(finished.len(), 1);
    }

    /// Bytes queued to be sent again and acknowledged before that: the first of them have left the
    /// buffer, and what stood there instead went out under their offset (T687).
    #[test]
    fn bytes_acknowledged_before_they_are_sent_again_are_left_out() {
        let tp = test_params();
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);
        let _ = tbl.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: true, has_len: true, data: b"req" }).expect("rx");
        let _ = tbl.drain_stream_direct(StreamId(0), 16, |_, _| {}).expect("drain");
        let mut wire = [0u8; 256];
        let _ = tbl.write_stream(StreamId(0), b"0123456789abcdef", true).expect("write");
        let whole = tbl.encode_frames_tracked(&mut wire).stream_frames[0];
        assert_eq!((whole.offset, whole.len, whole.fin), (0, 16, true));
        // Probed twice, then the first ten bytes turn out to have arrived.
        tbl.on_stream_frame_lost(whole);
        tbl.on_stream_frame_lost(whole);
        let mut finished = Vec::new();
        tbl.on_stream_frame_acked(SentStreamFrame { stream_id: 0, offset: 0, len: 10, fin: false }, &mut finished);
        let meta = tbl.encode_frames_tracked(&mut wire);
        let again = meta.stream_frames[0];
        assert_eq!((again.offset, again.len, again.fin), (10, 6, true));
        assert!(wire[..meta.bytes_written].ends_with(b"abcdef"), "{:?}", &wire[..meta.bytes_written]);
        // All of it acknowledged: the second copy is dropped, and nothing waits to be sent.
        tbl.on_stream_frame_acked(SentStreamFrame { stream_id: 0, offset: 10, len: 6, fin: false }, &mut finished);
        assert!(finished.is_empty(), "the FIN is not acknowledged yet");
        tbl.get_mut(0).expect("kept").tx_fin_acked = true;
        assert_eq!(tbl.encode_frames_tracked(&mut wire).stream_frame_count, 0);
        assert!(!tbl.has_pending_tx());
    }

    /// A reset that comes once the response's FIN is acknowledged, or just before, is read
    /// by the owner before the stream is forgotten (T682).
    #[test]
    fn a_reset_is_read_before_the_stream_is_reaped() {
        for fin_acked_first in [true, false] {
            let tp = test_params();
            let mut tbl = StreamTable::new(&tp);
            tbl.apply_peer_params(&tp);
            tbl.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: false, has_len: true, data: b"x" }).expect("data");
            assert_eq!(tbl.drain_stream_direct(StreamId(0), 10, |_, _| {}).expect("read"), (1, false));
            for step in [fin_acked_first, !fin_acked_first] {
                if step {
                    tbl.get_mut(0).expect("kept").tx_fin_acked = true;
                    tbl.remove_if_reapable(0);
                } else {
                    let out = tbl.on_reset_stream(0, 0x10c, 1).expect("reset");
                    assert_eq!(out.readable, Some(StreamId(0)));
                    tbl.remove_if_reapable(0);
                }
            }
            assert!(matches!(tbl.drain_stream_direct(StreamId(0), 10, |_, _| {}), Err(QuicError::StreamReset(0x10c))));
            assert!(tbl.get_mut(0).is_none(), "read, it is reaped");
        }
    }

    #[test]
    fn stream_rx_errors_ooo_and_reset_paths() {
        let mut tp = test_params();
        tp.initial_max_data = 40;
        tp.initial_max_stream_data_bidi_remote = 20;
        tp.initial_max_stream_data_uni = 20;
        tp.initial_max_streams_bidi = 2;
        tp.initial_max_streams_uni = 1;
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);

        // Server-initiated uni/bidi on client STREAM or RESET_STREAM -> ERR_STREAM_STATE
        assert_eq!(
            tbl.on_stream(StreamFrame { stream_id: 3, offset: 0, fin: false, has_len: true, data: b"x" }).err(),
            Some(ERR_STREAM_STATE)
        );
        assert_eq!(
            tbl.on_stream(StreamFrame { stream_id: 1, offset: 0, fin: false, has_len: true, data: b"x" }).err(),
            Some(ERR_STREAM_STATE)
        );
        assert_eq!(tbl.on_reset_stream(3, 1, 0).err(), Some(ERR_STREAM_STATE));
        assert_eq!(tbl.on_stop_sending(2, 1).err(), Some(ERR_STREAM_STATE));

        // Exceed client bidi / uni stream limits -> ERR_STREAM_LIMIT
        assert_eq!(
            tbl.on_stream(StreamFrame { stream_id: 8, offset: 0, fin: false, has_len: true, data: b"x" }).err(),
            Some(ERR_STREAM_LIMIT)
        );
        assert_eq!(
            tbl.on_stream(StreamFrame { stream_id: 6, offset: 0, fin: false, has_len: true, data: b"x" }).err(),
            Some(ERR_STREAM_LIMIT)
        );

        // Stream 0: flow control exceeded (> 20) -> ERR_FLOW_CONTROL
        assert_eq!(
            tbl.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: false, has_len: true, data: &[b'a'; 21] }).err(),
            Some(ERR_FLOW_CONTROL)
        );
        // Valid 5 bytes, then FIN at 3 (< highest 5) -> ERR_FINAL_SIZE
        let _ = tbl.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: false, has_len: true, data: b"12345" }).expect("ok");
        assert_eq!(
            tbl.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: true, has_len: true, data: b"123" }).err(),
            Some(ERR_FINAL_SIZE)
        );
        // Drain 5 bytes, then duplicate FIN at exact offset 5 -> notifies readable
        let _ = tbl.drain_stream_direct(StreamId(0), 16, |_, _| {}).expect("drain");
        let r_fin = tbl.on_stream(StreamFrame { stream_id: 0, offset: 5, fin: true, has_len: true, data: &[] }).expect("fin");
        assert_eq!(r_fin.readable, Some(StreamId(0)));
        // Conflicting FIN / data past FIN -> ERR_FINAL_SIZE
        assert_eq!(
            tbl.on_stream(StreamFrame { stream_id: 0, offset: 5, fin: true, has_len: true, data: b"x" }).err(),
            Some(ERR_FINAL_SIZE)
        );
        // RESET_STREAM with mismatched final_size != known fin -> ERR_FINAL_SIZE
        assert_eq!(tbl.on_reset_stream(0, 9, 6).err(), Some(ERR_FINAL_SIZE));

        // Stream 4: OOO gap stop. Pieces that overlap or follow each other are one segment.
        let _ = tbl.on_stream(StreamFrame { stream_id: 4, offset: 10, fin: false, has_len: true, data: b"z" }).expect("ooo");
        let _ = tbl.on_stream(StreamFrame { stream_id: 4, offset: 0, fin: false, has_len: true, data: b"a" }).expect("in-order");
        for i in 0..MAX_OOO_SEGMENTS {
            let res = tbl.on_stream(StreamFrame { stream_id: 4, offset: 2 + (i % 5) as u64, fin: false, has_len: true, data: b"x" });
            assert!(!res.expect("overlapping pieces are kept").dropped);
        }
        // RESET_STREAM with final_size < highest -> ERR_FINAL_SIZE
        assert_eq!(tbl.on_reset_stream(4, 1, 2).err(), Some(ERR_FINAL_SIZE));
        // Valid RESET_STREAM on stream 4, then subsequent STREAM frame is ignored, drain returns StreamReset
        let _ = tbl.on_reset_stream(4, 0x42, 11).expect("reset");
        let ign = tbl.on_stream(StreamFrame { stream_id: 4, offset: 0, fin: false, has_len: true, data: b"y" }).expect("ignored");
        assert_eq!(ign.readable, None);
        assert_eq!(tbl.drain_stream_direct(StreamId(4), 16, |_, _| {}), Err(QuicError::StreamReset(0x42)));

        // Brand-new client uni stream 2 opened directly via RESET_STREAM, plus conn flow-control overflow
        let r_uni = tbl.on_reset_stream(2, 7, 10).expect("reset uni");
        assert_eq!(r_uni.opened, Some((StreamId(2), StreamDirection::Unidirectional)));
        // Connection rx_max_data is 40; stream 0 used 5, stream 4 used 11, stream 2 used 10 (total 26).
        // Another reset pushing past 40 fails with ERR_FLOW_CONTROL.
        assert_eq!(tbl.on_reset_stream(2, 7, 30).err(), Some(ERR_FLOW_CONTROL));
        // Brand-new client bidi stream opened directly via RESET_STREAM + on_stream connection FC overflow.
        let mut tp2 = test_params();
        tp2.initial_max_data = 10;
        tp2.initial_max_stream_data_bidi_remote = 20;
        let mut tbl2 = StreamTable::new(&tp2);
        tbl2.apply_peer_params(&tp2);
        let rb = tbl2.on_reset_stream(0, 1, 5).expect("reset new bidi");
        assert_eq!(rb.opened, Some((StreamId(0), StreamDirection::Bidirectional)));
        assert_eq!(
            tbl2.on_stream(StreamFrame { stream_id: 4, offset: 0, fin: false, has_len: true, data: b"123456" }).err(),
            Some(ERR_FLOW_CONTROL)
        );
    }

    #[test]
    fn stream_tx_flow_control_server_open_reap_and_encode_limits() {
        let mut tp = test_params();
        tp.initial_max_data = 32;
        tp.initial_max_stream_data_bidi_local = 16;
        tp.initial_max_stream_data_bidi_remote = 16;
        tp.initial_max_stream_data_uni = 16;
        tp.initial_max_streams_bidi = 2;
        tp.initial_max_streams_uni = 2;
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);

        // Open server bidi & uni streams up to peer limit, then hit StreamLimit, then MAX_STREAMS raises it.
        assert_eq!(tbl.open_server_stream(StreamDirection::Bidirectional), Ok(StreamId(1)));
        assert_eq!(tbl.open_server_stream(StreamDirection::Bidirectional), Ok(StreamId(5)));
        assert_eq!(tbl.open_server_stream(StreamDirection::Bidirectional), Err(QuicError::StreamLimit));
        tbl.on_max_streams(true, 3);
        assert_eq!(tbl.open_server_stream(StreamDirection::Bidirectional), Ok(StreamId(9)));

        assert_eq!(tbl.open_server_stream(StreamDirection::Unidirectional), Ok(StreamId(3)));
        assert_eq!(tbl.open_server_stream(StreamDirection::Unidirectional), Ok(StreamId(7)));
        assert_eq!(tbl.open_server_stream(StreamDirection::Unidirectional), Err(QuicError::StreamLimit));
        tbl.on_max_streams(false, 3);
        assert_eq!(tbl.open_server_stream(StreamDirection::Unidirectional), Ok(StreamId(11)));

        // Write/finish/reset on unknown stream -> StreamClosed
        assert_eq!(tbl.write_stream(StreamId(99), b"a", false), Err(QuicError::StreamClosed));
        assert_eq!(tbl.finish_stream(StreamId(99)), Err(QuicError::StreamClosed));

        // Write more than stream window (16) -> partial write, sets tx_blocked; MAX_STREAM_DATA wakes it.
        assert_eq!(tbl.write_stream(StreamId(1), &[b'a'; 24], false), Ok(16));
        assert_eq!(tbl.on_max_stream_data(1, 64), Some(StreamId(1)));
        // Non-increasing MAX_DATA returns empty; increasing wakes blocked stream.
        assert!(tbl.on_max_data(10).is_empty());
        // Exhaust connection tx_max_data (32) by encoding 16 on stream 1 and 16 on stream 5.
        assert_eq!(tbl.write_stream(StreamId(5), &[b'b'; 16], false), Ok(16));
        let mut pkt = [0u8; 256];
        let n1 = tbl.encode_frames(1, &mut pkt);
        assert!(n1 > 0);
        // Now conn_room == 0; write to stream 9 buffers into tx_buf, encode_frames marks tx_blocked.
        assert_eq!(tbl.write_stream(StreamId(9), b"blocked", false), Ok(7));
        assert!(!tbl.has_pending_tx());
        assert_eq!(tbl.encode_frames(2, &mut pkt), 0);
        // MAX_DATA unblocks stream 9!
        assert_eq!(tbl.on_max_data(1024), vec![StreamId(9)]);
        assert!(tbl.has_pending_tx());

        // finish_stream + FIN-only has_pending_tx + non-fin ACK
        let _ = tbl.encode_frames(3, &mut pkt);
        assert_eq!(tbl.finish_stream(StreamId(9)), Ok(()));
        assert!(tbl.has_pending_tx());
        let meta4 = tbl.encode_frames_tracked(&mut pkt);
        assert!(meta4.bytes_written > 0);
        let mut fin_out = Vec::new();
        tbl.on_stream_frame_acked(
            SentStreamFrame { stream_id: 9, offset: 0, len: 0, fin: false },
            &mut fin_out,
        );
        assert!(fin_out.is_empty());

        // reset_stream (twice = idempotent) + finish_stream/write_stream after reset -> StreamClosed
        assert_eq!(tbl.reset_stream(StreamId(5), 0x11), Ok(()));
        assert_eq!(tbl.reset_stream(StreamId(5), 0x11), Ok(()));
        assert_eq!(tbl.write_stream(StreamId(5), b"x", false), Err(QuicError::StreamClosed));
        assert_eq!(tbl.finish_stream(StreamId(5)), Err(QuicError::StreamClosed));
        // stop_sending on stream 1 + on_stop_sending on stream 3
        tbl.stop_sending(StreamId(1), 0x22);
        let ss = tbl.on_stop_sending(3, 0x33).expect("stop_sending");
        assert_eq!(ss.stopped, Some((StreamId(3), 0x33)));
        assert!(tbl.has_pending_tx());

        // Tight-buffer encode_frames hits break branches on pending control frames, then full buffer drains them.
        let mut tiny = [0u8; 2];
        assert_eq!(tbl.encode_frames(5, &mut tiny), 0);
        assert!(tbl.encode_frames(5, &mut pkt) > 0);

        // RX replenishment of MAX_DATA, MAX_STREAM_DATA, and MAX_STREAMS (both uni & bidi) + sparse reaping.
        let _ = tbl.on_stream(StreamFrame { stream_id: 2, offset: 0, fin: true, has_len: true, data: &[b'u'; 12] }).expect("uni 2");
        let _ = tbl.drain_stream_direct(StreamId(2), 16, |_, _| {}).expect("drain uni 2");
        let _ = tbl.on_stream(StreamFrame { stream_id: 6, offset: 0, fin: true, has_len: true, data: &[b'u'; 8] }).expect("uni 6");
        let _ = tbl.drain_stream_direct(StreamId(6), 16, |_, _| {}).expect("drain uni 6");
        // Client bidi 0 consumes >= half stream window (16) -> queues MAX_STREAM_DATA + MAX_DATA.
        let _ = tbl.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: false, has_len: true, data: &[b'r'; 10] }).expect("bidi 0");
        let _ = tbl.drain_stream_direct(StreamId(0), 16, |_, _| {}).expect("drain bidi 0");
        // Also test tight buffer on MAX_STREAM_DATA and encode_frames emitting MAX_DATA + MAX_STREAMS + MAX_STREAM_DATA.
        let mut tiny1 = [0u8; 1];
        assert_eq!(tbl.encode_frames(6, &mut tiny1), 0);
        assert!(tbl.encode_frames(6, &mut pkt) > 0);
        // Reap client bidi 0 and 4 -> triggers MAX_STREAMS_BIDI.
        let _ = tbl.on_stream(StreamFrame { stream_id: 0, offset: 10, fin: true, has_len: true, data: &[] }).expect("fin 0");
        let _ = tbl.drain_stream_direct(StreamId(0), 16, |_, _| {}).expect("drain fin 0");
        assert_eq!(tbl.reset_stream(StreamId(0), 0), Ok(()));
        // Also queue MAX_STREAM_DATA for already-reaped stream 0 so encode_frames pops missing stream.
        tbl.pending_max_stream_data.push(0);
        let _ = tbl.on_stream(StreamFrame { stream_id: 4, offset: 0, fin: true, has_len: true, data: b"ok" }).expect("bidi 4");
        let _ = tbl.drain_stream_direct(StreamId(4), 16, |_, _| {}).expect("drain 4");
        assert_eq!(tbl.reset_stream(StreamId(4), 0), Ok(()));
        assert!(tbl.encode_frames(7, &mut pkt) > 0);

        // Exercise on_max_data & on_max_stream_data requeueing an unqueued blocked stream,
        // plus sparse client-bidi lookup & reset-stream skip in has_pending_tx.
        let mut tp3 = test_params();
        tp3.initial_max_data = 8;
        tp3.initial_max_stream_data_bidi_local = 4;
        tp3.initial_max_streams_bidi = 200;
        let mut tbl3 = StreamTable::new(&tp3);
        tbl3.apply_peer_params(&tp3);
        let _ = tbl3.on_stream(StreamFrame { stream_id: 0, offset: 0, fin: false, has_len: true, data: b"a" }).expect("s0");
        // Collide ring slot 0 with stream 512 so stream 512 goes into `sparse`.
        let _ = tbl3.on_stream(StreamFrame { stream_id: 512, offset: 0, fin: false, has_len: true, data: b"b" }).expect("s512");
        assert_eq!(tbl3.write_stream(StreamId(512), b"1234", false), Ok(4));
        assert!(tbl3.has_pending_tx());
        // Reset stream 512 while still in tx_queue so has_pending_tx skips it.
        assert_eq!(tbl3.reset_stream(StreamId(512), 1), Ok(()));
        tbl3.pending_resets.clear();
        assert!(!tbl3.has_pending_tx());
        // Mark stream 0 blocked and not queued, then test on_max_stream_data & on_max_data requeue.
        assert_eq!(tbl3.write_stream(StreamId(0), b"123456", false), Ok(4));
        tbl3.tx_queue.clear();
        tbl3.get_mut(0).expect("s0").tx_queued = false;
        assert_eq!(tbl3.on_max_stream_data(0, 64), Some(StreamId(0)));
        tbl3.tx_queue.clear();
        let s0 = tbl3.get_mut(0).expect("s0");
        s0.tx_queued = false;
        s0.tx_blocked = true;
        assert_eq!(tbl3.on_max_data(64), vec![StreamId(0)]);
    }

    #[test]
    fn stream_buffers_compact_without_draining() {
        let window: usize = 4096;
        let total: usize = 64 * window;
        let mut tp = test_params();
        tp.initial_max_data = (window as u64) * 4;
        tp.initial_max_stream_data_bidi_local = window as u64;
        tp.initial_max_stream_data_bidi_remote = window as u64;
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);

        // Open client bidi stream 0 with a seed chunk so rx_buf stays non-empty.
        let chunk = [0xABu8; 1024];
        let mut rx_off = 0u64;
        let mut rx_read = 0usize;
        let _ = tbl
            .on_stream(StreamFrame {
                stream_id: 0,
                offset: rx_off,
                fin: false,
                has_len: true,
                data: &chunk,
            })
            .expect("seed rx");
        rx_off += chunk.len() as u64;

        // RX loop: continuously append and partially drain so rx_buf never empties completely.
        while rx_read < total {
            // Drain 700 bytes (leaves >= 324 bytes live so rx_head != rx_buf.len()).
            let (n, fin) = tbl
                .drain_stream_direct(StreamId(0), 700, |slice, _| {
                    assert!(slice.iter().all(|&b| b == 0xAB));
                })
                .expect("drain rx");
            assert!(!fin);
            assert!(n > 0);
            rx_read += n;

            // Top up by 700 bytes without ever letting rx_buf drain to 0.
            let _ = tbl
                .on_stream(StreamFrame {
                    stream_id: 0,
                    offset: rx_off,
                    fin: false,
                    has_len: true,
                    data: &chunk[..700],
                })
                .expect("top up rx");
            rx_off += 700;
        }
        let rx_cap = tbl.get_mut(0).expect("stream 0").rx_buf.capacity();
        assert!(
            rx_cap <= 2 * window,
            "rx_buf capacity grew unbounded: {rx_cap} > {}",
            2 * window
        );

        // TX loop: continuously write and partially encode so tx_buf never empties completely.
        let tx_seed = [0xCDu8; 2048];
        assert_eq!(tbl.write_stream(StreamId(0), &tx_seed, false), Ok(2048));
        let mut tx_written = 2048usize;
        let mut pkt = [0u8; 1024];
        let mut fin_scratch = Vec::new();
        while tx_written < total {
            // Encode ~1000 bytes (leaves >= 1000 bytes live in tx_buf), then ACK it so tx_buf compacts.
            let meta = tbl.encode_frames_tracked(&mut pkt);
            assert!(meta.bytes_written > 0);
            for sf in &meta.stream_frames[..usize::from(meta.stream_frame_count)] {
                tbl.on_stream_frame_acked(*sf, &mut fin_scratch);
            }
            // Keep flow control open well ahead of sent bytes.
            let _ = tbl.on_max_data((tx_written as u64) + (window as u64) * 4);
            let _ = tbl.on_max_stream_data(0, (tx_written as u64) + (window as u64) * 2);
            let w = tbl
                .write_stream(StreamId(0), &tx_seed[..700], false)
                .expect("top up tx");
            assert_eq!(w, 700);
            tx_written += w;
        }
        let tx_cap = tbl.get_mut(0).expect("stream 0").tx_buf.capacity();
        assert!(
            tx_cap <= 2 * window,
            "tx_buf capacity grew unbounded: {tx_cap} > {}",
            2 * window
        );
    }

    #[test]
    fn closed_peer_stream_is_not_resurrected_by_late_frames() {
        let tp = test_params();
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);

        // Complete and reap client bidi stream 0.
        let r0 = tbl
            .on_stream(StreamFrame {
                stream_id: 0,
                offset: 0,
                fin: true,
                has_len: true,
                data: b"req",
            })
            .expect("rx 0");
        assert_eq!(r0.opened, Some((StreamId(0), StreamDirection::Bidirectional)));
        let _ = tbl.drain_stream_direct(StreamId(0), 16, |_, _| {}).expect("drain 0");
        assert_eq!(tbl.write_stream(StreamId(0), b"rsp", true), Ok(3));
        let mut wire = [0u8; 256];
        let meta = tbl.encode_frames_tracked(&mut wire);
        assert!(meta.bytes_written > 0);
        assert_eq!(meta.stream_frame_count, 1);
        let mut fin_acked = Vec::new();
        tbl.on_stream_frame_acked(meta.stream_frames[0], &mut fin_acked);
        assert_eq!(fin_acked, vec![StreamId(0)]);
        assert!(!tbl.contains(0), "stream 0 must be reaped");
        let rx_before = tbl.rx_data_highest;

        // Late retransmitted STREAM frame for closed stream 0 must be ignored.
        let late_s = tbl
            .on_stream(StreamFrame {
                stream_id: 0,
                offset: 3,
                fin: false,
                has_len: true,
                data: b"late",
            })
            .expect("late STREAM must not error");
        assert_eq!(late_s.opened, None, "closed stream 0 must not be re-opened");
        assert_eq!(late_s.readable, None);
        assert!(!tbl.contains(0), "closed stream 0 must not be re-inserted");
        assert_eq!(tbl.rx_data_highest, rx_before, "no flow-control charge on closed stream");

        // Late RESET_STREAM frame for closed stream 0 must also be ignored.
        let late_r = tbl.on_reset_stream(0, 0x01, 10).expect("late RESET_STREAM must not error");
        assert_eq!(late_r.opened, None);
        assert_eq!(late_r.readable, None);
        assert!(!tbl.contains(0));
        assert_eq!(tbl.rx_data_highest, rx_before);

        // Same for a closed client uni stream (id 2).
        let u0 = tbl
            .on_stream(StreamFrame {
                stream_id: 2,
                offset: 0,
                fin: true,
                has_len: true,
                data: b"u",
            })
            .expect("rx uni 2");
        assert_eq!(u0.opened, Some((StreamId(2), StreamDirection::Unidirectional)));
        let _ = tbl.drain_stream_direct(StreamId(2), 16, |_, _| {}).expect("drain uni 2");
        assert!(!tbl.contains(2), "uni stream 2 must be reaped");
        let late_u = tbl
            .on_stream(StreamFrame {
                stream_id: 2,
                offset: 1,
                fin: false,
                has_len: true,
                data: b"x",
            })
            .expect("late uni STREAM must not error");
        assert_eq!(late_u.opened, None);
        assert!(!tbl.contains(2));
    }

    #[test]
    fn out_of_order_peer_streams_open_lazily_and_deliver_data() {
        let mut tp = TransportParams::default();
        tp.initial_max_streams_bidi = 100;
        tp.initial_max_streams_uni = 100;
        tp.initial_max_data = 1 << 20;
        tp.initial_max_stream_data_bidi_local = 65536;
        tp.initial_max_stream_data_bidi_remote = 65536;
        tp.initial_max_stream_data_uni = 65536;
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);

        // Client bidi streams arrive out of order: 8, then 4, then 0 (RFC 9000 §2.1/3.2).
        for (id, payload) in [(8u64, b"s8".as_slice()), (4, b"s4"), (0, b"s0")] {
            let out = tbl
                .on_stream(StreamFrame {
                    stream_id: id,
                    offset: 0,
                    fin: true,
                    has_len: true,
                    data: payload,
                })
                .expect("ooo bidi stream");
            assert_eq!(
                out.opened,
                Some((StreamId(id), StreamDirection::Bidirectional)),
                "bidi stream {id} must report opened"
            );
            assert_eq!(out.readable, Some(StreamId(id)));
            let mut got = Vec::new();
            let (n, fin) = tbl
                .drain_stream_direct(StreamId(id), 64, |s, _| got.extend_from_slice(s))
                .expect("drain bidi");
            assert_eq!(n, payload.len());
            assert!(fin);
            assert_eq!(got, payload);
        }

        // Same for client uni streams: 6 before 2.
        for (id, payload) in [(6u64, b"u6".as_slice()), (2, b"u2")] {
            let out = tbl
                .on_stream(StreamFrame {
                    stream_id: id,
                    offset: 0,
                    fin: true,
                    has_len: true,
                    data: payload,
                })
                .expect("ooo uni stream");
            assert_eq!(
                out.opened,
                Some((StreamId(id), StreamDirection::Unidirectional)),
                "uni stream {id} must report opened"
            );
            assert_eq!(out.readable, Some(StreamId(id)));
            let mut got = Vec::new();
            let (n, fin) = tbl
                .drain_stream_direct(StreamId(id), 64, |s, _| got.extend_from_slice(s))
                .expect("drain uni");
            assert_eq!(n, payload.len());
            assert!(fin);
            assert_eq!(got, payload);
        }

        // Open bidi 20 first, then RESET_STREAM on never-opened lower id 12 and
        // STOP_SENDING on never-opened lower id 16: both must open and reset, not ignore.
        let s20 = tbl
            .on_stream(StreamFrame {
                stream_id: 20,
                offset: 0,
                fin: false,
                has_len: true,
                data: b"x",
            })
            .expect("open 20");
        assert_eq!(s20.opened, Some((StreamId(20), StreamDirection::Bidirectional)));

        let r12 = tbl.on_reset_stream(12, 0x07, 0).expect("reset 12");
        assert_eq!(r12.opened, Some((StreamId(12), StreamDirection::Bidirectional)));
        assert_eq!(r12.readable, Some(StreamId(12)));

        let ss16 = tbl.on_stop_sending(16, 0x09).expect("stop_sending 16");
        assert_eq!(ss16.opened, Some((StreamId(16), StreamDirection::Bidirectional)));
        assert_eq!(ss16.stopped, Some((StreamId(16), 0x09)));
    }

    #[test]
    fn closed_seq_set_window_overflow_does_not_resurrect_closed_streams() {
        let mut local = TransportParams::default();
        local.initial_max_data = 1 << 20;
        local.initial_max_stream_data_bidi_remote = 65536;
        local.initial_max_streams_bidi = 1200;
        let mut tbl = StreamTable::new(&local);
        tbl.apply_peer_params(&local);

        // Keep bidi stream 0 open so it pins ClosedSeqSet::base at 0.
        let s0 = tbl
            .on_stream(StreamFrame {
                stream_id: 0,
                offset: 0,
                fin: false,
                has_len: true,
                data: b"part1",
            })
            .expect("open 0");
        assert_eq!(s0.opened, Some((StreamId(0), StreamDirection::Bidirectional)));

        // Open, fin, drain, and reap 1100 higher bidi streams (past the 1024-bit window).
        for seq in 1u64..=1100 {
            let id = seq * 4;
            let out = tbl
                .on_stream(StreamFrame {
                    stream_id: id,
                    offset: 0,
                    fin: true,
                    has_len: true,
                    data: b"ok",
                })
                .expect("open hi");
            assert_eq!(out.opened, Some((StreamId(id), StreamDirection::Bidirectional)));
            let mut got = Vec::new();
            let (n, fin) = tbl
                .drain_stream_direct(StreamId(id), 16, |s, _| got.extend_from_slice(s))
                .expect("drain hi");
            assert_eq!(n, 2);
            assert!(fin);
            tbl.finish_stream(StreamId(id)).expect("finish hi");
            let mut out_buf = [0u8; 64];
            let meta = tbl.encode_frames_tracked(&mut out_buf);
            let mut fin_acked = Vec::new();
            for sf in &meta.stream_frames[..usize::from(meta.stream_frame_count)] {
                tbl.on_stream_frame_acked(*sf, &mut fin_acked);
            }
            assert!(tbl.get_mut(id).is_none(), "stream {id} must be reaped");
        }

        // Late retransmitted STREAM frame for the 1090th closed stream must not resurrect it.
        let late_id = 1090 * 4;
        let late = tbl
            .on_stream(StreamFrame {
                stream_id: late_id,
                offset: 0,
                fin: true,
                has_len: true,
                data: b"dup",
            })
            .expect("late frame ignored");
        assert_eq!(late.opened, None, "late frame must not reopen closed stream {late_id}");
        assert_eq!(late.readable, None, "late frame must not be readable");
        assert!(tbl.get_mut(late_id).is_none(), "late frame must not allocate a table entry");

        // Long-lived stream 0 still delivers data after base slid past 0.
        let mut got0 = Vec::new();
        let (n0_a, fin0_a) = tbl
            .drain_stream_direct(StreamId(0), 32, |s, _| got0.extend_from_slice(s))
            .expect("drain 0 part1");
        assert_eq!(n0_a, 5);
        assert!(!fin0_a);
        let s0_more = tbl
            .on_stream(StreamFrame {
                stream_id: 0,
                offset: 5,
                fin: true,
                has_len: true,
                data: b"part2",
            })
            .expect("stream 0 continuation");
        assert_eq!(s0_more.opened, None);
        assert_eq!(s0_more.readable, Some(StreamId(0)));
        let (n0_b, fin0_b) = tbl
            .drain_stream_direct(StreamId(0), 32, |s, _| got0.extend_from_slice(s))
            .expect("drain 0 part2");
        assert_eq!(n0_b, 5);
        assert!(fin0_b);
        assert_eq!(got0, b"part1part2");

        // Cover large whole-word (>1024) slide and whole-word leading-ones compaction.
        let mut set = ClosedSeqSet::default();
        for s in 1..65 {
            set.mark_closed(s);
        }
        set.mark_closed(0); // triggers 64-bit whole-word compaction + bit shift
        assert!(set.is_closed(64));
        assert!(!set.is_closed(65));
        set.mark_closed(5000); // triggers word_shift >= CLOSED_SEQ_WORDS
        assert!(set.is_closed(5000));
        assert!(set.is_closed(0));
        assert!(!set.is_closed(5001));
    }

    #[test]
    fn q5_stream_buf_pool_reuses_buffers() {
        let tp = test_params();
        let mut tbl = StreamTable::new(&tp);
        tbl.apply_peer_params(&tp);
        // Open, write, read, and reap stream 0 so its rx/tx/ooo buffers return to QUIC_STREAM_BUF.
        let _ = tbl
            .on_stream(StreamFrame {
                stream_id: 0,
                offset: 10,
                fin: true,
                has_len: true,
                data: b"ooo-chunk",
            })
            .expect("ooo");
        let _ = tbl
            .on_stream(StreamFrame {
                stream_id: 0,
                offset: 0,
                fin: false,
                has_len: true,
                data: b"0123456789",
            })
            .expect("in-order");
        let _ = tbl.drain_stream_direct(StreamId(0), 64, |_, _| {}).expect("drain");
        let _ = tbl.write_stream(StreamId(0), b"resp", true).expect("write");
        let mut out = [0u8; 256];
        let meta = tbl.encode_frames_tracked(&mut out);
        let mut fin_acked = Vec::new();
        for sf in &meta.stream_frames[..usize::from(meta.stream_frame_count)] {
            tbl.on_stream_frame_acked(*sf, &mut fin_acked);
        }
        assert!(!tbl.contains(0), "stream 0 reaped and buffers returned to QUIC_STREAM_BUF");

        let mut buf = take_stream_buf();
        assert!(buf.is_empty());
        buf.extend_from_slice(b"reused");
        give_stream_buf(buf);
        let buf2 = take_stream_buf();
        assert!(buf2.is_empty());
        assert!(buf2.capacity() >= 6, "expected pooled buffer reuse");
        give_stream_buf(buf2);

        // Cover StreamState::drop with rx_ooo segments, ClosedSeqSet::mark_closed below base,
        // OOO tx ACK gap, queue_retransmit after tx_reset, tiny-buffer retransmit requeue,
        // and on_control_lost for MAX_DATA / MAX_STREAMS_UNI / MAX_STREAM_DATA.
        {
            let mut tbl2 = StreamTable::new(&tp);
            tbl2.apply_peer_params(&tp);
            let _ = tbl2.on_stream(StreamFrame {
                stream_id: 0,
                offset: 10,
                fin: false,
                has_len: true,
                data: b"ooo",
            });
            // Dropping tbl2 here exercises StreamState::drop returning rx_ooo segment to pool.
        }
        let mut set = ClosedSeqSet::default();
        set.mark_closed(0);
        assert_eq!(set.base, 1);
        set.mark_closed(0); // seq < base -> early return

        let mut tbl3 = StreamTable::new(&tp);
        tbl3.apply_peer_params(&tp);
        let _ = tbl3.on_stream(StreamFrame {
            stream_id: 0,
            offset: 0,
            fin: true,
            has_len: true,
            data: b"hi",
        });
        let _ = tbl3.write_stream(StreamId(0), b"abcdefghij", true);
        let mut out_small = [0u8; 64];
        let _ = tbl3.encode_frames_tracked(&mut out_small);
        let mut fin_acked = Vec::new();
        // OOO ACK for [5..10) leaves gap at 0; subsequent in-order ACK for [0..3) advances
        // tx_acked_off to 3 and hits `else { break; }` on the still-gapped (5, 10) entry (C1).
        tbl3.on_stream_frame_acked(
            SentStreamFrame { stream_id: 0, offset: 5, len: 5, fin: true },
            &mut fin_acked,
        );
        tbl3.on_stream_frame_acked(
            SentStreamFrame { stream_id: 0, offset: 0, len: 3, fin: false },
            &mut fin_acked,
        );
        // Report a lost slice at a large offset (8-byte varint -> hdr_base = 10) and encode into
        // a 12-byte buffer (payload_cap = 0, take = 0, fin = false) so it requeues onto tx_retransmit (C2).
        if let Some(st) = tbl3.get_mut(0) {
            st.tx_retransmit.push((1_073_741_824, 5, false));
            st.tx_queued = true;
            tbl3.tx_queue.push_back(0);
        }
        let mut tiny12 = [0u8; 12];
        let _ = tbl3.encode_frames_tracked(&mut tiny12);
        // Clear synthetic retransmit entry before resetting.
        if let Some(st) = tbl3.get_mut(0) {
            st.tx_retransmit.clear();
        }

        // on_control_lost for CTRL_MAX_DATA, CTRL_MAX_STREAMS_UNI, and max_stream_data_id.
        let mut lost_pkt = SentPacket::new(1, std::time::Instant::now(), 100, true, true);
        lost_pkt.ctrl_flags = CTRL_MAX_DATA | CTRL_MAX_STREAMS_UNI;
        lost_pkt.max_stream_data_id = Some(0);
        tbl3.on_control_lost(&lost_pkt);
        assert!(tbl3.max_data_to_send.is_some());
        assert!(tbl3.max_streams_uni_to_send.is_some());
        assert!(tbl3.pending_max_stream_data.contains(&0));

        // Reset stream then report lost frame -> hits `if self.tx_reset { return; }`.
        let _ = tbl3.reset_stream(StreamId(0), 0x01);
        tbl3.on_stream_frame_lost(SentStreamFrame { stream_id: 0, offset: 0, len: 5, fin: false });
    }
}
