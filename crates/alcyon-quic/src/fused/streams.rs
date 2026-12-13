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
use crate::fused::varint;

/// Power-of-two capacity of the dense ring-indexed client bidi stream table.
const CLIENT_BIDI_RING_CAP: usize = 128;
const CLIENT_BIDI_RING_MASK: usize = CLIENT_BIDI_RING_CAP - 1;

/// Maximum buffered out-of-order segments per stream.
const MAX_OOO_SEGMENTS: usize = 64;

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
    tx_head: usize,
    tx_sent_off: u64,
    tx_fin: bool,
    tx_fin_sent: bool,
    tx_fin_acked: bool,
    tx_max_data: u64,
    tx_reset: bool,
    tx_queued: bool,
    tx_blocked: bool,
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
            tx_head: 0,
            tx_sent_off: 0,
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
    fn tx_pending(&self) -> &[u8] {
        &self.tx_buf[self.tx_head..]
    }

    #[inline]
    fn rx_complete(&self) -> bool {
        self.rx_fin_delivered || self.rx_reset.is_some()
    }

    #[inline]
    fn tx_complete(&self) -> bool {
        self.tx_fin_acked || self.tx_reset
    }

    #[inline]
    fn is_reapable(&self) -> bool {
        self.rx_complete() && self.tx_complete()
    }

    #[inline]
    fn has_tx_work(&self) -> bool {
        !self.tx_reset && (!self.tx_pending().is_empty() || (self.tx_fin && !self.tx_fin_sent))
    }

    /// Pushes an incoming `STREAM` frame into this stream.
    /// Returns `(new_connection_bytes, became_readable)` or a QUIC transport error code.
    fn on_stream_frame(&mut self, offset: u64, data: &[u8], fin: bool) -> std::result::Result<(u64, bool), u64> {
        if self.rx_reset.is_some() {
            return Ok((0, false));
        }
        let end = offset.checked_add(data.len() as u64).ok_or(ERR_FINAL_SIZE)?;
        if end > self.rx_max_data {
            return Err(ERR_FLOW_CONTROL);
        }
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
            if self.rx_head == self.rx_buf.len() {
                self.rx_buf.clear();
                self.rx_head = 0;
            }
            self.rx_buf.extend_from_slice(slice);
            self.rx_contig_end += slice.len() as u64;
            if !self.rx_ooo.is_empty() {
                self.drain_ooo();
            }
        } else {
            // Out-of-order segment.
            if self.rx_ooo.len() >= MAX_OOO_SEGMENTS {
                return Err(ERR_FLOW_CONTROL);
            }
            let pos = self.rx_ooo.partition_point(|(o, _)| *o < offset);
            self.rx_ooo.insert(pos, (offset, data.to_vec()));
        }

        let has_ready = !self.rx_pending().is_empty()
            || (self.rx_fin_off == Some(self.rx_contig_end) && !self.rx_fin_delivered);
        let notify = has_ready && !self.rx_notified;
        if notify {
            self.rx_notified = true;
        }
        Ok((new_conn_bytes, notify))
    }

    fn drain_ooo(&mut self) {
        while let Some((off, seg)) = self.rx_ooo.first() {
            if *off > self.rx_contig_end {
                break;
            }
            let seg_end = off.saturating_add(seg.len() as u64);
            if seg_end > self.rx_contig_end {
                let skip = usize::try_from(self.rx_contig_end - *off).unwrap_or(seg.len());
                self.rx_buf.extend_from_slice(&seg[skip..]);
                self.rx_contig_end = seg_end;
            }
            self.rx_ooo.remove(0);
        }
    }
}

/// Actions produced by incoming stream / flow-control frames.
#[derive(Default)]
pub struct RxStreamOutcome {
    pub opened: Option<(StreamId, StreamDirection)>,
    pub readable: Option<StreamId>,
    pub stopped: Option<(StreamId, u64)>,
    pub writable: Vec<StreamId>,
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
    /// Pending control frames to emit on the next 1-RTT packet.
    max_data_to_send: Option<u64>,
    max_streams_bidi_to_send: Option<u64>,
    max_streams_uni_to_send: Option<u64>,
    pending_max_stream_data: Vec<u64>,
    pending_resets: Vec<(u64, u64, u64)>,
    pending_stop_sending: Vec<(u64, u64)>,
    /// `(packet_number, stream_id)` for 1-RTT packets that carried a stream FIN.
    pending_fin_acks: Vec<(u64, u64)>,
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
            max_data_to_send: None,
            max_streams_bidi_to_send: None,
            max_streams_uni_to_send: None,
            pending_max_stream_data: Vec::new(),
            pending_resets: Vec::new(),
            pending_stop_sending: Vec::new(),
            pending_fin_acks: Vec::new(),
        }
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
            if is_uni(id) {
                self.completed_client_uni = self.completed_client_uni.saturating_add(1);
                let target = self.completed_client_uni.saturating_add(self.local_uni_window_count);
                if target >= self.local_max_streams_uni.saturating_add(self.local_uni_window_count / 2) {
                    self.local_max_streams_uni = target;
                    self.max_streams_uni_to_send = Some(target);
                }
            } else {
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
        let needs_push = if let Some(st) = self.get_mut(id) {
            if !st.tx_queued {
                st.tx_queued = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        if needs_push {
            self.tx_queue.push_back(id);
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
            if count > self.local_max_streams_uni {
                return Err(ERR_STREAM_LIMIT);
            }
            if count > self.highest_client_uni_count {
                self.highest_client_uni_count = count;
            }
            (self.local_stream_rx_window_uni, 0)
        } else {
            if count > self.local_max_streams_bidi {
                return Err(ERR_STREAM_LIMIT);
            }
            if count > self.highest_client_bidi_count {
                self.highest_client_bidi_count = count;
            }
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
        let Some(st) = self.get_mut(sf.stream_id) else {
            return Err(ERR_STREAM_STATE);
        };
        let (new_bytes, notify) = st.on_stream_frame(sf.offset, sf.data, sf.fin)?;
        let new_total = self.rx_data_highest.saturating_add(new_bytes);
        if new_total > self.rx_max_data {
            return Err(ERR_FLOW_CONTROL);
        }
        self.rx_data_highest = new_total;

        let mut out = RxStreamOutcome::default();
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
        let Some(st) = self.get_mut(stream_id) else {
            return Err(ERR_STREAM_STATE);
        };
        if final_size < st.rx_highest_off {
            return Err(ERR_FINAL_SIZE);
        }
        if let Some(known) = st.rx_fin_off {
            if final_size != known {
                return Err(ERR_FINAL_SIZE);
            }
        }
        let new_bytes = final_size.saturating_sub(st.rx_highest_off);
        st.rx_highest_off = final_size;
        st.rx_reset = Some(error_code);
        st.rx_buf.clear();
        st.rx_head = 0;
        st.rx_ooo.clear();
        let notify = !st.rx_notified;
        st.rx_notified = true;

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
        if let Some(st) = self.get_mut(stream_id) {
            if !st.tx_reset && !st.tx_fin_sent {
                let final_size = st.tx_sent_off;
                st.tx_reset = true;
                st.tx_buf.clear();
                st.tx_head = 0;
                self.pending_resets.push((stream_id, error_code, final_size));
            }
            out.stopped = Some((StreamId(stream_id), error_code));
        }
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
                if st.rx_head == st.rx_buf.len() {
                    st.rx_buf.clear();
                    st.rx_head = 0;
                }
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
        let (written, should_enqueue) = {
            let Some(st) = self.get_mut(id) else {
                return Err(QuicError::StreamClosed);
            };
            if st.tx_reset || st.tx_fin {
                return Err(QuicError::StreamClosed);
            }
            let queued_len = (st.tx_buf.len() - st.tx_head) as u64;
            let stream_avail = st.tx_max_data.saturating_sub(st.tx_sent_off.saturating_add(queued_len));
            // Bound buffered bytes per stream to the stream's flow-control window (plus at least 16 KiB
            // headroom only if peer already granted it) so backpressure propagates cleanly to H3MuxContext.
            let max_accept = usize::try_from(stream_avail.min(conn_avail.max(16384))).unwrap_or(usize::MAX);
            let take = data.len().min(max_accept);
            if take > 0 {
                if st.tx_head == st.tx_buf.len() {
                    st.tx_buf.clear();
                    st.tx_head = 0;
                }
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
        let final_size = {
            let Some(st) = self.get_mut(id) else {
                return Err(QuicError::StreamClosed);
            };
            if st.tx_reset {
                return Ok(());
            }
            st.tx_reset = true;
            st.tx_buf.clear();
            st.tx_head = 0;
            st.tx_sent_off
        };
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
                if s.tx_pending().is_empty() && s.tx_fin && !s.tx_fin_sent {
                    return true;
                }
                if !s.tx_pending().is_empty()
                    && conn_room > 0
                    && s.tx_max_data > s.tx_sent_off
                {
                    return true;
                }
            }
        }
        false
    }

    /// Encodes pending flow-control, reset, stop-sending, and `STREAM` frames directly
    /// into `out`, returning the number of bytes written.
    pub fn encode_frames(&mut self, pn: u64, out: &mut [u8]) -> usize {
        let mut pos = 0usize;

        if let Some(limit) = self.max_data_to_send {
            if let Ok(n) = encode_frame(&Frame::MaxData(limit), &mut out[pos..]) {
                pos += n;
                self.max_data_to_send = None;
            }
        }
        if let Some(limit) = self.max_streams_bidi_to_send {
            if let Ok(n) = encode_frame(&Frame::MaxStreams { bidi: true, max_streams: limit }, &mut out[pos..]) {
                pos += n;
                self.max_streams_bidi_to_send = None;
            }
        }
        if let Some(limit) = self.max_streams_uni_to_send {
            if let Ok(n) = encode_frame(&Frame::MaxStreams { bidi: false, max_streams: limit }, &mut out[pos..]) {
                pos += n;
                self.max_streams_uni_to_send = None;
            }
        }

        while let Some(id) = self.pending_max_stream_data.last().copied() {
            let limit = self.get_mut(id).map(|s| s.rx_max_data);
            if let Some(max_data) = limit {
                if let Ok(n) = encode_frame(&Frame::MaxStreamData { stream_id: id, max_data }, &mut out[pos..]) {
                    pos += n;
                    self.pending_max_stream_data.pop();
                } else {
                    break;
                }
            } else {
                self.pending_max_stream_data.pop();
            }
        }

        while let Some(&(stream_id, error_code, final_size)) = self.pending_resets.last() {
            if let Ok(n) = encode_frame(
                &Frame::ResetStream { stream_id, error_code, final_size },
                &mut out[pos..],
            ) {
                pos += n;
                self.pending_resets.pop();
            } else {
                break;
            }
        }

        while let Some(&(stream_id, error_code)) = self.pending_stop_sending.last() {
            if let Ok(n) = encode_frame(&Frame::StopSending { stream_id, error_code }, &mut out[pos..]) {
                pos += n;
                self.pending_stop_sending.pop();
            } else {
                break;
            }
        }

        // Round-robin STREAM framing directly into `out[pos..]`.
        let rounds = self.tx_queue.len();
        for _ in 0..rounds {
            let rem = out.len().saturating_sub(pos);
            if rem < 12 {
                break;
            }
            let Some(id) = self.tx_queue.pop_front() else {
                break;
            };
            let conn_room = self.tx_max_data.saturating_sub(self.tx_data_sent);
            let mut keep_in_queue = false;
            let mut fin_sent_now = false;
            let mut bytes_sent = 0usize;

            if let Some(st) = self.get_mut(id) {
                st.tx_queued = false;
                if !st.tx_reset {
                    let pending_len = st.tx_buf.len() - st.tx_head;
                    let stream_room = st.tx_max_data.saturating_sub(st.tx_sent_off);
                    let fc_room = usize::try_from(conn_room.min(stream_room)).unwrap_or(usize::MAX);

                    // Compute exact STREAM header size (type + stream_id + optional offset + len varint).
                    let hdr_base = 1
                        + varint::encoded_len(id).unwrap_or(8)
                        + if st.tx_sent_off > 0 { varint::encoded_len(st.tx_sent_off).unwrap_or(8) } else { 0 };
                    // Reserve 2 bytes for the length varint (always enough for <= 16383-byte UDP payload).
                    let payload_cap = rem.saturating_sub(hdr_base + 2);
                    let take = pending_len.min(fc_room).min(payload_cap);
                    let fin = st.tx_fin && !st.tx_fin_sent && take == pending_len;

                    if take > 0 || fin {
                        let data = &st.tx_buf[st.tx_head..st.tx_head + take];
                        let frame = Frame::Stream(StreamFrame {
                            stream_id: id,
                            offset: st.tx_sent_off,
                            fin,
                            has_len: true,
                            data,
                        });
                        if let Ok(n) = encode_frame(&frame, &mut out[pos..]) {
                            pos += n;
                            st.tx_head += take;
                            st.tx_sent_off += take as u64;
                            bytes_sent = take;
                            if st.tx_head == st.tx_buf.len() {
                                st.tx_buf.clear();
                                st.tx_head = 0;
                            }
                            if fin {
                                st.tx_fin_sent = true;
                                fin_sent_now = true;
                            }
                        }
                    } else if pending_len > 0 && fc_room == 0 {
                        st.tx_blocked = true;
                    }

                    if st.has_tx_work() {
                        st.tx_queued = true;
                        keep_in_queue = true;
                    }
                }
            }

            if bytes_sent > 0 {
                self.tx_data_sent = self.tx_data_sent.saturating_add(bytes_sent as u64);
            }
            if fin_sent_now {
                self.pending_fin_acks.push((pn, id));
            }
            if keep_in_queue {
                self.tx_queue.push_back(id);
            }
        }

        pos
    }

    /// Processes a received 1-RTT `ACK` frame, returning stream IDs whose FIN was just acknowledged.
    pub fn on_app_ack(&mut self, ack: &crate::fused::frame::AckFrame<'_>) -> Vec<StreamId> {
        if self.pending_fin_acks.is_empty() {
            return Vec::new();
        }
        let mut finished = Vec::new();
        let mut i = 0;
        while i < self.pending_fin_acks.len() {
            let (pn, sid) = self.pending_fin_acks[i];
            if ack.ranges().any(|(s, e)| pn >= s && pn <= e) {
                self.pending_fin_acks.swap_remove(i);
                if let Some(st) = self.get_mut(sid) {
                    st.tx_fin_acked = true;
                }
                self.remove_if_reapable(sid);
                finished.push(StreamId(sid));
            } else {
                i += 1;
            }
        }
        finished
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fused::frame::AckFrame;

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
        let written = tbl.encode_frames(7, &mut wire);
        assert!(written > 0);
        assert!(!tbl.has_pending_tx());

        let ack = AckFrame {
            largest_acked: 7,
            ack_delay: 0,
            first_ack_range: 0,
            range_count: 0,
            ranges_bytes: &[],
            ecn: None,
        };
        let finished = tbl.on_app_ack(&ack);
        assert_eq!(finished, vec![StreamId(0)]);
        // Slot should be reaped now.
        assert!(tbl.client_bidi[0].is_none());
    }
}
