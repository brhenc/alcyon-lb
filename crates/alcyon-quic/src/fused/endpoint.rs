// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `FusedEndpoint`: Alcyon's own QUIC v1 server endpoint (Q-2 handshake skeleton).
//!
//! Covers:
//! - Direct O(1) CID slab routing (8-byte masked `(slot, gen)` server CIDs).
//! - Initial, Handshake, and minimal 1-RTT (`HANDSHAKE_DONE` / `ACK`) packet spaces.
//! - `CRYPTO` reassembly into `rustls24::quic::ServerHandshake`.
//! - Transport parameters encode/decode and RFC 9000 §8.1 anti-amplification budget.
//! - `quic-force-retry` and `tune.quic.fe.sec.retry-threshold` with stateless Retry tokens.
//! - No 0-RTT, no connection migration, no GSO, no ECN.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alcyon_tls::provider;
use alcyon_tls::tcp::BindTls;
use rustls24::quic as rq;

use crate::config::{QuicConfig, RETRY_TOKEN_LIFETIME};
use crate::connection::{ConnHandle, ConnectionId, ReadStreamResult, StreamDirection, StreamId};
use crate::crypto::{ResetKey, TokenKey};
use crate::endpoint::{AckTotals, ConnInfo, ConnPhase};
use crate::error::{QuicError, Result};
use crate::fused::crypto_stream::{CryptoRecvBuf, CryptoSendBuf, FusedTls};
use crate::fused::frame::{encode_ack, encode_frame, Frame, FrameIter};
use crate::fused::header::{
    encode_long_header, encode_short_header, parse_header, LongPacketType, PacketHeader,
    QUIC_VERSION_1,
};
use crate::fused::params::TransportParams;
use crate::fused::protect::{
    decrypt_after_hp, encode_pn_len, initial_keys_v1, open_in_place, remove_header_protection,
    seal_in_place,
};
use crate::fused::retry::build_retry_packet;
use crate::fused::streams::StreamTable;
use crate::transport::{DatagramOutcome, QuicTransport, TransportEvent, Transmit};

/// Fixed length of server-generated Connection IDs encoding `(slot_idx, gen)`.
const SCID_LEN: usize = 8;

/// Minimum client Initial datagram size required by RFC 9000 §14.1.
const MIN_INITIAL_DGRAM_LEN: usize = 1200;

/// AEAD tag length for QUIC v1 ciphersuites (AES-GCM / ChaCha20-Poly1305).
const AEAD_TAG_LEN: usize = 16;

/// Maximum PTO backoff exponent before giving up to idle timeout.
const MAX_PTO_COUNT: u32 = 6;

/// QUIC transport error codes (RFC 9000 §20.1).
const ERR_NO_ERROR: u64 = 0x00;
const ERR_PROTOCOL_VIOLATION: u64 = 0x0a;
const ERR_TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
const ERR_CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;

/// Compact set of received packet numbers for generating ACK frames.
#[derive(Default)]
struct AckTracker {
    /// Sorted, non-overlapping inclusive ranges `(start, end)` in ascending order.
    ranges: Vec<(u64, u64)>,
    largest: Option<u64>,
    ack_needed: bool,
}

impl AckTracker {
    /// Records `pn`. Returns `true` if `pn` is new, `false` if duplicate.
    fn record(&mut self, pn: u64) -> bool {
        for &(s, e) in &self.ranges {
            if pn >= s && pn <= e {
                return false;
            }
        }
        self.largest = Some(self.largest.map_or(pn, |l| l.max(pn)));
        self.ranges.push((pn, pn));
        self.ranges.sort_unstable_by_key(|r| r.0);
        // Merge adjacent/overlapping ranges.
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.ranges.len());
        for (s, e) in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1.saturating_add(1) {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        // Keep the highest 32 ranges (plenty for handshake/ACK frames).
        if merged.len() > 32 {
            let excess = merged.len() - 32;
            merged.drain(..excess);
        }
        self.ranges = merged;
        true
    }

    /// Encodes an ACK frame into `out`, returning bytes written.
    fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let &(hi_start, hi_end) = self.ranges.last()?;
        let first_range = hi_end - hi_start;
        let mut additional = Vec::with_capacity(self.ranges.len().saturating_sub(1));
        let mut prev_start = hi_start;
        for &(s, e) in self.ranges[..self.ranges.len() - 1].iter().rev() {
            let gap = prev_start.checked_sub(e)?.checked_sub(2)?;
            let range_len = e - s;
            additional.push((gap, range_len));
            prev_start = s;
        }
        encode_ack(hi_end, 0, first_range, &additional, None, out).ok()
    }
}

/// One QUIC packet number space (Initial, Handshake, or 1-RTT Application Data).
struct PacketSpace {
    keys: Option<rq::Keys>,
    next_tx_pn: u64,
    largest_acked: Option<u64>,
    rx_acks: AckTracker,
    crypto_rx: CryptoRecvBuf,
    crypto_tx: CryptoSendBuf,
    discarded: bool,
}

impl Default for PacketSpace {
    fn default() -> Self {
        Self {
            keys: None,
            next_tx_pn: 0,
            largest_acked: None,
            rx_acks: AckTracker::default(),
            crypto_rx: CryptoRecvBuf::default(),
            crypto_tx: CryptoSendBuf::default(),
            discarded: false,
        }
    }
}

/// Immediate outbound datagram queued by the endpoint (e.g. stateless Retry).
struct PendingDatagram {
    destination: SocketAddr,
    src_ip: Option<IpAddr>,
    data: Vec<u8>,
}

/// Pending `CONNECTION_CLOSE` to emit before dropping the connection.
struct PendingClose {
    error_code: u64,
    application: bool,
    reason: Vec<u8>,
}

/// One live QUIC connection inside [`FusedEndpoint`]'s slab.
struct FusedConn {
    handle: ConnHandle,
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    odcid: ConnectionId,
    scid: ConnectionId,
    dcid: ConnectionId,
    /// Validated peer address (Retry token accepted or Handshake packet decrypted).
    address_validated: bool,
    /// Total datagram bytes received from this peer (for anti-amplification budget).
    bytes_received: u64,
    /// Total datagram bytes sent to this peer (for anti-amplification budget).
    bytes_sent: u64,
    /// Negotiated max UDP payload size.
    max_udp_payload: usize,
    /// Negotiated idle timeout.
    idle_timeout: Option<Duration>,
    idle_deadline: Option<Instant>,
    /// PTO retransmission timer for handshake / `HANDSHAKE_DONE`.
    pto_deadline: Option<Instant>,
    pto_count: u32,
    /// Packet spaces.
    initial: PacketSpace,
    handshake: PacketSpace,
    app: PacketSpace,
    /// TLS 1.3 handshake state.
    tls: FusedTls,
    /// Whether client transport parameters have been validated.
    peer_params_validated: bool,
    /// Whether `HandshakeComplete` has been emitted.
    handshake_complete: bool,
    /// Whether `HANDSHAKE_DONE` needs to be transmitted in 1-RTT.
    handshake_done_queued: bool,
    handshake_done_pn: Option<u64>,
    handshake_done_acked: bool,
    /// Pending `CONNECTION_CLOSE` frame.
    closing: Option<PendingClose>,
    /// Whether `ConnectionClosed` has been emitted.
    reported_closed: bool,
    /// 1-RTT stream state and flow-control coordinator (Q-3).
    streams: StreamTable,
    /// RFC 9001 §6 1-RTT key-update state.
    app_secrets: Option<rq::Secrets>,
    app_key_phase: bool,
    app_prev_remote: Option<Box<dyn rq::PacketKey>>,
    app_next_keys: Option<rq::PacketKeySet>,
}

impl FusedConn {
    fn send_budget(&self, factor: u64) -> usize {
        if self.address_validated {
            return usize::MAX;
        }
        let limit = self.bytes_received.saturating_mul(factor);
        usize::try_from(limit.saturating_sub(self.bytes_sent)).unwrap_or(usize::MAX)
    }

    fn has_pending_tx(&self) -> bool {
        if self.closing.is_some() {
            return true;
        }
        if !self.initial.discarded
            && self.initial.keys.is_some()
            && (self.initial.crypto_tx.has_unsent() || self.initial.rx_acks.ack_needed)
        {
            return true;
        }
        if !self.handshake.discarded
            && self.handshake.keys.is_some()
            && (self.handshake.crypto_tx.has_unsent() || self.handshake.rx_acks.ack_needed)
        {
            return true;
        }
        if self.app.keys.is_some()
            && (self.handshake_done_queued
                || self.app.crypto_tx.has_unsent()
                || self.app.rx_acks.ack_needed
                || self.streams.has_pending_tx())
        {
            return true;
        }
        false
    }

    fn needs_pto(&self) -> bool {
        (!self.initial.discarded && self.initial.crypto_tx.has_unacked())
            || (!self.handshake.discarded && self.handshake.crypto_tx.has_unacked())
            || (self.handshake_done_pn.is_some() && !self.handshake_done_acked)
    }

    fn arm_pto(&mut self, now: Instant, initial_rtt: Duration) {
        if self.needs_pto() {
            let shift = self.pto_count.min(MAX_PTO_COUNT);
            let pto = initial_rtt.saturating_mul(3).saturating_mul(1u32 << shift);
            self.pto_deadline = Some(now + pto);
        } else {
            self.pto_deadline = None;
            self.pto_count = 0;
        }
    }

    fn next_timeout(&self) -> Option<Instant> {
        match (self.pto_deadline, self.idle_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

/// One slot in the direct CID slab.
#[derive(Default)]
struct Slot {
    gen: u32,
    live: Option<FusedConn>,
}

/// Alcyon's fused QUIC v1 server endpoint (Q-2 handshake skeleton).
pub struct FusedEndpoint {
    config: QuicConfig,
    bind: Arc<BindTls>,
    token_key: TokenKey,
    reset_key: ResetKey,
    /// Per-endpoint random XOR mask for 8-byte slab-encoded server CIDs.
    cid_mask: [u8; SCID_LEN],
    /// Monotonic epoch for Retry token timestamps.
    epoch: Instant,
    /// Direct CID slab: indexed by `ConnHandle::index()`.
    slots: Vec<Slot>,
    free_slots: Vec<u32>,
    /// Lookup for client Initial retransmissions (keyed by client's original DCID).
    /// Removed as soon as the connection's Initial space is discarded.
    initial_dcids: HashMap<ConnectionId, ConnHandle>,
    /// Live slot indices.
    active_handles: Vec<u32>,
    /// Immediate outbound datagrams (e.g. Retry).
    pending_transmits: VecDeque<PendingDatagram>,
    /// Queued transport events for `QuicListener`.
    event_queue: VecDeque<TransportEvent>,
    /// Shared half-open connection counter (unvalidated peer addresses).
    half_open: Option<Arc<AtomicU64>>,
    local_half_open: u64,
    /// Reusable buffer for in-place packet decryption.
    rx_scratch: Vec<u8>,
    /// Whether new connections are accepted (false during soft stop).
    accepting: bool,
    /// Cached earliest timeout across active connections.
    next_timeout: Option<Instant>,
    /// Diagnostic counter matching `QuicEndpoint::transmit_polls`.
    transmit_polls: u64,
}

impl FusedEndpoint {
    /// Creates a new [`FusedEndpoint`] for a `bind ... quic ssl` listener.
    ///
    /// # Errors
    /// Returns [`QuicError`] if random key material cannot be generated.
    pub fn new(
        config: QuicConfig,
        bind: Arc<BindTls>,
        half_open: Option<Arc<AtomicU64>>,
    ) -> Result<Self> {
        let token_key = TokenKey::new().map_err(QuicError::Tls)?;
        let reset_key = ResetKey::new().map_err(QuicError::Tls)?;
        let mut cid_mask = [0u8; SCID_LEN];
        provider::fill_random(provider::active(), &mut cid_mask)
            .map_err(|e| QuicError::Tls(format!("QUIC CID mask: {e:?}")))?;
        Ok(Self {
            config,
            bind,
            token_key,
            reset_key,
            cid_mask,
            epoch: Instant::now(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            initial_dcids: HashMap::new(),
            active_handles: Vec::new(),
            pending_transmits: VecDeque::new(),
            event_queue: VecDeque::new(),
            half_open,
            local_half_open: 0,
            rx_scratch: Vec::with_capacity(2048),
            accepting: true,
            next_timeout: None,
            transmit_polls: 0,
        })
    }

    #[allow(clippy::panic)]
    fn initial_suite() -> rq::Suite {
        rq::Suite::try_from(provider::quic_initial_suite(provider::active()))
            .unwrap_or_else(|_| panic!("initial QUIC suite missing"))
    }

    fn encode_scid(&self, idx: u32, gen: u32) -> ConnectionId {
        let mut raw = [0u8; SCID_LEN];
        raw[0..4].copy_from_slice(&idx.to_be_bytes());
        raw[4..8].copy_from_slice(&gen.to_be_bytes());
        for (b, m) in raw.iter_mut().zip(self.cid_mask) {
            *b ^= m;
        }
        ConnectionId::new(&raw)
    }

    fn decode_scid(&self, dcid: &[u8]) -> Option<ConnHandle> {
        if dcid.len() != SCID_LEN {
            return None;
        }
        let mut raw = [0u8; SCID_LEN];
        for (i, &b) in dcid.iter().enumerate() {
            raw[i] = b ^ self.cid_mask[i];
        }
        let idx = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let gen = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let slot = self.slots.get(idx as usize)?;
        if slot.gen == gen && slot.live.is_some() {
            Some(ConnHandle::new(idx, gen))
        } else {
            None
        }
    }

    fn half_open_count(&self) -> u64 {
        self.half_open
            .as_ref()
            .map_or(self.local_half_open, |c| c.load(Ordering::Relaxed))
    }

    fn inc_half_open(&mut self) {
        self.local_half_open = self.local_half_open.saturating_add(1);
        if let Some(c) = &self.half_open {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn dec_half_open(&mut self) {
        self.local_half_open = self.local_half_open.saturating_sub(1);
        if let Some(c) = &self.half_open {
            let _ = c.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
        }
    }

    fn conn_mut(&mut self, handle: ConnHandle) -> Option<&mut FusedConn> {
        let slot = self.slots.get_mut(handle.index())?;
        if slot.gen == handle.generation() {
            slot.live.as_mut()
        } else {
            None
        }
    }

    fn conn_ref(&self, handle: ConnHandle) -> Option<&FusedConn> {
        let slot = self.slots.get(handle.index())?;
        if slot.gen == handle.generation() {
            slot.live.as_ref()
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn alloc_connection(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        pkt_dcid: ConnectionId,
        odcid: ConnectionId,
        peer_scid: ConnectionId,
        rscid: Option<ConnectionId>,
        address_validated: bool,
    ) -> ConnHandle {
        let idx = if let Some(idx) = self.free_slots.pop() {
            idx
        } else {
            let idx = u32::try_from(self.slots.len()).unwrap_or(u32::MAX);
            self.slots.push(Slot::default());
            idx
        };
        let gen = {
            let slot = &mut self.slots[idx as usize];
            slot.gen = slot.gen.wrapping_add(1);
            slot.gen
        };
        let handle = ConnHandle::new(idx, gen);
        let scid = self.encode_scid(idx, gen);

        let reset_token = self.reset_key.reset_token(scid.as_bytes());
        let tp = TransportParams::for_server(&self.config, odcid, scid, rscid, reset_token);
        let streams = StreamTable::new(&tp);
        let tls = FusedTls::new(&self.bind, tp.encode());

        let suite = Self::initial_suite();
        let initial_keys = initial_keys_v1(&suite, pkt_dcid.as_bytes(), rq::Side::Server);
        let mut initial = PacketSpace::default();
        initial.keys = Some(initial_keys);

        let idle_timeout = self.config.max_idle_timeout;
        let conn = FusedConn {
            handle,
            remote,
            local_ip,
            odcid,
            scid,
            dcid: peer_scid,
            address_validated,
            bytes_received: 0,
            bytes_sent: 0,
            max_udp_payload: usize::from(self.config.initial_mtu.max(1200)),
            idle_timeout,
            idle_deadline: idle_timeout.map(|d| now + d),
            pto_deadline: None,
            pto_count: 0,
            initial,
            handshake: PacketSpace::default(),
            app: PacketSpace::default(),
            tls,
            peer_params_validated: false,
            handshake_complete: false,
            handshake_done_queued: false,
            handshake_done_pn: None,
            handshake_done_acked: false,
            closing: None,
            reported_closed: false,
            streams,
            app_secrets: None,
            app_key_phase: false,
            app_prev_remote: None,
            app_next_keys: None,
        };

        self.slots[idx as usize].live = Some(conn);
        self.active_handles.push(idx);
        self.initial_dcids.insert(pkt_dcid, handle);
        if !address_validated {
            self.inc_half_open();
        }
        self.event_queue.push_back(TransportEvent::NewConnection {
            conn: handle,
            id: odcid,
            remote,
        });
        handle
    }

    fn remove_connection(&mut self, handle: ConnHandle, error_code: u64, reason: Vec<u8>) {
        let Some(slot) = self.slots.get_mut(handle.index()) else {
            return;
        };
        if slot.gen != handle.generation() {
            return;
        }
        let Some(conn) = slot.live.take() else {
            return;
        };
        self.initial_dcids.retain(|_, h| *h != handle);
        self.active_handles.retain(|&i| i != handle.index() as u32);
        self.free_slots.push(handle.index() as u32);
        if !conn.address_validated {
            self.dec_half_open();
        }
        if !conn.reported_closed {
            self.event_queue.push_back(TransportEvent::ConnectionClosed {
                conn: handle,
                error_code,
                reason,
            });
        }
    }

    fn now_secs(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs()
    }

    fn send_retry(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        client_scid: &[u8],
        client_dcid: &[u8],
    ) {
        let mut rscid = [0u8; SCID_LEN];
        if provider::fill_random(provider::active(), &mut rscid).is_err() {
            return;
        }
        let suite = Self::initial_suite();
        let mut buf = [0u8; 256];
        let Some(n) = build_retry_packet(
            &suite,
            &self.token_key,
            self.now_secs(now),
            remote.ip(),
            client_scid,
            client_dcid,
            &rscid,
            &mut buf,
        ) else {
            return;
        };
        self.pending_transmits.push_back(PendingDatagram {
            destination: remote,
            src_ip: local_ip,
            data: buf[..n].to_vec(),
        });
    }

    fn process_frames(
        &mut self,
        handle: ConnHandle,
        level: u8,
        payload: &[u8],
        now: Instant,
    ) {
        let mut ack_eliciting = false;
        let mut crypto_pushed = false;
        let mut peer_closed: Option<(u64, Vec<u8>)> = None;
        let mut protocol_err: Option<(u64, &'static str)> = None;

        let iter = FrameIter::new(payload);
        for item in iter {
            let Ok(frame) = item else {
                protocol_err = Some((ERR_PROTOCOL_VIOLATION, "malformed frame"));
                break;
            };
            match frame {
                Frame::Padding { .. } => {}
                Frame::Ping => {
                    ack_eliciting = true;
                }
                Frame::Ack(ack) => {
                    let initial_rtt = self.config.initial_rtt;
                    let mut fin_acked = Vec::new();
                    if let Some(conn) = self.conn_mut(handle) {
                        let sp = match level {
                            0 => &mut conn.initial,
                            1 => &mut conn.handshake,
                            _ => &mut conn.app,
                        };
                        sp.largest_acked = Some(
                            sp.largest_acked
                                .map_or(ack.largest_acked, |l| l.max(ack.largest_acked)),
                        );
                        if level == 0 || level == 1 {
                            sp.crypto_tx.mark_acked();
                        } else {
                            if let Some(done_pn) = conn.handshake_done_pn {
                                if ack.largest_acked >= done_pn {
                                    conn.handshake_done_acked = true;
                                }
                            }
                            fin_acked = conn.streams.on_app_ack(&ack);
                        }
                        conn.arm_pto(now, initial_rtt);
                    }
                    for stream_id in fin_acked {
                        self.event_queue.push_back(TransportEvent::StreamFinished { conn: handle, stream_id });
                    }
                }
                Frame::Crypto { offset, data } => {
                    ack_eliciting = true;
                    if let Some(conn) = self.conn_mut(handle) {
                        let ok = match level {
                            0 => conn.initial.crypto_rx.push(offset, data),
                            1 => conn.handshake.crypto_rx.push(offset, data),
                            _ => conn.app.crypto_rx.push(offset, data),
                        };
                        if !ok {
                            protocol_err = Some((ERR_CRYPTO_BUFFER_EXCEEDED, "crypto buffer exceeded"));
                            break;
                        }
                        crypto_pushed = true;
                    }
                }
                Frame::Stream(sf) if level == 2 => {
                    ack_eliciting = true;
                    let res = self.conn_mut(handle).map(|c| c.streams.on_stream(sf));
                    match res {
                        Some(Ok(out)) => {
                            if let Some((stream_id, dir)) = out.opened {
                                self.event_queue.push_back(TransportEvent::StreamOpened {
                                    conn: handle,
                                    stream_id,
                                    dir,
                                });
                            }
                            if let Some(stream_id) = out.readable {
                                self.event_queue.push_back(TransportEvent::StreamReadable {
                                    conn: handle,
                                    stream_id,
                                });
                            }
                        }
                        Some(Err(code)) => {
                            protocol_err = Some((code, "stream error"));
                            break;
                        }
                        None => {}
                    }
                }
                Frame::ResetStream { stream_id, error_code, final_size } if level == 2 => {
                    ack_eliciting = true;
                    let res = self
                        .conn_mut(handle)
                        .map(|c| c.streams.on_reset_stream(stream_id, error_code, final_size));
                    match res {
                        Some(Ok(out)) => {
                            if let Some((sid, dir)) = out.opened {
                                self.event_queue.push_back(TransportEvent::StreamOpened {
                                    conn: handle,
                                    stream_id: sid,
                                    dir,
                                });
                            }
                            if let Some(sid) = out.readable {
                                self.event_queue.push_back(TransportEvent::StreamReadable {
                                    conn: handle,
                                    stream_id: sid,
                                });
                            }
                        }
                        Some(Err(code)) => {
                            protocol_err = Some((code, "reset_stream error"));
                            break;
                        }
                        None => {}
                    }
                }
                Frame::StopSending { stream_id, error_code } if level == 2 => {
                    ack_eliciting = true;
                    let res = self
                        .conn_mut(handle)
                        .map(|c| c.streams.on_stop_sending(stream_id, error_code));
                    match res {
                        Some(Ok(out)) => {
                            if let Some((sid, code)) = out.stopped {
                                self.event_queue.push_back(TransportEvent::StreamStopped {
                                    conn: handle,
                                    stream_id: sid,
                                    error_code: code,
                                });
                            }
                        }
                        Some(Err(code)) => {
                            protocol_err = Some((code, "stop_sending error"));
                            break;
                        }
                        None => {}
                    }
                }
                Frame::MaxData(limit) if level == 2 => {
                    ack_eliciting = true;
                    let wake = self
                        .conn_mut(handle)
                        .map(|c| c.streams.on_max_data(limit))
                        .unwrap_or_default();
                    for stream_id in wake {
                        self.event_queue.push_back(TransportEvent::StreamWritable { conn: handle, stream_id });
                    }
                }
                Frame::MaxStreamData { stream_id, max_data } if level == 2 => {
                    ack_eliciting = true;
                    let wake = self
                        .conn_mut(handle)
                        .and_then(|c| c.streams.on_max_stream_data(stream_id, max_data));
                    if let Some(sid) = wake {
                        self.event_queue.push_back(TransportEvent::StreamWritable { conn: handle, stream_id: sid });
                    }
                }
                Frame::MaxStreams { bidi, max_streams } if level == 2 => {
                    ack_eliciting = true;
                    if let Some(conn) = self.conn_mut(handle) {
                        conn.streams.on_max_streams(bidi, max_streams);
                    }
                }
                Frame::ConnectionClose(cc) => {
                    peer_closed = Some((cc.error_code, cc.reason.to_vec()));
                    break;
                }
                _ => {
                    ack_eliciting = true;
                }
            }
        }

        if let Some((code, reason)) = peer_closed {
            self.remove_connection(handle, code, reason);
            return;
        }
        if let Some((code, reason)) = protocol_err {
            if let Some(conn) = self.conn_mut(handle) {
                conn.closing = Some(PendingClose {
                    error_code: code,
                    application: false,
                    reason: reason.as_bytes().to_vec(),
                });
            }
            return;
        }

        if ack_eliciting {
            if let Some(conn) = self.conn_mut(handle) {
                match level {
                    0 => conn.initial.rx_acks.ack_needed = true,
                    1 => conn.handshake.rx_acks.ack_needed = true,
                    _ => conn.app.rx_acks.ack_needed = true,
                }
            }
        }

        if crypto_pushed {
            self.drive_tls(handle, level, now);
        }
    }

    fn drive_tls(&mut self, handle: ConnHandle, level: u8, now: Instant) {
        let ready = {
            let Some(conn) = self.conn_mut(handle) else {
                return;
            };
            match level {
                0 => conn.initial.crypto_rx.take_ready(),
                1 => conn.handshake.crypto_rx.take_ready(),
                _ => conn.app.crypto_rx.take_ready(),
            }
        };
        if ready.is_empty() {
            return;
        }

        let initial_rtt = self.config.initial_rtt;
        let mut completed_event: Option<TransportEvent> = None;
        let mut discard_initial_cid = false;

        if let Some(conn) = self.conn_mut(handle) {
            match conn.tls.read_crypto(&ready) {
                Ok(step) => {
                    conn.initial.crypto_tx.push(&step.initial_crypto);
                    conn.handshake.crypto_tx.push(&step.handshake_crypto);
                    conn.app.crypto_tx.push(&step.one_rtt_crypto);

                    if let Some(keys) = step.handshake_keys {
                        conn.handshake.keys = Some(keys);
                    }
                    if let Some(keys) = step.one_rtt_keys {
                        conn.app.keys = Some(keys);
                    }
                    if let Some(secrets) = step.one_rtt_next {
                        conn.app_secrets = Some(secrets);
                    }

                    if !conn.peer_params_validated {
                        if let Some(raw_tp) = conn.tls.peer_transport_params() {
                            match TransportParams::decode_client(raw_tp) {
                                Ok(tp) => {
                                    if tp.initial_source_connection_id != Some(conn.dcid) {
                                        conn.closing = Some(PendingClose {
                                            error_code: ERR_TRANSPORT_PARAMETER_ERROR,
                                            application: false,
                                            reason: b"initial_source_connection_id mismatch".to_vec(),
                                        });
                                        return;
                                    }
                                    conn.peer_params_validated = true;
                                    conn.streams.apply_peer_params(&tp);
                                    let peer_mtu = usize::try_from(tp.max_udp_payload_size)
                                        .unwrap_or(1200)
                                        .clamp(1200, 65527);
                                    conn.max_udp_payload = conn.max_udp_payload.min(peer_mtu);
                                    if tp.max_idle_timeout_ms > 0 {
                                        let peer_idle = Duration::from_millis(tp.max_idle_timeout_ms);
                                        conn.idle_timeout = Some(match conn.idle_timeout {
                                            Some(local) => local.min(peer_idle),
                                            None => peer_idle,
                                        });
                                        conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
                                    }
                                }
                                Err(_) => {
                                    conn.closing = Some(PendingClose {
                                        error_code: ERR_TRANSPORT_PARAMETER_ERROR,
                                        application: false,
                                        reason: b"invalid transport parameters".to_vec(),
                                    });
                                    return;
                                }
                            }
                        }
                    }

                    if step.completed && !conn.handshake_complete {
                        conn.handshake_complete = true;
                        conn.handshake_done_queued = true;
                        conn.initial.discarded = true;
                        conn.initial.keys = None;
                        discard_initial_cid = true;
                        completed_event = Some(TransportEvent::HandshakeComplete {
                            conn: handle,
                            alpn: conn.tls.alpn(),
                            server_name: conn.tls.server_name(),
                        });
                    }
                    conn.arm_pto(now, initial_rtt);
                }
                Err(fail) => {
                    conn.closing = Some(PendingClose {
                        error_code: fail.code,
                        application: false,
                        reason: fail.reason.into_bytes(),
                    });
                }
            }
        }

        if discard_initial_cid {
            self.initial_dcids.retain(|_, h| *h != handle);
        }
        if let Some(ev) = completed_event {
            self.event_queue.push_back(ev);
        }
    }

    fn build_conn_datagram(&mut self, handle: ConnHandle, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        let factor = self.config.anti_amplification_factor;
        let initial_rtt = self.config.initial_rtt;
        let conn = self.conn_mut(handle)?;
        if !conn.has_pending_tx() {
            return None;
        }
        let budget = conn.send_budget(factor);
        let max_dgram = conn.max_udp_payload.min(buf.len()).min(budget);
        if max_dgram < 64 {
            return None;
        }

        let mut pos = 0usize;

        // If closing, emit a single CONNECTION_CLOSE in the highest available space.
        if let Some(close) = conn.closing.take() {
            let written = encode_close_packet(conn, &close, &mut buf[..max_dgram]);
            let destination = conn.remote;
            let src_ip = conn.local_ip;
            if let Some(n) = written {
                conn.bytes_sent = conn.bytes_sent.saturating_add(n as u64);
                let tx = Transmit {
                    destination,
                    src_ip,
                    size: n,
                    segment_size: None,
                    ecn: None,
                };
                self.remove_connection(handle, close.error_code, close.reason);
                return Some(tx);
            }
            self.remove_connection(handle, close.error_code, close.reason);
            return None;
        }

        // 1. Initial packet (ACK + CRYPTO).
        if !conn.initial.discarded
            && conn.initial.keys.is_some()
            && (conn.initial.crypto_tx.has_unsent() || conn.initial.rx_acks.ack_needed)
        {
            if let Some(n) = encode_long_packet(
                LongPacketType::Initial,
                conn.dcid.as_bytes(),
                conn.scid.as_bytes(),
                &mut conn.initial,
                &mut buf[pos..max_dgram],
            ) {
                pos += n;
            }
        }

        // 2. Handshake packet (ACK + CRYPTO), coalesced if room remains.
        if !conn.handshake.discarded
            && conn.handshake.keys.is_some()
            && (conn.handshake.crypto_tx.has_unsent() || conn.handshake.rx_acks.ack_needed)
            && max_dgram.saturating_sub(pos) >= 64
        {
            if let Some(n) = encode_long_packet(
                LongPacketType::Handshake,
                conn.dcid.as_bytes(),
                conn.scid.as_bytes(),
                &mut conn.handshake,
                &mut buf[pos..max_dgram],
            ) {
                pos += n;
            }
        }

        // 3. 1-RTT packet (HANDSHAKE_DONE + ACK + control + STREAM), coalesced if room remains.
        if conn.app.keys.is_some()
            && (conn.handshake_done_queued
                || conn.app.crypto_tx.has_unsent()
                || conn.app.rx_acks.ack_needed
                || conn.streams.has_pending_tx())
            && max_dgram.saturating_sub(pos) >= 48
        {
            if let Some((n, sent_done_pn)) = encode_short_packet(
                conn.dcid.as_bytes(),
                &mut conn.app,
                &mut conn.streams,
                conn.app_key_phase,
                conn.handshake_done_queued,
                &mut buf[pos..max_dgram],
            ) {
                pos += n;
                if let Some(pn) = sent_done_pn {
                    conn.handshake_done_queued = false;
                    conn.handshake_done_pn = Some(pn);
                }
            }
        }

        if pos == 0 {
            return None;
        }

        conn.bytes_sent = conn.bytes_sent.saturating_add(pos as u64);
        conn.arm_pto(now, initial_rtt);
        Some(Transmit {
            destination: conn.remote,
            src_ip: conn.local_ip,
            size: pos,
            segment_size: None,
            ecn: None,
        })
    }

    // --- Helper methods matching QuicEndpoint surface used by QuicListener ---

    /// Deferred initials are not used in Q-2 (`FusedEndpoint` accepts immediately).
    #[must_use]
    pub const fn has_deferred(&self) -> bool {
        false
    }

    /// Deferred initials are not used in Q-2.
    pub const fn accept_deferred(&mut self, _now: Instant) -> bool {
        false
    }

    /// Soft-stop pinned-peer flag (no-op in Q-2).
    pub const fn serve_pinned_peer(&mut self, _on: bool) {}

    /// Stops accepting new connections (soft stop).
    pub const fn stop_accepting(&mut self) {
        self.accepting = false;
    }

    /// Local IP address observed on the connection's first datagram.
    #[must_use]
    pub fn local_ip_of(&self, conn: ConnHandle) -> Option<IpAddr> {
        self.conn_ref(conn).and_then(|c| c.local_ip)
    }

    /// Recomputes cached earliest timeout across active connections.
    pub fn update_next_timeout(&mut self) {
        let mut earliest: Option<Instant> = None;
        for &idx in &self.active_handles {
            if let Some(conn) = self.slots.get(idx as usize).and_then(|s| s.live.as_ref()) {
                if let Some(t) = conn.next_timeout() {
                    earliest = Some(earliest.map_or(t, |e| e.min(t)));
                }
            }
        }
        self.next_timeout = earliest;
    }

    /// Connection snapshots for `show quic`.
    #[must_use]
    pub fn connection_infos(&self) -> Vec<ConnInfo> {
        let mut out = Vec::with_capacity(self.active_handles.len());
        for &idx in &self.active_handles {
            if let Some(c) = self.slots.get(idx as usize).and_then(|s| s.live.as_ref()) {
                let state = if c.closing.is_some() {
                    ConnPhase::Closing
                } else if c.handshake_complete {
                    ConnPhase::Established
                } else {
                    ConnPhase::Handshake
                };
                out.push(ConnInfo {
                    id: c.odcid,
                    remote: c.remote,
                    local_ip: c.local_ip,
                    state,
                    lost_packets: 0,
                    acks: quinn_proto::AckStats::default(),
                });
            }
        }
        out
    }

    /// ACK stats sink (Q-3).
    pub fn set_ack_sink(&mut self, _sink: Arc<AckTotals>) {}

    /// Per-connection ACK stats (Q-3).
    #[must_use]
    pub const fn ack_stats(&self, _conn: ConnHandle) -> Option<quinn_proto::AckStats> {
        None
    }

    /// Diagnostic counter matching `QuicEndpoint::transmit_polls`.
    #[must_use]
    pub const fn transmit_polls(&self) -> u64 {
        self.transmit_polls
    }

    /// Zero-copy direct RX delivery for `QuicListener::owner_recv` (Q-3).
    ///
    /// Borrows contiguous stream bytes directly into `deliver(slice, fin)` without
    /// copying through an intermediate scratch buffer.
    pub fn drain_stream_direct(
        &mut self,
        conn_id: ConnHandle,
        stream_id: StreamId,
        max_bytes: usize,
        deliver: impl FnMut(&[u8], bool),
    ) -> Result<(usize, bool)> {
        let Some(conn) = self.conn_mut(conn_id) else {
            return Err(QuicError::ConnectionClosed(String::new()));
        };
        conn.streams.drain_stream_direct(stream_id, max_bytes, deliver)
    }

    /// Sends a `STOP_SENDING` frame for `stream_id` (Q-3).
    pub fn stop_sending(&mut self, conn_id: ConnHandle, stream_id: StreamId, error_code: u64) {
        if let Some(conn) = self.conn_mut(conn_id) {
            conn.streams.stop_sending(stream_id, error_code);
        }
    }
}

fn encode_long_packet(
    pkt_type: LongPacketType,
    dcid: &[u8],
    scid: &[u8],
    space: &mut PacketSpace,
    out: &mut [u8],
) -> Option<usize> {
    let keys = space.keys.as_ref()?;
    let pn = space.next_tx_pn;
    let pn_len = encode_pn_len(pn, space.largest_acked);

    // Reserve header overhead: 1 + 4 + 1 + dcid + 1 + scid + (1 if Initial) + 2(length varint) + pn_len
    let max_hdr = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + usize::from(pkt_type == LongPacketType::Initial) + 2 + pn_len;
    if out.len() <= max_hdr + AEAD_TAG_LEN + 4 {
        return None;
    }
    let max_payload = out.len() - max_hdr - AEAD_TAG_LEN;
    let mut payload = [0u8; 2048];
    let cap = max_payload.min(payload.len());
    let mut p_len = 0usize;

    if space.rx_acks.ack_needed {
        if let Some(n) = space.rx_acks.encode(&mut payload[p_len..cap]) {
            p_len += n;
            space.rx_acks.ack_needed = false;
        }
    }

    if space.crypto_tx.has_unsent() {
        // Reserve up to 17 bytes for CRYPTO frame header (type + offset varint + len varint).
        let room = cap.saturating_sub(p_len).saturating_sub(17);
        if room > 0 {
            if let Some((offset, data)) = space.crypto_tx.next_chunk(room) {
                let frame = Frame::Crypto { offset, data };
                if let Ok(n) = encode_frame(&frame, &mut payload[p_len..cap]) {
                    p_len += n;
                }
            }
        }
    }

    if p_len == 0 {
        return None;
    }

    // RFC 9001 §5.4.2: ensure pn_len + p_len >= 4 so the 16-byte header protection sample exists.
    while pn_len + p_len < 4 {
        payload[p_len] = 0;
        p_len += 1;
    }

    let (hdr_len, pn_off) = encode_long_header(
        pkt_type,
        QUIC_VERSION_1,
        dcid,
        scid,
        &[],
        pn,
        pn_len,
        p_len + AEAD_TAG_LEN,
        out,
    )
    .ok()?;
    if out.len() < hdr_len + p_len + AEAD_TAG_LEN {
        return None;
    }
    out[hdr_len..hdr_len + p_len].copy_from_slice(&payload[..p_len]);
    let total = seal_in_place(
        keys.local.header.as_ref(),
        keys.local.packet.as_ref(),
        out,
        pn_off,
        pn_len,
        pn,
        p_len,
    )
    .ok()?;
    space.next_tx_pn = pn.saturating_add(1);
    Some(total)
}

fn encode_short_packet(
    dcid: &[u8],
    space: &mut PacketSpace,
    streams: &mut StreamTable,
    key_phase: bool,
    send_handshake_done: bool,
    out: &mut [u8],
) -> Option<(usize, Option<u64>)> {
    let pn = space.next_tx_pn;
    let pn_len = encode_pn_len(pn, space.largest_acked);
    let hdr_est = 1 + dcid.len() + pn_len;
    if out.len() <= hdr_est + AEAD_TAG_LEN + 4 {
        return None;
    }
    let (hdr_len, pn_off) = encode_short_header(false, key_phase, dcid, pn, pn_len, out).ok()?;
    let payload_end = out.len().checked_sub(AEAD_TAG_LEN)?;
    if payload_end <= hdr_len {
        return None;
    }

    let mut p_len = 0usize;
    let mut sent_done_pn = None;

    if send_handshake_done {
        if let Ok(n) = encode_frame(&Frame::HandshakeDone, &mut out[hdr_len + p_len..payload_end]) {
            p_len += n;
            sent_done_pn = Some(pn);
        }
    }

    if space.rx_acks.ack_needed {
        if let Some(n) = space.rx_acks.encode(&mut out[hdr_len + p_len..payload_end]) {
            p_len += n;
            space.rx_acks.ack_needed = false;
        }
    }

    if space.crypto_tx.has_unsent() {
        let room = (payload_end - hdr_len - p_len).saturating_sub(17);
        if room > 0 {
            if let Some((offset, data)) = space.crypto_tx.next_chunk(room) {
                if let Ok(n) =
                    encode_frame(&Frame::Crypto { offset, data }, &mut out[hdr_len + p_len..payload_end])
                {
                    p_len += n;
                }
            }
        }
    }

    p_len += streams.encode_frames(pn, &mut out[hdr_len + p_len..payload_end]);

    if p_len == 0 {
        return None;
    }

    while pn_len + p_len < 4 {
        if hdr_len + p_len >= payload_end {
            return None;
        }
        out[hdr_len + p_len] = 0;
        p_len += 1;
    }

    let keys = space.keys.as_ref()?;
    let total = seal_in_place(
        keys.local.header.as_ref(),
        keys.local.packet.as_ref(),
        out,
        pn_off,
        pn_len,
        pn,
        p_len,
    )
    .ok()?;
    space.next_tx_pn = pn.saturating_add(1);
    Some((total, sent_done_pn))
}

fn encode_close_packet(conn: &mut FusedConn, close: &PendingClose, out: &mut [u8]) -> Option<usize> {
    let mut payload = [0u8; 256];
    let frame = Frame::ConnectionClose(crate::fused::frame::ConnectionCloseFrame {
        error_code: close.error_code,
        frame_type: if close.application && conn.app.keys.is_some() { None } else { Some(0) },
        reason: &close.reason[..close.reason.len().min(128)],
    });
    let mut p_len = encode_frame(&frame, &mut payload).ok()?;

    if let Some(keys) = conn.app.keys.as_ref() {
        let pn = conn.app.next_tx_pn;
        let pn_len = encode_pn_len(pn, conn.app.largest_acked);
        while pn_len + p_len < 4 {
            payload[p_len] = 0;
            p_len += 1;
        }
        let (hdr_len, pn_off) =
            encode_short_header(false, conn.app_key_phase, conn.dcid.as_bytes(), pn, pn_len, out).ok()?;
        if out.len() < hdr_len + p_len + AEAD_TAG_LEN {
            return None;
        }
        out[hdr_len..hdr_len + p_len].copy_from_slice(&payload[..p_len]);
        let n = seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), out, pn_off, pn_len, pn, p_len).ok()?;
        conn.app.next_tx_pn = pn.saturating_add(1);
        return Some(n);
    }

    let (pkt_type, space) = if !conn.handshake.discarded && conn.handshake.keys.is_some() {
        (LongPacketType::Handshake, &mut conn.handshake)
    } else if !conn.initial.discarded && conn.initial.keys.is_some() {
        (LongPacketType::Initial, &mut conn.initial)
    } else {
        return None;
    };
    let keys = space.keys.as_ref()?;
    let pn = space.next_tx_pn;
    let pn_len = encode_pn_len(pn, space.largest_acked);
    while pn_len + p_len < 4 {
        payload[p_len] = 0;
        p_len += 1;
    }
    let (hdr_len, pn_off) = encode_long_header(
        pkt_type,
        QUIC_VERSION_1,
        conn.dcid.as_bytes(),
        conn.scid.as_bytes(),
        &[],
        pn,
        pn_len,
        p_len + AEAD_TAG_LEN,
        out,
    )
    .ok()?;
    if out.len() < hdr_len + p_len + AEAD_TAG_LEN {
        return None;
    }
    out[hdr_len..hdr_len + p_len].copy_from_slice(&payload[..p_len]);
    let n = seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), out, pn_off, pn_len, pn, p_len).ok()?;
    space.next_tx_pn = pn.saturating_add(1);
    Some(n)
}

impl QuicTransport for FusedEndpoint {
    fn handle_datagram(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        data: &[u8],
    ) -> Result<DatagramOutcome> {
        if data.is_empty() {
            return Ok(DatagramOutcome::Ignored);
        }
        self.rx_scratch.clear();
        self.rx_scratch.extend_from_slice(data);

        let total_dgram_len = self.rx_scratch.len();
        let mut offset = 0usize;
        let mut any_accepted = false;

        while offset < total_dgram_len {
            let Ok(hdr) = parse_header(&self.rx_scratch[offset..], SCID_LEN) else {
                break;
            };
            match hdr {
                PacketHeader::Long(lh) => {
                    let pkt_end = offset + lh.packet_end;
                    if lh.version != QUIC_VERSION_1 {
                        offset = pkt_end;
                        continue;
                    }
                    let dcid = ConnectionId::new(lh.dcid);
                    let scid = ConnectionId::new(lh.scid);
                    let pn_offset = lh.pn_offset;
                    let token = lh.token.to_vec();

                    match lh.packet_type {
                        LongPacketType::Initial => {
                            let handle = self
                                .decode_scid(dcid.as_bytes())
                                .or_else(|| self.initial_dcids.get(&dcid).copied());

                            let handle = if let Some(h) = handle {
                                h
                            } else {
                                if !self.accepting || total_dgram_len < MIN_INITIAL_DGRAM_LEN {
                                    offset = pkt_end;
                                    continue;
                                }
                                if token.is_empty() {
                                    let need_retry = self.config.require_retry
                                        || (self.config.retry_threshold > 0
                                            && self.half_open_count() >= self.config.retry_threshold);
                                    if need_retry {
                                        self.send_retry(now, remote, local_ip, scid.as_bytes(), dcid.as_bytes());
                                        return Ok(DatagramOutcome::Accepted);
                                    }
                                    self.alloc_connection(now, remote, local_ip, dcid, dcid, scid, None, false)
                                } else {
                                    let max_age = RETRY_TOKEN_LIFETIME.as_secs();
                                    let Some((odcid, rscid)) = crate::fused::retry::open_retry_token(
                                        &self.token_key,
                                        self.now_secs(now),
                                        max_age,
                                        remote.ip(),
                                        &token,
                                    ) else {
                                        offset = pkt_end;
                                        continue;
                                    };
                                    if rscid != dcid {
                                        offset = pkt_end;
                                        continue;
                                    }
                                    self.alloc_connection(
                                        now,
                                        remote,
                                        local_ip,
                                        dcid,
                                        odcid,
                                        scid,
                                        Some(rscid),
                                        true,
                                    )
                                }
                            };

                            let opened = {
                                let Some(conn) = self
                                    .slots
                                    .get(handle.index())
                                    .filter(|s| s.gen == handle.generation())
                                    .and_then(|s| s.live.as_ref())
                                else {
                                    offset = pkt_end;
                                    continue;
                                };
                                if conn.initial.discarded {
                                    offset = pkt_end;
                                    continue;
                                }
                                let Some(keys) = conn.initial.keys.as_ref() else {
                                    offset = pkt_end;
                                    continue;
                                };
                                let largest = conn.initial.rx_acks.largest;
                                open_in_place(
                                    keys.remote.header.as_ref(),
                                    keys.remote.packet.as_ref(),
                                    &mut self.rx_scratch[offset..pkt_end],
                                    pn_offset,
                                    largest,
                                )
                            };

                            if let Ok(op) = opened {
                                any_accepted = true;
                                let is_new = if let Some(conn) = self.conn_mut(handle) {
                                    conn.bytes_received =
                                        conn.bytes_received.saturating_add((pkt_end - offset) as u64);
                                    conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
                                    conn.initial.rx_acks.record(op.pn)
                                } else {
                                    false
                                };
                                if is_new {
                                    let p_start = offset + op.header_len;
                                    let p_end = p_start + op.payload_len;
                                    let payload = self.rx_scratch[p_start..p_end].to_vec();
                                    self.process_frames(handle, 0, &payload, now);
                                }
                            }
                        }
                        LongPacketType::Handshake => {
                            let Some(handle) = self.decode_scid(dcid.as_bytes()) else {
                                offset = pkt_end;
                                continue;
                            };
                            let opened = {
                                let Some(conn) = self
                                    .slots
                                    .get(handle.index())
                                    .filter(|s| s.gen == handle.generation())
                                    .and_then(|s| s.live.as_ref())
                                else {
                                    offset = pkt_end;
                                    continue;
                                };
                                if conn.handshake.discarded {
                                    offset = pkt_end;
                                    continue;
                                }
                                let Some(keys) = conn.handshake.keys.as_ref() else {
                                    offset = pkt_end;
                                    continue;
                                };
                                let largest = conn.handshake.rx_acks.largest;
                                open_in_place(
                                    keys.remote.header.as_ref(),
                                    keys.remote.packet.as_ref(),
                                    &mut self.rx_scratch[offset..pkt_end],
                                    pn_offset,
                                    largest,
                                )
                            };

                            if let Ok(op) = opened {
                                any_accepted = true;
                                let mut became_validated = false;
                                let is_new = if let Some(conn) = self.conn_mut(handle) {
                                    conn.bytes_received =
                                        conn.bytes_received.saturating_add((pkt_end - offset) as u64);
                                    conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
                                    if !conn.address_validated {
                                        conn.address_validated = true;
                                        became_validated = true;
                                    }
                                    if !conn.initial.discarded {
                                        conn.initial.discarded = true;
                                        conn.initial.keys = None;
                                    }
                                    conn.handshake.rx_acks.record(op.pn)
                                } else {
                                    false
                                };
                                if became_validated {
                                    self.dec_half_open();
                                }
                                self.initial_dcids.retain(|_, h| *h != handle);
                                if is_new {
                                    let p_start = offset + op.header_len;
                                    let p_end = p_start + op.payload_len;
                                    let payload = self.rx_scratch[p_start..p_end].to_vec();
                                    self.process_frames(handle, 1, &payload, now);
                                }
                            }
                        }
                        LongPacketType::ZeroRtt | LongPacketType::Retry => {
                            // No 0-RTT ever; servers never process Retry.
                        }
                    }
                    offset = pkt_end;
                }
                PacketHeader::Short(sh) => {
                    let pkt_end = offset + sh.packet_end;
                    let dcid = ConnectionId::new(sh.dcid);
                    let pn_offset = sh.pn_offset;
                    if let Some(handle) = self.decode_scid(dcid.as_bytes()) {
                        let opened = {
                            let Some(conn) = self
                                .slots
                                .get_mut(handle.index())
                                .filter(|s| s.gen == handle.generation())
                                .and_then(|s| s.live.as_mut())
                            else {
                                break;
                            };
                            let Some(keys) = conn.app.keys.as_mut() else {
                                break;
                            };
                            let pkt = &mut self.rx_scratch[offset..pkt_end];
                            let Ok(pn_len) = remove_header_protection(
                                keys.remote.header.as_ref(),
                                pkt,
                                pn_offset,
                            ) else {
                                break;
                            };
                            let pkt_phase = (pkt[0] & 0x04) != 0;
                            let largest = conn.app.rx_acks.largest;
                            if pkt_phase == conn.app_key_phase {
                                decrypt_after_hp(
                                    keys.remote.packet.as_ref(),
                                    pkt,
                                    pn_offset,
                                    pn_len,
                                    largest,
                                )
                            } else {
                                // Try previous-phase key first (reordered packet), else peer-initiated key update.
                                let prev_try = conn.app_prev_remote.as_ref().and_then(|prev| {
                                    decrypt_after_hp(prev.as_ref(), pkt, pn_offset, pn_len, largest).ok()
                                });
                                if let Some(op) = prev_try {
                                    Ok(op)
                                } else {
                                    if conn.app_next_keys.is_none() {
                                        if let Some(secrets) = conn.app_secrets.as_mut() {
                                            conn.app_next_keys = Some(secrets.next_packet_keys());
                                        }
                                    }
                                    if let Some(next_ref) = conn.app_next_keys.as_ref() {
                                        match decrypt_after_hp(
                                            next_ref.remote.as_ref(),
                                            pkt,
                                            pn_offset,
                                            pn_len,
                                            largest,
                                        ) {
                                            Ok(op) => {
                                                if let Some(next) = conn.app_next_keys.take() {
                                                    let old_remote =
                                                        std::mem::replace(&mut keys.remote.packet, next.remote);
                                                    keys.local.packet = next.local;
                                                    conn.app_prev_remote = Some(old_remote);
                                                    conn.app_key_phase = !conn.app_key_phase;
                                                }
                                                Ok(op)
                                            }
                                            Err(e) => Err(e),
                                        }
                                    } else {
                                        Err(crate::fused::WireError::CryptoFailed)
                                    }
                                }
                            }
                        };
                        if let Ok(op) = opened {
                            any_accepted = true;
                            let is_new = if let Some(conn) = self.conn_mut(handle) {
                                conn.bytes_received =
                                    conn.bytes_received.saturating_add((pkt_end - offset) as u64);
                                conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
                                conn.app.rx_acks.record(op.pn)
                            } else {
                                false
                            };
                            if is_new {
                                let p_start = offset + op.header_len;
                                let p_end = p_start + op.payload_len;
                                let rx_buf = std::mem::take(&mut self.rx_scratch);
                                self.process_frames(handle, 2, &rx_buf[p_start..p_end], now);
                                self.rx_scratch = rx_buf;
                            }
                        }
                    }
                    break;
                }
            }
        }

        if any_accepted {
            Ok(DatagramOutcome::Accepted)
        } else {
            Ok(DatagramOutcome::Ignored)
        }
    }

    fn poll_transmit(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        self.transmit_polls = self.transmit_polls.saturating_add(1);

        if let Some(pkt) = self.pending_transmits.pop_front() {
            if pkt.data.len() <= buf.len() {
                buf[..pkt.data.len()].copy_from_slice(&pkt.data);
                return Some(Transmit {
                    destination: pkt.destination,
                    src_ip: pkt.src_ip,
                    size: pkt.data.len(),
                    segment_size: None,
                    ecn: None,
                });
            }
        }

        let mut i = 0;
        while i < self.active_handles.len() {
            let idx = self.active_handles[i] as usize;
            let handle = self.slots.get(idx).and_then(|s| s.live.as_ref()).map(|c| c.handle);
            if let Some(handle) = handle {
                if let Some(tx) = self.build_conn_datagram(handle, now, buf) {
                    return Some(tx);
                }
            }
            i += 1;
        }
        None
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        self.next_timeout
    }

    fn handle_timeout(&mut self, now: Instant) {
        let initial_rtt = self.config.initial_rtt;
        let handles: Vec<ConnHandle> = self
            .active_handles
            .iter()
            .filter_map(|&idx| {
                let s = self.slots.get(idx as usize)?;
                s.live.as_ref().map(|c| c.handle)
            })
            .collect();

        let mut expired = Vec::new();
        for handle in handles {
            if let Some(conn) = self.conn_mut(handle) {
                if let Some(idle) = conn.idle_deadline {
                    if now >= idle {
                        expired.push(handle);
                        continue;
                    }
                }
                if let Some(pto) = conn.pto_deadline {
                    if now >= pto {
                        if !conn.initial.discarded {
                            conn.initial.crypto_tx.mark_retransmit();
                        }
                        if !conn.handshake.discarded {
                            conn.handshake.crypto_tx.mark_retransmit();
                        }
                        if conn.handshake_done_pn.is_some() && !conn.handshake_done_acked {
                            conn.handshake_done_queued = true;
                        }
                        conn.pto_count = conn.pto_count.saturating_add(1);
                        conn.arm_pto(now, initial_rtt);
                    }
                }
            }
        }

        for handle in expired {
            self.remove_connection(handle, ERR_NO_ERROR, b"idle timeout".to_vec());
        }
        self.update_next_timeout();
    }

    fn poll_event(&mut self) -> Option<TransportEvent> {
        self.event_queue.pop_front()
    }

    fn write_stream(
        &mut self,
        conn_id: ConnHandle,
        stream_id: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<usize> {
        let Some(conn) = self.conn_mut(conn_id) else {
            return Err(QuicError::ConnectionClosed(String::new()));
        };
        conn.streams.write_stream(stream_id, data, fin)
    }

    fn read_stream(
        &mut self,
        conn_id: ConnHandle,
        stream_id: StreamId,
        buf: &mut [u8],
    ) -> Result<ReadStreamResult> {
        let (bytes_read, fin) = self.drain_stream_direct(conn_id, stream_id, buf.len(), |chunk, _| {
            buf[..chunk.len()].copy_from_slice(chunk);
        })?;
        Ok(ReadStreamResult { bytes_read, fin })
    }

    fn open_stream(&mut self, conn_id: ConnHandle, dir: StreamDirection) -> Result<StreamId> {
        let Some(conn) = self.conn_mut(conn_id) else {
            return Err(QuicError::ConnectionClosed(String::new()));
        };
        conn.streams.open_server_stream(dir)
    }

    fn finish_stream(&mut self, conn_id: ConnHandle, stream_id: StreamId) -> Result<()> {
        let Some(conn) = self.conn_mut(conn_id) else {
            return Err(QuicError::ConnectionClosed(String::new()));
        };
        conn.streams.finish_stream(stream_id)
    }

    fn reset_stream(
        &mut self,
        conn_id: ConnHandle,
        stream_id: StreamId,
        error_code: u64,
    ) -> Result<()> {
        let Some(conn) = self.conn_mut(conn_id) else {
            return Err(QuicError::ConnectionClosed(String::new()));
        };
        conn.streams.reset_stream(stream_id, error_code)
    }

    fn close_connection(&mut self, conn_id: ConnHandle, error_code: u64, reason: &[u8]) {
        if let Some(conn) = self.conn_mut(conn_id) {
            conn.closing = Some(PendingClose {
                error_code,
                application: true,
                reason: reason.to_vec(),
            });
        }
    }

    fn connection_count(&self) -> usize {
        self.active_handles.len()
    }

    fn alpn(&self, conn: ConnHandle) -> Option<Vec<u8>> {
        self.conn_ref(conn).and_then(|c| c.tls.alpn())
    }

    fn server_name(&self, conn: ConnHandle) -> Option<String> {
        self.conn_ref(conn).and_then(|c| c.tls.server_name())
    }
}
