// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `FusedEndpoint`: Alcyon's own QUIC v1 server endpoint (Q-2 handshake skeleton).
//!
//! Covers:
//! - Routing by the connection IDs we issued ([`CidKey`], T687).
//! - Initial, Handshake, and minimal 1-RTT (`HANDSHAKE_DONE` / `ACK`) packet spaces.
//! - `CRYPTO` reassembly into `rustls24::quic::ServerHandshake`.
//! - Transport parameters encode/decode and RFC 9000 §8.1 anti-amplification budget.
//! - `quic-force-retry` and `tune.quic.fe.sec.retry-threshold` with stateless Retry tokens.
//! - 0-RTT on a bind with `allow-0rtt` (`early.rs`).
//! - Clients that change address: `migrate.rs` (T687).
//! - No GSO, no ECN.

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
use crate::fused::frame::{encode_frame, AckFrame, Frame, FrameIter};
use crate::fused::header::{
    encode_long_header, encode_short_header, parse_header, LongPacketType, PacketHeader,
    QUIC_VERSION_1,
};
use crate::fused::params::TransportParams;
use crate::fused::path::{self, cid_key, CidKey, CidTable, Elsewhere, PathState, SCID_LEN};
use crate::fused::protect::{
    decrypt_after_hp, encode_pn_len, initial_keys_v1, open_in_place, remove_header_protection,
    seal_in_place,
};
use crate::fused::recovery::{
    AckTracker, RecoveryState, SentPacket, CTRL_ACK_FREQUENCY, CTRL_HANDSHAKE_DONE, CTRL_NEW_TOKEN,
    CTRL_PATH, CTRL_PING,
};
use crate::fused::retry::build_retry_packet;
use crate::fused::streams::StreamTable;
use crate::transport::{DatagramOutcome, QuicTransport, TransportEvent, Transmit};

mod closed;
#[path = "early.rs"]
mod early;
mod migrate;

/// Minimum client Initial datagram size required by RFC 9000 §14.1.
const MIN_INITIAL_DGRAM_LEN: usize = 1200;

/// AEAD tag length for QUIC v1 ciphersuites (AES-GCM / ChaCha20-Poly1305).
const AEAD_TAG_LEN: usize = 16;

/// QUIC transport error codes (RFC 9000 §20.1).
const ERR_NO_ERROR: u64 = 0x00;
const ERR_PROTOCOL_VIOLATION: u64 = 0x0a;
const ERR_TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
const ERR_CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;
const ERR_APPLICATION: u64 = 0x0c;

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

/// The size of a stateless reset that answers more than 43 bytes, and the smallest packet
/// `HAProxy` answers with one.
const MIN_RESET_LEN: usize = 21;
const MIN_RESET_TRIGGER_LEN: usize = 25;

/// The connection IDs (destination, source) of a long-header packet whose version is neither ours
/// nor 0, a Version Negotiation: all that can be read of it (RFC 8999 5.1).
#[inline]
fn unknown_version(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[first, a, b, c, d], rest) = data.split_first_chunk::<5>()?;
    let version = u32::from_be_bytes([a, b, c, d]);
    // Both the form and the fixed bit, as `HAProxy`.
    if first & 0xc0 != 0xc0 || version == QUIC_VERSION_1 || version == 0 {
        return None;
    }
    let cid = |from: &'_ [u8]| -> Option<(usize, usize)> {
        let n = usize::from(*from.first()?);
        (n <= 20 && from.len() > n).then_some((1, 1 + n))
    };
    let (s, e) = cid(rest)?;
    let (dcid, rest) = (&rest[s..e], &rest[e..]);
    let (s, e) = cid(rest)?;
    Some((dcid, &rest[s..e]))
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
    /// RFC 9002 loss detection, PTO, RTT, Cubic CC, and ACK compliance (Q-4).
    recovery: RecoveryState,
    /// Peer ACK delay parameters (from client transport parameters).
    peer_max_ack_delay: Duration,
    peer_ack_delay_exp: u8,
    /// Local delayed-ACK policy (updated if peer sends `ACK_FREQUENCY`).
    local_ack_threshold: u32,
    local_max_ack_delay: Duration,
    /// Pending `ACK_FREQUENCY` frame `(threshold, max_delay_us, reorder_threshold)` to send in 1-RTT.
    ack_freq_to_send: Option<(u64, u64, u64)>,
    ack_freq_seq: u64,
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
    /// Early data, on a bind that takes it, once the `ClientHello` is read.
    early: Option<Box<early::EarlyState>>,
    /// Its paths and connection IDs (T687).
    path: PathState,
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
            && (self.initial.crypto_tx.has_unsent()
                || self.initial.rx_acks.ack_needed
                || self.recovery.loss_probes[0] > 0)
        {
            return true;
        }
        if !self.handshake.discarded
            && self.handshake.keys.is_some()
            && (self.handshake.crypto_tx.has_unsent()
                || self.handshake.rx_acks.ack_needed
                || self.recovery.loss_probes[1] > 0)
        {
            return true;
        }
        if self.app.keys.is_some() {
            if self.app.rx_acks.ack_needed || self.recovery.loss_probes[2] > 0 {
                return true;
            }
            if self.recovery.may_send()
                && (self.handshake_done_queued
                    || self.path.queued
                    || self.ack_freq_to_send.is_some()
                    || self.app.crypto_tx.has_unsent()
                    || self.streams.has_pending_tx()
                    || self.early.as_deref().is_some_and(|e| e.token_due))
            {
                return true;
            }
        }
        false
    }

    fn next_timeout(&self) -> Option<Instant> {
        let loss_pto = self
            .recovery
            .loss_detection_timeout(self.handshake_complete, self.peer_max_ack_delay);
        loss_pto
            .into_iter()
            .chain(self.app.rx_acks.ack_deadline)
            .chain(self.idle_deadline)
            .chain(self.early.as_deref().and_then(early::EarlyState::deadline))
            .min()
            .map_or(self.path.validation.timer, |t| Some(self.path.validation.timer.map_or(t, |p| p.min(t))))
    }
}

/// The most Initial packets a connection waiting for [`FusedEndpoint::accept_deferred`] keeps
/// after its first: a `ClientHello` with post-quantum key shares takes two datagrams. One past
/// it counts as lost, and the client sends it again.
const MAX_DEFERRED_MORE: usize = 7;

/// Queued client Initial packet waiting for `FusedEndpoint::accept_deferred` (Q-5).
struct DeferredInitial {
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    pkt_dcid: ConnectionId,
    odcid: ConnectionId,
    peer_scid: ConnectionId,
    rscid: Option<ConnectionId>,
    address_validated: bool,
    counted_half_open: bool,
    pn_offset: usize,
    packet: Vec<u8>,
    /// The Initial packets that came after `packet`, as (`pn_offset`, packet) (T710).
    more: Vec<(usize, Vec<u8>)>,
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
    /// Makes our connection IDs, and tells which worker of the bind address made one (T687).
    cid_key: Arc<CidKey>,
    worker: u16,
    next_cid: u32,
    /// Whether a connection here has moved, ever: until then none needs asking.
    any_moved: bool,
    /// The connection of every ID a client may use.
    cids: CidTable<ConnHandle>,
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
    /// Connections closed a moment ago.
    closed: closed::ClosedConns,
    /// Stateless resets sent since the instant: at most `QuicConfig::reset_rate` a second.
    resets: (Instant, u32),
    /// Queued transport events for `QuicListener`.
    event_queue: VecDeque<TransportEvent>,
    /// Shared half-open connection counter (unvalidated peer addresses).
    half_open: Option<Arc<AtomicU64>>,
    local_half_open: u64,
    /// Reusable buffer for in-place packet decryption.
    rx_scratch: Vec<u8>,
    /// Whether new connections are accepted (false during soft stop).
    accepting: bool,
    /// Whether datagrams from a pinned peer socket bypass `stop_accepting` (T567).
    serving_pinned: bool,
    /// Defer new Initial handshakes until `accept_deferred` (T560).
    deferring: bool,
    /// Queued Initial packets awaiting `accept_deferred`.
    deferred: VecDeque<DeferredInitial>,
    /// Cached earliest timeout across active connections.
    next_timeout: Option<Instant>,
    timeout_dirty: bool,
    /// Early data that came before its `ClientHello`; `None` when the bind takes none.
    early: Option<Box<early::EarlyHold>>,
    /// Diagnostic counter matching `QuicEndpoint::transmit_polls`.
    transmit_polls: u64,
    /// Process-wide ACK compliance sink (Q-4).
    ack_sink: Option<Arc<AckTotals>>,
    /// Endpoint-owned scratch buffers for zero-alloc ACK / loss / timeout paths (N1).
    scratch_acked: Vec<SentPacket>,
    scratch_lost: Vec<SentPacket>,
    scratch_fin_acked: Vec<StreamId>,
    scratch_handles: Vec<ConnHandle>,
    scratch_expired: Vec<ConnHandle>,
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
        let cid_key = Arc::new(Self::new_cid_key()?);
        let early = (bind.config.max_early_data_size != 0).then(Box::default);
        Ok(Self {
            config,
            bind,
            token_key,
            reset_key,
            cid_key,
            worker: 0,
            next_cid: 0,
            any_moved: false,
            cids: CidTable::default(),
            epoch: Instant::now(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            initial_dcids: HashMap::new(),
            active_handles: Vec::new(),
            pending_transmits: VecDeque::new(),
            closed: closed::ClosedConns::default(),
            resets: (Instant::now(), 0),
            event_queue: VecDeque::new(),
            half_open,
            local_half_open: 0,
            rx_scratch: Vec::with_capacity(2048),
            accepting: true,
            serving_pinned: false,
            deferring: false,
            deferred: VecDeque::new(),
            next_timeout: None,
            timeout_dirty: false,
            early,
            transmit_polls: 0,
            ack_sink: None,
            scratch_acked: Vec::with_capacity(16),
            scratch_lost: Vec::with_capacity(16),
            scratch_fin_acked: Vec::with_capacity(8),
            scratch_handles: Vec::with_capacity(32),
            scratch_expired: Vec::with_capacity(8),
        })
    }

    #[allow(clippy::panic)]
    fn initial_suite() -> rq::Suite {
        rq::Suite::try_from(provider::quic_initial_suite(provider::active())).unwrap_or_else(|_| panic!("initial QUIC suite missing"))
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
        already_counted_half_open: bool,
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
        let cid = self.new_cid(handle);
        let scid = ConnectionId::new(&cid.to_be_bytes());

        let reset_token = self.reset_key.reset_token(scid.as_bytes());
        let tp = TransportParams::for_server(&self.config, odcid, scid, rscid, reset_token);
        let mut streams = StreamTable::new(&tp);
        streams.set_send_window(self.config.send_window);
        let tls = FusedTls::new(&self.bind, tp.encode(), self.config.hello_capture);

        let suite = Self::initial_suite();
        let initial_keys = initial_keys_v1(&suite, pkt_dcid.as_bytes(), rq::Side::Server);
        let mut initial = PacketSpace::default();
        initial.keys = Some(initial_keys);

        let idle_timeout = self.config.max_idle_timeout;
        let max_udp_payload = usize::from(self.config.initial_mtu.max(self.config.min_mtu).max(1200));
        let recovery = RecoveryState::new(
            self.config.initial_rtt,
            max_udp_payload,
            self.config.packet_threshold,
            self.config.send_window,
        );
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
            max_udp_payload,
            idle_timeout,
            idle_deadline: idle_timeout.map(|d| now + d),
            recovery,
            peer_max_ack_delay: Duration::from_millis(25),
            peer_ack_delay_exp: 3,
            local_ack_threshold: 2,
            local_max_ack_delay: Duration::from_millis(25),
            ack_freq_to_send: None,
            ack_freq_seq: 0,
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
            early: None,
            path: PathState::new(cid),
        };

        self.slots[idx as usize].live = Some(conn);
        self.active_handles.push(idx);
        self.initial_dcids.insert(pkt_dcid, handle);
        if !address_validated && !already_counted_half_open {
            self.inc_half_open();
        }
        self.event_queue.push_back(TransportEvent::NewConnection {
            conn: handle,
            id: odcid,
            remote,
        });
        handle
    }

    /// Silently releases a connection without sending `CONNECTION_CLOSE` (matching HAProxy's
    /// `quic_conn_release` on handshake timeout).
    pub fn drop_connection(&mut self, handle: ConnHandle) {
        self.remove_connection(handle, 0, b"handshake timeout".to_vec());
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
        let acks = conn.recovery.ack_stats;
        crate::endpoint::ACK_TOTALS.ack_eliciting_sent.fetch_add(acks.ack_eliciting_sent, Ordering::Relaxed);
        crate::endpoint::ACK_TOTALS.ack_only_rcvd.fetch_add(acks.ack_only_received, Ordering::Relaxed);
        crate::endpoint::ACK_TOTALS.excess.fetch_add(acks.ack_frequency_excess, Ordering::Relaxed);
        if let Some(sink) = &self.ack_sink {
            sink.ack_eliciting_sent.fetch_add(acks.ack_eliciting_sent, Ordering::Relaxed);
            sink.ack_only_rcvd.fetch_add(acks.ack_only_received, Ordering::Relaxed);
            sink.excess.fetch_add(acks.ack_frequency_excess, Ordering::Relaxed);
        }
        for cid in conn.path.local_cids() {
            self.cids.remove(&cid);
        }
        self.initial_dcids.retain(|_, h| *h != handle);
        self.active_handles.retain(|&i| i != handle.index() as u32);
        self.free_slots.push(handle.index() as u32);
        if !conn.address_validated && conn.path.fallback.is_none() {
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

    /// Answers a packet of a version we do not speak with the one we do (RFC 9000 6.1), as
    /// `HAProxy`'s `send_version_negotiation`, which also lists draft 29 and version 2.
    #[cold]
    fn send_version_negotiation(&mut self, remote: SocketAddr, local_ip: Option<IpAddr>, dcid: &[u8], scid: &[u8]) {
        let mut first = [0u8; 1];
        let random = provider::fill_random(provider::active(), &mut first);
        let mut data = vec![first[0] | 0x80, 0, 0, 0, 0];
        for cid in [scid, dcid] {
            data.push(u8::try_from(cid.len()).unwrap_or(0));
            data.extend_from_slice(cid);
        }
        data.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        if random.is_ok() {
            self.pending_transmits.push_back(PendingDatagram { destination: remote, src_ip: local_ip, data });
        }
    }

    /// What became of a datagram whose connection was closed a moment ago, if it was.
    #[cold]
    fn late(&mut self, now: Instant, dcid: &[u8], len: usize) -> Option<DatagramOutcome> {
        match self.on_late_packet(now, dcid, len) {
            closed::Late::Unknown => None,
            closed::Late::Quiet => Some(DatagramOutcome::Ignored),
            closed::Late::Told => Some(DatagramOutcome::StatelessResponse),
        }
    }

    /// Tells the sender of a 1-RTT packet of `len` bytes that its connection is no more
    /// (RFC 9000 10.3): the client that kept it leaves it now, not at its idle timeout. The
    /// token convinces only the client of a connection this endpoint had. Sizes and rate are
    /// those of `HAProxy`'s `send_stateless_reset`: smaller than what it answers, so two
    /// endpoints cannot go on answering each other.
    #[cold]
    fn send_stateless_reset(&mut self, now: Instant, remote: SocketAddr, local_ip: Option<IpAddr>, dcid: [u8; SCID_LEN], len: usize) {
        if len < MIN_RESET_TRIGGER_LEN {
            return;
        }
        let limit = self.config.reset_rate;
        if limit != 0 {
            if now.saturating_duration_since(self.resets.0) >= Duration::from_secs(1) {
                self.resets = (now, 0);
            }
            if self.resets.1 >= limit {
                return;
            }
            self.resets.1 += 1;
        }
        let size = if len <= 43 { len - 1 } else { MIN_RESET_LEN };
        let mut data = vec![0u8; size];
        let random = size - 16;
        if provider::fill_random(provider::active(), &mut data[..random]).is_ok() {
            data[0] = (data[0] & 0x3f) | 0x40;
            data[random..].copy_from_slice(&self.reset_key.reset_token(&dcid));
            self.pending_transmits.push_back(PendingDatagram { destination: remote, src_ip: local_ip, data });
        }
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
        if provider::fill_random(provider::active(), &mut rscid).is_ok() {
            let suite = Self::initial_suite();
            let mut buf = [0u8; 256];
            if let Some(n) = build_retry_packet(
                &suite,
                &self.token_key,
                self.now_secs(now),
                remote.ip(),
                client_scid,
                client_dcid,
                &rscid,
                &mut buf,
            ) {
                self.pending_transmits.push_back(PendingDatagram {
                    destination: remote,
                    src_ip: local_ip,
                    data: buf[..n].to_vec(),
                });
            }
        }
    }

    /// Acts on the frames of a 0-RTT or 1-RTT packet, and takes its number back from the next ACK
    /// when one was dropped.
    fn process_app_packet(&mut self, handle: ConnHandle, pn: u64, payload: &[u8], now: Instant) {
        if !self.process_frames(handle, 2, payload, now) {
            if let Some(conn) = self.conn_mut(handle) {
                conn.app.rx_acks.forget(pn);
            }
        }
    }

    /// Acts on the frames of one packet. `false` when one of them was dropped for lack of room: the
    /// packet must then not be acknowledged.
    fn process_frames(
        &mut self,
        handle: ConnHandle,
        level: u8,
        payload: &[u8],
        now: Instant,
    ) -> bool {
        let mut dropped = false;
        let mut ack_eliciting = false;
        let mut crypto_pushed = false;
        let mut peer_closed: Option<(u64, Vec<u8>)> = None;
        let mut protocol_err: Option<(u64, &'static str)> = None;
        let mut deferred_ack: Option<AckFrame<'_>> = None;
        let mut challenge = None;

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
                    if let Some(prev) = deferred_ack.replace(ack) {
                        self.apply_ack_frame(handle, level, &prev, now, false);
                    }
                }
                Frame::ImmediateAck if level == 2 => {
                    ack_eliciting = true;
                    if let Some(conn) = self.conn_mut(handle) {
                        conn.app.rx_acks.ack_needed = true;
                        conn.app.rx_acks.ack_deadline = None;
                    }
                }
                Frame::AckFrequency {
                    ack_eliciting_threshold,
                    request_max_ack_delay,
                    ..
                } if level == 2 => {
                    ack_eliciting = true;
                    if let Some(conn) = self.conn_mut(handle) {
                        let thresh = u32::try_from(ack_eliciting_threshold.saturating_add(1))
                            .unwrap_or(u32::MAX)
                            .max(1);
                        conn.local_ack_threshold = thresh;
                        conn.local_max_ack_delay = Duration::from_micros(request_max_ack_delay);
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
                    if let Some(res) = self.conn_mut(handle).map(|c| c.streams.on_stream(sf)) {
                        match res {
                            Ok(out) => {
                                dropped |= out.dropped;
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
                            Err(code) => {
                                protocol_err = Some((code, "stream error"));
                                break;
                            }
                        }
                    }
                }
                Frame::ResetStream { stream_id, error_code, final_size } if level == 2 => {
                    ack_eliciting = true;
                    if let Some(res) = self
                        .conn_mut(handle)
                        .map(|c| c.streams.on_reset_stream(stream_id, error_code, final_size))
                    {
                        match res {
                            Ok(out) => {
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
                            Err(code) => {
                                protocol_err = Some((code, "reset_stream error"));
                                break;
                            }
                        }
                    }
                }
                Frame::StopSending { stream_id, error_code } if level == 2 => {
                    ack_eliciting = true;
                    if let Some(res) = self
                        .conn_mut(handle)
                        .map(|c| c.streams.on_stop_sending(stream_id, error_code))
                    {
                        match res {
                            Ok(out) => {
                                if let Some((sid, dir)) = out.opened {
                                    self.event_queue.push_back(TransportEvent::StreamOpened {
                                        conn: handle,
                                        stream_id: sid,
                                        dir,
                                    });
                                }
                                if let Some((sid, code)) = out.stopped {
                                    self.event_queue.push_back(TransportEvent::StreamStopped {
                                        conn: handle,
                                        stream_id: sid,
                                        error_code: code,
                                    });
                                }
                            }
                            Err(code) => {
                                protocol_err = Some((code, "stop_sending error"));
                                break;
                            }
                        }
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
                // One response a packet: a packet full of challenges is no amplifier.
                Frame::PathChallenge(data) if level == 2 => {
                    ack_eliciting = true;
                    challenge = Some(data);
                }
                Frame::PathResponse(_) | Frame::NewConnectionId { .. } | Frame::RetireConnectionId(_) if level == 2 => {
                    ack_eliciting = true;
                    protocol_err = self.on_path_frame(handle, &frame, now);
                    if protocol_err.is_some() {
                        break;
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
            self.remember_closed(now, handle, &[]);
            self.remove_connection(handle, code, reason);
            return true;
        }
        if let Some((code, reason)) = protocol_err {
            if let Some(conn) = self.conn_mut(handle) {
                conn.closing = Some(PendingClose {
                    error_code: code,
                    application: false,
                    reason: reason.as_bytes().to_vec(),
                });
            }
            return true;
        }

        if let Some(data) = challenge {
            self.answer_challenge(handle, data, now);
        }
        if let Some(ack) = deferred_ack {
            self.apply_ack_frame(handle, level, &ack, now, !ack_eliciting);
        }

        if ack_eliciting {
            if let Some(conn) = self.conn_mut(handle) {
                match level {
                    0 => conn.initial.rx_acks.on_ack_eliciting(true, now, 1, Duration::ZERO),
                    1 => conn.handshake.rx_acks.on_ack_eliciting(true, now, 1, Duration::ZERO),
                    _ => conn.app.rx_acks.on_ack_eliciting(
                        false,
                        now,
                        conn.local_ack_threshold,
                        conn.local_max_ack_delay,
                    ),
                }
            }
            self.timeout_dirty = true;
        }

        if crypto_pushed {
            self.drive_tls(handle, level, now);
        }
        !dropped
    }

    fn apply_ack_frame(
        &mut self,
        handle: ConnHandle,
        level: u8,
        ack: &AckFrame<'_>,
        now: Instant,
        is_ack_only: bool,
    ) {
        if let Some(conn) = self.conn_mut(handle) {
            let next_tx_pn = match usize::from(level.min(2)) {
                0 => conn.initial.next_tx_pn,
                1 => conn.handshake.next_tx_pn,
                _ => conn.app.next_tx_pn,
            };
            if ack.largest_acked >= next_tx_pn {
                conn.closing = Some(PendingClose {
                    error_code: ERR_PROTOCOL_VIOLATION,
                    application: false,
                    reason: b"ack for unsent packet".to_vec(),
                });
                return;
            }
        }

        let mut acked = std::mem::take(&mut self.scratch_acked);
        let mut lost = std::mem::take(&mut self.scratch_lost);
        let mut fin_acked = std::mem::take(&mut self.scratch_fin_acked);
        fin_acked.clear();

        let cfg_af = self.config.ack_frequency;
        let pkt_thresh = u64::from(self.config.packet_threshold.max(1));

        if let Some(conn) = self.conn_mut(handle) {
            let lvl = usize::from(level.min(2));
            let sp = match lvl {
                0 => &mut conn.initial,
                1 => &mut conn.handshake,
                _ => &mut conn.app,
            };
            sp.largest_acked = Some(
                sp.largest_acked
                    .map_or(ack.largest_acked, |l| l.max(ack.largest_acked)),
            );

            let _ = conn.recovery.on_ack_received(
                lvl,
                ack,
                now,
                conn.handshake_complete,
                conn.peer_max_ack_delay,
                conn.peer_ack_delay_exp,
                is_ack_only,
                &mut acked,
                &mut lost,
            );

            for pkt in &acked {
                if let Some((off, len)) = pkt.crypto_range {
                    match lvl {
                        0 => conn.initial.crypto_tx.mark_range_acked(off, len),
                        1 => conn.handshake.crypto_tx.mark_range_acked(off, len),
                        _ => conn.app.crypto_tx.mark_range_acked(off, len),
                    }
                }
                if lvl == 2 {
                    if (pkt.ctrl_flags & CTRL_HANDSHAKE_DONE) != 0 {
                        conn.handshake_done_acked = true;
                        if !conn.handshake.discarded {
                            conn.handshake.discarded = true;
                            conn.handshake.keys = None;
                            conn.recovery.discard_space(1);
                        }
                    }
                    if (pkt.ctrl_flags & CTRL_PATH) != 0 {
                        conn.path.on_acked(pkt.pn);
                    }
                    for &sf in pkt.stream_slice() {
                        conn.streams.on_stream_frame_acked(sf, &mut fin_acked);
                    }
                }
            }

            requeue_lost_packets(conn, lvl, &lost, cfg_af, pkt_thresh);
        }

        for stream_id in fin_acked.drain(..) {
            self.event_queue.push_back(TransportEvent::StreamFinished { conn: handle, stream_id });
        }

        self.scratch_acked = acked;
        self.scratch_lost = lost;
        self.scratch_fin_acked = fin_acked;
        self.timeout_dirty = true;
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

        let cfg_af = self.config.ack_frequency;
        let pkt_thresh = u64::from(self.config.packet_threshold.max(1));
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

                    let mut params_ok = true;
                    if !conn.peer_params_validated {
                        if let Some(raw_tp) = conn.tls.peer_transport_params().map(<[u8]>::to_vec) {
                            params_ok = validate_peer_params(conn, &raw_tp, now, cfg_af, pkt_thresh);
                        }
                    }

                    if params_ok && step.completed && !conn.handshake_complete {
                        conn.handshake_complete = true;
                        conn.handshake_done_queued = true;
                        conn.initial.discarded = true;
                        conn.initial.keys = None;
                        conn.recovery.discard_space(0);
                        discard_initial_cid = true;
                        completed_event = Some(TransportEvent::HandshakeComplete {
                            conn: handle,
                            alpn: conn.tls.alpn(),
                            server_name: conn.tls.server_name(),
                        });
                    }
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
        self.timeout_dirty = true;

        if self.early.is_some() {
            self.early_after_tls(handle, now);
        }
        if discard_initial_cid {
            self.forget_initial_dcid(handle);
            self.issue_cids(handle);
        }
        if let Some(ev) = completed_event {
            self.event_queue.push_back(ev);
        }
    }

    fn build_conn_datagram(&mut self, handle: ConnHandle, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        let factor = self.config.anti_amplification_factor;
        let cfg_af = self.config.ack_frequency;
        let pkt_thresh = u64::from(self.config.packet_threshold.max(1));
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
                self.remember_closed(now, handle, &buf[..n]);
                self.remove_connection(handle, close.error_code, close.reason);
                return Some(tx);
            }
            self.remove_connection(handle, close.error_code, close.reason);
            return None;
        }

        // 1. Initial packet (ACK + CRYPTO + optional PTO PING).
        let init_probe = conn.recovery.loss_probes[0] > 0;
        if !conn.initial.discarded
            && conn.initial.keys.is_some()
            && (conn.initial.crypto_tx.has_unsent() || conn.initial.rx_acks.ack_needed || init_probe)
        {
            if let Some((n, pkt)) = encode_long_packet(
                LongPacketType::Initial,
                conn.dcid.as_bytes(),
                conn.scid.as_bytes(),
                &mut conn.initial,
                now,
                init_probe,
                &mut buf[pos..max_dgram],
            ) {
                pos += n;
                if let Some(evicted) = conn.recovery.on_packet_sent(0, pkt) {
                    requeue_lost_packets(conn, 0, &[evicted], cfg_af, pkt_thresh);
                }
                if init_probe {
                    conn.recovery.loss_probes[0] -= 1;
                }
            }
        }

        // 2. Handshake packet (ACK + CRYPTO + optional PTO PING), coalesced if room remains.
        let hs_probe = conn.recovery.loss_probes[1] > 0;
        if !conn.handshake.discarded
            && conn.handshake.keys.is_some()
            && (conn.handshake.crypto_tx.has_unsent() || conn.handshake.rx_acks.ack_needed || hs_probe)
            && max_dgram.saturating_sub(pos) >= 64
        {
            if let Some((n, pkt)) = encode_long_packet(
                LongPacketType::Handshake,
                conn.dcid.as_bytes(),
                conn.scid.as_bytes(),
                &mut conn.handshake,
                now,
                hs_probe,
                &mut buf[pos..max_dgram],
            ) {
                pos += n;
                if let Some(evicted) = conn.recovery.on_packet_sent(1, pkt) {
                    requeue_lost_packets(conn, 1, &[evicted], cfg_af, pkt_thresh);
                }
                if hs_probe {
                    conn.recovery.loss_probes[1] -= 1;
                }
            }
        }

        // 3. 1-RTT packet (HANDSHAKE_DONE + ACK + ACK_FREQUENCY + control + STREAM), coalesced if room remains.
        let app_probe = conn.recovery.loss_probes[2] > 0;
        let cc_allow = conn.recovery.may_send() || app_probe;
        let app_want_data = cc_allow
            && (conn.handshake_done_queued
                || conn.path.queued
                || conn.ack_freq_to_send.is_some()
                || conn.app.crypto_tx.has_unsent()
                || conn.streams.has_pending_tx()
                || app_probe);
        if conn.app.keys.is_some()
            && (conn.app.rx_acks.ack_needed || app_want_data)
            && max_dgram.saturating_sub(pos) >= 48
        {
            let af_spec = if cc_allow {
                conn.ack_freq_to_send.map(|(t, d, r)| (conn.ack_freq_seq, t, d, r))
            } else {
                None
            };
            let room = if cc_allow && !app_probe {
                max_dgram.min(pos + conn.recovery.cc.available_window().max(64))
            } else {
                max_dgram
            };
            if let Some((n, pkt)) = encode_short_packet(
                conn.dcid.as_bytes(),
                &mut conn.app,
                &mut conn.streams,
                conn.app_key_phase,
                cc_allow && conn.handshake_done_queued,
                af_spec,
                cc_allow,
                app_probe,
                (cc_allow && conn.path.queued).then_some(&mut conn.path),
                now,
                &mut buf[pos..room],
            ) {
                pos += n;
                if (pkt.ctrl_flags & CTRL_HANDSHAKE_DONE) != 0 {
                    conn.handshake_done_queued = false;
                    conn.handshake_done_pn = Some(pkt.pn);
                }
                if (pkt.ctrl_flags & CTRL_ACK_FREQUENCY) != 0 {
                    conn.ack_freq_to_send = None;
                    conn.ack_freq_seq = conn.ack_freq_seq.saturating_add(1);
                    conn.recovery.ack_freq_sent_pn = Some(pkt.pn);
                }
                if let Some(evicted) = conn.recovery.on_packet_sent(2, pkt) {
                    requeue_lost_packets(conn, 2, &[evicted], cfg_af, pkt_thresh);
                }
                if app_probe {
                    conn.recovery.loss_probes[2] -= 1;
                }
            }
        }

        // 4. Nothing else to send: the client's token for its next connection.
        if pos == 0 && conn.handshake_complete && conn.early.is_some() {
            if let Some((n, pkt)) = early::token_packet(conn, now, &mut buf[..max_dgram]) {
                pos = n;
                let evicted = conn.recovery.on_packet_sent(2, pkt);
                requeue_lost_packets(conn, 2, evicted.as_slice(), cfg_af, pkt_thresh);
            }
        }

        if pos == 0 {
            return None;
        }

        conn.bytes_sent = conn.bytes_sent.saturating_add(pos as u64);
        let destination = conn.remote;
        let src_ip = conn.local_ip;
        self.timeout_dirty = true;
        Some(Transmit {
            destination,
            src_ip,
            size: pos,
            segment_size: None,
            ecn: None,
        })
    }

    /// Sends an Initial packet carrying `CONNECTION_CLOSE(CONNECTION_REFUSED)` when
    /// rejecting a new connection during soft stop (RFC 9000 §10.2.2).
    fn send_connection_refused(
        &mut self,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        client_scid: &[u8],
        client_dcid: &[u8],
    ) {
        let suite = Self::initial_suite();
        let keys = initial_keys_v1(&suite, client_dcid, rq::Side::Server);
        let mut payload = [0u8; 32];
        let mut out = [0u8; 256];
        let pn = 0u64;
        let pn_len = 1usize;
        if let Ok(p_len) = encode_frame(
            &Frame::ConnectionClose(crate::fused::frame::ConnectionCloseFrame {
                error_code: 0x02, // CONNECTION_REFUSED
                frame_type: Some(0),
                reason: &[],
            }),
            &mut payload,
        ) {
            if let Ok((hdr_len, pn_off)) = encode_long_header(
                LongPacketType::Initial,
                QUIC_VERSION_1,
                client_scid,
                client_dcid,
                &[],
                pn,
                pn_len,
                p_len + AEAD_TAG_LEN,
                &mut out,
            ) {
                out[hdr_len..hdr_len + p_len].copy_from_slice(&payload[..p_len]);
                if let Ok(n) = seal_in_place(
                    keys.local.header.as_ref(),
                    keys.local.packet.as_ref(),
                    &mut out,
                    pn_off,
                    pn_len,
                    pn,
                    p_len,
                ) {
                    self.pending_transmits.push_back(PendingDatagram {
                        destination: remote,
                        src_ip: local_ip,
                        data: out[..n].to_vec(),
                    });
                }
            }
        }
    }

    /// Decrypts and processes a single Initial packet for `handle`.
    fn process_initial_packet(
        &mut self,
        handle: ConnHandle,
        now: Instant,
        pn_offset: usize,
        pkt: &mut [u8],
    ) -> bool {
        let mut opened = Err(crate::fused::WireError::CryptoFailed);
        if let Some(conn) = self
            .slots
            .get(handle.index())
            .filter(|s| s.gen == handle.generation())
            .and_then(|s| s.live.as_ref())
        {
            if conn.initial.discarded {
                return false;
            }
            let Some(keys) = conn.initial.keys.as_ref() else {
                return false;
            };
            let largest = conn.initial.rx_acks.largest;
            opened = open_in_place(
                keys.remote.header.as_ref(),
                keys.remote.packet.as_ref(),
                pkt,
                pn_offset,
                largest,
            );
        }

        if let Ok(op) = opened {
            let mut is_new = false;
            if let Some(conn) = self.conn_mut(handle) {
                conn.bytes_received = conn.bytes_received.saturating_add(pkt.len() as u64);
                conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
                is_new = conn.initial.rx_acks.record(op.pn, now);
            }
            if is_new {
                let p_start = op.header_len;
                let p_end = p_start + op.payload_len;
                self.process_frames(handle, 0, &pkt[p_start..p_end], now);
            }
            true
        } else {
            false
        }
    }

    // --- Helper methods matching QuicEndpoint surface used by QuicListener ---

    /// Defers new connection handshakes until [`Self::accept_deferred`] (T560).
    pub const fn defer_accepts(&mut self) {
        self.deferring = true;
    }

    /// Whether [`QuicTransport::poll_event`] has something.
    #[must_use]
    pub fn has_events(&self) -> bool {
        !self.event_queue.is_empty()
    }

    /// Whether a new connection waits for [`Self::accept_deferred`].
    #[must_use]
    pub fn has_deferred(&self) -> bool {
        !self.deferred.is_empty()
    }

    /// Accepts the oldest deferred Initial; returns `false` if none waits.
    ///
    /// Already-deferred Initials are accepted even after [`Self::stop_accepting`]
    /// because they arrived before soft stop (T558).
    pub fn accept_deferred(&mut self, now: Instant) -> bool {
        let Some(mut d) = self.deferred.pop_front() else {
            return false;
        };
        let handle = self.alloc_connection(
            now,
            d.remote,
            d.local_ip,
            d.pkt_dcid,
            d.odcid,
            d.peer_scid,
            d.rscid,
            d.address_validated,
            d.counted_half_open,
        );
        let _ = self.process_initial_packet(handle, now, d.pn_offset, &mut d.packet);
        for (pn_offset, mut packet) in d.more {
            let _ = self.process_initial_packet(handle, now, pn_offset, &mut packet);
        }
        true
    }

    /// Whether datagrams from a pinned peer socket bypass [`Self::stop_accepting`] (T567).
    pub const fn serve_pinned_peer(&mut self, on: bool) {
        self.serving_pinned = on;
    }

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
                    lost_packets: c.recovery.lost_packets,
                    acks: c.recovery.ack_stats,
                });
            }
        }
        out
    }

    /// Installs the process-wide ACK compliance sink (Q-4).
    pub fn set_ack_sink(&mut self, sink: Arc<AckTotals>) {
        self.ack_sink = Some(sink);
    }

    /// Per-connection ACK compliance stats (Q-4).
    #[must_use]
    pub fn ack_stats(&self, conn: ConnHandle) -> Option<quinn_proto::AckStats> {
        self.conn_ref(conn).map(|c| c.recovery.ack_stats)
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

fn requeue_lost_packets(
    conn: &mut FusedConn,
    level: usize,
    lost: &[SentPacket],
    cfg_af: Option<(u32, Duration)>,
    pkt_thresh: u64,
) {
    for pkt in lost {
        if let Some((off, len)) = pkt.crypto_range {
            match level {
                0 => conn.initial.crypto_tx.queue_retransmit(off, len),
                1 => conn.handshake.crypto_tx.queue_retransmit(off, len),
                _ => conn.app.crypto_tx.queue_retransmit(off, len),
            }
        }
        if level == 2 {
            if (pkt.ctrl_flags & CTRL_HANDSHAKE_DONE) != 0 && !conn.handshake_done_acked {
                conn.handshake_done_queued = true;
            }
            if (pkt.ctrl_flags & CTRL_ACK_FREQUENCY) != 0
                && conn.recovery.ack_stats.ack_frequency_threshold.is_none()
            {
                if let Some((thresh, delay)) = cfg_af {
                    let delay_us = u64::try_from(delay.as_micros()).unwrap_or(25_000);
                    conn.ack_freq_to_send = Some((u64::from(thresh), delay_us, pkt_thresh));
                }
            }
            if (pkt.ctrl_flags & CTRL_NEW_TOKEN) != 0 {
                if let Some(e) = conn.early.as_deref_mut() {
                    e.token_due = true;
                }
            }
            if (pkt.ctrl_flags & CTRL_PATH) != 0 {
                conn.path.on_lost(pkt.pn);
            }
            conn.streams.on_control_lost(pkt);
            for &sf in pkt.stream_slice() {
                conn.streams.on_stream_frame_lost(sf);
            }
        }
    }
}

fn validate_peer_params(
    conn: &mut FusedConn,
    raw_tp: &[u8],
    now: Instant,
    cfg_af: Option<(u32, Duration)>,
    pkt_thresh: u64,
) -> bool {
    match TransportParams::decode_client(raw_tp) {
        Ok(tp) => {
            if tp.initial_source_connection_id != Some(conn.dcid) {
                conn.closing = Some(PendingClose {
                    error_code: ERR_TRANSPORT_PARAMETER_ERROR,
                    application: false,
                    reason: b"initial_source_connection_id mismatch".to_vec(),
                });
                return false;
            }
            conn.peer_params_validated = true;
            conn.streams.apply_peer_params(&tp);
            let peer_mtu = usize::try_from(tp.max_udp_payload_size)
                .unwrap_or(1200)
                .clamp(1200, 65527);
            conn.max_udp_payload = conn.max_udp_payload.min(peer_mtu);
            conn.recovery.cc.set_max_datagram_size(conn.max_udp_payload);
            conn.peer_max_ack_delay = Duration::from_millis(tp.max_ack_delay_ms);
            conn.path.allow_local(tp.active_connection_id_limit);
            conn.peer_ack_delay_exp = u8::try_from(tp.ack_delay_exponent).unwrap_or(3).min(20);
            if let (Some((thresh, delay)), Some(min_us)) = (cfg_af, tp.min_ack_delay_us) {
                let req_us = u64::try_from(delay.as_micros()).unwrap_or(25_000).max(min_us);
                conn.ack_freq_to_send = Some((u64::from(thresh), req_us, pkt_thresh));
                conn.recovery.ack_freq_requested_threshold = Some(u64::from(thresh));
                conn.recovery.ack_freq_requested_delay = Duration::from_micros(req_us);
            }
            if tp.max_idle_timeout_ms > 0 {
                let peer_idle = Duration::from_millis(tp.max_idle_timeout_ms);
                conn.idle_timeout = Some(match conn.idle_timeout {
                    Some(local) => local.min(peer_idle),
                    None => peer_idle,
                });
                conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
            }
            true
        }
        Err(_) => {
            conn.closing = Some(PendingClose {
                error_code: ERR_TRANSPORT_PARAMETER_ERROR,
                application: false,
                reason: b"invalid transport parameters".to_vec(),
            });
            false
        }
    }
}

fn encode_long_packet(
    pkt_type: LongPacketType,
    dcid: &[u8],
    scid: &[u8],
    space: &mut PacketSpace,
    now: Instant,
    force_probe: bool,
    out: &mut [u8],
) -> Option<(usize, SentPacket)> {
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
    let mut ack_eliciting = false;
    let mut crypto_range: Option<(u32, u32)> = None;
    let mut ctrl_flags = 0u16;

    if space.rx_acks.ack_needed {
        if let Some(n) = space.rx_acks.encode(now, 3, false, &mut payload[p_len..cap]) {
            p_len += n;
            space.rx_acks.on_ack_sent();
        }
    }

    if space.crypto_tx.has_unsent() {
        // Reserve up to 17 bytes for CRYPTO frame header (type + offset varint + len varint).
        let room = cap.saturating_sub(p_len).saturating_sub(17);
        if room > 0 {
            if let Some((offset, data)) = space.crypto_tx.next_chunk(room) {
                let dlen = data.len();
                let frame = Frame::Crypto { offset, data };
                if let Ok(n) = encode_frame(&frame, &mut payload[p_len..cap]) {
                    p_len += n;
                    ack_eliciting = true;
                    crypto_range = Some((offset as u32, dlen as u32));
                }
            }
        }
    }

    if force_probe && !ack_eliciting && p_len < cap {
        payload[p_len] = 0x01; // PING
        p_len += 1;
        ack_eliciting = true;
        ctrl_flags |= CTRL_PING;
    }

    if p_len == 0 {
        return None;
    }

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
    let mut pkt = SentPacket::new(pn, now, total as u16, ack_eliciting, ack_eliciting);
    pkt.crypto_range = crypto_range;
    pkt.ctrl_flags = ctrl_flags;
    Some((total, pkt))
}

#[allow(clippy::too_many_arguments)]
fn encode_short_packet(
    dcid: &[u8],
    space: &mut PacketSpace,
    streams: &mut StreamTable,
    key_phase: bool,
    send_handshake_done: bool,
    ack_freq: Option<(u64, u64, u64, u64)>,
    cc_allow: bool,
    force_probe: bool,
    path: Option<&mut PathState>,
    now: Instant,
    out: &mut [u8],
) -> Option<(usize, SentPacket)> {
    let pn = space.next_tx_pn;
    let pn_len = encode_pn_len(pn, space.largest_acked);
    let hdr_est = 1 + dcid.len() + pn_len;
    if out.len() <= hdr_est + AEAD_TAG_LEN + 4 {
        return None;
    }
    let (hdr_len, pn_off) = encode_short_header(false, key_phase, dcid, pn, pn_len, out).ok()?;
    let payload_end = out.len().checked_sub(AEAD_TAG_LEN)?;

    let mut p_len = 0usize;
    let mut ack_eliciting = false;
    let mut ctrl_flags = 0u16;
    let mut crypto_range: Option<(u32, u32)> = None;

    if send_handshake_done {
        if let Ok(n) = encode_frame(&Frame::HandshakeDone, &mut out[hdr_len + p_len..payload_end]) {
            p_len += n;
            ack_eliciting = true;
            ctrl_flags |= CTRL_HANDSHAKE_DONE;
        }
    }

    if space.rx_acks.has_pending_ack() {
        if let Some(n) = space.rx_acks.encode(now, 3, true, &mut out[hdr_len + p_len..payload_end]) {
            p_len += n;
            space.rx_acks.on_ack_sent();
        }
    }

    if let Some(path) = path {
        let n = path.encode(pn, &mut out[hdr_len + p_len..payload_end]);
        if n > 0 {
            p_len += n;
            ack_eliciting = true;
            ctrl_flags |= CTRL_PATH;
        }
    }

    if let Some((seq, thresh, max_delay_us, reorder_thresh)) = ack_freq {
        let frame = Frame::AckFrequency {
            sequence: seq,
            ack_eliciting_threshold: thresh,
            request_max_ack_delay: max_delay_us,
            reorder_threshold: reorder_thresh,
        };
        if let Ok(n) = encode_frame(&frame, &mut out[hdr_len + p_len..payload_end]) {
            p_len += n;
            ack_eliciting = true;
            ctrl_flags |= CTRL_ACK_FREQUENCY;
        }
    }

    if cc_allow && space.crypto_tx.has_unsent() {
        let room = (payload_end - hdr_len - p_len).saturating_sub(17);
        if room > 0 {
            if let Some((offset, data)) = space.crypto_tx.next_chunk(room) {
                let dlen = data.len();
                if let Ok(n) =
                    encode_frame(&Frame::Crypto { offset, data }, &mut out[hdr_len + p_len..payload_end])
                {
                    p_len += n;
                    ack_eliciting = true;
                    crypto_range = Some((offset as u32, dlen as u32));
                }
            }
        }
    }

    let smeta = if cc_allow {
        streams.encode_frames_tracked(&mut out[hdr_len + p_len..payload_end])
    } else {
        crate::fused::streams::EncodedStreamMeta::default()
    };
    if smeta.bytes_written > 0 {
        p_len += smeta.bytes_written;
        ack_eliciting = true;
        ctrl_flags |= smeta.ctrl_flags;
    }

    if force_probe && !ack_eliciting && hdr_len + p_len < payload_end {
        out[hdr_len + p_len] = 0x01; // PING
        p_len += 1;
        ack_eliciting = true;
        ctrl_flags |= CTRL_PING;
    }

    if p_len == 0 {
        return None;
    }

    while pn_len + p_len < 4 {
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
    let mut pkt = SentPacket::new(pn, now, total as u16, ack_eliciting, ack_eliciting);
    pkt.crypto_range = crypto_range;
    pkt.ctrl_flags = ctrl_flags;
    pkt.stream_frames = smeta.stream_frames;
    pkt.stream_frame_count = smeta.stream_frame_count;
    pkt.max_stream_data_id = smeta.max_stream_data_id;
    pkt.reset_stream = smeta.reset_stream;
    pkt.stop_sending = smeta.stop_sending;
    Some((total, pkt))
}

fn encode_close_packet(conn: &mut FusedConn, close: &PendingClose, out: &mut [u8]) -> Option<usize> {
    let mut payload = [0u8; 256];
    // Early data closed the connection before the client answered our first flight: it may have
    // no key but the Initial ones, and an Initial says nothing of the application (RFC 9000 §10.2.3).
    let first = conn.early.is_some() && !conn.initial.discarded;
    let hidden = PendingClose { error_code: ERR_APPLICATION, application: false, reason: Vec::new() };
    let close = if first && close.application { &hidden } else { close };
    let frame = Frame::ConnectionClose(crate::fused::frame::ConnectionCloseFrame {
        error_code: close.error_code,
        frame_type: if close.application && conn.app.keys.is_some() { None } else { Some(0) },
        reason: &close.reason[..close.reason.len().min(128)],
    });
    let p_len = encode_frame(&frame, &mut payload).ok()?;

    if let Some(keys) = conn.app.keys.as_ref().filter(|_| !first) {
        let pn = conn.app.next_tx_pn;
        let pn_len = encode_pn_len(pn, conn.app.largest_acked);
        // Application CONNECTION_CLOSE is >= 3 bytes (`0x1d`, error, reason_len) and `pn_len >= 1`.
        debug_assert!(pn_len + p_len >= 4);
        let (hdr_len, pn_off) =
            encode_short_header(false, conn.app_key_phase, conn.dcid.as_bytes(), pn, pn_len, out).ok()?;
        out[hdr_len..hdr_len + p_len].copy_from_slice(&payload[..p_len]);
        let n = seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), out, pn_off, pn_len, pn, p_len).ok()?;
        conn.app.next_tx_pn = pn.saturating_add(1);
        return Some(n);
    }

    let (pkt_type, space) = if !first && !conn.handshake.discarded && conn.handshake.keys.is_some() {
        (LongPacketType::Handshake, &mut conn.handshake)
    } else if !conn.initial.discarded && conn.initial.keys.is_some() {
        (LongPacketType::Initial, &mut conn.initial)
    } else {
        return None;
    };
    let keys = space.keys.as_ref()?;
    let pn = space.next_tx_pn;
    let pn_len = encode_pn_len(pn, space.largest_acked);
    // Transport CONNECTION_CLOSE is >= 4 bytes (`0x1c`, error, frame_type, reason_len).
    debug_assert!(pn_len + p_len >= 4);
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
    out[hdr_len..hdr_len + p_len].copy_from_slice(&payload[..p_len]);
    let n = seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), out, pn_off, pn_len, pn, p_len).ok()?;
    space.next_tx_pn = pn.saturating_add(1);
    Some(n)
}

impl Drop for FusedEndpoint {
    fn drop(&mut self) {
        if self.local_half_open > 0 {
            if let Some(c) = &self.half_open {
                let n = self.local_half_open;
                let _ = c.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(n))
                });
            }
            self.local_half_open = 0;
        }
    }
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
        if let Some((dcid, scid)) = unknown_version(data) {
            self.send_version_negotiation(remote, local_ip, dcid, scid);
            return Ok(DatagramOutcome::StatelessResponse);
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
                                .find_cid(dcid.as_bytes())
                                .or_else(|| self.initial_dcids.get(&dcid).copied());

                            let handle = if let Some(h) = handle {
                                h
                            } else if let Some(w) = self.elsewhere(dcid.as_bytes()).filter(|_| !any_accepted) {
                                // The rest of a handshake whose client a NAT gave another address.
                                return Ok(DatagramOutcome::Elsewhere(w));
                            } else if let Some(done) = self.late(now, dcid.as_bytes(), total_dgram_len) {
                                return Ok(done);
                            } else {
                                if total_dgram_len < MIN_INITIAL_DGRAM_LEN {
                                    offset = pkt_end;
                                    continue;
                                }
                                if !self.accepting && !self.serving_pinned {
                                    self.send_connection_refused(
                                        remote,
                                        local_ip,
                                        scid.as_bytes(),
                                        dcid.as_bytes(),
                                    );
                                    return Ok(DatagramOutcome::Accepted);
                                }
                                if let Some(d) = self.deferred.iter_mut().find(|d| d.pkt_dcid == dcid) {
                                    if d.more.len() < MAX_DEFERRED_MORE {
                                        d.more.push((pn_offset, self.rx_scratch[offset..pkt_end].to_vec()));
                                    }
                                    any_accepted = true;
                                    offset = pkt_end;
                                    continue;
                                }
                                let retry = crate::fused::retry::open_retry_token(
                                    &self.token_key,
                                    self.now_secs(now),
                                    RETRY_TOKEN_LIFETIME.as_secs(),
                                    remote.ip(),
                                    &token,
                                );
                                let (odcid, rscid, address_validated) = if let Some((odcid, rscid)) = retry {
                                    if rscid != dcid {
                                        offset = pkt_end;
                                        continue;
                                    }
                                    (odcid, Some(rscid), true)
                                } else if self.early.is_some() && early::opens_token(now, remote.ip(), &token) {
                                    (dcid, None, true)
                                } else {
                                    // No token, or one that proves nothing (of the process before,
                                    // say): the same (RFC 9000 §8.1.3).
                                    let need_retry = self.config.require_retry
                                        || (self.config.retry_threshold > 0
                                            && self.half_open_count() >= self.config.retry_threshold);
                                    if need_retry {
                                        self.send_retry(now, remote, local_ip, scid.as_bytes(), dcid.as_bytes());
                                        return Ok(DatagramOutcome::Accepted);
                                    }
                                    (dcid, None, false)
                                };

                                if self.deferring {
                                    let counted_half_open = !address_validated;
                                    if counted_half_open {
                                        self.inc_half_open();
                                    }
                                    self.deferred.push_back(DeferredInitial {
                                        remote,
                                        local_ip,
                                        pkt_dcid: dcid,
                                        odcid,
                                        peer_scid: scid,
                                        rscid,
                                        address_validated,
                                        counted_half_open,
                                        pn_offset,
                                        packet: self.rx_scratch[offset..pkt_end].to_vec(),
                                        more: Vec::new(),
                                    });
                                    any_accepted = true;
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
                                    rscid,
                                    address_validated,
                                    false,
                                )
                            };

                            let mut rx_buf = std::mem::take(&mut self.rx_scratch);
                            if self.process_initial_packet(
                                handle,
                                now,
                                pn_offset,
                                &mut rx_buf[offset..pkt_end],
                            ) {
                                any_accepted = true;
                            }
                            self.rx_scratch = rx_buf;
                        }
                        LongPacketType::Handshake => {
                            let Some(handle) = self.find_cid(dcid.as_bytes()) else {
                                if let Some(w) = self.elsewhere(dcid.as_bytes()).filter(|_| !any_accepted) {
                                    return Ok(DatagramOutcome::Elsewhere(w));
                                }
                                if let Some(done) = self.late(now, dcid.as_bytes(), total_dgram_len) {
                                    return Ok(done);
                                }
                                offset = pkt_end;
                                continue;
                            };
                            let mut opened = Err(crate::fused::WireError::CryptoFailed);
                            if let Some(conn) = self
                                .slots
                                .get(handle.index())
                                .filter(|s| s.gen == handle.generation())
                                .and_then(|s| s.live.as_ref())
                            {
                                if conn.handshake.discarded {
                                    offset = pkt_end;
                                    continue;
                                }
                                let Some(keys) = conn.handshake.keys.as_ref() else {
                                    offset = pkt_end;
                                    continue;
                                };
                                let largest = conn.handshake.rx_acks.largest;
                                opened = open_in_place(
                                    keys.remote.header.as_ref(),
                                    keys.remote.packet.as_ref(),
                                    &mut self.rx_scratch[offset..pkt_end],
                                    pn_offset,
                                    largest,
                                );
                            }

                            if let Ok(op) = opened {
                                any_accepted = true;
                                let mut became_validated = false;
                                let mut is_new = false;
                                if let Some(conn) = self.conn_mut(handle) {
                                    conn.bytes_received =
                                        conn.bytes_received.saturating_add((pkt_end - offset) as u64);
                                    conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
                                    if !conn.address_validated && conn.path.fallback.is_none() {
                                        conn.address_validated = true;
                                        became_validated = true;
                                    }
                                    if !conn.initial.discarded {
                                        conn.initial.discarded = true;
                                        conn.initial.keys = None;
                                        conn.recovery.discard_space(0);
                                    }
                                    is_new = conn.handshake.rx_acks.record(op.pn, now);
                                }
                                if became_validated {
                                    self.dec_half_open();
                                }
                                self.forget_initial_dcid(handle);
                                if is_new {
                                    let p_start = offset + op.header_len;
                                    let p_end = p_start + op.payload_len;
                                    let rx_buf = std::mem::take(&mut self.rx_scratch);
                                    self.process_frames(handle, 1, &rx_buf[p_start..p_end], now);
                                    self.rx_scratch = rx_buf;
                                }
                            }
                        }
                        LongPacketType::ZeroRtt => {
                            if self.early.is_some() && self.on_zero_rtt(now, dcid, pn_offset, offset, pkt_end) {
                                any_accepted = true;
                            }
                        }
                        // Servers never process Retry.
                        LongPacketType::Retry => {}
                    }
                    offset = pkt_end;
                }
                PacketHeader::Short(sh) => {
                    let pkt_end = offset + sh.packet_end;
                    let pn_offset = sh.pn_offset;
                    // Always of our length here; 0 is no ID of ours.
                    let cid = cid_key(sh.dcid).unwrap_or(0);
                    let known = self.cids.get(&cid).copied();
                    if known.is_none() && !any_accepted {
                        // Another worker's: the client's new address hashes to this socket.
                        if let Some(w) = self.elsewhere(sh.dcid) {
                            return Ok(DatagramOutcome::Elsewhere(w));
                        }
                        let mut dcid = [0u8; SCID_LEN];
                        if sh.dcid.len() == SCID_LEN {
                            dcid.copy_from_slice(sh.dcid);
                            if let Some(done) = self.late(now, &dcid, total_dgram_len) {
                                return Ok(done);
                            }
                            self.send_stateless_reset(now, remote, local_ip, dcid, pkt_end - offset);
                            return Ok(DatagramOutcome::StatelessResponse);
                        }
                    }
                    if let Some(handle) = known {
                        let mut opened = Err(crate::fused::WireError::CryptoFailed);
                        if let Some(conn) = self
                            .slots
                            .get_mut(handle.index())
                            .filter(|s| s.gen == handle.generation())
                            .and_then(|s| s.live.as_mut())
                        {
                            // RFC 9001 §5.7: no 1-RTT packet is read before the client's `Finished`,
                            // which may bring the certificate the bind requires. The client sends
                            // it again.
                            if !conn.handshake_complete {
                                break;
                            }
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
                            opened = if pkt_phase == conn.app_key_phase {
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
                                        let r = decrypt_after_hp(
                                            next_ref.remote.as_ref(),
                                            pkt,
                                            pn_offset,
                                            pn_len,
                                            largest,
                                        );
                                        if r.is_ok() {
                                            if let Some(next) = conn.app_next_keys.take() {
                                                let old_remote =
                                                    std::mem::replace(&mut keys.remote.packet, next.remote);
                                                keys.local.packet = next.local;
                                                conn.app_prev_remote = Some(old_remote);
                                                conn.app_key_phase = !conn.app_key_phase;
                                            }
                                        }
                                        r
                                    } else {
                                        Err(crate::fused::WireError::CryptoFailed)
                                    }
                                }
                            };
                        }
                        if let Ok(op) = opened {
                            any_accepted = true;
                            let mut is_new = false;
                            let mut moved = false;
                            let mut newest = false;
                            if let Some(conn) = self.conn_mut(handle) {
                                moved = conn.remote != remote;
                                if !moved {
                                    conn.bytes_received =
                                        conn.bytes_received.saturating_add((pkt_end - offset) as u64);
                                    conn.path.used_cid = cid;
                                }
                                conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
                                is_new = conn.app.rx_acks.record(op.pn, now);
                                newest = conn.app.rx_acks.largest == Some(op.pn);
                            }
                            if is_new {
                                let p_start = offset + op.header_len;
                                let p_end = p_start + op.payload_len;
                                let rx_buf = std::mem::take(&mut self.rx_scratch);
                                if moved {
                                    let from = Elsewhere { remote, local_ip, received: total_dgram_len, cid };
                                    self.on_other_address(handle, from, newest, &rx_buf[p_start..p_end], now);
                                }
                                self.process_app_packet(handle, op.pn, &rx_buf[p_start..p_end], now);
                                if moved {
                                    self.end_other_address(handle);
                                }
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
        if self.timeout_dirty {
            self.update_next_timeout();
            self.timeout_dirty = false;
        }
        self.next_timeout
    }

    fn handle_timeout(&mut self, now: Instant) {
        let mut handles = std::mem::take(&mut self.scratch_handles);
        let mut expired = std::mem::take(&mut self.scratch_expired);
        let mut lost = std::mem::take(&mut self.scratch_lost);
        handles.clear();
        expired.clear();

        for &idx in &self.active_handles {
            if let Some(c) = self.slots.get(idx as usize).and_then(|s| s.live.as_ref()) {
                handles.push(c.handle);
            }
        }

        let cfg_af = self.config.ack_frequency;
        let pkt_thresh = u64::from(self.config.packet_threshold.max(1));

        for &handle in &handles {
            if let Some(conn) = self.conn_mut(handle) {
                if let Some(idle) = conn.idle_deadline {
                    if now >= idle {
                        expired.push(handle);
                        continue;
                    }
                }
                // Delayed ACK timer (1-RTT).
                conn.app.rx_acks.on_timeout(now);

                // RFC 9002 loss-time / PTO timer.
                let probe_level = conn.recovery.on_timeout(
                    now,
                    conn.handshake_complete,
                    conn.peer_max_ack_delay,
                    &mut lost,
                );
                if !lost.is_empty() {
                    // Determine which space had time-threshold losses by re-checking spaces;
                    // `on_timeout` only populates `lost` from one space, so re-queue across spaces safely.
                    for lvl in 0..3 {
                        if !conn.recovery.spaces[lvl].discarded {
                            requeue_lost_packets(conn, lvl, &lost, cfg_af, pkt_thresh);
                        }
                    }
                }
                if let Some(lvl) = probe_level {
                    if lvl == 0 && !conn.initial.discarded {
                        conn.initial.crypto_tx.mark_retransmit();
                    } else if lvl == 1 && !conn.handshake.discarded {
                        conn.handshake.crypto_tx.mark_retransmit();
                    } else if lvl == 2 {
                        if conn.handshake_done_pn.is_some() && !conn.handshake_done_acked {
                            conn.handshake_done_queued = true;
                        }
                        conn.recovery.probed_packets(&mut lost);
                        requeue_lost_packets(conn, 2, &lost, cfg_af, pkt_thresh);
                    }
                }
            }
        }

        // Only a move sets this timer.
        let moved = if self.any_moved { &handles[..] } else { &[] };
        for &handle in moved {
            if self.conn_ref(handle).is_some_and(|c| c.path.validation.timer.is_some_and(|t| now >= t)) {
                self.on_path_timer(handle, now);
            }
        }
        for handle in expired.drain(..) {
            self.remove_connection(handle, ERR_NO_ERROR, b"idle timeout".to_vec());
        }
        if self.early.is_some() {
            self.expire_early(now);
        }
        self.scratch_handles = handles;
        self.scratch_expired = expired;
        self.scratch_lost = lost;
        self.update_next_timeout();
        self.timeout_dirty = false;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::QuicConfig;
    use crate::fused::frame::{encode_frame, Frame, StreamFrame};
    use crate::fused::header::{encode_long_header, encode_short_header, LongPacketType, QUIC_VERSION_1};
    use crate::fused::protect::{initial_keys_v1, seal_in_place};
    use quinn_proto::{ClientConfig, Connection, Dir, Endpoint, EndpointConfig, VarInt};
    use std::net::{Ipv4Addr, SocketAddrV4};

    pub(super) fn test_bind() -> Arc<BindTls> {
        let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
        let cfg = alcyon_config::parse_config(&format!(
            "frontend f\n  mode http\n  bind quic4@127.0.0.1:4433 ssl crt {crt} alpn h3\n"
        ))
        .expect("parse bind");
        alcyon_tls::tcp::from_bind_config(&cfg.frontends[0].binds[0]).expect("bind tls")
    }

    pub(super) fn make_client(server_addr: SocketAddr, now: Instant) -> (Endpoint, quinn_proto::ConnectionHandle, Connection) {
        let mut ccfg = ClientConfig::new(Arc::new(
            crate::crypto::QuicClientConfig::without_verification(&[b"h3"], provider::active())
                .expect("client config"),
        ));
        let mut tcfg = quinn_proto::TransportConfig::default();
        tcfg.receive_window(VarInt::from_u32(65536));
        ccfg.transport_config(Arc::new(tcfg));
        let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (h, c) = ep.connect(now, ccfg, server_addr, "localhost").expect("connect");
        (ep, h, c)
    }

    pub(super) fn pump(
        now: Instant,
        server: &mut FusedEndpoint,
        cep: &mut Endpoint,
        ch: quinn_proto::ConnectionHandle,
        cconn: &mut Connection,
        client_addr: SocketAddr,
        server_addr: SocketAddr,
    ) {
        let mut out = Vec::new();
        let mut sbuf = vec![0u8; 2048];
        for _ in 0..8 {
            while let Some(t) = cconn.poll_transmit(now, 1, &mut out) {
                let _ = server.handle_datagram(now, client_addr, Some(server_addr.ip()), &out[..t.size]);
                out.clear();
            }
            while let Some(tx) = server.poll_transmit(now, &mut sbuf) {
                let mut resp = Vec::new();
                if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, e)) = cep.handle(
                    now,
                    server_addr,
                    None,
                    None,
                    sbuf[..tx.size].into(),
                    &mut resp,
                ) {
                    cconn.handle_event(e);
                }
            }
            while let Some(ev) = cconn.poll_endpoint_events() {
                if let Some(ce) = cep.handle_event(ch, ev) {
                    cconn.handle_event(ce);
                }
            }
            while cconn.poll().is_some() {}
        }
    }

    #[test]
    fn ack_tracker_dedup_and_32_range_cap() {
        let now = Instant::now();
        let mut at = AckTracker::default();
        assert!(at.record(0, now));
        assert!(!at.record(0, now));
        for i in 1..40u64 {
            assert!(at.record(i * 2, now));
        }
        assert!(at.range_count() <= 32);
        let mut buf = [0u8; 256];
        assert!(at.encode(now, 3, true, &mut buf).is_some());
    }

    /// Uploads 150 small packets of which `lost` never arrive, then lets the client recover.
    /// Returns what the server read.
    fn upload_with_losses(lost: impl Fn(usize) -> bool) -> (Vec<u8>, Vec<u8>) {
        let mut now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55555));
        let mut server = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let mut h = None;
        while let Some(ev) = server.poll_event() {
            if let TransportEvent::HandshakeComplete { conn, .. } = ev {
                h = Some(conn);
            }
        }
        let h = h.expect("handshake complete");

        let sid = cconn.streams().open(Dir::Bi).expect("open bi");
        let (mut sent, mut out) = (Vec::new(), Vec::new());
        for i in 0..150usize {
            let piece = [u8::try_from(i).expect("small"); 10];
            assert_eq!(cconn.send_stream(sid).write(&piece).expect("write"), piece.len());
            sent.extend_from_slice(&piece);
            while let Some(t) = cconn.poll_transmit(now, 1, &mut out) {
                if !lost(i) {
                    let _ = server.handle_datagram(now, client_addr, Some(server_addr.ip()), &out[..t.size]);
                }
                out.clear();
            }
        }
        cconn.send_stream(sid).finish().expect("finish");

        let mut got = Vec::new();
        for _ in 0..100 {
            now += Duration::from_millis(50);
            cconn.handle_timeout(now);
            server.handle_timeout(now);
            pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
            assert!(!cconn.is_closed(), "the server closed the connection after {} bytes", got.len());
            let mut buf = [0u8; 4096];
            if let Ok(r) = server.read_stream(h, StreamId(sid.into()), &mut buf) {
                got.extend_from_slice(&buf[..r.bytes_read]);
                if r.fin {
                    break;
                }
            }
        }
        (sent, got)
    }

    /// One lost packet with many behind it: the data behind it waits, whatever the number of
    /// packets it came in.
    #[test]
    fn an_upload_survives_one_lost_packet_with_many_behind_it() {
        let (sent, got) = upload_with_losses(|i| i == 0);
        assert_eq!(got, sent);
    }

    /// More gaps than a stream keeps track of: the packet beyond is not acknowledged, and the
    /// client sends its data again (HAProxy: `NCB_RET_GAP_SIZE` in `qcc_recv`).
    #[test]
    fn an_upload_survives_every_other_packet_lost() {
        let (sent, got) = upload_with_losses(|i| i % 2 == 0);
        assert_eq!(got, sent);
    }

    /// A client whose connection the server no longer has is told so by the first packet it
    /// sends, up to `reset_rate` times a second.
    #[test]
    fn a_client_of_a_forgotten_connection_gets_a_stateless_reset() {
        for (rate, told) in [(1000, true), (1, false), (0, true)] {
            let now = Instant::now();
            let (server_addr, client_addr): (SocketAddr, SocketAddr) = ("127.0.0.1:4433".parse().expect("addr"), "127.0.0.1:50001".parse().expect("addr"));
            let cfg = QuicConfig { reset_rate: rate, ..QuicConfig::default() };
            let mut server = FusedEndpoint::new(cfg, test_bind(), None).expect("server");
            let (mut cep, ch, mut cconn) = make_client(server_addr, now);
            pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
            assert!(!cconn.is_handshaking() && server.connection_count() == 1);
            let handle = server.slots.iter().find_map(|s| s.live.as_ref()).expect("live").handle;
            server.drop_connection(handle);
            assert_eq!(server.connection_count(), 0);
            // One packet of someone else's takes the whole rate of 1.
            let mut other = [5u8; 60];
            other[0] = 0x40;
            let _ = server.handle_datagram(now, "127.0.0.1:9".parse().expect("addr"), None, &other);
            cconn.ping();
            pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
            assert_eq!(cconn.is_closed(), told, "rate {rate}");
            if !told {
                let later = now + Duration::from_secs(2);
                cconn.ping();
                pump(later, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
                assert!(cconn.is_closed(), "in a later second");
            }
        }
    }

    #[test]
    fn fused_endpoint_in_process_handshake_streams_timeouts_and_closes() {
        let now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55555));
        let mut qcfg = QuicConfig::default();
        qcfg.max_idle_timeout = Some(Duration::from_secs(5));
        let mut server = FusedEndpoint::new(qcfg, test_bind(), None).expect("server");

        // Helper surface checks on empty endpoint + closed handle.
        assert!(!server.has_deferred());
        assert!(!server.accept_deferred(now));
        server.serve_pinned_peer(true);
        assert_eq!(server.connection_count(), 0);
        assert!(server.connection_infos().is_empty());
        let bogus = ConnHandle::new(99, 1);
        assert!(server.ack_stats(bogus).is_none());
        assert_eq!(server.alpn(bogus), None);
        assert_eq!(server.server_name(bogus), None);
        assert_eq!(server.local_ip_of(bogus), None);
        assert!(server.write_stream(bogus, StreamId(0), b"x", false).is_err());
        assert!(server.read_stream(bogus, StreamId(0), &mut [0u8; 8]).is_err());
        assert!(server.open_stream(bogus, StreamDirection::Unidirectional).is_err());
        assert!(server.finish_stream(bogus, StreamId(0)).is_err());
        assert!(server.reset_stream(bogus, StreamId(0), 1).is_err());
        assert!(server.drain_stream_direct(bogus, StreamId(0), 8, |_, _| {}).is_err());
        server.stop_sending(bogus, StreamId(0), 1);
        server.remove_connection(bogus, 0, Vec::new());

        // Short / malformed datagrams are ignored.
        assert_eq!(server.handle_datagram(now, client_addr, None, &[0x00, 0x01]).expect("ign"), DatagramOutcome::Ignored);
        assert_eq!(server.handle_datagram(now, client_addr, None, &[0x40; 16]).expect("ign"), DatagramOutcome::StatelessResponse);

        // Complete handshake in-process with quinn-proto client.
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        // Send first flight once and duplicate it to hit initial_dcids + duplicate PN paths.
        let mut first = Vec::new();
        if let Some(t) = cconn.poll_transmit(now, 1, &mut first) {
            let pkt = first[..t.size].to_vec();
            let _ = server.handle_datagram(now, client_addr, Some(server_addr.ip()), &pkt);
            let _ = server.handle_datagram(now, client_addr, Some(server_addr.ip()), &pkt);
        }
        // Check Handshake-phase connection_infos + PTO timeout before completing handshake.
        let infos = server.connection_infos();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].state, ConnPhase::Handshake);
        server.update_next_timeout();
        assert!(server.poll_timeout().is_some());
        server.handle_timeout(now + Duration::from_secs(2));

        // Finish handshake.
        pump(now + Duration::from_millis(10), &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        assert!(!cconn.is_handshaking());
        assert!(server.transmit_polls() > 0);

        let mut conn_handle = None;
        while let Some(ev) = server.poll_event() {
            if let TransportEvent::HandshakeComplete { conn, .. } = ev {
                conn_handle = Some(conn);
            }
        }
        let h = conn_handle.expect("handshake complete");
        assert_eq!(server.alpn(h), Some(b"h3".to_vec()));
        assert_eq!(server.server_name(h).as_deref(), Some("localhost"));
        assert_eq!(server.local_ip_of(h), Some(server_addr.ip()));
        assert_eq!(server.connection_infos()[0].state, ConnPhase::Established);

        // Exercise stream open, read_stream, write_stream, finish_stream, reset_stream, stop_sending.
        let sid = cconn.streams().open(Dir::Bi).expect("open bi");
        let _ = cconn.send_stream(sid).write(b"ping");
        let _ = cconn.send_stream(sid).finish();
        pump(now + Duration::from_millis(20), &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let mut rbuf = [0u8; 16];
        let rr = server.read_stream(h, StreamId(sid.into()), &mut rbuf).expect("read");
        assert_eq!(&rbuf[..rr.bytes_read], b"ping");
        assert!(rr.fin);
        assert_eq!(server.write_stream(h, StreamId(sid.into()), b"pong", false).expect("write"), 4);
        server.finish_stream(h, StreamId(sid.into())).expect("finish");
        let srv_uni = server.open_stream(h, StreamDirection::Unidirectional).expect("open uni");
        server.reset_stream(h, srv_uni, 0x0100).expect("reset");
        server.stop_sending(h, StreamId(sid.into()), 0x0100);
        // Tiny buffer in poll_transmit returns None without crashing.
        let mut tiny = [0u8; 8];
        assert!(server.poll_transmit(now + Duration::from_millis(25), &mut tiny).is_none());
        pump(now + Duration::from_millis(30), &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);

        // Server-initiated close_connection -> Closing state -> emits short CONNECTION_CLOSE -> removes conn.
        server.close_connection(h, 0x0100, b"done");
        assert_eq!(server.connection_infos()[0].state, ConnPhase::Closing);
        let mut cbuf = [0u8; 1200];
        let close_tx = server.poll_transmit(now + Duration::from_millis(40), &mut cbuf);
        assert!(close_tx.is_some());
        assert_eq!(server.connection_count(), 0);
        let mut saw_closed = false;
        while let Some(ev) = server.poll_event() {
            if matches!(ev, TransportEvent::ConnectionClosed { conn, error_code: 0x0100, .. } if conn == h) {
                saw_closed = true;
            }
        }
        assert!(saw_closed);

        // Second connection: test peer CONNECTION_CLOSE and idle timeout + free_slots reuse.
        let (mut cep2, ch2, mut cconn2) = make_client(server_addr, now);
        pump(now + Duration::from_millis(50), &mut server, &mut cep2, ch2, &mut cconn2, client_addr, server_addr);
        cconn2.close(now + Duration::from_millis(60), VarInt::from_u32(0), b"bye".as_slice().into());
        pump(now + Duration::from_millis(60), &mut server, &mut cep2, ch2, &mut cconn2, client_addr, server_addr);
        assert_eq!(server.connection_count(), 0);

        // Third connection: test Handshake-phase close_connection (long-header CONNECTION_CLOSE) + idle timeout.
        while server.poll_event().is_some() {}
        let (_cep3, _ch3, mut cconn3) = make_client(server_addr, now);
        let mut f3 = Vec::new();
        if let Some(t) = cconn3.poll_transmit(now, 1, &mut f3) {
            let _ = server.handle_datagram(now, client_addr, None, &f3[..t.size]);
        }
        let h3 = server.slots[server.active_handles[0] as usize].live.as_ref().expect("h3").handle;
        server.close_connection(h3, ERR_PROTOCOL_VIOLATION, b"hs-close");
        assert!(server.poll_transmit(now, &mut cbuf).is_some());
        assert_eq!(server.connection_count(), 0);

        // Fourth connection: idle timeout removes connection.
        let (_cep4, _ch4, mut cconn4) = make_client(server_addr, now);
        let mut f4 = Vec::new();
        if let Some(t) = cconn4.poll_transmit(now, 1, &mut f4) {
            let _ = server.handle_datagram(now, client_addr, None, &f4[..t.size]);
        }
        assert_eq!(server.connection_count(), 1);
        server.handle_timeout(now + Duration::from_secs(10));
        assert_eq!(server.connection_count(), 0);

        // stop_accepting refuses new Initials with CONNECTION_REFUSED when not serving a pinned peer.
        server.serve_pinned_peer(false);
        server.stop_accepting();
        assert_eq!(server.handle_datagram(now, client_addr, None, &f4).expect("stop"), DatagramOutcome::Accepted);
        assert_eq!(server.connection_count(), 0);
        let mut refuse_buf = vec![0u8; 256];
        assert!(server.poll_transmit(now, &mut refuse_buf).is_some(), "expected CONNECTION_REFUSED transmit");
    }

    #[test]
    fn fused_endpoint_error_frames_and_retry_token_rejection() {
        let now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55556));
        let mut qcfg = QuicConfig::default();
        qcfg.retry_threshold = 1;
        let mut server = FusedEndpoint::new(qcfg, test_bind(), None).expect("server");

        // Build a synthetic 1200-byte Initial with an invalid Retry token -> ignored.
        let suite = FusedEndpoint::initial_suite();
        let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        let scid = b"\x11\x12\x13\x14\x15\x16\x17\x18";
        let ckeys = initial_keys_v1(&suite, dcid, rq::Side::Client);
        let mut bad_tok_pkt = vec![0u8; 1200];
        let (hl, po) = encode_long_header(
            LongPacketType::Initial,
            QUIC_VERSION_1,
            dcid,
            scid,
            b"invalid-retry-token",
            0,
            1,
            1200 - 45,
            &mut bad_tok_pkt,
        )
        .expect("hdr");
        let _ = seal_in_place(
            ckeys.local.header.as_ref(),
            ckeys.local.packet.as_ref(),
            &mut bad_tok_pkt,
            po,
            1,
            0,
            1200 - hl - 16,
        );
        assert_eq!(server.handle_datagram(now, client_addr, None, &bad_tok_pkt).expect("bad tok"), DatagramOutcome::Ignored);

        // Valid Initial with malformed frame payload -> queues CONNECTION_CLOSE (ERR_PROTOCOL_VIOLATION).
        let mut bad_frame_pkt = vec![0u8; 1200];
        let payload_len = 1200 - 27 - 16;
        let (hl2, po2) = encode_long_header(
            LongPacketType::Initial,
            QUIC_VERSION_1,
            dcid,
            scid,
            &[],
            0,
            1,
            payload_len + 16,
            &mut bad_frame_pkt,
        )
        .expect("hdr2");
        bad_frame_pkt[hl2] = 0x40;
        bad_frame_pkt[hl2 + 1] = 0xff; // unknown frame type
        let total = seal_in_place(
            ckeys.local.header.as_ref(),
            ckeys.local.packet.as_ref(),
            &mut bad_frame_pkt,
            po2,
            1,
            0,
            payload_len,
        )
        .expect("seal");
        assert_eq!(server.handle_datagram(now, client_addr, None, &bad_frame_pkt[..total]).expect("bad frame"), DatagramOutcome::Accepted);
        // Second client hits retry_threshold=1 and gets a Retry packet.
        let mut init2 = vec![0u8; 1200];
        let dcid2 = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11";
        let ckeys2 = initial_keys_v1(&suite, dcid2, rq::Side::Client);
        let (hl3, po3) = encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, dcid2, scid, &[], 0, 1, payload_len + 16, &mut init2).expect("h3");
        let _ = hl3;
        let t3 = seal_in_place(ckeys2.local.header.as_ref(), ckeys2.local.packet.as_ref(), &mut init2, po3, 1, 0, payload_len).expect("s3");
        assert_eq!(server.handle_datagram(now, client_addr, None, &init2[..t3]).expect("retry"), DatagramOutcome::Accepted);
        let mut out = [0u8; 1500];
        assert!(server.poll_transmit(now, &mut out).is_some()); // Retry
        assert!(server.poll_transmit(now, &mut out).is_some()); // Initial CONNECTION_CLOSE

        // Exercise process_frames error branches directly on a 1-RTT connection.
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        let mut qcfg2 = QuicConfig::default();
        qcfg2.max_idle_timeout = Some(Duration::from_secs(5));
        let mut s2 = FusedEndpoint::new(qcfg2, test_bind(), None).expect("s2");
        pump(now, &mut s2, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let h = s2.active_handles[0];
        let handle = s2.slots[h as usize].live.as_ref().expect("live").handle;
        // Inject PING, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, invalid STREAM (server uni 3), invalid RESET_STREAM, invalid STOP_SENDING.
        let mut fbuf = [0u8; 128];
        let mut p = 0;
        p += encode_frame(&Frame::Ping, &mut fbuf[p..]).expect("ping");
        p += encode_frame(&Frame::MaxData(1_000_000), &mut fbuf[p..]).expect("md");
        p += encode_frame(&Frame::MaxStreamData { stream_id: 0, max_data: 1_000_000 }, &mut fbuf[p..]).expect("msd");
        p += encode_frame(&Frame::MaxStreams { bidi: true, max_streams: 200 }, &mut fbuf[p..]).expect("ms");
        p += encode_frame(&Frame::DataBlocked(100), &mut fbuf[p..]).expect("db");
        s2.process_frames(handle, 2, &fbuf[..p], now);
        // Invalid STREAM on server uni stream 3 -> sets closing
        let n_bad = encode_frame(&Frame::Stream(StreamFrame { stream_id: 3, offset: 0, fin: false, has_len: true, data: b"x" }), &mut fbuf).expect("sf");
        s2.process_frames(handle, 2, &fbuf[..n_bad], now);
        assert!(s2.conn_ref(handle).expect("c").closing.is_some());
        s2.conn_mut(handle).expect("c").closing = None;
        // Invalid RESET_STREAM on server uni stream 3 -> sets closing
        let n_bad_r = encode_frame(&Frame::ResetStream { stream_id: 3, error_code: 1, final_size: 0 }, &mut fbuf).expect("rs");
        s2.process_frames(handle, 2, &fbuf[..n_bad_r], now);
        assert!(s2.conn_ref(handle).expect("c").closing.is_some());
        s2.conn_mut(handle).expect("c").closing = None;
        // STOP_SENDING on a never-opened client bidi stream (id 12) opens and stops it.
        s2.event_queue.clear();
        let n_new_ss = encode_frame(&Frame::StopSending { stream_id: 12, error_code: 0x05 }, &mut fbuf).expect("ss12");
        s2.process_frames(handle, 2, &fbuf[..n_new_ss], now);
        assert!(
            matches!(
                s2.event_queue.pop_front(),
                Some(TransportEvent::StreamOpened { conn, stream_id, dir })
                    if conn == handle && stream_id == StreamId(12) && dir == StreamDirection::Bidirectional
            ),
            "expected StreamOpened for stream 12"
        );
        assert!(
            matches!(
                s2.event_queue.pop_front(),
                Some(TransportEvent::StreamStopped { conn, stream_id, error_code })
                    if conn == handle && stream_id == StreamId(12) && error_code == 0x05
            ),
            "expected StreamStopped(12, 0x05)"
        );
        // Invalid STOP_SENDING on client uni stream 2 -> sets closing
        let n_bad_ss = encode_frame(&Frame::StopSending { stream_id: 2, error_code: 1 }, &mut fbuf).expect("ss");
        s2.process_frames(handle, 2, &fbuf[..n_bad_ss], now);
        assert!(s2.conn_ref(handle).expect("c").closing.is_some());
        // Crypto buffer overflow in process_frames -> sets closing
        s2.conn_mut(handle).expect("c").closing = None;
        let big_crypto = vec![0u8; 70_000];
        let mut cframe = vec![0u8; 70_100];
        let n_cf = encode_frame(&Frame::Crypto { offset: 10, data: &big_crypto }, &mut cframe).expect("cf");
        s2.process_frames(handle, 2, &cframe[..n_cf], now);
        assert!(s2.conn_ref(handle).expect("c").closing.is_some());
        // Spoofed key-phase short packet is rejected without rotating keys.
        let scid_bytes = s2.conn_ref(handle).expect("c").scid.as_bytes().to_vec();
        let mut spoof = [0u8; 64];
        let _ = encode_short_header(false, true, &scid_bytes, 999, 2, &mut spoof);
        assert_eq!(s2.handle_datagram(now, client_addr, None, &spoof).expect("spoof"), DatagramOutcome::Ignored);

        // Additional edge branches on s2:
        // 1. Stale generation handle checks on conn_mut, conn_ref, find_cid, remove_connection.
        let stale = ConnHandle::new(handle.index() as u32, handle.generation().wrapping_add(1));
        assert!(s2.conn_ref(stale).is_none());
        assert!(s2.conn_mut(stale).is_none());
        assert!(s2.find_cid(b"8 bytes.").is_none() && s2.find_cid(b"short").is_none());
        s2.remove_connection(stale, 0, Vec::new());

        // 2. Empty datagram, 0-RTT/Retry long headers, unknown-SCID Handshake, Initial/Handshake after discard.
        assert_eq!(s2.handle_datagram(now, client_addr, None, &[]).expect("empty"), DatagramOutcome::Ignored);
        let mut z_pkt = [0u8; 64];
        let (zl, _) = encode_long_header(LongPacketType::ZeroRtt, QUIC_VERSION_1, &scid_bytes, scid, &[], 0, 1, 20, &mut z_pkt).expect("0rtt");
        assert_eq!(s2.handle_datagram(now, client_addr, None, &z_pkt[..zl + 20]).expect("0rtt"), DatagramOutcome::Ignored);
        let mut hs_bad = [0u8; 64];
        let (hlb, _) = encode_long_header(LongPacketType::Handshake, QUIC_VERSION_1, b"badscid0", scid, &[], 0, 1, 20, &mut hs_bad).expect("hsbad");
        assert_eq!(s2.handle_datagram(now, client_addr, None, &hs_bad[..hlb + 20]).expect("hsbad"), DatagramOutcome::Ignored);
        // Handshake packet after handshake.discarded = true -> ignored.
        s2.conn_mut(handle).expect("c").handshake.discarded = true;
        let (hld, _) = encode_long_header(LongPacketType::Handshake, QUIC_VERSION_1, &scid_bytes, scid, &[], 0, 1, 20, &mut hs_bad).expect("hsd");
        assert_eq!(s2.handle_datagram(now, client_addr, None, &hs_bad[..hld + 20]).expect("hsd"), DatagramOutcome::Ignored);

        // 3. process_frames: ResetStream opening new stream, MaxData/MaxStreamData waking blocked stream.
        s2.conn_mut(handle).expect("c").closing = None;
        let nr = encode_frame(&Frame::ResetStream { stream_id: 20, error_code: 1, final_size: 0 }, &mut fbuf).expect("rs20");
        s2.process_frames(handle, 2, &fbuf[..nr], now);
        // Force a blocked stream (> peer's initial stream window) then feed MaxData & MaxStreamData to emit StreamWritable.
        let sid_b = s2.open_stream(handle, StreamDirection::Bidirectional).expect("open bi");
        let big = vec![b'x'; 20_000_000];
        let _ = s2.write_stream(handle, sid_b, &big, false);
        let nmd = encode_frame(&Frame::MaxData(u64::MAX / 4), &mut fbuf).expect("md");
        s2.process_frames(handle, 2, &fbuf[..nmd], now);
        let _ = s2.write_stream(handle, sid_b, &big, false);
        let nmsd = encode_frame(&Frame::MaxStreamData { stream_id: sid_b.0, max_data: u64::MAX / 4 }, &mut fbuf).expect("msd");
        s2.process_frames(handle, 2, &fbuf[..nmsd], now);

        // 4. drive_tls on level 2 (HsState::Done -> read_hs + peer_transport_params), empty ready, and bogus handle.
        assert!(s2.conn_ref(handle).expect("c").tls.peer_transport_params().is_some());
        s2.drive_tls(stale, 0, now);
        s2.drive_tls(handle, 2, now); // empty ready -> early return
        s2.conn_mut(handle).expect("c").app.crypto_rx.push(0, &[0x04, 0x00, 0x00, 0x01, 0x00]); // malformed post-HS -> tls error
        s2.drive_tls(handle, 2, now);
        assert!(s2.conn_ref(handle).expect("c").closing.is_some());

        // 5. encode_long_packet, encode_short_packet, encode_close_packet edge cases (tiny out, empty payload, padding < 4, Handshake close, no keys).
        {
            let c = s2.conn_mut(handle).expect("c");
            c.closing = None;
            // validate_peer_params mismatch and invalid bytes
            let mut bad_tp = TransportParams::default();
            bad_tp.initial_source_connection_id = Some(ConnectionId::new(b"wrongcid"));
            assert!(!validate_peer_params(c, &bad_tp.encode(), now, None, 3));
            assert_eq!(c.closing.as_ref().map(|cl| cl.error_code), Some(ERR_TRANSPORT_PARAMETER_ERROR));
            c.closing = None;
            assert!(!validate_peer_params(c, &[0x01, 0x05, 0x00], now, None, 3));
            assert_eq!(c.closing.as_ref().map(|cl| cl.error_code), Some(ERR_TRANSPORT_PARAMETER_ERROR));
            c.closing = None;

            let mut tiny = [0u8; 8];
            assert!(encode_short_packet(c.dcid.as_bytes(), &mut c.app, &mut c.streams, false, false, None, true, false, None, now, &mut tiny).is_none());
            // Empty streams + 1-byte HANDSHAKE_DONE with pn_len=1 pads to 4 bytes.
            c.streams = StreamTable::new(&TransportParams::default());
            let mut big = [0u8; 256];
            c.app.rx_acks.ack_needed = false;
            assert!(encode_short_packet(c.dcid.as_bytes(), &mut c.app, &mut c.streams, false, true, None, true, false, None, now, &mut big).is_some());
            // Empty short packet returns None.
            assert!(encode_short_packet(c.dcid.as_bytes(), &mut c.app, &mut c.streams, false, false, None, true, false, None, now, &mut big).is_none());
            // Short close with 0-byte reason.
            let pc = PendingClose { error_code: 0, application: true, reason: Vec::new() };
            assert!(encode_close_packet(c, &pc, &mut big).is_some());
            // Handshake-space close + all-discarded close (None).
            c.app.keys = None;
            c.handshake.discarded = false;
            assert!(encode_close_packet(c, &pc, &mut big).is_some());
            // Long packet tiny buffer & empty payload.
            c.handshake.rx_acks.ack_needed = false;
            c.handshake.crypto_tx.mark_acked();
            assert!(encode_long_packet(LongPacketType::Handshake, c.dcid.as_bytes(), c.scid.as_bytes(), &mut c.handshake, now, false, &mut tiny).is_none());
            assert!(encode_long_packet(LongPacketType::Handshake, c.dcid.as_bytes(), c.scid.as_bytes(), &mut c.handshake, now, false, &mut big).is_none());
            c.handshake.discarded = true;
            c.initial.discarded = true;
            assert!(encode_close_packet(c, &pc, &mut big).is_none());
            // PTO re-queuing HANDSHAKE_DONE when unacked.
            c.handshake_complete = true;
            c.handshake_done_pn = Some(1);
            c.handshake_done_acked = false;
            c.handshake_done_queued = false;
            c.recovery.spaces[2].in_flight_ack_eliciting = 1;
            c.recovery.spaces[2].time_of_last_ack_eliciting = Some(now);
            c.idle_deadline = None;
        }
        s2.handle_timeout(now + Duration::from_secs(1));
        assert!(s2.conn_ref(handle).expect("c").handshake_done_queued);
        // build_conn_datagram when closing has no available keys removes conn and returns None.
        if let Some(c) = s2.conn_mut(handle) {
            c.closing = Some(PendingClose { error_code: 0, application: true, reason: Vec::new() });
        }
        assert!(s2.build_conn_datagram(handle, now, &mut out).is_none());
        // remove_connection on already-removed slot with matching generation returns cleanly.
        s2.remove_connection(handle, 0, Vec::new());

        // 7. Short packet when app_secrets is None and wrong key phase -> CryptoFailed (Ignored).
        let (mut cep3, ch3, mut cconn3) = make_client(server_addr, now);
        let mut qcfg3 = QuicConfig::default();
        qcfg3.max_idle_timeout = None; // exercises idle_timeout None -> peer_idle branch!
        let mut s3 = FusedEndpoint::new(qcfg3, test_bind(), None).expect("s3");
        pump(now, &mut s3, &mut cep3, ch3, &mut cconn3, client_addr, server_addr);
        let h3 = s3.slots[s3.active_handles[0] as usize].live.as_ref().expect("live").handle;
        let scid3 = s3.conn_ref(h3).expect("c").scid.as_bytes().to_vec();
        // Force a key update on cconn3, send 2 bytes on a uni stream so quinn-proto emits a
        // key-updated 1-RTT packet and s3 rotates keys + saves app_prev_remote, then test a
        // reordered packet sealed with the previous phase key.
        cconn3.force_key_update();
        let ku_s = cconn3.streams().open(Dir::Uni).expect("ku stream");
        let _ = cconn3.send_stream(ku_s).write(b"ku");
        pump(now + Duration::from_millis(5), &mut s3, &mut cep3, ch3, &mut cconn3, client_addr, server_addr);
        assert!(s3.conn_ref(h3).expect("c").app_prev_remote.is_some());
        {
            // Seal a valid 1-RTT packet with previous remote key and old phase bit -> accepted!
            let c = s3.conn_ref(h3).expect("c");
            let old_phase = !c.app_key_phase;
            let mut prev_pkt = [0u8; 64];
            let (phl, ppo) = encode_short_header(false, old_phase, &scid3, 500, 2, &mut prev_pkt).expect("ph");
            prev_pkt[phl] = 0x01; // PING
            let prev_len = seal_in_place(
                c.app.keys.as_ref().expect("k").remote.header.as_ref(),
                c.app_prev_remote.as_ref().expect("prev").as_ref(),
                &mut prev_pkt,
                ppo,
                2,
                500,
                4,
            )
            .expect("seal prev");
            assert_eq!(s3.handle_datagram(now, client_addr, None, &prev_pkt[..prev_len]).expect("prev"), DatagramOutcome::Accepted);
        }
        // Retry token with mismatched rscid != dcid -> ignored.
        let mut rtok = [0u8; crate::fused::retry::MAX_RETRY_TOKEN_LEN];
        let rlen = crate::fused::retry::seal_retry_token(&s3.token_key, s3.now_secs(now), client_addr.ip(), dcid, b"12345678", &mut rtok).expect("rtok");
        let mut mm_init = vec![0u8; 1200];
        let (mhl, mpo) = encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, b"87654321", scid, &rtok[..rlen], 0, 1, 1100, &mut mm_init).expect("mm");
        let _ = (mhl, mpo);
        assert_eq!(s3.handle_datagram(now, client_addr, None, &mm_init).expect("mm"), DatagramOutcome::Ignored);
        // Non-v1 long header -> answered by a Version Negotiation.
        let mut non_v1 = [0u8; 64];
        let (nvl, _) = encode_long_header(LongPacketType::Initial, 2, dcid, scid, &[], 0, 1, 20, &mut non_v1).expect("nv1");
        assert_eq!(s3.handle_datagram(now, client_addr, None, &non_v1[..nvl + 20]).expect("nv1"), DatagramOutcome::StatelessResponse);
        // Valid 1200-byte Initial with invalid Retry token -> hits open_retry_token == None continue!
        let mut bad_tok_1200 = vec![0u8; 1200];
        let (btl, _) = encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, b"87654321", scid, b"badtok", 0, 1, 1150, &mut bad_tok_1200).expect("bt");
        let _ = btl;
        assert_eq!(s3.handle_datagram(now, client_addr, None, &bad_tok_1200).expect("bt"), DatagramOutcome::Ignored);
        // Short packet too small for header protection sample (< 29 bytes) -> hits remove_header_protection Err break!
        let mut tiny_short = [0u8; 16];
        let _ = encode_short_header(false, false, &scid3, 1, 1, &mut tiny_short);
        assert_eq!(s3.handle_datagram(now, client_addr, None, &tiny_short).expect("ts"), DatagramOutcome::Ignored);
        // Short packet with app_secrets == None and wrong key phase (properly HP-protected) -> CryptoFailed -> Ignored.
        s3.conn_mut(h3).expect("c").app_secrets = None;
        s3.conn_mut(h3).expect("c").app_prev_remote = None;
        let mut bad_kp = [0u8; 64];
        let (_, bpo) = encode_short_header(false, !s3.conn_ref(h3).expect("c").app_key_phase, &scid3, 50, 1, &mut bad_kp).expect("bkp");
        crate::fused::protect::apply_header_protection(
            s3.conn_ref(h3).expect("c").app.keys.as_ref().expect("k").remote.header.as_ref(),
            &mut bad_kp,
            bpo,
            1,
        )
        .expect("hp bkp");
        assert_eq!(s3.handle_datagram(now, client_addr, None, &bad_kp).expect("nokeys"), DatagramOutcome::Ignored);
        // Short packet when app.keys is None -> Ignored; build_conn_datagram with ack_needed=true & empty ranges -> pos==0 -> None.
        s3.conn_mut(h3).expect("c").app.keys = None;
        assert_eq!(s3.handle_datagram(now, client_addr, None, &bad_kp).expect("noapp"), DatagramOutcome::Ignored);
        // Coalesced Initial + Handshake where Initial is discarded -> hits discarded continue!
        s3.initial_dcids.insert(ConnectionId::new(dcid), h3);
        let mut disc_init = vec![0u8; 1200];
        let (dhl, _) = encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, dcid, scid, &[], 0, 1, 1150, &mut disc_init).expect("di");
        let _ = dhl;
        assert_eq!(s3.handle_datagram(now, client_addr, None, &disc_init).expect("disc"), DatagramOutcome::Ignored);
        // Initial with keys==None (not discarded) -> hits keys==None continue!
        s3.conn_mut(h3).expect("c").initial.discarded = false;
        s3.conn_mut(h3).expect("c").initial.keys = None;
        assert_eq!(s3.handle_datagram(now, client_addr, None, &disc_init).expect("nokey_i"), DatagramOutcome::Ignored);
        // Handshake packet when handshake.keys is None -> hits keys==None continue!
        s3.conn_mut(h3).expect("c").handshake.discarded = false;
        s3.conn_mut(h3).expect("c").handshake.keys = None;
        let mut hs_nokey = [0u8; 64];
        let (hnl, _) = encode_long_header(LongPacketType::Handshake, QUIC_VERSION_1, &scid3, scid, &[], 0, 1, 20, &mut hs_nokey).expect("hn");
        assert_eq!(s3.handle_datagram(now, client_addr, None, &hs_nokey[..hnl + 20]).expect("hn"), DatagramOutcome::Ignored);
        // Short packet with unknown SCID -> a stateless reset.
        let mut bad_short = [0u8; 64];
        let _ = encode_short_header(false, false, b"nosuchid", 1, 1, &mut bad_short);
        assert_eq!(s3.handle_datagram(now, client_addr, None, &bad_short).expect("bs"), DatagramOutcome::StatelessResponse);
        s3.pending_transmits.clear();
        // build_conn_datagram with ack_needed=true on empty AckTracker -> pos==0 -> None.
        let c3 = s3.conn_mut(h3).expect("c");
        c3.initial.discarded = true;
        c3.handshake.discarded = true;
        c3.app.rx_acks.clear();
        c3.app.rx_acks.ack_needed = true;
        c3.app.keys = Some(initial_keys_v1(&suite, dcid, rq::Side::Server));
        assert!(s3.build_conn_datagram(h3, now, &mut out).is_none());
    }

    #[test]
    fn fused_honours_min_mtu_and_send_window() {
        let now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55566));
        let mut qcfg = QuicConfig::default();
        qcfg.initial_mtu = 1200;
        qcfg.min_mtu = 1350;
        qcfg.send_window = 2048;
        let mut server = FusedEndpoint::new(qcfg, test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);

        let mut h = None;
        while let Some(ev) = server.poll_event() {
            if let TransportEvent::HandshakeComplete { conn, .. } = ev {
                h = Some(conn);
            }
        }
        let h = h.expect("connected");

        // 1. min_mtu raises max_udp_payload above initial_mtu (1200 -> 1350).
        let mtu = server.conn_ref(h).expect("conn").max_udp_payload;
        assert!(mtu >= 1350, "expected max_udp_payload >= min_mtu (1350), got {mtu}");

        // 2. send_window (2048) caps buffered TX bytes even though peer receive_window is 65536.
        let s = cconn.streams().open(quinn_proto::Dir::Bi).expect("open bidi");
        let _ = cconn.send_stream(s).write(b"ping");
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let sid = StreamId(s.into());
        let payload = vec![0x55u8; 4096];
        let written = server.write_stream(h, sid, &payload, false).expect("write");
        assert_eq!(written, 2048, "send_window (2048) must cap buffered TX bytes");

        // Transmitting without an ACK does NOT free send_window (N5: unacked bytes count).
        let mut out = vec![0u8; 2048];
        let tx = server.poll_transmit(now, &mut out).expect("flush");
        assert!(tx.size > 0);
        assert_eq!(
            server.write_stream(h, sid, &payload[written..], false).expect("still capped"),
            0,
            "send_window must remain held until peer acknowledges sent bytes"
        );

        // Delivering the packet and pumping the peer's ACK frees send_window room.
        let mut resp = Vec::new();
        if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ev)) =
            cep.handle(now, server_addr, None, None, out[..tx.size].into(), &mut resp)
        {
            cconn.handle_event(ev);
        }
        pump(now + Duration::from_millis(30), &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        if let Some(t) = cconn.poll_timeout() {
            cconn.handle_timeout(t);
            pump(t, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        }
        let more = server.write_stream(h, sid, &payload[written..], false).expect("write more");
        assert!(more > 0, "expected send_window room after peer ACK");
    }

    #[test]
    fn q4_loss_recovery_retransmits_dropped_1rtt_data_and_fin() {
        let mut now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55570));
        let mut server = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);

        let mut h = None;
        while let Some(ev) = server.poll_event() {
            if let TransportEvent::HandshakeComplete { conn, .. } = ev {
                h = Some(conn);
            }
        }
        let h = h.expect("connected");

        // Open a client bidi stream and send a request.
        let s = cconn.streams().open(quinn_proto::Dir::Bi).expect("open bidi");
        let _ = cconn.send_stream(s).write(b"GET /loss-test");
        let _ = cconn.send_stream(s).finish();
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let sid = StreamId(s.into());

        // Write an 8 KiB response + FIN (spans ~7 1-RTT packets).
        let expected: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        let mut sent_off = 0usize;
        let mut server_pkt_idx = 0usize;
        let mut received = Vec::new();
        let mut got_fin = false;
        let mut out = vec![0u8; 2048];
        let mut cbuf = Vec::new();
        let mut resp = Vec::new();

        for round in 0..80 {
            if sent_off < expected.len() {
                let n = server
                    .write_stream(h, sid, &expected[sent_off..], true)
                    .expect("write");
                sent_off += n;
            }

            // Server -> client: drop 1-RTT packets #0 (first), #2 (middle), and #6 (FIN).
            while let Some(tx) = server.poll_transmit(now, &mut out) {
                let idx = server_pkt_idx;
                server_pkt_idx += 1;
                if idx == 0 || idx == 2 || idx == 6 {
                    continue;
                }
                resp.clear();
                if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ev)) =
                    cep.handle(now, server_addr, None, None, out[..tx.size].into(), &mut resp)
                {
                    cconn.handle_event(ev);
                }
            }

            // Client -> server.
            cbuf.clear();
            while let Some(t) = cconn.poll_transmit(now, 1, &mut cbuf) {
                let _ = server.handle_datagram(now, client_addr, None, &cbuf[..t.size]);
                cbuf.clear();
            }

            // Drain client stream.
            if !got_fin {
                let mut rs = cconn.recv_stream(s);
                if let Ok(mut chunks) = rs.read(true) {
                    loop {
                        match chunks.next(usize::MAX) {
                            Ok(Some(c)) => received.extend_from_slice(&c.bytes),
                            Ok(None) => {
                                got_fin = true;
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                };
            }
            if got_fin {
                break;
            }

            // Advance virtual time to drive server loss/PTO timers.
            now += Duration::from_millis(25);
            if server.poll_timeout().is_some_and(|t| t <= now) {
                server.handle_timeout(now);
            }
            while cconn.poll().is_some() {}
            let _ = round;
        }

        assert!(got_fin, "client must receive FIN after packet drops (got {} bytes)", received.len());
        assert_eq!(received, expected, "retransmitted payload must match byte-for-byte");
    }

    #[test]
    fn q4_ack_frequency_sent_and_stats_tracked() {
        let mut now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55571));
        let mut qcfg = QuicConfig::default();
        qcfg.ack_frequency = Some((2, Duration::from_millis(25)));
        let sink = Arc::new(AckTotals::new());
        let mut server = FusedEndpoint::new(qcfg, test_bind(), None).expect("server");
        server.set_ack_sink(Arc::clone(&sink));

        // Client advertising min_ack_delay (via quinn-proto AckFrequencyConfig).
        let mut ccfg = quinn_proto::ClientConfig::new(Arc::new(
            crate::crypto::QuicClientConfig::without_verification(&[b"h3"], provider::active())
                .expect("client config"),
        ));
        let mut tc = quinn_proto::TransportConfig::default();
        tc.ack_frequency_config(Some(quinn_proto::AckFrequencyConfig::default()));
        ccfg.transport_config(Arc::new(tc));
        let mut cep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            None,
            true,
            None,
        );
        let (ch, mut cconn) = cep.connect(now, ccfg, server_addr, "localhost").expect("connect");

        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let mut h = None;
        while let Some(ev) = server.poll_event() {
            if let TransportEvent::HandshakeComplete { conn, .. } = ev {
                h = Some(conn);
            }
        }
        let h = h.expect("connected");

        let s = cconn.streams().open(quinn_proto::Dir::Bi).expect("open bidi");
        let _ = cconn.send_stream(s).write(b"ping");
        let _ = cconn.send_stream(s).finish();
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);

        let sid = StreamId(s.into());
        let body = vec![b'a'; 12_000];
        let mut off = 0;
        while off < body.len() {
            let n = server.write_stream(h, sid, &body[off..], true).expect("write");
            off += n;
            now += Duration::from_millis(5);
            pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        }
        now += Duration::from_millis(30);
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);

        let stats = server.ack_stats(h).expect("ack_stats must be Some on FusedEndpoint");
        assert_eq!(stats.ack_frequency_threshold, Some(2));
        assert!(stats.ack_eliciting_sent >= 5, "expected >= 5 ack-eliciting packets, got {}", stats.ack_eliciting_sent);
        assert_eq!(sink.ack_eliciting_sent.load(Ordering::Relaxed), 0, "sink records ended connections only");

        // Close connection and let drain complete; sink receives the rolled-up totals.
        server.close_connection(h, 0, b"done");
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        now += Duration::from_secs(10);
        server.handle_timeout(now);
        assert!(sink.ack_eliciting_sent.load(Ordering::Relaxed) >= stats.ack_eliciting_sent);
    }

    #[test]
    fn q4_handshake_crypto_drop_retransmits_and_completes() {
        let mut now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55572));
        let mut server = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);

        let mut server_tx_idx = 0usize;
        let mut out = vec![0u8; 2048];
        let mut cbuf = Vec::new();
        let mut resp = Vec::new();
        let mut completed = false;

        for _ in 0..80 {
            cbuf.clear();
            while let Some(t) = cconn.poll_transmit(now, 1, &mut cbuf) {
                let _ = server.handle_datagram(now, client_addr, None, &cbuf[..t.size]);
                cbuf.clear();
            }
            while let Some(tx) = server.poll_transmit(now, &mut out) {
                let idx = server_tx_idx;
                server_tx_idx += 1;
                // Drop the server's very first Initial+Handshake flight datagram!
                if idx == 0 {
                    continue;
                }
                resp.clear();
                if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ev)) =
                    cep.handle(now, server_addr, None, None, out[..tx.size].into(), &mut resp)
                {
                    cconn.handle_event(ev);
                }
            }
            while let Some(ev) = server.poll_event() {
                if matches!(ev, TransportEvent::HandshakeComplete { .. }) {
                    completed = true;
                }
            }
            while let Some(e) = cconn.poll_endpoint_events() {
                if let Some(ce) = cep.handle_event(ch, e) {
                    cconn.handle_event(ce);
                }
            }
            while cconn.poll().is_some() {}
            if completed && !cconn.is_handshaking() {
                break;
            }
            now += Duration::from_millis(50);
            if server.poll_timeout().is_some_and(|t| t <= now) {
                server.handle_timeout(now);
            }
            if cconn.poll_timeout().is_some_and(|t| t <= now) {
                cconn.handle_timeout(now);
            }
        }
        assert!(completed, "server handshake must complete after Initial/Handshake flight drop");
        assert!(!cconn.is_handshaking(), "client handshake must complete");
    }

    #[test]
    fn q4_ack_for_never_sent_packet_closes_with_protocol_violation() {
        let now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55560));
        let mut server = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let handle = server
            .slots
            .iter()
            .find_map(|s| s.live.as_ref().map(|c| c.handle))
            .expect("live handle");
        let (next_pn, prev_largest, prev_rec_largest) = {
            let c = server.conn_ref(handle).expect("conn");
            (c.app.next_tx_pn, c.app.largest_acked, c.recovery.spaces[2].largest_acked)
        };
        let mut fbuf = [0u8; 64];
        let n = crate::fused::frame::encode_ack(next_pn + 10, 0, 0, &[], None, &mut fbuf)
            .expect("encode bogus ack");
        server.process_frames(handle, 2, &fbuf[..n], now);
        let c = server.conn_ref(handle).expect("conn");
        assert_eq!(
            c.closing.as_ref().map(|cl| cl.error_code),
            Some(ERR_PROTOCOL_VIOLATION),
            "ACK for never-sent packet must close with PROTOCOL_VIOLATION (0x0a)"
        );
        assert_eq!(c.app.largest_acked, prev_largest, "app.largest_acked must be unchanged");
        assert_eq!(
            c.recovery.spaces[2].largest_acked, prev_rec_largest,
            "recovery largest_acked must be unchanged"
        );
    }

    #[test]
    fn q4_sent_space_cap_scales_with_send_window() {
        let now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55561));
        let mut qcfg = QuicConfig::default();
        qcfg.send_window = 4 * 1024 * 1024; // 4 MiB -> cap = max(2048, 2 * 4 MiB / 1200) = 6990
        let mut server = FusedEndpoint::new(qcfg, test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let handle = server
            .slots
            .iter()
            .find_map(|s| s.live.as_ref().map(|c| c.handle))
            .expect("live handle");
        let c = server.conn_mut(handle).expect("conn");
        // Discard and reset space 2 to start cleanly from pn 0.
        c.recovery.spaces[2] = crate::fused::recovery::SentSpace::default();
        let expected_cap = usize::try_from((4u64 * 1024 * 1024 * 2) / 1200).unwrap();
        assert!(expected_cap > 2048);

        // Sending 3000 in-flight packets (above 2048, below 6990) must NOT evict any packet.
        for pn in 0..3000u64 {
            let ev = c.recovery.on_packet_sent(
                2,
                SentPacket::new(pn, now + Duration::from_millis(pn), 1200, true, true),
            );
            assert!(
                ev.is_none(),
                "4 MiB send_window must not evict in-flight packet at pn={pn} (cap={expected_cap})"
            );
        }
        assert_eq!(c.recovery.lost_packets, 0);

        // Sending up to expected_cap total packets still must not evict; the next one evicts pn 0.
        for pn in 3000..(expected_cap as u64) {
            let ev = c.recovery.on_packet_sent(
                2,
                SentPacket::new(pn, now + Duration::from_millis(pn), 1200, true, true),
            );
            assert!(ev.is_none(), "unexpected eviction at pn={pn} below cap={expected_cap}");
        }
        let evicted = c.recovery.on_packet_sent(
            2,
            SentPacket::new(
                expected_cap as u64,
                now + Duration::from_millis(expected_cap as u64),
                1200,
                true,
                true,
            ),
        );
        assert_eq!(evicted.map(|p| p.pn), Some(0), "packet at cap must evict pn 0");
    }

    #[test]
    fn q5_defer_accepts_and_serve_pinned_peer() {
        let mut qcfg = QuicConfig::default();
        qcfg.retry_threshold = 2;
        let bind = test_bind();
        let mut server = FusedEndpoint::new(qcfg, bind.clone(), None).expect("server");
        server.defer_accepts();

        let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let client_addr1: SocketAddr = "127.0.0.1:56001".parse().unwrap();
        let client_addr2: SocketAddr = "127.0.0.1:56002".parse().unwrap();
        let client_addr3: SocketAddr = "127.0.0.1:56003".parse().unwrap();
        let now = Instant::now();

        let make_initial = || {
            let (_ep, _h, mut conn) = make_client(server_addr, now);
            let mut buf = Vec::new();
            let t = conn.poll_transmit(now, 1, &mut buf).expect("initial");
            buf.truncate(t.size);
            buf
        };

        let init1 = make_initial();
        let init2 = make_initial();
        let init3 = make_initial();

        // First two Initials are deferred (not yet accepted into active_handles),
        // and each increments half_open immediately so the 3rd gets a Retry.
        let _ = server.handle_datagram(now, client_addr1, None, &init1);
        assert!(server.has_deferred(), "first Initial must be deferred");
        assert_eq!(server.active_handles.len(), 0, "deferred Initial must not run handshake yet");

        let _ = server.handle_datagram(now, client_addr2, None, &init2);
        let _ = server.handle_datagram(now, client_addr3, None, &init3);
        let mut out = vec![0u8; 2048];
        let retry_tx = server.poll_transmit(now, &mut out).expect("3rd Initial must trigger Retry");
        assert_eq!(retry_tx.destination, client_addr3);
        assert_eq!(out[0] & 0x30, 0x30, "expected Retry long header (0x30)");

        // Soft stop before accept_deferred: already-queued deferred Initials MUST still be accepted,
        // while a brand-new Initial from an unpinned peer gets CONNECTION_REFUSED.
        server.stop_accepting();
        let init_refused = make_initial();
        let client_addr_refused: SocketAddr = "127.0.0.1:56009".parse().unwrap();
        let _ = server.handle_datagram(now, client_addr_refused, None, &init_refused);
        let refuse_tx = server.poll_transmit(now, &mut out).expect("refused Initial must emit CONNECTION_REFUSED");
        assert_eq!(refuse_tx.destination, client_addr_refused);

        assert!(server.accept_deferred(now), "first deferred Initial must accept after stop");
        assert!(server.accept_deferred(now), "second deferred Initial must accept after stop");
        assert!(!server.has_deferred(), "no more deferred Initials");
        assert_eq!(server.active_handles.len(), 2);

        // Pinned peer bypasses stop_accepting (T567).
        let mut server2 = FusedEndpoint::new(QuicConfig::default(), bind, None).expect("server2");
        server2.defer_accepts();
        server2.stop_accepting();
        server2.serve_pinned_peer(true);
        let init4 = make_initial();
        let client_addr4: SocketAddr = "127.0.0.1:56004".parse().unwrap();
        let _ = server2.handle_datagram(now, client_addr4, None, &init4);
        assert!(server2.has_deferred(), "pinned peer Initial must be accepted during soft stop");
        assert!(server2.accept_deferred(now));
        assert_eq!(server2.active_handles.len(), 1);
    }

    /// Later Initial packets of a connection that waits to be accepted wait with it, up to
    /// [`MAX_DEFERRED_MORE`] (T710).
    #[test]
    fn t710_initials_of_a_deferred_connection_are_kept() {
        let mut server = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("server");
        server.defer_accepts();
        let now = Instant::now();
        let client: SocketAddr = "127.0.0.1:56011".parse().unwrap();
        let (_ep, _h, mut conn) = make_client("127.0.0.1:4433".parse().unwrap(), now);
        let mut buf = Vec::new();
        let t = conn.poll_transmit(now, 1, &mut buf).expect("initial");
        for _ in 0..MAX_DEFERRED_MORE + 3 {
            let _ = server.handle_datagram(now, client, None, &buf[..t.size]);
        }
        assert_eq!(server.deferred.len(), 1);
        assert_eq!(server.deferred[0].more.len(), MAX_DEFERRED_MORE);
        assert!(server.accept_deferred(now));
        assert!(!server.has_deferred());
        // Each packet kept was read: its bytes count towards what may be sent back.
        let received = server.slots.iter().find_map(|s| s.live.as_ref()).expect("connection").bytes_received;
        assert_eq!(received, ((MAX_DEFERRED_MORE + 1) * t.size) as u64);
    }

    #[test]
    fn q6_cover_endpoint_edge_branches() {
        let now = Instant::now();
        let server_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let client_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 56010));
        let mut server = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        pump(now, &mut server, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let handle = server
            .slots
            .iter()
            .find_map(|s| s.live.as_ref().map(|c| c.handle))
            .expect("live handle");

        // 1. Two ACK frames in one packet -> hits `if let Some(prev) = deferred_ack.replace(ack)`.
        let mut fbuf = [0u8; 64];
        let n1 = crate::fused::frame::encode_ack(0, 0, 0, &[], None, &mut fbuf).expect("ack1");
        let n2 = crate::fused::frame::encode_ack(0, 0, 0, &[], None, &mut fbuf[n1..]).expect("ack2");
        server.process_frames(handle, 2, &fbuf[..n1 + n2], now);

        // 2. cc_allow = false with ack_needed = true -> sends ACK-only 1-RTT without stream/AF frames.
        {
            let c = server.conn_mut(handle).expect("conn");
            c.recovery.cc.bytes_in_flight = c.recovery.cc.cwnd + 1200;
            c.app.rx_acks.record(99, now);
            c.app.rx_acks.ack_needed = true;
            c.ack_freq_to_send = Some((1, 1000, 3));
        }
        let mut out = vec![0u8; 2048];
        let tx = server.poll_transmit(now, &mut out);
        assert!(tx.is_some(), "ACK-only 1-RTT must transmit even when cc_allow is false");

        // 3. SentSpace eviction requeue in spaces 0, 1, and 2 during build_conn_datagram.
        let cap = crate::fused::recovery::MAX_SENT_SPACE_ENTRIES;
        {
            let c = server.conn_mut(handle).expect("conn");
            c.recovery.cc.bytes_in_flight = 0;
            // Re-install dummy Initial/Handshake keys from app keys' initial_suite so spaces 0/1 can send.
            let suite = FusedEndpoint::initial_suite();
            let k0 = initial_keys_v1(&suite, c.odcid.as_bytes(), rq::Side::Server);
            let k1 = initial_keys_v1(&suite, c.odcid.as_bytes(), rq::Side::Server);
            c.initial.keys = Some(k0);
            c.handshake.keys = Some(k1);
            c.initial.discarded = false;
            c.handshake.discarded = false;
            c.initial.next_tx_pn = cap as u64;
            c.handshake.next_tx_pn = cap as u64;
            c.app.next_tx_pn = cap as u64;
            for lvl in 0..3 {
                c.recovery.spaces[lvl] = crate::fused::recovery::SentSpace::default();
                for pn in 0..cap as u64 {
                    c.recovery.spaces[lvl].on_sent(SentPacket::new(pn, now, 64, true, true));
                }
                c.recovery.loss_probes[lvl] = 1;
            }
            c.app.rx_acks.record(100, now);
            c.app.rx_acks.ack_needed = true;
        }
        let _ = server.poll_transmit(now, &mut out);

        // 4. Undersized Initial datagram (< 1200 bytes) with defer_accepts enabled is ignored.
        let mut def_srv = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("def");
        def_srv.defer_accepts();
        let mut tiny_init = vec![0u8; 64];
        tiny_init[0] = 0xc0; // Long header, Initial
        tiny_init[1..5].copy_from_slice(&1u32.to_be_bytes()); // QUIC v1
        tiny_init[5] = 8; // dcid len
        tiny_init[14] = 8; // scid len
        let _ = def_srv.handle_datagram(now, client_addr, None, &tiny_init);
        assert!(!def_srv.has_deferred(), "undersized Initial must be dropped before deferring");
    }
}
