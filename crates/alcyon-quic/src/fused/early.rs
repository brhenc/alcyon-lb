// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! TLS 1.3 early data (0-RTT, RFC 9001 §4.6) of [`FusedEndpoint`], for a bind with `allow-0rtt`.
//!
//! What a client may send twice is decided by TLS: a ticket is a session of the bind's store,
//! taken out of it at the first use (`alcyon_tls`), so a copy of a first flight never has keys
//! here, whatever address, worker or process it reaches. For the same reason the limits a client
//! remembers with its ticket are this process's own (RFC 9000 §7.4.1, RFC 9114 §7.2.4.2).
//!
//! What this module does:
//! - keeps the client's 0-RTT keys from the `ClientHello` until three PTO after the handshake;
//! - holds the 0-RTT packets that arrive before the `ClientHello` is read ([`EarlyHold`]);
//! - refuses the frames a 0-RTT packet cannot carry (RFC 9000 §12.4);
//! - lets a request run before the handshake ends only for an address a token proved. For any
//!   other one it waits, so an unproved address draws no more than the handshake's own bytes;
//! - gives the client that token (`NEW_TOKEN`, RFC 9000 §8.1.3) for its next connection.
//!
//! An endpoint without early data has [`FusedEndpoint::early`] `None`, and no connection of it
//! has [`EarlyState`].

use std::sync::OnceLock;

use super::{
    encode_pn_len, encode_short_header, open_in_place, seal_in_place, ConnHandle, ConnectionId,
    Duration, Frame, FrameIter, FusedConn, FusedEndpoint, Instant, IpAddr, PendingClose,
    SentPacket, TokenKey, TransportEvent, VecDeque, AEAD_TAG_LEN, ERR_PROTOCOL_VIOLATION,
};
use crate::fused::recovery::CTRL_NEW_TOKEN;
use crate::fused::retry::token_aad;
use alcyon_tls::provider;
use alcyon_tls::RustlsTlsInfo;
use rustls24::quic as rq;

/// 0-RTT packets an endpoint holds at once, and of them those of one connection ID.
const MAX_HELD: usize = 32;
const MAX_HELD_PER_CID: usize = 10;
/// The longest one held: more than any path's datagram, less than a jumbo frame.
const MAX_HELD_LEN: usize = 2048;
/// How long one waits for its `ClientHello`.
const HELD_FOR: Duration = Duration::from_secs(2);

/// 0-RTT bytes taken from a client whose address is not proved: they wait for the end of its
/// handshake. What is past it is not acknowledged, so the client sends it again.
const MAX_UNPROVED: usize = 64 * 1024;

alcyon_alloc::declare_pool!(
    /// The buffers of held 0-RTT packets.
    static QUIC_EARLY_BUF: Pool<Vec<u8>> =
        alcyon_alloc::PoolSpec::new("quic_early_buf").max_item(MAX_HELD_LEN).max_count(MAX_HELD);
);

/// One 0-RTT packet, still encrypted.
struct Held {
    dcid: ConnectionId,
    until: Instant,
    pn_offset: usize,
    packet: Vec<u8>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut b = std::mem::take(&mut self.packet);
        b.clear();
        QUIC_EARLY_BUF.give(b);
    }
}

/// The 0-RTT packets of an endpoint whose `ClientHello` is not read yet (reordered, or waiting
/// in [`FusedEndpoint::accept_deferred`]'s queue), oldest first.
#[derive(Default)]
pub(super) struct EarlyHold {
    held: VecDeque<Held>,
}

impl EarlyHold {
    fn push(&mut self, now: Instant, dcid: ConnectionId, pn_offset: usize, packet: &[u8]) -> bool {
        self.held.retain(|h| h.until > now);
        if packet.len() > MAX_HELD_LEN || self.held.iter().filter(|h| h.dcid == dcid).count() >= MAX_HELD_PER_CID {
            return false;
        }
        if self.held.len() >= MAX_HELD {
            self.held.pop_front();
        }
        let Some(mut b) = QUIC_EARLY_BUF.take_raw(|| Some(Vec::with_capacity(MAX_HELD_LEN))) else { return false };
        b.extend_from_slice(packet);
        self.held.push_back(Held { dcid, until: now + HELD_FOR, pn_offset, packet: b });
        true
    }
}

/// What a connection of a bind with early data keeps, from its `ClientHello` on.
pub(super) struct EarlyState {
    /// The client's 0-RTT keys, when its early data was accepted.
    keys: Option<rq::DirectionalKeys>,
    /// When they go: set as the handshake ends.
    until: Option<Instant>,
    /// Bytes taken with them.
    taken: usize,
    /// Its requests run before the handshake ends.
    served: bool,
    /// A `NEW_TOKEN` is to be sent.
    pub(super) token_due: bool,
    /// The handshake's end was seen.
    ended: bool,
}

/// The key of the `NEW_TOKEN` tokens, and what their time counts from: the process's, as a
/// client's next connection may reach another worker. The next process takes its tokens for none.
static NEW_TOKENS: OnceLock<Option<(TokenKey, Instant)>> = OnceLock::new();

/// The first byte of a sealed `NEW_TOKEN` (a Retry token's is 1, under a key of its own).
const TOKEN_FMT: u8 = 2;
const TOKEN_SALT: usize = 16;
const TOKEN_PLAIN: usize = 1 + 8;
const TOKEN_LEN: usize = TOKEN_SALT + TOKEN_PLAIN + AEAD_TAG_LEN;
/// How long one is good for, as `HAProxy`'s (`QUIC_TOKEN_DURATION`): a week.
const TOKEN_LIFE: u64 = 7 * 24 * 3600;

fn new_tokens(now: Instant) -> Option<(&'static TokenKey, u64)> {
    let (key, epoch) = NEW_TOKENS.get_or_init(|| TokenKey::new().ok().map(|k| (k, now))).as_ref()?;
    Some((key, now.saturating_duration_since(*epoch).as_secs()))
}

fn seal_token(now: Instant, ip: IpAddr) -> Option<[u8; TOKEN_LEN]> {
    let (key, secs) = new_tokens(now)?;
    let mut out = [0u8; TOKEN_LEN];
    let (salt, rest) = out.split_at_mut(TOKEN_SALT);
    provider::fill_random(provider::active(), salt).ok()?;
    rest[0] = TOKEN_FMT;
    rest[1..TOKEN_PLAIN].copy_from_slice(&secs.to_be_bytes());
    let mut aad = [0u8; 21];
    let tag = key.packet_key(salt).encrypt_in_place(0, token_aad(ip, &mut aad), &mut rest[..TOKEN_PLAIN], None).ok()?;
    rest[TOKEN_PLAIN..].copy_from_slice(tag.as_ref());
    Some(out)
}

/// Whether `token` is one this process gave the address `ip` in a `NEW_TOKEN`.
#[cold]
#[inline(never)]
pub(super) fn opens_token(now: Instant, ip: IpAddr, token: &[u8]) -> bool {
    let Ok(mut t) = <[u8; TOKEN_LEN]>::try_from(token) else { return false };
    let Some((key, secs)) = new_tokens(now) else { return false };
    let (salt, rest) = t.split_at_mut(TOKEN_SALT);
    let mut aad = [0u8; 21];
    let Ok(plain) = key.packet_key(salt).decrypt_in_place(0, token_aad(ip, &mut aad), rest, None) else { return false };
    let Some((&TOKEN_FMT, issued)) = plain.split_first() else { return false };
    <[u8; 8]>::try_from(issued).is_ok_and(|i| secs.checked_sub(u64::from_be_bytes(i)).is_some_and(|age| age <= TOKEN_LIFE))
}

/// The 1-RTT packet of a due `NEW_TOKEN`, alone in its datagram.
#[cold]
#[inline(never)]
pub(super) fn token_packet(conn: &mut FusedConn, now: Instant, out: &mut [u8]) -> Option<(usize, SentPacket)> {
    let early = conn.early.as_deref_mut().filter(|e| e.token_due)?;
    if conn.recovery.cc.available_window() < 64 {
        return None;
    }
    early.token_due = false;
    let keys = conn.app.keys.as_ref()?;
    let token = seal_token(now, conn.remote.ip())?;
    let pn = conn.app.next_tx_pn;
    let pn_len = encode_pn_len(pn, conn.app.largest_acked);
    let (hdr, pn_off) = encode_short_header(false, conn.app_key_phase, conn.dcid.as_bytes(), pn, pn_len, out).ok()?;
    // The type and a length below 64: one byte each.
    let payload = out.get_mut(hdr..hdr + 2 + TOKEN_LEN)?;
    payload[0] = 0x07;
    payload[1] = u8::try_from(TOKEN_LEN).ok()?;
    payload[2..].copy_from_slice(&token);
    let n = seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), out, pn_off, pn_len, pn, 2 + TOKEN_LEN).ok()?;
    conn.app.next_tx_pn = pn.saturating_add(1);
    let mut pkt = SentPacket::new(pn, now, u16::try_from(n).ok()?, true, true);
    pkt.ctrl_flags = CTRL_NEW_TOKEN;
    Some((n, pkt))
}

/// Whether a 0-RTT packet may carry all of `payload` (RFC 9000 §12.4, table 3). Each frame is
/// named: a new one has to be put on its side.
#[cold]
#[inline(never)]
fn frames_allowed(payload: &[u8]) -> bool {
    FrameIter::new(payload).all(|f| match f {
        Ok(
            Frame::Padding { .. }
            | Frame::Ping
            | Frame::ResetStream { .. }
            | Frame::StopSending { .. }
            | Frame::Stream(_)
            | Frame::MaxData(_)
            | Frame::MaxStreamData { .. }
            | Frame::MaxStreams { .. }
            | Frame::DataBlocked(_)
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::NewConnectionId { .. }
            | Frame::PathChallenge(_)
            | Frame::ConnectionClose(_)
            | Frame::ImmediateAck
            | Frame::AckFrequency { .. },
        ) => true,
        Ok(Frame::Ack(_) | Frame::Crypto { .. } | Frame::HandshakeDone | Frame::RetireConnectionId(_) | Frame::PathResponse(_)) => false,
        // What the parser does not know closes the connection the same way (`process_frames`).
        Err(_) => false,
    })
}

impl EarlyState {
    pub(super) const fn deadline(&self) -> Option<Instant> {
        self.until
    }
}

impl FusedEndpoint {
    /// A 0-RTT packet (`rx_scratch[at..end]`) for `dcid`: read, held until its `ClientHello` is,
    /// or dropped. Whether it was taken.
    #[cold]
    #[inline(never)]
    pub(super) fn on_zero_rtt(&mut self, now: Instant, dcid: ConnectionId, pn_offset: usize, at: usize, end: usize) -> bool {
        let handle = self.find_cid(dcid.as_bytes()).or_else(|| self.initial_dcids.get(&dcid).copied());
        let decided = match handle.and_then(|h| self.conn_ref(h)) {
            Some(c) => c.early.is_some() || c.handshake_complete || c.closing.is_some(),
            None => !self.accepting && !self.serving_pinned,
        };
        let mut rx = std::mem::take(&mut self.rx_scratch);
        let taken = match (decided, handle) {
            (false, _) => self.early.as_mut().is_some_and(|e| e.push(now, dcid, pn_offset, &rx[at..end])),
            (true, Some(h)) => self.read_early(h, now, pn_offset, &mut rx[at..end]),
            (true, None) => false,
        };
        self.rx_scratch = rx;
        taken
    }

    /// Decrypts and processes one 0-RTT packet of `handle`, if it has the keys.
    #[cold]
    #[inline(never)]
    fn read_early(&mut self, handle: ConnHandle, now: Instant, pn_offset: usize, pkt: &mut [u8]) -> bool {
        let Some(conn) = self.conn_mut(handle) else { return false };
        let largest = conn.app.rx_acks.largest;
        let proved = conn.address_validated;
        let Some(early) = conn.early.as_deref_mut() else { return false };
        if early.until.is_some_and(|t| now >= t) || (!proved && early.taken + pkt.len() > MAX_UNPROVED) {
            return false;
        }
        let Some(keys) = early.keys.as_ref() else { return false };
        let Ok(op) = open_in_place(keys.header.as_ref(), keys.packet.as_ref(), pkt, pn_offset, largest) else { return false };
        early.taken += pkt.len();
        conn.bytes_received = conn.bytes_received.saturating_add(pkt.len() as u64);
        conn.idle_deadline = conn.idle_timeout.map(|d| now + d);
        // One packet number space with 1-RTT (RFC 9000 §12.3).
        if !conn.app.rx_acks.record(op.pn, now) {
            return true;
        }
        let payload = &pkt[op.header_len..op.header_len + op.payload_len];
        if frames_allowed(payload) {
            self.process_app_packet(handle, op.pn, payload, now);
        } else {
            conn.closing = Some(PendingClose {
                error_code: ERR_PROTOCOL_VIOLATION,
                application: false,
                reason: b"frame not allowed in 0-RTT".to_vec(),
            });
        }
        true
    }

    /// TLS read more of the client's flight: early data is accepted or not with the
    /// `ClientHello`, and its keys go some time after the handshake.
    #[cold]
    #[inline(never)]
    pub(super) fn early_after_tls(&mut self, handle: ConnHandle, now: Instant) {
        let Some(conn) = self.conn_mut(handle) else { return };
        if conn.closing.is_some() {
            return;
        }
        if conn.handshake_complete {
            let pto = conn.recovery.rtt.pto_base(conn.peer_max_ack_delay, true);
            if let Some(early) = conn.early.as_deref_mut().filter(|e| !e.ended) {
                early.ended = true;
                early.token_due = true;
                // RFC 9001 §4.9.3.
                early.until = early.keys.is_some().then(|| now + pto * 3);
            }
            return;
        }
        if conn.early.is_some() || conn.handshake.keys.is_none() {
            return;
        }
        let keys = conn.tls.zero_rtt_keys();
        let accepted = keys.is_some();
        let served = accepted && conn.address_validated;
        let alpn = conn.tls.alpn();
        conn.early = Some(Box::new(EarlyState { keys, until: None, taken: 0, served, token_due: false, ended: false }));
        if accepted {
            self.event_queue.push_back(TransportEvent::EarlyData { conn: handle, alpn, serve: served });
        }
        // The packets that came before.
        let mut i = 0;
        while let Some(dcid) = self.early.as_ref().and_then(|e| e.held.get(i)).map(|h| h.dcid) {
            if self.find_cid(dcid.as_bytes()).or_else(|| self.initial_dcids.get(&dcid).copied()) != Some(handle) {
                i += 1;
                continue;
            }
            let Some(mut h) = self.early.as_mut().and_then(|e| e.held.remove(i)) else { break };
            let mut packet = std::mem::take(&mut h.packet);
            if accepted {
                self.read_early(handle, now, h.pn_offset, &mut packet);
            }
            h.packet = packet;
        }
    }

    /// The client's first connection ID no longer names `handle`, unless 0-RTT packets, which
    /// may still carry it, are read.
    pub(super) fn forget_initial_dcid(&mut self, handle: ConnHandle) {
        if self.conn_ref(handle).is_some_and(|c| c.early.as_deref().is_some_and(|e| e.keys.is_some())) {
            return;
        }
        self.initial_dcids.retain(|_, h| *h != handle);
    }

    /// The 0-RTT keys whose time has come go, and held packets nobody claimed.
    #[cold]
    #[inline(never)]
    pub(super) fn expire_early(&mut self, now: Instant) {
        if let Some(e) = self.early.as_mut() {
            e.held.retain(|h| h.until > now);
        }
        for i in 0..self.active_handles.len() {
            let idx = self.active_handles[i] as usize;
            let Some(conn) = self.slots.get_mut(idx).and_then(|s| s.live.as_mut()) else { continue };
            let Some(early) = conn.early.as_deref_mut().filter(|e| e.until.is_some_and(|t| now >= t)) else { continue };
            early.keys = None;
            early.until = None;
            let handle = conn.handle;
            self.forget_initial_dcid(handle);
        }
    }

    /// The TLS session of `conn` as the `ssl_fc*` fetches read it. Given once after the
    /// handshake.
    pub fn tls_facts(&mut self, conn: ConnHandle) -> Option<RustlsTlsInfo> {
        let c = self.conn_mut(conn)?;
        let served = c.early.as_deref().is_some_and(|e| e.served);
        let mut info = c.tls.facts()?;
        info.early_rcvd = served;
        info.early_pending = served && !c.handshake_complete;
        Some(info)
    }

    /// Whether the handshake of `conn` resumed a session: no new key (`SslFrontendKeyRate`).
    pub fn session_resumed(&mut self, conn: ConnHandle) -> bool {
        self.conn_mut(conn).is_some_and(|c| c.tls.resumed())
    }
}

#[cfg(test)]
#[path = "early_tests.rs"]
mod tests;
