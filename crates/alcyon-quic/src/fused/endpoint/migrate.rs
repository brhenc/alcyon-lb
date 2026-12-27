// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A client that changes its address (T687, RFC 9000 section 9), on purpose or because a NAT
//! did. Nothing here runs for a packet from the address a connection already has.
//!
//! The newest packet moves the connection to where it came from, unless it only probes. Until
//! a `PATH_CHALLENGE` sent there is answered, three times what comes from there may go back and
//! the last validated address is kept: the connection returns to it when no answer comes, or
//! at once when the client is heard from it again, as after somebody else sent a copy of its
//! packet from an address of their own (9.3.2, 9.3.3).

use super::{
    cid_key, encode_pn_len, encode_short_header, path, requeue_lost_packets, seal_in_place, Arc, CidKey, ConnHandle, ConnectionId, Duration, Elsewhere,
    Frame, FusedConn, FusedEndpoint, Instant, IpAddr, PendingClose, PendingDatagram, SentPacket, SocketAddr, TransportEvent, AEAD_TAG_LEN,
};
use crate::fused::frame::encode_frame;
use crate::fused::path::{Fallback, PathError, PeerCid, Validation};
use crate::fused::recovery::{CongestionController, RttEstimator};

/// A datagram of this size shows that the path carries what QUIC needs (8.2.1).
const FULL: usize = 1200;
/// Path datagrams waiting to be sent. One dropped beyond is as good as lost on the way.
const MAX_WAITING: usize = 64;

impl FusedConn {
    fn peer_cid(&self) -> PeerCid {
        PeerCid { seq: self.path.peer_seq, cid: self.dcid }
    }

    fn set_peer_cid(&mut self, c: PeerCid) {
        self.path.peer_seq = c.seq;
        self.dcid = c.cid;
    }

    /// Gives the peer's ID `seq` back, or closes the connection if it lets them pile up.
    fn give_back(&mut self, seq: u64) {
        if let Err(e) = self.path.give_back(seq) {
            self.closing = Some(transport_error(e));
        }
    }
}

fn transport_error((error_code, reason): PathError) -> PendingClose {
    PendingClose { error_code, application: false, reason: reason.as_bytes().to_vec() }
}

impl FusedEndpoint {
    /// Shares the key of the connection IDs with the endpoints of the other workers of this
    /// bind address, so that each knows whose an ID is.
    pub fn set_cid_key(&mut self, key: Arc<CidKey>, worker: u16) {
        self.cid_key = key;
        self.worker = worker;
    }

    /// A key for [`Self::set_cid_key`].
    ///
    /// # Errors
    /// The TLS provider has no random bytes.
    pub fn new_cid_key() -> crate::error::Result<CidKey> {
        CidKey::new(&Self::initial_suite())
    }

    /// The client's address, unless it is new and may yet be another's, or the connection is
    /// being closed: nothing more is read from it then.
    #[must_use]
    pub fn settled_remote(&self, conn: ConnHandle) -> Option<SocketAddr> {
        self.conn_ref(conn).filter(|c| c.closing.is_none() && (c.address_validated || c.path.fallback.is_none())).map(|c| c.remote)
    }

    /// Whether the client of `conn` has still to prove its address. Asked at each read.
    #[inline]
    #[must_use]
    pub fn unsettled(&self, conn: ConnHandle) -> bool {
        self.any_moved && self.settled_remote(conn).is_none()
    }

    pub(super) fn find_cid(&self, dcid: &[u8]) -> Option<ConnHandle> {
        self.cids.get(&cid_key(dcid)?).copied()
    }

    /// The other worker that made the ID `dcid`, which is none of ours.
    #[cold]
    pub(super) fn elsewhere(&self, dcid: &[u8]) -> Option<u16> {
        self.cid_key.worker_of(cid_key(dcid)?).filter(|w| *w != self.worker)
    }

    /// An ID nobody has, for `handle`.
    pub(super) fn new_cid(&mut self, handle: ConnHandle) -> u64 {
        loop {
            let cid = self.cid_key.seal(self.worker, self.next_cid);
            self.next_cid = self.next_cid.wrapping_add(1);
            // Taken only by a connection that was here 2^32 IDs ago.
            if let std::collections::hash_map::Entry::Vacant(e) = self.cids.entry(cid) {
                e.insert(handle);
                return cid;
            }
        }
    }

    /// Gives the client as many IDs as it may hold, to use from other addresses.
    pub(super) fn issue_cids(&mut self, handle: ConnHandle) {
        while self.config.migration && self.conn_ref(handle).is_some_and(|c| c.path.wants_cid()) {
            let cid = self.new_cid(handle);
            let token = self.reset_key.reset_token(&cid.to_be_bytes());
            if let Some(conn) = self.conn_mut(handle) {
                conn.path.issue(cid, token);
            }
        }
    }

    /// The path frames that are not answered on the spot.
    #[cold]
    pub(super) fn on_path_frame(&mut self, handle: ConnHandle, frame: &Frame<'_>, now: Instant) -> Option<PathError> {
        let conn = self.conn_mut(handle)?;
        match *frame {
            Frame::NewConnectionId { sequence, retire_prior_to, cid, .. } => {
                let mut current = conn.peer_cid();
                let r = conn.path.on_new_cid(sequence, retire_prior_to, ConnectionId::new(cid), &mut current);
                conn.set_peer_cid(current);
                r.err()
            }
            Frame::RetireConnectionId(seq) => {
                let carried_by = conn.path.elsewhere.map_or(conn.path.used_cid, |e| e.cid);
                match conn.path.on_retire(seq, carried_by) {
                    Ok(Some(gone)) => {
                        self.cids.remove(&gone);
                        self.issue_cids(handle);
                        None
                    }
                    Ok(None) => None,
                    Err(e) => Some(e),
                }
            }
            _ => {
                let Frame::PathResponse(data) = *frame else { return None };
                let full = conn.path.validation.answered_by(&data)?;
                self.on_answer(handle, full, now);
                None
            }
        }
    }

    /// A packet not seen before came from an address that is not the connection's.
    #[cold]
    pub(super) fn on_other_address(&mut self, handle: ConnHandle, from: Elsewhere, newest: bool, payload: &[u8], now: Instant) {
        let moves = newest && !path::is_probing(payload);
        let Some(conn) = self.conn_mut(handle) else { return };
        if !moves || !conn.handshake_complete || conn.closing.is_some() {
            conn.path.elsewhere = Some(from);
        } else if conn.path.fallback.as_ref().is_some_and(|f| f.remote == from.remote) {
            self.go_back(handle);
            if let Some(conn) = self.conn_mut(handle) {
                conn.path.used_cid = from.cid;
            }
        } else {
            self.migrate(handle, from, now);
        }
    }

    /// The packet given to [`Self::on_other_address`] is done with.
    #[cold]
    pub(super) fn end_other_address(&mut self, handle: ConnHandle) {
        if let Some(conn) = self.conn_mut(handle) {
            conn.path.elsewhere = None;
        }
    }

    fn migrate(&mut self, handle: ConnHandle, from: Elsewhere, now: Instant) {
        let initial_rtt = self.config.initial_rtt;
        self.any_moved = true;
        let Some(conn) = self.conn_mut(handle) else { return };
        let before = conn.peer_cid();
        let first = conn.path.fallback.is_none();
        if first {
            conn.path.fallback = Some(Fallback {
                remote: conn.remote,
                local_ip: conn.local_ip,
                peer_cid: before,
                max_udp_payload: conn.max_udp_payload,
                used_cid: conn.path.used_cid,
                recovery: None,
            });
        }
        // A client that moved on purpose uses another of our IDs, and gets another of its own,
        // so that nobody can tell the two paths belong together (9.5).
        let probed = conn.path.probed.take_if(|(a, _)| *a == from.remote).map(|(_, c)| c);
        let next = if from.cid == conn.path.used_cid { probed } else { probed.or_else(|| conn.path.take_spare()) };
        if let Some(next) = next {
            conn.set_peer_cid(next);
            if conn.path.fallback.as_ref().is_some_and(|f| f.peer_cid != before) {
                conn.give_back(before.seq);
            }
        }
        if conn.remote.ip() != from.remote.ip() {
            // Another network, not another port of the same NAT: nothing is known of it (9.4).
            conn.max_udp_payload = FULL;
            let fresh = (RttEstimator::new(initial_rtt), CongestionController::new(FULL));
            let left = conn.recovery.change_path(fresh.0, fresh.1, conn.app.next_tx_pn);
            if let Some(f) = conn.path.fallback.as_mut() {
                f.recovery.get_or_insert(left);
            }
        }
        conn.remote = from.remote;
        conn.local_ip = from.local_ip.or(conn.local_ip);
        conn.address_validated = false;
        conn.bytes_received = from.received as u64;
        conn.bytes_sent = 0;
        conn.path.used_cid = from.cid;
        self.validate(handle, now, initial_rtt);
        if first {
            // The address it had is asked too: a client still there answers, and the
            // connection goes back to it (9.3.3).
            let mut data = [0u8; 8];
            if path::fill_random(&mut data).is_ok() {
                self.send_elsewhere(handle, before.cid, None, Frame::PathChallenge(data), FULL, now);
            }
        }
    }

    /// Starts to validate the current path.
    fn validate(&mut self, handle: ConnHandle, now: Instant, initial_rtt: Duration) {
        if let Some(conn) = self.conn_mut(handle) {
            let delay = conn.peer_max_ack_delay;
            let pto = conn.recovery.rtt.pto_base(delay, true).max(RttEstimator::new(initial_rtt).pto_base(delay, true));
            conn.path.validation = Validation::until(now + pto * 3);
        }
        self.challenge(handle, now);
    }

    fn challenge(&mut self, handle: ConnHandle, now: Instant) {
        let factor = self.config.anti_amplification_factor;
        let mut data = [0u8; 8];
        let random = path::fill_random(&mut data).is_ok();
        let Some(conn) = self.conn_mut(handle) else { return };
        let (to, room) = ((conn.remote, conn.local_ip, conn.dcid), conn.send_budget(factor).min(FULL));
        // Without random bytes nothing is sent, and nothing can be answered but zeroes: it is
        // tried again as if it had been lost.
        let sent = if random { self.send_path_packet(handle, to, Frame::PathChallenge(data), room, true, now) } else { 0 };
        let Some(conn) = self.conn_mut(handle) else { return };
        let pto = conn.recovery.rtt.pto_base(conn.peer_max_ack_delay, true);
        if sent > 0 {
            conn.path.validation.sent(data, sent == FULL, now, pto);
        } else {
            let next = now + pto;
            conn.path.validation.timer = Some(conn.path.validation.deadline.map_or(next, |d| d.min(next)));
        }
        self.timeout_dirty = true;
    }

    /// A challenge was not answered in time.
    pub(super) fn on_path_timer(&mut self, handle: ConnHandle, now: Instant) {
        if self.conn_ref(handle).is_some_and(|c| c.path.validation.deadline.is_some_and(|d| now >= d)) {
            self.go_back(handle);
        } else {
            self.challenge(handle, now);
        }
    }

    /// The current path answered a challenge, one of [`FULL`] size or not.
    fn on_answer(&mut self, handle: ConnHandle, full: bool, now: Instant) {
        let initial_rtt = self.config.initial_rtt;
        let Some(conn) = self.conn_mut(handle) else { return };
        let news = !conn.address_validated;
        conn.address_validated = true;
        let remote = conn.remote;
        if full {
            conn.path.validation = Validation::default();
            let now_used = conn.peer_cid();
            if let Some(old) = conn.path.fallback.take().map(|f| f.peer_cid).filter(|c| *c != now_used) {
                conn.give_back(old.seq);
            }
        } else if news {
            // The address is the client's. Whether the path takes full datagrams could not be
            // asked before (8.2.1).
            self.validate(handle, now, initial_rtt);
        }
        if news {
            self.event_queue.push_back(TransportEvent::PathSettled { conn: handle, remote });
        }
        self.timeout_dirty = true;
    }

    /// Returns to the last validated path.
    fn go_back(&mut self, handle: ConnHandle) {
        let Some(conn) = self.conn_mut(handle) else { return };
        conn.path.validation = Validation::default();
        let Some(f) = conn.path.fallback.take() else { return };
        let left = conn.peer_cid();
        if left != f.peer_cid {
            conn.set_peer_cid(f.peer_cid);
            conn.give_back(left.seq);
        }
        conn.remote = f.remote;
        conn.local_ip = f.local_ip;
        conn.max_udp_payload = f.max_udp_payload;
        conn.path.used_cid = f.used_cid;
        conn.address_validated = true;
        if let Some((rtt, cc)) = f.recovery {
            conn.recovery.change_path(rtt, cc, conn.app.next_tx_pn);
        }
        self.event_queue.push_back(TransportEvent::PathSettled { conn: handle, remote: f.remote });
        self.timeout_dirty = true;
    }

    /// Answers a `PATH_CHALLENGE` to where it came from (8.2.2).
    #[cold]
    pub(super) fn answer_challenge(&mut self, handle: ConnHandle, data: [u8; 8], now: Instant) {
        let factor = self.config.anti_amplification_factor;
        let Some(conn) = self.conn_mut(handle) else { return };
        let answer = Frame::PathResponse(data);
        let Some(from) = conn.path.elsewhere else {
            let (to, room) = ((conn.remote, conn.local_ip, conn.dcid), conn.send_budget(factor).min(FULL));
            self.send_path_packet(handle, to, answer, room, true, now);
            return;
        };
        let room = from.received.saturating_mul(usize::try_from(factor).unwrap_or(1)).min(FULL);
        let fallback = conn.path.fallback.as_ref().filter(|f| f.remote == from.remote).map(|f| f.peer_cid.cid);
        let known = fallback.or_else(|| conn.path.probed.filter(|(a, _)| *a == from.remote).map(|(_, c)| c.cid));
        let cid = if conn.dcid.is_empty() {
            conn.dcid
        } else if let Some(cid) = known {
            cid
        } else if let Some(c) = conn.path.take_spare() {
            if let Some((_, old)) = conn.path.probed.replace((from.remote, c)) {
                conn.give_back(old.seq);
            }
            c.cid
        } else {
            // No ID that would not tie this address to the other: the client tries again.
            return;
        };
        self.send_elsewhere(handle, cid, Some((from.remote, from.local_ip)), answer, room, now);
    }

    /// Sends `frame` to an address that is not the current one: `to`, or the one to go back to.
    fn send_elsewhere(&mut self, handle: ConnHandle, cid: ConnectionId, to: Option<(SocketAddr, Option<IpAddr>)>, frame: Frame<'_>, room: usize, now: Instant) {
        let to = to.or_else(|| self.conn_ref(handle)?.path.fallback.as_ref().map(|f| (f.remote, f.local_ip)));
        if let Some((remote, local_ip)) = to {
            self.send_path_packet(handle, (remote, local_ip, cid), frame, room, false, now);
        }
    }

    /// Queues a packet of `room` bytes with only `frame` and padding; its size, or 0.
    ///
    /// One for the current path counts as any other does. One for another path is outside the
    /// congestion control and the probe timer, which are the current path's.
    fn send_path_packet(
        &mut self,
        handle: ConnHandle,
        (destination, src_ip, dcid): (SocketAddr, Option<IpAddr>, ConnectionId),
        frame: Frame<'_>,
        room: usize,
        current: bool,
        now: Instant,
    ) -> usize {
        let cfg_af = self.config.ack_frequency;
        let pkt_thresh = u64::from(self.config.packet_threshold.max(1));
        if self.pending_transmits.len() >= MAX_WAITING {
            return 0;
        }
        let Some(conn) = self.conn_mut(handle) else { return 0 };
        let mut data = vec![0u8; room];
        let Some(pkt) = encode_path_packet(conn, &dcid, &frame, now, current, &mut data) else { return 0 };
        if current {
            conn.bytes_sent = conn.bytes_sent.saturating_add(room as u64);
        }
        if let Some(evicted) = conn.recovery.on_packet_sent(2, pkt) {
            requeue_lost_packets(conn, 2, &[evicted], cfg_af, pkt_thresh);
        }
        self.pending_transmits.push_back(PendingDatagram { destination, src_ip, data });
        self.timeout_dirty = true;
        room
    }
}

/// Fills `out`, all zeroes, with a 1-RTT packet of `frame` and padding.
fn encode_path_packet(conn: &mut FusedConn, dcid: &ConnectionId, frame: &Frame<'_>, now: Instant, current: bool, out: &mut [u8]) -> Option<SentPacket> {
    let keys = conn.app.keys.as_ref()?;
    let pn = conn.app.next_tx_pn;
    let pn_len = encode_pn_len(pn, conn.app.largest_acked);
    let (hdr_len, pn_off) = encode_short_header(false, conn.app_key_phase, dcid.as_bytes(), pn, pn_len, out).ok()?;
    let p_len = out.len().checked_sub(hdr_len + AEAD_TAG_LEN)?;
    encode_frame(frame, &mut out[hdr_len..hdr_len + p_len]).ok()?;
    let size = seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), out, pn_off, pn_len, pn, p_len).ok()?;
    conn.app.next_tx_pn = pn.saturating_add(1);
    Some(SentPacket::new(pn, now, size as u16, current, current))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{make_client, pump, test_bind};
    use super::*;
    use crate::config::QuicConfig;
    use crate::connection::{StreamDirection, StreamId};
    use crate::fused::frame::FrameIter;
    use crate::fused::path::{LOCAL_CIDS, SCID_LEN};
    use crate::fused::protect::open_in_place;
    use crate::transport::{DatagramOutcome, QuicTransport};

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("address")
    }

    /// A packet of ours, opened.
    struct Got {
        to: SocketAddr,
        dcid: Vec<u8>,
        size: usize,
        payload: Vec<u8>,
    }

    impl Got {
        fn challenge(&self) -> Option<[u8; 8]> {
            FrameIter::new(&self.payload).find_map(|f| if let Ok(Frame::PathChallenge(d)) = f { Some(d) } else { None })
        }
        fn response(&self) -> Option<[u8; 8]> {
            FrameIter::new(&self.payload).find_map(|f| if let Ok(Frame::PathResponse(d)) = f { Some(d) } else { None })
        }
    }

    /// A connection whose handshake quinn did, and whose client is played from then on.
    struct Conn {
        s: FusedEndpoint,
        h: ConnHandle,
        now: Instant,
        pn: u64,
        home: SocketAddr,
    }

    impl Conn {
        fn new(config: QuicConfig) -> Self {
            let (now, home, server) = (Instant::now(), addr("10.0.0.1:1000"), addr("10.0.0.9:443"));
            let mut s = FusedEndpoint::new(config, test_bind(), None).expect("endpoint");
            let (mut cep, ch, mut cc) = make_client(server, now);
            pump(now, &mut s, &mut cep, ch, &mut cc, home, server);
            while s.poll_event().is_some() {}
            let h = s.slots.iter().find_map(|x| x.live.as_ref()).expect("a connection").handle;
            let pn = s.conn_ref(h).and_then(|c| c.app.rx_acks.largest).expect("1-RTT packets") + 1;
            Self { s, h, now, pn, home }
        }

        fn c(&self) -> &FusedConn {
            self.s.conn_ref(self.h).expect("still there")
        }

        /// The IDs the client may use, by age.
        fn cids(&self) -> Vec<u64> {
            self.c().path.local_cids().collect()
        }

        fn raw(&mut self, from: &str, cid: u64, pn: u64, frames: &[Frame<'_>], size: usize) -> DatagramOutcome {
            let mut buf = vec![0u8; size];
            let keys = self.c().app.keys.as_ref().expect("keys");
            let (hdr, pn_off) = encode_short_header(false, false, &cid.to_be_bytes(), pn, 4, &mut buf).expect("header");
            let p_len = size - hdr - AEAD_TAG_LEN;
            let mut at = hdr;
            for f in frames {
                at += encode_frame(f, &mut buf[at..hdr + p_len]).expect("frame");
            }
            seal_in_place(keys.remote.header.as_ref(), keys.remote.packet.as_ref(), &mut buf, pn_off, 4, pn, p_len).expect("seal");
            self.s.handle_datagram(self.now, addr(from), None, &buf).expect("handled")
        }

        fn send(&mut self, from: &str, cid: u64, frames: &[Frame<'_>], size: usize) {
            self.pn += 1;
            assert_eq!(self.raw(from, cid, self.pn, frames, size), DatagramOutcome::Accepted);
        }

        fn recv(&mut self) -> Vec<Got> {
            let (mut out, mut buf) = (Vec::new(), [0u8; 2048]);
            while let Some(tx) = self.s.poll_transmit(self.now, &mut buf) {
                let pkt = &mut buf[..tx.size];
                let dcid = pkt[1..9].to_vec();
                // The connection is gone once its CONNECTION_CLOSE is built.
                let Some(c) = self.s.conn_ref(self.h) else { break };
                let keys = c.app.keys.as_ref().expect("keys");
                let op = open_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), pkt, 9, Some(c.app.next_tx_pn)).expect("opens");
                let payload = pkt[op.header_len..op.header_len + op.payload_len].to_vec();
                out.push(Got { to: tx.destination, dcid, size: tx.size, payload });
            }
            out
        }

        fn answer(&mut self, from: &str, cid: u64, got: &[Got]) {
            let data = got.iter().filter(|g| g.to == addr(from)).find_map(Got::challenge).expect("a challenge");
            self.send(from, cid, &[Frame::PathResponse(data)], 1200);
        }

        fn settled(&mut self) -> Option<SocketAddr> {
            let mut last = None;
            while let Some(ev) = self.s.poll_event() {
                if let TransportEvent::PathSettled { remote, .. } = ev {
                    last = Some(remote);
                }
            }
            last
        }

        fn close_code(&self) -> Option<u64> {
            self.c().closing.as_ref().map(|c| c.error_code)
        }

        /// Something to send for a long time.
        fn respond(&mut self) -> StreamId {
            let id = self.s.open_stream(self.h, StreamDirection::Unidirectional).expect("stream");
            assert!(self.s.write_stream(self.h, id, &[7; 60_000], false).expect("write") > 20_000);
            id
        }
    }

    #[test]
    fn a_new_port_is_validated_and_keeps_what_is_known_of_the_path() {
        let mut t = Conn::new(QuicConfig::default());
        let (cid, dcid, rtt) = (t.cids()[0], t.c().dcid, t.c().recovery.rtt.smoothed_rtt);
        t.send("10.0.0.1:2000", cid, &[Frame::Ping], 100);
        assert_eq!((t.s.settled_remote(t.h), t.settled()), (None, None), "not before it answers");
        let got = t.recv();
        assert!(got.iter().any(|g| g.to == t.home && g.challenge().is_some() && g.size == 1200), "the old address is asked too");
        assert!(got.iter().filter(|g| g.to != t.home).map(|g| g.size).sum::<usize>() <= 300, "three times 100 bytes");
        t.answer("10.0.0.1:2000", cid, &got);
        assert_eq!(t.settled(), Some(addr("10.0.0.1:2000")));
        assert_eq!(t.s.settled_remote(t.h), Some(addr("10.0.0.1:2000")));
        assert!(t.c().path.fallback.is_some(), "it is not known to take full datagrams yet");
        let got = t.recv();
        assert!(got.iter().any(|g| g.challenge().is_some() && g.size == 1200));
        t.answer("10.0.0.1:2000", cid, &got);
        assert!(t.c().path.fallback.is_none() && t.c().path.validation.timer.is_none());
        assert_eq!(t.settled(), None, "told once");
        assert_eq!((t.c().dcid, t.c().recovery.rtt.smoothed_rtt), (dcid, rtt));
    }

    #[test]
    fn another_ip_address_starts_afresh_with_another_id() {
        let mut t = Conn::new(QuicConfig { initial_mtu: 1400, ..QuicConfig::default() });
        let (cids, dcid) = (t.cids(), t.c().dcid);
        if let Some(c) = t.s.conn_mut(t.h) {
            c.recovery.rtt.smoothed_rtt = Duration::from_millis(1);
        }
        t.send("10.0.0.2:1000", cids[1], &[Frame::Ping], 1200);
        assert_eq!(t.c().recovery.rtt.smoothed_rtt, t.s.config.initial_rtt);
        assert_eq!(t.c().max_udp_payload, 1200);
        let got = t.recv();
        assert!(got.iter().all(|g| (g.dcid == dcid.as_bytes()) == (g.to == t.home)), "each path has its own ID");
        t.answer("10.0.0.2:1000", cids[1], &got);
        assert_eq!(t.settled(), Some(addr("10.0.0.2:1000")));
        assert!(t.c().path.fallback.is_none(), "the challenge was full-sized");
        let retired = t.recv().iter().any(|g| FrameIter::new(&g.payload).any(|f| f == Ok(Frame::RetireConnectionId(0))));
        assert!(retired, "the ID of the old path goes back");
    }

    #[test]
    fn a_copy_sent_from_elsewhere_gains_little_and_the_client_goes_on() {
        let mut t = Conn::new(QuicConfig::default());
        let cid = t.cids()[0];
        t.respond();
        let window = t.c().recovery.cc.available_window();
        t.send("10.6.6.6:666", cid, &[Frame::Ping], 200);
        let got = t.recv();
        let there: usize = got.iter().filter(|g| g.to == addr("10.6.6.6:666")).map(|g| g.size).sum();
        assert!((1..=600).contains(&there), "{there} bytes for 200");
        // The client is still where it was.
        t.send("10.0.0.1:1000", cid, &[Frame::Ping], 50);
        assert_eq!((t.c().remote, t.settled()), (t.home, Some(t.home)));
        assert!(t.c().recovery.cc.available_window() >= window, "nothing lost there counts here");
        assert!(t.recv().iter().map(|g| g.size).sum::<usize>() > 10_000, "the response goes on");
        // A response to the challenge that comes too late moves nothing.
        let data = got.iter().filter(|g| g.to != t.home).find_map(Got::challenge).expect("challenge");
        t.send("10.6.6.6:666", cid, &[Frame::PathResponse(data)], 1200);
        assert_eq!((t.c().remote, t.settled()), (t.home, None));
    }

    #[test]
    fn an_address_that_never_answers_is_given_up() {
        let mut t = Conn::new(QuicConfig { max_idle_timeout: Some(Duration::from_secs(60)), ..QuicConfig::default() });
        let cids = t.cids();
        let dcid = t.c().dcid;
        t.send("10.0.0.2:1000", cids[1], &[Frame::Ping], 1200);
        // A wrong answer is no answer.
        t.send("10.0.0.2:1000", cids[1], &[Frame::PathResponse([0; 8])], 1200);
        let start = t.now;
        let mut challenges = 0;
        while t.c().path.fallback.is_some() {
            challenges += t.recv().iter().filter(|g| g.to != t.home && g.challenge().is_some()).count();
            t.now = t.s.poll_timeout().expect("a timer").max(t.now);
            assert!(t.now - start < Duration::from_secs(5), "three seconds at the default initial RTT");
            let now = t.now;
            t.s.handle_timeout(now);
        }
        assert!((2..=8).contains(&challenges), "{challenges}");
        assert!(t.now - start >= t.s.config.initial_rtt * 3);
        assert_eq!((t.c().remote, t.settled(), t.c().dcid), (t.home, Some(t.home), dcid));
    }

    #[test]
    fn neither_an_old_packet_nor_a_probe_moves_the_connection() {
        let mut t = Conn::new(QuicConfig::default());
        let (cids, dcid) = (t.cids(), t.c().dcid);
        t.pn += 5;
        let late = t.pn - 1;
        t.send("10.0.0.1:1000", cids[0], &[Frame::Ping], 50);
        assert_eq!(t.raw("10.0.0.2:1", cids[0], late, &[Frame::Ping], 50), DatagramOutcome::Accepted);
        assert_eq!(t.raw("10.0.0.2:1", cids[0], t.pn, &[Frame::Ping], 50), DatagramOutcome::Accepted, "a duplicate");
        assert_eq!(t.c().remote, t.home);
        let _ = t.recv();
        // Two challenges, one answer, no more than three times what came.
        let probe = [Frame::PathChallenge([1; 8]), Frame::PathChallenge([2; 8])];
        t.send("10.0.0.2:2", cids[1], &probe, 100);
        assert_eq!(t.c().remote, t.home);
        let got = t.recv();
        let answers: Vec<_> = got.iter().filter(|g| g.to == addr("10.0.0.2:2")).collect();
        assert_eq!(answers.iter().map(|g| (g.response(), g.size)).collect::<Vec<_>>(), [(Some([2; 8]), 300)]);
        assert_ne!(answers[0].dcid, dcid.as_bytes());
        let probed = answers[0].dcid.clone();
        // From a third address: another ID again; the first one's goes back.
        t.send("10.0.0.3:3", cids[2], &probe, 1200);
        let got = t.recv();
        let third = got.iter().find(|g| g.to == addr("10.0.0.3:3")).expect("an answer");
        assert!(third.size == 1200 && third.dcid != probed && third.dcid != dcid.as_bytes());
        t.send("10.0.0.3:3", cids[2], &probe, 1200);
        assert_eq!(t.recv().iter().find(|g| g.to == addr("10.0.0.3:3")).expect("again").dcid, third.dcid);
        // Then it moves there, with that ID.
        t.send("10.0.0.3:3", cids[2], &[Frame::Ping], 1200);
        assert_eq!((t.c().remote, t.c().dcid.as_bytes()), (addr("10.0.0.3:3"), &third.dcid[..]));
        // A probe from the address it left is answered with the ID used there.
        t.send("10.0.0.1:1000", cids[0], &probe[..1], 1200);
        assert!(t.recv().iter().any(|g| g.to == t.home && g.response().is_some() && g.dcid == dcid.as_bytes()));
        // On the current path.
        t.send("10.0.0.3:3", cids[2], &probe, 1200);
        assert!(t.recv().iter().any(|g| g.to == addr("10.0.0.3:3") && g.response() == Some([2; 8])));
        // Without a spare ID nothing is said to a new address.
        if let Some(c) = t.s.conn_mut(t.h) {
            while c.path.take_spare().is_some() {}
        }
        t.send("10.0.0.4:4", cids[2], &probe, 1200);
        assert!(t.recv().iter().all(|g| g.to != addr("10.0.0.4:4")));
        // A client without IDs is told apart by its address alone.
        if let Some(c) = t.s.conn_mut(t.h) {
            c.dcid = ConnectionId::new(&[]);
        }
        t.send("10.0.0.4:4", cids[2], &probe, 1200);
        assert_eq!(t.s.pending_transmits.back().map(|p| p.destination), Some(addr("10.0.0.4:4")));
    }

    #[test]
    fn a_client_that_moves_all_the_time_costs_no_more_than_one_that_does_not() {
        let mut t = Conn::new(QuicConfig::default());
        for i in 0..500u16 {
            let cids = t.cids();
            let from = format!("10.1.0.{}:{}", i % 7, 1000 + i);
            t.send(&from, cids[usize::from(i % 2)], &[Frame::Ping], 1200);
        }
        assert!(t.s.pending_transmits.len() <= MAX_WAITING);
        assert_eq!((t.s.cids.len(), t.close_code()), (LOCAL_CIDS, None));
        assert_eq!(t.c().path.fallback.as_ref().map(|f| f.remote), Some(t.home), "still the last validated one");
        t.s.remove_connection(t.h, 0, Vec::new());
        assert!(t.s.cids.is_empty());
        assert_eq!(t.s.local_half_open, 0, "a move is no half-open connection");
        // What waits for a connection that is gone is harmless.
        t.s.challenge(t.h, t.now);
        t.s.go_back(t.h);
        t.s.end_other_address(t.h);
        t.s.on_answer(t.h, true, t.now);
        t.s.answer_challenge(t.h, [0; 8], t.now);
        let from = Elsewhere { remote: t.home, local_ip: None, received: 1, cid: 0 };
        t.s.on_other_address(t.h, from, true, &[1], t.now);
        t.s.migrate(t.h, from, t.now);
        assert_eq!(t.s.send_path_packet(t.h, (t.home, None, ConnectionId::new(&[])), Frame::Ping, 0, true, t.now), 0);
        assert!(t.s.on_path_frame(t.h, &Frame::Ping, t.now).is_none() && t.s.settled_remote(t.h).is_none());
    }

    #[test]
    fn retired_ids_are_replaced_and_misuse_closes_the_connection() {
        let mut t = Conn::new(QuicConfig::default());
        let cids = t.cids();
        assert_eq!(cids.len(), LOCAL_CIDS);
        t.send("10.0.0.1:1000", cids[1], &[Frame::RetireConnectionId(0)], 60);
        assert_eq!(t.raw("10.0.0.1:1000", cids[0], 900, &[Frame::Ping], 60), DatagramOutcome::StatelessResponse, "the ID is gone");
        assert_eq!(t.s.poll_transmit(t.now, &mut [0; 2048]).map(|tx| tx.size), Some(21), "a stateless reset");
        let new = t.cids().into_iter().find(|c| !cids.contains(c)).expect("a new ID");
        let sent = |got: &[Got]| {
            got.iter().any(|g| {
                FrameIter::new(&g.payload).any(|f| matches!(f, Ok(Frame::NewConnectionId { sequence: 4, cid, .. }) if cid == new.to_be_bytes()))
            })
        };
        assert!(sent(&t.recv()));
        // Its packet is lost: the probe timer sends it again.
        t.now = t.s.poll_timeout().expect("PTO");
        let now = t.now;
        t.s.handle_timeout(now);
        assert!(sent(&t.recv()));
        t.send("10.0.0.1:1000", new, &[Frame::RetireConnectionId(0)], 60);
        assert_eq!(t.close_code(), None, "a frame sent twice");
        t.send("10.0.0.1:1000", new, &[Frame::RetireConnectionId(4)], 60);
        assert_eq!(t.close_code(), Some(0x0a), "the ID of the packet itself");

        let mut t = Conn::new(QuicConfig::default());
        let cid = t.cids()[0];
        // A peer that has its IDs retired faster than it acknowledges it.
        for i in 10..40u8 {
            let f = Frame::NewConnectionId { sequence: i.into(), retire_prior_to: i.into(), cid: &[i; SCID_LEN], reset_token: [0; 16] };
            t.send("10.0.0.1:1000", cid, &[f], 100);
        }
        assert_eq!(t.close_code(), Some(0x09));
        // A move while the queue of IDs to give back is full closes it no less.
        if let Some(c) = t.s.conn_mut(t.h) {
            c.closing = None;
            c.give_back(9999);
        }
        assert_eq!(t.close_code(), Some(0x09));
        assert_eq!(t.recv().len(), 0, "the close itself ends it");
    }

    #[test]
    fn an_id_of_another_worker_is_sent_there_and_a_made_up_one_nowhere() {
        let key = Arc::new(CidKey::new(&FusedEndpoint::initial_suite()).expect("key"));
        let mut s = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("endpoint");
        s.set_cid_key(Arc::clone(&key), 2);
        let mut to = |cid: u64| {
            let mut pkt = [0x40u8; 60];
            pkt[1..9].copy_from_slice(&cid.to_be_bytes());
            s.handle_datagram(Instant::now(), addr("10.0.0.1:1"), None, &pkt).expect("handled")
        };
        assert_eq!(to(key.seal(5, 77)), DatagramOutcome::Elsewhere(5));
        // A client's Handshake packet that comes alone, from another port of a NAT.
        let mut long = [0u8; 60];
        long[..6].copy_from_slice(&[0xe0, 0, 0, 0, 1, 8]);
        long[6..14].copy_from_slice(&key.seal(4, 78).to_be_bytes());
        long[15] = 40; // its length, after an empty source ID
        assert_eq!(s.handle_datagram(Instant::now(), addr("10.0.0.1:1"), None, &long).expect("handled"), DatagramOutcome::Elsewhere(4));
        let mut to = |cid: u64| {
            let mut pkt = [0x40u8; 60];
            pkt[1..9].copy_from_slice(&cid.to_be_bytes());
            s.handle_datagram(Instant::now(), addr("10.0.0.1:1"), None, &pkt).expect("handled")
        };
        assert_eq!(to(key.seal(2, 77)), DatagramOutcome::StatelessResponse, "ours, and gone: sent on to nobody");
        assert!((0..1000u64).filter(|i| to(i.wrapping_mul(0x1234_5678_9abc_def1)) != DatagramOutcome::StatelessResponse).count() <= 1);
    }

    #[test]
    fn without_migration_only_a_nat_is_followed() {
        let mut t = Conn::new(QuicConfig { migration: false, ..QuicConfig::default() });
        assert_eq!(t.cids().len(), 1, "no ID to move with");
        let cid = t.cids()[0];
        t.send("10.0.0.1:2000", cid, &[Frame::Ping], 1200);
        let got = t.recv();
        t.answer("10.0.0.1:2000", cid, &got);
        assert_eq!(t.settled(), Some(addr("10.0.0.1:2000")));
    }

    /// What a round of [`far_and_wide`] does to the client's packets.
    #[derive(Clone, Copy, Debug)]
    enum Trouble {
        /// The client stays where it is.
        Still,
        /// Somebody else's copy arrives in place of the client's packets of the first moment.
        Copied,
        /// A NAT gives the client another port, or another address.
        Rebound,
        /// The client moves on purpose.
        Moved,
    }

    /// Five responses of 500 kB to a client quinn plays, one packet in `loss` lost on each way,
    /// 1 ms apart, in made-up time.
    fn far_and_wide(seed: u64, trouble: Trouble, loss: u64) {
        const SIZE: usize = 500_000;
        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut dice = move |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let (mut now, mut at, server) = (Instant::now(), addr("10.0.0.1:1000"), addr("10.0.0.9:443"));
        let mut s = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("endpoint");
        let (mut cep, ch, mut cc) = make_client(server, now);
        pump(now, &mut s, &mut cep, ch, &mut cc, at, server);
        while s.poll_event().is_some() {}
        let h = s.slots.iter().find_map(|x| x.live.as_ref()).expect("a connection").handle;
        // (When it arrives, to the server or not, the client's address, the bytes.)
        let mut wire: std::collections::VecDeque<(Instant, bool, SocketAddr, Vec<u8>)> = std::collections::VecDeque::new();
        let (mut buf, mut out) = (vec![0u8; 2048], Vec::new());
        // As browsers do while they wait: only the client can tell that it has moved.
        const ALIVE: Duration = Duration::from_millis(300);
        let mut ping = now + ALIVE;
        for round in 0..5u16 {
            let id = s.open_stream(h, StreamDirection::Unidirectional).expect("stream");
            let (start, mut written, mut read, mut done) = (now, 0, 0, false);
            let thief = addr("10.6.6.6:666");
            let theft = now + Duration::from_millis(3);
            let mut moves = 3 + dice(4) as u16;
            let mut next_move = now + Duration::from_millis(1 + dice(10));
            let mut fin = false;
            while !done {
                let known = s.conn_ref(h).map(|c| (c.remote, c.address_validated, c.recovery.pto_count, c.streams.has_pending_tx()));
                assert!(now - start < Duration::from_secs(8), "seed {seed} {trouble:?} round {round}: {read} of {written} bytes arrived; the client is at {at}, the server has {known:?}");
                if written < SIZE {
                    written += s.write_stream(h, id, &[7; 16_384][..(SIZE - written).min(16_384)], false).unwrap_or(0);
                } else if !fin {
                    fin = s.write_stream(h, id, &[], true).is_ok();
                }
                if moves > 0 && now >= next_move && !matches!(trouble, Trouble::Copied | Trouble::Still) {
                    moves -= 1;
                    next_move = now + Duration::from_millis(1 + dice(40));
                    at = addr(&format!("10.0.0.{}:{}", 1 + dice(2), 1000 + dice(50_000)));
                    if matches!(trouble, Trouble::Moved) {
                        cc.local_address_changed();
                    }
                }
                if now >= ping {
                    cc.ping();
                    ping = now + ALIVE;
                }
                while let Some(t) = cc.poll_transmit(now, 1, &mut out) {
                    let from = if matches!(trouble, Trouble::Copied) && now < theft { thief } else { at };
                    if dice(loss) != 0 {
                        wire.push_back((now + Duration::from_millis(1), true, from, out[..t.size].to_vec()));
                    }
                    out.clear();
                }
                while let Some(tx) = s.poll_transmit(now, &mut buf) {
                    if dice(loss) != 0 {
                        wire.push_back((now + Duration::from_millis(1), false, tx.destination, buf[..tx.size].to_vec()));
                    }
                }
                while let Some(ev) = s.poll_event() {
                    assert!(!matches!(ev, TransportEvent::ConnectionClosed { .. }), "seed {seed} {trouble:?} round {round}: closed, {ev:?}");
                }
                let next = [wire.front().map(|w| w.0), cc.poll_timeout(), s.poll_timeout(), Some(ping), (moves > 0).then_some(next_move)];
                now = next.into_iter().flatten().min().unwrap_or(now + Duration::from_millis(100)).max(now + Duration::from_micros(10));
                while wire.front().is_some_and(|w| w.0 <= now) {
                    let Some((_, to_server, client, data)) = wire.pop_front() else { break };
                    if to_server {
                        s.handle_datagram(now, client, Some(server.ip()), &data).expect("handled");
                    } else if client == at {
                        let mut resp = Vec::new();
                        if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, e)) = cep.handle(now, server, None, None, data[..].into(), &mut resp) {
                            cc.handle_event(e);
                        }
                    }
                }
                if cc.poll_timeout().is_some_and(|t| t <= now) {
                    cc.handle_timeout(now);
                }
                if s.poll_timeout().is_some_and(|t| t <= now) {
                    s.handle_timeout(now);
                }
                while let Some(ev) = cc.poll_endpoint_events() {
                    if let Some(e) = cep.handle_event(ch, ev) {
                        cc.handle_event(e);
                    }
                }
                while let Some(ev) = cc.poll() {
                    assert!(!matches!(ev, quinn_proto::Event::ConnectionLost { .. }), "seed {seed} {trouble:?} round {round}: the client lost it, {ev:?}");
                }
                let qid = quinn_proto::StreamId::new(quinn_proto::Side::Server, quinn_proto::Dir::Uni, round.into());
                let mut rs = cc.recv_stream(qid);
                let chunks = rs.read(true);
                if let Ok(mut chunks) = chunks {
                    loop {
                        match chunks.next(usize::MAX) {
                            Ok(Some(c)) => read += c.bytes.len(),
                            Ok(None) => {
                                done = true;
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let _ = chunks.finalize();
                }
            }
        }
    }

    /// A client that is gone during a download gets a few probes until the idle timeout. All that
    /// was not acknowledged was sent again at each, twice as much every time, and once the table
    /// of sent packets was full there was no end to it: the watchdog aborted the process (T687).
    #[test]
    fn a_client_that_vanishes_is_probed_and_no_more() {
        let mut t = Conn::new(QuicConfig { max_idle_timeout: Some(Duration::from_secs(30)), ..QuicConfig::default() });
        let id = t.s.open_stream(t.h, StreamDirection::Unidirectional).expect("stream");
        // A fast client, until now.
        if let Some(c) = t.s.conn_mut(t.h) {
            c.recovery.cc.cwnd = 1 << 30;
            c.recovery.rtt.smoothed_rtt = Duration::from_millis(1);
            c.recovery.rtt.rttvar = Duration::from_micros(100);
        }
        while t.s.write_stream(t.h, id, &[7; 16_384], false).expect("write") > 0 {}
        let mut buf = [0u8; 2048];
        let mut bursts = Vec::new();
        while t.s.conn_ref(t.h).is_some() {
            let mut n = 0;
            while t.s.poll_transmit(t.now, &mut buf).is_some() {
                n += 1;
                assert!(n < 100_000, "no end to it, after {bursts:?}");
            }
            bursts.push(n);
            t.now = t.s.poll_timeout().expect("a timer").max(t.now);
            let now = t.now;
            t.s.handle_timeout(now);
        }
        assert!(bursts[0] > 50, "a download");
        assert!(bursts.len() > 5 && bursts[1..].iter().all(|n| *n <= 2), "{bursts:?}");
    }

    /// Small packets fill the table of sent packets before the window: data waits then, and what
    /// is given up for a probe is sent again, also when it went over a path since left.
    #[test]
    fn a_full_table_of_sent_packets_holds_data_back() {
        let mut t = Conn::new(QuicConfig::default());
        let id = t.s.open_stream(t.h, StreamDirection::Unidirectional).expect("stream");
        if let Some(c) = t.s.conn_mut(t.h) {
            c.recovery.cc.cwnd = 1 << 30;
        }
        let mut buf = [0u8; 2048];
        let mut sent = 0;
        for _ in 0..10_000 {
            assert_eq!(t.s.write_stream(t.h, id, b"small", false).expect("write"), 5);
            while t.s.poll_transmit(t.now, &mut buf).is_some() {
                sent += 1;
            }
        }
        assert!((1000..3000).contains(&sent), "{sent} packets");
        let lost = |t: &Conn| t.c().recovery.lost_packets;
        assert_eq!(lost(&t), 0, "nothing was given up for new data");
        // The path is left: the oldest packet goes for the probe, and its data is not forgotten.
        let cid = t.cids()[1];
        t.send("10.0.0.2:1000", cid, &[Frame::Ping], 1200);
        assert!(lost(&t) > 0 && t.c().streams.has_pending_tx());
    }

    #[test]
    fn every_response_arrives_whatever_the_address_does() {
        for trouble in [Trouble::Still, Trouble::Copied, Trouble::Rebound, Trouble::Moved] {
            for seed in 0..8 {
                far_and_wide(seed, trouble, if seed % 2 == 0 { 1_000_000 } else { 30 });
            }
        }
    }
}
