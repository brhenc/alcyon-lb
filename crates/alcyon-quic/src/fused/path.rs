// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a connection keeps of its paths and connection IDs (T687, RFC 9000 sections 5.1, 8.2
//! and 9): the IDs we issued and those the peer gave us, the path being validated and the one
//! to go back to. All of it in fixed arrays, so a client cannot make it grow. The moves
//! themselves are in `migrate.rs`.

use std::hash::{BuildHasherDefault, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use alcyon_tls::provider;
use rustls24::quic as rq;

use crate::connection::ConnectionId;
use crate::error::{QuicError, Result};
use crate::fused::frame::{encode_frame, Frame, FrameIter};
use crate::fused::protect::initial_keys_v1;
use crate::fused::recovery::{CongestionController, RttEstimator};

/// Length of the connection IDs we issue.
pub const SCID_LEN: usize = 8;
/// IDs of ours a client may hold at once, the handshake's included.
pub const LOCAL_CIDS: usize = 4;
/// IDs of the peer's we hold at once: the `active_connection_id_limit` we announce.
pub const PEER_CIDS: usize = 4;
/// `RETIRE_CONNECTION_ID`s not known to have arrived: RFC 9000 5.1.2 wants room for twice the
/// limit at least, and lets us close beyond.
const MAX_RETIRING: usize = 2 * PEER_CIDS;
/// The latest `PATH_CHALLENGE`s of a path any of which a response may answer.
const CHALLENGES: usize = 3;

const ERR_FRAME_ENCODING: u64 = 0x07;
const ERR_CONNECTION_ID_LIMIT: u64 = 0x09;
const ERR_PROTOCOL_VIOLATION: u64 = 0x0a;

/// A transport error to close the connection with.
pub type PathError = (u64, &'static str);

/// Encrypts the connection IDs of one bind address: every worker of it has the same key, no
/// other process has.
///
/// An ID is one 64-bit block: the worker (12 bits), 20 zero bits and a counter (32 bits), under a
/// Feistel network over 32-bit halves. Its round function is AES of the round number and the
/// half, which a QUIC header protection key computes for us (RFC 9001 5.4.3): the TLS provider
/// offers no block cipher by itself. Encrypted whole, two IDs of a connection have nothing in
/// common to an observer (RFC 9000 9.5), and one nobody issued passes for another worker's
/// once in 2^20.
pub struct CidKey {
    prf: rq::Keys,
}

impl CidKey {
    /// More workers than Alcyon starts threads.
    pub const MAX_WORKERS: usize = 1 << 12;
    const ROUNDS: u8 = 8;

    /// A fresh random key.
    ///
    /// # Errors
    /// The provider has no random bytes.
    pub fn new(suite: &rq::Suite) -> Result<Self> {
        let mut secret = [0u8; 20];
        fill_random(&mut secret)?;
        Ok(Self { prf: initial_keys_v1(suite, &secret, rq::Side::Server) })
    }

    fn round(&self, round: u8, half: u32) -> u32 {
        let mut sample = [0u8; 16];
        sample[0] = round;
        sample[1..5].copy_from_slice(&half.to_be_bytes());
        // The low bits of the first byte say "a packet number of four bytes": all are masked.
        let (mut first, mut out) = (3u8, [0u8; 4]);
        let done = self.prf.local.header.encrypt_in_place(&sample, &mut first, &mut out);
        debug_assert!(done.is_ok(), "a 16-byte sample and 4 bytes are what the suite takes");
        u32::from_be_bytes(out)
    }

    /// The ID of number `n` of `worker`.
    #[must_use]
    pub fn seal(&self, worker: u16, n: u32) -> u64 {
        let (mut l, mut r) = (u32::from(worker) << 20, n);
        for i in 0..Self::ROUNDS {
            (l, r) = (r, l ^ self.round(i, r));
        }
        (u64::from(l) << 32) | u64::from(r)
    }

    /// The worker that issued `cid`, unless nobody did.
    #[must_use]
    pub fn worker_of(&self, cid: u64) -> Option<u16> {
        let (mut l, mut r) = ((cid >> 32) as u32, cid as u32);
        for i in (0..Self::ROUNDS).rev() {
            (l, r) = (r ^ self.round(i, l), l);
        }
        (l & 0xf_ffff == 0).then_some((l >> 20) as u16)
    }
}

/// Random bytes of the TLS provider.
pub fn fill_random(out: &mut [u8]) -> Result<()> {
    provider::fill_random(provider::active(), out).map_err(|e| QuicError::Tls(format!("QUIC random bytes: {e:?}")))
}

/// The hash of an ID in the table of those issued: itself. [`CidKey`] made it, so nobody
/// chooses which bucket a stored ID is in.
#[derive(Default)]
pub struct CidHasher(u64);

impl Hasher for CidHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        // Only `u64` keys are looked up; anything else is folded into one.
        self.0 = bytes.iter().fold(self.0, |h, b| h.rotate_left(8) ^ u64::from(*b));
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

pub type CidTable<V> = std::collections::HashMap<u64, V, BuildHasherDefault<CidHasher>>;

/// `dcid` as a key of the table, if it has the length of ours.
#[inline]
#[must_use]
pub fn cid_key(dcid: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(<[u8; SCID_LEN]>::try_from(dcid).ok()?))
}

/// An ID of ours a client may use.
#[derive(Clone, Copy)]
struct LocalCid {
    seq: u64,
    cid: u64,
    token: [u8; 16],
    /// The packet its `NEW_CONNECTION_ID` went in; `None` while it waits to be sent.
    sent_in: Option<u64>,
}

/// An ID of the peer's to send to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PeerCid {
    pub seq: u64,
    pub cid: ConnectionId,
}

/// Where the connection was before the move being validated, with all it had there.
pub struct Fallback {
    pub remote: SocketAddr,
    pub local_ip: Option<IpAddr>,
    pub peer_cid: PeerCid,
    pub max_udp_payload: usize,
    pub used_cid: u64,
    /// Set once the IP address changed.
    pub recovery: Option<(RttEstimator, CongestionController)>,
}

/// The `PATH_CHALLENGE`s out on the current path.
#[derive(Default)]
pub struct Validation {
    /// The data of each, and whether its datagram had 1200 bytes: a smaller one proves the
    /// address and not the path's MTU (8.2.1).
    sent: [([u8; 8], bool); CHALLENGES],
    tries: u32,
    /// When the next is sent, or the path given up if that is `deadline`.
    pub timer: Option<Instant>,
    pub deadline: Option<Instant>,
}

/// The address a packet came from when it is not the current path's.
#[derive(Clone, Copy)]
pub struct Elsewhere {
    pub remote: SocketAddr,
    pub local_ip: Option<IpAddr>,
    /// Size of the datagram: three times that may go back.
    pub received: usize,
    /// The ID of ours it was sent to.
    pub cid: u64,
}

pub struct PathState {
    /// `NEW_CONNECTION_ID` or `RETIRE_CONNECTION_ID` frames wait to be sent.
    pub queued: bool,
    /// The ID of ours the client last used on the current path.
    pub used_cid: u64,
    /// Set while a packet from another address is processed and does not move the path.
    pub elsewhere: Option<Elsewhere>,
    /// Set while the current path is not validated: the last one that is.
    pub fallback: Option<Fallback>,
    /// Sequence number of the peer's ID in use.
    pub peer_seq: u64,
    pub validation: Validation,
    /// The peer's ID used to answer probes from this address, for the move that follows.
    pub probed: Option<(SocketAddr, PeerCid)>,
    local: [Option<LocalCid>; LOCAL_CIDS],
    /// How many of ours the client may hold: its limit, [`LOCAL_CIDS`] at most.
    local_limit: usize,
    next_local_seq: u64,
    spare: [Option<PeerCid>; PEER_CIDS],
    /// Highest `Retire Prior To` seen.
    retire_prior_to: u64,
    /// The peer's IDs to give back, each with the packet that said so.
    retiring: [Option<(u64, Option<u64>)>; MAX_RETIRING],
}

impl PathState {
    /// A connection whose handshake uses `cid`.
    #[must_use]
    pub fn new(cid: u64) -> Self {
        let mut local = [None; LOCAL_CIDS];
        // Announced in the handshake: as good as sent.
        local[0] = Some(LocalCid { seq: 0, cid, token: [0; 16], sent_in: Some(u64::MAX) });
        Self {
            queued: false,
            used_cid: cid,
            elsewhere: None,
            fallback: None,
            peer_seq: 0,
            validation: Validation::default(),
            probed: None,
            local,
            local_limit: 1,
            next_local_seq: 1,
            spare: [None; PEER_CIDS],
            retire_prior_to: 0,
            retiring: [None; MAX_RETIRING],
        }
    }

    /// The IDs a client may use.
    pub fn local_cids(&self) -> impl Iterator<Item = u64> + '_ {
        self.local.iter().flatten().map(|l| l.cid)
    }

    /// Lets the client hold `limit` of our IDs, if we allow as many.
    pub fn allow_local(&mut self, limit: u64) {
        self.local_limit = usize::try_from(limit).unwrap_or(LOCAL_CIDS).min(LOCAL_CIDS);
    }

    /// The client may be given another ID.
    #[must_use]
    pub fn wants_cid(&self) -> bool {
        self.local_cids().count() < self.local_limit
    }

    /// Queues `cid` for the client, in a slot that is free.
    pub fn issue(&mut self, cid: u64, token: [u8; 16]) {
        if let Some(slot) = self.local.iter_mut().find(|s| s.is_none()) {
            *slot = Some(LocalCid { seq: self.next_local_seq, cid, token, sent_in: None });
            self.next_local_seq += 1;
            self.queued = true;
        }
    }

    /// `RETIRE_CONNECTION_ID` of `seq` in a packet sent to `carried_by`: the ID that is no
    /// longer the client's, or `None` if it had gone before.
    ///
    /// # Errors
    /// One never issued, or the packet's own (19.16).
    pub fn on_retire(&mut self, seq: u64, carried_by: u64) -> std::result::Result<Option<u64>, PathError> {
        if seq >= self.next_local_seq {
            return Err((ERR_PROTOCOL_VIOLATION, "retired a connection ID never issued"));
        }
        let Some(slot) = self.local.iter_mut().find(|s| s.is_some_and(|l| l.seq == seq)) else { return Ok(None) };
        if slot.is_some_and(|l| l.cid == carried_by) {
            return Err((ERR_PROTOCOL_VIOLATION, "retired the connection ID in use"));
        }
        Ok(slot.take().map(|l| l.cid))
    }

    /// `NEW_CONNECTION_ID` from the peer, whose ID in use is `current`; that one is replaced if
    /// the frame retires it.
    ///
    /// # Errors
    /// RFC 9000 5.1.1, 5.1.2 and 19.15.
    pub fn on_new_cid(&mut self, seq: u64, retire_prior_to: u64, cid: ConnectionId, current: &mut PeerCid) -> std::result::Result<(), PathError> {
        if current.cid.is_empty() {
            return Err((ERR_PROTOCOL_VIOLATION, "a new connection ID from a peer that uses none"));
        }
        if retire_prior_to > seq {
            return Err((ERR_FRAME_ENCODING, "retires connection IDs it has not issued"));
        }
        let held = |p: &Self| -> [Option<PeerCid>; PEER_CIDS + 3] {
            let mut all = [None; PEER_CIDS + 3];
            all[..PEER_CIDS].copy_from_slice(&p.spare);
            all[PEER_CIDS] = Some(*current);
            all[PEER_CIDS + 1] = p.fallback.as_ref().map(|f| f.peer_cid).filter(|c| c != current);
            all[PEER_CIDS + 2] = p.probed.map(|(_, c)| c);
            all
        };
        if let Some(known) = held(self).iter().flatten().find(|c| c.seq == seq || c.cid == cid) {
            // The same frame again.
            return if known.seq == seq && known.cid == cid { Ok(()) } else { Err((ERR_PROTOCOL_VIOLATION, "connection ID issued twice")) };
        }
        self.retire_prior_to = self.retire_prior_to.max(retire_prior_to);
        let floor = self.retire_prior_to;
        if seq < floor {
            // Retired before it came, or a frame that was late: it is given back.
            return self.give_back(seq);
        }
        for i in 0..PEER_CIDS {
            if let Some(old) = self.spare[i].filter(|c| c.seq < floor) {
                self.spare[i] = None;
                self.give_back(old.seq)?;
            }
        }
        if let Some((_, old)) = self.probed.filter(|(_, c)| c.seq < floor) {
            self.probed = None;
            self.give_back(old.seq)?;
        }
        let mut new = Some(PeerCid { seq, cid });
        if current.seq < floor {
            let old = current.seq;
            // The frame's own ID is at or past the floor, so there is always one to go to.
            if let Some(next) = self.take_spare().or_else(|| new.take()) {
                *current = next;
            }
            // Shared with the path to go back to when the client did not change its ID.
            if let Some(f) = self.fallback.as_mut().filter(|f| f.peer_cid.seq == old) {
                f.peer_cid = *current;
            }
            self.give_back(old)?;
        }
        if let Some(old) = self.fallback.as_ref().map(|f| f.peer_cid).filter(|c| c.seq < floor) {
            if let Some(f) = self.fallback.as_mut() {
                f.peer_cid = *current;
            }
            self.give_back(old.seq)?;
        }
        let Some(new) = new else { return Ok(()) };
        if held_count(self, current) >= PEER_CIDS {
            return Err((ERR_CONNECTION_ID_LIMIT, "more connection IDs than allowed"));
        }
        if let Some(slot) = self.spare.iter_mut().find(|s| s.is_none()) {
            *slot = Some(new);
        }
        Ok(())
    }

    /// The oldest spare ID of the peer's.
    pub fn take_spare(&mut self) -> Option<PeerCid> {
        self.spare.iter_mut().filter(|s| s.is_some()).min_by_key(|s| s.map(|c| c.seq))?.take()
    }

    /// Queues `RETIRE_CONNECTION_ID` for the peer's ID `seq`.
    ///
    /// # Errors
    /// Too many are on their way already.
    pub fn give_back(&mut self, seq: u64) -> std::result::Result<(), PathError> {
        if self.retiring.iter().flatten().any(|r| r.0 == seq) {
            return Ok(());
        }
        let Some(slot) = self.retiring.iter_mut().find(|s| s.is_none()) else {
            return Err((ERR_CONNECTION_ID_LIMIT, "too many connection IDs retired at once"));
        };
        *slot = Some((seq, None));
        self.queued = true;
        Ok(())
    }

    /// Writes the queued frames that fit into packet `pn`; how many bytes.
    pub fn encode(&mut self, pn: u64, out: &mut [u8]) -> usize {
        let mut at = 0;
        self.queued = false;
        for l in self.local.iter_mut().flatten().filter(|l| l.sent_in.is_none()) {
            let cid = l.cid.to_be_bytes();
            let f = Frame::NewConnectionId { sequence: l.seq, retire_prior_to: 0, cid: &cid, reset_token: l.token };
            match encode_frame(&f, &mut out[at..]) {
                Ok(n) => {
                    at += n;
                    l.sent_in = Some(pn);
                }
                Err(_) => self.queued = true,
            }
        }
        for r in self.retiring.iter_mut().flatten().filter(|r| r.1.is_none()) {
            match encode_frame(&Frame::RetireConnectionId(r.0), &mut out[at..]) {
                Ok(n) => {
                    at += n;
                    r.1 = Some(pn);
                }
                Err(_) => self.queued = true,
            }
        }
        at
    }

    /// Packet `pn`, which carried some of these frames, was lost: they are sent again.
    pub fn on_lost(&mut self, pn: u64) {
        for l in self.local.iter_mut().flatten().filter(|l| l.sent_in == Some(pn)) {
            l.sent_in = None;
            self.queued = true;
        }
        for r in self.retiring.iter_mut().flatten().filter(|r| r.1 == Some(pn)) {
            r.1 = None;
            self.queued = true;
        }
    }

    /// Packet `pn`, which carried some of these frames, arrived.
    pub fn on_acked(&mut self, pn: u64) {
        for r in &mut self.retiring {
            if r.is_some_and(|r| r.1 == Some(pn)) {
                *r = None;
            }
        }
    }
}

/// The IDs of the peer's we hold: spare, in use, kept to go back to, used for a probe.
fn held_count(p: &PathState, current: &PeerCid) -> usize {
    p.spare.iter().flatten().count() + 1 + usize::from(p.fallback.as_ref().is_some_and(|f| f.peer_cid != *current)) + usize::from(p.probed.is_some())
}

impl Validation {
    /// One that gives up at `deadline`.
    #[must_use]
    pub fn until(deadline: Instant) -> Self {
        Self { deadline: Some(deadline), ..Self::default() }
    }

    /// Notes a challenge sent now in a datagram of 1200 bytes or not. The next is due after
    /// `pto`, doubled with each: a lost one must not cost a client on a fast path the whole
    /// `deadline`.
    pub fn sent(&mut self, data: [u8; 8], full: bool, now: Instant, pto: Duration) {
        self.sent[self.tries as usize % CHALLENGES] = (data, full);
        let next = now + pto * (1 << self.tries.min(6));
        self.timer = Some(self.deadline.map_or(next, |d| d.min(next)));
        self.tries += 1;
    }

    /// Whether `data` answers one of the challenges, and whether that one was full-sized.
    #[must_use]
    pub fn answered_by(&self, data: &[u8; 8]) -> Option<bool> {
        self.sent[..CHALLENGES.min(self.tries as usize)].iter().find(|(d, _)| d == data).map(|(_, full)| *full)
    }
}

/// Whether `payload` holds only probing frames (9.1). One that does not parse closes the
/// connection, wherever it came from: it must not move it first.
#[must_use]
pub fn is_probing(payload: &[u8]) -> bool {
    FrameIter::new(payload).all(|f| {
        matches!(f, Err(_) | Ok(Frame::Padding { .. } | Frame::PathChallenge(_) | Frame::PathResponse(_) | Frame::NewConnectionId { .. }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(b: u8) -> ConnectionId {
        ConnectionId::new(&[b; 8])
    }

    fn peer(seq: u64) -> PeerCid {
        PeerCid { seq, cid: cid(seq as u8) }
    }

    fn key() -> CidKey {
        CidKey::new(&rq::Suite::try_from(provider::quic_initial_suite(provider::active())).expect("suite")).expect("key")
    }

    #[test]
    fn an_id_is_its_own_hash() {
        let hash = |f: &dyn Fn(&mut CidHasher)| {
            let mut h = CidHasher::default();
            f(&mut h);
            h.finish()
        };
        assert_eq!(hash(&|h| h.write_u64(0x0102)), 0x0102);
        assert_eq!(hash(&|h| h.write(&[1, 2])), 0x0102);
    }

    /// An ID given back twice is retired once, and a frame that does not fit goes later.
    #[test]
    fn an_id_is_given_back_once() {
        let mut p = PathState::new(1);
        assert!(p.give_back(3).is_ok() && p.give_back(3).is_ok());
        let mut out = [0u8; 64];
        assert_eq!(p.encode(7, &mut out[..1]), 0);
        assert!(p.queued, "it did not fit");
        assert_eq!(p.encode(8, &mut out), 2);
        assert_eq!(&out[..2], [0x19, 3]);
        assert!(!p.queued);
        assert_eq!(p.encode(9, &mut out), 0);
    }

    #[test]
    fn an_id_names_its_worker_to_the_key_and_to_nobody_else() {
        let (k, other) = (key(), key());
        let mut foreign = 0;
        for n in 0..2000u32 {
            let w = (n % 64) as u16;
            let id = k.seal(w, n);
            assert_eq!(k.worker_of(id), Some(w));
            foreign += usize::from(other.worker_of(id).is_some());
        }
        assert!(foreign <= 1, "another key (another process) reads {foreign} of 2000 IDs");
        let made_up = (0..20_000u64).filter(|n| k.worker_of(n.wrapping_mul(0x9e37_79b9_7f4a_7c15)).is_some()).count();
        assert!(made_up <= 2, "{made_up} of 20000 made-up IDs name a worker");
        // Neighbours differ in about half their bits, a worker's as two workers' do.
        let differ = |a: u64, b: u64| (a ^ b).count_ones();
        let mean = |f: &dyn Fn(u32) -> u32| (0..500).map(f).sum::<u32>() / 500;
        for m in [mean(&|n| differ(k.seal(3, n), k.seal(3, n + 1))), mean(&|n| differ(k.seal(3, n), k.seal(4, n)))] {
            assert!((29..=35).contains(&m), "{m} bits of 64");
        }
    }

    #[test]
    fn our_ids_are_sent_until_acknowledged_and_retired_by_the_client() {
        let mut p = PathState::new(100);
        assert!(!p.wants_cid(), "until the client said how many it takes");
        p.allow_local(99);
        for c in 101..110 {
            assert_eq!(p.wants_cid(), c < 104);
            p.issue(c, [1; 16]);
        }
        assert_eq!(p.local_cids().collect::<Vec<_>>(), [100, 101, 102, 103], "never more than LOCAL_CIDS");
        let mut out = [0u8; 200];
        // Room for one frame only: the rest stays queued.
        let one = p.encode(5, &mut out[..40]);
        assert!(one > 0 && p.queued);
        assert!(p.encode(6, &mut out) > one && !p.queued);
        p.on_lost(5);
        assert!(p.queued);
        assert_eq!(p.encode(7, &mut out), one);
        assert!(!p.queued);
        assert_eq!(p.on_retire(0, 101), Ok(Some(100)));
        assert_eq!(p.on_retire(0, 101), Ok(None), "again: a frame sent twice");
        assert_eq!(p.on_retire(1, 101).map_err(|e| e.0), Err(ERR_PROTOCOL_VIOLATION), "the one the packet came to");
        assert_eq!(p.on_retire(4, 101).map_err(|e| e.0), Err(ERR_PROTOCOL_VIOLATION), "never issued");
    }

    #[test]
    fn the_peers_ids_are_bounded() {
        let mut p = PathState::new(1);
        let mut cur = peer(0);
        for s in 1..4 {
            assert_eq!(p.on_new_cid(s, 0, cid(s as u8), &mut cur), Ok(()));
        }
        assert_eq!(p.on_new_cid(3, 0, cid(3), &mut cur), Ok(()), "a retransmission");
        assert_eq!(p.on_new_cid(3, 0, cid(9), &mut cur).map_err(|e| e.0), Err(ERR_PROTOCOL_VIOLATION));
        assert_eq!(p.on_new_cid(9, 0, cid(3), &mut cur).map_err(|e| e.0), Err(ERR_PROTOCOL_VIOLATION));
        assert_eq!(p.on_new_cid(4, 5, cid(4), &mut cur).map_err(|e| e.0), Err(ERR_FRAME_ENCODING));
        assert_eq!(p.on_new_cid(4, 0, cid(4), &mut cur).map_err(|e| e.0), Err(ERR_CONNECTION_ID_LIMIT));
        let mut none = PeerCid { seq: 0, cid: ConnectionId::new(&[]) };
        assert_eq!(PathState::new(1).on_new_cid(1, 0, cid(1), &mut none).map_err(|e| e.0), Err(ERR_PROTOCOL_VIOLATION));
    }

    #[test]
    fn retire_prior_to_moves_every_use_of_an_old_id() {
        let mut p = PathState::new(1);
        let mut cur = peer(0);
        assert_eq!(p.on_new_cid(1, 0, cid(1), &mut cur), Ok(()));
        assert_eq!(p.on_new_cid(2, 0, cid(2), &mut cur), Ok(()));
        p.probed = p.take_spare().map(|c| (SocketAddr::from(([127, 0, 0, 1], 1)), c));
        let kept = Fallback { remote: SocketAddr::from(([127, 0, 0, 1], 2)), local_ip: None, peer_cid: cur, max_udp_payload: 1200, used_cid: 1, recovery: None };
        p.fallback = Some(kept);
        assert_eq!(p.on_new_cid(5, 5, cid(5), &mut cur), Ok(()));
        assert_eq!(cur, peer(5));
        assert_eq!(p.fallback.as_ref().map(|f| f.peer_cid), Some(peer(5)), "shared by both paths");
        assert!(p.probed.is_none() && p.take_spare().is_none());
        let mut out = [0u8; 100];
        assert_eq!(p.encode(9, &mut out), 6, "RETIRE_CONNECTION_ID of 0, 1 and 2");
        // One that comes after it was retired goes straight back.
        assert_eq!(p.on_new_cid(3, 0, cid(3), &mut cur), Ok(()));
        assert!(p.queued);
        assert_eq!(p.encode(10, &mut out), 2);
        p.on_lost(9);
        assert_eq!(p.encode(11, &mut out), 6);
        p.on_acked(11);
        p.on_acked(10);
        // The path to go back to had an ID of its own.
        let before = peer(5);
        p.fallback = Some(Fallback { remote: SocketAddr::from(([127, 0, 0, 1], 2)), local_ip: None, peer_cid: before, max_udp_payload: 1200, used_cid: 1, recovery: None });
        cur = peer(6);
        assert_eq!(p.on_new_cid(7, 6, cid(7), &mut cur), Ok(()));
        assert_eq!((cur, p.fallback.as_ref().map(|f| f.peer_cid)), (peer(6), Some(peer(6))));
        // Retired faster than the peer acknowledges.
        let r = (8..40).try_for_each(|s| p.on_new_cid(s, s, cid(s as u8), &mut cur));
        assert_eq!(r.map_err(|e| e.0), Err(ERR_CONNECTION_ID_LIMIT));
    }

    #[test]
    fn a_response_answers_only_what_was_sent() {
        let (mut v, now) = (Validation::default(), Instant::now());
        assert_eq!(v.answered_by(&[0; 8]), None, "nothing was sent, zeroes answer nothing");
        v.deadline = Some(now + Duration::from_secs(3));
        for (i, next) in [(1, 1), (2, 2), (3, 3)] {
            v.sent([i; 8], i > 1, now, Duration::from_secs(1));
            assert_eq!(v.timer, Some(now + Duration::from_secs(next)));
        }
        assert_eq!((v.answered_by(&[1; 8]), v.answered_by(&[3; 8]), v.answered_by(&[9; 8])), (Some(false), Some(true), None));
        v.sent([9; 8], true, now, Duration::from_secs(1));
        assert_eq!((v.answered_by(&[9; 8]), v.answered_by(&[1; 8])), (Some(true), None), "the oldest is forgotten");
    }

    #[test]
    fn probing_frames() {
        assert!(is_probing(&[0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0]));
        assert!(is_probing(&[0x1b, 1, 2, 3, 4, 5, 6, 7, 8]));
        assert!(!is_probing(&[0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 1]), "a PING moves the path");
        assert!(is_probing(&[0x1a, 1]), "a malformed packet does not");
    }
}
