// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Connections closed a moment ago (RFC 9000 10.2), `HAProxy`'s `quic_conn_closed`.
//!
//! What a client sent before it knew must not get a stateless reset, which would hide from it
//! why the connection was closed. Its `CONNECTION_CLOSE` may also be lost: it is sent again,
//! each time after one packet more than the last. A client that closed itself is told nothing.

use super::{cid_key, ConnHandle, Duration, FusedConn, FusedEndpoint, Instant, IpAddr, PendingDatagram, SocketAddr, VecDeque};
use crate::fused::path::{CidTable, LOCAL_CIDS};

/// The most an endpoint remembers; past it the oldest is forgotten, and its client gets a
/// stateless reset. Each is gone within a second.
const MAX_CLOSED: usize = 1024;
/// More than the longest close datagram: a reason of 128 bytes, the header and the tag.
const MAX_CLOSE_LEN: usize = 256;
/// `HAProxy`'s limit to three times the PTO.
const MAX_CLOSED_FOR: Duration = Duration::from_secs(1);

alcyon_alloc::declare_pool!(
    /// The `CONNECTION_CLOSE` datagrams that may be sent again.
    static QUIC_CLOSE_BUF: Pool<Vec<u8>> =
        alcyon_alloc::PoolSpec::new("quic_close_buf").max_item(MAX_CLOSE_LEN).max_count(MAX_CLOSED);
);

struct Closed {
    cids: [Option<u64>; LOCAL_CIDS],
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    until: Instant,
    /// Empty when the client closed.
    datagram: Vec<u8>,
    /// Packets that came since it was last sent, and how many are to come before it is again.
    since: u32,
    every: u32,
    /// Bytes that may go to an address not proved.
    budget: Option<usize>,
}

impl Drop for Closed {
    fn drop(&mut self) {
        if self.datagram.capacity() != 0 {
            QUIC_CLOSE_BUF.give(std::mem::take(&mut self.datagram));
        }
    }
}

/// Oldest first; `cids` holds the number of each, which is `first` for the front one.
#[derive(Default)]
pub(super) struct ClosedConns {
    list: VecDeque<Closed>,
    first: u64,
    cids: CidTable<u64>,
}

impl ClosedConns {
    fn forget_oldest(&mut self) {
        if let Some(c) = self.list.pop_front() {
            self.first += 1;
            for cid in c.cids.iter().flatten() {
                self.cids.remove(cid);
            }
        }
    }

    fn add(&mut self, now: Instant, conn: &FusedConn, factor: u64, datagram: &[u8]) {
        while self.list.len() >= MAX_CLOSED || self.list.front().is_some_and(|c| c.until <= now) {
            self.forget_oldest();
        }
        let mut kept = Vec::new();
        if !datagram.is_empty() && datagram.len() <= MAX_CLOSE_LEN {
            if let Some(b) = QUIC_CLOSE_BUF.take_raw(|| Some(Vec::with_capacity(MAX_CLOSE_LEN))) {
                kept = b;
                kept.extend_from_slice(datagram);
            }
        }
        let number = self.first + self.list.len() as u64;
        let mut cids = [None; LOCAL_CIDS];
        for (slot, cid) in cids.iter_mut().zip(conn.path.local_cids()) {
            *slot = Some(cid);
            self.cids.insert(cid, number);
        }
        let pto = conn.recovery.rtt.pto_base(conn.peer_max_ack_delay, true);
        let budget = conn.send_budget(factor);
        self.list.push_back(Closed {
            cids,
            remote: conn.remote,
            local_ip: conn.local_ip,
            until: now + (pto * 3).min(MAX_CLOSED_FOR),
            datagram: kept,
            since: 0,
            every: 1,
            budget: (budget != usize::MAX).then_some(budget),
        });
    }
}

/// What to do with a packet no live connection takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Late {
    /// Its connection is not known here at all.
    Unknown,
    /// Its connection is closed; the client has been told, or need not be.
    Quiet,
    /// Its connection is closed, and the client is told again.
    Told,
}

impl FusedEndpoint {
    /// Remembers `handle` as closed, before it is removed.
    pub(super) fn remember_closed(&mut self, now: Instant, handle: ConnHandle, datagram: &[u8]) {
        let factor = self.config.anti_amplification_factor;
        let conn = self.slots.get(handle.index()).filter(|s| s.gen == handle.generation()).and_then(|s| s.live.as_ref());
        if let Some(conn) = conn {
            self.closed.add(now, conn, factor, datagram);
        }
    }

    /// A datagram of `len` bytes came for `dcid`, which no live connection has.
    #[cold]
    pub(super) fn on_late_packet(&mut self, now: Instant, dcid: &[u8], len: usize) -> Late {
        let number = cid_key(dcid).and_then(|cid| self.closed.cids.get(&cid).copied());
        let Some(at) = number.and_then(|n| usize::try_from(n.checked_sub(self.closed.first)?).ok()) else { return Late::Unknown };
        let Some(c) = self.closed.list.get_mut(at).filter(|c| c.until > now) else { return Late::Unknown };
        if let Some(b) = c.budget.as_mut() {
            let factor = usize::try_from(self.config.anti_amplification_factor).unwrap_or(0);
            *b = b.saturating_add(len.saturating_mul(factor));
        }
        c.since += 1;
        if c.since < c.every || c.datagram.is_empty() {
            return Late::Quiet;
        }
        c.since = 0;
        c.every += 1;
        if let Some(b) = c.budget.as_mut() {
            let Some(left) = b.checked_sub(c.datagram.len()) else { return Late::Quiet };
            *b = left;
        }
        self.pending_transmits.push_back(PendingDatagram { destination: c.remote, src_ip: c.local_ip, data: c.datagram.clone() });
        Late::Told
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{make_client, pump, test_bind};
    use super::super::{FusedEndpoint, QuicTransport};
    use super::*;
    use crate::config::QuicConfig;
    use crate::connection::ConnectionId;

    const REMOTE: &str = "127.0.0.1:50001";

    /// An endpoint with one connection made, its handle and one of its IDs.
    fn connected(now: Instant) -> (FusedEndpoint, ConnHandle, u64) {
        let (server_addr, client_addr): (SocketAddr, SocketAddr) = ("127.0.0.1:4433".parse().expect("addr"), REMOTE.parse().expect("addr"));
        let mut s = FusedEndpoint::new(QuicConfig::default(), test_bind(), None).expect("server");
        let (mut cep, ch, mut cconn) = make_client(server_addr, now);
        pump(now, &mut s, &mut cep, ch, &mut cconn, client_addr, server_addr);
        let c = s.slots.iter().find_map(|s| s.live.as_ref()).expect("live");
        let (handle, cid) = (c.handle, c.path.used_cid);
        (s, handle, cid)
    }

    fn sent(s: &mut FusedEndpoint, now: Instant) -> Vec<Vec<u8>> {
        let mut buf = [0u8; 2048];
        std::iter::from_fn(|| s.poll_transmit(now, &mut buf).map(|t| t.size).map(|n| buf[..n].to_vec())).collect()
    }

    /// A 1-RTT packet of 60 bytes for `cid`.
    fn short(cid: u64) -> [u8; 60] {
        let mut p = [7u8; 60];
        p[0] = 0x40;
        p[1..9].copy_from_slice(&cid.to_be_bytes());
        p
    }

    /// As `HAProxy`'s `qc_rx_check_closing`: after 1 packet, 2 more, 3 more, until the time is up.
    #[test]
    fn a_close_is_sent_again_less_and_less_often() {
        let now = Instant::now();
        let (mut s, h, cid) = connected(now);
        s.close_connection(h, 0x105, b"");
        let first = sent(&mut s, now);
        assert_eq!((first.len(), s.connection_count()), (1, 0));
        let told: Vec<usize> = (1..=10)
            .filter(|_| {
                let _ = s.handle_datagram(now, REMOTE.parse().expect("addr"), None, &short(cid));
                let again = sent(&mut s, now);
                assert!(again.iter().all(|d| *d == first[0]), "the same datagram");
                !again.is_empty()
            })
            .collect();
        assert_eq!(told, [1, 3, 6, 10]);
        let later = now + MAX_CLOSED_FOR;
        let _ = s.handle_datagram(later, REMOTE.parse().expect("addr"), None, &short(cid));
        let reset = sent(&mut s, later);
        assert_eq!(reset.iter().map(Vec::len).collect::<Vec<_>>(), [21], "a stateless reset");
        // The next one to close takes its place.
        let (mut other, h2, cid2) = connected(later);
        other.remember_closed(now, h2, &[]);
        other.remember_closed(later, h2, &[]);
        assert_eq!((other.closed.list.len(), other.closed.first), (1, 1));
        assert_eq!(other.on_late_packet(later, &cid2.to_be_bytes(), 60), Late::Quiet);
    }

    /// The client that closed gets neither its own close back nor a reset; nor does a packet
    /// of its handshake start anything.
    #[test]
    fn a_client_that_closed_is_told_nothing() {
        let now = Instant::now();
        let (mut s, h, cid) = connected(now);
        s.remember_closed(now, h, &[]);
        s.remove_connection(h, 0, Vec::new());
        let id = cid.to_be_bytes();
        for kind in [0xc0u8, 0xe0] {
            let mut long = vec![kind, 0, 0, 0, 1, 8];
            long.extend_from_slice(&id);
            long.extend_from_slice(&[0]);
            if kind == 0xc0 {
                long.push(0);
            }
            long.extend_from_slice(&[0x44, 0xb0]);
            long.resize(long.len() + 0x4b0, 9);
            assert_eq!(s.handle_datagram(now, REMOTE.parse().expect("addr"), None, &long).expect("late"), crate::transport::DatagramOutcome::Ignored);
        }
        let _ = s.handle_datagram(now, REMOTE.parse().expect("addr"), None, &short(cid));
        assert_eq!((sent(&mut s, now).len(), s.connection_count()), (0, 0));
    }

    /// An address not proved gets no more than three times what came from it.
    #[test]
    fn an_address_not_proved_is_not_flooded() {
        let now = Instant::now();
        let (mut s, h, cid) = connected(now);
        let c = s.conn_mut(h).expect("conn");
        c.address_validated = false;
        (c.bytes_received, c.bytes_sent) = (100, 290);
        s.remember_closed(now, h, &[1; 100]);
        let id = cid.to_be_bytes();
        // 10 bytes are left, and each packet of 25 adds 75.
        let got: Vec<Late> = (0..6).map(|_| s.on_late_packet(now, &id, 25)).collect();
        assert_eq!(got, [Late::Quiet, Late::Quiet, Late::Told, Late::Quiet, Late::Quiet, Late::Told]);
    }

    /// Neither a flood of closes nor a long datagram takes more than its share.
    #[test]
    fn the_closed_are_bounded() {
        let now = Instant::now();
        let (mut s, h, cid) = connected(now);
        for i in 0..MAX_CLOSED + 5 {
            s.remember_closed(now, h, &vec![1; if i % 2 == 0 { 40 } else { MAX_CLOSE_LEN + 1 }]);
        }
        assert_eq!((s.closed.list.len(), s.closed.first), (MAX_CLOSED, 5));
        assert!(s.closed.list.iter().all(|c| c.datagram.len() == 40 || c.datagram.is_empty()));
        assert_eq!(s.on_late_packet(now, ConnectionId::new(&[1; 4]).as_bytes(), 60), Late::Unknown);
        assert_eq!(s.on_late_packet(now, &cid.to_be_bytes(), 60), Late::Told);
    }
}
