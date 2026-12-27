// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Datagrams for a QUIC connection of another worker (T687).
//!
//! The kernel picks a worker's `SO_REUSEPORT` socket by the client's address, so a client that
//! changes it is heard by another worker. That one reads in the connection ID whose the
//! connection is (`alcyon_quic::fused::path::CidKey`) and leaves the datagram in the owner's
//! lane here. Only datagrams of a connection that moved come this way: the lanes are neither
//! written nor read otherwise.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use alcyon_alloc::PoolBox;
use alcyon_quic::fused::path::CidKey;

/// Datagrams a lane holds, about what a socket's receive buffer does. More are dropped, as a
/// full receive buffer drops them: the client sends them again.
pub const LANE_MAX: usize = 256;
/// Spare buffers a thread keeps.
const SPARES: usize = 32;

alcyon_alloc::declare_pool!(
    /// `show pools` `quic_steer`: datagrams on their way to the worker of their connection.
    static STEERED: Pool<Vec<u8>> = alcyon_alloc::PoolSpec::new("quic_steer").max_count(SPARES);
);

/// Lists the pool in `show pools` from the start.
pub fn register_pools() {
    STEERED.register();
}

/// One datagram, as the socket that read it gave it.
pub struct Steered {
    pub src: SocketAddr,
    pub dst: Option<IpAddr>,
    pub data: PoolBox<Vec<u8>>,
}

type Lane = Arc<Mutex<VecDeque<Steered>>>;

/// What the workers of one bind address share.
pub struct Steering {
    key: Arc<CidKey>,
    /// Picks the worker of a new connection by its client's address ([`Self::first_worker`]).
    #[cfg(any(target_os = "openbsd", target_os = "macos", test))]
    by_src: std::hash::RandomState,
    /// The workers that joined, whom new connections are spread over.
    #[cfg(any(target_os = "openbsd", target_os = "macos", test))]
    joined: RwLock<Vec<u16>>,
    lanes: RwLock<Vec<Lane>>,
}

/// One per QUIC bind address, kept for the process's life.
static ALL: Mutex<Vec<(SocketAddr, Arc<Steering>)>> = Mutex::new(Vec::new());

impl Steering {
    /// The one of `addr`, with a lane for `worker`.
    ///
    /// # Errors
    /// No random bytes for the key.
    pub fn join(addr: SocketAddr, worker: usize, new_key: impl FnOnce() -> alcyon_quic::Result<CidKey>) -> alcyon_quic::Result<Arc<Self>> {
        let mut all = ALL.lock().unwrap_or_else(PoisonError::into_inner);
        let s = if let Some((_, s)) = all.iter().find(|(a, _)| *a == addr) {
            Arc::clone(s)
        } else {
            let s = Arc::new(Self {
                key: Arc::new(new_key()?),
                #[cfg(any(target_os = "openbsd", target_os = "macos", test))]
                by_src: std::hash::RandomState::new(),
                #[cfg(any(target_os = "openbsd", target_os = "macos", test))]
                joined: RwLock::default(),
                lanes: RwLock::default(),
            });
            all.push((addr, Arc::clone(&s)));
            s
        };
        let mut lanes = s.lanes.write().unwrap_or_else(PoisonError::into_inner);
        if lanes.len() <= worker {
            lanes.resize_with(worker + 1, Lane::default);
        }
        drop(lanes);
        #[cfg(any(target_os = "openbsd", target_os = "macos", test))]
        if let Ok(w) = u16::try_from(worker) {
            let mut joined = s.joined.write().unwrap_or_else(PoisonError::into_inner);
            if !joined.contains(&w) {
                joined.push(w);
            }
        }
        Ok(s)
    }

    #[must_use]
    pub fn key(&self) -> &Arc<CidKey> {
        &self.key
    }

    /// The worker for a datagram whose connection ID is not ours: a client's first ones, and
    /// their repeats. `OpenBSD` gives every datagram of an address to one of its sockets, so
    /// what `SO_REUSEPORT` does elsewhere is done here: the same worker for the same client
    /// address, by a hash nobody outside can steer. `None` for a short header (its ID names the
    /// worker) and for an ID of ours.
    #[cfg(any(target_os = "openbsd", target_os = "macos", test))]
    pub fn first_worker(&self, src: SocketAddr, datagram: &[u8]) -> Option<u16> {
        use std::hash::BuildHasher;
        if datagram.first()? & 0x80 == 0 {
            return None;
        }
        let len = usize::from(*datagram.get(5)?);
        let ours = alcyon_quic::fused::path::cid_key(datagram.get(6..6 + len)?).and_then(|cid| self.key.worker_of(cid));
        if ours.is_some() {
            return None;
        }
        let joined = self.joined.read().unwrap_or_else(PoisonError::into_inner);
        let nth = self.by_src.hash_one(src).checked_rem(joined.len() as u64)?;
        joined.get(usize::try_from(nth).ok()?).copied()
    }

    /// Leaves a datagram for `worker`; whether it is to be told, its lane having been empty.
    pub fn send(&self, worker: usize, src: SocketAddr, dst: Option<IpAddr>, bytes: &[u8]) -> bool {
        let lanes = self.lanes.read().unwrap_or_else(PoisonError::into_inner);
        let Some(lane) = lanes.get(worker) else { return false };
        let mut lane = lane.lock().unwrap_or_else(PoisonError::into_inner);
        if lane.len() >= LANE_MAX {
            return false;
        }
        let Some(mut data) = STEERED.take() else { return false };
        data.clear();
        data.extend_from_slice(bytes);
        lane.push_back(Steered { src, dst, data });
        lane.len() == 1
    }

    /// Exchanges what waits for `worker` with `into`, which is empty.
    pub fn take(&self, worker: usize, into: &mut VecDeque<Steered>) {
        let lanes = self.lanes.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(lane) = lanes.get(worker) {
            std::mem::swap(&mut *lane.lock().unwrap_or_else(PoisonError::into_inner), into);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alcyon_quic::fused::FusedEndpoint;

    #[test]
    fn a_lane_is_bounded_and_its_worker_told_once() {
        let addr: SocketAddr = "192.0.2.1:4433".parse().expect("address");
        let refused = Steering::join(addr, 0, || Err(alcyon_quic::error::QuicError::Tls("no random bytes".into())));
        assert!(refused.is_err());
        let s = Steering::join(addr, 1, FusedEndpoint::new_cid_key).expect("joins");
        let again = Steering::join(addr, 0, || unreachable!("one key an address")).expect("joins");
        assert!(Arc::ptr_eq(&s, &again) && Arc::ptr_eq(s.key(), again.key()));
        assert!(!s.send(2, addr, None, b"x"), "nobody's");
        let told = (0..LANE_MAX * 2).filter(|_| s.send(1, addr, None, b"datagram")).count();
        assert_eq!(told, 1);
        let mut got = VecDeque::new();
        s.take(0, &mut got);
        s.take(9, &mut got);
        assert!(got.is_empty());
        s.take(1, &mut got);
        assert_eq!(got.len(), LANE_MAX, "a flood fills the lane and no more");
        assert!(got.iter().all(|d| d.data.as_slice() == b"datagram"));
        assert!(s.send(1, addr, None, b"x"), "told again once it was emptied");
    }
    #[test]
    fn a_new_client_has_one_worker_and_clients_are_spread() {
        let addr: SocketAddr = "192.0.2.2:4433".parse().expect("address");
        // Worker 1 does not listen there (`bind ... thread`).
        let mut s = Steering::join(addr, 0, FusedEndpoint::new_cid_key).expect("joins");
        for worker in [2, 3, 3, 4] {
            s = Steering::join(addr, worker, FusedEndpoint::new_cid_key).expect("joins");
        }
        let client = |port: u16| SocketAddr::from(([198, 51, 100, 7], port));
        // A long header: flags, version, then an ID of the client's making.
        let initial = |cid: &[u8]| [&[0xc0, 0, 0, 0, 1, u8::try_from(cid.len()).expect("short")][..], cid, &[0; 20]].concat();
        let first = initial(&[7; 18]);
        let mut per_worker = [0; 5];
        for port in 1000..1400 {
            let w = s.first_worker(client(port), &first).expect("a worker");
            assert_eq!(s.first_worker(client(port), &first), Some(w), "a repeat goes to the same one");
            per_worker[usize::from(w)] += 1;
        }
        assert_eq!(per_worker[1], 0);
        assert!([0, 2, 3, 4].iter().all(|w| per_worker[*w] > 50), "{per_worker:?}");
        // The rest of a handshake names its worker by our ID, wherever it comes from.
        let ours = s.key().seal(2, 5).to_be_bytes();
        assert_eq!(s.first_worker(client(1), &initial(&ours)), None);
        assert_eq!(s.first_worker(client(1), &[0x40; 30]), None, "a short header");
        for cut in 0..first.len() - 20 {
            assert_eq!(s.first_worker(client(1), &first[..cut]), None, "cut at {cut}");
        }
    }
}
