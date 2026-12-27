// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A socket address many threads read without a lock. A file of its own, which needs nothing of
//! alcyon: the `loom` models (`alcyon-stick-table/tests/loom.rs`, T751) include it by path.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

#[cfg(loom)]
use loom::{hint::spin_loop, sync::atomic::{fence, AtomicU32, AtomicU64, Ordering}};
#[cfg(not(loom))]
use std::{hint::spin_loop, sync::atomic::{fence, AtomicU32, AtomicU64, Ordering}};

/// A socket address readable and writable from any thread without a lock: a sequence
/// lock over four atomic words. A reader that overlaps a write reads again, so it never
/// sees half of an old address and half of a new one; writes are rare (`set server
/// addr`), reads are one per connection.
#[derive(Debug)]
pub(crate) struct SeqAddr {
    pub(crate) seq: AtomicU32,
    w: [AtomicU64; 4],
}

fn encode(a: SocketAddr) -> [u64; 4] {
    match a {
        SocketAddr::V4(v) => [0, u64::from(v.ip().to_bits()), u64::from(v.port()), 0],
        SocketAddr::V6(v) => {
            let ip = v.ip().to_bits();
            [
                (ip >> 64) as u64,
                ip as u64,
                u64::from(v.port()) | 1 << 16 | u64::from(v.flowinfo()) << 32,
                u64::from(v.scope_id()),
            ]
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn decode(w: [u64; 4]) -> SocketAddr {
    let port = (w[2] & 0xffff) as u16;
    if w[2] & 1 << 16 == 0 {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from_bits(w[1] as u32), port))
    } else {
        let ip = u128::from(w[0]) << 64 | u128::from(w[1]);
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from_bits(ip), port, (w[2] >> 32) as u32, w[3] as u32))
    }
}

impl SeqAddr {
    pub(crate) fn new(a: SocketAddr) -> Self {
        Self { seq: AtomicU32::new(0), w: encode(a).map(AtomicU64::new) }
    }

    pub(crate) fn load(&self) -> SocketAddr {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 == 0 {
                let w = [0, 1, 2, 3].map(|i| self.w[i].load(Ordering::Relaxed));
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == s1 {
                    return decode(w);
                }
            }
            spin_loop();
        }
    }

    pub(crate) fn store(&self, a: SocketAddr) {
        // Writers take the sequence to odd one at a time.
        let mut s = self.seq.load(Ordering::Relaxed);
        loop {
            if s & 1 == 1 {
                spin_loop();
                s = self.seq.load(Ordering::Relaxed);
                continue;
            }
            match self.seq.compare_exchange_weak(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => break,
                Err(cur) => s = cur,
            }
        }
        fence(Ordering::Release);
        for (slot, v) in self.w.iter().zip(encode(a)) {
            slot.store(v, Ordering::Relaxed);
        }
        self.seq.store(s.wrapping_add(2), Ordering::Release);
    }
}
