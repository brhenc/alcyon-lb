// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The idle server connections that belong to one client (T764): `HAProxy`'s
//! `session_add_conn`, `session_get_conn` and `session_check_idle_conn` (`src/session.c`).
//!
//! Under `http-reuse never`, or once the server logged its client in, a server connection
//! carries no other client's request. The session holds the last one it used itself; those to
//! the other servers it went to wait here, in one arena per worker, listed by the task of the
//! client connection they belong to. Only that worker's thread looks here.

use alcyon_sched::TaskRef;

use crate::engine::{IdleConn, IdleKey};

/// The end of a list.
const NONE: u32 = u32::MAX;

/// One idle connection, and the client connection it belongs to.
#[derive(Debug)]
pub struct OwnConn {
    owner: TaskRef,
    /// The next of the same owner's.
    next: u32,
    pub key: IdleKey,
    pub conn: IdleConn,
    /// It carried two requests or more.
    pub safe: bool,
}

/// The `Arena` of a worker's [`OwnConn`]s.
#[derive(Debug, Default)]
pub struct OwnConns {
    entries: Vec<Option<OwnConn>>,
    free: Vec<u32>,
    /// By task index, the first connection of that task's list. As long as the highest task
    /// that had one.
    heads: Vec<u32>,
    live: usize,
    peak: usize,
    published: alcyon_alloc::arena::Published,
}

/// Slots of every worker's [`OwnConns`], for `show pools` (pool `ownconn`).
pub static OWN_CONN_POOL: alcyon_alloc::ArenaStats =
    alcyon_alloc::ArenaStats::new("ownconn", std::mem::size_of::<OwnConn>(), std::mem::align_of::<OwnConn>(), file!(), line!());

/// `show pools` provider for the `ownconn` pool.
#[allow(clippy::unnecessary_wraps)]
pub fn own_conn_pool_stats() -> Option<alcyon_alloc::PoolHead> {
    Some(OWN_CONN_POOL.head())
}

impl OwnConns {
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.live == 0
    }

    fn head(&self, owner: TaskRef) -> u32 {
        self.heads.get(owner.0 as usize).copied().unwrap_or(NONE)
    }

    fn at(&self, slot: u32) -> Option<&OwnConn> {
        self.entries.get(slot as usize)?.as_ref()
    }

    /// The slots of `owner`'s list.
    fn slots_of(&self, owner: TaskRef) -> impl Iterator<Item = u32> + '_ {
        let mut slot = self.head(owner);
        std::iter::from_fn(move || {
            let e = self.at(slot)?;
            Some(std::mem::replace(&mut slot, e.next))
        })
    }

    /// How many `owner` has here (`sess->idle_conns`, without the one the session holds).
    #[must_use]
    pub fn count(&self, owner: TaskRef) -> usize {
        self.slots_of(owner).count()
    }

    /// `owner`'s connection waits here from now on: its slot, or the connection back when there
    /// is no memory for one.
    pub fn add(&mut self, owner: TaskRef, key: IdleKey, conn: IdleConn, safe: bool) -> Result<u32, IdleConn> {
        let at = owner.0 as usize;
        if owner.is_none() || (self.heads.len() <= at && self.heads.try_reserve(at + 1 - self.heads.len()).is_err()) {
            return Err(conn);
        }
        if self.free.is_empty() && !alcyon_alloc::arena::grow_for_one(&mut self.entries, &mut self.free) {
            OWN_CONN_POOL.failed();
            return Err(conn);
        }
        if self.heads.len() <= at {
            self.heads.resize(at + 1, NONE);
        }
        let entry = Some(OwnConn { owner, next: self.heads[at], key, conn, safe });
        let slot = if let Some(slot) = self.free.pop() {
            self.entries[slot as usize] = entry;
            slot
        } else {
            self.entries.push(entry);
            u32::try_from(self.entries.len() - 1).unwrap_or(NONE)
        };
        self.heads[at] = slot;
        self.live += 1;
        self.peak = self.peak.max(self.entries.len());
        Ok(slot)
    }

    /// The connection in `slot`, to read from it.
    pub fn get_mut(&mut self, slot: u32) -> Option<&mut OwnConn> {
        self.entries.get_mut(slot as usize)?.as_mut()
    }

    /// Takes the connection in `slot` out.
    pub fn remove(&mut self, slot: u32) -> Option<OwnConn> {
        let gone = self.entries.get_mut(slot as usize)?.take()?;
        let before = self.slots_of_until(gone.owner, slot);
        match before.and_then(|b| self.get_mut(b)) {
            Some(b) => b.next = gone.next,
            None => self.heads[gone.owner.0 as usize] = gone.next,
        }
        self.free.push(slot);
        self.live -= 1;
        Some(gone)
    }

    /// The slot before `slot` in `owner`'s list, `None` when it is the first.
    fn slots_of_until(&self, owner: TaskRef, slot: u32) -> Option<u32> {
        self.slots_of(owner).find(|&s| self.at(s).is_some_and(|e| e.next == slot))
    }

    /// `session_get_conn`: `owner`'s connection under `key`.
    pub fn take(&mut self, owner: TaskRef, key: &IdleKey) -> Option<OwnConn> {
        let slot = self.slots_of(owner).find(|&s| self.at(s).is_some_and(|e| e.key == *key))?;
        self.remove(slot)
    }

    /// Takes one of `owner`'s out: to close them all as it ends.
    pub fn pop(&mut self, owner: TaskRef) -> Option<OwnConn> {
        self.remove(self.head(owner))
    }

    /// Takes one to server `srv` (backend, server) out, from slot `*from` on, which moves there.
    pub fn pop_server(&mut self, srv: (usize, usize), from: &mut u32) -> Option<OwnConn> {
        while (*from as usize) < self.entries.len() {
            if self.at(*from).is_some_and(|e| e.key.srv == srv) {
                return self.remove(*from);
            }
            *from += 1;
        }
        None
    }

    /// Publishes the slot counts to `show pools` (once per loop pass, only when moved).
    pub fn publish(&mut self) {
        let mut last = self.published;
        OWN_CONN_POOL.publish_arena::<OwnConn>(&mut last, self);
        self.published = last;
    }
}

impl alcyon_alloc::Arena<OwnConn> for OwnConns {
    fn slots(&self) -> usize {
        self.entries.len()
    }

    fn live(&self) -> usize {
        self.live
    }

    fn compact(&mut self) -> usize {
        if self.live == 0 {
            self.heads = Vec::new();
        }
        alcyon_alloc::arena::compact_slots(&mut self.entries, &mut self.free, self.live, 0, &mut self.peak, &OWN_CONN_POOL)
    }
}

impl Drop for OwnConns {
    fn drop(&mut self) {
        OWN_CONN_POOL.retire(&mut self.published);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alcyon_alloc::Arena;

    fn key(server: usize) -> IdleKey {
        IdleKey { srv: (0, server), addr: "127.0.0.1:1".parse().expect("address"), name: None, pool_key: 0, proxy_hdr: Vec::new() }
    }

    fn conn() -> IdleConn {
        let (a, _) = std::os::unix::net::UnixStream::pair().expect("pair");
        IdleConn { fd: a.into(), xprt: crate::xprt::ServerXprt::Plain, src: None, req_count: 0 }
    }

    #[test]
    fn each_owner_has_its_own_list() {
        let mut o = OwnConns::default();
        let (a, b) = (TaskRef(3), TaskRef(1));
        assert!(o.is_empty() && o.pop(a).is_none() && o.add(TaskRef::NONE, key(0), conn(), false).is_err());
        let slots: Vec<u32> = (0..3).map(|i| o.add(a, key(i), conn(), i == 1).expect("a slot")).collect();
        o.add(b, key(1), conn(), false).expect("a slot");
        assert_eq!((o.count(a), o.count(b), o.count(TaskRef(9)), o.live()), (3, 1, 0, 4));
        // From the middle, the end and the front of the list.
        assert!(o.take(a, &key(1)).is_some_and(|e| e.safe));
        assert!(o.take(a, &key(1)).is_none(), "the other owner's stays its own");
        assert!(o.get_mut(slots[0]).is_some_and(|e| e.key == key(0)));
        assert!(o.remove(slots[0]).is_some() && o.remove(slots[0]).is_none());
        assert_eq!((o.count(a), o.count(b)), (1, 1));
        assert!(o.take(a, &key(2)).is_some() && o.pop(a).is_none());
        // Freed slots serve again.
        o.add(a, key(1), conn(), false).expect("a slot");
        assert_eq!(o.slots(), 4);
        let mut from = 0;
        assert!(o.pop_server((0, 1), &mut from).is_some() && o.pop_server((0, 1), &mut from).is_some());
        assert!(o.pop_server((0, 1), &mut from).is_none() && o.is_empty());
        assert_eq!((o.compact(), o.slots()), (4, 0));
    }
}
