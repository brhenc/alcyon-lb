// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A worker's reserve under `-m` (`RLIMIT_DATA`), for the allocations that cannot fail (VV-37).
//!
//! `HAProxy` checks every `malloc` and fails one stream when it is refused. Rust's `Vec` and
//! `Box` abort the process instead, in Alcyon's own code and in rustls and std alike, and every
//! connection of every thread is lost. So each worker holds a part of the budget in heap blocks
//! it does not use ([`arm`]). The first allocation the system refuses it gives them back, and is
//! asked again: what is under way goes on with that memory. [`is_low`] is true on that thread
//! from then on, and while it is the data path takes on nothing new: no connection is accepted,
//! a new HTTP/2 connection or stream is refused, and no buffer is allocated beyond those its
//! pool has. The engine calls [`recover`], which takes the blocks again once there is room for
//! them and as many more, so the state does not flap at the edge.
//!
//! Blocks of the thread's own heap, not a mapping: memory that streams gave back mostly stays
//! in the heap (glibc returns only its end to the system), where a mapping would never see it
//! again and the thread would stay low for good. The blocks have a buffer's size, the holes
//! that streams leave.
//!
//! The reserve bounds what the work under way may still ask for; it does not prove it enough.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr::null_mut;

const BLOCK: Layout = match Layout::from_size_align(16 * 1024, 16) {
    Ok(l) => l,
    Err(_) => panic!("a valid layout"),
};

/// Of one thread. No destructor (the allocator reads it at any time of the thread's life): a
/// worker ends with the process.
struct State {
    /// The blocks held, each naming the next in its first word.
    head: Cell<*mut u8>,
    /// How many it holds when armed; 0: no reserve.
    blocks: Cell<usize>,
    low: Cell<bool>,
}

thread_local! {
    static STATE: State = const { State { head: Cell::new(null_mut()), blocks: Cell::new(0), low: Cell::new(false) } };
}

/// The blocks each of `threads` workers holds when the process may use `limit` bytes: a
/// sixteenth of it in all, at most 16 MiB.
#[must_use]
pub fn blocks_for(limit: usize, threads: usize) -> usize {
    (limit / 16).min(16 << 20) / threads.max(1) / BLOCK.size()
}

/// Whether memory is short on this thread: take on nothing new.
#[inline]
#[must_use]
pub fn is_low() -> bool {
    STATE.with(|s| s.low.get())
}

/// Takes `n` more blocks; on a refusal gives them back and returns false.
#[allow(unsafe_code)]
fn take(s: &State, n: usize) -> bool {
    let before = s.head.get();
    for _ in 0..n {
        // SAFETY: the layout has a size.
        let p = unsafe { System.alloc(BLOCK) };
        if p.is_null() {
            give_until(s, before);
            return false;
        }
        // SAFETY: a fresh block, larger than a pointer and aligned for one.
        unsafe { p.cast::<*mut u8>().write(s.head.get()) };
        s.head.set(p);
    }
    true
}

/// Gives blocks back until `stop` is the first one held.
#[allow(unsafe_code)]
fn give_until(s: &State, stop: *mut u8) {
    while s.head.get() != stop && !s.head.get().is_null() {
        let p = s.head.get();
        // SAFETY: `take` wrote the next block's address in it, and nothing else uses the block,
        // which came from `System` with this layout.
        unsafe {
            s.head.set(p.cast::<*mut u8>().read());
            System.dealloc(p, BLOCK);
        }
    }
}

/// Takes this thread's reserve of `blocks`. Returns whether it holds it; without room for it
/// the thread runs without one.
pub fn arm(blocks: usize) -> bool {
    STATE.with(|s| {
        give_until(s, null_mut());
        let ok = blocks != 0 && take(s, blocks);
        s.blocks.set(if ok { blocks } else { 0 });
        s.low.set(false);
        ok
    })
}

/// The system refused an allocation of this thread: gives the reserve back. Allocates nothing.
/// Returns whether there was one to give.
#[cold]
pub(crate) fn release() -> bool {
    STATE.with(|s| {
        if s.head.get().is_null() {
            return false;
        }
        s.low.set(true);
        give_until(s, null_mut());
        true
    })
}

/// While memory is short on this thread: takes the reserve again if there is room for twice as
/// much. Returns whether memory is no longer short.
#[cold]
pub fn recover() -> bool {
    STATE.with(|s| {
        let n = s.blocks.get();
        if !take(s, n) {
            return false;
        }
        let held = s.head.get();
        let room = take(s, n);
        give_until(s, if room { held } else { null_mut() });
        s.low.set(!room);
        room
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held() -> usize {
        STATE.with(|s| {
            let (mut n, mut p) = (0, s.head.get());
            while !p.is_null() {
                n += 1;
                // SAFETY: a block of the list, which `take` wrote.
                #[allow(unsafe_code)]
                unsafe {
                    p = p.cast::<*mut u8>().read();
                }
            }
            n
        })
    }

    #[test]
    fn it_is_given_back_once_and_taken_again() {
        assert!(!arm(0) && !release() && !is_low(), "no reserve");
        assert!(arm(4) && !is_low());
        assert_eq!(held(), 4);
        assert!(release() && is_low());
        assert_eq!(held(), 0);
        assert!(!release(), "there is nothing more to give");
        assert!(recover() && !is_low());
        assert_eq!(held(), 4, "what it took to see that there is room went back");
        assert!(arm(2), "armed again");
        assert_eq!(held(), 2);
        assert!(!arm(0));
        assert_eq!(held(), 0);
    }

    #[test]
    fn the_workers_share_a_sixteenth_of_the_budget() {
        assert_eq!(blocks_for(64 << 20, 1), 256);
        assert_eq!(blocks_for(64 << 20, 16), 16);
        assert_eq!(blocks_for(3 << 30, 4), 256);
        assert_eq!(blocks_for(100, 0), 0);
    }
}
