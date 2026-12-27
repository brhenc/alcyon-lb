// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/ev_kqueue.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The kqueue side of [`super`].
//!
//! kqueue has one filter per direction where epoll has one registration per descriptor: both
//! are changed in one call, and their events are merged, so that a descriptor is reported at
//! most once per wait. `data` travels as the filters' `udata`.

use super::Event;
use alcyon_mmsg::kqueue::{self, KEvent};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;

/// `ENOENT` is 2 on every BSD.
const ENOENT: i32 = 2;

/// One thread's kqueue.
///
/// Level-triggered, matching `HAProxy` and the epoll poller.
pub struct Poller {
    /// Shared with this worker's idle-connection slot ([`Poller::shared_epfd`]).
    kq: std::sync::Arc<OwnedFd>,
    events: Vec<KEvent>,
    /// The `kevent` change calls made through this poller: what the idle-pool tests count.
    #[cfg(test)]
    ctls: std::cell::Cell<u64>,
    /// The waits (tests only).
    #[cfg(test)]
    waits: std::cell::Cell<u64>,
}

/// Changes both filters of `fd` in one call. A filter that is not there to delete is fine.
fn set(kq: BorrowedFd<'_>, fd: RawFd, data: u64, readable: bool, writable: bool) -> io::Result<()> {
    let changes = [KEvent::set(fd, false, readable, data), KEvent::set(fd, true, writable, data)];
    let mut receipts = [KEvent::empty(); 2];
    let n = kqueue::apply(kq, &changes, &mut receipts)?;
    for (receipt, add) in receipts.iter().take(n).zip([readable, writable]) {
        match receipt.errno() {
            0 => {}
            ENOENT if !add => {}
            e => return Err(io::Error::from_raw_os_error(e)),
        }
    }
    Ok(())
}

impl Poller {
    /// # Errors
    /// Propagates `kqueue` failure.
    pub fn new(capacity: usize) -> io::Result<Self> {
        Ok(Poller {
            kq: std::sync::Arc::new(kqueue::create()?),
            events: vec![KEvent::empty(); capacity.max(1)],
            #[cfg(test)]
            ctls: std::cell::Cell::new(0),
            #[cfg(test)]
            waits: std::cell::Cell::new(0),
        })
    }

    #[inline]
    fn ctl(&self) {
        #[cfg(test)]
        self.ctls.set(self.ctls.get() + 1);
    }

    /// The change calls made so far.
    #[cfg(test)]
    pub(crate) fn ctl_calls(&self) -> u64 {
        self.ctls.get()
    }

    /// The waits made so far.
    #[cfg(test)]
    pub(crate) fn wait_calls(&self) -> u64 {
        self.waits.get()
    }

    /// Whether `fd` has a filter in this queue (`EV_ENABLE` answers `ENOENT` when not. macOS
    /// answers 0 for any descriptor: the tests that ask this are ignored there).
    #[cfg(test)]
    pub(crate) fn is_registered(&self, fd: BorrowedFd<'_>) -> bool {
        let raw = fd.as_raw_fd();
        [false, true].into_iter().any(|write| {
            let mut receipt = [KEvent::empty()];
            let change = [KEvent::enable(raw, write, u64::try_from(raw).unwrap())];
            kqueue::apply(self.kq.as_fd(), &change, &mut receipt).unwrap();
            receipt[0].errno() == 0
        })
    }

    /// Registers a descriptor. `data` is echoed back on every event for this fd.
    ///
    /// # Errors
    /// Propagates `kevent` failure.
    pub fn add(&self, fd: BorrowedFd<'_>, data: u64, readable: bool, writable: bool) -> io::Result<()> {
        self.ctl();
        set(self.kq.as_fd(), fd.as_raw_fd(), data, readable, writable)
    }

    /// Changes what a descriptor is waiting for, adding it if it is not there. One that waits
    /// for nothing has no filter left.
    ///
    /// # Errors
    /// Propagates `kevent` failure.
    pub fn modify(&self, fd: BorrowedFd<'_>, data: u64, readable: bool, writable: bool) -> io::Result<()> {
        self.ctl();
        set(self.kq.as_fd(), fd.as_raw_fd(), data, readable, writable)
    }

    /// Unregisters a descriptor.
    ///
    /// # Errors
    /// Propagates `kevent` failure other than `ENOENT`.
    pub fn delete(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        self.ctl();
        set(self.kq.as_fd(), fd.as_raw_fd(), 0, false, false)
    }

    /// This poller's queue, shared: what another worker that takes one of this worker's idle
    /// server connections removes it from ([`Poller::forget_in`]).
    #[must_use]
    pub fn shared_epfd(&self) -> std::sync::Arc<OwnedFd> {
        std::sync::Arc::clone(&self.kq)
    }

    /// Takes `fd` out of another worker's queue: `kevent` is safe from any thread.
    ///
    /// # Errors
    /// Propagates `kevent` failure other than `ENOENT`.
    pub fn forget_in(epfd: BorrowedFd<'_>, fd: BorrowedFd<'_>) -> io::Result<()> {
        set(epfd, fd.as_raw_fd(), 0, false, false)
    }

    /// Waits for readiness, calling `f` once per ready descriptor.
    ///
    /// # Errors
    /// Propagates `kevent` failure. `EINTR` is reported as zero events.
    pub fn poll<F: FnMut(Event)>(&mut self, timeout: Option<Duration>, mut f: F) -> io::Result<usize> {
        #[cfg(test)]
        self.waits.set(self.waits.get() + 1);
        let n = match kqueue::wait(self.kq.as_fd(), &mut self.events, timeout) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(0),
            Err(e) => return Err(e),
        };
        let events = &mut self.events[..n];
        // The two filters of a descriptor side by side (no allocation).
        events.sort_unstable_by_key(KEvent::ident);
        let mut reported = 0;
        for pair in events.chunk_by(|a, b| a.ident() == b.ident()) {
            let mut ev = Event {
                fd: RawFd::try_from(pair[0].udata()).unwrap_or(-1),
                readable: false,
                writable: false,
                closed: false,
            };
            for k in pair {
                if k.is_write() {
                    ev.writable = true;
                    // The write side is also shut by our own `shutdown`, which epoll does
                    // not report as a hang-up: only an error on the socket counts.
                    ev.closed |= k.eof() && k.fflags() != 0;
                } else {
                    // `EV_EOF` here is the peer's end of stream (`EPOLLRDHUP`); data may
                    // still be unread, and a read finds it before the end.
                    ev.readable = true;
                    ev.closed |= k.eof();
                }
            }
            f(ev);
            reported += 1;
        }
        Ok(reported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A change `kevent` refuses reaches the caller (`ENOENT` on a delete does not).
    #[test]
    fn kevent_errors_other_than_enoent_are_returned() {
        let poller = Poller::new(4).unwrap();
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        // A descriptor that is not a queue.
        assert!(Poller::forget_in(a.as_fd(), a.as_fd()).is_err());
        Poller::forget_in(poller.shared_epfd().as_fd(), a.as_fd()).expect("not in the set is fine");
    }
}
