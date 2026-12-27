// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/ev_kqueue.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `kqueue`/`kevent`, wrapped so that the runtime needs no `unsafe` of its own.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// One `struct kevent`: a change asked for, or an event reported.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct KEvent(libc::kevent);

impl KEvent {
    /// An empty entry, for the output buffers.
    #[must_use]
    pub fn empty() -> Self {
        // SAFETY: `kevent` is a C struct of integers and one pointer used as a value; all
        // zero is valid.
        Self(unsafe { std::mem::zeroed() })
    }

    fn change(fd: RawFd, filter: i16, flags: u16, udata: u64) -> Self {
        let mut ev = Self::empty();
        ev.0.ident = usize::try_from(fd).unwrap_or(usize::MAX) as _;
        ev.0.filter = filter as _;
        ev.0.flags = flags as _;
        ev.0.udata = udata as usize as _;
        ev
    }

    /// Adds (or re-sets the data of) the filter, or removes it; level triggered. The kernel
    /// answers each change with a receipt ([`apply`]).
    #[must_use]
    pub fn set(fd: RawFd, write: bool, add: bool, udata: u64) -> Self {
        let filter = if write { libc::EVFILT_WRITE } else { libc::EVFILT_READ };
        let action = if add { libc::EV_ADD } else { libc::EV_DELETE };
        Self::change(fd, filter as i16, action as u16 | libc::EV_RECEIPT as u16, udata)
    }

    /// Enables a filter that is there; the receipt says `ENOENT` when it is not.
    #[must_use]
    pub fn enable(fd: RawFd, write: bool, udata: u64) -> Self {
        let filter = if write { libc::EVFILT_WRITE } else { libc::EVFILT_READ };
        Self::change(fd, filter as i16, libc::EV_ENABLE as u16 | libc::EV_RECEIPT as u16, udata)
    }

    /// The descriptor.
    #[must_use]
    pub fn ident(&self) -> RawFd {
        RawFd::try_from(self.0.ident).unwrap_or(-1)
    }

    /// The value given with the change.
    #[must_use]
    pub fn udata(&self) -> u64 {
        self.0.udata as usize as u64
    }

    /// An event of the write filter (else of the read filter).
    #[must_use]
    pub fn is_write(&self) -> bool {
        self.0.filter == libc::EVFILT_WRITE as _
    }

    /// `EV_EOF`: that direction of the socket is shut.
    #[must_use]
    pub fn eof(&self) -> bool {
        self.0.flags & (libc::EV_EOF as u16) != 0
    }

    /// With `EV_EOF`, the socket's error (0 for an orderly end).
    #[must_use]
    pub fn fflags(&self) -> u32 {
        self.0.fflags as u32
    }

    /// A receipt's or an event's error number, when it carries `EV_ERROR` (0: none).
    #[must_use]
    pub fn errno(&self) -> i32 {
        if self.0.flags & (libc::EV_ERROR as u16) != 0 {
            self.0.data as i32
        } else {
            0
        }
    }
}

/// A new queue, closed on `exec`.
///
/// # Errors
/// The `kqueue` or `fcntl` failure.
pub fn create() -> io::Result<OwnedFd> {
    // SAFETY: `kqueue` takes no argument.
    let fd = unsafe { libc::kqueue() };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor this function owns.
    let kq = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `F_SETFD` takes an `int` and changes only the descriptor's flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(kq)
}

/// Makes `changes` ([`KEvent::set`]), one receipt per change in `receipts` (as long as
/// `changes`). Safe from any thread.
///
/// # Errors
/// The `kevent` failure itself (a descriptor that is not a queue); a change that failed is
/// reported by its receipt's [`KEvent::errno`].
pub fn apply(kq: BorrowedFd<'_>, changes: &[KEvent], receipts: &mut [KEvent]) -> io::Result<usize> {
    kevent(kq, changes, receipts, None)
}

/// Waits for events into `events`; `None` blocks.
///
/// # Errors
/// The `kevent` failure, `EINTR` included.
pub fn wait(kq: BorrowedFd<'_>, events: &mut [KEvent], timeout: Option<Duration>) -> io::Result<usize> {
    // SAFETY: an all-zero `timespec` is valid.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let timeout = timeout.map(|d| {
        ts.tv_sec = libc::time_t::try_from(d.as_secs()).unwrap_or(libc::time_t::MAX);
        ts.tv_nsec = d.subsec_nanos() as _;
        &ts
    });
    kevent(kq, &[], events, timeout)
}

fn kevent(kq: BorrowedFd<'_>, changes: &[KEvent], out: &mut [KEvent], timeout: Option<&libc::timespec>) -> io::Result<usize> {
    let n_changes = libc::c_int::try_from(changes.len()).unwrap_or(libc::c_int::MAX);
    let n_out = libc::c_int::try_from(out.len()).unwrap_or(libc::c_int::MAX);
    // SAFETY: `KEvent` is `repr(transparent)` over `kevent`; both slices are valid for the
    // counts given, and the timeout is null or a live `timespec`.
    let ret = unsafe {
        libc::kevent(
            kq.as_raw_fd(),
            changes.as_ptr().cast::<libc::kevent>(),
            n_changes as _,
            out.as_mut_ptr().cast::<libc::kevent>(),
            n_out as _,
            timeout.map_or(std::ptr::null(), std::ptr::from_ref),
        )
    };
    usize::try_from(ret).map_err(|_| io::Error::last_os_error())
}
