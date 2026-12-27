// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What one thread wakes another's poller with: an eventfd where there is one (Linux,
//! FreeBSD), a nonblocking pipe on OpenBSD.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

/// Readable from a [`Waker::wake`] until [`Waker::drain`].
pub(crate) struct Waker {
    fd: OwnedFd,
    #[cfg(any(target_os = "openbsd", target_os = "macos"))]
    write: OwnedFd,
}

impl Waker {
    /// # Errors
    /// The descriptors cannot be made.
    #[cfg(not(any(target_os = "openbsd", target_os = "macos")))]
    pub(crate) fn new() -> io::Result<Self> {
        use rustix::event::{eventfd, EventfdFlags};
        Ok(Self { fd: eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)? })
    }

    /// # Errors
    /// The descriptors cannot be made.
    #[cfg(any(target_os = "openbsd", target_os = "macos"))]
    pub(crate) fn new() -> io::Result<Self> {
        // `std::io::pipe` opens both ends close-on-exec.
        let (read, write) = std::io::pipe()?;
        let (fd, write) = (OwnedFd::from(read), OwnedFd::from(write));
        rustix::fs::fcntl_setfl(&fd, rustix::fs::OFlags::NONBLOCK)?;
        rustix::fs::fcntl_setfl(&write, rustix::fs::OFlags::NONBLOCK)?;
        Ok(Self { fd, write })
    }

    /// Makes [`Self::as_fd`] readable. A full pipe already is.
    pub(crate) fn wake(&self) {
        #[cfg(not(any(target_os = "openbsd", target_os = "macos")))]
        let _ = rustix::io::write(&self.fd, &1u64.to_ne_bytes());
        // One byte, so that the reads of 8 the pollers make take up to 8 wake-ups.
        #[cfg(any(target_os = "openbsd", target_os = "macos"))]
        let _ = rustix::io::write(&self.write, &[1]);
    }

    /// Takes the wake-ups made so far.
    pub(crate) fn drain(&self) {
        // An eventfd gives its counter in one read of 8; a pipe holds 8 bytes a wake-up.
        let mut buf = [0u8; 64];
        while matches!(rustix::io::read(&self.fd, &mut buf), Ok(n) if n == buf.len()) {}
    }
}

/// The descriptor a poller waits on.
impl AsFd for Waker {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readable(w: &Waker) -> bool {
        rustix::io::read(w, &mut [0u8; 8]).is_ok()
    }

    #[test]
    fn a_drain_takes_every_wake_up_made_before_it() {
        let w = Waker::new().unwrap();
        assert!(!readable(&w));
        for _ in 0..20 {
            w.wake();
        }
        w.drain();
        assert!(!readable(&w));
        w.wake();
        assert!(readable(&w));
    }
}
