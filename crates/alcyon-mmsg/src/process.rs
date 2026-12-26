// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/clock.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What Linux reads from `/proc`, on the BSDs: a thread's CPU clock, read from any thread, and
//! the open descriptors.

/// The CPU time one thread of this process has used. Reading it once the thread is gone fails
/// or reads another thread's clock; it is never unsound.
#[derive(Clone, Copy, Debug)]
pub struct ThreadClock(libc::clockid_t);

#[cfg(target_os = "openbsd")]
extern "C" {
    // <pthread.h>; the `libc` crate has it for FreeBSD only.
    fn pthread_getcpuclockid(thread: libc::pthread_t, clock_id: *mut libc::clockid_t) -> libc::c_int;
}
#[cfg(target_os = "freebsd")]
use libc::pthread_getcpuclockid;

impl ThreadClock {
    /// The calling thread's clock.
    #[must_use]
    pub fn of_this_thread() -> Option<Self> {
        let mut id: libc::clockid_t = 0;
        // SAFETY: `pthread_self` is a live thread, and `id` is a live `clockid_t` the call fills.
        let ret = unsafe { pthread_getcpuclockid(libc::pthread_self(), &raw mut id) };
        (ret == 0).then_some(Self(id))
    }

    /// Nanoseconds of CPU used so far.
    #[must_use]
    pub fn cpu_ns(&self) -> Option<u64> {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a live `timespec`; a clock id that names nothing gives `EINVAL`.
        if unsafe { libc::clock_gettime(self.0, &raw mut ts) } != 0 {
            return None;
        }
        Some(u64::try_from(ts.tv_sec).ok()? * 1_000_000_000 + u64::try_from(ts.tv_nsec).ok()?)
    }
}

/// Closed descriptors in a row after which [`open_fds`] stops.
const GAP: i32 = 1024;

/// The open descriptors, in order, up to the first [`GAP`] closed ones in a row: these systems
/// have no `/proc/self/fd`.
#[must_use]
pub fn open_fds() -> Vec<u64> {
    let (mut open, mut fd, mut closed) = (Vec::new(), 0, 0);
    while closed < GAP {
        // SAFETY: F_GETFD takes no pointer and changes nothing; a closed descriptor is EBADF.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
            closed += 1;
        } else {
            closed = 0;
            open.extend(u64::try_from(fd));
        }
        fd += 1;
    }
    open
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    #[test]
    fn open_descriptors_are_listed_past_a_hole() {
        let hole = std::fs::File::open("/dev/null").unwrap();
        let above = std::fs::File::open("/dev/null").unwrap();
        let (h, a) = (hole.as_raw_fd(), above.as_raw_fd());
        let has = |fd: i32| super::open_fds().contains(&u64::try_from(fd).unwrap());
        assert!(has(0) && has(h) && has(a));
        drop(hole);
        assert!(has(a));
    }
}
