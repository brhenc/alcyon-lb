// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/ev_epoll.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The readiness poller (epoll on Linux, kqueue on FreeBSD and OpenBSD), wrapped so the
//! rest of the runtime never sees a raw syscall.

use std::os::fd::RawFd;

#[cfg(target_os = "linux")]
#[path = "poller_epoll.rs"]
mod sys;
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
#[path = "poller_kqueue.rs"]
mod sys;
pub use sys::Poller;

/// A readiness notification.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub fd: RawFd,
    pub readable: bool,
    pub writable: bool,
    /// Peer hung up, or an error was reported on the descriptor. Either way the fd is
    /// finished and the owner must be woken to observe it.
    pub closed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    /// A descriptor that is not registered: waiting for nothing and deleting are no-ops,
    /// and waiting for something again adds it.
    #[test]
    fn modify_and_delete_tolerate_a_descriptor_that_is_not_registered() {
        let poller = Poller::new(4).unwrap();
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        poller.modify(a.as_fd(), 1, false, false).unwrap();
        poller.delete(a.as_fd()).unwrap();
        poller.modify(a.as_fd(), 1, true, false).unwrap();
        poller.modify(a.as_fd(), 1, false, false).unwrap();
        poller.delete(a.as_fd()).unwrap();
    }

    fn events(poller: &mut Poller) -> Vec<Event> {
        let mut seen = Vec::new();
        poller.poll(Some(std::time::Duration::from_millis(200)), |e| seen.push(e)).unwrap();
        seen
    }

    fn pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    /// A descriptor that is readable and writable is one event.
    #[test]
    fn a_descriptor_is_reported_once_per_poll() {
        let mut poller = Poller::new(4).unwrap();
        let (a, mut b) = pair();
        std::io::Write::write_all(&mut b, b"x").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        poller.add(a.as_fd(), 7, true, true).unwrap();
        assert_eq!(events(&mut poller), [Event { fd: 7, readable: true, writable: true, closed: false }]);
    }

    /// A half-close with data unread: readable and closed, the data still there; with the
    /// read interest off, nothing is reported and our own write stays possible.
    #[test]
    fn a_half_close_is_reported_to_the_reader_only() {
        let mut poller = Poller::new(4).unwrap();
        let (a, mut b) = pair();
        std::io::Write::write_all(&mut b, b"last").unwrap();
        b.shutdown(std::net::Shutdown::Write).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        poller.add(a.as_fd(), 7, true, false).unwrap();
        assert_eq!(events(&mut poller), [Event { fd: 7, readable: true, writable: false, closed: true }]);
        poller.modify(a.as_fd(), 7, false, false).unwrap();
        assert_eq!(events(&mut poller), []);
        poller.modify(a.as_fd(), 7, false, true).unwrap();
        assert_eq!(events(&mut poller), [Event { fd: 7, readable: false, writable: true, closed: false }]);
    }

    /// Our own `shutdown` of the write side is not a hang-up.
    #[test]
    fn our_own_write_shutdown_does_not_close() {
        let mut poller = Poller::new(4).unwrap();
        let (a, _b) = pair();
        a.shutdown(std::net::Shutdown::Write).unwrap();
        poller.add(a.as_fd(), 7, false, true).unwrap();
        assert!(events(&mut poller).iter().all(|e| !e.closed));
    }

    /// A reset wakes a descriptor that only waits to write, as closed.
    #[test]
    fn a_reset_is_closed_for_a_writer() {
        let mut poller = Poller::new(4).unwrap();
        let (a, mut b) = pair();
        // Data unread when the socket closes makes the close a reset.
        std::io::Write::write_all(&mut { &a }, b"unread").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::io::Write::write_all(&mut b, b"y").unwrap();
        drop(b);
        std::thread::sleep(std::time::Duration::from_millis(20));
        poller.add(a.as_fd(), 7, false, true).unwrap();
        assert!(events(&mut poller)[0].closed);
    }

    /// Closing a descriptor takes it out; another worker's set can be emptied from here.
    #[test]
    fn a_closed_or_forgotten_descriptor_is_not_reported() {
        let mut poller = Poller::new(4).unwrap();
        let (a, _b) = pair();
        poller.add(a.as_fd(), 7, false, true).unwrap();
        Poller::forget_in(poller.shared_epfd().as_fd(), a.as_fd()).unwrap();
        assert_eq!(events(&mut poller), []);
        poller.add(a.as_fd(), 7, false, true).unwrap();
        drop(a);
        assert_eq!(events(&mut poller), []);
    }
}
