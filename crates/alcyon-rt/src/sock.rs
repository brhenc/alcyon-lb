// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Opening and accepting sockets that are non-blocking and closed on `exec`. The systems do it
//! in the call itself, except macOS: there the flags are set just after it, as `HAProxy` does
//! without `accept4`, and the functions here keep the names of the one-step ones.

#[cfg(not(target_os = "macos"))]
pub(crate) use rustix::net::{accept_with, acceptfrom_with, socket_with, socketpair, sockopt::get_socket_acceptconn, SocketFlags};
#[cfg(not(target_os = "macos"))]
pub(crate) const NOSIGNAL: rustix::net::SendFlags = rustix::net::SendFlags::NOSIGNAL;
#[cfg(not(target_os = "macos"))]
pub(crate) const CMSG_CLOEXEC: rustix::net::RecvFlags = rustix::net::RecvFlags::CMSG_CLOEXEC;

#[cfg(target_os = "macos")]
pub(crate) use macos::{accept_with, acceptfrom_with, get_socket_acceptconn, socket_with, socketpair, SocketFlags, CMSG_CLOEXEC, NOSIGNAL};

#[cfg(target_os = "macos")]
mod macos {
    use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
    use rustix::io::{fcntl_setfd, ioctl_fionbio, Errno, FdFlags, Result};
    use rustix::net::{AddressFamily, Protocol, RecvFlags, SendFlags, SocketAddrAny, SocketType};

    /// Rust programs start with `SIGPIPE` ignored.
    pub(crate) const NOSIGNAL: SendFlags = SendFlags::empty();
    /// The receiver sets the flag on what it got.
    pub(crate) const CMSG_CLOEXEC: RecvFlags = RecvFlags::empty();

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct SocketFlags(u8);

    impl SocketFlags {
        pub(crate) const CLOEXEC: Self = Self(1);
        pub(crate) const NONBLOCK: Self = Self(2);
    }

    impl std::ops::BitOr for SocketFlags {
        type Output = Self;
        fn bitor(self, other: Self) -> Self {
            Self(self.0 | other.0)
        }
    }

    fn flagged(fd: OwnedFd, flags: SocketFlags) -> Result<OwnedFd> {
        if flags.0 & SocketFlags::CLOEXEC.0 != 0 {
            fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        }
        // An accepted socket has its listener's mode: set either way.
        ioctl_fionbio(&fd, flags.0 & SocketFlags::NONBLOCK.0 != 0)?;
        Ok(fd)
    }

    pub(crate) fn socket_with(family: AddressFamily, kind: SocketType, flags: SocketFlags, protocol: Option<Protocol>) -> Result<OwnedFd> {
        flagged(rustix::net::socket(family, kind, protocol)?, flags)
    }

    pub(crate) fn socketpair(family: AddressFamily, kind: SocketType, flags: SocketFlags, protocol: Option<Protocol>) -> Result<(OwnedFd, OwnedFd)> {
        let (a, b) = rustix::net::socketpair(family, kind, rustix::net::SocketFlags::empty(), protocol)?;
        Ok((flagged(a, flags)?, flagged(b, flags)?))
    }

    pub(crate) fn accept_with(fd: BorrowedFd<'_>, flags: SocketFlags) -> Result<OwnedFd> {
        flagged(rustix::net::accept(fd)?, flags)
    }

    pub(crate) fn acceptfrom_with(fd: BorrowedFd<'_>, flags: SocketFlags) -> Result<(OwnedFd, Option<SocketAddrAny>)> {
        let (fd, addr) = rustix::net::acceptfrom(fd)?;
        Ok((flagged(fd, flags)?, addr))
    }

    /// macOS does not tell (`SO_ACCEPTCONN`); a socket connected to a peer does not listen, nor
    /// does one that was never bound.
    pub(crate) fn get_socket_acceptconn<Fd: AsFd>(fd: Fd) -> Result<bool> {
        match rustix::net::getsockname(&fd)? {
            SocketAddrAny::V4(a) if a.port() == 0 => return Ok(false),
            SocketAddrAny::V6(a) if a.port() == 0 => return Ok(false),
            _ => {}
        }
        match rustix::net::getpeername(fd) {
            Err(Errno::NOTCONN | Errno::INVAL) => Ok(true),
            Err(e) => Err(e),
            Ok(_) => Ok(false),
        }
    }
}
