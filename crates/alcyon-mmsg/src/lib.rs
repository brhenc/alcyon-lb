// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// `cast_possible_truncation` is allowed because counts are bounded by `BATCH_MAX` (64), `AF_INET` fits in `sa_family_t`, and `size_of_val` returns small constants.
#![allow(clippy::cast_possible_truncation)]
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::net::{SocketAddr, Ipv4Addr, Ipv6Addr, IpAddr};

// Each system's calls, with the same public functions.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
mod bsd;
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
pub use bsd::*;
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
pub mod kqueue;
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
pub mod process;

pub struct RecvMsg<'a> {
    pub buf: &'a mut [u8],
    pub cmsg_buf: &'a mut [u8],
    /// Bytes actually present in `buf`. Never greater than `buf.len()`, so
    /// `&msg.buf[..msg.len]` is always in range.
    pub len: usize,
    /// The datagram's size on the wire, which `MSG_TRUNC` asks the kernel to report even
    /// when it did not fit. Equal to `len` unless `truncated` is set.
    pub wire_len: usize,
    pub src_addr: Option<SocketAddr>,
    pub dst_addr: Option<IpAddr>,
    pub truncated: bool,
}

impl<'a> RecvMsg<'a> {
    #[must_use]
    pub fn new(buf: &'a mut [u8], cmsg_buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            cmsg_buf,
            len: 0,
            wire_len: 0,
            src_addr: None,
            dst_addr: None,
            truncated: false,
        }
    }
}

pub struct SendMsg<'a> {
    pub buf: &'a [u8],
    pub dst_addr: Option<SocketAddr>,
    /// The source address the datagram leaves from, sent as an `IP_PKTINFO` (`ipi_spec_dst`) or
    /// `IPV6_PKTINFO` control message, as `HAProxy`'s `cmsg_set_saddr` (`quic_sock.c`). Set it
    /// only on a socket bound to the wildcard address (T552): a socket bound to one address
    /// needs none, and `None` sends no control message at all.
    pub src_addr: Option<IpAddr>,
}

impl<'a> SendMsg<'a> {
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            dst_addr: None,
            src_addr: None,
        }
    }
}

const BATCH_MAX: usize = 64;

fn parse_sockaddr(storage: &libc::sockaddr_storage, len: usize) -> Option<SocketAddr> {
    if i32::from(storage.ss_family) == libc::AF_INET && len >= std::mem::size_of::<libc::sockaddr_in>() {
        // SAFETY: The cast is correctly aligned because `sockaddr_storage` carries `__ss_align`.
        let in_addr = unsafe { *std::ptr::addr_of!(*storage).cast::<libc::sockaddr_in>() };
        let ip = Ipv4Addr::from(u32::from_be(in_addr.sin_addr.s_addr));
        Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(in_addr.sin_port)))
    } else if i32::from(storage.ss_family) == libc::AF_INET6 && len >= std::mem::size_of::<libc::sockaddr_in6>() {
        // SAFETY: The cast is correctly aligned because `sockaddr_storage` carries `__ss_align`.
        let in6_addr = unsafe { *std::ptr::addr_of!(*storage).cast::<libc::sockaddr_in6>() };
        let ip = Ipv6Addr::from(in6_addr.sin6_addr.s6_addr);
        Some(SocketAddr::new(IpAddr::V6(ip), u16::from_be(in6_addr.sin6_port)))
    } else {
        None
    }
}

/// The part of `buf` a control message can be written to: `cmsghdr` is read through a
/// pointer, which needs the alignment of the type, and a `&mut [u8]` has none.
#[doc(hidden)]
pub fn align_cmsg(buf: &mut [u8]) -> &mut [u8] {
    let skip = buf.as_ptr().align_offset(std::mem::align_of::<libc::cmsghdr>());
    if skip > buf.len() {
        return &mut [];
    }
    &mut buf[skip..]
}

/// Set `IP_TOS` (an IPv4 socket) or `IPV6_TCLASS` (an IPv6 one) on `fd`: `HAProxy`'s
/// `sock_set_tos()`, for `set-fc-tos`/`set-bc-tos`. The value goes to the kernel as an `int`
/// (it keeps the low eight bits and clears the ECN bits). A refused call is ignored, as
/// `HAProxy` does. The fd is a plain integer for the reason given at [`get_tcp_info`]: the
/// kernel answers `EBADF`/`ENOTSOCK` for one that is not an open socket.
pub fn set_tos(fd: i32, ipv6: bool, tos: i32) {
    let (level, opt) = if ipv6 { (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) } else { (libc::IPPROTO_IP, libc::IP_TOS) };
    set_int_opt(fd, level, opt, tos);
}

fn set_int_opt(fd: i32, level: libc::c_int, opt: libc::c_int, val: libc::c_int) {
    // SAFETY: `val` is a live `c_int` and `len` is its size; `setsockopt` only reads it.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

/// `getsockopt(fd, level, opt)` for a `c_int` option: the value, or `None` when the kernel
/// refuses the read (an option that does not apply to this socket's family).
fn get_int_opt(fd: BorrowedFd<'_>, level: libc::c_int, opt: libc::c_int) -> Option<i32> {
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `val` is valid for `len` bytes and `getsockopt` writes back the length it used.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            &mut val as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    } < 0
    {
        return None;
    }
    Some(val)
}

/// `setsockopt(fd, level, opt, value)` for a `c_int` option.
fn set_int_opt_fd(fd: BorrowedFd<'_>, level: libc::c_int, opt: libc::c_int, value: libc::c_int) -> io::Result<()> {
    let val: libc::c_int = value;
    // SAFETY: `val` is valid for its size and the socket is open for the duration of the call.
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
