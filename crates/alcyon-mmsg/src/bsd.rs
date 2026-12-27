// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The FreeBSD, OpenBSD and macOS side of this crate: the same functions as `linux.rs`.
//!
//! What a system has no equivalent for returns [`io::ErrorKind::Unsupported`] (or `None`), and
//! the configuration parser refuses the keyword that would reach it.
#![allow(clippy::cast_possible_truncation)]

use super::{parse_sockaddr, set_int_opt_fd, BATCH_MAX};
#[cfg(not(target_os = "macos"))]
use super::{get_int_opt, set_int_opt};
use crate::{align_cmsg, RecvMsg, SendMsg};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd};

/// One message's source-address control message: `CMSG_SPACE` of the larger of the two
/// payloads (`in6_pktinfo`), in `u64`s so the buffer has `cmsghdr`'s alignment.
const SRC_CMSG_WORDS: usize = 6;

/// The longest `TCP_MD5SIG` key `HAProxy` accepts (Linux's `TCP_MD5SIG_MAXKEYLEN`); the BSDs
/// keep their keys in the system's IPsec database, so `tcp-md5sig` is refused there.
pub const TCP_MD5SIG_MAXKEYLEN: usize = 80;

fn unsupported(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("{what} is not supported on this system"))
}

/// Writes the control message that makes the kernel send from `src` into `space` (zeroed by
/// the caller), and points `hdr` at it. The family follows the destination's, as on Linux.
/// An IPv4 socket takes `IP_SENDSRCADDR`, which the kernel accepts only on a socket bound to
/// the wildcard address: the only kind a source is set for (T552).
fn set_src_cmsg(hdr: &mut libc::msghdr, space: &mut [u64; SRC_CMSG_WORDS], src: IpAddr, dst_v6: bool) {
    let src = match (src, dst_v6) {
        (IpAddr::V4(v4), true) => IpAddr::V6(v4.to_ipv6_mapped()),
        (IpAddr::V6(v6), false) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => return,
        },
        (src, _) => src,
    };
    #[cfg(not(target_os = "macos"))]
    type SrcV4 = libc::in_addr;
    #[cfg(not(target_os = "macos"))]
    const SRC_V4: libc::c_int = libc::IP_SENDSRCADDR;
    // macOS has Linux's form instead.
    #[cfg(target_os = "macos")]
    type SrcV4 = libc::in_pktinfo;
    #[cfg(target_os = "macos")]
    const SRC_V4: libc::c_int = libc::IP_PKTINFO;
    let (level, kind, data_len) = match src {
        IpAddr::V4(_) => (libc::IPPROTO_IP, SRC_V4, std::mem::size_of::<SrcV4>()),
        IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, std::mem::size_of::<libc::in6_pktinfo>()),
    };
    hdr.msg_control = space.as_mut_ptr().cast::<libc::c_void>();
    // SAFETY: `space` is a zeroed, 8-byte aligned buffer of 48 bytes, at least `CMSG_SPACE` of
    // any payload (16 + 4, 16 + 12 and 16 + 20 rounded up), and `msg_control`/`msg_controllen`
    // describe it, so `CMSG_FIRSTHDR` returns its start and what is written fits inside it.
    // The payload is written unaligned, as `CMSG_DATA` promises no alignment for it.
    unsafe {
        hdr.msg_controllen = libc::CMSG_SPACE(data_len as libc::c_uint) as _;
        let cmsg = libc::CMSG_FIRSTHDR(hdr);
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = kind;
        (*cmsg).cmsg_len = libc::CMSG_LEN(data_len as libc::c_uint) as _;
        match src {
            IpAddr::V4(v4) => {
                let addr = libc::in_addr { s_addr: u32::to_be(u32::from(v4)) };
                #[cfg(target_os = "macos")]
                let addr = libc::in_pktinfo { ipi_ifindex: 0, ipi_spec_dst: addr, ipi_addr: libc::in_addr { s_addr: 0 } };
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<SrcV4>(), addr);
            }
            IpAddr::V6(v6) => {
                let info = libc::in6_pktinfo { ipi6_addr: libc::in6_addr { s6_addr: v6.octets() }, ipi6_ifindex: 0 };
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>(), info);
            }
        }
    }
}

fn extract_dst_addr(hdr: &libc::msghdr) -> Option<IpAddr> {
    if hdr.msg_control.is_null() || hdr.msg_controllen == 0 {
        return None;
    }
    // SAFETY: the kernel fills the cmsg buffer during recvmsg, so CMSG_FIRSTHDR and CMSG_NXTHDR
    // traverse a well-formed list of control messages, and each payload is read only when
    // `cmsg_len` covers it.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
        while !cmsg.is_null() {
            let len = (*cmsg).cmsg_len as usize;
            // A message cut short may still claim its whole length (OpenBSD): nothing is
            // read past what the control buffer holds.
            if cmsg as usize - hdr.msg_control as usize + len > hdr.msg_controllen as usize {
                break;
            }
            if (*cmsg).cmsg_level == libc::IPPROTO_IP
                && (*cmsg).cmsg_type == libc::IP_RECVDSTADDR
                && len >= libc::CMSG_LEN(std::mem::size_of::<libc::in_addr>() as u32) as usize
            {
                let addr = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_addr>());
                return Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.s_addr))));
            } else if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                && (*cmsg).cmsg_type == libc::IPV6_PKTINFO
                && len >= libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as usize
            {
                let info = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>());
                return Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
            }
            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
        }
    }
    None
}

/// Receives a batch of datagrams: a `recvmsg` per datagram, until one would block.
///
/// # Errors
///
/// Returns an error if the first `recvmsg` fails with an error other than `EAGAIN` or `EINTR`
/// (a later failure ends the batch, and comes back from the next call).
pub fn recvmmsg(fd: BorrowedFd<'_>, msgs: &mut [RecvMsg]) -> io::Result<usize> {
    // What does not fit the caller's buffer goes here and is never read: the BSDs report no
    // wire length for a cut datagram, so it is taken from how far the kernel wrote.
    let mut spill = std::mem::MaybeUninit::<[u8; 65_536]>::uninit();
    let count = msgs.len().min(BATCH_MAX);
    let mut done = 0;
    while done < count {
        let m = &mut msgs[done];
        // SAFETY: an all-zero `sockaddr_storage`, `msghdr` is valid.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        let room = m.buf.len();
        let mut iov = [
            libc::iovec { iov_base: m.buf.as_mut_ptr().cast(), iov_len: room },
            libc::iovec { iov_base: spill.as_mut_ptr().cast(), iov_len: 65_536 },
        ];
        hdr.msg_name = (&raw mut addr).cast();
        hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        hdr.msg_iov = iov.as_mut_ptr();
        hdr.msg_iovlen = 2;
        let cmsg_buf = align_cmsg(m.cmsg_buf);
        if !cmsg_buf.is_empty() {
            hdr.msg_control = cmsg_buf.as_mut_ptr().cast();
            hdr.msg_controllen = cmsg_buf.len() as _;
        }
        // SAFETY: the address, the two buffers and the control buffer outlive the call and are
        // as long as the header says.
        let ret = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut hdr, libc::MSG_DONTWAIT) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock || done > 0 {
                break;
            }
            return Err(err);
        }
        let wire = usize::try_from(ret).unwrap_or(0);
        m.wire_len = wire;
        m.len = wire.min(room);
        m.truncated = wire > room || (hdr.msg_flags & libc::MSG_TRUNC) != 0;
        m.src_addr = parse_sockaddr(&addr, hdr.msg_namelen as usize);
        m.dst_addr = extract_dst_addr(&hdr);
        done += 1;
    }
    Ok(done)
}

/// Sends a batch of datagrams: a `sendmsg` per datagram, until one would block.
///
/// # Errors
///
/// Returns an error if the first `sendmsg` fails with an error other than `EAGAIN` or `EINTR`
/// (a later failure ends the batch, as with Linux's `sendmmsg`).
pub fn sendmmsg(fd: BorrowedFd<'_>, msgs: &[SendMsg]) -> io::Result<usize> {
    let count = msgs.len().min(BATCH_MAX);
    let mut done = 0;
    while done < count {
        let m = &msgs[done];
        // SAFETY: an all-zero `msghdr` is valid.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        // SAFETY: as above, for `sockaddr_storage`.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec { iov_base: m.buf.as_ptr().cast_mut().cast(), iov_len: m.buf.len() };
        if let Some(dst) = m.dst_addr {
            hdr.msg_namelen = write_sockaddr(&mut addr, dst);
            hdr.msg_name = (&raw mut addr).cast();
        }
        hdr.msg_iov = &raw mut iov;
        hdr.msg_iovlen = 1;
        let mut space = [0u64; SRC_CMSG_WORDS];
        if let Some(src) = m.src_addr {
            let dst_v6 = matches!(m.dst_addr, Some(SocketAddr::V6(_)));
            set_src_cmsg(&mut hdr, &mut space, src, dst_v6);
        }
        // SAFETY: the address, the payload and the control buffer outlive the call; the kernel
        // only reads them.
        let ret = unsafe { libc::sendmsg(fd.as_raw_fd(), &raw const hdr, libc::MSG_DONTWAIT) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock || done > 0 {
                break;
            }
            return Err(err);
        }
        done += 1;
    }
    Ok(done)
}

/// `dst` as the `sockaddr_in`/`sockaddr_in6` at the start of `storage`; its length.
fn write_sockaddr(storage: &mut libc::sockaddr_storage, dst: SocketAddr) -> libc::socklen_t {
    match dst {
        SocketAddr::V4(v4) => {
            // SAFETY: an all-zero `sockaddr_in` is valid.
            let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            a.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            a.sin_family = libc::AF_INET as libc::sa_family_t;
            a.sin_port = u16::to_be(v4.port());
            a.sin_addr = libc::in_addr { s_addr: u32::to_be(u32::from(*v4.ip())) };
            // SAFETY: `sockaddr_storage` is larger than `sockaddr_in` and at least as aligned.
            unsafe { std::ptr::write(std::ptr::from_mut(storage).cast::<libc::sockaddr_in>(), a) };
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            // SAFETY: an all-zero `sockaddr_in6` is valid.
            let mut a: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            a.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            a.sin6_port = u16::to_be(v6.port());
            a.sin6_flowinfo = v6.flowinfo();
            a.sin6_addr = libc::in6_addr { s6_addr: v6.ip().octets() };
            a.sin6_scope_id = v6.scope_id();
            // SAFETY: as above, for `sockaddr_in6`.
            unsafe { std::ptr::write(std::ptr::from_mut(storage).cast::<libc::sockaddr_in6>(), a) };
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

/// Asks for each IPv4 datagram's destination address: `IP_RECVDSTADDR`, the BSDs'
/// `IP_PKTINFO` (`proto_quic.c`, `proto_udp.c`).
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_ip_pktinfo(fd: BorrowedFd<'_>, value: bool) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, i32::from(value))
}

/// Sets or unsets the `IPV6_RECVPKTINFO` socket option.
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_ipv6_recvpktinfo(fd: BorrowedFd<'_>, value: bool) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, i32::from(value))
}

/// `tcp-md5sig` is Linux only in `HAProxy` (`proto_tcp.c`): always refused.
///
/// # Errors
///
/// Always [`io::ErrorKind::Unsupported`].
pub fn set_tcp_md5sig(_fd: BorrowedFd<'_>, _addr: SocketAddr, _key: &[u8]) -> io::Result<()> {
    Err(unsupported("TCP MD5 signature"))
}

/// No socket option sets a TCP MD5 key on the BSDs.
#[must_use]
pub fn probe_tcp_md5sig() -> bool {
    false
}

/// `TCP_SAVE_SYN` is Linux only: turning it off (0) is what there already is.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] for any other mode.
pub fn set_tcp_save_syn(_fd: BorrowedFd<'_>, mode: u8) -> io::Result<()> {
    if mode == 0 {
        Ok(())
    } else {
        Err(unsupported("TCP Save SYN"))
    }
}

/// `TCP_SAVED_SYN` is Linux only.
///
/// # Errors
///
/// Always [`io::ErrorKind::Unsupported`].
pub fn get_saved_syn(_fd: BorrowedFd<'_>, _buf: &mut [u8]) -> io::Result<usize> {
    Err(unsupported("TCP Save SYN"))
}

/// The `TCP_INFO` fields the `fc_*`/`bc_*` fetches read, under Linux's names. `HAProxy` reads
/// the BSDs' `__tcpi_*` fields for the counters (`tcp_get_info`, `src/proto_tcp.c`).
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpInfo {
    pub tcpi_rtt: u32,
    pub tcpi_rttvar: u32,
    pub tcpi_unacked: u32,
    pub tcpi_sacked: u32,
    pub tcpi_lost: u32,
    pub tcpi_retrans: u32,
    pub tcpi_fackets: u32,
    pub tcpi_reordering: u32,
}

/// `getsockopt(fd, IPPROTO_TCP, TCP_INFO)`. `None` when the socket is not TCP or the kernel
/// refuses the read. Any `fd` value is sound, as on Linux.
#[cfg(target_os = "macos")]
#[must_use]
pub fn get_tcp_info(fd: i32) -> Option<TcpInfo> {
    // SAFETY: `tcp_connection_info` is a plain C struct, all zero is a valid state.
    let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_connection_info>() as libc::socklen_t;
    // SAFETY: `info` is valid for `len` bytes and `getsockopt` writes back the length it used.
    if unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_CONNECTION_INFO, (&raw mut info).cast(), &raw mut len) } < 0 {
        return None;
    }
    // Milliseconds here, microseconds on the other systems; no counts of segments in flight.
    Some(TcpInfo {
        tcpi_rtt: info.tcpi_srtt.saturating_mul(1000),
        tcpi_rttvar: info.tcpi_rttvar.saturating_mul(1000),
        ..TcpInfo::default()
    })
}

/// As above, for the BSDs.
#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn get_tcp_info(fd: i32) -> Option<TcpInfo> {
    // <netinet/tcp.h>: 32 on FreeBSD 15, 9 on OpenBSD 8.
    #[cfg(target_os = "freebsd")]
    const TCP_INFO: libc::c_int = 32;
    #[cfg(target_os = "openbsd")]
    const TCP_INFO: libc::c_int = 0x09;
    // SAFETY: `tcp_info` is a plain C struct, all zero is a valid state.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `info` is valid for `len` bytes and `getsockopt` writes back the length it used.
    if unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, TCP_INFO, (&raw mut info).cast(), &raw mut len) } < 0 {
        return None;
    }
    Some(TcpInfo {
        tcpi_rtt: info.tcpi_rtt,
        tcpi_rttvar: info.tcpi_rttvar,
        tcpi_unacked: info.__tcpi_unacked,
        tcpi_sacked: info.__tcpi_sacked,
        tcpi_lost: info.__tcpi_lost,
        tcpi_retrans: info.__tcpi_retrans,
        tcpi_fackets: info.__tcpi_fackets,
        tcpi_reordering: info.__tcpi_reordering,
    })
}

/// `TCP_MAXSEG`, the `mss` of a `bind` line.
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_tcp_maxseg(fd: BorrowedFd<'_>, mss: libc::c_int) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, mss)
}

/// `HAProxy`'s `sock_set_mark`: `SO_USER_COOKIE` on FreeBSD, `SO_RTABLE` (the routing table)
/// on OpenBSD, nothing on macOS. A refused call is ignored, as `HAProxy` does.
pub fn set_mark(fd: i32, mark: i32) {
    #[cfg(target_os = "freebsd")]
    set_int_opt(fd, libc::SOL_SOCKET, libc::SO_USER_COOKIE, mark);
    #[cfg(target_os = "openbsd")]
    set_int_opt(fd, libc::SOL_SOCKET, libc::SO_RTABLE, mark);
    #[cfg(target_os = "macos")]
    let _ = (fd, mark);
}

/// FreeBSD shares a port's connections between sockets only with `SO_REUSEPORT_LB`
/// (`sock_inet_bind_receiver`). OpenBSD has no such option.
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_reuseport_lb(fd: BorrowedFd<'_>) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    return set_int_opt_fd(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT_LB, 1);
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = fd;
        Ok(())
    }
}

/// `<sys/socket.h>`'s `struct accept_filter_arg`.
#[cfg(target_os = "freebsd")]
#[repr(C)]
struct AcceptFilterArg {
    name: [u8; 16],
    arg: [u8; 240],
}

/// `<sys/socket.h>` of FreeBSD.
#[cfg(target_os = "freebsd")]
const SO_ACCEPTFILTER: libc::c_int = 0x1000;

/// `defer-accept`: FreeBSD's `dataready` accept filter (`tcp_enable_listener`), on a socket
/// that is already listening; it needs the `accf_data` module. OpenBSD has nothing like it.
///
/// # Errors
///
/// Returns an error if the kernel refuses the filter, or [`io::ErrorKind::Unsupported`].
pub fn set_tcp_defer_accept(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    {
        let mut arg = AcceptFilterArg { name: [0; 16], arg: [0; 240] };
        arg.name[..9].copy_from_slice(b"dataready");
        let (ptr, len) = if value == 0 {
            (std::ptr::null(), 0)
        } else {
            ((&raw const arg).cast::<libc::c_void>(), std::mem::size_of::<AcceptFilterArg>())
        };
        // SAFETY: `ptr` is null with a zero length, or a live `accept_filter_arg` of `len` bytes.
        let ret = unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, SO_ACCEPTFILTER, ptr, len as libc::socklen_t) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = (fd, value);
        Err(unsupported("deferred accept"))
    }
}

/// `Some(1)` when the socket has an accept filter (FreeBSD); `None` otherwise.
#[must_use]
pub fn get_tcp_defer_accept(fd: BorrowedFd<'_>) -> Option<i32> {
    #[cfg(target_os = "freebsd")]
    {
        let mut arg = AcceptFilterArg { name: [0; 16], arg: [0; 240] };
        let mut len = std::mem::size_of::<AcceptFilterArg>() as libc::socklen_t;
        // SAFETY: `arg` is valid for `len` bytes and `getsockopt` writes back what it used.
        let ret = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, SO_ACCEPTFILTER, (&raw mut arg).cast(), &raw mut len) };
        (ret == 0).then_some(1)
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = fd;
        None
    }
}

/// `tfo` on a listener: FreeBSD's `TCP_FASTOPEN` (an on/off switch); OpenBSD has none.
///
/// # Errors
///
/// Returns an error if the kernel refuses it, or [`io::ErrorKind::Unsupported`].
pub fn set_tcp_fastopen(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    return set_int_opt_fd(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, value);
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = (fd, value);
        Err(unsupported("TCP fast open"))
    }
}

/// The `TCP_FASTOPEN` value (FreeBSD); `None` elsewhere or on a socket that is not TCP.
#[must_use]
pub fn get_tcp_fastopen(fd: BorrowedFd<'_>) -> Option<i32> {
    #[cfg(target_os = "freebsd")]
    return get_int_opt(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN);
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = fd;
        None
    }
}

/// The `transparent` bind option: `IP_BINDANY` (FreeBSD) or `SO_BINDANY` (OpenBSD), as
/// `HAProxy`'s `sock_inet4_make_foreign`. It needs privilege.
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_ip_transparent(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    return set_int_opt_fd(fd, libc::IPPROTO_IP, libc::IP_BINDANY, value);
    #[cfg(target_os = "openbsd")]
    return set_int_opt_fd(fd, libc::SOL_SOCKET, libc::SO_BINDANY, value);
    #[cfg(target_os = "macos")]
    {
        let _ = (fd, value);
        Err(unsupported("transparent binding"))
    }
}

/// The IPv6 form of [`set_ip_transparent`].
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_ipv6_transparent(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    return set_int_opt_fd(fd, libc::IPPROTO_IPV6, libc::IPV6_BINDANY, value);
    #[cfg(target_os = "openbsd")]
    return set_int_opt_fd(fd, libc::SOL_SOCKET, libc::SO_BINDANY, value);
    #[cfg(target_os = "macos")]
    {
        let _ = (fd, value);
        Err(unsupported("transparent binding"))
    }
}

/// Whether [`set_ip_transparent`] is set.
#[must_use]
pub fn get_ip_transparent(fd: BorrowedFd<'_>) -> Option<i32> {
    #[cfg(target_os = "freebsd")]
    return get_int_opt(fd, libc::IPPROTO_IP, libc::IP_BINDANY);
    #[cfg(target_os = "openbsd")]
    return get_int_opt(fd, libc::SOL_SOCKET, libc::SO_BINDANY).map(|v| i32::from(v != 0));
    #[cfg(target_os = "macos")]
    {
        let _ = fd;
        None
    }
}

/// Whether [`set_ipv6_transparent`] is set.
#[must_use]
pub fn get_ipv6_transparent(fd: BorrowedFd<'_>) -> Option<i32> {
    #[cfg(target_os = "freebsd")]
    return get_int_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_BINDANY);
    #[cfg(target_os = "openbsd")]
    return get_int_opt(fd, libc::SOL_SOCKET, libc::SO_BINDANY).map(|v| i32::from(v != 0));
    #[cfg(target_os = "macos")]
    {
        let _ = fd;
        None
    }
}

/// No BSD has a free-bind option apart from the transparent one.
///
/// # Errors
///
/// Always [`io::ErrorKind::Unsupported`].
pub fn set_ip_freebind(_fd: BorrowedFd<'_>, _value: libc::c_int) -> io::Result<()> {
    Err(unsupported("IP free bind"))
}

/// `interface` (`SO_BINDTODEVICE`) is Linux only: the parser refuses it.
///
/// # Errors
///
/// Always [`io::ErrorKind::Unsupported`].
pub fn set_bindtodevice(_fd: BorrowedFd<'_>, _name: &str) -> io::Result<()> {
    Err(unsupported("binding to a device"))
}

/// No socket is bound to a device here.
#[must_use]
pub fn get_bindtodevice(_fd: BorrowedFd<'_>) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};
    use std::os::fd::AsFd;

    #[test]
    fn test_recvmmsg_bounds() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        for m in [b"msg1", b"msg2", b"msg3"] {
            client.send_to(m, server.local_addr().unwrap()).unwrap();
        }
        let mut bufs = [[0u8; 10]; 10];
        let mut cmsgs = [[0u8; 128]; 10];
        let mut msgs: Vec<RecvMsg> = bufs.iter_mut().zip(cmsgs.iter_mut()).map(|(b, c)| RecvMsg::new(b, c)).collect();
        assert_eq!(recvmmsg(server.as_fd(), &mut msgs).unwrap(), 3);
        for (m, want) in msgs.iter().zip([b"msg1", b"msg2", b"msg3"]) {
            assert_eq!((&m.buf[..m.len], m.wire_len), (&want[..], 4));
        }
        assert_eq!(msgs[3].len, 0);
    }

    #[test]
    fn what_has_no_equivalent_is_refused() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = l.as_fd();
        let addr = l.local_addr().unwrap();
        assert!(set_tcp_md5sig(fd, addr, b"k").is_err());
        assert!(!probe_tcp_md5sig());
        assert!(set_tcp_save_syn(fd, 0).is_ok());
        assert!(set_tcp_save_syn(fd, 1).is_err());
        assert!(get_saved_syn(fd, &mut [0; 8]).is_err());
        assert!(set_ip_freebind(fd, 1).is_err());
        assert!(set_bindtodevice(fd, "lo0").is_err());
        assert!(get_bindtodevice(fd).is_none());
    }

    #[test]
    fn tcp_info_reads_a_tcp_socket_only() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(get_tcp_info(l.as_raw_fd()).is_some());
        assert!(get_tcp_info(-1).is_none());
    }

    #[test]
    fn a_built_source_cmsg_reads_back_inside_its_buffer() {
        let v4 = Ipv4Addr::new(192, 0, 2, 7);
        for (src, dst_v6, want) in [
            (IpAddr::V4(v4), false, IpAddr::V4(v4)),
            (IpAddr::V6(v4.to_ipv6_mapped()), false, IpAddr::V4(v4)),
            (IpAddr::V4(v4), true, IpAddr::V6(v4.to_ipv6_mapped())),
        ] {
            let mut space = [0u64; SRC_CMSG_WORDS];
            // SAFETY: an all-zero msghdr is valid.
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            set_src_cmsg(&mut hdr, &mut space, src, dst_v6);
            // `IP_SENDSRCADDR` and `IP_RECVDSTADDR` are one number, so this reads it back. macOS
            // sends the IPv4 one as `IP_PKTINFO`: `tests/it/source_address.rs` covers it.
            if cfg!(target_os = "macos") && want.is_ipv4() {
                continue;
            }
            assert_eq!(extract_dst_addr(&hdr), Some(want));
        }
    }
}
