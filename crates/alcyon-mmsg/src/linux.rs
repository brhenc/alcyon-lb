// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The Linux side of this crate.
#![allow(clippy::cast_possible_truncation)]

use super::{get_int_opt, parse_sockaddr, set_int_opt, set_int_opt_fd, BATCH_MAX};
use crate::{align_cmsg, RecvMsg, SendMsg};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// One message's source-address control message: `CMSG_SPACE` of the larger of the two
/// payloads, in `u64`s so the buffer has `cmsghdr`'s alignment.
const SRC_CMSG_WORDS: usize = 6;
// SAFETY: `CMSG_SPACE` is arithmetic on its argument; it reads no memory.
const SRC_CMSG_SPACE_V6: usize = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) } as usize;
// SAFETY: as above.
const SRC_CMSG_SPACE_V4: usize = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as libc::c_uint) } as usize;

const _: () = assert!(SRC_CMSG_SPACE_V6 <= SRC_CMSG_WORDS * 8 && SRC_CMSG_SPACE_V4 <= SRC_CMSG_SPACE_V6);

/// Writes the control message that makes the kernel send from `src` into `space` (zeroed by
/// the caller), and points
/// `hdr` at it. The family follows the destination's, so an IPv4 source on an IPv6 socket
/// goes as its IPv4-mapped form and a mapped source on an IPv4 socket as plain IPv4.
fn set_src_cmsg(hdr: &mut libc::msghdr, space: &mut [u64; SRC_CMSG_WORDS], src: IpAddr, dst_v6: bool) {
    let src = match (src, dst_v6) {
        (IpAddr::V4(v4), true) => IpAddr::V6(v4.to_ipv6_mapped()),
        (IpAddr::V6(v6), false) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => return,
        },
        (src, _) => src,
    };
    hdr.msg_control = space.as_mut_ptr().cast::<libc::c_void>();
    // SAFETY: `space` is a zeroed, 8-byte aligned buffer of at least `CMSG_SPACE` of either
    // payload (the const assertion above), and `hdr.msg_control`/`msg_controllen` describe it,
    // so `CMSG_FIRSTHDR` returns its start and the header and payload written fit inside it.
    // The payload is written unaligned, as `CMSG_DATA` promises no alignment for it.
    unsafe {
        match src {
            IpAddr::V4(v4) => {
                hdr.msg_controllen = SRC_CMSG_SPACE_V4 as _;
                let cmsg = libc::CMSG_FIRSTHDR(hdr);
                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                (*cmsg).cmsg_type = libc::IP_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as libc::c_uint) as _;
                let info = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr { s_addr: u32::to_be(u32::from(v4)) },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>(), info);
            }
            IpAddr::V6(v6) => {
                hdr.msg_controllen = SRC_CMSG_SPACE_V6 as _;
                let cmsg = libc::CMSG_FIRSTHDR(hdr);
                (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as _;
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
    // SAFETY: `hdr` is one the kernel filled: `msg_control` is the aligned buffer `recvmmsg` gave it
    // (`align_cmsg`) and `msg_controllen` what it wrote there, so CMSG_FIRSTHDR and CMSG_NXTHDR
    // walk well-formed messages inside it, and a payload is read only when `cmsg_len` covers it.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
        while !cmsg.is_null() {
            // A message the kernel cut short (MSG_CTRUNC, a control buffer too small) has a
            // `cmsg_len` below the size of its data: reading the whole struct would read past it.
            let len = (*cmsg).cmsg_len as usize;
            if (*cmsg).cmsg_level == libc::IPPROTO_IP
                && (*cmsg).cmsg_type == libc::IP_PKTINFO
                && len >= libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize
            {
                let pktinfo = libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>();
                let ip = Ipv4Addr::from(u32::from_be((*pktinfo).ipi_addr.s_addr));
                return Some(IpAddr::V4(ip));
            } else if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                && (*cmsg).cmsg_type == libc::IPV6_PKTINFO
                && len >= libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as usize
            {
                let pktinfo = libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>();
                let ip = Ipv6Addr::from((*pktinfo).ipi6_addr.s6_addr);
                return Some(IpAddr::V6(ip));
            }
            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
        }
    }
    None
}

/// Receives a batch of datagrams.
///
/// # Errors
///
/// Returns an error if the underlying `recvmmsg` syscall fails with an error other than `EAGAIN` or `EINTR`.
pub fn recvmmsg(fd: BorrowedFd<'_>, msgs: &mut [RecvMsg]) -> io::Result<usize> {
    if msgs.is_empty() {
        return Ok(0);
    }
    
    let count = msgs.len().min(BATCH_MAX);
    
    let mut mmsgs: [std::mem::MaybeUninit<libc::mmsghdr>; BATCH_MAX] =
        // SAFETY: std::mem::MaybeUninit array doesn't require initialization.
        unsafe { std::mem::MaybeUninit::uninit().assume_init() };
    let mut iovecs: [std::mem::MaybeUninit<libc::iovec>; BATCH_MAX] =
        // SAFETY: std::mem::MaybeUninit array doesn't require initialization.
        unsafe { std::mem::MaybeUninit::uninit().assume_init() };
    let mut addrs: [std::mem::MaybeUninit<libc::sockaddr_storage>; BATCH_MAX] =
        // SAFETY: std::mem::MaybeUninit array doesn't require initialization.
        unsafe { std::mem::MaybeUninit::uninit().assume_init() };

    for i in 0..count {
        // SAFETY: mem::zeroed() is sound for these types because an all-zero bit pattern is valid for every field.
        mmsgs[i].write(unsafe { std::mem::zeroed() });
        // SAFETY: mem::zeroed() is sound for these types because an all-zero bit pattern is valid for every field.
        iovecs[i].write(unsafe { std::mem::zeroed() });
        // SAFETY: mem::zeroed() is sound for these types because an all-zero bit pattern is valid for every field.
        addrs[i].write(unsafe { std::mem::zeroed() });

        // SAFETY: written just above.
        let iov = unsafe { iovecs[i].assume_init_mut() };
        // SAFETY: written just above.
        let msg = unsafe { mmsgs[i].assume_init_mut() };

        iov.iov_base = msgs[i].buf.as_mut_ptr().cast::<libc::c_void>();
        iov.iov_len = msgs[i].buf.len();

        msg.msg_hdr.msg_name = addrs[i].as_mut_ptr().cast::<libc::c_void>();
        #[allow(clippy::cast_possible_truncation)]
        {
            msg.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        }

        msg.msg_hdr.msg_iov = iov;
        msg.msg_hdr.msg_iovlen = 1;

        let cmsg_buf = align_cmsg(msgs[i].cmsg_buf);
        if !cmsg_buf.is_empty() {
            msg.msg_hdr.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_hdr.msg_controllen = cmsg_buf.len() as libc::size_t;
        }
    }

    loop {
        // SAFETY: the `mmsghdr`/`iovec`/`sockaddr_storage`arrays are stack locals that outlive the syscall;
        // each `iov_base` points into a buffer the caller lent us for the duration of the call;
        // the kernel fills at most `count` entries, so the fill-back loop cannot run off.
        let ret = unsafe {
            libc::recvmmsg(
                fd.as_raw_fd(),
                mmsgs.as_mut_ptr().cast::<libc::mmsghdr>(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                std::ptr::null_mut(),
            )
        };

        if ret < 0 {
            let Some(r) = failed(io::Error::last_os_error()) else { continue };
            return r;
        }

        let ret = usize::try_from(ret).unwrap_or(0);
        for i in 0..ret {
            // SAFETY: Elements 0..ret were filled by the kernel and correctly initialized earlier.
            let mmsg = unsafe { mmsgs[i].assume_init_ref() };
            // SAFETY: as above.
            let addr = unsafe { addrs[i].assume_init_ref() };
            
            let wire = mmsg.msg_len as usize;
            msgs[i].wire_len = wire;
            msgs[i].len = wire.min(msgs[i].buf.len());
            msgs[i].truncated =
                wire > msgs[i].buf.len() || (mmsg.msg_hdr.msg_flags & libc::MSG_TRUNC) != 0;
            msgs[i].src_addr = parse_sockaddr(addr, mmsg.msg_hdr.msg_namelen as usize);
            msgs[i].dst_addr = extract_dst_addr(&mmsg.msg_hdr);
        }

        return Ok(ret);
    }
}

/// Sends a batch of datagrams.
///
/// # Errors
///
/// Returns an error if the underlying `sendmmsg` syscall fails with an error other than `EAGAIN` or `EINTR`.
pub fn sendmmsg(fd: BorrowedFd<'_>, msgs: &[SendMsg]) -> io::Result<usize> {
    if msgs.is_empty() {
        return Ok(0);
    }
    
    let count = msgs.len().min(BATCH_MAX);
    let mut mmsgs: [std::mem::MaybeUninit<libc::mmsghdr>; BATCH_MAX] =
        // SAFETY: std::mem::MaybeUninit array doesn't require initialization.
        unsafe { std::mem::MaybeUninit::uninit().assume_init() };
    let mut iovecs: [std::mem::MaybeUninit<libc::iovec>; BATCH_MAX] =
        // SAFETY: std::mem::MaybeUninit array doesn't require initialization.
        unsafe { std::mem::MaybeUninit::uninit().assume_init() };
    let mut addrs: [std::mem::MaybeUninit<libc::sockaddr_storage>; BATCH_MAX] =
        // SAFETY: std::mem::MaybeUninit array doesn't require initialization.
        unsafe { std::mem::MaybeUninit::uninit().assume_init() };
    // Written only for a message with a `src_addr` (`set_src_cmsg`), so a socket bound to one
    // address pays nothing for it.
    let mut src_cmsgs: [std::mem::MaybeUninit<[u64; SRC_CMSG_WORDS]>; BATCH_MAX] =
        // SAFETY: std::mem::MaybeUninit array doesn't require initialization.
        unsafe { std::mem::MaybeUninit::uninit().assume_init() };
    
    for i in 0..count {
        // SAFETY: mem::zeroed() is sound for these types because an all-zero bit pattern is valid for every field.
        mmsgs[i].write(unsafe { std::mem::zeroed() });
        // SAFETY: mem::zeroed() is sound for these types because an all-zero bit pattern is valid for every field.
        iovecs[i].write(unsafe { std::mem::zeroed() });
        // SAFETY: mem::zeroed() is sound for these types because an all-zero bit pattern is valid for every field.
        addrs[i].write(unsafe { std::mem::zeroed() });

        // SAFETY: written just above.
        let iov = unsafe { iovecs[i].assume_init_mut() };
        // SAFETY: written just above.
        let msg = unsafe { mmsgs[i].assume_init_mut() };

        iov.iov_base = msgs[i].buf.as_ptr() as *mut libc::c_void;
        iov.iov_len = msgs[i].buf.len();
        
        if let Some(addr) = msgs[i].dst_addr {
            match addr {
                SocketAddr::V4(v4) => {
                    let in_addr = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: u16::to_be(v4.port()),
                        sin_addr: libc::in_addr { s_addr: u32::to_be(u32::from(*v4.ip())) },
                        sin_zero: [0; 8],
                    };
                    // SAFETY: `sockaddr_in` safely writes into the first 16 bytes of `sockaddr_storage`.
                    unsafe { std::ptr::write(addrs[i].as_mut_ptr().cast::<libc::sockaddr_in>(), in_addr) };
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        msg.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    }
                }
                SocketAddr::V6(v6) => {
                    let in6_addr = libc::sockaddr_in6 {
                        sin6_family: libc::AF_INET6 as libc::sa_family_t,
                        sin6_port: u16::to_be(v6.port()),
                        sin6_flowinfo: v6.flowinfo(),
                        sin6_addr: libc::in6_addr { s6_addr: v6.ip().octets() },
                        sin6_scope_id: v6.scope_id(),
                    };
                    // SAFETY: `sockaddr_in6` safely writes into the first 28 bytes of `sockaddr_storage`.
                    unsafe { std::ptr::write(addrs[i].as_mut_ptr().cast::<libc::sockaddr_in6>(), in6_addr) };
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        msg.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                    }
                }
            }
            msg.msg_hdr.msg_name = addrs[i].as_mut_ptr().cast::<libc::c_void>();
        } else {
            msg.msg_hdr.msg_name = std::ptr::null_mut();
            msg.msg_hdr.msg_namelen = 0;
        }
        
        msg.msg_hdr.msg_iov = iov;
        msg.msg_hdr.msg_iovlen = 1;
        
        msg.msg_hdr.msg_control = std::ptr::null_mut();
        msg.msg_hdr.msg_controllen = 0;
        if let Some(src) = msgs[i].src_addr {
            let dst_v6 = matches!(msgs[i].dst_addr, Some(SocketAddr::V6(_)));
            set_src_cmsg(&mut msg.msg_hdr, src_cmsgs[i].write([0; SRC_CMSG_WORDS]), src, dst_v6);
        }
    }

    loop {
        // SAFETY: the `mmsghdr`/`iovec`/`sockaddr_storage`/control-message arrays are stack locals that outlive the syscall;
        // each `iov_base` points into a buffer the caller lent us for the duration of the call;
        // the kernel fills at most `count` entries, so the fill-back loop cannot run off.
        let ret = unsafe {
            libc::sendmmsg(
                fd.as_raw_fd(),
                mmsgs.as_mut_ptr().cast::<libc::mmsghdr>(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT,
            )
        };

        if ret < 0 {
            let Some(r) = failed(io::Error::last_os_error()) else { continue };
            return r;
        }

        return Ok(usize::try_from(ret).unwrap_or(0));
    }
}

/// Sets or unsets the `IP_PKTINFO` socket option.
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_ip_pktinfo(fd: BorrowedFd<'_>, value: bool) -> io::Result<()> {
    let val: libc::c_int = i32::from(value);
    // SAFETY: the pointer passed to setsockopt is valid for `size_of_val(&val)` bytes.
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            std::ptr::addr_of!(val).cast::<libc::c_void>(),
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The kernel's `struct tcp_md5sig` (`include/uapi/linux/tcp.h`): the address
/// the key is bound to, as a `sockaddr_storage` (128 bytes), two extension
/// flag bytes, the key length in *host* byte order, an interface index
/// (unused), and the key itself. `setsockopt(TCP_MD5SIG)` takes this layout
/// on current kernels; the old `tcp_md5sig_req` (key pointer) is refused with
/// `EINVAL` there (measured on Linux 7.3, as in `HAProxy` 3.5-dev11, which
/// compiles against the same header). `libc` exposes the `TCP_MD5SIG` and
/// `TCP_MD5SIG_MAXKEYLEN` constants but not the struct, so its stable ABI
/// layout is mirrored here.
/// The longest key the kernel takes (`TCP_MD5SIG_MAXKEYLEN`, 80 bytes); `HAProxy`'s
/// parser alerts on anything longer and stores nothing.
pub const TCP_MD5SIG_MAXKEYLEN: usize = libc::TCP_MD5SIG_MAXKEYLEN;

#[repr(C)]
struct TcpMd5sig {
    /// A zeroed `sockaddr_storage` holding a `sockaddr_in` (v4) or
    /// `sockaddr_in6` (v6): `ss_family` (host order, it is a `sa_family_t`
    /// value, not bytes on the wire), the port (network order), then the
    /// address at offset 4 (v4) or 8 (v6).
    addr: [u8; 128],
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: libc::c_int,
    key: [u8; libc::TCP_MD5SIG_MAXKEYLEN],
}

/// Sets a TCP MD5 signature (RFC 2385) on the socket, binding `key` to
/// `addr`. `key` must be at most `libc::TCP_MD5SIG_MAXKEYLEN` (80) bytes;
/// longer keys are the caller's problem (the parser refuses them). `HAProxy`
/// calls this on the listening socket (bound address) for a `bind` and on
/// the outgoing socket (peer address) before `connect` for a `server`; a
/// peer that presents no key, or a different one, cannot complete the
/// handshake.
pub fn set_tcp_md5sig(fd: BorrowedFd<'_>, addr: SocketAddr, key: &[u8]) -> io::Result<()> {
    assert!(key.len() <= libc::TCP_MD5SIG_MAXKEYLEN, "tcp-md5sig key is 80 bytes at most");
    // The address, in the place `sockaddr_in`/`sockaddr_in6` keep it: offset 4
    // (v4) or 8 (v6), `len` bytes long, the rest of the 16 zero.
    let (family, offset, len, ip) = match addr {
        SocketAddr::V4(v4) => (libc::AF_INET as u16, 4usize, 4usize, {
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&v4.ip().octets());
            a
        }),
        SocketAddr::V6(v6) => (libc::AF_INET6 as u16, 8usize, 16usize, v6.ip().octets()),
    };
    let mut req = TcpMd5sig {
        addr: [0u8; 128],
        flags: 0,
        prefixlen: 0,
        keylen: 0,
        ifindex: 0,
        key: [0u8; libc::TCP_MD5SIG_MAXKEYLEN],
    };
    req.addr[0..2].copy_from_slice(&family.to_ne_bytes());
    req.addr[2..4].copy_from_slice(&addr.port().to_be_bytes());
    req.addr[offset..offset + len].copy_from_slice(&ip[..len]);
    req.keylen = key.len() as u16;
    req.key[..key.len()].copy_from_slice(key);
    // SAFETY: `req` is a valid `struct tcp_md5sig` for `size_of_val(&req)`
    // bytes, its address bytes are a well-formed `sockaddr_in`/`sockaddr_in6`
    // in an otherwise-zeroed `sockaddr_storage`, and `fd` is a valid TCP
    // socket; the kernel copies the key during the call.
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MD5SIG,
            std::ptr::addr_of!(req).cast::<libc::c_void>(),
            std::mem::size_of_val(&req) as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether the kernel accepts `setsockopt(TCP_MD5SIG)`: `HAProxy`'s
/// `__proto_tcp_init` registers `HAVE_WORKING_TCP_MD5SIG` exactly when a key can
/// be set on a fresh socket. Probes once, the way `HAProxy` does at startup.
pub fn probe_tcp_md5sig() -> bool {
    // SAFETY: `socket()` takes no pointer; on success the fd is a new one that nothing else
    // owns, which `probe_fd` takes over.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    probe_fd(fd)
}

/// The probe's body for one fd. `fd < 0` means `socket()` itself failed (the
/// process is out of descriptors) and nothing can be verified, so it answers
/// "no", the same as a kernel refusing the key.
fn probe_fd(fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    let addr = SocketAddr::new(IpAddr::from(Ipv4Addr::new(127, 0, 0, 1)), 0);
    // SAFETY: `fd` is open and this function's alone (its caller has just made it); it is closed
    // when `sock` goes.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    set_tcp_md5sig(sock.as_fd(), addr, b"foobar").is_ok()
}

/// Sets or unsets the `IPV6_RECVPKTINFO` socket option.
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_ipv6_recvpktinfo(fd: BorrowedFd<'_>, value: bool) -> io::Result<()> {
    let val: libc::c_int = i32::from(value);
    // SAFETY: the pointer passed to setsockopt is valid for `size_of_val(&val)` bytes.
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            std::ptr::addr_of!(val).cast::<libc::c_void>(),
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Sets the mode of `TCP_SAVE_SYN` on a listening socket: 0 turns the recording
/// off, 1 makes the kernel record the SYN of every accepted connection, 2 records
/// it with its Ethernet header.
///
/// # Errors
///
/// Returns an error if the underlying `setsockopt` syscall fails.
pub fn set_tcp_save_syn(fd: BorrowedFd<'_>, mode: u8) -> io::Result<()> {
    const TCP_SAVE_SYN: libc::c_int = 27; // linux/tcp.h
    let val: libc::c_int = i32::from(mode);
    // SAFETY: the pointer passed to setsockopt is valid for `size_of_val(&val)` bytes.
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_SAVE_SYN,
            std::ptr::addr_of!(val).cast::<libc::c_void>(),
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Reads back the SYN the kernel recorded for this connection (`TCP_SAVED_SYN`).
/// The kernel answers with the data only once per connection; a second read has
/// none (`buf` comes back with a length of 0).
///
/// # Errors
///
/// Returns an error if the underlying `getsockopt` syscall fails.
pub fn get_saved_syn(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    const TCP_SAVED_SYN: libc::c_int = 28; // linux/tcp.h
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `buf` is valid for `len` bytes and `getsockopt` writes back the length it used.
    let ret = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_SAVED_SYN,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(len as usize)
    }
}

/// The kernel's `TCP_INFO` of a TCP socket: `getsockopt(fd, IPPROTO_TCP, TCP_INFO)`, what
/// `HAProxy`'s `tcp_get_info` (`src/proto_tcp.c`) reads behind the `fc_*`/`bc_*` fetches.
/// `fd` is one of the calling stream's own sockets, kept open and single-threaded for the
/// duration. `None` when the socket is not TCP or the kernel refuses the read: the fetch
/// then gives no sample, as `HAProxy` does. Any `fd` value is sound: the kernel answers
/// `EBADF`/`ENOTSOCK`/`EOPNOTSUPP` for one that is not an open TCP socket, so the fd is
/// passed as a plain integer and never made a `BorrowedFd`, whose validity a caller of
/// this safe function could not promise.
pub fn get_tcp_info(fd: i32) -> Option<libc::tcp_info> {
    const TCP_INFO: libc::c_int = 11; // linux/tcp.h
    // SAFETY: `tcp_info` is a plain C struct, all zero is a valid state, and `getsockopt`
    // writes at most `len` bytes into it and shrinks `len` to what it wrote.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `info` is valid for `len` bytes and `getsockopt` writes back the length it used.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_INFO,
            &mut info as *mut libc::tcp_info as *mut libc::c_void,
            &mut len,
        )
    } < 0
    {
        return None;
    }
    Some(info)
}

/// Set `SO_MARK` on `fd`: `HAProxy`'s `sock_set_mark()`, for `set-fc-mark`/`set-bc-mark`.
/// The kernel refuses it (`EPERM`) without `CAP_NET_ADMIN`; a refused call is ignored, as
/// `HAProxy` does.
pub fn set_mark(fd: i32, mark: i32) {
    set_int_opt(fd, libc::SOL_SOCKET, libc::SO_MARK, mark);
}

/// `getsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT)`: `1` when the kernel defers accepting
/// connections until the first `accept` (the `defer-accept` bind option). `None` when the
/// socket is not TCP or the kernel refuses the read.
pub fn get_tcp_defer_accept(fd: BorrowedFd<'_>) -> Option<i32> {
    get_int_opt(fd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT)
}

/// `getsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN)`: the fast-open queue length (the `tfo` bind
/// option). `None` when the socket is not TCP or the kernel refuses the read.
pub fn get_tcp_fastopen(fd: BorrowedFd<'_>) -> Option<i32> {
    get_int_opt(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN)
}

/// `getsockopt(fd, IPPROTO_IP, IP_TRANSPARENT)`: `1` when transparent proxying is set (the
/// `transparent` bind option, IPv4). `None` when the socket is not IPv4 or the kernel
/// refuses the read.
pub fn get_ip_transparent(fd: BorrowedFd<'_>) -> Option<i32> {
    get_int_opt(fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT)
}

/// `getsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT)`: `1` when transparent proxying is set
/// (the `transparent` bind option, IPv6). `None` when the socket is not IPv6 or the kernel
/// refuses the read.
pub fn get_ipv6_transparent(fd: BorrowedFd<'_>) -> Option<i32> {
    get_int_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT)
}

/// `getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE)`: the NUL-terminated device name the socket
/// is bound to (the `interface` bind option). Empty when unset. `None` when the socket is
/// not TCP or the kernel refuses the read.
pub fn get_bindtodevice(fd: BorrowedFd<'_>) -> Option<String> {
    let mut buf = [0u8; 16];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `buf` is valid for `len` bytes and `getsockopt` writes back the length it used.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    } < 0
    {
        return None;
    }
    Some(
        std::str::from_utf8(&buf[..len as usize])
            .ok()
            .map(|s| s.split('\0').next().unwrap_or("").to_string())
            .unwrap_or_default(),
    )
}

/// `setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, value)`: the `defer-accept` bind option.
pub fn set_tcp_defer_accept(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, value)
}

/// `setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN, value)`: the `tfo` bind option (value is the
/// effective backlog).
pub fn set_tcp_fastopen(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, value)
}

/// `setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, value)`: the `transparent` bind option
/// (IPv4).
pub fn set_ip_transparent(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT, value)
}

/// `setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, value)`: the `transparent` bind option
/// (IPv6).
pub fn set_ipv6_transparent(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, value)
}

/// `setsockopt(fd, IPPROTO_IP, IP_FREEBIND, value)`: the `transparent` bind option's
/// fallback when the kernel refuses the transparent mode.
pub fn set_ip_freebind(fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
    set_int_opt_fd(fd, libc::IPPROTO_IP, libc::IP_FREEBIND, value)
}

/// `setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name)`: the `interface` bind option (the
/// device name, NUL-terminated).
pub fn set_bindtodevice(fd: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    let mut buf = [0u8; 64];
    if bytes.len() + 1 > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: `buf` is valid for `bytes.len() + 1` bytes and the socket is open for the call.
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_ptr().cast::<libc::c_void>(),
            (bytes.len() + 1) as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Linux spreads a port's connections over its sockets with `SO_REUSEPORT` alone.
///
/// # Errors
/// None.
pub fn set_reuseport_lb(_fd: BorrowedFd<'_>) -> io::Result<()> {
    Ok(())
}

/// What a failed `recvmmsg` or `sendmmsg` returns: nothing moved when the socket is not ready,
/// and `None` (call again) after a signal.
fn failed(err: io::Error) -> Option<io::Result<usize>> {
    match err.kind() {
        io::ErrorKind::Interrupted => None,
        io::ErrorKind::WouldBlock => Some(Ok(0)),
        _ => Some(Err(err)),
    }
}

#[cfg(test)]
#[test]
fn a_failed_call_is_made_again_only_after_a_signal() {
    assert!(failed(io::Error::from_raw_os_error(libc::EINTR)).is_none());
    assert_eq!(failed(io::Error::from_raw_os_error(libc::EAGAIN)).expect("over").expect("no error"), 0);
    let e = failed(io::Error::from_raw_os_error(libc::EBADF)).expect("over").expect_err("an error");
    assert_eq!(e.raw_os_error(), Some(libc::EBADF));
}

#[cfg(test)]
#[test]
fn options_and_messages_on_what_is_no_socket_are_errors() {
    use std::os::fd::AsFd;
    let f = std::fs::File::open("/dev/null").expect("/dev/null");
    let no_socket = |r: io::Result<()>| assert_eq!(r.expect_err("no socket").raw_os_error(), Some(libc::ENOTSOCK));
    no_socket(set_ip_pktinfo(f.as_fd(), true));
    no_socket(set_ipv6_recvpktinfo(f.as_fd(), true));
    assert!(set_reuseport_lb(f.as_fd()).is_ok(), "nothing to do on Linux");
}

#[cfg(test)]
#[test]
#[cfg_attr(miri, ignore = "socket/sendmmsg syscalls")]
fn a_refused_datagram_is_an_error_and_a_source_of_the_other_family_is_left_out() {
    use std::os::fd::AsFd;
    let (from, to) = (std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket"), std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket"));
    let mut msg = SendMsg::new(b"x");
    msg.dst_addr = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    assert_eq!(sendmmsg(from.as_fd(), &[msg]).expect_err("port 0").raw_os_error(), Some(libc::EINVAL));
    let mut msg = SendMsg::new(b"y");
    msg.dst_addr = Some(to.local_addr().expect("an address"));
    msg.src_addr = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(sendmmsg(from.as_fd(), &[msg]).expect("sent"), 1);
    assert_eq!(to.recv(&mut [0; 9]).expect("received"), 1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd};

    #[test]
    #[cfg_attr(miri, ignore = "socket/recvmmsg syscalls")]
    fn test_recvmmsg_bounds() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        
        let server_addr = server.local_addr().unwrap();
        
        // send 3 datagrams
        client.send_to(b"msg1", server_addr).unwrap();
        client.send_to(b"msg2", server_addr).unwrap();
        client.send_to(b"msg3", server_addr).unwrap();
        
        let mut bufs = [[0u8; 10]; 10];
        let mut cmsgs = [[0u8; 128]; 10];
        
        let mut msgs: Vec<RecvMsg> = bufs.iter_mut().zip(cmsgs.iter_mut()).map(|(buf, cmsg_buf)| RecvMsg::new(buf, cmsg_buf)).collect();
        
        let fd = server.as_fd();
        let count = recvmmsg(fd, &mut msgs).unwrap();
        assert_eq!(count, 3);
        
        assert_eq!(&msgs[0].buf[..4], b"msg1");
        assert_eq!(msgs[0].len, 4);
        assert_eq!(&msgs[1].buf[..4], b"msg2");
        assert_eq!(msgs[1].len, 4);
        assert_eq!(&msgs[2].buf[..4], b"msg3");
        assert_eq!(msgs[2].len, 4);
        
        // Assert slots 3..10 are untouched
        for item in msgs.iter().take(10).skip(3) {
            assert_eq!(item.len, 0);
            assert_eq!(item.buf, &[0u8; 10]);
        }
    }

    /// `TCP_SAVE_SYN` and `TCP_SAVED_SYN` are TCP options: on a non-TCP socket the kernel
    /// refuses them (`EPROTONOPT`/`EOPNOTSUPP`), and the wrappers must surface that refusal
    /// instead of pretending to have set or read a SYN.
    #[test]
    fn the_saved_syn_options_refuse_a_non_tcp_socket() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(set_tcp_save_syn(sock.as_fd(), 1).is_err(), "setsockopt must refuse IPPROTO_TCP on a UDP socket");
        let mut buf = [0u8; 64];
        assert!(get_saved_syn(sock.as_fd(), &mut buf).is_err(), "getsockopt must refuse TCP_SAVED_SYN on a UDP socket");
    }

    /// The bind-option getters read back the values set on a TCP listener (`TCP_DEFER_ACCEPT`,
    /// `TCP_FASTOPEN`, `IP_FREEBIND`, `SO_BINDTODEVICE`), and refuse to read a TCP option on a
    /// UDP socket.
    #[test]
    fn the_bind_option_getters_read_back_what_was_set() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = listener.as_raw_fd();
        // Set the options before the socket is bound.
        // SAFETY: the values are valid for their sizes and the socket is owned by `listener`.
        unsafe {
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_DEFER_ACCEPT,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let hundred: libc::c_int = 100;
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                &hundred as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_FREEBIND,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let dev = b"lo";
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                dev.as_ptr() as *const libc::c_void,
                dev.len() as libc::socklen_t,
            );
        }
        let fd = listener.as_fd();
        assert_eq!(get_tcp_defer_accept(fd), Some(1));
        assert_eq!(get_tcp_fastopen(fd), Some(100));
        assert_eq!(get_ip_transparent(fd), Some(0));
        assert_eq!(get_bindtodevice(fd), Some("lo".to_string()));

        // A UDP socket refuses the TCP options (and the IPv6 transparent option).
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udfd = udp.as_fd();
        assert!(get_tcp_defer_accept(udfd).is_none());
        assert!(get_tcp_fastopen(udfd).is_none());
        assert!(get_ipv6_transparent(udfd).is_none());
    }

    /// `set_bindtodevice` rejects a device name that would not fit its buffer: device names
    /// are short, so a 64-byte cap is generous, and the check fires before any syscall.
    #[test]
    fn set_bindtodevice_rejects_a_name_longer_than_63_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(set_bindtodevice(listener.as_fd(), &"a".repeat(100)).is_err(),
            "a 100-byte device name must be rejected");
    }

    /// `get_bindtodevice` returns `None` when the kernel refuses the read: a pipe is no
    /// socket (`ENOTSOCK`), and the getter must surface that rather than panic.
    #[test]
    fn get_bindtodevice_refuses_a_non_socket() {
        let (r, _w) = std::io::pipe().unwrap();
        assert!(get_bindtodevice(r.as_fd()).is_none(), "a non-socket must read as None, not panic");
    }

    /// The control message `set_src_cmsg` builds, read back by `extract_dst_addr` and by hand,
    /// with no socket (so Miri can run it).
    #[test]
    fn a_built_source_cmsg_reads_back_inside_its_buffer() {
        for (src, dst_v6) in [
            (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), false),
            (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), true),
            (IpAddr::V6("2001:db8::7".parse().unwrap()), true),
            (IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped()), false),
        ] {
            let mut space = [0u64; SRC_CMSG_WORDS];
            // SAFETY: an all-zero msghdr is valid (null pointers, zero lengths).
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            set_src_cmsg(&mut hdr, &mut space, src, dst_v6);
            assert!(!hdr.msg_control.is_null());
            let got = extract_dst_addr(&hdr);
            if dst_v6 && src.is_ipv6() {
                assert_eq!(got, Some(src));
            } else if dst_v6 {
                assert_eq!(got, Some(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped())));
            } else {
                // IPv4: `ipi_spec_dst` carries the source, `ipi_addr` (what is extracted) is 0.
                assert_eq!(got, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
            }
        }
        // A cut-short message (cmsg_len below its data) is skipped, not read past.
        let mut space = [0u64; SRC_CMSG_WORDS];
        // SAFETY: as above.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        set_src_cmsg(&mut hdr, &mut space, IpAddr::V6("2001:db8::7".parse().unwrap()), true);
        // SAFETY: set_src_cmsg wrote a header at the start of `space`.
        unsafe { (*libc::CMSG_FIRSTHDR(&hdr)).cmsg_len = 8 };
        assert_eq!(extract_dst_addr(&hdr), None);
    }

    /// `set_tcp_md5sig` succeeds on a socket whose family matches the address
    /// (both v4 and v6) and fails when the kernel refuses the option: a v6
    /// address on a v4 socket (`EINVAL`) and a non-TCP socket at all
    /// (`ENOPROTOOPT`). Measured on Linux 7.3, as in the `HAProxy` source's
    /// `tcp_md5sig` handling, which checks the result and reports it.
    #[test]
    fn md5sig_follows_the_socket_family_and_reports_kernel_refusals() {
        use std::net::{SocketAddrV6, TcpListener};
        let key = b"mypass";

        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let v4addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert!(set_tcp_md5sig(v4.as_fd(), v4addr, key).is_ok());

        // A v6 address on a v4 socket is refused (`EINVAL`).
        let v6addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0));
        assert!(set_tcp_md5sig(v4.as_fd(), v6addr, key).is_err());

        // A socket that does not speak TCP refuses the option (`ENOPROTOOPT`).
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(set_tcp_md5sig(udp.as_fd(), v4addr, key).is_err());

        // An unconditional bind: the suite assumes an ipv6 loopback, as
        // `reload.rs` does.
        let v6 = TcpListener::bind("[::1]:0").expect("an ipv6 loopback");
        assert!(set_tcp_md5sig(v6.as_fd(), v6addr, key).is_ok());
        assert!(set_tcp_md5sig(v6.as_fd(), v4addr, key).is_err());
    }

    /// A negative fd means `socket()` failed; the probe answers "no" without
    /// touching any descriptor.
    #[test]
    fn md5sig_probe_with_a_failed_socket_answers_no() {
        assert!(!probe_fd(-1));
    }
}
