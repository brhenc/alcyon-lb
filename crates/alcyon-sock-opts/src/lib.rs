// SPDX-License-Identifier: GPL-2.0-or-later
// Socket options for the `set-*-tos` and `set-*-mark` actions.
//
// Wraps the `setsockopt(2)` calls that HAProxy makes through `sock_set_tos()`
// (`include/haproxy/sock.h`) and `sock_set_mark()`. This is the one place in the Alcyon
// runtime that needs `unsafe`: the runtime forbids `unsafe_code`, and rustix does not expose
// `SO_MARK` (or a family-agnostic TOS setter).
#![allow(unsafe_code)]

use std::net::SocketAddr;

/// Set `IP_TOS` (IPv4) or `IPV6_TCLASS` (IPv6) on `fd`, matching HAProxy's `sock_set_tos()`.
/// The value is passed as an `int` (the kernel takes the low eight bits and clears the ECN
/// bits, so e.g. `300` reads back as `44` and `-1` as `252`). A missing address is a no-op.
/// A failed `setsockopt` is ignored (no error to the client, no log), as HAProxy does.
pub fn set_tos(fd: i32, addr: Option<SocketAddr>, tos: i32) {
    // HAProxy's `sock_set_tos()`: the address family picks the option — IPv4 uses `IP_TOS`,
    // IPv6 (including v4-mapped) uses `IPV6_TCLASS`; a missing address is a no-op.
    let (level, opt) = match addr {
        Some(SocketAddr::V6(_)) => (libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        Some(SocketAddr::V4(_)) => (libc::IPPROTO_IP, libc::IP_TOS),
        None => return,
    };
    // SAFETY: `fd` is a valid socket descriptor and we pass a correctly-sized integer value.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &tos as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

/// Set `SO_MARK` on `fd`, matching HAProxy's `sock_set_mark()`. Setting `SO_MARK` needs
/// `CAP_NET_ADMIN`; without it the kernel refuses with `EPERM`. A failed `setsockopt` is
/// ignored (no error to the client, no log), as HAProxy does.
pub fn set_mark(fd: i32, mark: i32) {
    // SAFETY: `fd` is a valid socket descriptor and we pass a correctly-sized integer value.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}
