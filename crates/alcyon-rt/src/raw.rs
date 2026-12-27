// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/raw_sock.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `raw_sock`: the null transport. Bytes pass through untouched.

use rustix::io::Errno;
use rustix::net::{
    self, AddressFamily, Ipv4Addr, Ipv6Addr, SocketAddrAny, SocketAddrV4, SocketAddrV6, SocketType,
};
use crate::sock::SocketFlags;
use std::cell::Cell;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Set the `IP_TOS` option on `fd` (`HAProxy`'s `conn_set_tos`/`sock_set_tos`, i.e. `set-fc-tos`/
/// `set-bc-tos`): `IP_TOS` for an IPv4 socket, `IPV6_TCLASS` for an IPv6 one; a socket whose
/// family is unknown (`addr` is `None`) is left alone. `HAProxy` passes the value to the kernel
/// unmodified: it clears the two ECN bits and, for `IP_TOS`, keeps the low eight bits. A failed
/// `setsockopt` is ignored, as `HAProxy` does. `fd` is the raw socket descriptor.
pub fn set_tos(fd: i32, addr: Option<SocketAddr>, tos: i32) {
    if let Some(a) = addr {
        alcyon_mmsg::set_tos(fd, a.is_ipv6(), tos);
    }
}

/// Set the `SO_MARK` option on `fd` (`HAProxy`'s `conn_set_mark`/`sock_set_mark`, i.e.
/// `set-fc-mark`/`set-bc-mark`). Without `CAP_NET_ADMIN` the kernel refuses it (`EPERM`); a
/// refused `setsockopt` is ignored, as `HAProxy` does. `fd` is the raw socket descriptor.
pub fn set_mark(fd: i32, mark: i32) {
    alcyon_mmsg::set_mark(fd, mark);
}

/// Outcome of a transport read or write.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Io {
    /// Moved `n` bytes.
    Done(usize),
    /// Not ready. The caller must wait for readiness rather than retry.
    WouldBlock,
    /// The peer shut down its write side (clean EOF / FIN).
    Eof,
    /// The peer closed, reset, or the connection failed.
    Closed,
}

thread_local! {
    static READS: Cell<u64> = const { Cell::new(0) };
    static READS_BLOCKED: Cell<u64> = const { Cell::new(0) };
    static WRITES: Cell<u64> = const { Cell::new(0) };
}

/// Write syscalls [`send`] has made on this thread. A response that leaves in several
/// writes when one would do costs a syscall each, and on a client that waits for the whole
/// response, a delayed-ACK round trip for the segments Nagle holds back (T186).
#[must_use]
pub fn write_counters() -> u64 {
    WRITES.with(Cell::get)
}

/// Read syscalls [`recv`] has made on this thread, and how many of them the kernel
/// answered with `EAGAIN`: a read made before the poller said there was anything to
/// read. `HAProxy` makes almost none of the second kind (`fd_cant_recv`); the counts are
/// how a test holds Alcyon to that.
#[must_use]
pub fn read_counters() -> (u64, u64) {
    (READS.with(Cell::get), READS_BLOCKED.with(Cell::get))
}

/// Reads into `buf`.
///
/// `EAGAIN` becomes [`Io::WouldBlock`] rather than an error, `Ok(0)` becomes [`Io::Eof`],
/// and a peer reset becomes [`Io::Closed`]. Both are ordinary control flow for a proxy:
/// a client vanishing mid-request is normal traffic, not an exceptional condition, and
/// treating it as an error would mean every call site distinguishing it again.
///
/// # Errors
/// Propagates genuinely unexpected failures.
/// Reads what is queued on `fd` without consuming it (`MSG_PEEK`). For the bytes that
/// come before a protocol another layer owns: a PROXY header ahead of a TLS handshake
/// is parsed from a peek, then exactly its length is taken with [`recv`], so not one
/// byte of the ClientHello behind it is read away from rustls.
///
/// # Errors
/// Socket errors other than the ones [`Io`] stands for.
pub fn peek(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Io> {
    if buf.is_empty() {
        return Ok(Io::Done(0));
    }
    match net::recv(fd, buf, net::RecvFlags::PEEK | net::RecvFlags::DONTWAIT) {
        Ok(0) => Ok(Io::Eof),
        Ok(n) => Ok(Io::Done(n)),
        Err(Errno::AGAIN | Errno::INTR) => Ok(Io::WouldBlock),
        Err(Errno::CONNRESET | Errno::PIPE | Errno::NOTCONN | Errno::TIMEDOUT) => Ok(Io::Closed),
        Err(e) => Err(e.into()),
    }
}

pub fn recv(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Io> {
    if buf.is_empty() {
        return Ok(Io::Done(0));
    }
    READS.with(|c| c.set(c.get() + 1));
    match rustix::io::read(fd, buf) {
        Ok(0) => Ok(Io::Eof),
        Ok(n) => Ok(Io::Done(n)),
        Err(Errno::AGAIN | Errno::INTR) => {
            READS_BLOCKED.with(|c| c.set(c.get() + 1));
            Ok(Io::WouldBlock)
        }
        Err(Errno::CONNRESET | Errno::PIPE | Errno::NOTCONN | Errno::TIMEDOUT) => Ok(Io::Closed),
        Err(e) => Err(e.into()),
    }
}

/// `show info` `TotalBytesOut`, in shards so the threads that write do not share one
/// cache line: `HAProxy` keeps it per thread (`th_ctx->out_bytes`) and sums on read.
#[repr(align(128))]
struct OutShard(AtomicU64);

const OUT_SHARDS: usize = 64;
static OUT_BYTES: [OutShard; OUT_SHARDS] = [const { OutShard(AtomicU64::new(0)) }; OUT_SHARDS];
static OUT_NEXT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static OUT_SHARD: usize = OUT_NEXT.fetch_add(1, Ordering::Relaxed) % OUT_SHARDS;
}

/// Counts `n` bytes written to a socket by a path that does not go through [`send`]
/// (the CLI applet's `std` stream).
pub fn count_out(n: usize) {
    OUT_SHARD.with(|&i| OUT_BYTES[i].0.fetch_add(n as u64, Ordering::Relaxed));
}

/// Every byte written to a client, server, health-check or CLI socket since start
/// (`raw_sock_from_buf` -> `increment_send_rate`): on TLS, the records on the wire.
#[must_use]
pub fn bytes_out() -> u64 {
    OUT_BYTES.iter().map(|s| s.0.load(Ordering::Relaxed)).sum()
}

/// Writes from `buf`, counting what was written in [`bytes_out`].
///
/// # Errors
/// Propagates genuinely unexpected failures.
pub fn send(fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<Io> {
    let r = send_uncounted(fd, buf);
    if let Ok(Io::Done(n)) = r {
        count_out(n);
    }
    r
}

/// [`send`] for a hop inside Alcyon that `HAProxy` does not have (the QUIC listener feeding
/// an HTTP/3 request to its engine): not in [`bytes_out`].
///
/// # Errors
/// Propagates genuinely unexpected failures.
pub fn send_uncounted(fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<Io> {
    if buf.is_empty() {
        return Ok(Io::Done(0));
    }
    WRITES.with(|c| c.set(c.get() + 1));
    sent(rustix::io::write(fd, buf))
}

/// [`send`] when more follows soon (`MSG_MORE`): the kernel holds a partial segment for it, up
/// to 200 ms.
///
/// # Errors
/// Propagates genuinely unexpected failures.
#[cold]
pub fn send_more(fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<Io> {
    WRITES.with(|c| c.set(c.get() + 1));
    // The BSDs have no `MSG_MORE` (`HAProxy` passes 0 there).
    #[cfg(target_os = "linux")]
    let more = rustix::net::SendFlags::MORE | crate::sock::NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let more = crate::sock::NOSIGNAL;
    let r = sent(rustix::net::send(fd, buf, more));
    if let Ok(Io::Done(n)) = r {
        count_out(n);
    }
    r
}

/// What a write to a socket gave.
#[inline]
fn sent(r: Result<usize, Errno>) -> io::Result<Io> {
    match r {
        Ok(n) => Ok(Io::Done(n)),
        Err(Errno::AGAIN | Errno::INTR) => Ok(Io::WouldBlock),
        Err(Errno::CONNRESET | Errno::PIPE | Errno::NOTCONN | Errno::TIMEDOUT) => Ok(Io::Closed),
        Err(e) => Err(e.into()),
    }
}

/// Shuts down the read direction.
pub fn shutdown_read(fd: BorrowedFd<'_>) {
    let _ = rustix::net::shutdown(fd, rustix::net::Shutdown::Read);
}

/// Shuts down the write direction, sending FIN while leaving reads open.
///
/// This is what makes half-close work: the proxy must be able to tell one side that no
/// more data is coming without tearing down the other direction.
pub fn shutdown_write(fd: BorrowedFd<'_>) {
    let _ = rustix::net::shutdown(fd, rustix::net::Shutdown::Write);
}

/// Shuts down both read and write directions.
pub fn shutdown_both(fd: BorrowedFd<'_>) {
    let _ = rustix::net::shutdown(fd, rustix::net::Shutdown::ReadWrite);
}

/// Converts a [`SocketAddr`] to a [`SocketAddrAny`].
#[must_use]
pub fn to_any(addr: SocketAddr) -> SocketAddrAny {
    match addr {
        SocketAddr::V4(v4) => SocketAddrAny::V4(SocketAddrV4::new(
            Ipv4Addr::from(v4.ip().octets()),
            v4.port(),
        )),
        SocketAddr::V6(v6) => SocketAddrAny::V6(SocketAddrV6::new(
            Ipv6Addr::from(v6.ip().octets()),
            v6.port(),
            v6.flowinfo(),
            v6.scope_id(),
        )),
    }
}

/// Converts a [`SocketAddrAny`] to a [`SocketAddr`].
#[must_use]
pub fn from_any(a: &SocketAddrAny) -> Option<SocketAddr> {
    match a {
        SocketAddrAny::V4(v4) => Some(SocketAddr::new(
            std::net::Ipv4Addr::from(v4.ip().octets()).into(),
            v4.port(),
        )),
        SocketAddrAny::V6(v6) => Some(SocketAddr::new(
            std::net::Ipv6Addr::from(v6.ip().octets()).into(),
            v6.port(),
        )),
        _ => None,
    }
}

/// Initiates a non-blocking TCP connect.
///
/// Returns `(fd, is_connected_immediately)`. If the connect is in progress,
/// `is_connected_immediately` is `false`.
///
/// # Errors
/// Returns an error if socket creation fails or if `connect` fails immediately with an error other than `EINPROGRESS`.
pub fn connect(addr: SocketAddr) -> io::Result<(OwnedFd, bool)> {
    connect_opts(addr, false, None, None, None, None)
}

/// [`connect`], with TCP Fast Open when `tfo` (server `tfo`): `TCP_FASTOPEN_CONNECT`, which
/// makes the kernel send the first write in the SYN, as `HAProxy`'s `MSG_FASTOPEN` does.
/// With `md5sig` (server `tcp-md5sig`), the RFC 2385 key is bound to `addr` on the
/// socket before the `connect` that `HAProxy` runs in `proto_tcp_connect`; a peer with a
/// different key, or none, cannot complete the handshake, and a failed `setsockopt`
/// fails the connection, as `HAProxy` reports `SF_ERR_SRVCL`.
///
/// # Errors
/// As [`connect`].
pub fn connect_opts(
    addr: SocketAddr,
    tfo: bool,
    md5sig: Option<&[u8]>,
    source: Option<SocketAddr>,
    cc: Option<&str>,
    tcp_ut: Option<u32>,
) -> io::Result<(OwnedFd, bool)> {
    let family = match addr {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = crate::sock::socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    if crate::globalconn::past_maxsock(fd.as_raw_fd()) {
        // "socket(): not enough free sockets": the socket is closed on return.
        return Err(Errno::MFILE.into());
    }

    // Disable Nagle's algorithm matching HAProxy
    let _ = net::sockopt::set_tcp_nodelay(&fd, true);
    // `tune.{rcvbuf,sndbuf,notsent-lowat}.server`: socket options set on every connection to a
    // server, before `connect()` (`proto_tcp.c`, `tcp_connect`). No-op when none are set.
    crate::tune::apply_server_tuning(&fd);
    #[cfg(not(target_os = "linux"))]
    let _ = (tfo, tcp_ut); // Both refused by the parser there.
    #[cfg(target_os = "linux")]
    if tfo {
        // Best effort, like HAProxy: without kernel support the connect is a plain one.
        let _ = nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::TcpFastOpenConnect, &true);
    }
    if let Some(key) = md5sig {
        // Not best effort: `HAProxy` fails the connection when the kernel refuses the
        // key (`proto_tcp.c`, `SF_ERR_SRVCL`), so the error is reported, not dropped.
        alcyon_mmsg::set_tcp_md5sig(fd.as_fd(), addr, key)?;
    }
    if let Some(src) = source {
        // `source`: bind the connection to the given local address before the `connect`
        // (`tcp_bind_socket` in `src/proto_tcp.c`). `SO_REUSEADDR` lets a port the previous
        // connection left in `TIME_WAIT` be reused (S5: two connections on the same port).
        net::sockopt::set_socket_reuseaddr(&fd, true)?;
        net::bind(&fd, &src)?;
    }
    #[cfg(any(target_os = "openbsd", target_os = "macos"))]
    let _ = cc; // Refused by the parser there.
    #[cfg(not(any(target_os = "openbsd", target_os = "macos")))]
    if let Some(name) = cc {
        // Best effort, like `HAProxy` (`proto_tcp.c`): the kernel checks the algorithm at
        // connect time and refuses a name it does not allow; the connection is still made
        // with the default and no line is logged per connection.
        let _ = net::sockopt::set_tcp_congestion(&fd, name);
    }
    #[cfg(target_os = "linux")]
    if let Some(ms) = tcp_ut {
        // Best effort, like `HAProxy` (`proto_tcp.c`): a refused user timeout is minor.
        let _ = net::sockopt::set_tcp_user_timeout(&fd, ms);
    }

    let any = to_any(addr);
    match net::connect_any(&fd, &any) {
        Ok(()) => Ok((fd, true)),
        Err(Errno::INPROGRESS) => Ok((fd, false)),
        Err(e) => Err(e.into()),
    }
}

/// The local address of a connected, or connecting, IP socket (`getsockname`): for a server
/// connection, what `%bi` and `%bp` print. `None` for a socket that is not an IP one.
#[must_use]
pub fn local_addr(fd: BorrowedFd<'_>) -> Option<SocketAddr> {
    match sock_addr(fd, false).ok()?? {
        SocketAddr::V4(a) => Some(SocketAddr::V4(a)),
        SocketAddr::V6(a) => Some(SocketAddr::V6(std::net::SocketAddrV6::new(*a.ip(), a.port(), 0, 0))),
    }
}

/// The local (`peer`: the remote) address of an IP socket; `None` for one that is not IP.
///
/// # Errors
/// The `getsockname`/`getpeername` failure.
#[cfg(target_os = "linux")]
pub fn sock_addr(fd: BorrowedFd<'_>, peer: bool) -> io::Result<Option<SocketAddr>> {
    let any = if peer { net::getpeername(fd)? } else { Some(net::getsockname(fd)?) };
    Ok(match any {
        Some(SocketAddrAny::V4(a)) => Some(SocketAddr::V4(a)),
        Some(SocketAddrAny::V6(a)) => Some(SocketAddr::V6(a)),
        _ => None,
    })
}

/// As on Linux, through `nix`: `rustix` 0.38 panics on a `UNIX` address that FreeBSD gives
/// back (the path's length without its NUL).
///
/// # Errors
/// The `getsockname`/`getpeername` failure.
#[cfg(not(target_os = "linux"))]
pub fn sock_addr(fd: BorrowedFd<'_>, peer: bool) -> io::Result<Option<SocketAddr>> {
    let a = nix_addr(fd, peer)?;
    Ok(match (a.as_sockaddr_in(), a.as_sockaddr_in6()) {
        (Some(v4), _) => Some(SocketAddr::V4((*v4).into())),
        (_, Some(v6)) => Some(SocketAddr::V6((*v6).into())),
        _ => None,
    })
}

#[cfg(not(target_os = "linux"))]
fn nix_addr(fd: BorrowedFd<'_>, peer: bool) -> io::Result<nix::sys::socket::SockaddrStorage> {
    use nix::sys::socket::{getpeername, getsockname};
    let raw = fd.as_raw_fd();
    Ok(if peer { getpeername(raw)? } else { getsockname(raw)? })
}

/// Whether `fd` is a `UNIX` socket.
///
/// # Errors
/// The `getsockname` failure.
pub fn is_unix(fd: BorrowedFd<'_>) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    return Ok(matches!(net::getsockname(fd)?, SocketAddrAny::Unix(_)));
    #[cfg(not(target_os = "linux"))]
    return Ok(nix::sys::socket::SockaddrLike::family(&nix_addr(fd, false)?) == Some(nix::sys::socket::AddressFamily::Unix));
}

/// Checks the connection status of a non-blocking connecting socket.
///
/// Returns `Ok(None)` if connected successfully, or `Ok(Some(err))` if connection failed with a socket error.
///
/// # Errors
/// Returns an error if the `getsockopt` syscall fails.
pub fn check_connect_error(fd: BorrowedFd<'_>) -> io::Result<Option<io::Error>> {
    match net::sockopt::get_socket_error(fd) {
        Ok(Ok(())) => Ok(None),
        Ok(Err(errno)) => Ok(Some(errno.into())),
        Err(e) => Err(e.into()),
    }
}

/// Resets the connection immediately with an active TCP RST by configuring `SO_LINGER` 0.
pub fn abort_with_rst(fd: BorrowedFd<'_>) {
    let _ = net::sockopt::set_socket_linger(fd, Some(std::time::Duration::ZERO));
}

/// Undoes [`abort_with_rst`]: an ordinary close.
pub fn close_with_fin(fd: BorrowedFd<'_>) {
    let _ = net::sockopt::set_socket_linger(fd, None);
}

/// One value of `getsockopt(fd, IPPROTO_TCP, TCP_INFO)`: what the `fc_*`/`bc_*` fetches
/// (`smp_fetch_fc_*`/`smp_fetch_bc_*`, `HAProxy`'s `src/tcp_sample.c`) read, only when one
/// of them is evaluated. `val` is `HAProxy`'s `tcp_get_info` numbering (`src/proto_tcp.c`):
/// 0 `tcpi_rtt`, 1 `tcpi_rttvar`, 2 `tcpi_unacked`, 3 `tcpi_sacked`, 4 `tcpi_lost`,
/// 5 `tcpi_retrans`, 6 `tcpi_fackets`, 7 `tcpi_reordering`; the two time values are
/// microseconds. `None` when the socket is not TCP or the kernel refuses the read, as
/// `HAProxy`'s `get_tcp_info` returns no value there: the fetch gives no sample.
#[must_use]
pub fn tcp_info_val(fd: i32, val: u8) -> Option<u32> {
    alcyon_mmsg::get_tcp_info(fd)
        .map(|info| match val {
            0 => info.tcpi_rtt,
            1 => info.tcpi_rttvar,
            2 => info.tcpi_unacked,
            3 => info.tcpi_sacked,
            4 => info.tcpi_lost,
            5 => info.tcpi_retrans,
            6 => info.tcpi_fackets,
            7 => info.tcpi_reordering,
            _ => 0,
        })
}

/// The SYN the kernel recorded for this connection (`bind tcp-ss`): `getsockopt` with
/// `TCP_SAVED_SYN`. The kernel answers with the data only once — a second read has none —
/// so the session reads it a single time at accept and keeps the bytes (`HAProxy` instead
/// re-reads it at every fetch evaluation, `src/tcp_sample.c`).
///
/// 512 bytes is above the largest recording the kernel can make: 14 Ethernet (mode 2) +
/// 20 IP + 60 TCP header-plus-options.
#[must_use]
pub fn saved_syn(fd: BorrowedFd<'_>) -> Option<Box<[u8]>> {
    let mut buf = [0u8; 512];
    alcyon_mmsg::get_saved_syn(fd, &mut buf)
        .ok()
        .filter(|&len| len > 0)
        .map(|len| buf[..len].to_vec().into_boxed_slice())
}

/// Whether this process may put a TCP socket in repair mode (`CAP_NET_ADMIN`): probed once on a
/// scratch socket, since the answer is the process's and does not change.
#[must_use]
pub fn can_tcp_repair() -> bool {
    #[cfg(not(target_os = "linux"))]
    return false;
    #[cfg(target_os = "linux")]
    {
    static CAN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CAN.get_or_init(|| {
        net::socket(AddressFamily::INET, SocketType::STREAM, None)
            .is_ok_and(|fd| nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::TcpRepair, &1u32).is_ok())
    })
    }
}

/// Discards the connection quietly. `ttl` 0 is plain `silent-drop`: as `HAProxy` (`tcp_exec_action_silent_drop`)
/// first tries `TCP_REPAIR`, after which the close sends nothing at all (the client's socket just hangs), and
/// only when that is refused (no `CAP_NET_ADMIN`) falls back to TTL 1. Any other `ttl` is `rst-ttl`: the TTL is
/// set to `ttl` and linger to 0, so the reset the close emits expires `ttl` hops away.
pub fn silent_drop(fd: BorrowedFd<'_>, is_ipv6: bool, ttl: u8) {
    let ttl = if ttl == 0 {
        #[cfg(target_os = "linux")]
        if nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::TcpRepair, &1u32).is_ok() {
            return;
        }
        1
    } else {
        ttl
    };
    if is_ipv6 {
        let _ = net::sockopt::set_ipv6_unicast_hops(fd, Some(ttl));
    } else {
        let _ = net::sockopt::set_ip_ttl(fd, u32::from(ttl));
    }
    let _ = net::sockopt::set_socket_linger(fd, Some(std::time::Duration::ZERO));
}

/// Connects a non-blocking `AF_UNIX` `SOCK_STREAM` socket to `path` (HAProxy's
/// `sock_unix_connect_server`: `AF_UNIX`, `SOCK_STREAM`, non-blocking `connect(2)`).
/// TCP-only socket options (`TCP_NODELAY`, `SO_KEEPALIVE`, `IP_TOS`) are skipped, as `AF_UNIX`
/// sockets do not take them. `source` is not applied: a UNIX socket has no address to bind to.
///
/// # Errors
/// Returns the `connect(2)` error.
pub fn connect_unix_opts(path: &std::path::Path) -> io::Result<(OwnedFd, bool)> {
    let fd = crate::sock::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let addr = net::SocketAddrUnix::new(path)?;
    // `AF_UNIX` connect is synchronous in practice (the kernel completes it in the call);
    // any error fails the connect.
    match net::connect_unix(&fd, &addr) {
        Ok(()) => Ok((fd, true)),
        Err(e) => Err(e.into()),
    }
}
