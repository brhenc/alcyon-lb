// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy 1.0.2 process_cli(), process_srv() and process_task()
// (haproxy.c), and from mainline's src/stream.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The stream engine for `mode tcp`.
//!
//! `HAProxy` 1.0.2's `process_cli()` and `process_srv()` are the specification. Each
//! inspects both sides, advances at most one state, and returns whether anything
//! changed; `process_task()` runs them until neither does. That "iterate to quiescence"
//! shape is preserved here, because it is what makes the two directions compose without
//! either needing to know the other's internals.
//!
//! The mux layer is absent by design, not by omission: in `mode tcp` `HAProxy` uses
//! `mux_pt`, the passthrough mux, which adds no framing. The seam is real ([`Mux`] in
//! `alcyon-proto`), and an H1 mux slots in at exactly the point where this module moves
//! bytes between [`Buf`]s.
//!
//! [`Mux`]: alcyon_proto::Mux

use std::sync::Arc;
use crate::buf::Buf;
use crate::raw::{self, Io};
use crate::txn::{self, HttpTxn};
use crate::xprt::{ClientXprt, ServerXprt};
use alcyon_proto::parser::ParserKind;
use alcyon_config::Mode;
use alcyon_proto::endpoint::ScState;
use alcyon_proto::htx::HtxBlock;
use alcyon_proto::h2::H2_CONN_PREFACE;
use alcyon_proto::mux::Mux;
use alcyon_proto::mux_h2::{H2MuxContext, MuxH2};
use alcyon_proto::{rewrite_header_block, CompiledExp};
use alcyon_sample::{Expr, Registry, SampleContext};
use alcyon_sched::Tick;
use alcyon_stick_table::KeyBytes;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

/// Why a connection that was to carry a PROXY header did not get one past the parser:
/// `HAProxy`'s `CO_ER_PRX_*` codes, with the texts of `conn_err_code_str`.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum ProxyHdrError {
    /// The client closed before sending a byte (`CO_ER_PRX_EMPTY`).
    Empty,
    /// The read failed, as on a reset (`CO_ER_PRX_ABORT`).
    Abort,
    /// `timeout client` expired with no header (`CO_ER_PRX_TIMEOUT`).
    Timeout,
    /// Some of a header, and `HAProxy` does not wait for the rest (`CO_ER_PRX_TRUNCATED`).
    Truncated,
    /// Neither a v1 line nor a v2 signature (`CO_ER_PRX_NOT_HDR`).
    NotHdr,
    /// A header that does not hold together (`CO_ER_PRX_BAD_HDR`).
    BadHdr,
    /// A v1 protocol that is not `TCP4`, `TCP6` or `UNKNOWN` (`CO_ER_PRX_BAD_PROTO`).
    BadProto,
    /// The header was good, and the `tcp-request session` rules it let run refused the
    /// connection (T157). `conn_complete_session` fails with no error code
    /// (`CO_ER_NONE`), so `session_kill_embryonic` logs its text, "Success" (measured:
    /// "10.1.2.3:42 [...] fe/1: Success"), and nothing under `option dontlognull`.
    SessionRefused,
}

impl ProxyHdrError {
    /// The text `HAProxy` logs after `fe/<listener>: `.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Empty => "Connection closed while waiting for PROXY protocol header",
            Self::Abort => "Connection error while waiting for PROXY protocol header",
            Self::Timeout => "Timeout while waiting for PROXY protocol header",
            Self::Truncated => "Truncated PROXY protocol header received",
            Self::NotHdr => "Received something which does not look like a PROXY protocol header",
            Self::BadHdr => "Received an invalid PROXY protocol header",
            Self::BadProto => "Received an unhandled protocol in the PROXY protocol header",
            Self::SessionRefused => "Success",
        }
    }

    /// `conn->err_code` (`CO_ER_*`): what `fc_err` reads. A refusal by a `tcp-request session`
    /// rule has none.
    #[must_use]
    pub const fn code(self) -> i64 {
        match self {
            Self::Empty => 11,
            Self::Abort => 12,
            Self::Timeout => 13,
            Self::Truncated => 14,
            Self::NotHdr => 15,
            Self::BadHdr => 16,
            Self::BadProto => 17,
            Self::SessionRefused => 0,
        }
    }

    /// `conn_err_code_name`: what `fc_err_name` reads.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "PRX_EMPTY",
            Self::Abort => "PRX_ABORT",
            Self::Timeout => "PRX_TIMEOUT",
            Self::Truncated => "PRX_TRUNCATED",
            Self::NotHdr => "PRX_NOT_HDR",
            Self::BadHdr => "PRX_BAD_HDR",
            Self::BadProto => "PRX_BAD_PROTO",
            Self::SessionRefused => "",
        }
    }

    /// The code for a parser error, as `conn_recv_proxy` picks it.
    #[must_use]
    pub fn from_parse(e: &alcyon_proto::ProxyParseError) -> Self {
        use alcyon_proto::ProxyParseError as E;
        match e {
            E::InvalidSignature | E::UnsupportedVersion(_) => Self::NotHdr,
            E::InvalidProtocol => Self::BadProto,
            _ => Self::BadHdr,
        }
    }

    /// `option dontlognull` drops the lines of a client that sent nothing (`session_kill_embryonic`
    /// checks the code before a timeout has been given one, so that is silent too), and
    /// that of a connection its session rules refused (no error code at all).
    #[must_use]
    pub fn is_null(self) -> bool {
        matches!(self, Self::Empty | Self::Abort | Self::Timeout | Self::SessionRefused)
    }
}

/// Why a connection that was to open with a NetScaler Client IP header did not get past
/// it: `HAProxy`'s `CO_ER_CIP_*` codes, with the texts of `conn_err_code_str`.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum CipError {
    /// The client closed before sending a byte (`CO_ER_CIP_EMPTY`).
    Empty,
    /// The read failed, as on a reset (`CO_ER_CIP_ABORT`).
    Abort,
    /// `timeout client` expired with no header (`CO_ER_CIP_TIMEOUT`).
    Timeout,
    /// Some of a header, and `HAProxy` does not wait for the rest (`CO_ER_CIP_TRUNCATED`).
    Truncated,
    /// The magic number is not the one the bind declared (`CO_ER_CIP_BAD_MAGIC`).
    BadMagic,
    /// The encapsulated protocol is not IPv4 or IPv6, or it carries no TCP
    /// (`CO_ER_CIP_BAD_PROTO`).
    BadProto,
}

impl CipError {
    /// The text `HAProxy` logs after `fe/<listener>: `.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Empty => "Connection closed while waiting for NetScaler Client IP header",
            Self::Abort => "Connection error while waiting for NetScaler Client IP header",
            Self::Timeout => "Timeout while waiting for a NetScaler Client IP header",
            Self::Truncated => "Truncated NetScaler Client IP header received",
            Self::BadMagic => "Received an invalid NetScaler Client IP magic number",
            Self::BadProto => "Received an unhandled protocol in the NetScaler Client IP header",
        }
    }

    /// `conn->err_code` (`CO_ER_CIP_*`): what `fc_err` reads.
    #[must_use]
    pub const fn code(self) -> i64 {
        match self {
            Self::Empty => 18,
            Self::Abort => 19,
            Self::Timeout => 20,
            Self::Truncated => 21,
            Self::BadMagic => 22,
            Self::BadProto => 23,
        }
    }

    /// `conn_err_code_name`: what `fc_err_name` reads.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "CIP_EMPTY",
            Self::Abort => "CIP_ABORT",
            Self::Timeout => "CIP_TIMEOUT",
            Self::Truncated => "CIP_TRUNCATED",
            Self::BadMagic => "CIP_BAD_MAGIC",
            Self::BadProto => "CIP_BAD_PROTO",
        }
    }

    /// `option dontlognull` drops the lines of a client that sent nothing, or timed out
    /// while nothing had been taken in, as it does for a PROXY header.
    #[must_use]
    pub fn is_null(self) -> bool {
        matches!(self, Self::Empty | Self::Abort | Self::Timeout)
    }
}

/// Parses a NetScaler Client IP insertion header from the start of `buf`
/// (`conn_recv_netscaler_cip`, `doc/netscaler-client-ip-insertion-protocol.txt`): the
/// magic, then the legacy (8-byte) or standard (12-byte) prefix, then the encapsulated
/// IP and TCP headers whose addresses the header reports. `Ok` is the reported source
/// and destination and the bytes to consume; `Err` is the refusal. `HAProxy` peeks once:
/// a header it did not get whole in that read it refuses as truncated, it does not wait
/// for the rest.
fn parse_netscaler_cip(magic: u32, buf: &[u8]) -> Result<(SocketAddr, SocketAddr, usize), CipError> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    // magic, length, type, header length
    if buf.len() < 12 {
        return Err(CipError::Truncated);
    }
    let u16 = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
    let u32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    if u32(&buf[0..4]) != magic {
        return Err(CipError::BadMagic);
    }
    // Legacy CIP protocol: 8-byte prefix, 32-bit header length at byte 4.
    let (hdr_len, line) = if buf[8] & 0xD0 == 0x40 {
        (u32(&buf[4..8]) as usize, 8)
    } else if buf[8] == 0x00 {
        // Standard CIP protocol: 12-byte prefix, 16-bit header length at byte 10.
        (u16(&buf[10..12]) as usize, 12)
    } else {
        return Err(CipError::BadProto);
    };
    if buf.len() < 20 || hdr_len > buf.len() - line {
        return Err(CipError::Truncated);
    }
    let p = &buf[line..];
    match p[0] >> 4 {
        4 => {
            if buf.len() < 40 || buf.len() < hdr_len {
                return Err(CipError::Truncated);
            }
            let ip_hl = (p[0] & 0x0f) as usize;
            // Minimum TCP payload in CIP is `sizeof(struct my_tcphdr)` (4 bytes: src/dst ports).
            if p[9] != 6 || ip_hl < 5 || hdr_len < ip_hl * 4 + 4 {
                return Err(CipError::BadProto);
            }
            let tcp = &p[ip_hl * 4..];
            Ok((
                SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(p[12], p[13], p[14], p[15]), u16(&tcp[0..2]))),
                SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(p[16], p[17], p[18], p[19]), u16(&tcp[2..4]))),
                line + hdr_len,
            ))
        }
        6 => {
            if buf.len() < 60 || buf.len() < hdr_len {
                return Err(CipError::Truncated);
            }
            if p[6] != 6 || hdr_len < 44 {
                return Err(CipError::BadProto);
            }
            let tcp = &p[40..];
            let src6 = Ipv6Addr::from([p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15], p[16], p[17], p[18], p[19], p[20], p[21], p[22], p[23]]);
            let dst6 = Ipv6Addr::from([p[24], p[25], p[26], p[27], p[28], p[29], p[30], p[31], p[32], p[33], p[34], p[35], p[36], p[37], p[38], p[39]]);
            Ok((
                SocketAddr::V6(std::net::SocketAddrV6::new(src6, u16(&tcp[0..2]), 0, 0)),
                SocketAddr::V6(std::net::SocketAddrV6::new(dst6, u16(&tcp[2..4]), 0, 0)),
                line + hdr_len,
            ))
        }
        _ => Err(CipError::BadProto),
    }
}

/// Why a session ended. Reported to logs and to `show sess`.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Ending {
    /// Both directions completed normally.
    Complete,
    /// The client went away.
    ClientAbort,
    /// The server went away.
    ServerAbort,
    /// No server could be reached after exhausting retries.
    ConnectFailed,
    /// A timeout fired. Carries which one, for the log.
    Timeout(Which),
    /// An unexpected I/O error.
    Error,
}

impl Ending {
    /// It ended the whole session: a timeout is no cut while the other side of a tunnel goes on
    /// ([`TcpSession::silent_side_ends`]).
    #[must_use]
    pub fn cuts_short(self) -> bool {
        !matches!(self, Self::Timeout(Which::Client | Which::Server))
    }
}

/// Which side a timeout belongs to.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Which {
    Client,
    Server,
    Connect,
}

/// What a side wants from the poller next.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct Want {
    pub read: bool,
    pub write: bool,
}

/// Timeouts, in milliseconds. Zero means "not set", matching 1.0's config semantics.
#[derive(Copy, Clone, Debug, Default)]
pub struct Timeouts {
    pub client: u32,
    pub server: u32,
    pub connect: u32,
}

/// The timeouts `set-timeout` gave one stream (`stream_set_timeout`, src/stream.c).
#[derive(Clone, Copy, Debug)]
pub struct TimeoutsSet {
    /// What each rule set, in ms, indexed by [`alcyon_sample::TimeoutKind`]; 0: not set.
    pub ms: [u32; 6],
    /// The session's timeouts before the first rule changed them: the next stream starts
    /// from these, as a new stream in `HAProxy` starts from its proxies'.
    pub before: Timeouts,
}

/// A request waiting in its backend's queue because every server is at its `maxconn`
/// (`pendconn`, src/queue.c). It leaves the queue when it is given a slot, when `deadline`
/// (`timeout queue`) passes (`503`, `sQ`), or with the session; dropping it is leaving.
pub struct QueueWait {
    /// When `timeout queue` ends (`ETERNITY`: it does not).
    pub deadline: Tick,
    /// The backend's queue length, this request in it, for `%bq` in the log.
    pub pos: u32,
    task: alcyon_sched::TaskRef,
    /// The backend's stats while the request waits; `None` in a spare (left already).
    stats: Option<Arc<Vec<crate::engine::ProxyStats>>>,
    be_idx: usize,
    /// The server persistence or `use-server` assigned the request to (`SF_ASSIGNED`), which
    /// it waits for, in `HAProxy` in that server's queue (`pendconn_add` with `srv` set, T592);
    /// `None`: whichever server the balancing picks.
    srv: Option<usize>,
    /// That server's queue counter (kept with the request, like `stats`, so a `del backend`
    /// cannot free it out from under it): `None` in a spare, and for a request queued for
    /// the proxy rather than for one of its servers.
    srv_q: Option<crate::srv_set::SrvQueue>,
}

alcyon_alloc::declare_pool!(
    /// `show pools` `pendconn` (`HAProxy`'s name): the boxes of requests that waited for a
    /// slot, for the next ones.
    static PENDCONN: Pool<Box<QueueWait>> = alcyon_alloc::PoolSpec::new("pendconn").max_count(1024);
);

impl alcyon_alloc::Poolable for Box<QueueWait> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<QueueWait>()
    }

    /// Leaving the queue: the request is no longer counted, nor listed for a wake-up. Done
    /// here, not in a `Drop`, because the box is not freed when it goes back to the pool.
    fn reset(&mut self, _wipe: bool) {
        if let Some(stats) = self.stats.take() {
            stats[0].queue_cur.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            let (task, be) = (self.task, self.be_idx);
            if let Some(q) = self.srv_q.take() {
                q.dec();
            }
            let _ = QUEUED.try_with(|q| q.borrow_mut().retain(|&(t, b, ..)| !(t == task && b == be)));
        }
    }

    fn try_new() -> Option<Self> {
        Some(QueueWait::blank())
    }
}

/// A session's place in a queue (none, most of the time): the pooled box, given back, and
/// the queue left, when it is left or the session dropped. A pointer wide, where a `PoolBox` is
/// two (`SessionEntry` is bounded in size).
#[derive(Default)]
pub struct QueueSlot(Option<Box<QueueWait>>);

impl QueueSlot {
    /// Whether the request waits.
    #[must_use]
    pub fn is_some(&self) -> bool {
        self.0.is_some()
    }

    /// When `timeout queue` ends, for a request that waits.
    #[must_use]
    pub fn deadline(&self) -> Option<Tick> {
        self.0.as_ref().map(|q| q.deadline)
    }

    /// The server the waiting request is assigned to, if any (`QueueWait::srv`).
    #[must_use]
    pub fn server(&self) -> Option<usize> {
        self.0.as_ref().and_then(|q| q.srv)
    }

    /// Leaves the queue; whether the request waited.
    pub fn leave(&mut self) -> bool {
        self.0.take().map(|q| PENDCONN.give(q)).is_some()
    }

    /// Puts the request of `task` in the queue of backend `be_idx` (`stats` are the
    /// backend's, where `qcur` and `qmax` are kept), waiting for server `srv` if it is
    /// assigned one (`srv_q` its queue counter, so it is counted there too, unless `counted`: the
    /// caller reserved its place already; `stays`: `force-persist`, it waits for that server
    /// whatever becomes of it); returns its
    /// place in it, for `%bq`.
    pub fn enter(&mut self, task: alcyon_sched::TaskRef, be_idx: usize, srv: Option<usize>, stats: Arc<Vec<crate::engine::ProxyStats>>, srv_q: Option<crate::srv_set::SrvQueue>, counted: bool, stays: bool, deadline: Tick, calculate_max: bool) -> u32 {
        self.leave();
        let mut q = PENDCONN.take_raw(<Box<QueueWait> as alcyon_alloc::Poolable>::try_new).unwrap_or_else(QueueWait::blank);
        let st = &stats[0];
        let pos = st.queue_cur.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if calculate_max {
            st.queue_max.fetch_max(pos, std::sync::atomic::Ordering::Relaxed);
        }
        QUEUED.with(|l| l.borrow_mut().push((task, be_idx, srv, stays)));
        if let (Some(q), false) = (srv_q.as_ref(), counted) {
            q.inc();
        }
        *q = QueueWait { deadline, pos, task, stats: Some(stats), be_idx, srv, srv_q };
        self.0 = Some(q);
        pos
    }
}

impl Drop for QueueSlot {
    fn drop(&mut self) {
        self.leave();
    }
}

thread_local! {
    /// The requests queued on this thread, oldest first, with the backend each waits for:
    /// what `Engine::wake_queued` hands slots to. (A session never leaves its thread.) Live
    /// state, not a cache: the boxes behind it are the `pendconn` pool.
    static QUEUED: std::cell::RefCell<Vec<(alcyon_sched::TaskRef, usize, Option<usize>, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
}

thread_local! {
    /// The port offset of the server whose `socks4` handshake the next pass drives (a
    /// `server` address written `:+N` or `:-N`; `0` for every other server): the request is
    /// rebuilt from the destination plus it, as the connect computed it. The engine sets it
    /// right before the pass of a session whose handshake is open
    /// ([`set_socks4_port_ofst`], only then: only the engine opens a handshake, never a pass),
    /// and only `process_srv_io`'s handshake step reads it. Not a per-pass argument: PORTOFS
    /// carried it through every `advance` (~90 instructions per request on keepalive with the
    /// slot lookup), for the few passes of a `socks4` connect.
    static SOCKS4_PORT_OFST: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

/// Sets the port offset the next pass rebuilds the `socks4` request with
/// ([`TcpSession::advance`]); see `SOCKS4_PORT_OFST`.
pub fn set_socks4_port_ofst(ofst: i32) {
    SOCKS4_PORT_OFST.set(ofst);
}

/// The requests this thread queued for server `srv` of backend `be` (T637 S4: one worker's
/// part of `del server`'s `srv_in_use`).
#[must_use]
pub fn queued_on(be: usize, srv: usize) -> usize {
    QUEUED.with(|q| q.borrow().iter().filter(|(_, b, s, _)| *b == be && *s == Some(srv)).count())
}

/// The requests this thread queued on backend `be`, for any server or none (T637 S6a: one
/// worker's part of `del backend`'s `beconn`).
#[must_use]
pub fn queued_on_backend(be: usize) -> usize {
    QUEUED.with(|q| q.borrow().iter().filter(|(_, b, ..)| *b == be).count())
}

impl QueueWait {
    /// A box in no queue.
    fn blank() -> Box<QueueWait> {
        Box::new(QueueWait { deadline: Tick::ETERNITY, pos: 0, task: alcyon_sched::TaskRef::NONE, stats: None, be_idx: 0, srv: None, srv_q: None })
    }

    /// Whether anything is queued on this thread.
    #[must_use]
    pub fn any() -> bool {
        QUEUED.with(|q| !q.borrow().is_empty())
    }

    /// The tasks to wake: for each backend, the oldest `free(be, None)` of those waiting on
    /// it for any server, and for each server assigned, the oldest `free(be, Some(srv))` of
    /// those waiting for that one (`free`'s last argument: those that stay with it, whatever
    /// becomes of it).
    pub fn take_due(mut free: impl FnMut(usize, Option<usize>, bool) -> usize) -> Vec<alcyon_sched::TaskRef> {
        QUEUED.with(|q| {
            let q = q.borrow();
            let mut left: Vec<((usize, Option<usize>, bool), usize)> = Vec::new();
            let mut due = Vec::new();
            for &(task, be, srv, stays) in q.iter() {
                let slot = if let Some(i) = left.iter().position(|(b, _)| *b == (be, srv, stays)) {
                    i
                } else {
                    left.push(((be, srv, stays), free(be, srv, stays)));
                    left.len() - 1
                };
                if left[slot].1 > 0 {
                    left[slot].1 -= 1;
                    due.push(task);
                }
            }
            due
        })
    }
}

/// The client side of a session: its socket, or, for a stream of an HTTP/2 connection
/// (T280), none of its own -- the connection's owner entry reads and writes the socket, and
/// what the stream does to "its" client connection (a FIN, a reset) is done by the owner
/// ([`H2Child::conn_end`]).
pub enum ClientSide {
    Fd(OwnedFd),
    H2Child,
    /// The owner of an HTTP/3 connection (T509): its client is a QUIC connection, read and
    /// written through its listener in the owner's pass ([`H3Owner`]), not a socket of its own.
    Quic,
}

impl ClientSide {
    #[inline]
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        match self {
            ClientSide::Fd(f) => Some(f.as_fd()),
            ClientSide::H2Child | ClientSide::Quic => None,
        }
    }

    /// A read from the socket; nothing for a stream of an HTTP/2 connection.
    fn recv(&self, xprt: &mut ClientXprt, dst: &mut [u8]) -> io::Result<Io> {
        match self {
            ClientSide::Fd(f) => xprt.recv(f.as_fd(), dst),
            ClientSide::H2Child | ClientSide::Quic => Ok(Io::WouldBlock),
        }
    }

    /// A write to the socket; nothing for a stream of an HTTP/2 connection.
    fn send(&self, xprt: &mut ClientXprt, src: &[u8]) -> io::Result<Io> {
        match self {
            ClientSide::Fd(f) => xprt.send(f.as_fd(), src),
            ClientSide::H2Child | ClientSide::Quic => Ok(Io::WouldBlock),
        }
    }

    fn shutdown_read(&self) {
        if let ClientSide::Fd(f) = self {
            raw::shutdown_read(f.as_fd());
        }
    }
}

/// A session's part in an HTTP/2 connection (T280): `HAProxy`'s `h2c` (the owner, the entry
/// that accepted the socket: the mux, the socket, the connection's timers) and its `h2s` +
/// `struct stream` (a child: one entry per stream being served, with its own transaction,
/// server connection and log line).
// Boxed in the session, the box kept from one stream to the next (`H2ChildSpare`); a child
// is the larger for its response head's index (E2).
#[allow(clippy::large_enum_variant)]
pub enum H2Role {
    Owner(H2Owner),
    Child(H2Child),
    /// T587: an HTTP/3 stream of the relay path (`QuicListener::start_relay`), an ordinary
    /// client connection of the frontend that has only the QUIC connection it came on.
    Relay(QuicAckSrc),
}

/// The owner of an HTTP/3 connection (T509, `docs/design/h3-engine-2026-10-26.md` 2.2):
/// its mux, and which connection of which QUIC listener it is. Its streams are its
/// children as an h2 owner's ([`H2Owner`]).
pub struct H3Owner {
    pub mux: alcyon_alloc::PoolBox<alcyon_proto::mux_h3::H3MuxContext>,
    /// The index of the QUIC listener in the engine's list.
    pub listener: u32,
    pub conn: alcyon_quic::ConnHandle,
    /// A response's DATA staged on its way to the mux, kept from one response to the next.
    pub body_scratch: Vec<u8>,
    /// Since when no stream is served (`qcc->idle_start`): the connection's start, then each
    /// time its last child ends. The base of its idle timers (T521).
    pub idle_start: alcyon_sched::Tick,
    /// A timer expired and the GOAWAY is written: the next pass closes (`qcc_shutdown`).
    pub closing: bool,
    /// During a soft stop, until when a connection that has sent no request yet waits for
    /// its first one before its GOAWAY(0) and close (T558): set the first time the owner
    /// runs in the stop, [`crate::engine::H3_STOP_FIRST_REQUEST_MS`] after it.
    pub stop_grace: Option<alcyon_sched::Tick>,
    /// That grace ran out and the listener was asked to read its sockets once more before
    /// the connection is judged to have sent nothing (T564).
    pub stop_read: bool,
}

/// The owner's side: its children.
#[derive(Default)]
pub struct H2Owner {
    /// The entries serving the connection's streams, at most [`TcpSession::h2_max_children`].
    pub children: Vec<H2ChildLink>,
    /// The client's TLS session as the `ssl_fc*` fetches of every stream read it: one copy
    /// for the connection, shared.
    pub tls: Option<Arc<alcyon_tls::RustlsTlsInfo>>,
    /// Where the next pass that moves the streams' bytes starts: after the stream that sent
    /// DATA last, so that one with a big body cannot take the connection's window from the
    /// others pass after pass (`HAProxy`'s `send_list`, round robin).
    pub next_child: usize,
    /// The memory a stream that is over held for its request, for the next (T437).
    pub spare: H2ChildSpare,
    /// The sessions of streams that are over, kept for the next ones (O1b): parked entries
    /// of the worker's session arena, at most [`TcpSession::h2_max_children`] with the
    /// children, freed with the connection.
    pub parked: Vec<u32>,
    /// The owner of an HTTP/3 connection: its mux and connection (T509). Kept here, in the
    /// boxed role, not on the session: every client connection pays for a session's
    /// fields (`struct_sizes::session_entry_stays_small`, T511).
    pub h3: Option<Box<H3Owner>>,
}

/// What a stream's session holds of its request and gives back to its connection when it
/// ends ([`TcpSession::h2_child_done`]), so that the next stream does not allocate it again.
#[derive(Default)]
pub struct H2ChildSpare {
    pub req_uri: ReqText,
    pub req_method: ReqText,
    pub request_line: ReqText,
    pub req_headers: Option<Vec<(String, String)>>,
    /// The box of the stream's role ([`TcpSession::h2_role`]).
    pub role: Option<Box<H2Role>>,
}

/// A child of an owner, as the owner knows it. The arena reuses indices and task slots: a
/// link is removed when its child is freed, and a child forgets its owner when the owner
/// is ([`H2Child::owner`]), so neither ever names an entry that is not its own.
#[derive(Clone, Copy, Debug)]
pub struct H2ChildLink {
    pub idx: u32,
    pub task: alcyon_sched::TaskRef,
    pub stream_id: u32,
}

/// What a child asks of its owner's client connection when it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnEnd {
    /// `shutw_cli`: a FIN.
    Shutw,
    /// `shutdown_both`.
    ShutBoth,
    /// `abort_with_rst`.
    Abort,
    /// `silent_drop`: IPv6 or not, and the TTL of the RST (0: `TCP_REPAIR` first, then TTL 1).
    SilentDrop(bool, u8),
}

/// Newtype wrapper around `Box<RspHead>` so [`alcyon_alloc::Poolable`] can be implemented
/// locally for [`RSP_HEAD_POOL`] (E3-3).
#[derive(Debug)]
pub struct PooledRspHead(pub Box<alcyon_proto::response_head::RspHead>);

impl std::ops::Deref for PooledRspHead {
    type Target = alcyon_proto::response_head::RspHead;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for PooledRspHead {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

alcyon_alloc::declare_pool!(
    /// `show pools` `rsp_head`: pooled [`alcyon_proto::response_head::RspHead`] boxes for
    /// H2/H3 child streams (E3-3).
    pub static RSP_HEAD_POOL: Pool<PooledRspHead> = alcyon_alloc::PoolSpec::new("rsp_head");
);

impl alcyon_alloc::Poolable for PooledRspHead {
    fn footprint(&self) -> usize {
        std::mem::size_of::<alcyon_proto::response_head::RspHead>()
    }

    fn reset(&mut self, _wipe: bool) {}

    fn try_new() -> Option<Self> {
        None
    }
}

/// The child's side: the stream it serves and its owner.
#[allow(clippy::struct_excessive_bools)]
pub struct H2Child {
    /// The owner's entry and task; `None` once the owner is gone.
    pub owner: Option<(u32, alcyon_sched::TaskRef)>,
    pub stream: H2ActiveStream,
    /// Trailers an h2 server sent after a content-length body: sent to this h2 or h3 client
    /// with the end of the stream (T559; an h1 client never has them). Here and not in the
    /// transaction: the session entry stays small.
    pub late_trailers: Option<alcyon_alloc::PoolBox<Vec<u8>>>,
    /// The response head as [`alcyon_proto::response_head::check_response_head`] indexed it,
    /// kept up to date through the edits the engine made since, its names in lower case:
    /// what the client's HEADERS are written from (E2). `None`: the head is read again.
    /// Pooled out-of-line behind [`RSP_HEAD_POOL`] so [`H2Role`] stays small (E3-3).
    pub rsp_head: Option<alcyon_alloc::PoolBox<PooledRspHead>>,
    /// The client (or the mux) reset the stream.
    pub reset: bool,
    /// The 32-bit H2 error code of the `RST_STREAM` that reset the stream (`fs.rst_code`):
    /// `Some(code)` when the stream was reset with an error code, else `None`.
    pub rst_code: Option<u32>,
    /// The transaction ended through `end_txn` and the connection goes on: the entry is
    /// freed, and a server connection it kept goes to the owner for the next stream.
    pub finished: bool,
    /// What the transaction did to the client connection, done by the owner.
    pub conn_end: Option<ConnEnd>,
    /// The owner has frames for the client it has not written yet (they were part of
    /// "output pending" when the stream was the connection's own).
    pub owner_tx_pending: bool,
    /// The `RST_STREAM` the owner sends when the stream is let go with its connection
    /// kept: `CANCEL` for a stream whose `timeout client` ran out (T300).
    pub rst: Option<alcyon_proto::h2::H2Error>,
    /// The `GOAWAY` the owner sends with that `RST_STREAM`: `http-request reject`'s, which
    /// ends the connection's usefulness while the other streams finish.
    pub goaway: Option<alcyon_proto::h2::H2Error>,
    pub tls: Option<Arc<alcyon_tls::RustlsTlsInfo>>,
    /// T569: the QUIC connection of an HTTP/3 stream and how its peer acknowledged (kept fresh
    /// by the engine at the response head): what the `alcyon_fc_quic_ack_*` fetches read.
    pub quic_ack: Option<QuicAckSrc>,
    /// `scheme://authority` of an HTTP/2 or HTTP/3 request when `:authority` was present
    /// (`req_uri` keeps only `:path`; `balance uri` hashes them together unless `path-only`
    /// is set). Kept here so `SessionEntry` does not grow.
    pub req_abs: ReqText,
    /// The owner's client socket, as a raw fd: what the `fc_*` TCP_INFO fetches read in
    /// this stream ([`TcpSession::fc_tcp_fd`]), as `HAProxy` reads `smp->sess->origin`,
    /// the client connection, whatever the mux. Read only while [`Self::owner`] is
    /// `Some`: the owner closes the socket when it is freed, and forgets its children
    /// first. `None` when the owner's socket is not a TCP one (QUIC).
    pub owner_fd: Option<i32>,
}

impl H2Child {
    /// Records what the stream does to the client connection; a reset outweighs a FIN.
    fn end_conn(&mut self, how: ConnEnd) {
        if !matches!(self.conn_end, Some(ConnEnd::Abort | ConnEnd::SilentDrop(..))) {
            self.conn_end = Some(how);
        }
    }

    /// `http-request reject` (`silent` false) and `silent-drop` on a stream's request: see
    /// [`TcpSession::refuse_request`].
    fn refuse(&mut self, silent: bool, is_ipv6: bool, ttl: u8) {
        use alcyon_proto::h2::H2Error;
        if silent && ttl == 0 && raw::can_tcp_repair() {
            // Plain `silent-drop` with `TCP_REPAIR` available (measured on `HAProxy` as root): no
            // frame at all, the connection goes quiet when its owner closes it.
            self.end_conn(ConnEnd::SilentDrop(is_ipv6, 0));
        } else {
            self.rst = Some(if silent { H2Error::RefusedStream } else { H2Error::EnhanceYourCalm });
            self.goaway = (!silent).then_some(H2Error::EnhanceYourCalm);
        }
        self.finished = true;
    }

    /// Store `head` in the pooled [`RSP_HEAD_POOL`] slot, reusing an existing box in place
    /// when present and returning any box to the pool on `None` (E3-3).
    pub fn set_rsp_head(&mut self, head: Option<alcyon_proto::response_head::RspHead>) {
        match head {
            Some(ix) => {
                if let Some(b) = self.rsp_head.as_deref_mut() {
                    *b.0 = ix;
                } else if let Some(mut b) = RSP_HEAD_POOL.take_with(|| Some(PooledRspHead(Box::new(ix)))) {
                    *b.0 = ix;
                    self.rsp_head = Some(b);
                }
            }
            None => {
                self.rsp_head = None;
            }
        }
    }
}

/// What the `ssl_fc*` fetches of a session read, from its fields (so that a caller may
/// hold it beside others): the client's TLS session, a stream's that of its connection.
#[must_use]
pub fn ssl_fc<'a>(xprt: &'a ClientXprt, role: Option<&'a H2Role>) -> alcyon_sample::SslFacts<'a> {
    match role {
        Some(H2Role::Child(H2Child { tls: Some(info), .. })) => crate::xprt::facts_of(info),
        _ => xprt.ssl_facts(),
    }
}

/// The configured path/name of the certificate the client connection presented
/// (`ssl_fc_crtname`); `None` for a plaintext connection.
#[must_use]
pub fn ssl_fc_crt_name<'a>(xprt: &'a ClientXprt, role: Option<&'a H2Role>) -> Option<&'a str> {
    match role {
        Some(H2Role::Child(H2Child { tls: Some(info), .. })) => info.crt_name.as_deref(),
        _ => xprt.tls_info().and_then(|i| i.crt_name.as_deref()),
    }
}

/// Borrowed, read-only view of a stream's front connection (`HAProxy`'s `conn`),
/// built without allocation or atomics on the worker thread.
///
/// For an HTTP/2 child stream, this borrows the connection's owner [`H2MuxContext`] from the
/// same worker's [`crate::engine::SessionArena`] via its existing `owner` index. On HTTP/1,
/// it answers `1` / `1` / the HTTP/1 glitch count.
#[derive(Clone, Copy)]
pub enum ConnView<'a> {
    /// HTTP/1 (or non-h2): 1 stream, max 1, and the HTTP/1 glitches counted on the connection.
    H1 { glitches: u16 },
    /// HTTP/2 connection: borrows the owner's `H2MuxContext`.
    H2(&'a H2MuxContext),
    /// HTTP/3 connection: borrows the owner's `H3MuxContext`.
    H3(&'a alcyon_proto::mux_h3::H3MuxContext),
}

impl<'a> ConnView<'a> {
    /// View for a stream whose `owner` (if any) was separately borrowed from `SessionArena`.
    /// `sess` is only read to check whether it is a child whose owner is already gone.
    #[must_use]
    pub fn from_stream(sess: &TcpSession, owner: Option<&'a TcpSession>) -> Option<Self> {
        if let Some(o) = owner {
            return Self::from_conn(o);
        }
        if sess.is_h2() {
            return None;
        }
        Some(Self::H1 { glitches: sess.h1_glitches })
    }

    /// View for a connection's own [`TcpSession`] (owner or HTTP/1).
    #[must_use]
    pub fn from_conn(conn: &'a TcpSession) -> Option<Self> {
        if let Some(h2) = conn.h2_ctx.as_deref() {
            Some(Self::H2(h2))
        } else if let Some(h3) = conn.h3_owner() {
            Some(Self::H3(&h3.mux))
        } else if matches!(conn.h2_role.as_deref(), Some(H2Role::Child(_))) {
            None
        } else {
            Some(Self::H1 { glitches: conn.h1_glitches })
        }
    }

    /// Live stream count (`MUX_CTL_GET_NBSTRM`): `1` on HTTP/1, active streams on HTTP/2 / HTTP/3.
    #[must_use]
    pub fn nb_streams(&self) -> u32 {
        match *self {
            Self::H1 { .. } => 1,
            Self::H2(h2) => {
                use alcyon_proto::h2::H2StreamState::{HalfClosedLocal, HalfClosedRemote, Open};
                let n = h2.streams.values().filter(|s| matches!(s.state, Open | HalfClosedRemote | HalfClosedLocal)).count();
                u32::try_from(n).unwrap_or(u32::MAX)
            }
            Self::H3(h3) => u32::try_from(h3.streams.len()).unwrap_or(u32::MAX),
        }
    }

    /// Advertised `SETTINGS_MAX_CONCURRENT_STREAMS` (`MUX_CTL_GET_MAXSTRM`): `1` on HTTP/1.
    #[must_use]
    pub fn max_concurrent_streams(&self) -> u32 {
        match *self {
            Self::H1 { .. } => 1,
            Self::H2(h2) => h2.max_concurrent_streams,
            Self::H3(_) => 100,
        }
    }

    /// Protocol glitches counted on the connection (`MUX_CTL_GET_GLITCHES`): the HTTP/1 count
    /// on HTTP/1, the HTTP/2 / HTTP/3 counts on those.
    #[must_use]
    pub fn glitches(&self) -> Option<u64> {
        match *self {
            Self::H1 { glitches } => Some(u64::from(glitches)),
            Self::H2(h2) => Some(h2.glitch_count as u64),
            Self::H3(h3) => Some(u64::from(h3.glitch_count)),
        }
    }
}

impl alcyon_sample::FrontConnState for ConnView<'_> {
    #[inline]
    fn nb_streams(&self) -> u32 {
        ConnView::nb_streams(self)
    }

    #[inline]
    fn max_concurrent_streams(&self) -> u32 {
        ConnView::max_concurrent_streams(self)
    }

    #[inline]
    fn glitches(&self) -> Option<u64> {
        ConnView::glitches(self)
    }
}

/// T569/T587: where an HTTP/3 stream finds how its QUIC peer acknowledges: the listener and
/// connection to ask again (a response rule sees the packets sent meanwhile), and the counts as
/// last read (`alcyon_fc_quic_ack_*`). `None` on a session that is not an HTTP/3 stream.
#[derive(Clone, Copy, Debug)]
pub struct QuicAckSrc {
    pub listener: u32,
    pub conn: alcyon_quic::ConnHandle,
    pub facts: Option<alcyon_sample::QuicAckFacts>,
}

alcyon_alloc::declare_pool!(
    /// `show pools` `relay_role`: the boxes of [`H2Role::Relay`], one per HTTP/3 stream of the
    /// relay path, given back when the stream ends (`Engine::end_stream`).
    static RELAY_ROLES: Pool<Box<H2Role>> = alcyon_alloc::PoolSpec::new("relay_role").max_count(1024);
);

impl alcyon_alloc::Poolable for Box<H2Role> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<H2Role>()
    }

    fn reset(&mut self, _wipe: bool) {}

    /// No spare to make: [`relay_role`] boxes the value it has.
    fn try_new() -> Option<Self> {
        None
    }
}

/// The role of a relayed HTTP/3 stream: a box of the `relay_role` pool.
#[must_use]
pub fn relay_role(src: QuicAckSrc) -> Box<H2Role> {
    match RELAY_ROLES.take_raw(<Box<H2Role> as alcyon_alloc::Poolable>::try_new) {
        Some(mut b) => {
            *b = H2Role::Relay(src);
            b
        }
        None => Box::new(H2Role::Relay(src)),
    }
}

/// Gives the role box of a session that ended back, if it is a relay one.
pub fn give_relay_role(sess: &mut TcpSession) {
    if matches!(sess.h2_role.as_deref(), Some(H2Role::Relay(_))) {
        if let Some(b) = sess.h2_role.take() {
            RELAY_ROLES.give(b);
        }
    }
}

/// A backend connection's `conn->err_code` (`CO_ER_*`, numbered as in
/// `include/haproxy/connection-t.h`), named and worded as `conn_err_code_name` and
/// `conn_err_code_str` do: what `bc_err` and `bc_err_str` read.
const fn bc_err(code: i64, name: &'static str, text: &'static str) -> alcyon_sample::ConnErr<'static> {
    alcyon_sample::ConnErr { code, text, name, tls: false, ssl_code: 0, ssl_text: None }
}

/// `CO_ER_NONE`: the connection is established.
pub const BC_CONNECTED: alcyon_sample::ConnErr<'static> = bc_err(0, "", "Success");

/// The error of a server connect the kernel refused once under way, as `sock_conn_check`
/// records it (`conn_set_errno`).
#[must_use]
pub fn bc_connect_errno(e: &io::Error) -> &'static alcyon_sample::ConnErr<'static> {
    use rustix::io::Errno;
    let errno = e.raw_os_error().map(Errno::from_raw_os_error);
    match errno {
        Some(Errno::CONNREFUSED) => const { &bc_err(47, "EREFUSED", "ECONNREFUSED returned by OS") },
        Some(Errno::CONNRESET) => const { &bc_err(48, "ERESET", "ECONNRESET returned by OS") },
        Some(Errno::HOSTUNREACH | Errno::NETUNREACH) => const { &bc_err(49, "EUNREACH", "ENETUNREACH returned by OS") },
        Some(Errno::NOMEM) => const { &bc_err(50, "ENOMEM", "ENOMEM returned by OS") },
        Some(Errno::BADF) => const { &bc_err(51, "EBADF", "EBADF returned by OS") },
        Some(Errno::FAULT) => const { &bc_err(52, "EFAULT", "EFAULT returned by OS") },
        Some(Errno::INVAL) => const { &bc_err(53, "EINVAL", "EINVAL returned by OS") },
        Some(Errno::NOTCONN) => const { &bc_err(54, "ENCONN", "ENCONN returned by OS") },
        Some(Errno::NOTSOCK) => const { &bc_err(55, "ENSOCK", "ENSOCK returned by OS") },
        Some(Errno::NOBUFS) => const { &bc_err(56, "ENOBUFS", "ENOBUFS returned by OS") },
        Some(Errno::PIPE) => const { &bc_err(57, "EPIPE", "EPIPE returned by OS") },
        _ => const { &bc_err(6, "SOCK_ERR", "General socket error") },
    }
}

/// The error of a server `connect()` that failed at once, as `tcp_connect_server` records it.
#[must_use]
pub fn bc_connect_now_errno(e: &io::Error) -> &'static alcyon_sample::ConnErr<'static> {
    use rustix::io::Errno;
    match e.raw_os_error().map(Errno::from_raw_os_error) {
        Some(Errno::AGAIN | Errno::ADDRNOTAVAIL) => const { &bc_err(9, "FREE_PORTS", "Out of local source ports on the system") },
        Some(Errno::ADDRINUSE) => const { &bc_err(10, "ADDR_INUSE", "Local source address already in use") },
        _ => const { &bc_err(6, "SOCK_ERR", "General socket error") },
    }
}

/// The SOCKS4 handshake errors (`CO_ER_SOCKS4_*`, numbered as in
/// `include/haproxy/connection-t.h`), worded as `conn_err_code_str` does.
pub const BC_SOCKS4_SEND: alcyon_sample::ConnErr<'static> = bc_err(39, "SOCKS4_SEND", "SOCKS4 Proxy write error during handshake");
pub const BC_SOCKS4_RECV: alcyon_sample::ConnErr<'static> = bc_err(40, "SOCKS4_RECV", "SOCKS4 Proxy read error during handshake");
pub const BC_SOCKS4_DENY: alcyon_sample::ConnErr<'static> = bc_err(41, "SOCKS4_DENY", "SOCKS4 Proxy deny the request");
pub const BC_SOCKS4_ABORT: alcyon_sample::ConnErr<'static> = bc_err(42, "SOCKS4_ABORT", "SOCKS4 Proxy handshake aborted by server");

/// `bc_err` for a failed SOCKS4 handshake, by its `crate::socks4::Fail`.
#[must_use]
pub const fn bc_socks4(fail: crate::socks4::Fail) -> &'static alcyon_sample::ConnErr<'static> {
    match fail {
        crate::socks4::Fail::Send => &BC_SOCKS4_SEND,
        crate::socks4::Fail::Recv => &BC_SOCKS4_RECV,
        crate::socks4::Fail::Deny => &BC_SOCKS4_DENY,
        crate::socks4::Fail::Abort => &BC_SOCKS4_ABORT,
    }
}

/// One TCP / HTTP session: two connections, two buffers, two state machines.
#[allow(clippy::struct_excessive_bools)]
/// What waits to go into a session's `rep`.
pub enum PendingOut {
    /// The rest of a local reply, and how much of it is in `rep`.
    Raw(Vec<u8>, usize),
    /// A Prometheus scrape being produced.
    Scrape(crate::promex::Cursor),
    /// A stats page being produced, a buffer at a time (`crate::stats_stream`, T572).
    Stats(crate::stats_stream::Dump),
}

impl PendingOut {
    fn has_output(&self) -> bool {
        match self {
            PendingOut::Raw(d, o) => *o < d.len(),
            PendingOut::Scrape(_) => true,
            PendingOut::Stats(d) => !d.finished,
        }
    }
}

alcyon_alloc::declare_pool!(
    /// `show pools` `scrape_box`: boxes for [`PendingOut::Scrape`], made by `promex::prewarm`.
    static SCRAPE_BOXES: Pool<Box<PendingOut>> = alcyon_alloc::PoolSpec::new("scrape_box").max_count(16).floor(16);
);

impl alcyon_alloc::Poolable for Box<PendingOut> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<PendingOut>()
    }

    /// Whatever the box held (a raw reply) is dropped.
    fn reset(&mut self, _wipe: bool) {
        **self = PendingOut::Scrape(crate::promex::Cursor::start());
    }

    fn try_new() -> Option<Self> {
        Some(Box::new(PendingOut::Scrape(crate::promex::Cursor::start())))
    }
}

/// Makes room for `n` scrape boxes on this thread (start-up, when the config has the rule).
pub fn reserve_scrape_boxes(n: usize) {
    SCRAPE_BOXES.prefill(n);
}

/// Lists the pools of this module in `show pools` from the start.
pub fn register_pools() {
    SCRAPE_BOXES.register();
    PENDCONN.register();
    TRACKED_SC_POOL.register();
    RSP_HEAD_POOL.register();
    RARE_STREAM_POOL.register();
}

/// The request's method or URI as the session keeps it between requests (T436): one `String`
/// per session whose capacity survives `reset`, so a keep-alive request copies its line into
/// memory it already has instead of allocating a new `String` per request.
#[derive(Debug, Default, Clone)]
pub struct ReqText {
    buf: String,
    set: bool,
}

impl ReqText {
    /// The text, if this request has one.
    pub fn as_deref(&self) -> Option<&str> {
        self.set.then_some(self.buf.as_str())
    }

    /// Replaces the text with `s`, reusing the buffer (grown to fit, not doubled). A new
    /// connection's first request takes a spare string (as fix/t444), the one an earlier
    /// session gave back when it ended, rather than allocating. `false`, and no text, when the
    /// memory cannot be had (S5: T446's run under `RLIMIT_DATA` aborted here, `reserve_exact`).
    pub fn set(&mut self, s: &str) -> bool {
        self.set_parts(&[s])
    }

    /// [`Self::set`] of the `parts` one after the other, with no joined copy (CP2: the line
    /// `%r` prints of an h2 request, from its blocks).
    pub fn set_parts(&mut self, parts: &[&str]) -> bool {
        if self.buf.capacity() == 0 {
            self.buf = crate::reuse::string();
        }
        self.buf.clear();
        self.set = self.buf.try_reserve_exact(parts.iter().map(|p| p.len()).sum()).is_ok();
        if self.set {
            for p in parts {
                self.buf.push_str(p);
            }
        }
        self.set
    }

    /// Sets the text to `s`, or clears it when `s` is `None`.
    pub fn set_opt(&mut self, s: Option<&str>) {
        match s {
            Some(s) => {
                self.set(s);
            }
            None => self.reset(),
        }
    }

    /// No text; the buffer keeps its capacity for the next request.
    pub fn reset(&mut self) {
        self.buf.clear();
        self.set = false;
    }
}

/// The buffer goes back to the spare strings for the next session's [`ReqText::set`].
impl Drop for ReqText {
    fn drop(&mut self) {
        // Most drops are of an empty one (`mem::take` and a reset struct): nothing to give.
        if self.buf.capacity() != 0 {
            crate::reuse::give(std::mem::take(&mut self.buf));
        }
    }
}

/// Bit masks for [`SessFlags`] (`HAProxy`'s `s->flags`), holding the less frequent
/// session flags while the hottest per-pass/per-request flags sit as plain `bool` fields
/// on [`TcpSession`] to avoid 64-bit RMWs and enable store-to-load forwarding.
pub mod sess_flags {
    /// `option httpclose` (or stopping): close client connection after response.
    pub const CLOSE_CLIENT: u32 = 1 << 0;
    /// Process is stopping: each response closes the client connection.
    pub const STOPPING: u32 = 1 << 1;
    /// `option http-drop-response-trailers` of the frontend.
    pub const DROP_RSP_TRAILERS: u32 = 1 << 2;
    /// Server connection stays on the session between transactions.
    pub const SRV_KEPT: u32 = 1 << 3;
    /// One of the rare checks of a stream run may be armed.
    pub const RARE_ARMED: u32 = 1 << 4;
    /// Frontend `tcp-request content` rules are done.
    pub const TCP_INSPECT_DONE: u32 = 1 << 5;
    /// Keep each request line for the log (`txn->uri`).
    pub const KEEP_REQUEST_LINE: u32 = 1 << 6;
    /// PROXY header has already been prepended on the server connection.
    pub const SEND_PROXY_PREPENDED: u32 = 1 << 7;
    /// Backend retries a failed connection (`retry-on conn-failure`).
    pub const RETRY_CONN: u32 = 1 << 8;
    /// Stream was redispatched (`SF_REDISP`).
    pub const REDISPATCHED: u32 = 1 << 9;
    /// Load balancer picked the stream's server (not `use-server`/cookie/stick).
    pub const LB_PICKED: u32 = 1 << 10;
    /// `tcp-request session` rules wait for the PROXY header.
    pub const SESSION_RULES_PENDING: u32 = 1 << 11;
    /// Client connection failed (TLS error, socket error), not a clean close/reset.
    pub const CLI_FAILED: u32 = 1 << 12;
    /// Backend `tcp-request content` rules are waiting.
    pub const BE_INSPECT: u32 = 1 << 13;
    /// First GOAWAY of an HTTP/2 `timeout client` has been sent.
    pub const H2_IDLE_GOAWAY: u32 = 1 << 14;
    /// 400 linger for a stalled upload: hold client for one more `timeout client`.
    pub const CLI_LINGER: u32 = 1 << 15;
    /// H2 output was waiting for the client when the timer was last set.
    pub const H2_OUT_WAITED: u32 = 1 << 16;
    /// H2 request head was partly received when the timer was last set.
    pub const H2_HEAD_PARTIAL: u32 = 1 << 17;
    /// In `mode tcp`, at least one client read completed without EOF/reset (`WouldBlock` or
    /// zero bytes), so a later EOF/reset was not already pending at `accept()` (T716).
    pub const CLI_READ_SEEN: u32 = 1 << 18;
    /// The `socks4` tunnel's 16-byte request is not yet fully written (`CO_FL_SOCKS4_SEND`).
    pub const SOCKS4_SEND: u32 = 1 << 19;
    /// The `socks4` tunnel's 8-byte reply is not yet read (`CO_FL_SOCKS4_RECV`).
    pub const SOCKS4_RECV: u32 = 1 << 20;
    /// The `socks4` handshake failed (`Step::Failed`); retried as a connect failure.
    pub const SOCKS4_FAILED: u32 = 1 << 21;
    /// Bit shift and mask for the `0..=16` bytes already sent in the SOCKS4 request.
    pub const SOCKS4_SENT_SHIFT: u32 = 22;
    pub const SOCKS4_SENT_MASK: u32 = 0x1f << SOCKS4_SENT_SHIFT;
    /// Every `SOCKS4_*` flag bit.
    pub const SOCKS4_ALL: u32 = SOCKS4_SEND | SOCKS4_RECV | SOCKS4_FAILED | SOCKS4_SENT_MASK;
    /// Client connection was accepted on an `AF_UNIX` stream bind (`bind unix@` or `/path`).
    pub const CLI_UNIX: u32 = 1 << 27;
    /// The backend had been chosen and its rules answered the request (a `http-request`
    /// `return`/`redirect`/`auth`/`deny`/`reject`/`silent-drop`, its `stats uri` page, or a
    /// `tcp-request content` reject): the stream counts on the backend row although its
    /// termination state is `LR` or `PR` and no server was ever contacted.
    pub const BE_REJECTED: u32 = 1 << 28;
    /// The client's timer was armed this pass while its write side is shut (`ScState::ShutW`),
    /// on `timeout client`: the engine applies the frontend's `timeout client-fin` over it
    /// right after the pass (the engine's `apply_fin_timeouts`). The common pass
    /// never sets it, so it reads no fin timeout.
    pub const CLI_FIN_ARMED: u32 = 1 << 29;
    /// The server's, as [`CLI_FIN_ARMED`], for the backend's `timeout server-fin`.
    pub const SRV_FIN_ARMED: u32 = 1 << 30;
    /// Both `*_FIN_ARMED` bits.
    pub const FIN_ARMED: u32 = CLI_FIN_ARMED | SRV_FIN_ARMED;
    /// `option disable-h2-upgrade`: the implicit h2c upgrade (a plain-HTTP/1 listener meeting
    /// an HTTP/2 connection preface) is refused with 405 instead.
    pub const H2_UPGRADE_DISABLED: u32 = 1 << 31;
}

/// Packed boolean flags on [`TcpSession`].
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SessFlags(pub u32);

impl SessFlags {
    /// Returns `true` if any bit in `f` is set.
    #[must_use]
    #[inline(always)]
    pub const fn has(self, f: u32) -> bool {
        self.0 & f != 0
    }

    /// Sets every bit in `f`.
    #[inline(always)]
    pub const fn set(&mut self, f: u32) {
        self.0 |= f;
    }

    /// Clears every bit in `f`.
    #[inline(always)]
    pub const fn clear(&mut self, f: u32) {
        self.0 &= !f;
    }

    /// Sets or clears every bit in `f` according to `val`.
    #[inline(always)]
    pub const fn set_to(&mut self, f: u32, val: bool) {
        self.0 = (self.0 & !f) | (0u32.wrapping_sub(val as u32) & f);
    }

    /// Clears `f` and returns whether any bit in `f` was set.
    #[inline(always)]
    pub const fn take(&mut self, f: u32) -> bool {
        let was = self.has(f);
        self.clear(f);
        was
    }

    /// Sets or clears `f` according to `val` and returns the previous state.
    #[inline(always)]
    pub const fn replace(&mut self, f: u32, val: bool) -> bool {
        let was = self.has(f);
        self.set_to(f, val);
        was
    }
}

/// PROXY protocol acceptance state on a client connection.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum AcceptProxy {
    /// Not expecting a PROXY header.
    #[default]
    Off,
    /// Expecting a PROXY v1 or v2 header (`accept-proxy`).
    Any,
    /// Expecting a PROXY v2 header only (`accept-proxy-v2`).
    V2Only,
    /// The PROXY header has been received and applied.
    Done,
}

impl AcceptProxy {
    /// Returns `true` while waiting for the client's PROXY header.
    #[must_use]
    #[inline(always)]
    pub const fn is_pending(self) -> bool {
        matches!(self, Self::Any | Self::V2Only)
    }
}

/// Client-side forced HTTP protocol (when not plain HTTP/1.x or ALPN-negotiated).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum ClientProto {
    /// Default: HTTP/1.x or ALPN-negotiated HTTP/2.
    #[default]
    Auto,
    /// Bind is `proto h2`: HTTP/2 mux from the first byte.
    H2,
    /// HTTP/3 request stream or QUIC owner.
    H3,
}

/// What a stick counter slot tracks: the table (its proxy's index), the key as the table keeps it
/// (cut to its `len`, encoded once, held inline up to 63 bytes), and where the entry
/// was when the slot took it. The handle only spares the lookup by key: one whose entry is gone
/// no longer matches, and the key is looked up again.
pub type Tracked = (usize, KeyBytes, Option<alcyon_stick_table::table::EntryHandle>);

/// A stick counter slot.
pub type ScSlot = Option<Tracked>;

/// The slots a session or stream tracks stick counters in (`track-sc*`). Slots 0 and 1 are
/// inline; slot 2 is inline too until a slot above it is tracked (`global tune.stick-counters <n>`
/// raises the ceiling from 3 to `n`), then slots 2..=100 move to one box.
///
/// Held behind [`TrackedSc`] (a `ColdBox` backed by [`TRACKED_SC_POOL`], E3-2) so `TcpSession`
/// pays only 8 bytes inline and untracked connections allocate nothing.
#[derive(Debug, Clone, Default)]
pub struct TrackedScInner {
    inline: [ScSlot; 2],
    high: HighSc,
    /// The slots a rule of the stream took (`STKCTR_TRACK_CONTENT`), one bit each: they are let
    /// go when their request ends; the others are the connection's.
    content: u128,
}

/// Slot 2, or slots 2..=100 once a slot above 2 is tracked.
#[derive(Debug, Clone, Default)]
enum HighSc {
    #[default]
    Empty,
    Slot2(Tracked),
    /// As long as the highest slot used so far.
    Boxed(Vec<ScSlot>),
}

alcyon_alloc::declare_pool!(
    /// `show pools` `tracked_sc`: pooled [`TrackedScInner`] boxes for sessions and streams with
    /// `track-sc*` rules (E3-2).
    pub static TRACKED_SC_POOL: Pool<Box<TrackedScInner>> = alcyon_alloc::PoolSpec::new("tracked_sc");
);

impl alcyon_alloc::Poolable for Box<TrackedScInner> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<TrackedScInner>()
    }

    fn reset(&mut self, _wipe: bool) {
        TrackedScInner::clear(self);
    }

    fn try_new() -> Option<Self> {
        Some(Box::new(TrackedScInner::default()))
    }
}

/// Cold, pool-backed wrapper around [`TrackedScInner`] (8 bytes inline on [`TcpSession`], E3-2).
///
/// Untracked sessions and H2/H3 streams without stream-level `track-sc*` rules hold `None` and
/// allocate nothing. Returning a box on `clear()` or `Drop` recycles it into [`TRACKED_SC_POOL`].
#[derive(Debug)]
pub struct TrackedSc(alcyon_alloc::ColdBox<TrackedScInner>);

impl Default for TrackedSc {
    #[inline]
    fn default() -> Self {
        Self(alcyon_alloc::ColdBox::none())
    }
}

impl Drop for TrackedSc {
    #[inline]
    fn drop(&mut self) {
        self.0.reset(&TRACKED_SC_POOL);
    }
}

impl TrackedSc {
    /// Empty (unallocated) tracked-counter set.
    #[must_use]
    #[inline]
    pub const fn none() -> Self {
        Self(alcyon_alloc::ColdBox::none())
    }

    /// Whether a cold box is currently allocated.
    #[must_use]
    #[inline]
    pub fn is_allocated(&self) -> bool {
        self.0.is_some()
    }

    /// Inner slots, if a box is allocated.
    #[must_use]
    #[inline]
    pub fn as_inner(&self) -> Option<&TrackedScInner> {
        self.0.as_ref()
    }

    /// The (table, key) a slot tracks, or `None`.
    #[must_use]
    #[inline]
    pub fn get(&self, slot: usize) -> Option<&Tracked> {
        self.0.as_ref()?.get(slot)
    }

    /// The (table, key) a slot tracks, mutably.
    /// A caller that changes either clears the handle, which is the old entry's.
    #[must_use]
    #[inline]
    pub fn get_mut(&mut self, slot: usize) -> Option<&mut Tracked> {
        self.0.as_mut()?.get_mut(slot)
    }

    /// Set (or clear, with `None`) the slot's (table, key). Allocates a pooled box on the first
    /// `Some` write.
    #[inline]
    pub fn set(&mut self, slot: usize, v: ScSlot) {
        if v.is_none() {
            if let Some(t) = self.0.as_mut() {
                t.set(slot, None);
            }
            return;
        }
        if let Some(t) = self.0.get_or_init(&TRACKED_SC_POOL) {
            t.set(slot, v);
        }
    }

    /// [`Self::set`] for a rule of the stream (`tcp-request content`, `http-request`,
    /// `http-response track-sc*`): [`Self::end_request`] lets go of the slot.
    #[inline]
    pub fn set_content(&mut self, slot: usize, v: Tracked) {
        if let Some(t) = self.0.get_or_init(&TRACKED_SC_POOL) {
            t.set(slot, Some(v));
            t.content |= 1u128 << slot;
        }
    }

    /// The request is over (`stream_stop_content_counters`): `f(tracked, true)` for each slot
    /// the stream took, which is then free, and `f(tracked, false)` for each of the connection's.
    /// The box goes back to [`TRACKED_SC_POOL`] when nothing is left in it.
    #[inline]
    pub fn end_request(&mut self, mut f: impl FnMut(&Tracked, bool)) {
        let Some(t) = self.0.as_mut() else { return };
        let content = std::mem::take(&mut t.content);
        let mut left = false;
        t.for_each(|slot, v| {
            let mine = content & (1u128 << slot) != 0;
            left |= !mine;
            f(v, mine);
        });
        if left {
            (0..=100).filter(|slot| content & (1u128 << slot) != 0).for_each(|slot| t.set(slot, None));
        } else {
            self.clear();
        }
    }

    /// Makes `self`, empty until now, hold what `other` does.
    pub fn copy_from(&mut self, other: &Self) {
        other.for_each(|slot, v| self.set(slot, Some(v.clone())));
    }

    /// Whether no slot holds anything (the usual case).
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.as_ref().is_none_or(TrackedScInner::is_empty)
    }

    /// Clear every slot and return any allocated box to [`TRACKED_SC_POOL`].
    #[inline]
    pub fn clear(&mut self) {
        self.0.reset(&TRACKED_SC_POOL);
    }

    /// Whether the slots above 2 are in use (an overflow box is allocated).
    #[must_use]
    #[inline]
    pub fn has_high(&self) -> bool {
        self.0.as_ref().is_some_and(TrackedScInner::has_high)
    }

    /// Calls `f(slot, &(table, key))` for every slot that holds one, in slot order.
    #[inline]
    pub fn for_each(&self, f: impl FnMut(usize, &Tracked)) {
        if let Some(t) = self.0.as_ref() {
            t.for_each(f);
        }
    }
}

thread_local! {
    /// Fast-path flag: `true` only while an H2/H3 child stream is running AND its live owner
    /// connection has an allocated `TrackedSc` box (E3-2).
    static OWNER_SC_SET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The live owner connection's `TrackedSc`, swapped in for the duration of a child stream's
    /// run and swapped back on every exit point (mirroring `alcyon_sample::vars::enter_sess`).
    static OWNER_SC: std::cell::RefCell<TrackedSc> = const { std::cell::RefCell::new(TrackedSc::none()) };
}

/// Bind an H2/H3 owner connection's `TrackedSc` for the duration of a child stream's run (E3-2).
/// Zero cost when the owner tracks no stick counters.
#[inline]
pub fn enter_owner_sc(owner: &mut TrackedSc) {
    if owner.is_allocated() {
        OWNER_SC.with(|cell| {
            *cell.borrow_mut() = std::mem::replace(owner, TrackedSc::none());
        });
        OWNER_SC_SET.set(true);
    }
}

/// Return the bound owner `TrackedSc` to `owner` (or recycle it into `TRACKED_SC_POOL` if
/// `owner` is `None`). No-op if nothing was bound.
#[inline]
pub fn leave_owner_sc(owner: Option<&mut TrackedSc>) {
    if OWNER_SC_SET.replace(false) {
        OWNER_SC.with(|cell| {
            let taken = std::mem::replace(&mut *cell.borrow_mut(), TrackedSc::none());
            if let Some(o) = owner {
                *o = taken;
            }
        });
    }
}

/// Run `f` with the bound owner connection's [`TrackedScInner`], if any. Fast-path is a single
/// thread-local bool check.
#[inline]
pub fn with_owner_sc<R>(f: impl FnOnce(&TrackedScInner) -> R) -> Option<R> {
    if !OWNER_SC_SET.get() {
        return None;
    }
    OWNER_SC.with(|cell| {
        let guard = cell.borrow();
        guard.as_inner().map(f)
    })
}

/// Whether the bound owner connection currently tracks `slot`.
#[must_use]
#[inline]
pub fn owner_sc_has(slot: usize) -> bool {
    with_owner_sc(|t| t.get(slot).is_some()).unwrap_or(false)
}

impl TrackedScInner {
    /// The (table, key) a slot tracks, or `None`.
    #[must_use]
    #[inline]
    pub fn get(&self, slot: usize) -> Option<&Tracked> {
        if slot < 2 {
            return self.inline[slot].as_ref();
        }
        match &self.high {
            HighSc::Empty => None,
            HighSc::Slot2(v) => (slot == 2).then_some(v),
            HighSc::Boxed(b) => b.get(slot - 2)?.as_ref(),
        }
    }

    /// The (table, key) a slot tracks, mutably.
    /// A caller that changes either clears the handle, which is the old entry's.
    #[must_use]
    pub fn get_mut(&mut self, slot: usize) -> Option<&mut Tracked> {
        if slot < 2 {
            return self.inline[slot].as_mut();
        }
        match &mut self.high {
            HighSc::Empty => None,
            HighSc::Slot2(v) => (slot == 2).then_some(v),
            HighSc::Boxed(b) => b.get_mut(slot - 2)?.as_mut(),
        }
    }

    /// Set (or clear, with `None`) the slot's (table, key). The box is allocated on the first
    /// write to a slot above 2, and kept until the session ends.
    #[inline]
    pub fn set(&mut self, slot: usize, v: ScSlot) {
        if slot < 2 {
            self.inline[slot] = v;
            return;
        }
        match &mut self.high {
            _ if slot > 100 => {}
            HighSc::Boxed(b) => {
                if v.is_some() && b.len() < slot - 1 {
                    b.resize_with(slot - 1, || None);
                }
                if let Some(s) = b.get_mut(slot - 2) {
                    *s = v;
                }
            }
            high if slot == 2 => *high = v.map_or(HighSc::Empty, HighSc::Slot2),
            _ if v.is_none() => {}
            high => {
                let mut b: Vec<ScSlot> = Vec::new();
                b.resize_with(slot - 1, || None);
                if let HighSc::Slot2(two) = std::mem::take(high) {
                    b[0] = Some(two);
                }
                b[slot - 2] = v;
                *high = HighSc::Boxed(b);
            }
        }
    }

    /// Whether no slot holds anything (the usual case).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inline.iter().all(Option::is_none)
            && match &self.high {
                HighSc::Empty => true,
                HighSc::Slot2(_) => false,
                HighSc::Boxed(b) => b.iter().all(Option::is_none),
            }
    }

    /// Clear every slot, keeping an allocated box (the common case never allocates).
    pub fn clear(&mut self) {
        self.inline = [None, None];
        self.content = 0;
        match &mut self.high {
            HighSc::Boxed(b) => b.iter_mut().for_each(|s| *s = None),
            high => *high = HighSc::Empty,
        }
    }

    /// Whether the slots above 2 are in use (a box is allocated).
    #[must_use]
    pub fn has_high(&self) -> bool {
        matches!(self.high, HighSc::Boxed(_))
    }

    /// Calls `f(slot, &(table, key))` for every slot that holds one, in slot order. The request
    /// path's walk: a plain loop over the inline slots and one match, cheaper than `iter`'s chain.
    #[inline]
    pub fn for_each(&self, mut f: impl FnMut(usize, &Tracked)) {
        if let Some(v) = &self.inline[0] {
            f(0, v);
        }
        if let Some(v) = &self.inline[1] {
            f(1, v);
        }
        match &self.high {
            HighSc::Empty => {}
            HighSc::Slot2(v) => f(2, v),
            HighSc::Boxed(b) => {
                for (i, s) in b.iter().enumerate() {
                    if let Some(v) = s {
                        f(i + 2, v);
                    }
                }
            }
        }
    }

    /// `(slot, &(table, key))` for every slot that holds one, in slot order.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (usize, &Tracked)> {
        let (two, boxed) = match &self.high {
            HighSc::Empty => (None, None),
            HighSc::Slot2(v) => (Some((2, v)), None),
            HighSc::Boxed(b) => (None, Some(b)),
        };
        self.inline
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|v| (i, v)))
            .chain(two)
            .chain(boxed.into_iter().flat_map(|b| b.iter().enumerate().filter_map(|(i, s)| s.as_ref().map(|v| (i + 2, v)))))
    }

    /// `(slot, &mut (table, key))` for every slot that holds one, in slot order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (usize, &mut Tracked)> {
        let (two, boxed) = match &mut self.high {
            HighSc::Empty => (None, None),
            HighSc::Slot2(v) => (Some((2, v)), None),
            HighSc::Boxed(b) => (None, Some(b)),
        };
        self.inline
            .iter_mut()
            .enumerate()
            .filter_map(|(i, s)| s.as_mut().map(|v| (i, v)))
            .chain(two)
            .chain(boxed.into_iter().flat_map(|b| b.iter_mut().enumerate().filter_map(|(i, s)| s.as_mut().map(|v| (i + 2, v)))))
    }
}

/// Bit 2 of `TcpSession::bc_flags`: the client side closes with RST (`option nolinger`).
pub const NOLINGER_CLI: u8 = 4;
/// Bit 3 of `TcpSession::bc_flags`: the server side closes with RST (`option nolinger`).
pub const NOLINGER_SRV: u8 = 8;
/// Bit 4 of `TcpSession::bc_flags`: the exchange was cut short, so the server gets a FIN before
/// its connection is reset.
pub const FIN_SRV: u8 = 16;
/// Bit 5 of `TcpSession::bc_flags`: the server connection is reset with no FIN before it. A TLS
/// one still says `close_notify`, which `option nolinger` leaves out.
pub const RESET_SRV: u8 = 32;
/// Bit 6 of `TcpSession::bc_flags`: the server authenticated the connection (`401` with `NTLM` or
/// `Negotiate`, `conn_set_private`): it speaks for this client and never carries another's request.
pub const PRIVATE_SRV: u8 = 64;

/// Rare per-stream state, behind one pointer in [`StreamCore`] (C0383 feedback): a
/// websocket upgrade request or a bandwidth limiter, held together so `StreamCore`
/// stays at its 1040-byte bound. `None` until either is used; the forward path
/// checks the `None` only.
#[derive(Default)]
pub struct RareStream {
    /// What the request in flight asked for of a websocket upgrade, for its response
    /// (`crate::websocket`); `None` for one that asked for no upgrade.
    pub req_ws: Option<crate::websocket::ReqWs>,
    /// The limits `set-bandwidth-limit` rules set on the stream (C0383, T701).
    pub bwlim: crate::bwlim::Bwlims,
}

impl alcyon_alloc::Poolable for Box<RareStream> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<RareStream>() + self.bwlim.footprint()
    }
    fn reset(&mut self, _wipe: bool) {
        self.req_ws = None;
        self.bwlim.clear();
    }
    fn try_new() -> Option<Self> {
        Some(Box::default())
    }
}

alcyon_alloc::declare_pool!(
    /// Pooled [`RareStream`] boxes: websocket upgrades and bandwidth limits.
    pub static RARE_STREAM_POOL: Pool<Box<RareStream>> = alcyon_alloc::PoolSpec::new("rare_stream");
);

/// Per-request / per-stream state factored out of [`TcpSession`] (E3-4).
///
/// Embedded inline in [`TcpSession`] (`core`) so the HTTP/1 layout and access cost stay
/// identical, and shared with E3-5's `MuxStream` for multiplexed HTTP/2 and HTTP/3 streams.
pub struct StreamCore {
    pub srv: Option<OwnedFd>,
    /// The transport under the backend server socket: plaintext, or TLS over the same fd.
    pub srv_xprt: ServerXprt,
    // A `socks4` tunnel in flight (`socks4 <proxy>`) is signalled by the
    // `SOCKS4_SEND` / `SOCKS4_RECV` bits on `flags`, not a field: the request is rebuilt
    // on the stack from the (fixed) target on every drive, the reply is peeked
    // all-or-nothing, and the two phases map one-to-one onto the two bits. No per-
    // connection storage, so `TcpSession`'s size bound (`struct_sizes.rs`) holds.
    pub req_uri: ReqText,
    pub req_method: ReqText,
    /// Bytes of the request body the HTX message holds (block header included), fixed when
    /// the rules first size it: the body is read once, so a later rule list (the backend's)
    /// finds it as it was, less the room the rewrites before it took (`req_htx_init`).
    pub req_body_htx: std::cell::Cell<Option<usize>>,
    pub req_headers: Option<Vec<(String, String)>>,
    pub htx_buf: Buf,
    pub htx_tail: usize,
    pub htx_blocks: usize,
    /// The length of an HTTP/1 request head indexed in place in `htx_buf` (X2): the head is
    /// copied to its front, the rest is the reserve ([`StreamCore::htx_region`]); 0 for an HTX
    /// built from fields.
    pub htx_head: u32,
    /// X3b-2: an edited head (`htx_modified`) not written out of its HTX before the server was
    /// picked, because the session's server connection speaks h2, which takes the blocks:
    /// written at the send only if the text goes ([`TcpSession::write_deferred_head`]), its names
    /// in lower case when this holds `Some(true)`. A retry or another server writes it then.
    pub req_head_deferred: Option<bool>,
    /// Rare per-stream state (websocket upgrade, bandwidth limiter), behind one
    /// pointer: `None` until a rule or head needs it.
    pub rare: alcyon_alloc::ColdBox<RareStream>,
    pub cli_state: ScState,
    pub srv_state: ScState,
    /// Client to server.
    pub req: Buf,
    /// Server to client.
    pub rep: Buf,
    /// The chosen backend's `timeout tunnel` and `timeout queue`, in ms (0: none). The queue
    /// one is `timeout connect` where the backend has no `timeout queue` of its own (the
    /// value `HAProxy` is configured with). What `set-timeout` set for the stream is in
    /// `timeouts_set` and wins; see [`StreamCore::tunnel_ms`] and [`TcpSession::queue_ms`].
    pub be_tunnel_ms: u32,
    pub be_queue_ms: u32,
    /// The request waits for a server slot (`maxconn`): see [`QueueWait`].
    pub queue: QueueSlot,
    /// Connect attempts left before giving up.
    pub conn_retries: u16,
    /// The retry budget this stream started with, `s->max_retries` in HAProxy: what
    /// `cur_max_retries` reports while `conn_retries` counts down.
    pub max_retries: u16,
    pub srv_exp: Tick,
    pub conn_exp: Tick,
    /// Earliest tick at which a failed connect may be retried.
    ///
    /// `HAProxy` calls this the turn-around state (`SC_ST_TAR`). After an asynchronous
    /// connect failure it waits `MIN(1s, timeout connect)` before retrying the *same*
    /// server, because an instant retry almost always reproduces the same error and
    /// just burns the retry budget. See `src/backend.c:2890`.
    pub retry_after: Tick,
    /// When the server connection kept after a response goes back to the server's lists
    /// if no next request has taken it (T187; unset while none is kept).
    pub srv_park_exp: Tick,
    /// The configured address of the server the stream is connected, or connecting, to
    /// (`%si` and the stats read it); `None` while it has none. Set when a connect is
    /// made, cleared when the server is released, and moved with the server connection.
    /// The socket's own destination, `bc_dst`, is derived from it: [`TcpSession::bc_dst`].
    pub target_addr: Option<SocketAddr>,
    /// `%bi` and `%bp`: the local address of the server connection, read once when it is
    /// attached (T474). Cleared and moved with `target_addr`. A plain `SocketAddr`, as
    /// `fc_src` and `fc_dst`: a packed form cost ~700 instructions per request in the
    /// rules scenario, unpacked for every `SampleContext` the rules build (T515).
    pub bc_src: Option<SocketAddr>,
    /// The server connection's `conn->err_code`: [`BC_CONNECTED`] once connected, the
    /// failure of a connect, `None` while there is none or it is connecting: `bc_err`.
    pub bc_err: Option<&'static alcyon_sample::ConnErr<'static>>,
    pub ending: Option<Ending>,
    /// Packed boolean session/stream flags (`HAProxy`'s `s->flags`, less frequent bits).
    pub flags: SessFlags,
    /// HTX buffer holds a parsed request head.
    pub has_htx: bool,
    /// HTX was edited since the head in `req` was written from it.
    pub htx_modified: bool,
    /// An HTTP/2 or HTTP/3 request head is in the HTX alone, not yet written to `req`.
    pub req_head_pending: bool,
    /// Server socket is drained (`fd_cant_recv`).
    pub srv_cant_recv: bool,
    /// Last `advance` stopped at its pass bound while still making progress.
    pub passes_ran_out: bool,
    /// First request on this connection.
    pub is_first_req: bool,
    /// `option http-drop-request-trailers` of the chosen backend.
    pub drop_req_trailers: bool,
    /// Kept server connection: bit 0 is idle between transactions, bit 1 means the last
    /// server response was a `401` with `WWW-Authenticate` of `NTLM` or `Negotiate`, so the
    /// next request must go back on this connection (T281). Packed in one byte: a session is
    /// held per connection (`struct_sizes`). Bits 2 and 3 are `option nolinger`: the client
    /// and server sides close with RST instead of FIN (`PR_O_TCP_NOLING`), set once at accept
    /// and connect from the proxy.
    pub bc_flags: u8,
    /// The PROXY header the server connection opened with, if any: a later request reuses
    /// that connection only if it would send the same one.
    pub send_proxy_header: Vec<u8>,
    /// Output still to go into `rep`: the overflow of a local reply, or a Prometheus scrape
    /// produced chunk by chunk (`crate::promex::pump`). One pointer for both, so that only
    /// the sessions that have one pay for it.
    pub pending_resp: Option<Box<PendingOut>>,
    /// A `tcp-request content do-resolve` or an `http-request do-resolve` (with its
    /// `BodyWait::resolve`) waits (T489): 0, or its rule + 1 in the top 8 bits and the low 24
    /// bits of the cache mark it asked at (`resolvers::dr_mark`). One field for both: a stream
    /// waits on one rule at a time. Packed: a session is held per connection (`struct_sizes`).
    pub dr_wait: u32,
    /// TCP mode, `tcp-response content` inspection state (`ColdBox`: 8 bytes, `None` unless
    /// the backend has `tcp-response content` rules).
    pub res_inspect: alcyon_alloc::ColdBox<ResInspect>,
    /// The per-request state (O1a): the transaction, the log's measures and captures, the
    /// variables, the stick keys taken, the timeouts set. Made with the session, reset in
    /// place between the requests of a connection ([`crate::stream::Stream::reset`]).
    pub strm: crate::stream::Stream,
    /// Stream-level `track-sc*` slots (and on H1, also connection-level slots).
    pub tracked_sc: TrackedSc,
}

/// What a connection's session knows of the connection itself, set at accept (E3-5b): an
/// HTTP/2 or HTTP/3 stream copies it from its owner when it starts and never changes it. Field
/// order is by alignment (no padding between them).
#[derive(Clone)]
pub struct ConnFacts {
    /// The name of the bind that accepted this connection (`so_name`).
    pub so_name: Option<Arc<str>>,
    pub bufsize: usize,
    pub maxrewrite: usize,
    pub fc_src: Option<SocketAddr>,
    pub fc_dst: Option<SocketAddr>,
    /// The id of the bind that accepted this connection (`so_id`); `0` means unset
    /// (`bind ... id` requires `> 0`, and auto-assigned listener ids start at `1`).
    pub so_id: u32,
    /// The `http-hardening` profile index of the bind that accepted this connection
    /// (`crate::http_hardening::NO_PROFILE` = none). The H1 parser reads the profile's mask
    /// from the registry for every request head, so a `set http-hardening` applies from the
    /// next request of this connection.
    pub http_hardening_profile: u32,
    /// `timeout http-request`, in ms (0: none), and when it ends for the request head now
    /// being received: from the connection for its first request, from the first byte of
    /// a later one. It ends with the head, and does not move with the client's progress.
    pub http_request_ms: u32,
    /// Which HTTP parser validates this connection's request heads.
    ///
    /// A `ParserKind` rather than a `Box<dyn HttpStream>`: it is `Copy`, so the session
    /// carries two bytes instead of a trait object, and the stream is built only when
    /// there is a head to check.
    pub parser_kind: ParserKind,
    pub mode: Mode,
    /// Forced client HTTP protocol (`proto h2` or HTTP/3).
    pub client_proto: ClientProto,
    /// `option accept-unsafe-violations-in-http-request` on the frontend.
    pub accept_unsafe_request: bool,
}

/// The per-stream state a session keeps for itself (E3-5b): timeouts a rule may set, the
/// client-side deadlines, and the accounting not yet credited. A stream of an HTTP/2 or HTTP/3
/// connection has its own, started from its owner's. Field order is by alignment.
pub struct StreamLocal {
    /// What the stick-table entries this session tracks have been credited of `bytes_in`
    /// (`flush_stick_bytes`).
    pub stick_acct_in: u64,
    /// What the servers sent in the requests that are over and not credited yet.
    pub stick_out_pending: u64,
    pub created_at: u64,
    /// The client's address as this stream holds it (`%ci`, `src`): the connection's, or what
    /// `tcp-request session set-src`, a PROXY header or a stream-level `set-src` made it.
    /// Written per request on H1 ([`Self::reset_addrs`]) and per stream by a stream of an
    /// HTTP/2 or HTTP/3 connection.
    pub client_addr: Option<SocketAddr>,
    /// The address the client connected to, as `client_addr` (`%fi`, `dst`).
    pub server_addr: Option<SocketAddr>,
    pub timeouts: Timeouts,
    /// Deadline for the operation currently in flight on each side.
    pub cli_exp: Tick,
    /// Deadline for `tcp-request content` rules (`Tick::ETERNITY` when unset).
    pub inspect_exp: Tick,
    /// When a byte last went through a tunnel: what the timers of its two sides count from once
    /// one of them is half-closed ([`TcpSession::io_since`]). Any pass moves it before that.
    pub last_io: Tick,
}

impl ConnFacts {
    /// The bind id (`so_id`), or `None` when unset (`0`).
    #[inline(always)]
    #[must_use]
    pub const fn so_id_opt(&self) -> Option<u32> {
        if self.so_id != 0 {
            Some(self.so_id)
        } else {
            None
        }
    }

    /// What a stream of an HTTP/2 or HTTP/3 connection takes of its owner's facts when it is
    /// made ([`TcpSession::h2_child_of`]). Not `mode`, `client_proto` (the stream's own, from
    /// `new_with_mode` and `h3_child_facts`) nor `so_name`'s allocation (cloned in place).
    #[inline]
    pub fn inherit(&mut self, owner: &ConnFacts) {
        self.parser_kind = owner.parser_kind;
        self.so_name.clone_from(&owner.so_name);
        self.so_id = owner.so_id;
        self.http_request_ms = owner.http_request_ms;
        self.fc_src = owner.fc_src;
        self.fc_dst = owner.fc_dst;
        self.bufsize = owner.bufsize;
        self.maxrewrite = owner.maxrewrite;
        self.accept_unsafe_request = owner.accept_unsafe_request;
        self.http_hardening_profile = owner.http_hardening_profile;
    }
}

impl StreamLocal {
    /// The addresses a stream starts from: the session's (`sess`: a PROXY header's or
    /// `tcp-request session set-src`/`set-dst`'s), else the connection's (`facts`). Called when
    /// a request starts on H1 ([`TcpSession::reset_for_next_request`]) and when a stream of an
    /// HTTP/2 or HTTP/3 connection starts ([`TcpSession::h2_child_init`]). Unset (no PROXY
    /// header, no session set-src/dst): one null check.
    #[inline]
    pub fn reset_addrs(&mut self, facts: &ConnFacts, sess: Option<&SessAddr>) {
        match sess {
            None => {
                self.client_addr = facts.fc_src;
                self.server_addr = facts.fc_dst;
            }
            Some(a) => {
                self.client_addr = a.src.or(facts.fc_src);
                self.server_addr = a.dst.or(facts.fc_dst);
            }
        }
    }

    /// What a stream of an HTTP/2 or HTTP/3 connection takes of its owner's per-stream state
    /// when it starts ([`TcpSession::h2_child_init`]): the bytes not credited yet are the
    /// stream's to credit (with its request) and the connection's accounting moves past them
    /// (`owner_bytes_in_at_start`: the owner's log's), so a stream served beside it does not
    /// credit them again; the `tcp-request content` deadline the owner armed for its next
    /// request is the stream's. The addresses are [`Self::reset_addrs`]'s.
    #[inline]
    pub fn take_from_owner(&mut self, owner: &mut StreamLocal, owner_bytes_in_at_start: u64) {
        self.stick_acct_in = owner.stick_acct_in;
        self.stick_out_pending = std::mem::take(&mut owner.stick_out_pending);
        owner.stick_acct_in = owner.stick_acct_in.max(owner_bytes_in_at_start);
        self.created_at = crate::txnlog::created_at_ns();
        self.inspect_exp = std::mem::replace(&mut owner.inspect_exp, Tick::ETERNITY);
    }

    /// The client's deadline for the pre-request handshake that is about to run (see
    /// [`TcpSession::arm_handshake`]).
    #[inline]
    pub fn arm_handshake(&mut self, now: Tick, client_hs_ms: u32) {
        let ms = if client_hs_ms != 0 { client_hs_ms } else { self.timeouts.client };
        self.cli_exp = if ms == 0 { Tick::ETERNITY } else { now.add(ms) };
    }
}

pub struct TcpSession {
    /// Per-request / per-stream state embedded inline (E3-4): zero indirection on H1.
    pub core: StreamCore,
    /// Connection facts copied from the owner by a stream ([`ConnFacts`]).
    pub facts: ConnFacts,
    /// Per-stream state the session keeps for itself ([`StreamLocal`]).
    pub local: StreamLocal,
    /// The client's socket, none for a stream of an HTTP/2 connection (T280). Outside this
    /// module it is reached through `cli_fd` only.
    cli: ClientSide,
    /// The transport under the client socket: plaintext, or TLS over the same fd.
    ///
    /// `ClientXprt::Plain` is what every session had implicitly before this existed and
    /// compiles to the same `raw::recv`/`raw::send` calls.
    pub cli_xprt: ClientXprt,
    /// Set when the PROXY header was refused: the connection logs that, not a request.
    pub proxy_hdr_err: Option<ProxyHdrError>,
    pub cliexp: Vec<CompiledExp>,
    pub srvexp: Vec<CompiledExp>,
    /// `timeout http-keep-alive`, in ms (0: none): the wait between a response and the next
    /// request's first byte. Without it that wait is `timeout http-request`, then
    /// `timeout client`.
    pub keep_alive_ms: u32,
    pub req_exp: Tick,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// The HTTP/2 glitches already credited to the tracked entries (`glitch_cnt`).
    pub glitches_credited: u32,
    /// PROXY protocol acceptance state on the client connection.
    pub accept_proxy: AcceptProxy,
    /// Client socket is drained (`fd_cant_recv`).
    pub cli_cant_recv: bool,
    /// The H1 per-connection request counter (`fs.id`): 0 on the first request of the
    /// connection, 1 on the second, ... Counted on the connection itself, so a kept-alive
    /// connection reads its own count. Not used on HTTP/2, where the stream ID is the id.
    pub req_index: u32,
    /// `req_exp` is the idle wait, not a request head's.
    pub req_idle: bool,
    pub proxy_info: Option<Box<alcyon_proto::ProxyInfo>>,
    /// The client address as the session holds it (`HAProxy`'s `sess->src`/`sess->dst`):
    /// what `tcp-request session set-src`/`set-dst` and a received PROXY header write, and
    /// what each new request's stream inherits ([`Self::reset_for_next_request`],
    /// [`Self::h2_child_init`]). `None` until one of those sets it; until then the stream
    /// reads the connection's value (`fc_src`) through it.
    ///
    /// Boxed, both addresses in one box: two plain `Option<SocketAddr>` cost every
    /// connection 64 bytes (`struct_sizes`), and they are `None` unless a PROXY header or a
    /// session-level set-src/dst arrived. This is `HAProxy`'s own shape (`sess->src` is a
    /// pointer that stays NULL until set): 8 bytes and no allocation on a connection that
    /// does not use it, one allocation on one that does. Not folded into `proxy_info`: a
    /// `tcp-request session set-src` sets it without any PROXY header. Read through
    /// [`Self::sess_src`]/[`Self::sess_dst`] (and the cold view's
    /// [`ColdConn::saved_syn`]), written through
    /// [`Self::sess_addr_mut`] and, for the recorded SYN, once at accept; an HTTP/2 stream
    /// reads its connection's ([`Self::h2_child_init`]), so the box is never cloned per
    /// stream.
    pub sess_addr: Option<Box<SessAddr>>,
    pub h2_ctx: Option<Box<H2MuxContext>>,
    /// `idle_start` of an HTTP/2 connection (`struct h2c`): when it last went idle (no
    /// stream, nothing to send), or when the request now being received began. The idle
    /// timeouts count from here, not from the last byte.
    pub h2_idle_start: Tick,
    /// The session's part in an HTTP/2 connection (T280): the owner of the connection, with
    /// its streams' entries, or one of those streams. Boxed, as most sessions are neither.
    pub h2_role: Option<Box<H2Role>>,
    /// Shared by value from the engine's `global_h2_flood_config` (`Arc`), so this stays an 8-byte
    /// `Option<Arc<..>>` instead of copying the whole config by value (which would grow the
    /// per-connection `TcpSession` past its size bound). `None` in the constructor; the engine sets
    /// it when it admits a connection.
    pub h2_flood_config: Option<Arc<alcyon_proto::H2FloodConfig>>,
    /// The HTTP/1 glitches seen on the client connection's request heads (an `accept-unsafe`
    /// violation let through): `tune.h1.fe.glitches-threshold` counts these, and `fc_glitches`
    /// reads them. `0` while the option is off, or none seen yet. `u16`: the counter is killed at
    /// the threshold (always <= 65535) before it can wrap; without a threshold the count only
    /// matters for `fc_glitches` and is never expected to exceed 65535.
    pub h1_glitches: u16,
    /// The HTTP/1 frontend glitches threshold (`tune.h1.fe.glitches-threshold`), fixed at load.
    /// `0` means no limit.
    pub h1_fe_glitches_threshold: u16,
    /// `option http-use-proxy-header` on the frontend: a request whose target is not origin-form
    /// (an absolute URI or a `CONNECT`) is treated as a forward-proxy request. Fixed at load;
    /// `HttpTxn::use_px_conn` is set once per request from the start line.
    pub use_proxy_header: bool,
    /// The HTTP/1 glitches seen on the server connection's response heads (an
    /// `accept-unsafe` violation let through): `tune.h1.be.glitches-threshold` counts these.
    /// `0` on a new server connection, reset in `attach_server_with_xprt`; survives across
    /// responses on a reused one.
    pub srv_glitches: u16,
}

/// Borrowed, read-only view of the connection-only fields of a [`TcpSession`] (E3-4).
///
/// Built without copies or allocation: on HTTP/1 it borrows from the session itself
/// ([`TcpSession::conn_ref`] / [`TcpSession::split_core_conn`]); on HTTP/2 and HTTP/3 child
/// streams (E3-5's `MuxStream`) it borrows from the owner connection's `TcpSession`.
#[derive(Clone, Copy)]
pub struct ConnRef<'a> {
    pub mode: Mode,
    pub parser_kind: ParserKind,
    pub client_proto: ClientProto,
    pub accept_proxy: AcceptProxy,
    pub cli_xprt: &'a ClientXprt,
    pub cli_fd: Option<i32>,
    pub so_name: Option<&'a str>,
    pub so_id: u32,
    pub fc_src: Option<SocketAddr>,
    pub fc_dst: Option<SocketAddr>,
    pub client_addr: Option<SocketAddr>,
    pub server_addr: Option<SocketAddr>,
    pub proxy_info: Option<&'a alcyon_proto::ProxyInfo>,
    pub sess_addr: Option<&'a SessAddr>,
    pub timeouts: Timeouts,
    pub http_request_ms: u32,
    pub keep_alive_ms: u32,
    pub bufsize: usize,
    pub maxrewrite: usize,
    pub accept_unsafe_request: bool,
    pub http_hardening_profile: u32,
    pub use_proxy_header: bool,
    pub is_first_req: bool,
    pub req_index: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub stick_acct_in: u64,
    pub stick_out_pending: u64,
    pub glitches_credited: u32,
    pub h1_glitches: u16,
    pub h1_fe_glitches_threshold: u16,
    pub created_at: u64,
}

/// Builds a [`ConnRef`] from a `TcpSession`'s connection-only fields, borrowing each field
/// separately so the caller can hold `&mut $s.core` at the same time.
macro_rules! conn_ref_of {
    ($s:expr) => {
        ConnRef {
            mode: $s.facts.mode,
            parser_kind: $s.facts.parser_kind,
            client_proto: $s.facts.client_proto,
            accept_proxy: $s.accept_proxy,
            cli_xprt: &$s.cli_xprt,
            cli_fd: $s.cli.fd().map(|f| std::os::fd::AsRawFd::as_raw_fd(&f)),
            so_name: $s.facts.so_name.as_deref(),
            so_id: $s.facts.so_id,
            fc_src: $s.facts.fc_src,
            fc_dst: $s.facts.fc_dst,
            client_addr: $s.local.client_addr,
            server_addr: $s.local.server_addr,
            proxy_info: $s.proxy_info.as_deref(),
            sess_addr: $s.sess_addr.as_deref(),
            timeouts: $s.local.timeouts,
            http_request_ms: $s.facts.http_request_ms,
            keep_alive_ms: $s.keep_alive_ms,
            bufsize: $s.facts.bufsize,
            maxrewrite: $s.facts.maxrewrite,
            accept_unsafe_request: $s.facts.accept_unsafe_request,
            http_hardening_profile: $s.facts.http_hardening_profile,
            use_proxy_header: $s.use_proxy_header,
            is_first_req: $s.core.is_first_req,
            req_index: $s.req_index,
            bytes_in: $s.bytes_in,
            bytes_out: $s.bytes_out,
            stick_acct_in: $s.local.stick_acct_in,
            stick_out_pending: $s.local.stick_out_pending,
            glitches_credited: $s.glitches_credited,
            h1_glitches: $s.h1_glitches,
            h1_fe_glitches_threshold: $s.h1_fe_glitches_threshold,
            created_at: $s.local.created_at,
        }
    };
}

/// Records what a request asked for of a websocket upgrade; the rare state is taken only when
/// there is one.
fn store_req_ws(rare: &mut alcyon_alloc::ColdBox<RareStream>, ws: Option<crate::websocket::ReqWs>) {
    let r = if ws.is_some() { rare.get_or_init(&RARE_STREAM_POOL) } else { rare.as_mut() };
    if let Some(r) = r { r.req_ws = ws; }
}

impl StreamCore {
    /// The limits' time for the forwarding of this pass.
    #[cold]
    #[inline(never)]
    pub(crate) fn bwlim_stamp(&mut self, now: Tick) {
        if let Some(r) = self.rare.as_mut() { r.bwlim.stamp(now); }
    }

    /// The message whose bytes the limits of a direction count, at its start: the request
    /// (`bwlim-in`) or the response (`bwlim-out`), all of it in TCP mode. `None` when nothing
    /// limits them: no rule did, or the reply is the proxy's own, which `HAProxy` sends past
    /// the filters (`http_forward_proxy_resp`).
    fn bwlim_msg(&self, out: bool, mode: Mode) -> Option<txn::MsgState> {
        if self.rare.as_ref()?.bwlim.is_empty() {
            return None;
        }
        if mode != Mode::Http {
            return Some(txn::MsgState::Tunnel);
        }
        let t = self.strm.txn.as_ref().filter(|t| !t.local)?;
        Some(if out { t.rsp } else { t.req })
    }

    /// What of the first `window` bytes of `rep` (`out`) or `req` the stream's limits let go
    /// now (`bwlim_http_payload`, `bwlim_tcp_payload`): the rest stays for a pass its deadline
    /// brings ([`Self::bwlim_wake`]).
    #[cold]
    #[inline(never)]
    pub(crate) fn bwlim_window(&mut self, out: bool, mode: Mode, window: usize) -> usize {
        let Some(msg) = self.bwlim_msg(out, mode) else { return window };
        let data = if out { self.rep.readable() } else { self.req.readable() };
        self.rare.as_mut().map_or(window, |r| r.bwlim.window(out, msg, &data[..window]))
    }

    /// Of the bytes [`Self::bwlim_window`] let go, `left` are still in the buffer.
    #[cold]
    #[inline(never)]
    pub(crate) fn bwlim_sent(&mut self, out: bool, mode: Mode, left: usize) {
        let Some(msg) = self.bwlim_msg(out, mode) else { return };
        let data = if out { self.rep.readable() } else { self.req.readable() };
        if let Some(r) = self.rare.as_mut() { r.bwlim.sent(out, msg, &data[..left]); }
    }

    /// Writes what [`Self::bwlim_window`] let go, the rest being held, to a socket without TLS:
    /// as more follows, the small pieces a low rate makes leave in whole segments (`HAProxy`
    /// sets `CO_SFL_MSG_MORE` on them). `None` when nothing is held, or with TLS.
    #[cold]
    #[inline(never)]
    fn bwlim_send(&self, out: bool, cli: Option<BorrowedFd<'_>>, window: usize) -> Option<io::Result<Io>> {
        if window == 0 || !self.rare.as_ref()?.bwlim.holds_some(out) {
            return None;
        }
        if out {
            return cli.map(|fd| raw::send_more(fd, &self.rep.readable()[..window]));
        }
        let plain = matches!(self.srv_xprt, ServerXprt::Plain);
        self.srv.as_ref().filter(|_| plain).map(|fd| raw::send_more(fd.as_fd(), &self.req.readable()[..window]))
    }

    /// Whether the limits of a direction hold all there is to send: nothing for the poller or a
    /// timeout to wait for, only [`Self::bwlim_wake`].
    #[cold]
    #[inline(never)]
    fn bwlim_held(&self, out: bool) -> bool {
        self.rare.as_ref().is_some_and(|r| r.bwlim.held(out))
    }

    /// When bytes the limits hold may go.
    #[cold]
    #[inline(never)]
    fn bwlim_wake(&self) -> Tick {
        self.rare.as_ref().map_or(Tick::ETERNITY, |r| r.bwlim.wake())
    }

    /// What the request in flight asked for of a websocket upgrade; `None` when no
    /// rare state is held or the request asked for no upgrade.
    pub fn req_ws(&self) -> Option<crate::websocket::ReqWs> {
        self.rare.as_ref().and_then(|r| r.req_ws)
    }

    /// Record what the request asked for of a websocket upgrade, allocating the
    /// rare box only when there is one.
    pub fn set_req_ws(&mut self, ws: Option<crate::websocket::ReqWs>) {
        store_req_ws(&mut self.rare, ws);
    }

    /// Moves what fits of a pending local reply (`PendingOut::Raw`) into `rep` and drops the reply once all of it is in `rep` and `rep` has gone
    /// out. True if bytes moved. The HTTP/1 side of `TcpSession::drain_pending_raw_h2`.
    #[inline]
    pub(crate) fn pump_pending_raw(&mut self) -> bool {
        let mut changed = false;
        if let Some(PendingOut::Raw(ref data, ref mut offset)) = self.pending_resp.as_deref_mut() {
            // `writable` compacts a used-up tail itself: no room after it means `rep` is full.
            let space = self.rep.writable().len();
            if space > 0 && *offset < data.len() {
                let to_copy = space.min(data.len() - *offset);
                self.rep.writable()[..to_copy].copy_from_slice(&data[*offset..*offset + to_copy]);
                self.rep.commit(to_copy);
                *offset += to_copy;
                changed = true;
            }
            if *offset >= data.len() && self.rep.is_empty() {
                self.pending_resp = None;
            }
        }
        changed
    }

    pub(crate) fn fail_request(&mut self, status: u16, is_h2_child: bool) {
        self.strm.log.term = Some(*b"PR");
        self.req.clear();
        self.req_head_pending = false;
        // A refused request is refused for the log as well: `HAProxy` keeps no line of it
        // (`%r` = `<BADREQ>`) and records no time for it (`%TR` = -1), whatever the head
        // check already wrote of both (T281). The head errors that refuse before either was
        // written are unchanged: `None` and an empty line are what they already were.
        self.strm.log.request = None;
        self.strm.log.request_line.reset();
        self.strm.txn = Some(HttpTxn::failed(status));
        // A stream of an HTTP/2 connection fails alone: its answer goes out as HEADERS and the
        // connection and its other streams go on (T464), so its state is not the connection's.
        if !is_h2_child {
            self.cli_state = ScState::ShutR;
        }
        self.ending.get_or_insert(Ending::Error);
    }

    pub(crate) fn fail_alloc(&mut self, conn: ConnRef<'_>, h2_child: Option<&mut H2Child>) {
        self.ending = Some(Ending::Error);
        // A stream's `bytes_out` is its connection's, which has written before it (SETTINGS,
        // the other streams' frames): its own response has started when its transaction says so.
        let nothing_sent = match h2_child {
            Some(_) => self.strm.txn.as_ref().is_none_or(|t| t.rsp == txn::MsgState::Waiting),
            None => conn.bytes_out == self.strm.log.bytes_out_at_start,
        };
        if conn.mode == Mode::Http && nothing_sent && self.rep.is_empty() {
            self.req.clear();
            self.strm.txn = Some(HttpTxn::failed(500));
            // On HTTP/2 the failure stays on the stream (T464): see `fail_request`.
            if h2_child.is_none() && !matches!(self.cli_state, ScState::Closed | ScState::Error) {
                self.cli_state = ScState::ShutR;
            }
        } else if let Some(c) = h2_child {
            // Part of the response is out: the stream is reset, the connection goes on.
            c.rst = Some(alcyon_proto::h2::H2Error::InternalError);
            c.finished = true;
            self.cli_state = ScState::Closed;
        } else if !matches!(self.cli_state, ScState::Closed | ScState::Error) {
            self.cli_state = ScState::Closed;
        }
    }
}

impl std::ops::Deref for TcpSession {
    type Target = StreamCore;
    #[inline(always)]
    fn deref(&self) -> &StreamCore {
        &self.core
    }
}

impl std::ops::DerefMut for TcpSession {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut StreamCore {
        &mut self.core
    }
}

/// The HTTP/2 stream a session is serving: its id, how much of its request body has been
/// written to `req`, and whether the head forwarded for it has to carry
/// `transfer-encoding: chunked` (no length was given; it is added when the head is written,
/// not in the HTX the rules see).
#[derive(Clone, Copy, Debug)]
pub struct H2ActiveStream {
    pub id: u32,
    pub body: H2ReqBody,
    pub chunk_out: bool,
}

/// Where the body of an HTTP/2 request has got to on its way into `req`: the next block of
/// the stream's message, how far into it, whether it goes out chunked (no length was
/// given), and whether the end has been written.
#[derive(Clone, Copy, Debug, Default)]
pub struct H2ReqBody {
    pub cursor: usize,
    pub off: usize,
    pub chunked: bool,
    pub done: bool,
    /// The last chunk has been written with trailers after it.
    pub trailing: bool,
    /// `option http-drop-request-trailers`: the trailers are counted and not written.
    pub drop_trailers: bool,
    /// What the trailers add to `%U`: each name and value, and the byte of their end.
    pub trailer_bytes: u64,
    /// DATA bytes moved into the server-bound buffer, and how many of them the client has
    /// been given stream window for (T195: the window is granted as the body is consumed).
    pub consumed: u64,
    pub credited: u64,
    /// The room the request head takes in `req` once written, kept free while it is in its
    /// HTX alone (X4, `TcpSession::req_head_pending`).
    pub head_room: usize,
}

/// The NetScaler Client IP header a connection must carry: the bind set
/// `accept-netscaler-cip`, or a `tcp-request connection expect-netscaler-cip` matched
/// (`HAProxy`'s `CO_FL_ACCEPT_CIP` on the connection). It rides in the session-address
/// box, which exists only on the connections that set session-level state, so the
/// default connection pays nothing for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CipState {
    /// The magic the header's first 4 bytes must match: the bind's, or 0 when the bind
    /// declares none and the rule that expects it matched.
    pub magic: u32,
    /// The header is consumed, and the session's addresses set.
    pub done: bool,
    /// The refusal, for the embryonic log, when the header was not accepted.
    pub err: Option<CipError>,
}

/// The session-level facts: the addresses (`HAProxy`'s `sess->src`/`sess->dst`) and the
/// SYN the kernel recorded for the connection (`bind tcp-ss`), behind
/// [`TcpSession::sess_addr`]'s one box. `None` in either address is "not set at session
/// level"; `saved_syn` is set only by a bind with `tcp-ss`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessAddr {
    pub src: Option<SocketAddr>,
    pub dst: Option<SocketAddr>,
    /// The expected NetScaler Client IP header, `None` on a connection that carries no
    /// one; the box holds only this when only the header sets the session's addresses.
    pub cip: Option<CipState>,
    /// The SYN the kernel recorded for the connection (`bind tcp-ss`), read once at
    /// accept; `None` on a connection whose bind did not ask for it.
    pub saved_syn: Option<Box<[u8]>>,
    /// The `pool-conn-name` key of the server connection held by the session: the hash of the
    /// sample expression of the request that opened it, evaluated at connect
    /// (`be_calculate_conn_hash`, `connect_server`), kept so the idle pool can be keyed by it at
    /// release (the request's sample is not available then). `0` while the server has no
    /// `pool-conn-name`. Here rather than inline on `TcpSession`, which has no 8 bytes to spare
    /// (`struct_sizes.rs`): only a server with `pool-conn-name` sets it, so the box is
    /// allocated only for those, once per session (it outlives the request).
    pub pool_conn_key: u64,
}

/// TCP mode `tcp-response content` inspection state, held in a [`alcyon_alloc::ColdBox`] on
/// [`TcpSession`] so HTTP and uninspected TCP connections pay 8 bytes and 0 allocations.
#[derive(Clone, Copy, Debug)]
pub struct ResInspect {
    /// Rules still deciding: the response is held from the client until they accept or reject.
    pub pending: bool,
    /// When `tcp-response inspect-delay` runs out (`Tick::ETERNITY` when unset).
    pub exp: Tick,
    /// The backend has `tcp-response content` rules for this stream: they start, with
    /// this inspect-delay, once the server connection is up (`server_connected`).
    pub armed: Option<Option<u32>>,
}

impl Default for ResInspect {
    fn default() -> Self {
        Self {
            pending: false,
            exp: Tick::ETERNITY,
            armed: None,
        }
    }
}

impl alcyon_alloc::Poolable for Box<ResInspect> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<ResInspect>()
    }
    fn reset(&mut self, _wipe: bool) {
        **self = ResInspect::default();
    }
    fn try_new() -> Option<Self> {
        Some(Box::default())
    }
}

alcyon_alloc::declare_pool!(
    /// Pooled `ResInspect` boxes for TCP sessions with `tcp-response content` rules.
    pub static RES_INSPECT_POOL: Pool<Box<ResInspect>> = alcyon_alloc::PoolSpec::new("res_inspect");
);

/// Size of the per-thread HTTP/2 client-read scratch buffer.
const H2_RX_SCRATCH_LEN: usize = 16_384;

/// Reusable 16 KiB scratch buffer for reading HTTP/2 client frames off the transport so the
/// hot path does not zero 16 KiB on the stack per read (`T708`), while holding 0 bytes per
/// idle connection.
struct H2RxScratch {
    buf: Box<[u8]>,
    used: usize,
}

impl alcyon_alloc::Poolable for H2RxScratch {
    #[inline]
    fn footprint(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    fn reset(&mut self, wipe: bool) {
        if wipe && self.used > 0 {
            self.buf[..self.used].fill(0);
        }
        self.used = 0;
    }

    fn nominal_size() -> usize {
        H2_RX_SCRATCH_LEN
    }

    fn try_new() -> Option<Self> {
        Some(Self { buf: crate::buf::try_zeroed(H2_RX_SCRATCH_LEN)?, used: 0 })
    }
}

alcyon_alloc::declare_pool!(
    /// `show pools` `h2_rx_scratch`: one 16 KiB scratch buffer per thread for reading client
    /// HTTP/2 frames without zeroing 16 KiB on the stack per read (`T708`).
    static H2_RX_SCRATCH: Pool<H2RxScratch> = alcyon_alloc::PoolSpec::new("h2_rx_scratch")
        .size(H2_RX_SCRATCH_LEN)
        .max_item(H2_RX_SCRATCH_LEN)
        .max_count(1);
);

impl Drop for TcpSession {
    fn drop(&mut self) {
        self.res_inspect.reset(&RES_INSPECT_POOL);
        self.core.rare.reset(&RARE_STREAM_POOL);
    }
}

impl StreamCore {
    /// How many of `rep`'s bytes may be written to the client now (see
    /// [`TcpSession::rep_window`]).
    #[must_use]
    #[inline]
    pub fn rep_window(&self, facts: &ConnFacts) -> usize {
        // Asked about 22 times per H1 request, almost always with nothing in `rep`: no byte
        // of an empty buffer is in any window, so that case is decided at the caller.
        let data = self.rep.readable();
        if data.is_empty() {
            return 0;
        }
        self.rep_window_of(data, facts)
    }

    /// [`Self::rep_window`] of a non-empty `data`, out of line.
    #[inline(never)]
    fn rep_window_of(&self, data: &[u8], facts: &ConnFacts) -> usize {
        match &self.strm.txn {
            // (A full buffer is not held, as in [`Self::req_window`].)
            Some(t) if facts.mode == Mode::Http && t.rsp.holds_trailer(data, facts.bufsize) && !self.rep.is_full() => 0,
            Some(t) if facts.mode == Mode::Http => t.client_window(data),
            _ => data.len(),
        }
    }

    /// Output the client may be sent now, short of what an HTTP/2 mux holds for it
    /// ([`TcpSession::has_pending_output`]).
    #[must_use]
    pub fn has_pending_output(&self, facts: &ConnFacts) -> bool {
        self.rep_window(facts) > 0 || self.pending_resp.as_deref().is_some_and(PendingOut::has_output)
    }

    /// Ends what the server is sent of a tunnel, the client having ended its side.
    pub(crate) fn end_tunnel_request(&mut self) {
        if let Some(sfd) = self.srv.as_ref().map(AsFd::as_fd) {
            self.srv_xprt.end_tunnel(sfd);
        }
        self.srv_state = self.srv_state.write_ended();
    }

    /// `timeout tunnel` for this stream (see [`StreamCore::tunnel_ms`]); `mode` is the
    /// connection's ([`ConnFacts::mode`]).
    #[must_use]
    pub fn tunnel_ms(&self, facts: &ConnFacts) -> Option<u32> {
        let set = self.strm.timeouts_set.as_ref().map_or(0, |s| s.ms[alcyon_sample::TimeoutKind::Tunnel as usize]);
        let ms = if set != 0 { set } else { self.be_tunnel_ms };
        let on = match facts.mode {
            // (For good, once in use: a side that ended does not bring the shorter ones back.)
            Mode::Tcp => matches!(self.srv_state, ScState::Established | ScState::ShutR | ScState::ShutW),
            _ => facts.mode == Mode::Http && self.strm.txn.as_ref().is_some_and(|t| t.req == txn::MsgState::Tunnel),
        };
        (ms != 0 && on).then_some(ms)
    }

    /// The client's I/O timer of a stream that is not an HTTP/2 connection (see
    /// [`TcpSession::arm_client`]).
    #[inline]
    pub(crate) fn arm_client(&mut self, local: &mut StreamLocal, facts: &ConnFacts, now: Tick) {
        if matches!(self.cli_state, ScState::ShutR | ScState::ShutW) {
            self.arm_client_half_closed(local, facts, now);
            return;
        }
        // A stream of an HTTP/2 connection has a timer of its own, as `HAProxy`'s streams
        // have, its connection none while streams are attached (T300).
        let ms = self.tunnel_ms(facts).unwrap_or(local.timeouts.client);
        local.cli_exp = if ms == 0 { Tick::ETERNITY } else { now.add(ms) };
    }

    /// [`Self::arm_client`] for a half-closed client, off the common pass.
    #[cold]
    #[inline(never)]
    fn arm_client_half_closed(&mut self, local: &mut StreamLocal, facts: &ConnFacts, now: Tick) {
        if self.cli_state == ScState::ShutR {
            local.cli_exp = Tick::ETERNITY;
            return;
        }
        let ms = self.tunnel_ms(facts).unwrap_or(local.timeouts.client);
        local.cli_exp = if ms == 0 { Tick::ETERNITY } else { now.add(ms) };
        local.last_io = now;
        self.flags.set(sess_flags::CLI_FIN_ARMED);
    }

    /// The server's I/O timer, as [`Self::arm_client`]'s (`server_ms`: `timeout server`).
    #[inline]
    fn arm_server(&mut self, local: &StreamLocal, facts: &ConnFacts, now: Tick) {
        if matches!(self.srv_state, ScState::ShutR | ScState::ShutW) {
            self.arm_server_half_closed(local, facts, now);
            return;
        }
        let ms = self.tunnel_ms(facts).unwrap_or(local.timeouts.server);
        self.srv_exp = if ms == 0 { Tick::ETERNITY } else { now.add(ms) };
    }

    /// [`Self::arm_server`] for a half-closed server, off the common pass.
    #[cold]
    #[inline(never)]
    fn arm_server_half_closed(&mut self, local: &StreamLocal, facts: &ConnFacts, now: Tick) {
        if self.srv_state == ScState::ShutR {
            self.srv_exp = Tick::ETERNITY;
            return;
        }
        let ms = self.tunnel_ms(facts).unwrap_or(local.timeouts.server);
        self.srv_exp = if ms == 0 { Tick::ETERNITY } else { now.add(ms) };
        self.flags.set(sess_flags::SRV_FIN_ARMED);
    }

    /// See the engine's `apply_fin_timeouts`.
    #[cold]
    #[inline(never)]
    pub fn apply_fin_timeouts(&mut self, local: &mut StreamLocal, cli_fin: u32, srv_fin: u32) {
        // From the last byte, as the timeouts they replace (`sc_set_hcto` changes the length of
        // the wait, not its start): one that is over already ends the side at once (T745).
        if self.flags.has(sess_flags::CLI_FIN_ARMED) && cli_fin != 0 {
            local.cli_exp = local.last_io.add(cli_fin);
        }
        if self.flags.has(sess_flags::SRV_FIN_ARMED) && srv_fin != 0 {
            self.srv_exp = local.last_io.add(srv_fin);
        }
        self.flags.clear(sess_flags::FIN_ARMED);
    }

    /// See [`TcpSession::attach_server_from`] (`connect_ms`: `timeout connect`).
    pub fn attach_server_from(&mut self, fd: OwnedFd, xprt: ServerXprt, src: Option<std::net::SocketAddr>, connect_ms: u32, now: Tick) {
        self.strm.log.queue.get_or_insert_with(crate::txnlog::loop_now);
        self.bc_src = src;
        self.srv = Some(fd);
        self.srv_xprt = xprt;
        self.srv_cant_recv = false;
        self.srv_state = ScState::Connecting;
        self.bc_err = None;
        self.conn_exp = if connect_ms == 0 { Tick::ETERNITY } else { now.add(connect_ms) };
    }

    /// See [`TcpSession::server_connected`].
    pub fn server_connected(&mut self, local: &mut StreamLocal, facts: &ConnFacts, now: Tick) {
        self.srv_state = if facts.mode == Mode::Http {
            ScState::Ready
        } else {
            ScState::Established
        };
        // A TLS handshake or a `socks4` tunnel still to run stay under `timeout connect`
        // (re-parked by `process_srv_io` once the handshake completes). For `socks4`,
        // `bc_err` and `log.connect` wait until the tunnel grants the connection so a
        // refused or timed-out handshake reports `SC`/`sC` and its `CO_ER_SOCKS4_*`.
        if !self.socks4_active() {
            self.bc_err = Some(&BC_CONNECTED);
            // A TLS server is connected once its handshake is done (`%Tc` covers it, and one
            // that failed is `SC` with `%Tc` -1): `process_srv_io` sets the stamp then.
            if self.srv_xprt.is_ready() {
                self.strm.log.connect = Some(crate::txnlog::loop_now());
                self.conn_exp = Tick::ETERNITY;
            }
        }
        local.last_io = now;
        // The server just connected: not half-closed, so no `timeout server-fin` yet.
        self.arm_server(local, facts, now);
        // A TCP stream is a tunnel from here: the client's timer, armed at accept, restarts.
        if facts.mode == Mode::Tcp && self.tunnel_ms(facts).is_some() {
            self.arm_client(local, facts, now);
        }
        // `AN_RES_INSPECT` runs from here, before any of the response has arrived.
        if let Some(r) = self.res_inspect.as_mut() {
            let Some(delay) = r.armed.take() else { return };
            r.pending = true;
            self.flags.set(sess_flags::RARE_ARMED);
            r.exp = delay.map_or(Tick::ETERNITY, |ms| now.add(ms));
        }
    }

    /// A `socks4` tunnel is in flight on the server connection (its `CO_FL_SOCKS4_*`
    /// phases): the request is still out, or the reply still owed.
    #[must_use]
    #[inline]
    pub fn socks4_active(&self) -> bool {
        self.flags.has(sess_flags::SOCKS4_SEND | sess_flags::SOCKS4_RECV)
    }

    /// Whether the SOCKS4 tunnel handshake failed on the current connect attempt.
    #[must_use]
    #[inline]
    pub fn socks4_failed(&self) -> bool {
        self.flags.has(sess_flags::SOCKS4_FAILED)
    }

    /// Clears all `SOCKS4_*` handshake flags on the session.
    #[inline]
    pub fn clear_socks4(&mut self) {
        self.flags.clear(sess_flags::SOCKS4_ALL);
    }

    /// `timeout connect` is over: the connect fails. Whether it did (a timer that no longer
    /// applies is disarmed, see [`TcpSession::check_timeouts`]).
    #[inline]
    fn expire_connect(&mut self, now: Tick) -> bool {
        if self.conn_exp.is_expired(now) {
            self.conn_exp = Tick::ETERNITY;
            if self.conn_timer_live() {
                self.srv_state = ScState::Error;
                // A `mode tcp` client that left behind what it sent has not ended the stream.
                if self.strm.txn.is_none() && self.ending == Some(Ending::ClientAbort) {
                    self.ending = None;
                }
                self.ending.get_or_insert(Ending::Timeout(Which::Connect));
                return true;
            }
        }
        false
    }

    /// `timeout client` is over and its timer is live: the client's side fails.
    #[inline]
    fn fail_client_timeout(&mut self) {
        self.cli_state = ScState::Error;
        self.ending.get_or_insert(Ending::Timeout(Which::Client));
    }

    /// `timeout server` is over: the server's side fails. Whether it did.
    #[inline]
    fn expire_server(&mut self, facts: &ConnFacts, now: Tick) -> bool {
        if self.srv_exp.is_expired(now) {
            if self.srv_timer_live(facts) {
                self.srv_state = ScState::Error;
                self.ending.get_or_insert(Ending::Timeout(Which::Server));
                return true;
            }
            self.srv_exp = Tick::ETERNITY;
        }
        false
    }

    fn conn_timer_live(&self) -> bool {
        self.srv_state == ScState::Connecting
            || (matches!(self.srv_state, ScState::Ready | ScState::Established)
                && (self.srv_xprt.is_tls() && !self.srv_xprt.is_ready()
                    || self.socks4_active()))
    }

    fn cli_timer_live(&self, facts: &ConnFacts, owner_busy: bool, mux_pending: bool) -> bool {
        // A tarpitted request is held for `timeout tarpit` alone.
        if self.strm.txn.as_ref().is_some_and(|t| t.body_wait.is_some_and(|w| w.tarpit)) {
            return false;
        }
        // An HTTP/2 connection has no timer of its own while streams are attached: each
        // stream has its own (`h2c_may_expire`, T300).
        if owner_busy {
            return false;
        }
        // A request whose buffer is full and not yet taken by the server (the connect still
        // pending, or the server slow) owes nothing either: `sc_rcv_may_expire` is false while
        // the channel has no room (`SC_FL_NEED_ROOM`), so `timeout client` does not run. Without
        // this the held streams of an HTTP/2 connection timed out, freed their receive buffers
        // and let the demux open a connect for each stream behind them (T379, VV-16).
        if facts.mode == Mode::Http
            && self.strm.txn.as_ref().is_some_and(|t| !t.req.is_done() && !t.local)
            && self.req.readable().len() >= facts.bufsize.saturating_sub(facts.maxrewrite)
        {
            return false;
        }
        // Once an HTTP request is complete the client owes nothing until its response
        // starts: the wait belongs to `timeout server`, as in HAProxy. With the response out
        // too, an HTTP/2 stream still here waits for the client to end its request (T682).
        let awaiting_server = facts.mode == Mode::Http
            && self.strm.txn.as_ref().is_some_and(|t| t.req.is_done() && !t.rsp.is_done() && !t.local && t.error.is_none())
            && !(self.has_pending_output(facts) || mux_pending);
        // A request with no body is complete once its head is in: the client owes nothing
        // while the stream connects or waits for a connection (`sC--`, not `cH--`, T496).
        let head_only = facts.mode == Mode::Http
            && self.strm.txn.as_ref().is_some_and(|t| matches!(t.req, txn::MsgState::Head { body: txn::Framing::None, .. }) && !t.local && t.error.is_none())
            && !(self.has_pending_output(facts) || mux_pending);
        // So is one whose body is all in the buffer, only waiting for the server connection to
        // forward it (T501; HAProxy: a complete POST to an unreachable server is `sC--` at the
        // connect timeout, not `cC--` at the client's).
        let body_buffered = facts.mode == Mode::Http
            && !(self.has_pending_output(facts) || mux_pending)
            && self.strm.txn.as_ref().is_some_and(|t| {
                let mut whole = t.req;
                matches!(whole, txn::MsgState::Head { .. }) && !t.local && t.error.is_none() && {
                    whole.advance(self.req.readable());
                    whole.is_done()
                }
            });
        let awaiting_server = awaiting_server || head_only || body_buffered;
        // In `mode tcp`, bytes held until a connection is made owe nothing more; a request
        // that is not all here does, and so does a client that sent none (T704).
        let connecting = self.srv_state == ScState::Connecting || self.retry_after.is_set();
        !awaiting_server
            && !(connecting && facts.mode != Mode::Http && !self.req.is_empty())
            && matches!(
                self.cli_state,
                ScState::Ready | ScState::Established | ScState::ShutR | ScState::ShutW
            )
    }

    fn srv_timer_live(&self, facts: &ConnFacts) -> bool {
        // A server connection kept idle between HTTP transactions owes nothing.
        let srv_idle = facts.mode == Mode::Http && self.strm.txn.is_none();
        // Nor one whose request is still coming, with nothing of it waiting for the server
        // to take: the wait is the client's (`SE_FL_EXP_NO_DATA` until the request's end,
        // `sc_rcv_may_expire`). A stalled upload ends at `timeout client`, not at a shorter
        // `timeout server` (T305 item 2). A send the server does not take still times out.
        let awaiting_client = facts.mode == Mode::Http
            && self.req.readable().is_empty()
            && self.strm.txn.as_ref().is_some_and(|t| !matches!(t.req, txn::MsgState::Done | txn::MsgState::Tunnel));
        !srv_idle
            && !awaiting_client
            && matches!(
                self.srv_state,
                ScState::Ready | ScState::Established | ScState::ShutR | ScState::ShutW
            )
    }

    #[must_use]
    pub fn htx_slice(&self) -> Option<alcyon_proto::htx::HtxSliceRef<'_>> {
        if self.has_htx {
            Some(alcyon_proto::htx::HtxSliceRef::new(
                self.htx_buf.raw_slice(),
                self.htx_blocks,
            ))
        } else {
            None
        }
    }

    pub fn with_htx_mut<F, R>(&mut self, f: F) -> Option<R>
    where
        F: FnOnce(&mut alcyon_proto::htx::HtxSlice<'_>) -> R,
    {
        if !self.has_htx {
            return None;
        }
        let tail = self.htx_tail;
        let blocks = self.htx_blocks;
        let region = self.htx_region();
        let mut slice = alcyon_proto::htx::HtxSlice::over_received_with(self.htx_buf.htx_slice_mut(), region, tail, blocks);
        let res = f(&mut slice);
        self.htx_tail = slice.tail_addr();
        self.htx_blocks = slice.num_blocks();
        self.htx_buf.note_htx(self.htx_tail, self.htx_blocks * alcyon_proto::htx::HTX_DESC_SIZE);
        self.htx_modified = true;
        Some(res)
    }

    /// Where the HTX lies in `htx_buf`: a request head indexed in place at its front and the
    /// reserve after it ([`Self::htx_head`]), or an HTX of its own memory.
    #[must_use]
    pub fn htx_region(&self) -> alcyon_proto::htx::HtxRegion {
        let n = self.htx_head as usize;
        alcyon_proto::htx::HtxRegion { head_start: 0, head_end: n, reserve_start: n }
    }

    /// [`Self::with_htx_mut`] for an edit made to the request buffer's head too (a line cut
    /// out of it or put in with its block): the head there stays the HTX's, and nothing is
    /// written out of the HTX at the send for it (X2).
    pub fn with_htx_synced<F, R>(&mut self, f: F) -> Option<R>
    where
        F: FnOnce(&mut alcyon_proto::htx::HtxSlice<'_>) -> R,
    {
        let was = self.htx_modified;
        let r = self.with_htx_mut(f);
        self.htx_modified = was;
        r
    }

    /// Makes sure the HTX holds `bytes` more of header (and its descriptor). This HTX is
    /// laid out with 16-byte block descriptors where `HAProxy`'s are 8, so a request that
    /// still has room in the message `HAProxy` would hold may have none in this buffer: the
    /// buffer is then replaced by a larger one, the data kept at the front and the
    /// descriptors at the end, as they were.
    pub fn htx_reserve(&mut self, bytes: usize) {
        use alcyon_proto::htx::HTX_DESC_SIZE;
        self.htx_buf.alloc_if_needed();
        let len = self.htx_buf.raw_slice().len();
        let descs = self.htx_blocks * HTX_DESC_SIZE;
        let free = len.saturating_sub(descs).saturating_sub(self.htx_tail);
        let needed = bytes + HTX_DESC_SIZE;
        if free >= needed {
            return;
        }
        let new_len = len + (needed - free) + 4096;
        let mut bigger = Buf::with_capacity(new_len);
        // No memory for the larger one: the HTX keeps the one it has, and what does not fit
        // in it is refused as when the rewrite space runs out.
        if !bigger.is_allocated() {
            return;
        }
        let old = self.htx_buf.raw_slice();
        let new = bigger.htx_slice_mut();
        new[..self.htx_tail].copy_from_slice(&old[..self.htx_tail]);
        new[new_len - descs..].copy_from_slice(&old[len - descs..]);
        bigger.note_htx(self.htx_tail, descs);
        self.htx_buf = bigger;
    }
}

impl StreamCore {
    /// The kept server connection is idle between transactions.
    #[inline(always)]
    pub fn bc_idle(&self) -> bool {
        self.bc_flags & 1 != 0
    }

    /// Sets the `bc_idle` bit (`set_bc_idle` on the session).
    #[inline]
    pub fn set_bc_idle(&mut self, idle: bool) {
        self.bc_flags = if idle { self.bc_flags | 1 } else { self.bc_flags & !1 };
    }

    /// [`TcpSession::bc_src`].
    #[must_use]
    pub fn bc_src_active(&self) -> Option<SocketAddr> {
        self.bc_src.filter(|_| !self.bc_idle())
    }

    /// [`TcpSession::bc_dst`], given the frontend address the session's `local` holds.
    #[must_use]
    pub fn bc_dst_with(&self, server_addr: Option<SocketAddr>, ofst: impl FnOnce() -> i32) -> Option<SocketAddr> {
        self.target_addr.filter(|_| !self.bc_idle()).map(|t| crate::engine::connect_addr_with(t, server_addr, ofst))
    }

    /// [`TcpSession::bc_http_major`] given the proxy's mode.
    #[must_use]
    pub fn bc_http_major_with(&self, mode: Mode) -> Option<u8> {
        (mode == Mode::Http && self.srv.is_some()).then_some(1)
    }

    /// [`TcpSession::client_version`] from the connection's protocol and whether it is HTTP/2:
    /// the two a stream of a multiplexed connection takes from its owner.
    #[must_use]
    pub fn client_version_with(&self, proto: ClientProto, is_h2: bool) -> Option<&'static str> {
        if proto == ClientProto::H3 {
            Some("HTTP/3.0")
        } else if is_h2 {
            Some("HTTP/2.0")
        } else if self.has_htx {
            None
        } else {
            // The head's HTX is gone once it is forwarded: the version is kept apart.
            self.strm.txn.as_ref().and_then(|t| txn::version_text(t.req_version))
        }
    }
}

/// `fc_tcp_fd` of a connection from its role: a stream's is its owner's socket while the owner
/// lives; otherwise the connection's own (`own`, read only then).
#[inline]
fn fc_tcp_fd_of(role: Option<&H2Role>, own: impl FnOnce() -> Option<i32>) -> Option<i32> {
    match role {
        // `None` once the owner is gone: its socket may be closed and its number reused.
        Some(H2Role::Child(ch)) => ch.owner.and(ch.owner_fd),
        _ => own(),
    }
}

/// The QUIC counts of a connection from its role (the `alcyon_fc_quic_ack_*` fetches).
#[inline]
fn quic_facts_of(role: Option<&H2Role>) -> Option<alcyon_sample::QuicAckFacts> {
    match role {
        Some(H2Role::Child(c)) => c.quic_ack.as_ref(),
        Some(H2Role::Relay(q)) => Some(q),
        _ => None,
    }
    .and_then(|q| q.facts)
}

/// The connection-level values the cold readers of a stream (log lines, error pages, sample
/// contexts) take besides the stream's own parts (E3-5c stage 4a batch 3): for a session that
/// is its own connection ([`TcpSession::cold_conn`]) its own fields; for a stream of a
/// multiplexed connection the owner's. Built only where a line is logged, a page made or a
/// context assembled, never on the per-request path.
pub(crate) struct ColdConn<'a> {
    /// `bytes_in`, `proxy_info`, `sess_addr`, `cli_xprt`, `req_index`, ... of the connection.
    pub conn: ConnRef<'a>,
    /// The connection's TLS and QUIC facts when they are the role's (a child's copy).
    pub role: Option<&'a H2Role>,
    /// The client speaks HTTP/2 (an owner, or one of its streams).
    pub is_h2: bool,
}

impl<'a> ColdConn<'a> {
    /// `fc_tcp_fd`: the client connection's TCP socket.
    #[must_use]
    pub fn fc_tcp_fd(&self) -> Option<i32> {
        fc_tcp_fd_of(self.role, || self.conn.cli_fd)
    }

    #[must_use]
    pub fn ssl_fc(&self) -> alcyon_sample::SslFacts<'a> {
        ssl_fc(self.conn.cli_xprt, self.role)
    }

    #[must_use]
    pub fn ssl_fc_crt_name(&self) -> Option<&'a str> {
        ssl_fc_crt_name(self.conn.cli_xprt, self.role)
    }

    #[must_use]
    pub fn quic_facts(&self) -> Option<alcyon_sample::QuicAckFacts> {
        quic_facts_of(self.role)
    }

    /// `ssl_fc`, the `~` of `%ft`: the connection is TLS (a stream's, its owner's).
    #[must_use]
    pub fn cli_is_tls(&self) -> bool {
        self.conn.cli_xprt.is_tls() || matches!(self.role, Some(H2Role::Child(c)) if c.tls.is_some())
    }

    #[must_use]
    pub fn fc_http_major(&self) -> Option<u8> {
        (self.conn.mode == Mode::Http).then(|| if self.is_h2 { 2 } else { 1 })
    }

    #[must_use]
    pub fn saved_syn(&self) -> Option<&'a [u8]> {
        self.conn.sess_addr.and_then(|a| a.saved_syn.as_deref())
    }

    #[must_use]
    pub fn proxy_tlvs(&self) -> Option<&'a [u8]> {
        self.conn.proxy_info.map(|p| p.tlv_data.as_slice())
    }
}

/// A side one of whose directions is over.
#[inline]
fn half_closed(s: ScState) -> bool {
    matches!(s, ScState::ShutR | ScState::ShutW)
}

impl TcpSession {
    /// Read-only view of this session's connection-only fields (zero copy, zero allocation).
    #[must_use]
    #[inline(always)]
    pub fn conn_ref(&self) -> ConnRef<'_> {
        conn_ref_of!(self)
    }

    /// This session as its own connection, for the cold readers ([`ColdConn`]).
    #[inline(always)]
    pub(crate) fn cold_conn(&self) -> ColdConn<'_> {
        ColdConn { conn: conn_ref_of!(self), role: self.h2_role.as_deref(), is_h2: self.is_h2() }
    }

    /// Split into `(&mut StreamCore, ConnRef<'_>)` with disjoint field borrows (zero copy,
    /// zero allocation).
    #[inline(always)]
    pub fn split_core_conn(&mut self) -> (&mut StreamCore, ConnRef<'_>) {
        let conn = conn_ref_of!(self);
        (&mut self.core, conn)
    }

    /// Split into `(&mut StreamCore, ConnRef<'_>, Option<&mut H2Child>)` with disjoint field
    /// borrows (zero copy, zero allocation).
    #[inline(always)]
    pub fn split_core_conn_h2(&mut self) -> (&mut StreamCore, ConnRef<'_>, Option<&mut H2Child>) {
        let conn = conn_ref_of!(self);
        let h2_child = match self.h2_role.as_deref_mut() {
            Some(H2Role::Child(c)) => Some(c),
            _ => None,
        };
        (&mut self.core, conn, h2_child)
    }

    /// The bind id (`so_id`), or `None` when unset (`0`).
    #[inline(always)]
    #[must_use]
    pub const fn so_id_opt(&self) -> Option<u32> {
        self.facts.so_id_opt()
    }

    /// Whether `tcp-response content` rules are still holding the response.
    #[inline]
    #[must_use]
    pub fn res_inspect_pending(&self) -> bool {
        self.res_inspect.as_ref().is_some_and(|r| r.pending)
    }

    /// The `http-hardening` mask of this session's requests. The source is the session's: what
    /// a PROXY header or `tcp-request session set-src` made it, else the connection's.
    #[must_use]
    pub fn request_hardening(&self) -> u32 {
        crate::http_hardening::request_mask(self.facts.http_hardening_profile, self.sess_addr.as_deref().and_then(|a| a.src.as_ref()).or(self.facts.fc_src.as_ref()))
    }

    /// The session's source address (`sess->src`), `None` when not set at session level.
    #[inline]
    pub fn sess_src(&self) -> Option<SocketAddr> {
        self.sess_addr.as_deref().and_then(|a| a.src)
    }

    /// The session's destination address (`sess->dst`), `None` when not set at session level.
    #[inline]
    pub fn sess_dst(&self) -> Option<SocketAddr> {
        self.sess_addr.as_deref().and_then(|a| a.dst)
    }

    /// The session's addresses to write, boxed on first use (once per connection that sets
    /// one: a PROXY header or a session-level set-src/dst).
    /// The `pool-conn-name` key of the attached server connection ([`SessAddr::pool_conn_key`]),
    /// `0` when none.
    #[must_use]
    pub fn pool_conn_key(&self) -> u64 {
        self.sess_addr.as_deref().map_or(0, |a| a.pool_conn_key)
    }

    /// Records the `pool-conn-name` key of the server connection being attached: a `0` key
    /// allocates nothing.
    pub fn set_pool_conn_key(&mut self, key: u64) {
        match self.sess_addr.as_deref_mut() {
            Some(a) => a.pool_conn_key = key,
            None if key != 0 => self.sess_addr_mut().pool_conn_key = key,
            None => {}
        }
    }

    pub fn sess_addr_mut(&mut self) -> &mut SessAddr {
        self.sess_addr.get_or_insert_with(Box::default)
    }

    /// The client's socket; `None` for a stream of an HTTP/2 connection, whose socket is
    /// its owner's (T280).
    #[must_use]
    #[inline]
    pub fn cli_fd(&self) -> Option<BorrowedFd<'_>> {
        self.cli.fd()
    }

    /// The client connection's TCP socket as a raw fd, what the `fc_*` TCP_INFO fetches
    /// read: the session's own socket, or for a stream of an HTTP/2 connection its
    /// owner's while the owner lives ([`H2Child::owner_fd`]). `None` on QUIC.
    #[must_use]
    #[inline]
    pub fn fc_tcp_fd(&self) -> Option<i32> {
        fc_tcp_fd_of(self.h2_role.as_deref(), || self.cli_fd().map(|f| std::os::fd::AsRawFd::as_raw_fd(&f)))
    }

    /// Whether the session speaks HTTP/2 to its client: the connection's owner, or one of
    /// its streams.
    #[must_use]
    #[inline]
    pub fn is_h2(&self) -> bool {
        self.h2_ctx.is_some() || self.is_h2_child()
    }

    /// T326: `fc_http_major` (`smp_fetch_fc_http_major`, `src/connection.c`): the client
    /// connection's mux, 2 for HTTP/2 (TLS ALPN, `proto h2` or a detected preface), 1 for
    /// HTTP/1, none in TCP mode, whose mux is raw.
    #[must_use]
    pub fn fc_http_major(&self) -> Option<u8> {
        (self.facts.mode == Mode::Http).then(|| if self.is_h2() { 2 } else { 1 })
    }

    /// T326: `bc_http_major`: 1 on an HTTP server connection, the only one Alcyon makes (it has
    /// no HTTP/2 mux towards servers and refuses `server ... proto h2`); none before there is
    /// a server connection, or in TCP mode.
    #[must_use]
    pub fn bc_http_major(&self) -> Option<u8> {
        self.core.bc_http_major_with(self.facts.mode)
    }

    /// The client connection's source address as the connection saw it.
    #[must_use]
    pub fn fc_src(&self) -> Option<SocketAddr> {
        self.facts.fc_src
    }

    /// The client connection's destination address as the connection saw it.
    #[must_use]
    pub fn fc_dst(&self) -> Option<SocketAddr> {
        self.facts.fc_dst
    }

    /// `%bi` and `%bp`: the local address of the server connection.
    #[must_use]
    pub fn bc_src(&self) -> Option<SocketAddr> {
        self.core.bc_src_active()
    }

    /// `bc_dst`: where the server connection was made, or is being made, to -- the
    /// server's address with the destination filling in what it leaves unset
    /// (`connect_addr`, as the connect computed it), plus the server's port offset:
    /// a `server` address written `:+N` or `:-N` has `ofst` = the offset (its stored
    /// port is 0) and connects to the destination port plus it. `ofst` is 0 for every
    /// other server, so the result is the connect's for them. Derived rather than
    /// stored, which would cost a `SessionEntry` 32 bytes or a box per connect. It
    /// reads `server_addr` as it is now, which is the value the connect used:
    /// `set-dst` runs before the connect, and a server that takes the destination's
    /// address or port is never reused for a later request (its kept connection is
    /// replaced, `set_target` again). Only that later request's own rules, before its
    /// connect, could see the old connection with the new destination.
    #[must_use]
    /// `ofst` is called only for a server with no port of its own and a destination
    /// (the only case the offset is added in), so the slot lookup stays off every
    /// `SampleContext` and log line of an ordinary server.
    pub fn bc_dst(&self, ofst: impl FnOnce() -> i32) -> Option<SocketAddr> {
        self.core.bc_dst_with(self.local.server_addr, ofst)
    }

    /// Whether the session is a stream of an HTTP/2 connection (T280).
    #[must_use]
    #[inline]
    pub fn is_h2_child(&self) -> bool {
        matches!(self.cli, ClientSide::H2Child)
    }

    #[must_use]
    pub fn h2_child(&self) -> Option<&H2Child> {
        match self.h2_role.as_deref() {
            Some(H2Role::Child(c)) => Some(c),
            _ => None,
        }
    }

    pub fn h2_child_mut(&mut self) -> Option<&mut H2Child> {
        match self.h2_role.as_deref_mut() {
            Some(H2Role::Child(c)) => Some(c),
            _ => None,
        }
    }

    /// `scheme://authority` of an HTTP/2 or HTTP/3 request when `:authority` was present.
    #[must_use]
    pub fn req_abs(&self) -> Option<&str> {
        self.h2_child().and_then(|c| c.req_abs.as_deref())
    }

    /// Sets or clears [`Self::req_abs`] when this session is an HTTP/2 or HTTP/3 child.
    pub fn set_req_abs(&mut self, abs: Option<&str>) {
        if let Some(c) = self.h2_child_mut() {
            c.req_abs.set_opt(abs);
        }
    }

    /// The owner of an HTTP/3 connection (T509), in its role.
    #[must_use]
    pub fn h3_owner(&self) -> Option<&H3Owner> {
        self.h2_owner().and_then(|o| o.h3.as_deref())
    }

    /// T587: where an HTTP/3 stream finds its QUIC connection, `None` on any other session.
    #[must_use]
    pub fn quic_ack(&self) -> Option<&QuicAckSrc> {
        match self.h2_role.as_deref() {
            Some(H2Role::Child(c)) => c.quic_ack.as_ref(),
            Some(H2Role::Relay(q)) => Some(q),
            _ => None,
        }
    }

    pub fn quic_ack_mut(&mut self) -> Option<&mut QuicAckSrc> {
        match self.h2_role.as_deref_mut() {
            Some(H2Role::Child(c)) => c.quic_ack.as_mut(),
            Some(H2Role::Relay(q)) => Some(q),
            _ => None,
        }
    }

    /// The counts the `alcyon_fc_quic_ack_*` fetches read.
    #[must_use]
    #[inline]
    pub fn quic_facts(&self) -> Option<alcyon_sample::QuicAckFacts> {
        quic_facts_of(self.h2_role.as_deref())
    }

    pub fn h3_owner_mut(&mut self) -> Option<&mut H3Owner> {
        match self.h2_role.as_deref_mut() {
            Some(H2Role::Owner(o)) => o.h3.as_deref_mut(),
            _ => None,
        }
    }

    #[must_use]
    pub fn h2_owner(&self) -> Option<&H2Owner> {
        match self.h2_role.as_deref() {
            Some(H2Role::Owner(o)) => Some(o),
            _ => None,
        }
    }

    /// The owner's side of an HTTP/2 connection, made on first use (one `Box` a connection).
    pub fn h2_owner_mut(&mut self) -> Option<&mut H2Owner> {
        if self.h2_ctx.is_none() {
            // An HTTP/3 connection's owner has its role from its start.
            return match self.h2_role.as_deref_mut() {
                Some(H2Role::Owner(o)) if o.h3.is_some() => Some(o),
                _ => None,
            };
        }
        // A child has no `h2_ctx`: the role is an owner's.
        let H2Role::Owner(o) = self.h2_role.get_or_insert_with(|| Box::new(H2Role::Owner(H2Owner::default()))).as_mut() else { return None };
        Some(o)
    }

    /// The HTTP/2 stream this session serves, for a child.
    #[must_use]
    pub fn h2_active(&self) -> Option<&H2ActiveStream> {
        self.h2_child().map(|c| &c.stream)
    }

    /// Whether the client connection is TLS (`ssl_fc`, the `~` of `%ft`), a stream's that
    /// of its connection.
    #[must_use]
    pub fn cli_is_tls(&self) -> bool {
        self.cli_xprt.is_tls() || self.h2_child().is_some_and(|c| c.tls.is_some())
    }

    /// Resets the client connection (`abort_with_rst`); a stream's, through its owner.
    pub fn abort_client(&mut self) {
        match self.cli.fd() {
            Some(fd) => raw::abort_with_rst(fd),
            None => {
                if let Some(c) = self.h2_child_mut() {
                    c.end_conn(ConnEnd::Abort);
                }
            }
        }
    }

    /// Refuses the session's client in a `tcp-request` `reject`: the client sees an EOF,
    /// not a reset -- `HAProxy`'s deny ends in `stream_abort`, and the client side closes
    /// with a FIN. A mux stream's connection ends the way its aborts already do (its
    /// per-stream close is T300 stage 4).
    pub fn reject_client(&mut self) {
        match self.cli.fd() {
            Some(fd) => {
                if matches!(&self.cli_xprt, ClientXprt::Tls(t) if t.handshake_done()) {
                    self.cli_xprt.send_close_notify(fd);
                }
                raw::shutdown_write(fd);
            }
            None => {
                if let Some(c) = self.h2_child_mut() {
                    c.end_conn(ConnEnd::Abort);
                }
            }
        }
    }

    /// `silent-drop` on the client connection; a stream's, through its owner.
    pub fn silent_drop_client(&mut self, is_ipv6: bool, ttl: u8) {
        match self.cli.fd() {
            Some(fd) => raw::silent_drop(fd, is_ipv6, ttl),
            None => {
                if let Some(c) = self.h2_child_mut() {
                    c.end_conn(ConnEnd::SilentDrop(is_ipv6, ttl));
                }
            }
        }
    }

    /// `http-request reject` (`silent` false) and `silent-drop` on a request, with no
    /// response. On HTTP/1 `reject` is a close with a FIN (the caller closes) and
    /// `silent-drop` the connection vanishing; on a stream of an HTTP/2 connection,
    /// measured on `HAProxy` 3.5-dev8, `reject` resets the stream with `ENHANCE_YOUR_CALM`
    /// and sends a `GOAWAY` with the same code, `silent-drop` only resets the stream
    /// (`REFUSED_STREAM`) and the connection goes on.
    pub fn refuse_request(&mut self, silent: bool, is_ipv6: bool, ttl: u8) {
        if let Some(c) = self.h2_child_mut() {
            c.refuse(silent, is_ipv6, ttl);
        } else if silent {
            self.silent_drop_client(is_ipv6, ttl);
        }
    }

    /// Shuts both directions of the client connection; a stream's, through its owner.
    pub fn shutdown_both_client(&mut self) {
        match self.cli.fd() {
            Some(fd) => raw::shutdown_both(fd),
            None => {
                if let Some(c) = self.h2_child_mut() {
                    c.end_conn(ConnEnd::ShutBoth);
                }
            }
        }
    }

    /// A session for stream `stream` of the HTTP/2 connection `owner` serves, entry
    /// `owner_ref` (T280): what the stream reads of its connection (addresses, listener,
    /// TLS session, PROXY header, session variables and counters, the log started for the
    /// next stream) is copied from the owner, the rest starts as a new session's. Its
    /// client side is the owner's; its client timer is its own, armed when the stream
    /// starts (T300). [`Self::h2_child_done`] gives back what the stream changed.
    #[must_use]
    pub fn h2_child_of(owner: &mut TcpSession, owner_ref: (u32, alcyon_sched::TaskRef), stream: H2ActiveStream) -> TcpSession {
        const INHERIT_CONN_FLAGS: u32 = sess_flags::DROP_RSP_TRAILERS
            | sess_flags::KEEP_REQUEST_LINE;
        let mut c = TcpSession::new_with_mode(ClientSide::H2Child, owner.facts.mode, Vec::new(), Vec::new(), owner.local.timeouts, owner.max_retries, Tick::ETERNITY);
        c.local.cli_exp = Tick::ETERNITY;
        c.facts.inherit(&owner.facts);
        c.keep_alive_ms = owner.keep_alive_ms;
        c.accept_proxy = owner.accept_proxy;
        // (The connection's `proxy_info` is not cloned: each run of the stream binds the
        // owner's PROXY TLVs via `alcyon_sample::enter_owner_proxy_tlvs`, E3-3. If the owner
        // closes first, `h2_owner_released` copies `proxy_info` so orphan logs still render.)
        c.flags.set(owner.flags.0 & INHERIT_CONN_FLAGS);
        c.h2_child_init(owner, owner_ref, stream);
        c
    }

    /// [`Self::h2_child_of`] in place (O1b): the session of a stream of `owner` that is over
    /// ([`Self::park_h2_child`]) serves its stream `stream` next, with no session built. What
    /// it has of its connection that does not change from one stream to the next (addresses,
    /// listener, PROXY header, the frontend's settings) it keeps, as it keeps its role and
    /// strings.
    pub fn h2_child_again(&mut self, owner: &mut TcpSession, owner_ref: (u32, alcyon_sched::TaskRef), stream: H2ActiveStream) {
        self.local.timeouts = owner.local.timeouts;
        self.conn_retries = owner.max_retries;
        self.max_retries = owner.max_retries;
        // The client may have moved since the last stream (T687).
        self.facts.fc_src = owner.facts.fc_src;
        self.facts.fc_dst = owner.facts.fc_dst;
        self.h2_child_init(owner, owner_ref, stream);
    }

    /// What a stream's session takes of its connection `owner` when its stream starts.
    fn h2_child_init(&mut self, owner: &mut TcpSession, owner_ref: (u32, alcyon_sched::TaskRef), stream: H2ActiveStream) {
        let c = self;
        // Each stream of the connection is a new stream in `HAProxy`, and its connector
        // starts at the session's value under the connection's: a previous stream's
        // stream-level set goes with that stream, not this one.
        // The session's value is the connection's (`owner`): the stream reads it there, so
        // its own session never holds (or allocates) a copy.
        c.local.reset_addrs(&c.facts, owner.sess_addr.as_deref());
        c.flags.set_to(sess_flags::CLOSE_CLIENT, owner.flags.has(sess_flags::CLOSE_CLIENT));
        c.flags.set_to(sess_flags::STOPPING, owner.flags.has(sess_flags::STOPPING));
        c.flags.set_to(sess_flags::CLI_UNIX, owner.flags.has(sess_flags::CLI_UNIX));
        c.bytes_in = owner.bytes_in;
        c.bytes_out = owner.bytes_out;
        // The bytes not credited yet are the stream's to credit (with its request): the
        // connection's accounting moves past them, so a stream served beside it does not
        // credit them again.
        let at_start = owner.strm.log.bytes_in_at_start;
        c.local.take_from_owner(&mut owner.local, at_start);
        c.core.is_first_req = owner.core.is_first_req;
        // The `tcp-request content` rules the owner armed for the next request run on this
        // one (`end_txn` armed them for the next request of the connection).
        let tcp_done = owner.flags.replace(sess_flags::TCP_INSPECT_DONE, true);
        c.flags.set_to(sess_flags::TCP_INSPECT_DONE, tcp_done);
        // A stream's entry has no connect log or `rate_max` of its own, nor deferred session
        // rules: the content inspection it takes over is its only rare check (T599).
        c.flags.set_to(sess_flags::RARE_ARMED, !tcp_done);
        // (The connection's `sess.` variables are not copied: each run of the stream binds
        // the connection's store, `engine::conn_vars_enter`, E3-1.)
        // The log the connection started for its next stream: copy only the connection-level
        // timing/counter fields and reset per-stream fields in place (E3-3).
        c.strm.log.init_from_conn(&mut owner.strm.log);
        // (The connection's `tracked_sc` is not copied: each run of the stream binds the
        // connection's slots via `enter_owner_sc`, E3-2; the child holds only its own
        // stream-level `track-sc*` slots.)
        // A session that served a stream before has its role and its strings still.
        if let Some(H2Role::Child(ch)) = c.h2_role.as_deref_mut() {
            let H2Child { owner: o, stream: st, late_trailers, rsp_head, reset, rst_code, finished, conn_end, owner_tx_pending, rst, goaway, tls: _, quic_ack, req_abs, owner_fd } = ch;
            *o = Some(owner_ref);
            *owner_fd = owner.cli_fd().map(|f| std::os::fd::AsRawFd::as_raw_fd(&f));
            *st = stream;
            *late_trailers = None;
            *rsp_head = None;
            (*reset, *finished, *owner_tx_pending) = (false, false, false);
            *rst_code = None;
            (*conn_end, *rst, *goaway, *quic_ack) = (None, None, None, None);
            req_abs.reset();
            return;
        }
        let tls = owner.h2_owner_mut().and_then(|o| o.tls.clone());
        let tls = tls.or_else(|| {
            let info = Arc::new(owner.cli_xprt.tls_info()?.clone());
            if let Some(o) = owner.h2_owner_mut() {
                o.tls = Some(Arc::clone(&info));
            }
            Some(info)
        });
        // The memory the connection's last stream held for its request (T437).
        let mut spare_role = None;
        if let Some(o) = owner.h2_owner_mut() {
            let sp = &mut o.spare;
            c.req_uri = std::mem::take(&mut sp.req_uri);
            c.req_method = std::mem::take(&mut sp.req_method);
            c.strm.log.request_line = std::mem::take(&mut sp.request_line);
            // Its strings are reused in place: `start_request`, which runs next, writes the
            // stream's own headers over them before anything reads the list.
            c.req_headers = sp.req_headers.take();
            spare_role = sp.role.take();
        }
        let role = H2Role::Child(H2Child {
            owner: Some(owner_ref),
            stream,
            late_trailers: None,
            rsp_head: None,
            reset: false,
            rst_code: None,
            finished: false,
            conn_end: None,
            owner_tx_pending: false,
            rst: None,
            goaway: None,
            tls,
            quic_ack: None,
            req_abs: ReqText::default(),
            owner_fd: owner.cli_fd().map(|f| std::os::fd::AsRawFd::as_raw_fd(&f)),
        });
        c.h2_role = Some(match spare_role {
            Some(mut b) => {
                *b = role;
                b
            }
            None => Box::new(role),
        });
    }

    /// The session of an HTTP/2 stream that is over, made as [`Self::h2_child_of`] made it
    /// before its stream, in place (O1b): its connection keeps it for its next stream
    /// ([`Self::h2_child_again`]), as an HTTP/1 session is kept for its next request. What
    /// the stream gave back to its connection ([`Self::h2_child_done`]: its server
    /// connection, its strings, its role) is gone already. Every field is named, with no
    /// `..`: a field added to the session does not compile until its reset is written here,
    /// so nothing a stream set is seen by the next (`HAProxy` frees and allocates the
    /// `h2s` and `struct stream` instead).
    #[allow(clippy::too_many_lines)] // one line per field, by design
    pub fn park_h2_child(&mut self) {
        const KEEP_ON_PARK: u32 = sess_flags::CLOSE_CLIENT
            | sess_flags::STOPPING
            | sess_flags::DROP_RSP_TRAILERS
            | sess_flags::RARE_ARMED
            | sess_flags::TCP_INSPECT_DONE
            | sess_flags::KEEP_REQUEST_LINE
            | sess_flags::CLI_UNIX;
        let TcpSession {
            core:
                StreamCore {
                    srv,
                    srv_xprt,
                    req_uri,
                    req_method,
                    req_body_htx,
                    // Reused in place by the next stream's `start_request`, as the spare list is.
                    req_headers: _,
                    htx_buf,
                    htx_tail,
                    htx_blocks,
                    htx_head,
                    req_head_deferred,
                    rare,
                    cli_state,
                    srv_state,
                    req,
                    rep,
                    be_tunnel_ms,
                    be_queue_ms,
                    queue,
                    conn_retries: _,
                    max_retries: _,
                    srv_exp,
                    conn_exp,
                    retry_after,
                    srv_park_exp,
                    target_addr,
                    bc_src,
                    bc_err,
                    ending,
                    flags,
                    has_htx,
                    htx_modified,
                    req_head_pending,
                    srv_cant_recv,
                    passes_ran_out,
                    is_first_req: _,
                    drop_req_trailers,
                    bc_flags,
                    send_proxy_header,
                    pending_resp,
                    dr_wait,
                    res_inspect,
                    strm,
                    tracked_sc,
                },
            // The connection's, the same for each of its streams (`h2_child_init` copies
            // the ones a stream may change).
            facts:
                ConnFacts {
                    parser_kind: _,
                    mode: _,
                    so_name: _,
                    so_id: _,
                    client_proto,
                    accept_unsafe_request: _,
                    http_hardening_profile: _,
                    http_request_ms: _,
                    fc_src: _,
                    fc_dst: _,
                    bufsize: _,
                    maxrewrite: _,
                },
            local:
                StreamLocal {
                    // From the connection when the next stream starts (`h2_child_again`).
                    timeouts: _,
                    cli_exp,
                    stick_acct_in: _,
                    stick_out_pending,
                    created_at: _,
                    client_addr: _,
                    server_addr: _,
                    inspect_exp: _,
                    last_io: _,
                },
            cli: _,
            cli_xprt: _,
            proxy_hdr_err,
            cliexp,
            srvexp,
            keep_alive_ms: _,
            req_exp,
            bytes_in: _,
            bytes_out: _,
            glitches_credited,
            accept_proxy: _,
            cli_cant_recv,
            req_index: _,
            req_idle,
            proxy_info,
            // The connection's session value: a stream's session never holds one, each
            // stream's connector reads the owner's at stream start (`h2_child_init`).
            sess_addr: _,
            h2_ctx: _,
            h2_idle_start,
            // Pooled boxes on the child role are returned immediately on park (E3-3); the
            // remaining fields are overwritten when the next stream starts (`h2_child_init`).
            h2_role,
            h2_flood_config: _,
            h1_glitches,
            h1_fe_glitches_threshold: _,
            srv_glitches,
            use_proxy_header: _,
        } = self;
        *proxy_hdr_err = None;
        cliexp.clear();
        srvexp.clear();
        debug_assert!(srv.is_none(), "a parked stream holds no server connection");
        *srv = None;
        *srv_xprt = ServerXprt::Plain;
        flags.clear(sess_flags::SOCKS4_ALL);
        req_uri.reset();
        req_method.reset();
        req_body_htx.set(None);
        *htx_buf = Buf::unallocated(crate::buf::BufClass::Standard);
        *htx_tail = 0;
        *htx_blocks = 0;
        *htx_head = 0;
        *req_head_deferred = None;
        rare.reset(&RARE_STREAM_POOL);
        *cli_state = ScState::Ready;
        *srv_state = ScState::Init;
        *req = Buf::unallocated(crate::buf::BufClass::Standard);
        *rep = Buf::unallocated(crate::buf::BufClass::Standard);
        *be_tunnel_ms = 0;
        *be_queue_ms = 0;
        *queue = QueueSlot::default();
        *cli_exp = Tick::ETERNITY;
        *req_exp = Tick::ETERNITY;
        *srv_exp = Tick::ETERNITY;
        *conn_exp = Tick::ETERNITY;
        *retry_after = Tick::ETERNITY;
        *srv_park_exp = Tick::ETERNITY;
        *target_addr = None;
        *bc_src = None;
        *bc_err = None;
        *glitches_credited = 0;
        *stick_out_pending = 0;
        *h1_glitches = 0;
        *srv_glitches = 0;
        *ending = None;
        *client_proto = ClientProto::Auto;
        flags.0 = (flags.0 & KEEP_ON_PARK) | sess_flags::RETRY_CONN;
        *has_htx = false;
        *htx_modified = false;
        *req_head_pending = false;
        *cli_cant_recv = false;
        *srv_cant_recv = false;
        *passes_ran_out = false;
        *req_idle = false;
        *drop_req_trailers = false;
        *bc_flags = 0;
        send_proxy_header.clear();
        *pending_resp = None;
        *dr_wait = 0;
        res_inspect.reset(&RES_INSPECT_POOL);
        // `Stream::reset` but the log, which is the connection's next one, copied when the
        // next stream starts (`h2_child_init`), and the timeouts, the connection's then.
        let crate::stream::Stream { txn, log: _, vars, stick_stores, timeouts_set, .. } = strm;
        *txn = None;
        // Its `sess.` ones too: a stream whose connection went first kept a copy
        // (`h2_owner_released`).
        vars.clear();
        stick_stores.clear();
        *timeouts_set = None;
        tracked_sc.clear();
        *proxy_info = None;
        if let Some(H2Role::Child(ch)) = h2_role.as_deref_mut() {
            ch.late_trailers = None;
            ch.rsp_head = None;
        }
        *h2_idle_start = Tick::ETERNITY;
    }

    /// The stream `child` is over: what it changed of the connection's state comes back to
    /// the owner, which then waits for its next stream as the session did after `end_txn`
    /// (`reset_for_next_request`). `inspect`: the frontend's `tcp-request content` rules
    /// are armed again for the next request, with this deadline.
    pub fn h2_child_done(&mut self, child: &mut TcpSession, inspect: Option<Tick>, keep: bool) {
        // Other streams may be served beside this one: the rest of the connection's state is
        // left as they made it. (Its `sess.` variables and `tracked_sc` slots are the
        // connection's, live: E3-1, E3-2; stream-level `track-sc*` slots are never handed back.)
        self.local.stick_acct_in = self.local.stick_acct_in.max(child.local.stick_acct_in);
        self.local.stick_out_pending += child.local.stick_out_pending + child.strm.log.bytes_from_server;
        // The next stream is still timed from where this one started (`init_from_conn`).
        let start = self.core.strm.log.start;
        self.core.strm.log.reset(self.bytes_in, self.bytes_out);
        self.core.strm.log.start = start;
        // The memory the stream held for its request is the next stream's (T437): kept by
        // its session when the connection keeps that for its next stream (`keep`, O1b).
        if let Some(o) = self.h2_owner_mut().filter(|_| !keep) {
            let sp = &mut o.spare;
            sp.req_uri = std::mem::take(&mut child.req_uri);
            sp.req_uri.reset();
            sp.req_method = std::mem::take(&mut child.req_method);
            sp.req_method.reset();
            sp.request_line = std::mem::take(&mut child.strm.log.request_line);
            sp.request_line.reset();
            sp.req_headers = child.req_headers.take();
            // Nothing reads the stream's role once it is over: its entry is being freed.
            // Return pooled boxes before stashing the spare role on the owner (E3-3).
            if let Some(H2Role::Child(ch)) = child.h2_role.as_deref_mut() {
                ch.late_trailers = None;
                ch.rsp_head = None;
            }
            sp.role = child.h2_role.take();
        }
        self.core.is_first_req = false;
        self.ending = None;
        if let Some(exp) = inspect {
            self.flags.clear(sess_flags::TCP_INSPECT_DONE);
            self.flags.set(sess_flags::RARE_ARMED);
            self.local.inspect_exp = exp;
        }
        // The streams that are over are let go, as `HAProxy` frees a stream when it closes
        // (`h2s_destroy`). Kept, each held its request for the life of the connection and
        // every request walked all of them: 88% of the CPU of an h2 request (T186).
        // A stream another entry still serves is kept until that one is over.
        let (Some(H2Role::Owner(o)), Some(h2)) = (self.h2_role.as_deref(), self.h2_ctx.as_mut()) else { return };
        // Their memory, the context and the room of its HTX, goes back to the `h2s` pool
        // for the next streams (T437, H2-S).
        h2.streams.retain(|id, s| {
            !matches!(s.state, alcyon_proto::H2StreamState::Closed | alcyon_proto::H2StreamState::Reset(_))
                || !s.dispatched
                || o.children.iter().any(|l| l.stream_id == *id)
        });
        if h2.streams.is_empty() {
            h2.trim_idle();
        }
    }

    /// Whether the client connection is TLS and its handshake is not done yet.
    #[must_use]
    #[inline]
    pub fn cli_tls_handshaking(&self) -> bool {
        matches!(&self.cli_xprt, ClientXprt::Tls(t) if !t.handshake_done())
    }

    /// Whether the server connection is TLS and its handshake is not done yet.
    #[must_use]
    pub fn srv_tls_handshaking(&self) -> bool {
        self.srv_xprt.is_tls() && !self.srv_xprt.is_ready()
    }

    /// The end of the session: whatever TLS connection is still open says `close_notify` before
    /// its socket is closed, as `HAProxy`'s `ssl_sock_shutw` does on every close, so an HTTP/2
    /// connection that ended after its GOAWAY, or a backend connection that ended, is a finished
    /// stream and not a cut one. Already sent, or a failed socket: nothing.
    pub fn close_notify_both(&mut self) {
        if !self.nolinger_cli() || self.flags.has(sess_flags::CLI_UNIX) {
            if let Some(fd) = self.cli.fd().filter(|_| !self.flags.has(sess_flags::CLI_FAILED) && matches!(&self.cli_xprt, ClientXprt::Tls(t) if t.handshake_done())) {
                self.cli_xprt.send_close_notify(fd);
            }
        }
        if !self.nolinger_srv() {
            if let Some(sfd) = self.core.srv.as_ref().map(AsFd::as_fd) {
                self.core.srv_xprt.send_close_notify(sfd);
            }
        }
    }

    /// Ends what is sent to the client: `close_notify` first on a TLS connection whose
    /// handshake is done, then the FIN. `HAProxy` sends it on every clean shutdown
    /// (`ssl_sock_shutw`); without it an OpenSSL client reads the FIN as "unexpected eof"
    /// and drops its session as not resumable, so every reconnect paid a full handshake
    /// (T283, MY-2).
    pub fn shutw_cli(&mut self) {
        let Some(fd) = self.cli.fd() else {
            // A stream's FIN is its connection's: the owner sends it (T280).
            if let Some(c) = self.h2_child_mut() {
                c.end_conn(ConnEnd::Shutw);
            }
            return;
        };
        if self.bc_flags & NOLINGER_CLI != 0 && !self.flags.has(sess_flags::CLI_UNIX) {
            // `PR_O_TCP_NOLING`: close with SO_LINGER {1,0}, no close_notify (SE_SHW_SILENT).
            raw::abort_with_rst(fd);
            return;
        }
        if matches!(&self.cli_xprt, ClientXprt::Tls(t) if t.handshake_done()) {
            self.cli_xprt.send_close_notify(fd);
        }
        raw::shutdown_write(fd);
    }

    /// Each side of an HTTP/1 client's tunnel ends on its own, once what came before has gone:
    /// the client's FIN ends what the server is sent, the server's end is the client's FIN, and
    /// the other direction goes on. Measured on `HAProxy` 3.6-dev1 for h1 and h2 servers (T548).
    /// `true` for a tunnel neither side cut: it is over when both have ended.
    #[cold]
    pub fn tunnel_half_closes(&mut self) -> bool {
        if self.is_h2() || !self.strm.txn.as_ref().is_some_and(|t| t.req == txn::MsgState::Tunnel && !t.local && !t.aborted) {
            return false;
        }
        if self.ending.is_some_and(Ending::cuts_short) || matches!(self.srv_state, ScState::Error) || self.cli_state == ScState::Error {
            return false;
        }
        let cli_ended = matches!(self.cli_state, ScState::ShutR | ScState::Closed);
        if cli_ended && self.req.is_empty() && self.srv_state.can_write() {
            self.core.end_tunnel_request();
        }
        let srv_ended = matches!(self.srv_state, ScState::ShutR | ScState::Closed);
        if srv_ended && self.rep.is_empty() {
            if matches!(self.cli_state, ScState::Ready | ScState::Established) {
                self.shutw_cli();
                self.cli_state = ScState::ShutW;
            }
            if self.srv_state == ScState::Closed {
                if let Some(t) = self.strm.txn.as_mut() {
                    t.rsp = txn::MsgState::Done;
                    t.srv_reusable = false;
                    t.close_after = true;
                }
            }
        }
        true
    }

    /// The end of an HTTP/2 client's side of a tunnel that came in one read with its last data:
    /// it goes once the data has. `h2_bridge_moves` saw the end while the data was still here,
    /// and the stream does not always go through it again before it is over (T737).
    #[cold]
    pub fn end_h2_tunnel_request(&mut self) {
        let ended = matches!(self.h2_role.as_deref(), Some(H2Role::Child(ch)) if ch.stream.body.done && !ch.reset);
        if !ended || !self.core.req.is_empty() || !self.core.srv_state.can_write() || self.core.srv.is_none() {
            return;
        }
        if let Some(t) = self.core.strm.txn.as_mut().filter(|t| t.req == txn::MsgState::Tunnel && !t.local && !t.aborted) {
            t.close_after = true;
            self.core.end_tunnel_request();
        }
    }

    /// A finished tunnel's stream on an h2 server's connection is closed on both sides: the
    /// connection can carry another request.
    #[cold]
    pub fn keep_tunnel_server(&mut self) {
        if self.strm.txn.as_ref().is_some_and(txn::HttpTxn::finished) && self.srv_state == ScState::Closed && self.ending.is_none() && self.srv_xprt.is_h2() && self.srv_xprt.reusable() && !self.srv_xprt.wants_write() {
            self.srv_state = ScState::Established;
            if let Some(t) = self.strm.txn.as_mut() {
                t.req = txn::MsgState::Done;
                t.srv_reusable = true;
            }
        }
    }

    /// Ends what is sent to the server: `close_notify` first on a TLS connection whose
    /// handshake is done, then the FIN. `option nolinger` on the backend closes with
    /// SO_LINGER {1,0} instead: no close_notify, no FIN, the socket is reset (`PR_O_TCP_NOLING`).
    fn shutw_srv(&mut self) {
        let Some(sfd) = self.core.srv.as_ref().map(AsFd::as_fd) else { return };
        if self.bc_flags & NOLINGER_SRV != 0 {
            return;
        }
        self.core.srv_xprt.send_close_notify(sfd);
        raw::shutdown_write(sfd);
    }

    #[must_use]
    pub fn new(cli: OwnedFd, timeouts: Timeouts, retries: u16, now: Tick) -> Self {
        Self::new_with_mode(
            ClientSide::Fd(cli),
            Mode::Tcp,
            Vec::new(),
            Vec::new(),
            timeouts,
            retries,
            now,
        )
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_mode(
        cli: ClientSide,
        mode: Mode,
        cliexp: Vec<CompiledExp>,
        srvexp: Vec<CompiledExp>,
        timeouts: Timeouts,
        retries: u16,
        now: Tick,
    ) -> Self {
        crate::probe::session_new();
        let cli_state = if mode == Mode::Http {
            ScState::Ready
        } else {
            ScState::Established
        };
        let mut s = TcpSession {
            core: StreamCore {
                srv: None,
                srv_xprt: ServerXprt::Plain,
                req_uri: ReqText::default(),
                req_method: ReqText::default(),
                req_body_htx: std::cell::Cell::new(None),
                req_headers: None,
                htx_buf: Buf::unallocated(crate::buf::BufClass::Standard),
                htx_tail: 0,
                htx_blocks: 0,
                htx_head: 0,
                req_head_deferred: None,
                rare: alcyon_alloc::ColdBox::none(),
                cli_state,
                srv_state: ScState::Init,
                req: Buf::unallocated(crate::buf::BufClass::Standard),
                rep: Buf::unallocated(crate::buf::BufClass::Standard),
                be_tunnel_ms: 0,
                be_queue_ms: 0,
                queue: QueueSlot::default(),
                conn_retries: retries,
                max_retries: retries,
                srv_exp: Tick::ETERNITY,
                conn_exp: Tick::ETERNITY,
                retry_after: Tick::ETERNITY,
                srv_park_exp: Tick::ETERNITY,
                target_addr: None,
                bc_src: None,
                bc_err: None,
                ending: None,
                flags: SessFlags(sess_flags::RETRY_CONN | sess_flags::RARE_ARMED | sess_flags::TCP_INSPECT_DONE),
                has_htx: false,
                htx_modified: false,
                req_head_pending: false,
                srv_cant_recv: false,
                passes_ran_out: false,
                is_first_req: true,
                drop_req_trailers: false,
                bc_flags: 0,
                send_proxy_header: Vec::new(),
                pending_resp: None,
                dr_wait: 0,
                res_inspect: alcyon_alloc::ColdBox::none(),
                strm: crate::stream::Stream::start(),
                tracked_sc: TrackedSc::default(),
            },
            facts: ConnFacts {
                so_name: None,
                bufsize: crate::buf::get_bufsize(),
                maxrewrite: 1024,
                fc_src: None,
                fc_dst: None,
                so_id: 0,
                http_hardening_profile: crate::http_hardening::NO_PROFILE,
                http_request_ms: 0,
                parser_kind: ParserKind::H1,
                mode,
                client_proto: ClientProto::Auto,
                accept_unsafe_request: false,
            },
            local: StreamLocal {
                stick_acct_in: 0,
                stick_out_pending: 0,
                created_at: crate::txnlog::created_at_ns(),
                client_addr: None,
                server_addr: None,
                timeouts,
                cli_exp: Tick::ETERNITY,
                inspect_exp: Tick::ETERNITY,
                last_io: now,
            },
            cli,
            cli_xprt: ClientXprt::Plain,
            proxy_hdr_err: None,
            cliexp,
            srvexp,
            keep_alive_ms: 0,
            req_exp: Tick::ETERNITY,
            bytes_in: 0,
            bytes_out: 0,
            glitches_credited: 0,
            accept_proxy: AcceptProxy::Off,
            cli_cant_recv: false,
            req_index: 0,
            req_idle: false,
            proxy_info: None,
            sess_addr: None,
            h2_ctx: None,
            h2_idle_start: now,
            h2_role: None,
            h2_flood_config: None,
            h1_glitches: 0,
            h1_fe_glitches_threshold: 0,
            srv_glitches: 0,
            use_proxy_header: false,
        };
        // The client is not half-closed at the accept, so no `timeout client-fin` yet.
        s.arm_client(now);
        s
    }

    /// The version the client spoke (`req.ver`): where it is not HTTP/1.x, or after the HTX is gone: the HTX start line of
    /// an h2 or h3 request is rewritten to HTTP/1.1 for the server leg, but `HAProxy` reads the
    /// version of the message the client sent (`2.0`, `3.0`).
    #[must_use]
    pub fn client_version(&self) -> Option<&'static str> {
        self.core.client_version_with(self.facts.client_proto, self.is_h2())
    }

    pub fn clear_htx(&mut self) {
        self.has_htx = false;
        self.htx_head = 0;
        self.htx_tail = 0;
        self.htx_blocks = 0;
        self.htx_modified = false;
        self.req_head_pending = false;
    }

    /// Whether there is output the client may be sent now: response bytes inside the
    /// current response's window (a response still waiting for its head to be processed
    /// is not output yet), the overflow of a local reply, or HTTP/2 frames.
    #[must_use]
    pub fn has_pending_output(&self) -> bool {
        self.core.has_pending_output(&self.facts) || self.mux_pending_output()
    }

    /// The HTTP/2 part of [`Self::has_pending_output`]: frames queued on a connection, or the
    /// owner's output a stream waits on.
    #[inline]
    fn mux_pending_output(&self) -> bool {
        self.h2_ctx.as_ref().is_some_and(|h| h.tx_consumed < h.tx_buf.len()) || self.h2_child().is_some_and(|c| c.owner_tx_pending)
    }

    /// Whether the session must be run again with no socket event to wake it.
    ///
    /// A TLS handshake with the server that failed in a pass after the engine's check for
    /// it (`process` runs again in the content and HTTP steps) is retried on the next pass.
    /// The server's FIN behind its alert used to be that wakeup, through an EPOLLRDHUP
    /// armed with no read interest; since T226 it is not, and the retry waited for
    /// `timeout connect`.
    #[must_use]
    pub fn wants_rerun(&self) -> bool {
        self.core.passes_ran_out
            || self.has_undispatched_h2_streams()
            || (self.srv_state == ScState::Error && (self.srv_xprt.handshake_failed() || self.socks4_failed()))
            || self.h2_ctx.as_ref().is_some_and(|h| h.rst_yielded() || h.frames_yielded())
    }

    /// How many streams of an HTTP/2 connection are served at once (T280): as many as the
    /// connection advertised it takes (`SETTINGS_MAX_CONCURRENT_STREAMS`), each by an entry
    /// of its own; the mux refuses those over it.
    #[must_use]
    pub fn h2_max_children(&self) -> usize {
        match (&self.h2_ctx, self.h3_owner()) {
            (Some(h), _) => h.max_concurrent_streams as usize,
            (None, Some(h3)) => h3.mux.max_concurrent as usize,
            (None, None) => 0,
        }
    }

    /// A stream with its request in, waiting for its turn, and the turn free: as many
    /// streams are served at once as [`Self::h2_max_children`], so while that many are the others
    /// wait for one's end (the child's release runs the owner again then). Counting them
    /// while one was at the server had the session requeue itself on every pass, a busy
    /// loop as long as the server took (T186).
    #[must_use]
    pub fn has_undispatched_h2_streams(&self) -> bool {
        if self.h2_owner().is_some_and(|o| o.children.len() >= self.h2_max_children()) || self.strm.txn.is_some() {
            return false;
        }
        if let Some(ref h2) = self.h2_ctx {
            h2.streams.values().any(|st| {
                !st.dispatched
                    && st.state != alcyon_proto::H2StreamState::Closed
                    && st.rx_htx.blocks().iter().any(|b| matches!(b, HtxBlock::Eoh))
            })
        } else {
            false
        }
    }

    /// Whether the client reset a stream that still waits for its turn: its rules are to run.
    #[must_use]
    pub fn h2_resets_waiting(&self) -> bool {
        self.h2_ctx.as_ref().is_some_and(|h2| h2.undispatched_resets != 0)
    }

    pub fn enable_accept_proxy(&mut self, require_v2: bool) {
        self.accept_proxy = if require_v2 { AcceptProxy::V2Only } else { AcceptProxy::Any };
        self.cli_state = ScState::Ready;
        // The header's first read waits for the poller (T157). `conn_recv_proxy` starts
        // with `if (!fd_recv_ready(fd)) goto not_ready;`, and a new connection's fd is not
        // ready until the poller reports it, a loop after the accept. That read is the
        // only one the header gets (a part of it is refused as truncated), so reading at
        // accept, before the client's writes are all in, refused headers `HAProxy` takes.
        self.cli_cant_recv = true;
    }

    /// The client's I/O timer. A side Alcyon no longer reads (it received the client's FIN,
    /// `ScState::ShutR`) waits nothing -- the client no longer sends, so its timer is
    /// disabled; a side whose write Alcyon has shut (it sent the client its FIN,
    /// `ScState::ShutW`) runs the frontend's `timeout client-fin` where it is set, else
    /// `timeout client`; `timeout tunnel` still replaces the base timeout (T267). The fin
    /// timeout is the engine's to apply (the engine's `apply_fin_timeouts`): this arms the base one
    /// and marks the side, so the common pass is one state compare.
    #[inline]
    pub(crate) fn arm_client(&mut self, now: Tick) {
        if self.h2_ctx.is_some() {
            self.arm_h2_connection(now);
            return;
        }
        self.core.arm_client(&mut self.local, &self.facts, now);
        // A refused request, of which nothing more is read, was early data: the client still
        // owes its `Finished`.
        if !self.local.cli_exp.is_set() && self.local.timeouts.client != 0 && self.cli_xprt.early_pending() {
            self.local.cli_exp = now.add(self.local.timeouts.client);
        }
    }

    /// Arms the client deadline for the pre-request handshake that is about to run:
    /// `timeout client-hs` when set, else `timeout client` (0 for either is no timeout). Only
    /// called at creation: the deadline holds until the client sends data, after which the next
    /// `arm_client` re-arms it with `timeout client`.
    pub(crate) fn arm_handshake(&mut self, now: Tick, client_hs_ms: u32) {
        self.local.arm_handshake(now, client_hs_ms);
    }

    /// The deadline of an HTTP/2 connection (`h2c_update_timeout`, `src/mux_h2.c`). With a
    /// stream attached it has none (each stream has its own). With output waiting it is
    /// `timeout client` from now. Idle, and the GOAWAY not yet sent: `idle_start` plus
    /// `timeout http-keep-alive` if a stream has been seen and no part of the next request
    /// is buffered, else plus `timeout http-request`, else (neither set) `timeout client`
    /// from now. After the idle GOAWAY the deadline set at its sending stands (it is the
    /// `client-fin` or `client` wait).
    fn arm_h2_connection(&mut self, now: Tick) {
        let Some(h2) = self.h2_ctx.as_deref() else { return };
        let client = if self.local.timeouts.client == 0 { Tick::ETERNITY } else { now.add(self.local.timeouts.client) };
        if self.h2_owner().is_some_and(|o| !o.children.is_empty()) {
            self.local.cli_exp = Tick::ETERNITY;
            return;
        }
        if h2.tx_consumed < h2.tx_buf.len() {
            self.flags.set(sess_flags::H2_OUT_WAITED);
            self.local.cli_exp = client;
            return;
        }
        if self.core.flags.take(sess_flags::H2_OUT_WAITED) {
            self.h2_idle_start = now;
        }
        if self.flags.has(sess_flags::H2_IDLE_GOAWAY) {
            // The GOAWAY queued its own output wait (above), which stands; never eternity here.
            self.local.cli_exp = if self.local.cli_exp.is_set() { self.local.cli_exp } else { client };
            return;
        }
        // A HEADERS frame starting ends the keep-alive wait and starts the http-request one.
        let partial = !h2.rx_buf.is_empty() || h2.continuation_stream != 0;
        if partial && !self.flags.has(sess_flags::H2_HEAD_PARTIAL) && (h2.continuation_stream != 0 || h2.rx_buf.get(3) == Some(&1)) {
            self.h2_idle_start = now;
        }
        self.core.flags.set_to(sess_flags::H2_HEAD_PARTIAL, partial);
        let to = if h2.last_client_stream_id > 0 && !partial && self.keep_alive_ms != 0 { self.keep_alive_ms } else { self.facts.http_request_ms };
        self.local.cli_exp = if to != 0 { self.h2_idle_start.add(to) } else { client };
    }

    /// The chosen backend's `timeout tunnel` and `timeout queue` apply from here (`stream_set_backend`).
    pub fn set_backend_timeouts(&mut self, be: &crate::engine::Proxy) {
        let t = &be.stats_config.raw_timeouts;
        let ms = |d: std::time::Duration| u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        self.be_tunnel_ms = t.tunnel.map_or(0, ms);
        self.be_queue_ms = t.queue.or(t.connect).map_or(0, ms);
    }

    /// `timeout queue` for this stream, in ms (0: none).
    #[must_use]
    pub fn queue_ms(&self) -> u32 {
        let set = self.strm.timeouts_set.as_ref().map_or(0, |s| s.ms[alcyon_sample::TimeoutKind::Queue as usize]);
        if set != 0 { set } else { self.be_queue_ms }
    }

    /// Whether the request head is still being received: no transaction yet, and either
    /// the connection is new or part of a request is here.
    fn head_pending(&self) -> bool {
        self.facts.mode == Mode::Http
            && self.strm.txn.is_none()
            && (self.core.is_first_req || !self.req.is_empty())
            // An HTTP/2 connection serving a stream has its request head (T280).
            && self.h2_owner().is_none_or(|o| o.children.is_empty())
    }

    /// Whether the connection waits for the first byte of its next request: a response has
    /// gone, nothing has come.
    fn idle_wait(&self) -> bool {
        self.facts.mode == Mode::Http && !self.is_h2() && self.strm.txn.is_none() && !self.core.is_first_req && self.req.is_empty()
    }

    /// Starts `timeout http-request` when a request head starts, and ends it when the head
    /// is complete. Between requests the wait is `timeout http-keep-alive`, else
    /// `timeout http-request`; a request's first byte ends it.
    pub fn arm_request(&mut self, now: Tick) {
        // An HTTP/2 connection's idle waits are its own (`arm_h2_connection`).
        if self.facts.http_request_ms == 0 && self.keep_alive_ms == 0 || self.h2_ctx.is_some() {
            return;
        }
        if self.head_pending() {
            if self.req_idle {
                self.req_idle = false;
                self.req_exp = Tick::ETERNITY;
            }
            if self.facts.http_request_ms != 0 && !self.req_exp.is_set() {
                self.req_exp = now.add(self.facts.http_request_ms);
            }
        } else if self.idle_wait() {
            let ms = if self.keep_alive_ms != 0 { self.keep_alive_ms } else { self.facts.http_request_ms };
            if !self.req_exp.is_set() {
                self.req_exp = now.add(ms);
                self.req_idle = true;
            }
        } else {
            self.req_exp = Tick::ETERNITY;
            self.req_idle = false;
        }
    }

    /// The server's I/O timer, as [`Self::arm_client`]'s: a side Alcyon no longer reads
    /// (`ScState::ShutR`) waits nothing, a side whose write Alcyon has shut (`ScState::ShutW`)
    /// runs the backend's `timeout server-fin` where it is set, else `timeout server` (applied
    /// by the engine's `apply_fin_timeouts`, as the client's).
    #[inline]
    fn arm_server(&mut self, now: Tick) {
        self.core.arm_server(&self.local, &self.facts, now);
    }

    /// Attaches a server-side connection that is still connecting.
    pub fn attach_server(&mut self, fd: OwnedFd, now: Tick) {
        self.attach_server_with_xprt(fd, ServerXprt::Plain, now);
    }

    /// Attaches a server-side connection with a specific transport (`ServerXprt`).
    pub fn attach_server_with_xprt(&mut self, fd: OwnedFd, xprt: ServerXprt, now: Tick) {
        let src = crate::raw::local_addr(std::os::fd::AsFd::as_fd(&fd));
        // A fresh server connection: the glitch count starts at 0. A reused one keeps the
        // count of the responses it served (`attach_server_from`, the idle-pool path).
        self.srv_glitches = 0;
        self.attach_server_from(fd, xprt, src, now);
    }

    /// [`Self::attach_server_with_xprt`] for a connection whose local address `src` is known
    /// already: one taken from the idle pool, which kept it (T550 Q8).
    pub fn attach_server_from(&mut self, fd: OwnedFd, xprt: ServerXprt, src: Option<std::net::SocketAddr>, now: Tick) {
        self.core.attach_server_from(fd, xprt, src, self.local.timeouts.connect, now);
    }

    /// The server connection completed.
    pub fn server_connected(&mut self, now: Tick) {
        self.core.server_connected(&mut self.local, &self.facts, now);
    }

    /// Gives the stream a retry budget of `n`, before any connect attempt: a new request,
    /// a backend switch, or `set-retries`.
    pub fn set_retries(&mut self, n: u16) {
        self.conn_retries = n;
        self.max_retries = n;
        self.flags.clear(sess_flags::REDISPATCHED);
    }

    /// A retry on the server's answer (`do_l7_retry`): one retry is spent, the server
    /// connection is dropped and the request goes out again from `Init`.
    pub fn l7_retried(&mut self) {
        self.conn_retries = self.conn_retries.saturating_sub(1);
        self.srv = None;
        self.clear_socks4();
        self.conn_exp = Tick::ETERNITY;
        self.srv_exp = Tick::ETERNITY;
        self.srv_state = ScState::Init;
        self.retry_after = Tick::ETERNITY;
    }

    /// The server connection failed. Returns `true` if a retry remains.
    ///
    /// `same_server` says whether the next attempt will target the server that just
    /// failed. When it does, a turn-around delay is armed; on redispatch to a different
    /// server there is nothing to wait for, so the retry is immediate.
    pub fn server_failed_at(&mut self, now: Tick, same_server: bool) -> bool {
        self.srv = None;
        self.clear_socks4();
        self.conn_exp = Tick::ETERNITY;
        if self.conn_retries > 0 && self.flags.has(sess_flags::RETRY_CONN) {
            self.conn_retries -= 1;
            self.srv_state = ScState::Init;
            self.retry_after = if same_server {
                now.add(self.retry_delay_ms())
            } else {
                Tick::ETERNITY
            };
            true
        } else {
            self.srv_state = ScState::Error;
            self.retry_after = Tick::ETERNITY;
            // In `mode tcp` a client that left behind what it sent has not ended the stream.
            if self.facts.mode != Mode::Http && self.ending == Some(Ending::ClientAbort) {
                self.ending = None;
            }
            self.ending.get_or_insert(Ending::ConnectFailed);
            false
        }
    }

    /// Whether the server connection on the session holds no slot of its server: parked
    /// after a response, or kept between transactions ([`Self::srv_kept`]).
    #[must_use]
    pub fn srv_uncounted(&self) -> bool {
        self.flags.has(sess_flags::SRV_KEPT) || self.srv_park_exp.is_set()
    }

    /// Turn-around delay: `MIN(1s, timeout connect)`, matching `src/backend.c:2898`.
    #[must_use]
    pub fn retry_delay_ms(&self) -> u32 {
        const DEFAULT_TURNAROUND_MS: u32 = 1000;
        if self.local.timeouts.connect != 0 && self.local.timeouts.connect < DEFAULT_TURNAROUND_MS {
            self.local.timeouts.connect
        } else {
            DEFAULT_TURNAROUND_MS
        }
    }

    /// Whether a retry is still waiting out its turn-around delay.
    ///
    /// The caller must not open a new server connection while this is true; doing so
    /// is exactly the back-to-back retry storm the delay exists to prevent.
    #[must_use]
    pub fn retry_pending(&self, now: Tick) -> bool {
        self.retry_after.is_set() && !self.retry_after.is_expired(now)
    }

    /// Backwards-compatible immediate-retry form. Prefer [`Self::server_failed_at`],
    /// which can arm the turn-around delay.
    pub fn server_failed(&mut self) -> bool {
        let now = Tick::ETERNITY;
        let _ = now;
        self.server_failed_at(Tick(1), false)
    }

    /// Injects or updates an HTTP header in the request buffer.
    pub fn inject_req_header(&mut self, name: &str, value: &str) -> bool {
        self.req.inject_http_header(name, value)
    }

    /// Removes all occurrences of an HTTP header from the request buffer.
    pub fn remove_req_header(&mut self, name: &str) -> bool {
        self.req.remove_http_header(name)
    }

    /// Injects or updates an HTTP header in the response buffer.
    pub fn inject_rep_header(&mut self, name: &str, value: &str) -> bool {
        self.rep.inject_http_header(name, value)
    }

    /// Removes all occurrences of an HTTP header from the response buffer.
    pub fn remove_rep_header(&mut self, name: &str) -> bool {
        self.rep.remove_http_header(name)
    }

    /// How much of `rep` may be written to the client now: in HTTP, the bytes of the
    /// response in flight, and none of a response whose head the engine has not yet
    /// processed. That hold is what lets `http-response` rules see every response: the
    /// byte layer reads the server and writes the client in one call.
    #[must_use]
    pub fn rep_window(&self) -> usize {
        self.core.rep_window(&self.facts)
    }

    /// Rewrites the framing of a chunked request body in `req` as `HAProxy` forwards it,
    /// before any of it is: each trailer line ended by a lone LF ends by CRLF
    /// ([`txn::MsgState::trailer_bare_lf`]), each chunk-size line loses its extension
    /// ([`txn::MsgState::canonical_chunk_lines`]).
    #[inline]
    fn rewrite_req_chunk_framing(&mut self) {
        if self.facts.mode == Mode::Http && self.strm.txn.as_ref().is_some_and(|t| self.req_msg(t).is_chunked()) {
            self.rewrite_chunked_req();
        }
    }

    /// [`Self::rewrite_req_chunk_framing`] of a request that is chunked.
    #[inline(never)]
    fn rewrite_chunked_req(&mut self) {
        self.end_req_trailer_lines_with_crlf();
        let Some(t) = &self.strm.txn else { return };
        // The frontend's `http-hardening` mask (rows 6/8/9 cut trailers from the forwarded
        // section), resolved as for the H1 parser.
        let hardening = self.request_hardening();
        let msg = self.req_msg(t);
        msg.refuse_trailers(self.core.req.readable_mut(), hardening);
        let n = msg
            .canonical_chunk_lines(self.core.req.readable_mut(), self.core.drop_req_trailers, hardening);
        self.core.req.cut(n, self.core.req.len());
    }

    /// [`Self::rewrite_req_chunk_framing`] for a chunked response body in `rep`, once its
    /// head has been processed: each chunk-size line loses its extension.
    #[inline]
    pub fn rewrite_rep_chunk_framing(&mut self, hardening: u32) {
        if self.facts.mode != Mode::Http {
            return;
        }
        let Some(t) = &mut self.core.strm.txn else { return };
        t.rsp_hardening = hardening;
        if t.rsp.is_chunked() {
            self.rewrite_chunked_rep(hardening);
        }
    }

    /// [`Self::rewrite_rep_chunk_framing`] of a response that is chunked.
    #[inline(never)]
    fn rewrite_chunked_rep(&mut self, hardening: u32) {
        let Some(t) = &self.core.strm.txn else { return };
        t.rsp.refuse_trailers(self.core.rep.readable_mut(), hardening);
        let n = t
            .rsp
            .canonical_chunk_lines(self.core.rep.readable_mut(), self.core.flags.has(sess_flags::DROP_RSP_TRAILERS), hardening);
        self.core.rep.cut(n, self.core.rep.len());
    }

    /// The bytes of `rep` from `from` on, of a response whose rules removed its
    /// `Transfer-Encoding` ([`HttpTxn::rsp_dechunk`]): their chunk framing is taken off
    /// ([`txn::dechunk`]) and the body goes as it would until the close (T442). At its end the
    /// message is what `rep` holds, and what follows it is dropped; at a framing violation
    /// nothing of this read goes and the server connection is aborted, as when the framing
    /// breaks in a body forwarded as it came.
    pub fn dechunk_rep(&mut self, from: usize) {
        let Some(t) = self.core.strm.txn.as_mut() else { return };
        let Some(c) = t.rsp_dechunk.as_deref_mut() else { return };
        // A head that came alone leaves nothing after it (`from == len`): `dechunk` reads
        // nothing, and the parser stays where it is.
        let len = self.core.rep.len();
        let (n, r) = txn::dechunk(c, &mut self.core.rep.readable_mut()[from..]);
        match r {
            Ok(None) => self.rep.cut(from + n, len),
            Ok(Some(end)) => {
                self.core.rep.cut(from + n, len);
                t.rsp_dechunk = None;
                t.srv_reusable &= from + end == len;
                let total = self.core.rep.len();
                // While the framing comes off, the response is its head (`set_rsp` sets it so)
                // or, once that has gone, a body that lasts until the close.
                t.rsp = match t.rsp {
                    txn::MsgState::Head { left, .. } => txn::MsgState::Head { left, body: txn::Framing::Length((total - left) as u64) },
                    _ if total == 0 => txn::MsgState::Done,
                    _ => txn::MsgState::Body(txn::Body::Length(total as u64)),
                };
            }
            Err(()) => {
                self.core.rep.cut(from, len);
                t.rsp_dechunk = None;
                t.srv_reusable = false;
                t.close_after = true;
                t.aborted = true;
                self.srv_state = ScState::Error;
                self.ending.get_or_insert(Ending::ServerAbort);
                self.strm.log.term = Some(*b"PH");
            }
        }
    }

    /// The stream's backend is chosen: `drop` is its `option http-drop-request-trailers`. A
    /// request whose trailer section is already in `req` loses it now.
    pub fn set_drop_req_trailers(&mut self, drop: bool) {
        self.drop_req_trailers = drop;
        if drop {
            self.rewrite_req_chunk_framing();
        }
    }

    /// Set or clear the "kept server connection is idle" bit.
    #[inline(always)]
    pub fn set_bc_idle(&mut self, idle: bool) {
        self.bc_flags = if idle { self.bc_flags | 1 } else { self.bc_flags & !1 };
    }

    /// The last server response was a `401` with `WWW-Authenticate` of `NTLM` or `Negotiate`:
    /// the next request must go back on this connection.
    #[inline(always)]
    pub fn prefer_last_401(&self) -> bool {
        self.bc_flags & 2 != 0
    }

    /// Set or clear the "prefer the last server after a `401`" bit.
    #[inline(always)]
    pub fn set_prefer_last_401(&mut self, set: bool) {
        self.bc_flags = if set { self.bc_flags | 2 } else { self.bc_flags & !2 };
    }

    /// The client side closes with RST instead of FIN (`option nolinger` on the frontend).
    #[inline(always)]
    pub fn nolinger_cli(&self) -> bool {
        self.bc_flags & NOLINGER_CLI != 0
    }

    /// Set or clear the client-side nolinger bit.
    #[inline(always)]
    pub fn set_nolinger_cli(&mut self, set: bool) {
        self.bc_flags = if set { self.bc_flags | NOLINGER_CLI } else { self.bc_flags & !NOLINGER_CLI };
    }

    /// The server side closes with RST instead of FIN (`option nolinger` on the backend).
    #[inline(always)]
    pub fn nolinger_srv(&self) -> bool {
        self.bc_flags & NOLINGER_SRV != 0
    }

    /// Set or clear the server-side nolinger bit.
    #[inline(always)]
    pub fn set_nolinger_srv(&mut self, set: bool) {
        self.bc_flags = if set { self.bc_flags | NOLINGER_SRV } else { self.bc_flags & !NOLINGER_SRV };
    }

    /// The client half-closed the connection while the request body was still coming: the body
    /// cannot complete and `client_left` aborts the stream, so the server's response must not be
    /// forwarded to the client (`HAProxy` sends nothing, measured on the oracle). A local answer
    /// (e.g. the 400 the proxy generates for an abandoned buffered body) is still sent, so this
    /// only suppresses the server's response. The `local` part is checked at send time because
    /// the local answer is generated after the client has half-closed.
    #[inline(always)]
    fn req_body_abandoned(&self) -> bool {
        self.cli_state == ScState::ShutR
            && (match self.strm.txn.as_ref() {
                Some(t) => !(t.req.is_done() || t.local || t.req == txn::MsgState::Tunnel),
                None => false,
            })
    }

    /// Rewrites each trailer line of the request in `req` ended by a lone LF to end by
    /// CRLF, before any of it is forwarded (see [`txn::MsgState::trailer_bare_lf`]).
    fn end_req_trailer_lines_with_crlf(&mut self) {
        let Some(t) = &self.core.strm.txn else { return };
        while let Some(at) = self.req_msg(t).trailer_bare_lf(self.core.req.readable()) {
            let mut fixed = Vec::with_capacity(at + 2);
            fixed.extend_from_slice(&self.req.readable()[..at]);
            fixed.extend_from_slice(b"\r\n");
            self.core.req.replace_prefix(at + 1, &fixed);
        }
    }

    /// How much of `req` may go to the server now: in HTTP, the current request and
    /// nothing after it. A pipelined request waits in `req` for this transaction to end,
    /// and is then routed on its own.
    #[must_use]
    pub fn req_window(&self) -> usize {
        let data = self.req.readable();
        if self.facts.mode != Mode::Http {
            return data.len();
        }
        match &self.strm.txn {
            // Waiting in a server's queue: a connection the session kept (`prefer-last-server`,
            // a private connection) must not take the request before the slot is given.
            Some(_) if self.queue.is_some() => 0,
            // Not before its rules have run: a server connection kept from the last
            // transaction is ready to take bytes the moment a head is parsed, and the
            // request would reach it unfiltered and unrewritten.
            // A full buffer is not held: nothing more would be read into it. It is one the head
            // was checked in before it filled, and that was not made larger.
            Some(t) if self.req_msg(t).holds_trailer(data, self.facts.bufsize) && !self.req.is_full() => 0,
            // A body the rules left without framing goes nowhere: the head alone (T442).
            Some(t) if t.req_rules_done && !t.local && t.error.is_none() && t.req_body_dropped => t.req.head_window(data),
            Some(t) if t.req_rules_done && !t.local && t.error.is_none() => t.req.window(data),
            _ => 0,
        }
    }

    /// The request's message state as `req`'s bytes read: past its head while an HTTP/2 or
    /// HTTP/3 head is in its HTX alone (X4, [`Self::req_head_pending`]).
    fn req_msg(&self, t: &HttpTxn) -> txn::MsgState {
        if self.req_head_pending {
            t.req.past_head()
        } else {
            t.req
        }
    }

    /// Whether the server side may be read: always, except while the proxy writes its own
    /// reply into `rep`. A kept connection is read between transactions too: that is how
    /// its close is noticed, without probing it, and it keeps the poller's read interest
    /// from flipping off and on with every transaction. Bytes outside a response are the
    /// engine's to judge (`end_txn`, `http_step`).
    fn reads_server(&self) -> bool {
        self.facts.mode != Mode::Http || self.strm.txn.as_ref().is_none_or(|t| !t.local && t.error.is_none())
    }

    /// Whether the client side keeps `cli_cant_recv` (see `srv_cant_recv` for the rule).
    /// Over TLS too, since T186: the transport knows whether its socket was emptied
    /// ([`crate::xprt::ClientXprt::drained`]).
    fn polls_cli(&self) -> bool {
        self.facts.mode == Mode::Http
    }

    /// Writes `raw` to the client once, best effort, on a connection about to be closed:
    /// what is not taken by the socket at once is dropped, as the connection is.
    ///
    /// `raw` is HTTP/1 text, so on an HTTP/2 connection nothing is sent: the h2 mux has
    /// no 408 for an idle client (it closes), and a `100 Continue` is not its to send.
    pub fn send_before_close(&mut self, raw: &[u8]) {
        if self.is_h2() {
            return;
        }
        if let Some(fd) = self.cli.fd() {
            let _ = self.cli_xprt.send(fd, raw);
        }
    }

    /// Send everything currently in `rep` to the client and drop it. For the `103 Early Hints`
    /// interim over HTTP/1: it must reach the client at the end of a run of `early-hint` rules,
    /// before a later `http-request` rule (such as `deny`) replaces `rep` with its own
    /// response. HTTP/2 never flushes here; its 103 stays in `rep` for the owner pass.
    pub fn flush_early_hint(&mut self) {
        if let Some(fd) = self.cli.fd() {
            let _ = self.cli_xprt.send(fd, self.core.rep.readable());
        }
        self.rep.clear();
    }

    /// Answers the current request with `raw`, a complete response the proxy built
    /// itself. `HAProxy`'s `http_reply_message`: the rest of the request is dropped, the
    /// response replaces anything in `rep`, and the transaction ends when it has been
    /// sent.
    ///
    /// The request is dropped through its framing, so its body is never read as the next
    /// request. A body not yet all here is drained as it arrives (`drain_request`) and the
    /// connection then kept, as `HAProxy` 3.5 does, bounded by `timeout client` -- also
    /// for a client that sent `Expect: 100-continue` and was not invited to send its body
    /// (`HAProxy` 3.5 keeps that connection too, and answers the next request once the
    /// body has come). The connection closes after an empty reply (the `errorfile
    /// /dev/null` idiom) and one that says `Connection: close`.
    pub fn write_reply(&mut self, raw: &[u8]) {
        self.write_reply_with(raw, true);
    }

    /// [`Self::write_reply`], `announce_close` telling whether a reply that closes the
    /// connection says so (`Connection: close`) when the page does not. HAProxy's 431 for
    /// an oversized request head does not (measured on 3.5-dev8, `tasks/T87`).
    pub fn write_reply_with(&mut self, raw: &[u8], announce_close: bool) {
        self.write_reply_facts(raw, &txn::ReplyFacts::scan(raw), announce_close);
    }

    /// [`Self::write_reply_with`] of a reply whose `facts` ([`txn::ReplyFacts::scan`]) are known.
    pub fn write_reply_facts(&mut self, raw: &[u8], facts: &txn::ReplyFacts, announce_close: bool) {
        // The request is read past its head below: an HTTP/2 one still in its HTX goes in first.
        if self.req_head_pending {
            let (core, _, h2_child) = self.split_core_conn_h2();
            crate::h2_bridge::write_pending_head(core, h2_child.map(|c| &mut c.stream), false, None);
        }
        let h2 = self.is_h2();
        let txn = self.core.strm.txn.get_or_insert_with(|| HttpTxn::new(txn::Framing::None, false));
        let data = self.core.req.readable();
        let n = txn.req.window(data);
        txn.request_consumed(data, n);
        self.core.req.consume(n);
        txn.refuse_early_data(!self.core.req.is_empty());
        let head_len = facts.head_len;
        txn.local = true;
        txn.srv_reusable = false;
        // On HTTP/2, 103s an `early-hint` rule queued before this reply stay ahead of it in
        // `rep` (`h2_bridge::queued_hint` sends them first); HTTP/1 sent its own already.
        let keep_hints = h2 && txn.rsp_interim && self.core.rep.readable().starts_with(b"HTTP/1.1 103 Early Hints\r\n") && find_eoh(self.core.rep.readable()).is_some();
        txn.rsp_interim = false;
        txn.status = facts.status;
        if raw.is_empty() || facts.wants_close {
            txn.close_after = true;
        }
        // On an HTTP/2 connection the reply is a response like a server's: its head
        // goes out as HEADERS and its body as DATA on the request's stream
        // (`h2_forward_response`), so it is queued as a head with its framing, not as
        // an opaque run of bytes, and says nothing about `Connection`.
        // The answer to a HEAD is the head alone, on either protocol (T296).
        let raw = if txn.client_head { &raw[..head_len] } else { raw };
        // The token is the one a server's response gets (`h1_update_res_conn_value`): `close` for
        // a page that says HTTP/1.1, `keep-alive` on an open connection when the page or the
        // request is not HTTP/1.1 -- the HTTP/1.0 client of `ab -k` waits for it (T563).
        let token = if announce_close && !h2 && !raw.is_empty() && !facts.has_connection && txn.status >= 200 {
            txn::response_connection_token(txn.close_after, raw.starts_with(b"HTTP/1.1"), txn.req_http11, false)
        } else {
            None
        };
        // The client is told, as for a server's response: last in the head, as
        // `inject_connection_close_header_zero_alloc` places it.
        let line: [&[u8]; 3] = token.map_or([b"", b"", b""], |t| [b"connection: ", t.as_bytes(), b"\r\n"]);
        let (before, after) = raw.split_at(if token.is_some() { facts.last_at } else { 0 });
        let parts = [before, line[0], line[1], line[2], after];
        let len: usize = parts.iter().map(|p| p.len()).sum();
        txn.rsp = if raw.is_empty() {
            txn::MsgState::Done
        } else if h2 {
            let body = raw.len() - head_len.min(raw.len());
            let bodyless = body == 0 || matches!(txn.status, 100..=199 | 204 | 304);
            txn::MsgState::head(if bodyless { txn::Framing::None } else { txn::Framing::Length(body as u64) })
        } else if txn.client_head {
            // The body is not sent: the head, and the message is over, with the length the
            // head announced for a body that is not there. Held as a body, a HEAD's reply
            // was dropped whole (`skip_head_body`) and the client got nothing.
            // `raw` is the head alone by now, and `len` its length with the `connection` line added.
            txn::MsgState::Head { left: len, body: txn::Framing::None }
        } else {
            txn::MsgState::Body(txn::Body::Length(len as u64))
        };
        // `res.bytes_out` of a reply the proxy made in place of the server's is the reply's
        // own size once (3.5.0 reverted the double counting of haproxy-generated
        // responses): the head as `HAProxy` counts a server's (`HeadFacts`), plus the body
        // it carries. `%B` itself stays the server's message when one was counted already
        // (an `http-response` rule that replaces it); the reply's own size is then
        // `rsp_htx`'s only when nothing was.
        // The `connection` line has no part in it: it is not in HTX (`HeadFacts::size`).
        if let Some(head) = facts.size {
            let size = head + (raw.len() - head_len) as u64;
            if txn.rsp_htx == crate::txn::HTX_NONE {
                txn.rsp_htx = size;
            }
            // `res_out` is `rsp_htx + res_adj`: the adjustment makes it the reply.
            txn.res_adj = size as i64 - txn.rsp_htx as i64;
        }
        if !keep_hints {
            self.rep.clear();
        }
        if !self.rep.alloc_for(crate::buf_wait::Class::MuxTx) {
            // At `tune.buffers.limit` the reply waits for a buffer (S6b, `DB_MUX_TX`, the most
            // critical queue), kept whole until then (`process_cli_io` copies it in).
            if self.wait_for_buffer(crate::buf_wait::Class::MuxTx).is_ok() {
                self.pending_resp = Some(Box::new(PendingOut::Raw(parts.concat(), 0)));
                return;
            }
            // No buffer for the answer either (S5): the connection is closed without one, as
            // `HAProxy` closes one whose reply it cannot allocate.
            self.pending_resp = None;
            self.ending.get_or_insert(Ending::Error);
            self.cli_state = ScState::Closed;
            return;
        }
        let w = self.rep.writable();
        if len <= w.len() {
            let mut at = 0;
            for p in parts {
                w[at..at + p.len()].copy_from_slice(p);
                at += p.len();
            }
            self.rep.commit(len);
            self.pending_resp = None;
            return;
        }
        // Longer than the buffer: what fits now, the rest as the client takes it.
        let whole = parts.concat();
        let n = w.len();
        w.copy_from_slice(&whole[..n]);
        self.rep.commit(n);
        self.pending_resp = Some(Box::new(PendingOut::Raw(whole, n)));
    }

    /// The scrape being produced, if any.
    #[must_use]
    pub fn scrape(&self) -> Option<crate::promex::Cursor> {
        match self.pending_resp.as_deref() {
            Some(PendingOut::Scrape(c)) => Some(*c),
            _ => None,
        }
    }

    /// Sets (or ends) the scrape. The box comes from, and goes back to, a per-thread free
    /// list, so a scrape allocates no more than a response does.
    pub fn set_scrape(&mut self, c: Option<crate::promex::Cursor>) {
        match (c, self.pending_resp.as_deref_mut()) {
            (Some(c), Some(PendingOut::Scrape(slot))) => *slot = c,
            (Some(c), _) => {
                let mut b = SCRAPE_BOXES.take_raw(<Box<PendingOut> as alcyon_alloc::Poolable>::try_new).unwrap_or_else(|| Box::new(PendingOut::Scrape(c)));
                *b = PendingOut::Scrape(c);
                self.pending_resp = Some(b);
            }
            (None, Some(PendingOut::Scrape(_))) => {
                if let Some(b) = self.pending_resp.take() {
                    SCRAPE_BOXES.give(b);
                }
            }
            (None, _) => {}
        }
    }

    /// Sets the stats page being produced (its next state); the box is a scrape's (pool
    /// `scrape_box`). [`Self::end_dump`] ends it.
    pub fn set_stats_dump(&mut self, d: crate::stats_stream::Dump) {
        if let Some(PendingOut::Stats(slot)) = self.pending_resp.as_deref_mut() {
            *slot = d;
            return;
        }
        let mut b = SCRAPE_BOXES.take_raw(<Box<PendingOut> as alcyon_alloc::Poolable>::try_new).unwrap_or_else(|| Box::new(PendingOut::Stats(d)));
        *b = PendingOut::Stats(d);
        self.pending_resp = Some(b);
    }

    /// Ends a scrape or a stats page still being produced; the box goes back to its pool.
    /// One test of `pending_resp` for both, on every request.
    pub fn end_dump(&mut self) {
        if matches!(self.pending_resp.as_deref(), Some(PendingOut::Scrape(_) | PendingOut::Stats(_))) {
            if let Some(b) = self.pending_resp.take() {
                SCRAPE_BOXES.give(b);
            }
        }
    }

    /// Answers a Prometheus scrape: the head now, the body as [`crate::promex::pump`] fills
    /// `rep` (chunked, like a server's response relayed). A `HEAD` gets the head alone.
    pub fn start_scrape(&mut self) {
        self.write_reply_with(crate::promex::REPLY_HEAD, true);
        let head_only = self.strm.txn.as_ref().is_some_and(|t| t.client_head);
        if !head_only {
            if let Some(t) = self.strm.txn.as_mut() {
                t.rsp = txn::MsgState::head(txn::Framing::Chunked);
            }
            self.set_scrape(Some(crate::promex::Cursor::start()));
        }
    }

    /// Clears what belonged to the transaction that just ended, so the next request on
    /// this connection starts from nothing. The one place that list lives.
    pub fn reset_for_next_request(&mut self) {
        // A new request is a new stream in `HAProxy`: its connector starts unset and reads
        // the session's value under the connection's (`sc_src` falls back to `sess_src`,
        // which falls back to the connection). What the last request's rules set at stream
        // level goes with it; the session's own set (`tcp-request session set-src`) and the
        // PROXY header's survive the request.
        // Unset (no PROXY header, no session set-src/dst): one null check.
        self.local.reset_addrs(&self.facts, self.sess_addr.as_deref());
        self.local.stick_out_pending += self.strm.log.bytes_from_server;
        // The stream becomes the next request's in place (O1a): its transaction, log,
        // captures, `txn.`/`req.`/`res.` variables, stick keys and set timeouts go.
        self.core.strm.reset(self.bytes_in, self.bytes_out, &mut self.local.timeouts);
        if let Some(r) = self.core.rare.as_mut() {
            r.bwlim.clear();
        }
        self.req_method.reset();
        self.req_body_htx.set(None);
        self.req_uri.reset();
        self.end_dump();
        self.req_headers = None;
        self.clear_htx();
        // The stream is running, so its variables are in the thread's map
        // (`engine::with_stream_vars`): the transaction's go from there too.
        alcyon_sample::vars::with_current_mut(alcyon_sample::VarStore::clear_txn);
        self.core.is_first_req = false;
        self.req_index += 1;
        // How the last transaction ended is not how the next one will: a 503 after refused
        // connects left `ConnectFailed`, and the next request's client leaving was then
        // taken for a stream already over, not aborted (T227, devtest7).
        self.ending = None;
        self.set_bc_idle(true);
        self.cli_state = ScState::Ready;
        self.release_idle_buffers();
    }

    /// Gives back the buffers that hold nothing (`h1_release_buf`): a connection waiting
    /// for its next request holds no buffer (T183). An HTX grown past its class goes too;
    /// the next message starts from a pooled one.
    pub fn release_idle_buffers(&mut self) {
        self.req.release();
        self.rep.release();
        if !self.has_htx {
            if self.htx_buf.class() == crate::buf::BufClass::Custom {
                self.htx_buf = Buf::unallocated(crate::buf::BufClass::Standard);
            } else {
                self.htx_buf.release();
            }
        }
    }

    /// The request head is on the wire to the server: the parsed HTX has no reader left, and a
    /// request whose body is still arriving would pin its 16 KiB for as long as the client
    /// takes (`HAProxy` empties the channel buffer once the head is forwarded). What later
    /// stages read of the request is kept apart from it: the method, URI and request line
    /// (`%r`, `%HU`, `%HM`), the header captures (`log.req_captures`), the retry snapshot of
    /// `retry-on` (`L7Retry::Saved`) and `req_headers`. Nothing reads the HTX of a request
    /// after this point (`req.hdr` is refused in response rules and logs, as in `HAProxy`);
    /// the next request parses a new one.
    fn release_forwarded_head(&mut self) {
        if self.has_htx {
            self.clear_htx();
            self.release_idle_buffers();
        }
    }

    /// Discards the body of a request the proxy has already answered, as it arrives, up
    /// to its end; what follows it is the next request. Also the body of one whose head
    /// went to the server without it (`HttpTxn::req_body_dropped`), once the head has gone.
    pub(crate) fn drain_request(&mut self) {
        let dropped = |t: &HttpTxn| t.req_body_dropped && !matches!(t.req, txn::MsgState::Head { .. });
        if let Some(t) = self.core.strm.txn.as_mut().filter(|t| (t.local || dropped(t)) && !t.req.is_done()) {
            let data = self.core.req.readable();
            let n = t.req.window(data);
            t.request_consumed(data, n);
            self.req.consume(n);
        }
        // What an HTTP/2 client still sends for a tunnel the server refused (T548): read, or
        // its window would not open again.
        let n = self.core.req.len();
        if n > 0 && self.is_h2_child() {
            if let Some(t) = self.core.strm.txn.as_mut().filter(|t| t.tunnel_attempt && t.rsp != txn::MsgState::Waiting) {
                if t.drop_refused(n) {
                    self.req.consume(n);
                }
            }
        }
    }

    /// The server sent a complete response and its connection is dead (or its last write
    /// just failed) while the client's request still comes: the request's next byte cannot
    /// be forwarded. `HAProxy` ends the stream at that write -- the close is the end of the
    /// response, logged `SL`, never an abort -- and the rest of the request is read and
    /// dropped (measured on 3.5-dev8). The write path calls this when a send to the server
    /// fails, the read path when bytes were committed to a connection that is too dead to
    /// be written again (a reset one is never offered a write); `http_server_side` takes
    /// the `SL` it leaves and logs the stream. A client that stops sending has no such
    /// byte to end the stream, and it then lives out `timeout client`, `cL`.
    fn server_close_ends_stream(&self) -> bool {
        self.facts.mode == Mode::Http
            && self.srv_xprt.h2().is_none()
            && self.strm.log.term.is_none()
            && self.strm
                .txn
                .as_ref()
                // A retry on the answer (`L7Retry::Armed`, `Saved`) may still replay the
                // request on another server: the close is not the stream's end then.
                // `Disabled` is the disabled candidate: it cannot replay either, so the
                // close ends the stream, as it does for `Off` and `Dead`.
                .is_some_and(|t| {
                    matches!(t.l7, txn::L7Retry::Off | txn::L7Retry::Disabled | txn::L7Retry::Dead)
                        && !t.local
                        && !t.aborted
                        && t.rsp.is_done()
                        && !t.req.is_done()
                })
    }

    /// The next byte of an HTTP/2 or HTTP/3 stream's upload cannot reach its server, which
    /// answered in full and is gone: the write that carried it failed (`SL` is set), or
    /// cannot be made. `HAProxy` ends the stream there, `SL`, and resets it with `NO_ERROR`
    /// (T682).
    pub(crate) fn upload_has_no_server(&self) -> bool {
        self.is_h2_child()
            && (self.strm.log.term == Some(*b"SL") && self.strm.txn.as_ref().is_some_and(|t| t.rsp.is_done() && !t.req.is_done())
                || !self.srv_state.can_write() && self.req_window() > 0 && self.server_close_ends_stream())
    }

    /// The request cannot be parsed. It is answered with `status` -- by the engine, which
    /// has the error pages -- and the connection closes; nothing more is read from it.
    pub(crate) fn fail_request(&mut self, status: u16) {
        let is_h2_child = matches!(self.h2_role.as_deref(), Some(H2Role::Child(_)));
        // The last invalid request of the frontend, for `show errors` (C0233):
        // stash the buffer before it goes, for the engine's `advance_entry`
        // pass to store on the proxy. HTTP/1 only, never an HTTP/2 child.
        if !is_h2_child && self.facts.mode == Mode::Http && !self.is_h2() {
            self.record_error_capture();
        }
        self.core.fail_request(status, is_h2_child);
    }

    /// Stashes this request's buffer for `show errors` (C0233), with the
    /// refused byte and H1 state when one carries the refusal. Error path
    /// only: nothing is allocated or scanned on a good request.
    #[cold]
    #[inline(never)]
    fn record_error_capture(&mut self) {
        let buf = self.req.readable();
        let (buf_err, state_name, state_num) =
            match alcyon_proto::h1::first_invalid_byte(buf, self.facts.accept_unsafe_request) {
                Some(inv) => (inv.pos, inv.state_name, inv.state_num),
                None => (buf.len(), "MSG_LAST_LF", 25),
            };
        crate::errors::stash(crate::errors::RawCapture {
            buf: Box::from(buf),
            buf_size: self.facts.bufsize,
            buf_err,
            state_name,
            state_num,
            src: self.facts.fc_src,
        });
    }

    /// The request buffer, or this stream waits for one (S6): `Ok(false)` while it waits, the
    /// client not read; `Err` (out of memory) when the refusal is not the limit's, as in S5.
    #[inline]
    fn alloc_or_wait_req(&mut self) -> io::Result<bool> {
        if self.cli_xprt.alloc_rx() && self.req.alloc_for(crate::buf_wait::Class::MuxRx) {
            return Ok(true);
        }
        self.wait_for_buffer(crate::buf_wait::Class::MuxRx)
    }

    /// The response buffer for the server's bytes, or this stream waits for one (S6, as
    /// [`Self::alloc_or_wait_req`]; `DB_SE_RX`, served before new connections).
    #[inline]
    fn alloc_or_wait_rep(&mut self) -> io::Result<bool> {
        if self.rep.alloc_for(crate::buf_wait::Class::SeRx) {
            return Ok(true);
        }
        self.wait_for_buffer(crate::buf_wait::Class::SeRx)
    }

    /// T589: the part of a reply that did not fit `rep` (`PendingOut::Raw`), moved into it as
    /// room appears, for a stream of an HTTP/2 connection, whose `process_cli_io` returns at
    /// once; the engine calls it at step 3.5 on each pass, as it pumps a stats page. `writable`
    /// takes a buffer back if the empty one was released (a stream with none gets no room
    /// and tries again on the next pass, as a stats page does) and compacts a used-up tail.
    pub fn drain_pending_raw_h2(&mut self) {
        let Some(PendingOut::Raw(data, offset)) = self.core.pending_resp.as_deref_mut() else { return };
        let room = self.core.rep.writable();
        let n = room.len().min(data.len() - *offset);
        room[..n].copy_from_slice(&data[*offset..*offset + n]);
        self.core.rep.commit(n);
        *offset += n;
        if *offset >= data.len() {
            self.pending_resp = None;
        }
    }

    #[cold]
    #[inline(never)]
    fn wait_for_buffer(&mut self, class: crate::buf_wait::Class) -> io::Result<bool> {
        // An HTTP/2 connection or stream fails as in S5: its streams run inside the
        // connection's run, which the queue does not tell apart yet.
        if !crate::buf_wait::should_wait() || self.h2_ctx.is_some() || self.is_h2_child() {
            return Err(crate::buf::oom());
        }
        crate::buf_wait::want(class);
        Ok(false)
    }

    /// A buffer this stream needs cannot be had (S5, `docs/design/memory-2026-10-24.md` 3.10):
    /// the stream fails as one of `HAProxy`'s whose allocation failed under `-dMfail` (measured,
    /// `tasks/S5-progress.md`): answered `500` while nothing of a response has gone to the
    /// client, `%ts` `I` and the phase (`IR` before the request is in); otherwise closed. Only
    /// this stream: the process and the other streams go on.
    #[cold]
    #[inline(never)]
    pub(crate) fn fail_alloc(&mut self) {
        let (core, conn, h2_child) = self.split_core_conn_h2();
        core.fail_alloc(conn, h2_child);
    }

    /// The client's `close` and `keep-alive` taken out of the request's `Connection` headers,
    /// and a header left with nothing removed, as `HAProxy`'s parser does
    /// (`h1_parse_connection_header`, `src/h1.c`): the rules do not see them, and a `close`
    /// left in the head after the rules is one they wrote (T439). The client's tokens were
    /// read before. `conn` is the head's [`txn::ConnScan`] when it is known.
    fn strip_request_connection(&mut self, conn: Option<txn::ConnScan>) {
        // The head has its end here (it was found to get this far, and the rules keep it), so
        // there is always one; the empty default would count no `Connection` header anyway.
        let (h, e) = self.req.eoh().unwrap_or_default();
        let conn = conn.unwrap_or_else(|| txn::scan_connection(&self.req.readable()[..h + e]));
        if conn.count == 0 {
            return;
        }
        let ka = |w: &str| w.eq_ignore_ascii_case("close") || w.eq_ignore_ascii_case("keep-alive");
        // The usual one: all of it goes (with no allocation), cut out of the head where it is.
        // A lone `keep-alive` or `close` (the parse saw it: plain, no list) is gone whole.
        if conn.count == 1
            && conn.plain
            && (!conn.commas || self.htx_slice().and_then(|htx| htx.get_header("connection")).is_some_and(|v| alcyon_sample::h1_drop_items(v, ka).is_empty()))
        {
            self.with_htx_mut(|htx| {
                let _ = htx.remove_header("connection");
            });
            self.req.cut(conn.first.0, conn.first.1);
            return;
        }
        // Each value rewritten where it is, as `h1_parse_connection_header` rewrites it.
        let edits: Vec<(usize, String)> = self.htx_slice().map_or_else(Vec::new, |htx| {
            htx.header_blocks_where(|n| n.eq_ignore_ascii_case(b"connection"))
                .filter_map(|(i, _, v)| {
                    let left = alcyon_sample::h1_drop_items(v, ka);
                    // Not a value the fetches would read differently once rewritten (they
                    // rewrite what they read again: `,  , close` is `,  `, and `,  ` is gone).
                    (left != v && alcyon_sample::h1_drop_items(&left, ka) == left).then_some((i, left))
                })
                .collect()
        });
        if edits.is_empty() {
            return;
        }
        self.with_htx_mut(|htx| {
            for (i, left) in &edits {
                if left.is_empty() {
                    htx.remove_block(*i);
                } else {
                    let _ = htx.replace_block_value(*i, left.as_bytes());
                }
            }
        });
        if let Some(wire) = self.htx_slice().map(|htx| htx.write_h1_wire_vec()) {
            self.req.replace_prefix(h + e, &wire);
        }
    }

    /// Runs the configured parser over a complete request head.
    ///
    /// # Errors
    /// A framing violation: a malformed `Content-Length` / `Transfer-Encoding`, a bare CR as a line terminator, an invalid header name, or a
    /// malformed chunk size. Each of these is a way for two intermediaries to read the
    /// same bytes as different requests.
    fn validate_request_head(&mut self, head_len: usize) -> io::Result<(bool, txn::LenHdrs, Option<u64>)> {
        // The built-in parser is a value on this frame: a `Box<dyn HttpStream>` per request
        // head was an allocation per request (Z2, 56 bytes). Nothing sets `parser_kind` to
        // another parser (the other kinds are not built into this crate: `build` refuses them,
        // and the FFI one needs a feature `alcyon-rt` does not have), so a boxed one would be a
        // branch no run can take; a kind added later must come with its way in.
        debug_assert_eq!(self.facts.parser_kind, alcyon_proto::parser::ParserKind::H1, "only the built-in parser is wired");
        // The two global H1 flags are fixed at load; read them once so the closure below
        // captures `Copy` values instead of `self` (which would conflict with the `&mut self`
        // work the head-copy loop does between the two `new_parser` calls).
        let h1_accept_payload = crate::engine::h1_accept_payload_with_any_method();
        let h1_do_not_close = crate::engine::h1_do_not_close_on_insecure_t_e();
        let acc_hreq_vio = crate::engine::acc_hreq_vio();
        let new_parser = |unsafe_ok: bool, hardening: Option<u32>| {
            let mut p = alcyon_proto::H1Parser::new(false);
            alcyon_proto::parser::HttpStream::set_accept_unsafe_request(&mut p, unsafe_ok);
            p.acc_hreq_vio = acc_hreq_vio;
            p.wire = true;
            p.h1_accept_payload_with_any_method = h1_accept_payload;
            p.h1_do_not_close_on_insecure_t_e = h1_do_not_close;
            p.set_hardening(hardening);
            p
        };
        // With nothing to enforce `hdng` stays `None`, and the parser looks at no field twice.
        let hardening = Some(self.request_hardening()).filter(|&m| m != 0);
        let mut h1_parser = new_parser(self.facts.accept_unsafe_request, hardening);
        // X2: the head is copied once, whole, to the front of the HTX buffer and indexed there
        // in place (`index_head_in_place`): its blocks are descriptors over those bytes, names
        // as they came in; only what the parser changes, and what the rules add, goes after it.
        // The buffer holds the head and a descriptor per counted line (`tune.http.maxhdr` less one,
        // the start line, the end of the head, a `Sec-WebSocket-Key` the proxy may write); a
        // head of more lines (uncounted `Connection` lines) is sized by its lines and indexed
        // again.
        use alcyon_proto::htx::{HtxRegion, HtxSlice, HTX_DESC_SIZE};
        let region = HtxRegion { head_start: 0, head_end: head_len, reserve_start: head_len };
        let mut lines = usize::from(h1_parser.max_headers) + 3;
        let mut sized = false;
        let (tail, blocks) = loop {
            self.clear_htx();
            self.htx_reserve(head_len + 64 + HTX_DESC_SIZE * lines);
            if !self.htx_buf.is_allocated() {
                return Err(crate::buf::oom());
            }
            let raw = self.core.htx_buf.htx_slice_mut();
            raw[..head_len].copy_from_slice(&self.core.req.readable()[..head_len]);
            let mut slice = HtxSlice::over_received(raw, region).map_err(|_| crate::buf::oom())?;
            let r = h1_parser.index_head_in_place(&mut slice);
            let (tail, blocks) = (slice.tail_addr(), slice.num_blocks());
            // What a refused head wrote is zeroed on release like any other.
            self.htx_buf.note_htx(tail, blocks * HTX_DESC_SIZE);
            match r {
                // `head_len` is where `find_eoh` found the end: the head is whole.
                Ok(n) => {
                    debug_assert_eq!(n, head_len, "a whole head is read whole");
                    break (tail, blocks);
                }
                // Once: an `OutOfMemory` with the head's own lines counted is the parser's (a
                // name longer than a block holds), refused as the copying parse refuses it.
                Err(e) if e.kind() == io::ErrorKind::OutOfMemory && !sized => {
                    sized = true;
                    lines = self.req.readable()[..head_len].iter().filter(|&&b| b == b'\n').count() + 3;
                    h1_parser = new_parser(self.facts.accept_unsafe_request, hardening);
                }
                Err(e) => return Err(e),
            }
        };
        self.htx_head = u32::try_from(head_len).unwrap_or(u32::MAX);
        let raw = self.core.htx_buf.htx_slice_mut();
        let mut slice = HtxSlice::over_received_with(raw, region, tail, blocks);
        // A request line the parser let through under `accept_unsafe_request` (`#` or a high
        // byte in the target) is a glitch (HAProxy `h1_report_glitch`, "ignored parsing
        // error"): counted on the connection, so it carries over requests (T281 G2). Read before
        // the mutable borrow below, on the connection so it survives across requests.
        if h1_parser.glitch {
            self.h1_glitches = self.h1_glitches.saturating_add(1);
        }
        let stream: &mut dyn alcyon_proto::parser::HttpStream = &mut h1_parser;
        let mut close = stream.connection_close();
        let head_rewritten = stream.head_rewritten();
        // `Content-Length` beside `Transfer-Encoding`: forwarded as HAProxy does
        // (`src/h1.c`, `h1_parse_msg_hdrs`, "T-E + C-L: force close and remove C-L"). The
        // chunked encoding frames the body, the `Content-Length` is removed so no next hop
        // can frame it by the length instead -- the smuggling this would otherwise be --
        // and the connection closes after the response (RFC 9112 section 6.3, rule 3).
        // tasks/T89; the user chose to follow HAProxy over refusing.
        let conflict = stream.framing_conflict();
        if conflict {
            // The `Content-Length` is always dropped. The close after the response is also
            // always forced, except with the global `h1-do-not-close-on-insecure-transfer-encoding`
            // (`h1_parse_msg_hdrs`: the length is dropped either way, the close is skipped when
            // the flag is set).
            slice.remove_header("content-length");
            if !h1_do_not_close {
                close = true;
            }
        }
        // What `%U` counts of a head the parser changed (an `Upgrade` cleaned, an authority
        // and `Host` normalised, a repeated `Host` dropped): the message as HAProxy's parser
        // leaves it, which is the HTX here, before the key below (T522).
        // Read from the one write of the head that follows (X7), less the key put in below.
        let sized_from_write = head_rewritten || conflict;
        // The websocket handshake, for the response (T281): a key written when the request
        // has none and the frontend accepts that (`h1_process_mux`).
        // Without an `Upgrade` line the request asks for nothing (T436: not looked for).
        let (ws, written) = if h1_parser.saw_upgrade() {
            let (ws, written) = crate::websocket::ReqWs::of(
                slice.as_ref().header_blocks_where(crate::websocket::ReqWs::reads).map(|(_, n, v)| (n, v)),
                self.facts.accept_unsafe_request,
            );
            // The parser took the `Upgrade` out if `Connection` does not say `upgrade`.
            (crate::websocket::ReqWs { websocket: h1_parser.saw_websocket(), ..ws }, written)
        } else {
            (crate::websocket::ReqWs::default(), None)
        };
        let key_written = written.as_ref().is_some_and(|k| slice.add_header("sec-websocket-key", k).is_ok());
        let key_size = written.as_ref().filter(|_| key_written).map_or(0, |k| "sec-websocket-key".len() + k.len()) as u64;
        // Field-disjoint from the `htx_buf` borrow above: write `rare` directly.
        store_req_ws(&mut self.core.rare, (ws != crate::websocket::ReqWs::default()).then_some(ws));
        self.core.htx_tail = slice.tail_addr();
        self.core.htx_blocks = slice.num_blocks();
        self.core.htx_buf.note_htx(self.core.htx_tail, self.core.htx_blocks * alcyon_proto::htx::HTX_DESC_SIZE);
        self.has_htx = true;
        // Modified, so the head forwarded is regenerated from the HTX, without it. So
        // too when the parser normalised the authority and `Host` (tasks/T93).
        self.htx_modified = conflict || key_written || head_rewritten;
        // What frames the request as parsed (`H1_MF_CLEN`, `H1_MF_CHNK`), for after its rules (T439).
        let len_hdrs = txn::LenHdrs { clen: h1_parser.content_length.is_some() && !h1_parser.is_chunked, chnk: h1_parser.is_chunked };
        Ok((close, len_hdrs, sized_from_write.then_some(key_size)))
    }

    #[must_use]
    pub fn is_done(&self) -> bool {
        (matches!(self.cli_state, ScState::Closed | ScState::Error) && matches!(self.srv_state, ScState::Closed | ScState::Error))
            // A stream of an HTTP/2 connection whose transaction ended: its entry goes, and
            // a server connection it kept goes to its owner (T280).
            || self.h2_child().is_some_and(|c| c.finished)
    }

    // ---- the two state machines --------------------------------------------------

    /// Why the client's TLS handshake failed, if it did: the session ends without a
    /// transaction and logs the connection error, not a request (`session_kill_embryonic`,
    /// T262). Read from the transport, which keeps it for the session's life, so the
    /// per-connection session does not carry a copy (struct_sizes).
    #[must_use]
    pub fn hs_fail(&self) -> Option<&crate::xprt::HsFail> {
        self.cli_xprt.failure()
    }

    /// Advances the client side. Returns `true` if anything changed.
    fn process_cli(&mut self) -> bool {
        // Every error here is the client connection's: a TLS handshake that failed or
        // that the client left (T259), a TLS record that does not decrypt after it, a
        // socket error the transport does not map. It ends the client side now, as a
        // reset does, and as HAProxy does (EOF at once; `CR`, `CD` or `PR` by what was
        // under way, measured). Propagated, it ended nothing: the engine dropped it and
        // the session waited out a timeout (T261).
        let changed_io = self.process_cli_io().unwrap_or_else(|e| {
            if crate::buf::is_oom(&e) {
                self.fail_alloc();
            } else {
                self.client_conn_failed();
            }
            true
        });
        let changed_trans = self.process_cli_transitions();
        changed_io || changed_trans
    }

    /// The client negotiated HTTP/2 (ALPN `h2`) and its preface is not all in yet: the
    /// connection is `HAProxy`'s h2 mux's, waiting for the preface, not an HTTP/1 one.
    #[must_use]
    pub fn h2_preface_pending(&self) -> bool {
        self.h2_ctx.is_none() && (self.facts.client_proto == ClientProto::H2 || self.cli_xprt.alpn() == Some(b"h2".as_slice()))
    }

    /// Starts the HTTP/2 mux when the request bytes in hand are its preface, or fails the
    /// connection when they had to be and are not. A PROXY or NetScaler header still to come
    /// is not the preface: the bytes are looked at once the header is taken off them, and
    /// that may be the only time, everything having come in one read.
    #[inline]
    fn detect_h2_preface(&mut self) -> bool {
        (self.req.readable().first() == Some(&H2_CONN_PREFACE[0]) || self.h2_preface_pending()) && self.start_h2_on_preface()
    }

    /// [`Self::detect_h2_preface`] of a request whose first byte is the preface's, or on a
    /// connection that owes one.
    #[inline(never)]
    fn start_h2_on_preface(&mut self) -> bool {
        if self.req.readable().starts_with(H2_CONN_PREFACE) && !self.handshake_pending() {
            // `option disable-h2-upgrade` on an HTTP/1 listener (not a `proto h2` bind,
            // not an ALPN `h2` connection) forbids the implicit h2c upgrade: the
            // preface is not an HTTP/1 request, so it is refused with the 405 page and
            // the connection closes (3.5-dev11 sends the page and closes).
            if self.flags.has(sess_flags::H2_UPGRADE_DISABLED)
                && !(self.facts.client_proto == ClientProto::H2 || self.cli_xprt.alpn() == Some(b"h2".as_slice()))
            {
                // Refused as a bad request is, so that it is logged as HAProxy logs it
                // (`405`, `PR--`, `<BADREQ>`): the engine answers with the 405 page.
                self.strm.log.first_byte_now();
                self.fail_request(405);
            } else if alcyon_alloc::reserve::is_low() {
                // Memory is short (VV-37): the connection closes before it costs any.
                self.req.clear();
                self.ending = Some(Ending::Error);
                self.cli_state = ScState::Closed;
            } else {
                let mut h2 = H2MuxContext::new(alcyon_proto::conn::ConnId(0), true);
                // The global H2 tunables are fixed at load and shared through the engine's
                // `Arc`; the engine set `self.h2_flood_config` when it admitted this
                // connection. A session built without the engine (unit tests) falls back to
                // the defaults, as the by-value field used to. `H2FloodConfig` is `Copy`, so
                // this reads the value with no allocation.
                let flood = match self.h2_flood_config.as_ref() {
                    Some(a) => a.as_ref().clone(),
                    None => alcyon_proto::H2FloodConfig::default(),
                };
                h2.flood_config = flood;
                // The global H2 tunables, fixed at load, reach the frontend's SETTINGS
                // frame and the HPACK decoder here (the peer SETTINGS at parse time still
                // apply to the encoder).
                h2.local_initial_window = flood.initial_window_size as i32;
                h2.local_max_frame_size = flood.max_frame_size;
                h2.header_table_size = flood.header_table_size;
                h2.decoder.set_advertised_table_size(flood.header_table_size as usize);
                h2.relaxed_path = self.facts.accept_unsafe_request;
                h2.hardening = self.request_hardening();
                // The global `h2-workaround-bogus-websocket-clients` is fixed at load
                // (`crate::engine::h2_workaround_bogus_websocket_clients`); when set, the
                // mux does not announce `SETTINGS_ENABLE_CONNECT_PROTOCOL` and refuses an
                // extended `CONNECT`.
                h2.enable_connect_protocol = !crate::engine::h2_workaround_bogus_websocket_clients();
                // The request heads go into the buffers their streams adopt (CP2a).
                h2.take_rx_head = Buf::take_rx_head;
                // An extended CONNECT to a websocket gets the key an HTTP/2 client does not send.
                h2.ws_key = crate::websocket::fresh_key;
                if let Some(m) = flood.max_concurrent_streams {
                    h2.max_concurrent_streams = m;
                }
                let to_parse = self.req.readable().to_vec();
                let _ = MuxH2.parse(&mut h2, &to_parse).map_err(|_| h2.ensure_goaway());
                self.req.clear();
                self.h2_ctx = Some(Box::new(h2));
                self.flags.clear(sess_flags::H2_IDLE_GOAWAY);
            }
        } else if self.h2_preface_pending() && !self.req.is_empty() && !H2_CONN_PREFACE.starts_with(self.req.readable()) && !self.handshake_pending() {
            // ALPN `h2` and not the preface: `HAProxy`'s h2 mux fails the connection
            // ("invalid preface received"), logs it and closes, sending nothing (the
            // GOAWAY may be omitted); it is no HTTP/1 request. The mux holds the error,
            // as one it raised itself, for the log (T272).
            self.req.clear();
            let mut h2 = H2MuxContext::new(alcyon_proto::conn::ConnId(0), true);
            h2.goaway_sent = Some((0, alcyon_proto::h2::H2Error::ProtocolError));
            self.h2_ctx = Some(Box::new(h2));
            self.cli_state = ScState::Closed;
            self.ending.get_or_insert(Ending::ClientAbort);
        } else {
            return false;
        }
        true
    }

    /// In `mode tcp`, a client that sent nothing left (`reset`: by a reset) while a server is
    /// being connected to, or between two attempts: the stream is over (measured on HAProxy
    /// 3.6-dev1, T704). One that had left by the time it was accepted gets its first attempt:
    /// only a reset ends that one. A client that sent something is still connected for.
    #[cold]
    #[inline(never)]
    fn client_left_connecting(&mut self, reset: bool) {
        let queued = self.core.queue.is_some();
        let at_accept = !self.flags.has(sess_flags::CLI_READ_SEEN) && self.bytes_in == 0;
        let connecting = queued || self.core.srv_state == ScState::Connecting || self.core.retry_after.is_set();
        if self.facts.mode == Mode::Http
            || !(connecting || (reset && at_accept && self.core.srv_state == ScState::Init && !self.cli_tls_handshaking()))
            || !(self.core.req.is_empty() || queued && reset)
        {
            return;
        }
        if at_accept && !reset {
            return;
        }
        self.core.queue.leave();
        self.core.strm.log.term.get_or_insert(match (reset, at_accept) {
            (false, _) if queued => *b"CQ",
            (false, _) => *b"CC",
            (true, false) => *b"CD",
            (true, true) => *b"CR",
        });
        self.core.retry_after = Tick::ETERNITY;
        self.core.conn_exp = Tick::ETERNITY;
        self.core.srv_state = ScState::Closed;
        self.core.ending.get_or_insert(Ending::ClientAbort);
    }

    /// The client connection failed: it is closed, as one the client reset.
    fn client_conn_failed(&mut self) {
        self.flags.set(sess_flags::CLI_FAILED);
        if !matches!(self.cli_state, ScState::Closed | ScState::Error) {
            self.cli_state = ScState::Closed;
        }
        self.ending.get_or_insert(Ending::ClientAbort);
    }

    /// The server connection failed. A TLS handshake that failed, wherever it was driven
    /// from, is a connect failure: `Error`, which the engine retries (`handshake_failed`).
    /// Anything else is the server hanging up, as a reset is.
    fn server_conn_failed(&mut self) {
        if matches!(self.srv_state, ScState::Closed | ScState::Error) {
            return;
        }
        if self.srv_xprt.handshake_failed() {
            self.srv_state = ScState::Error;
        } else {
            self.srv_state = ScState::Closed;
            self.ending.get_or_insert(Ending::ServerAbort);
        }
    }

    /// Takes a parsed PROXY header as the connection's: the addresses it carries, its
    /// TLVs, and the state that lets the request through. `false` when `accept-proxy`
    /// was told to insist on v2 and this is not (the caller ends the connection).
    fn apply_proxy_header(&mut self, info: alcyon_proto::ProxyInfo, is_v2: bool) -> bool {
        if self.accept_proxy == AcceptProxy::V2Only && !is_v2 {
            return false;
        }
        if let Some(src) = info.src_sockaddr() {
            // The PROXY header sets the session's value (`conn_recv_proxy` writes
            // `sess->src`); the stream that has not materialized its own yet reads it
            // from there, and each new stream inherits it.
            self.sess_addr_mut().src = Some(src);
            self.local.client_addr = Some(src);
        }
        if let Some(dst) = info.dst_sockaddr() {
            self.sess_addr_mut().dst = Some(dst);
            self.local.server_addr = Some(dst);
        }
        self.proxy_info = Some(Box::new(info));
        self.accept_proxy = AcceptProxy::Done;
        self.cli_state = if self.facts.mode == Mode::Http { ScState::Ready } else { ScState::Established };
        true
    }

    /// `accept-proxy` is on and nothing of the header has been taken in yet.
    fn awaiting_proxy_header(&self) -> bool {
        self.accept_proxy.is_pending() && self.proxy_hdr_err.is_none() && self.req.is_empty()
    }

    /// The connection's pre-request handshake still to run: a PROXY header to be read,
    /// or a NetScaler Client IP header. `HAProxy` completes the session -- runs the
    /// `tcp-request session` rules and opens the server connection -- only after it.
    #[inline]
    pub fn handshake_pending(&self) -> bool {
        self.accept_proxy.is_pending() || self.cip_state().is_some_and(|c| !c.done)
    }

    /// The client's pre-request handshake still running: a PROXY or NetScaler header to be
    /// read, or the TLS accept. At creation the client deadline is armed with `timeout
    /// client-hs` (or `timeout client`) for it; it is re-armed with `timeout client` by the
    /// next `arm_client` once the client has sent data.
    #[inline]
    pub(crate) fn handshake_in_progress(&self) -> bool {
        self.handshake_pending() || !self.cli_xprt.is_ready()
    }

    /// The end of the connection's handshakes, stamped on the stream's log once, the first
    /// pass that finds them all over: `HAProxy`'s `conn_complete_session` sets
    /// `sess->t_handshake = now - accept_ts` the moment the last layer (the PROXY or CIP
    /// header, the TLS accept) completes -- and runs it on a layer's failure too (the TLS
    /// callback, `ssl_sock.c`; a refused PROXY or CIP header), so a failed or refused
    /// handshake ends the timer as well and the error log reports the time the attempt
    /// took. A client timeout that ends the session before any layer completed or failed
    /// leaves it at -1, as the oracle does. `%Th` and `fc.timer.handshake` read it,
    /// `%Ti` runs after it; `0` when there is no layer to wait for, as a plain connection's
    /// stamp lands on its accept.
    #[inline]
    pub fn handshake_done(&mut self) {
        if self.strm.log.t_handshake >= 0 {
            return;
        }
        let proxy = self.accept_proxy.is_pending() && self.proxy_hdr_err.is_none();
        let cip = self.cip_state().is_some_and(|c| !c.done && c.err.is_none());
        // A refusal kills the connection, so the transport's own state is moot from then.
        let refused = self.proxy_hdr_err.is_some() || self.cip_state().is_some_and(|c| c.err.is_some());
        let over = !proxy && !cip && (self.cli_xprt.is_ready() || self.cli_xprt.handshake_failed() || refused);
        if !over {
            return;
        }
        let ms = crate::txnlog::loop_now().saturating_duration_since(self.strm.log.start).as_millis();
        self.strm.log.t_handshake = i32::try_from(ms).unwrap_or(i32::MAX);
    }

    /// Ends the connection for a PROXY header that was not accepted, and remembers why.
    fn refuse_proxy_header(&mut self, why: ProxyHdrError) {
        self.proxy_hdr_err = Some(why);
        self.cli_state = ScState::Error;
        self.ending = Some(Ending::Error);
    }

    /// The bind set `accept-netscaler-cip`, or a `tcp-request connection
    /// expect-netscaler-cip` matched this connection: the connection must open with a
    /// NetScaler Client IP header, whose magic is the bind's (0 when it declares none,
    /// as `HAProxy` reads `bind_conf->ns_cip_magic`).
    pub fn enable_accept_netscaler_cip(&mut self, magic: u32) {
        self.sess_addr_mut().cip = Some(CipState { magic, ..Default::default() });
        self.cli_state = ScState::Ready;
        // The header's first read waits for the poller (T157), as the PROXY header's does.
        self.cli_cant_recv = true;
    }

    /// The expected NetScaler Client IP header, `None` on a connection that carries no
    /// one.
    #[inline]
    pub fn cip_state(&self) -> Option<&CipState> {
        self.sess_addr.as_deref().and_then(|a| a.cip.as_ref())
    }

    /// A NetScaler Client IP header is expected and nothing of it has been taken in yet.
    fn awaiting_cip_header(&self) -> bool {
        self.cip_state().is_some_and(|c| !c.done && c.err.is_none()) && self.req.is_empty()
    }

    /// Takes a parsed NetScaler Client IP header as the connection's: it sets the
    /// session's addresses, as a PROXY header does (`conn_recv_netscaler_cip` writes
    /// `sess->src` and `sess->dst`, not the stream's real ones).
    fn apply_cip_header(&mut self, src: SocketAddr, dst: SocketAddr) {
        let a = self.sess_addr_mut();
        a.src = Some(src);
        a.dst = Some(dst);
        if let Some(c) = a.cip.as_mut() {
            c.done = true;
        }
        self.local.client_addr = Some(src);
        self.local.server_addr = Some(dst);
        self.cli_state = if self.facts.mode == Mode::Http { ScState::Ready } else { ScState::Established };
    }

    /// Ends the connection for a NetScaler Client IP header that was not accepted, and
    /// remembers why.
    fn refuse_cip_header(&mut self, why: CipError) {
        if let Some(c) = self.sess_addr.as_mut().and_then(|a| a.cip.as_mut()) {
            c.err = Some(why);
        }
        self.cli_state = ScState::Error;
        self.ending = Some(Ending::Error);
    }

    /// Applies a parsed CIP header once `consumed` bytes were taken from the socket,
    /// otherwise refuses with `CipError::Abort` (or the parser's error).
    fn finish_cip_peek(&mut self, parsed: Result<(SocketAddr, SocketAddr, usize), CipError>, taken: Io) -> bool {
        match parsed {
            Ok((src, dst, consumed)) if matches!(taken, Io::Done(k) if k == consumed) => {
                self.apply_cip_header(src, dst);
                true
            }
            Ok(_) => {
                self.refuse_cip_header(CipError::Abort);
                false
            }
            Err(e) => {
                self.refuse_cip_header(e);
                false
            }
        }
    }

    /// `accept-netscaler-cip` on a TLS bind: the header comes in plaintext, ahead of the
    /// ClientHello, as a PROXY header does, and before one, if both are expected
    /// (`HAProxy` checks `CO_FL_ACCEPT_CIP` ahead of `CO_FL_ACCEPT_PROXY`).
    /// `Ok(true)` once the header is in, `Ok(false)` while it is still arriving.
    fn read_cip_header_before_tls(&mut self) -> io::Result<bool> {
        // Not before the poller reports the socket readable (`enable_accept_netscaler_cip`).
        if self.cli_cant_recv {
            return Ok(false);
        }
        let Some(fd) = self.cli.fd() else { return Ok(false) };
        let Some(magic) = self.cip_state().map(|c| c.magic) else { return Ok(false) };
        let mut peek = [0u8; 16384];
        let n = match raw::peek(fd, &mut peek)? {
            Io::Done(n) => n,
            Io::WouldBlock => return Ok(false),
            // No bytes left: `HAProxy`'s zero-byte read is `CIP_EMPTY`. A readiness event
            // that finds the queue already spent (a reset, or bytes a refusal below does
            // not take) precedes a close the header cannot interrupt, and `HAProxy`'s
            // error path aborts on it; this read is the first on the socket, so a
            // readability with no data cannot follow a partial header it kept waiting for.
            r @ (Io::Eof | Io::Closed) => {
                self.refuse_cip_header(if matches!(r, Io::Eof) { CipError::Empty } else { CipError::Abort });
                return Ok(false);
            }
        };
        let parsed = parse_netscaler_cip(magic, &peek[..n]);
        let taken = match parsed {
            Ok((_, _, consumed)) => {
                // The header is in `peek` already; this read only takes it off the socket
                // ahead of the handshake. The peek showed it whole, so one read gets all.
                raw::recv(fd, &mut peek[..consumed])?
            }
            Err(_) => Io::Done(0),
        };
        Ok(self.finish_cip_peek(parsed, taken))
    }

    /// `accept-proxy` on a TLS bind: the PROXY header comes in plaintext, ahead of the
    /// ClientHello (`HAProxy` reads it in `conn_recv_proxy` before `ssl_sock` sees a
    /// byte; a `send-proxy ... ssl` server writes it from `xprt_handshake` under TLS).
    /// So it is read off the socket raw -- peeked, parsed, then taken to exactly its
    /// length -- before the transport's handshake consumes anything. `Ok(true)` once the
    /// header is in, `Ok(false)` while it is still arriving.
    fn read_proxy_header_before_tls(&mut self) -> io::Result<bool> {
        // Not before the poller reports the socket readable (`enable_accept_proxy`).
        if self.cli_cant_recv {
            return Ok(false);
        }
        let Some(fd) = self.cli.fd() else { return Ok(false) };
        let mut peek = [0u8; 16384];
        let n = match raw::peek(fd, &mut peek)? {
            Io::Done(n) => n,
            Io::WouldBlock => return Ok(false),
            r @ (Io::Eof | Io::Closed) => {
                self.refuse_proxy_header(if matches!(r, Io::Eof) { ProxyHdrError::Empty } else { ProxyHdrError::Abort });
                return Ok(false);
            }
        };
        match alcyon_proto::parse_proxy_header(&peek[..n]) {
            Ok(Some((hdr, consumed))) => {
                let (info, is_v2) = (hdr.to_owned(), hdr.version == alcyon_proto::ProxyVersion::V2);
                // The header is in `peek` already; this read only takes it off the socket.
                let mut sink = vec![0u8; consumed];
                // What the peek showed is on the socket, so one read takes all of it.
                let taken = if let Io::Done(k) = raw::recv(fd, &mut sink)? { k } else { 0 };
                if taken == consumed && self.apply_proxy_header(info, is_v2) {
                    return Ok(true);
                }
                self.refuse_proxy_header(if taken == consumed { ProxyHdrError::NotHdr } else { ProxyHdrError::Abort });
                Ok(false)
            }
            // Not all of it yet; a header this buffer cannot hold is not one.
            // `HAProxy` peeks once: what it did not get in that read it does not wait for.
            Ok(None) => {
                self.refuse_proxy_header(ProxyHdrError::Truncated);
                Ok(false)
            }
            Err(e) => {
                self.refuse_proxy_header(ProxyHdrError::from_parse(&e));
                Ok(false)
            }
        }
    }

    /// Reads client HTTP/2 frames into `raw_buf` and feeds them to `MuxH2::parse`.
    /// Returns `(changed, bytes_written_to_raw_buf)`.
    #[inline]
    fn recv_h2_cli(&mut self, raw_buf: &mut [u8]) -> io::Result<(bool, usize)> {
        let r = self.cli.recv(&mut self.cli_xprt, raw_buf)?;
        self.cli_cant_recv = self.polls_cli() && self.cli_xprt.drained(r, raw_buf.len());
        match r {
            Io::Eof => {
                self.cli.shutdown_read();
                // `can_read` let us in: `Ready`, `Established` or `ShutW`.
                self.cli_state = if self.cli_state == ScState::ShutW { ScState::Closed } else { ScState::ShutR };
                self.client_left_connecting(false);
                Ok((true, 0))
            }
            Io::Closed => {
                self.cli_state = ScState::Closed;
                self.client_left_connecting(true);
                self.ending.get_or_insert(Ending::ClientAbort);
                Ok((true, 0))
            }
            Io::Done(n) if n > 0 => {
                let Some(h2) = self.h2_ctx.as_mut() else { return Err(io::ErrorKind::NotConnected.into()) };
                // A connection error leaves its GOAWAY queued; it is flushed and the
                // connection closed below, as HAProxy does, not dropped unsent.
                let _ = MuxH2.parse(h2, &raw_buf[..n]).map_err(|_| h2.ensure_goaway());
                self.bytes_in += n as u64;
                Ok((true, n))
            }
            Io::Done(_) | Io::WouldBlock => Ok((false, 0)),
        }
    }

    #[allow(clippy::too_many_lines)]
    #[inline(always)]
    fn process_cli_io(&mut self) -> io::Result<bool> {
        // A stream of an HTTP/2 connection has no socket: its owner moves its bytes (T280).
        if self.is_h2_child() {
            return Ok(false);
        }
        let mut changed = false;

        // A NetScaler Client IP header to a TLS bind precedes the handshake, as a PROXY
        // header does, and before one, if both are expected.
        if self.cli_xprt.is_tls() && self.cip_state().is_some_and(|c| !c.done && c.err.is_none()) {
            if !self.read_cip_header_before_tls()? {
                return Ok(matches!(self.cli_state, ScState::Error | ScState::Closed));
            }
            changed = true;
        }

        // A PROXY header to a TLS bind precedes the handshake: read it before the
        // transport reads anything.
        if self.accept_proxy.is_pending() && self.cli_xprt.is_tls() {
            if !self.read_proxy_header_before_tls()? {
                return Ok(matches!(self.cli_state, ScState::Error | ScState::Closed));
            }
            changed = true;
        }

        // Read from the client.
        // For H2 connections (negotiated via ALPN or active H2 context), decrypted bytes
        // are fed directly into the H2 mux so they do not contaminate `self.req` (which
        // holds the HTTP/1 wire request forwarded to the backend server).
        // The H2 context is created when the client's preface is seen (below), as `HAProxy`
        // starts its mux with it: after ALPN `h2`, a client that has sent nothing is sent
        // nothing either (measured). The creation on ALPN alone that stood here no test could
        // reach, and it changed nothing a client could see (T217).
        let is_h2 = self.h2_ctx.is_some();
        if is_h2 {
            // A head that waited for memory is written again first (T615), in a run after the
            // one it was refused in: the connection is woken for a buffer given back.
            let hardening = self.request_hardening();
            if let Some(h2) = self.h2_ctx.as_mut() {
                h2.hardening = hardening;
            }
            if let Some(h2) = self.h2_ctx.as_mut().filter(|h| h.head_waiting()) {
                h2.retry_head();
                changed |= !h2.head_waiting();
            }
            // The demux yielded on the RST budget (`tune.h2.fe.max-rst-at-once`) or on
            // the frames budget (`tune.h2.fe.max-frames-at-once`): frames remain in
            // `rx_buf` and nothing will wake the connection, so the demux is run again
            // from here, in a run after the one it was refused in.
            if let Some(h2) = self.h2_ctx.as_mut().filter(|h| h.rst_yielded() || h.frames_yielded()) {
                h2.resume();
                changed = true;
            }
            // Not while the demux is held (`H2MuxContext::wants_input`): what the client
            // sends then waits in the socket, as with `HAProxy` (T235).
            if self.cli_state.can_read() && !self.cli_cant_recv && self.h2_ctx.as_ref().is_some_and(|h| h.wants_input()) {
                if let Some(mut scratch) = H2_RX_SCRATCH.take() {
                    // Wipe the whole buffer on an early `?` error under `zero-buffers`; on the
                    // normal path below, `used` is narrowed to the exact bytes read.
                    scratch.used = scratch.buf.len();
                    let (c, used) = self.recv_h2_cli(&mut scratch.buf)?;
                    scratch.used = used;
                    changed |= c;
                } else {
                    let mut fallback = [0u8; 1024];
                    let (c, _) = self.recv_h2_cli(&mut fallback)?;
                    changed |= c;
                }
            }
        } else {
            // Read from the client into the request buffer while reading is permitted
            // and buffer space exists. Backpressure stops reads when full.
            if self.cli_state.can_read() && !self.req.is_full() && !self.cli_cant_recv && self.alloc_or_wait_req()? {
                // The transport handshake (the TLS accept) can complete while no plaintext
                // byte is returned; that is a state change, so the pass re-arms the client
                // deadline with `timeout client` (R6).
                let hs_done = !self.cli_tls_handshaking();
                let dst = self.core.req.writable();
                let asked = dst.len();
                let r = self.cli.recv(&mut self.cli_xprt, dst)?;
                self.cli_cant_recv = self.polls_cli() && self.cli_xprt.drained(r, asked);
                if !hs_done && !self.cli_tls_handshaking() {
                    changed = true;
                }
                match r {
                    // The client left before a byte of the expected header.
                    Io::Eof if self.awaiting_cip_header() => self.refuse_cip_header(CipError::Empty),
                    Io::Closed if self.awaiting_cip_header() => self.refuse_cip_header(CipError::Abort),
                    Io::Eof if self.awaiting_proxy_header() => self.refuse_proxy_header(ProxyHdrError::Empty),
                    Io::Closed if self.awaiting_proxy_header() => self.refuse_proxy_header(ProxyHdrError::Abort),
                    Io::Eof => {
                        self.cli.shutdown_read();
                        self.cli_state = match self.cli_state {
                            ScState::Ready | ScState::Established => ScState::ShutR,
                            ScState::ShutW => ScState::Closed,
                            other => other,
                        };
                        self.client_left_connecting(false);
                        changed = true;
                    }
                    Io::Closed => {
                        self.cli_state = ScState::Closed;
                        self.client_left_connecting(true);
                        self.ending.get_or_insert(Ending::ClientAbort);
                        changed = true;
                    }
                    Io::Done(n) if n > 0 && self.flags.has(sess_flags::CLI_LINGER) => {
                        self.bytes_in += n as u64;
                        changed = true;
                    }
                    Io::Done(n) if n > 0 => {
                        self.req.commit(n);
                        self.rewrite_req_chunk_framing();
                        self.bytes_in += n as u64;
                        // The first byte the mux times (`t_idle`, `%Ti`) is the first byte
                        // of the request itself: the PROXY and CIP headers, when they
                        // belong to the handshake, are consumed below before it (the
                        // `HAProxy` h1 mux never sees them, `mux_h1.c`).
                        // The server is gone behind a complete response: the request's
                        // next byte cannot be forwarded.
                        if !self.srv_state.can_write()
                            && self.req_window() > 0
                            && self.server_close_ends_stream()
                        {
                            // The write that would carry it cannot be made (the connection
                            // is reset, and a dead one is never written again): the stream
                            // ends at it, `SL`; `http_server_side` takes the mark, logs
                            // the stream, and sets the drop the reads then act on.
                            self.strm.log.term = Some(*b"SL");
                        } else if matches!(self.srv_state, ScState::Closed | ScState::Error) {
                            // Already logged: the rest is read and dropped as it arrives,
                            // so the client's body ends and the stream can.
                            self.drain_request();
                        }
                        changed = true;
                    }
                    // Nothing came: the buffer taken for the read goes back
                    // (`h1_release_buf`), so a connection that has sent nothing yet holds none.
                    Io::Done(_) | Io::WouldBlock => {
                        if self.facts.mode != Mode::Http {
                            self.flags.set(sess_flags::CLI_READ_SEEN);
                        }
                        self.req.release();
                    }
                }
            }

            changed |= self.detect_h2_preface();
        }

        if self.facts.mode == Mode::Http {
            self.drain_request();
        }

        // A NetScaler Client IP header the bind requires, or the rule expects, precedes
        // the request, and a PROXY header, if one is expected too: `HAProxy` reads it in
        // `conn_recv_netscaler_cip` ahead of `conn_recv_proxy`.
        if let Some(magic) = self.cip_state().filter(|c| !c.done && c.err.is_none()).map(|c| c.magic) {
            if !self.req.is_empty() {
                match parse_netscaler_cip(magic, self.req.readable()) {
                    Ok((src, dst, consumed)) => {
                        self.apply_cip_header(src, dst);
                        self.req.consume(consumed);
                        self.detect_h2_preface();
                        changed = true;
                    }
                    Err(e) => {
                        self.refuse_cip_header(e);
                        return Ok(true);
                    }
                }
            }
            // The request is held until the header is in (or refused), as the PROXY
            // header holds it.
            if !self.cip_state().is_some_and(|c| c.done) {
                return Ok(changed);
            }
        }

        // Parse PROXY protocol header if accept-proxy is configured
        if self.accept_proxy.is_pending() {
            if !self.req.is_empty() {
                match alcyon_proto::parse_proxy_header(self.req.readable()) {
                    Ok(Some((hdr, consumed))) => {
                        let (info, is_v2) = (hdr.to_owned(), hdr.version == alcyon_proto::ProxyVersion::V2);
                        if !self.apply_proxy_header(info, is_v2) {
                            self.refuse_proxy_header(ProxyHdrError::NotHdr);
                            return Ok(true);
                        }
                        self.req.consume(consumed);
                        self.detect_h2_preface();
                        changed = true;
                    }
                    Ok(None) => {
                        // Not all of it in the first read: `HAProxy` does not wait for the rest.
                        self.refuse_proxy_header(ProxyHdrError::Truncated);
                        return Ok(true);
                    }
                    Err(e) => {
                        // Invalid signature, malformed header, or CRC mismatch: reject immediately
                        self.refuse_proxy_header(ProxyHdrError::from_parse(&e));
                        return Ok(true);
                    }
                }
            }
            if self.accept_proxy.is_pending() {
                return Ok(changed);
            }
        }

        // Request bytes in hand, handshake headers consumed: the first byte the mux
        // times (`t_idle`, `%Ti`) is in, as above.
        if !self.req.is_empty() {
            self.strm.log.first_byte_now();
        }

        // The streams are dispatched to their own entries, and their bytes moved, by the
        // engine (`h2_owner_pass`, T280): the owner only reads and writes the socket.
        if let Some(ref mut h2) = self.h2_ctx {
            // A request head with no memory to be had (T615, `H2_CF_DEM_SALLOC`): the demux
            // waits, the connection queued for a receive buffer (`h2_get_buf`'s `DB_MUX_RX`),
            // the client not read meanwhile. Its other streams' responses still go out.
            if h2.head_waiting() {
                crate::buf_wait::want(crate::buf_wait::Class::MuxRx);
            }
            // Flush pending frames to client socket
            let pending = h2.tx_buf.len() - h2.tx_consumed;
            if pending > 0 {
                match self.cli.send(&mut self.cli_xprt, &h2.tx_buf[h2.tx_consumed..])? {
                    Io::Done(n) if n > 0 => {
                        MuxH2.consume_output(h2, n);
                        // Room for replies again: a demux held on a full output goes on.
                        h2.resume();
                        self.bytes_out += n as u64;
                        changed = true;
                    }
                    Io::Closed => {
                        self.core.cli_state = ScState::Closed;
                        self.core.ending.get_or_insert(Ending::ClientAbort);
                        changed = true;
                    }
                    _ => {}
                }
            }
            if h2.conn_state == alcyon_proto::H2ConnState::GoAwaySent && h2.tx_consumed >= h2.tx_buf.len() {
                self.cli_state = ScState::Closed;
                self.ending.get_or_insert(Ending::Error);
                changed = true;
            }
        }

        // Parse HTTP request headers if in Ready state
        if !self.is_h2() && self.cli_state == ScState::Ready {
            // Empty lines before a request line are skipped (RFC 9112 section 2.2), as
            // HAProxy's parser does in `H1_MSG_RQBEFORE`.
            // A CR there must be followed by an LF (`H1_MSG_RQBEFORE_CR`): one that is not is
            // left for the request-line check to refuse (T291).
            let (data, mut blank) = (self.req.readable(), 0);
            while let Some(&b) = data.get(blank) {
                match (b, data.get(blank + 1)) {
                    (b'\n', _) => blank += 1,
                    (b'\r', Some(b'\n')) => blank += 2,
                    _ => break,
                }
            }
            self.req.consume(blank);
            let threshold = self.facts.bufsize.saturating_sub(self.facts.maxrewrite);
            let req_data = self.req.readable();
            if !req_data.is_empty() {
                let first_byte = req_data[0];
                let is_valid_method_char = first_byte.is_ascii_alphanumeric()
                    || matches!(first_byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'\r' | b'\n');
                if !is_valid_method_char {
                    self.fail_request(400);
                    return Ok(true);
                }
            }
            // A request line with a byte HAProxy refuses is a 400 as soon as the byte is in,
            // whatever else is wrong, and so is a version that is not `HTTP/<digit>.<digit>`
            // (T286, T291).
            if self.req.readable() != b"\r"
                && alcyon_proto::h1::scan_request_line(self.req.readable(), self.facts.accept_unsafe_request, crate::engine::acc_hreq_vio()) == alcyon_proto::h1::ReqLineScan::Invalid
            {
                self.fail_request(400);
                return Ok(true);
            }
            // A request line the buffer cannot hold is a 414, whatever follows it (T282).
            if txn::request_line_too_long(self.req.readable(), self.facts.bufsize) {
                self.fail_request(414);
                return Ok(true);
            }
            if let Some((hdr_len, eoh_len)) = self.req.eoh() {
                let total_hdr_len = hdr_len + eoh_len;

                // The head, parsed into HTX, has to fit in tune.bufsize - tune.maxrewrite:
                // HAProxy answers 431 (tasks/T87; `txn::htx_head_cost_and_size`).
                // What `%U` counts of this head: the message as received, whatever the
                // rules make of it afterwards.
                // Read once for what the proxy reads of this head before its rules run (T436).
                let facts = txn::HeadFacts::scan(&self.req.readable()[..total_hdr_len], true);
                let (cost, req_htx) = match facts {
                    Some(f) => (f.cost(), Some(f.size)),
                    None => txn::htx_head_cost_and_size(&self.req.readable()[..total_hdr_len]),
                };
                if cost > threshold {
                    self.fail_request(431);
                    return Ok(true);
                }

                // Validate the head through the selected parser before anything below
                // reads it.
                //
                // What follows is a `from_utf8_lossy` and a `split_whitespace`, which
                // will parse almost anything and forwards the headers verbatim. That is
                // how a request carrying both `Content-Length` and `Transfer-Encoding`
                // reached a backend with both headers intact and a second request behind
                // them -- textbook CL.TE smuggling. Such a request is now forwarded the
                // way HAProxy forwards it: chunked, without the `Content-Length`, closing
                // after (see `validate_request_head`, tasks/T89).
                //
                // The head is already buffered, so this is a complete message and the
                // stream needs no state across calls. One allocation per request head
                // for the trait object; it buys the framing rules and the seam that lets
                // the parser be swapped.
                let (mut close, len_hdrs, size_less) = match self.validate_request_head(total_hdr_len) {
                    Ok(v) => v,
                    Err(e) if crate::buf::is_oom(&e) => {
                        self.fail_alloc();
                        return Ok(true);
                    }
                    Err(e) => {
                        // 400, or the 413 / 422 HAProxy answers to some heads (T276).
                        self.fail_request(alcyon_proto::h1::Refusal::status_of(&e));
                        return Ok(true);
                    }
                };
                // The HTTP/1 glitches threshold (`tune.h1.fe.glitches-threshold`), mirroring
                // HAProxy's `_h1_report_glitch`: close mode once the count reaches 75% of `n`
                // (the response carries `connection: close`), and the connection is killed --
                // no answer -- once it reaches `n`. `n` of 0 (unset, or a non-numeric word) is
                // no limit, so the whole block is skipped. The count was already credited in
                // `validate_request_head` for this request's head.
                let glitch_threshold = self.h1_fe_glitches_threshold;
                if glitch_threshold != 0 {
                    if self.h1_glitches >= glitch_threshold {
                        // At the limit: kill the connection with no answer (FIN, no response).
                        self.reject_client();
                        return Ok(true);
                    }
                    // The 75% limit is computed in `u32` so `n * 3` cannot overflow a `u16`.
                    if self.h1_glitches as u32 >= (glitch_threshold as u32 * 3 + 1) / 4 {
                        // 75% of the limit: switch to close mode; this response carries `connection: close`.
                        close = true;
                    }
                }
                // Where the head's `Connection` headers are, while the facts still say (T439).
                let mut conn_scan = None;
                let mut parsed_size: Option<Option<u64>> = None;
                let mut head_regenerated = false;
                if self.has_htx {
                    let (conn_close, wire_replacement) = {
                        let htx = alcyon_proto::htx::HtxSliceRef::new(
                            self.core.htx_buf.raw_slice(),
                            self.htx_blocks,
                        );
                        let mut conn_close = false;
                        // The values of the `Connection` headers, the names compared as bytes
                        // (T433: `headers()` read every name and value as UTF-8, twice).
                        let connection = || htx.header_blocks_where(|n| n.eq_ignore_ascii_case(b"connection")).map(|(_, _, v)| v);
                        // What the head's facts say of them, read before it was parsed: the
                        // parser edits no `Connection` line of a head they are read from.
                        let conn_tokens = facts.map(|f| (f.conn_close, f.conn_keep_alive));
                        debug_assert!(conn_tokens.is_none_or(|t| t == (connection().any(|v| txn::connection_has(v, "close")), connection().any(|v| txn::connection_has(v, "keep-alive")))));
                        // Read as bytes (T436); the method and the target are text (the HTX holds
                        // UTF-8), and are read as text only when the whole line is.
                        let line = htx.req_line_bytes().and_then(|r| Some((std::str::from_utf8(r.method).ok()?, std::str::from_utf8(r.uri).ok()?, r.version)));
                        debug_assert_eq!(line, htx.req_line().map(|r| (r.method, r.uri, r.version.as_bytes())));
                        if let Some((method, uri, version)) = line {
                            // Copied into the session's own buffers: no allocation once warm.
                            if !(self.core.req_method.set(method) & self.core.req_uri.set(uri)) {
                                self.fail_alloc();
                                return Ok(true);
                            }
                            if version == b"HTTP/1.0"
                                && !conn_tokens.map_or_else(|| connection().any(|v| txn::connection_has(v, "keep-alive")), |t| t.1)
                            {
                                conn_close = true;
                            }
                        }
                        if conn_tokens.map_or_else(|| connection().any(|v| txn::connection_has(v, "close")), |t| t.0) {
                            conn_close = true;
                        }
                        let wire_replacement = if self.htx_modified {
                            // Sized to the head, not a fixed buffer (tasks/T101).
                            Some(htx.write_h1_wire_vec())
                        } else {
                            None
                        };
                        (conn_close, wire_replacement)
                    };
                    close |= conn_close;
                    // What `%U` counts of a head the parser changed (an `Upgrade` cleaned, an
                    // authority and `Host` normalised, a repeated `Host` dropped): the message
                    // as HAProxy's parser leaves it, which is the HTX here, before the key
                    // (T522). Read from the text just written: no second write to measure it.
                    parsed_size = size_less
                        .zip(wire_replacement.as_deref())
                        .map(|(key, wire)| txn::htx_head_size(wire, true).map(|n| n.saturating_sub(key)));
                    // Only regenerate wire buffer if HTX was actually modified
                    let regenerated = wire_replacement.is_some();
                    head_regenerated = regenerated;
                    if let Some(wire) = wire_replacement {
                        self.req.replace_prefix(total_hdr_len, &wire);
                    }
                    conn_scan = facts.filter(|_| !regenerated).map(|f| f.conn);
                }

                // `txn->uri`: the request line once the parser has normalised the authority
                // (`HAProxy` takes it from the HTX start line), before any rule rewrites it
                // (and keeps its first `tune.http.logurilen`, 1023, bytes). The head forwarded
                // may have been regenerated just above, so its length is read again.
                self.strm.log.request = Some(crate::txnlog::loop_now());
                if self.flags.has(sess_flags::KEEP_REQUEST_LINE) {
                    let head = self.core.req.readable();
                    let line_end = head.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(head.len());
                    // Into the buffer the connection's previous request line used (T437).
                    let line = String::from_utf8_lossy(&head[..line_end.min(crate::engine::requri_len())]);
                    if self.facts.client_proto == ClientProto::H3 {
                        let line = line.into_owned();
                        let host = self.htx_slice().and_then(|h| {
                            h.headers().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.to_string())
                        });
                        self.strm.log.request_line.set(&h3_log_line(&line, host.as_deref()));
                    } else if head_regenerated {
                        // The regenerated head normalises the version (`HTTP/1.2` forwards
                        // as `HTTP/1.1`); `%HV` and friends log the version as received,
                        // which the HTX still holds.
                        let from_htx = self.htx_slice().and_then(|h| h.req_line()).map(|r| format!("{} {} {}", r.method, r.uri, r.version));
                        self.core.strm.log.request_line.set(from_htx.as_deref().unwrap_or(&line));
                    } else {
                        self.core.strm.log.request_line.set(&line);
                    }
                }

                if !self.cliexp.is_empty() {
                    let hdr_bytes = &self.req.readable()[..total_hdr_len];
                    let hdr_str = String::from_utf8_lossy(hdr_bytes);
                    let rewritten = rewrite_header_block(&hdr_str, &self.cliexp);
                    self.req.replace_prefix(total_hdr_len, rewritten.as_bytes());
                }

                // The head may have been rewritten above; its framing is read from what
                // will be forwarded.
                // Its facts still answer when it was regenerated from the HTX: the parser keeps
                // what frames the body (a `Content-Length` beside `Transfer-Encoding` goes, and
                // the request is chunked either way). Not when `reqrep` rules rewrote it.
                let framing = match facts.and_then(|f| f.framing) {
                    Some(f) if self.cliexp.is_empty() => f,
                    _ => self.req.eoh().map_or(txn::Framing::None, |(h, e)| txn::request_framing(&self.req.readable()[..h + e])),
                };
                debug_assert_eq!(
                    framing,
                    self.req.eoh().map_or(txn::Framing::None, |(h, e)| txn::request_framing(&self.req.readable()[..h + e])),
                    "request framing from stale facts"
                );
                // The chunked body already received with the head is checked before any of
                // the request is forwarded: HAProxy parses what is in its buffer into HTX
                // first, and answers a malformed chunk with 400 without contacting the
                // server. Forwarded, the bytes Alcyon refuses mid-body reached the server
                // verbatim (tasks/T276, V&V VV-2).
                // A trailer section past its cap is refused too, but `HAProxy` writes nothing
                // back then: it logs a 400 `PR` and closes (3.5-dev8, T281).
                if framing == txn::Framing::Chunked {
                    let hardening = self.request_hardening();
                    txn::MsgState::head(framing).refuse_trailers(self.req.readable_mut(), hardening);
                    match txn::MsgState::head(framing).check_body(self.req.readable()) {
                        txn::BodyCheck::Broken | txn::BodyCheck::TooLarge { trailer: false } => {
                            self.fail_request(400);
                            return Ok(true);
                        }
                        txn::BodyCheck::TooLarge { trailer: true } => {
                            self.fail_request(400);
                            if let Some(t) = self.strm.txn.as_mut() {
                                t.mark = txn::Mark::Quiet;
                            }
                            return Ok(true);
                        }
                        txn::BodyCheck::Held { trailer: true, .. } if self.req.len() >= self.facts.bufsize => {
                            // Held whole until the section is (`MsgState::holds_trailer`).
                            if !self.core.req.grow_capacity(2 * self.facts.bufsize) {
                                return Err(crate::buf::oom());
                            }
                        }
                        txn::BodyCheck::Held { trailer: false, .. } if self.req.len() >= self.facts.bufsize => {
                            // A chunk-size line that fills the buffer cannot complete: it is
                            // longer than the whole buffer can hold with the head in it, so
                            // HAProxy answers 400 at once (h1_parse_chunk_size cannot make
                            // progress on an incomplete line in a full buffer).
                            self.fail_request(400);
                            return Ok(true);
                        }
                        txn::BodyCheck::Fine | txn::BodyCheck::Held { .. } => {}
                    }
                }
                // Read above (and the body checked with the head as received): from here on a
                // `close` in the head is one a rule wrote (T439).
                // (`validate_request_head` leaves `has_htx` set on every `Ok`.)
                self.strip_request_connection(conn_scan.filter(|_| self.cliexp.is_empty()));
                // The head in the buffer is the HTX's from here (written again from it above when
                // the parse changed it, and every edit since made to both): the send passes it
                // as it is unless the rules edit it (X2, `engine::encode_if_modified`).
                self.htx_modified = false;
                self.req_head_deferred = None;
                let line = self.req.readable().split(|&b| b == b'\n').next().map_or(&[][..], <[u8]>::trim_ascii_end);
                // The version is the last field of the request line. The last 8 bytes are only
                // it for a well-formed line; with `accept-unsafe-violations` an unknown version
                // (`HTTP/1.10`, `FOO`) is shorter or longer, so read the field (a backwards scan
                // that stops at the space before it) so `version_is_11` sees the whole token.
                // Without the option every request line is well-formed, so the last 8 bytes are
                // the version and the scan is not needed.
                let ver = if self.facts.accept_unsafe_request {
                    memchr::memrchr(b' ', line).map_or(line, |i| &line[i + 1..])
                } else {
                    &line[line.len().saturating_sub(8)..]
                };
                // A chunked HTTP/1.0 request closes the connection after its response, whatever
                // `Connection` says (`H1_MF_CONN_CLO`; measured on 3.5-dev8, T430 row 2).
                let chunked10 = framing == txn::Framing::Chunked && !alcyon_proto::h1::version_is_11(ver);
                let mut txn = HttpTxn::new(framing, close || self.flags.has(sess_flags::CLOSE_CLIENT) || chunked10);
                // `option http-use-proxy-header`: a request whose target is not origin-form
                // (an absolute URI or a `CONNECT`) is a forward-proxy request (`TX_USE_PX_CONN`).
                let target = self.req_uri.as_deref().unwrap_or("");
                txn.use_px_conn = self.use_proxy_header && !target.starts_with('/') && !target.starts_with('*');
                txn.close_opt = self.flags.has(sess_flags::CLOSE_CLIENT) && !self.flags.has(sess_flags::STOPPING) && !close && !chunked10;
                let req_head = parsed_size.unwrap_or(req_htx);
                txn.req_htx = req_head.unwrap_or(crate::txn::HTX_NONE);
                txn.req_len_hdrs = Some(len_hdrs);
                txn.req_http11 = alcyon_proto::h1::version_is_11(ver);
                txn.req_version = txn::version_digits(ver).unwrap_or(txn.req_version);
                // The client's own method: rules that rewrite it have not run yet.
                txn.client_head = self.req_method.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));
                // Only a `Connection` header that is not plain can hold `upgrade`.
                txn.tunnel_attempt = self.req_method.as_deref() == Some("CONNECT")
                    || (conn_scan.is_none_or(|c| !c.plain) && self.req.eoh().is_some_and(|(h, e)| txn::asks_upgrade(&self.req.readable()[..h + e])));
                self.strm.txn = Some(txn);
                self.drop_req_trailers = false;
                self.rewrite_req_chunk_framing();
                self.cli_state = ScState::Established;
                changed = true;
            } else if match alcyon_proto::h1::scan_request_line(self.req.readable(), self.facts.accept_unsafe_request, crate::engine::acc_hreq_vio()) {
                alcyon_proto::h1::ReqLineScan::Complete(l) => alcyon_proto::h1::header_lines_invalid(self.req.readable(), l.eol + l.eol_len, self.facts.accept_unsafe_request, crate::engine::acc_hreq_vio()),
                _ => false,
            } {
                // A head not yet whole with a byte HAProxy refuses in a header line: 400 at
                // that byte, not a 408 later (T291).
                self.fail_request(400);
                return Ok(true);
            } else if let alcyon_proto::h1::ClEarly::Bad = match alcyon_proto::h1::scan_request_line(self.req.readable(), self.facts.accept_unsafe_request, crate::engine::acc_hreq_vio()) {
                alcyon_proto::h1::ReqLineScan::Complete(l) => alcyon_proto::h1::content_length_early(self.req.readable(), l.eol + l.eol_len),
                _ => alcyon_proto::h1::ClEarly::Fine,
            } {
                // A head not yet whole with a bad `Content-Length` line, refused when the
                // line completes as HAProxy does: a 400, also for a value that differs from an
                // earlier line's (dev11; dev8 closed with nothing written, T315).
                self.fail_request(400);
                return Ok(true);
            } else if self.req.readable().len() + 56 >= self.facts.bufsize {
                // No end of head and the buffer is full: 431 as well. Measured on 3.5-dev8,
                // a partial head draws it from `bufsize - 56` bytes on (the 40 of `struct
                // htx` and two blocks), whatever `tune.maxrewrite` is.
                self.fail_request(431);
                return Ok(true);
            }
        }

        // Drain pending synthetic response into rep if space is available
        if matches!(self.pending_resp.as_deref(), Some(PendingOut::Raw(..))) && !self.rep.is_allocated() && !self.rep.alloc_for(crate::buf_wait::Class::MuxTx) {
            // A reply waiting for a buffer (S6b, `write_reply_with`), refused again.
            return self.wait_for_buffer(crate::buf_wait::Class::MuxTx).map(|_| changed);
        }
        changed |= self.core.pump_pending_raw();

        // A response to a HEAD that carries a body anyway (the server answered a GET):
        // the body is read to its end and dropped.
        if self.facts.mode == Mode::Http && !self.is_h2() {
            if let Some(t) = self.core.strm.txn.as_mut() {
                let n = t.skip_head_body(self.core.rep.readable());
                if n > 0 {
                    self.rep.consume(n);
                    changed = true;
                }
            }
        }

        // Write response data back to the client while writing is permitted: in HTTP, the
        // current response's bytes and no more. A request body the client abandoned (it half
        // closed while it was still coming) is not forwarded a response: the request cannot
        // be completed, so `HAProxy` sends nothing (measured on the oracle). An abandoned body
        // therefore contributes no send window, which the `window > 0` test below honors.
        let window = if self.req_body_abandoned() { 0 } else { self.rep_window() };
        // `filter bwlim-out`. An H2/H3 stream's response is limited where the mux bridge frames it.
        let window = if self.core.rare.is_some() && !self.is_h2() { self.core.bwlim_window(true, self.facts.mode, window) } else { window };
        if !self.is_h2() && self.cli_state.can_write() && window > 0 && !self.res_inspect_pending() {
            let limited = if self.core.rare.is_some() {
                let plain = self.cli.fd().filter(|_| matches!(self.cli_xprt, ClientXprt::Plain));
                self.core.bwlim_send(true, plain, window)
            } else {
                None
            };
            let r = match limited {
                Some(r) => r?,
                None => self.cli.send(&mut self.cli_xprt, &self.core.rep.readable()[..window])?,
            };
            match r {
                Io::Done(n) if n > 0 => {
                    if self.facts.mode == Mode::Http {
                        if let Some(t) = self.core.strm.txn.as_mut() {
                            t.response_sent(self.core.rep.readable(), n);
                        }
                    }
                    self.rep.consume(n);
                    if self.core.rare.is_some() {
                        self.core.bwlim_sent(true, self.facts.mode, window - n);
                    }
                    self.bytes_out += n as u64;
                    changed = true;
                }
                Io::Closed => {
                    self.cli_state = ScState::Closed;
                    self.ending.get_or_insert(Ending::ClientAbort);
                    changed = true;
                }
                Io::Done(_) | Io::WouldBlock | Io::Eof => {}
            }
        }

        Ok(changed)
    }

    #[inline(always)]
    fn process_cli_transitions(&mut self) -> bool {
        // An HTTP connection's life is decided per transaction, by the engine
        // (`end_txn`): a server closing ends a response, not the client connection.
        if self.is_h2() || self.facts.mode == Mode::Http {
            return false;
        }
        // A failed TLS or SOCKS4 handshake is still to be retried by the engine (`Step 3.1`);
        // do not shut down the client until retries are exhausted.
        if self.srv_state == ScState::Error && (self.srv_xprt.handshake_failed() || self.socks4_failed()) {
            return false;
        }

        let mut changed = false;

        match self.cli_state {
            ScState::Ready | ScState::Established => {
                let srv_done_sending = matches!(
                    self.srv_state,
                    ScState::ShutR | ScState::Closed | ScState::Error
                );
                if srv_done_sending && self.rep.is_empty() && self.pending_resp.is_none() && !self.res_inspect_pending() {
                    self.shutw_cli();
                    self.cli_state = if self.nolinger_cli() && !self.flags.has(sess_flags::CLI_UNIX) {
                        ScState::Closed
                    } else {
                        ScState::ShutW
                    };
                    changed = true;
                } else {
                    let srv_done_receiving = matches!(
                        self.srv_state,
                        ScState::ShutW | ScState::Closed | ScState::Error
                    );
                    if srv_done_receiving {
                        self.cli.shutdown_read();
                        self.cli_state = ScState::ShutR;
                        changed = true;
                    }
                }
            }
            ScState::ShutR => {
                let srv_done_sending = matches!(
                    self.srv_state,
                    ScState::ShutR | ScState::Closed | ScState::Error
                );
                if srv_done_sending && self.rep.is_empty() && self.pending_resp.is_none() && !self.res_inspect_pending() {
                    self.shutw_cli();
                    self.cli_state = ScState::Closed;
                    self.srv_state = ScState::Closed;
                    self.core.ending
                        .get_or_insert(if self.core.srv_state == ScState::Error {
                            Ending::ServerAbort
                        } else {
                            Ending::Complete
                        });
                    changed = true;
                }
            }
            ScState::ShutW => {
                let srv_done_receiving = matches!(
                    self.srv_state,
                    ScState::ShutW | ScState::Closed | ScState::Error
                );
                if srv_done_receiving {
                    self.cli_state = ScState::Closed;
                    self.core.ending
                        .get_or_insert(if self.core.srv_state == ScState::Error {
                            Ending::ServerAbort
                        } else {
                            Ending::Complete
                        });
                    changed = true;
                }
            }
            _ => {}
        }

        changed
    }

    /// Advances the server side. Returns `true` if anything changed.
    ///
    /// Mirrors 1.0's `process_srv()`.
    fn process_srv(&mut self) -> io::Result<bool> {
        match self.srv_state {
            ScState::Init if self.facts.mode == Mode::Http => Ok(false),
            ScState::Init => {
                // While idle, give up if the client is gone. A client that only shut its
                // sending side (`ShutR` here) with nothing to forward still gets its first
                // connect: `HAProxy` forwards the close and relays a server that speaks
                // first (measured on 3.5-dev8, T305 item 6), as Alcyon's own connect at
                // accept does. Only its retries are dropped (`--`, one retry counted). What a
                // client sent before it left still goes to the server, retries and all (T704).
                let cli_done = matches!(self.cli_state, ScState::Error | ScState::ShutW)
                    || (self.cli_state == ScState::Closed && (self.req.is_empty() || !self.retry_after.is_set()))
                    || (self.cli_state == ScState::ShutR && self.req.is_empty() && self.conn_retries < self.max_retries);
                if cli_done {
                    self.srv_state = ScState::Closed;
                    return Ok(true);
                }
                Ok(false)
            }
            ScState::Ready | ScState::Established | ScState::ShutR | ScState::ShutW => {
                if self.srv.is_none() {
                    self.srv_state = ScState::Error;
                    return Ok(true);
                }
                self.process_srv_active()
            }
            _ => Ok(false),
        }
    }

    /// `retry-on <status>`: the request, whole, as it is first sent, is kept in a buffer of
    /// the pool for a retry (`Dead` when it is not whole, does not fit, or no buffer is left:
    /// `b_alloc(&l7_buffer, DB_UNLIKELY)` fails, `TX_L7_RETRY` is cleared and the request goes
    /// without a retry). Out of line: only a backend that retries on a response gets here.
    #[cold]
    #[inline(never)]
    fn l7_keep(&mut self, window: usize) {
        let Some(t) = self.core.strm.txn.as_mut() else { return };
        let data = &self.core.req.readable()[..window];
        let mut after = t.req;
        after.advance(data);
        t.l7 = if after.is_done() && window <= self.facts.bufsize { txn::L7Retry::save(data, t.req) } else { txn::L7Retry::Dead };
    }

    /// The request head to an h2 server connection as its HTX blocks (X8), taken off `req`
    /// when the codec has it: `None` when the head is not the next thing to send, or the
    /// session holds no HTX for it (the text goes through [`ServerXprt::send`]); else the
    /// codec's verdict, `Closed` after an error.
    fn send_h2_head(&mut self, window: usize) -> io::Result<Option<Io>> {
        if self.srv_xprt.h2().is_none() || !self.strm.txn.as_ref().is_some_and(|t| matches!(t.req, txn::MsgState::Head { .. })) {
            return Ok(None);
        }
        let Some((h, e)) = self.req.eoh().filter(|&(h, e)| self.facts.mode == Mode::Http && self.has_htx && h + e <= window) else { return Ok(None) };
        let chunked = self.h2_active().is_some_and(|a| a.chunk_out);
        let sfd = self.core.srv.as_ref().map(AsFd::as_fd).ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        let htx = alcyon_proto::htx::HtxSliceRef::new(self.core.htx_buf.raw_slice(), self.core.htx_blocks);
        // The key the proxy made for an HTTP/2 client's websocket stays out of an extended CONNECT.
        let made_key = self.core.req_ws().is_some_and(|w| w.sent_key.is_some());
        let Some(h2) = self.core.srv_xprt.h2_mut() else { return Ok(None) };
        h2.set_made_key(made_key);
        let r = h2.send_head(sfd, htx, chunked)?;
        if matches!(r, Io::Done(_)) {
            // The blocks went: a head the send was to write as text is not (X3b-2).
            if self.req_head_deferred.take().is_some() {
                self.htx_modified = false;
            }
            let n = h + e;
            if let Some(t) = self.core.strm.txn.as_mut() {
                t.request_consumed(self.core.req.readable(), n);
            }
            self.req.consume(n);
            self.release_forwarded_head();
            self.drain_request();
        }
        Ok(Some(r))
    }

    /// The head [`Self::req_head_deferred`] holds back, written out of its HTX into `req`.
    fn write_deferred_head(&mut self) {
        let Some(lower) = self.req_head_deferred.take() else { return };
        crate::engine::write_req_head(self);
        self.htx_modified = false;
        // Nothing of the head went (the text is written before it goes): its length is read
        // again from the head written, not the one it replaces.
        // (A deferred head is one of a transaction whose head is still to send.)
        debug_assert!(self.strm.txn.as_ref().is_some_and(|t| matches!(t.req, txn::MsgState::Head { .. })));
        if let Some(t) = self.strm.txn.as_mut() { if let txn::MsgState::Head { body, .. } = t.req { t.req = txn::MsgState::head(body); } }
        if lower {
            self.req.edit_keeping_lines(|head, eoh| crate::engine::rewrite_header_names_before(head, eoh, None, true));
        }
    }

    fn process_srv_active(&mut self) -> io::Result<bool> {
        let changed_io = self.process_srv_io()?;

        let changed_trans = self.process_srv_transitions();
        Ok(changed_io || changed_trans)
    }

    /// Writes the held request bytes to the server (the send half of [`Self::process_srv_io`]).
    /// `Ok(true)` when the request buffer or the server state moved.
    fn send_req_to_server(&mut self, window: usize) -> io::Result<bool> {
        // `filter bwlim-in`.
        let window = if self.core.rare.is_some() { self.core.bwlim_window(false, self.facts.mode, window) } else { window };
        let mut changed = false;
        let mut head_gone = false;
        if self.srv_state.can_write() && ((window > 0 && !self.srv_xprt.send_blocked()) || self.srv_xprt.wants_write()) {
            let limited = if self.core.rare.is_some() { self.core.bwlim_send(false, None, window) } else { None };
            let r = if let Some(r) = limited {
                r?
            } else {
                let sfd = self.core.srv.as_ref().map(AsFd::as_fd).ok_or(io::ErrorKind::NotConnected)?;
                match self.core.srv_xprt.send(sfd, &self.core.req.readable()[..window]) {
                    Err(e) if e.kind() == io::ErrorKind::InvalidData && self.srv_xprt.is_ready() => Io::Closed,
                    r => r?,
                }
            };
            match r {
                Io::Done(n) if n > 0 => {
                    if self.facts.mode == Mode::Http {
                        if let Some(t) = self.core.strm.txn.as_mut() {
                            t.request_consumed(self.core.req.readable(), n);
                            head_gone = !matches!(t.req, txn::MsgState::Head { .. });
                        }
                    }
                    self.req.consume(n);
                    if self.core.rare.is_some() {
                        self.core.bwlim_sent(false, self.facts.mode, window - n);
                    }
                    if head_gone {
                        self.release_forwarded_head();
                        self.drain_request();
                    }
                    changed = true;
                }
                Io::Closed => {
                    self.srv_state = ScState::Closed;
                    self.ending.get_or_insert(Ending::ServerAbort);
                    if self.server_close_ends_stream() {
                        // The write to the closed server failed: the stream ends at it, `SL`.
                        self.strm.log.term = Some(*b"SL");
                    }
                    changed = true;
                }
                Io::Done(_) | Io::WouldBlock | Io::Eof => {}
            }
        }
        Ok(changed)
    }

    /// Sends the request bytes the client already gave to a TCP-mode server that has just
    /// connected, before the first `tcp-response content` pass: `HAProxy` writes the request
    /// channel to the server in the pass that finds the connect (`sc_conn_send` in
    /// src/stconn.c, run from `process_stream`/`back_establish` in src/stream.c) and the
    /// `AN_RES_INSPECT` verdict only follows, so a connect-time `reject` still delivers them.
    /// An error ends nothing here: the next `advance` meets it again.
    pub fn flush_request_on_connect(&mut self, now: Tick) {
        if self.core.rare.is_some() {
            self.core.bwlim_stamp(now);
        }
        if self.facts.mode == Mode::Tcp && !self.socks4_active() && self.srv_xprt.is_ready() {
            let window = self.req_window();
            let _ = self.send_req_to_server(window);
        }
    }

    fn process_srv_io(&mut self) -> io::Result<bool> {
        let mut changed = false;

        // A `socks4` tunnel completes before any traffic: the 16-byte request goes out,
        // the 8-byte reply is read, and a refusal (or a short reply) fails the stream
        // exactly as `conn_send_socks4_proxy_request` / `conn_recv_socks4_proxy_response`
        // do (HAProxy `CO_ER_SOCKS4_*`). The connection-expiry timer stays live until
        // the reply lands, as it does for a TLS handshake. The handshake's state is the
        // `SOCKS4_SEND` / `SOCKS4_RECV` flags; the request is rebuilt on the stack from
        // the (fixed) target the socket is dialing, so nothing is stored per connection.
        if self.socks4_active() {
            let sfd = self
                .srv
                .as_ref()
                .map(AsFd::as_fd)
                .ok_or(io::ErrorKind::NotConnected)?;
            // The address the socket dials is the proxy; the address it must dial, what the
            // 16-byte request carries, is the server's, as the connect computed it
            // (`connect_addr`, the `target_addr` the connect stored): destination port
            // plus the server's offset, cut to 16 bits.
            let target = self
                .target_addr
                .map_or(SocketAddr::from(([0, 0, 0, 0], 0)), |t| crate::engine::connect_addr(t, self.local.server_addr, SOCKS4_PORT_OFST.get()));
            let mut hs = crate::socks4::Hs {
                sent: ((self.flags.0 & sess_flags::SOCKS4_SENT_MASK) >> sess_flags::SOCKS4_SENT_SHIFT) as u8,
                receiving: self.flags.has(sess_flags::SOCKS4_RECV),
            };
            match crate::socks4::step(sfd, target, &mut hs) {
                crate::socks4::Step::Pending => {
                    self.flags.set_to(sess_flags::SOCKS4_SEND, hs.sending());
                    self.flags.set_to(sess_flags::SOCKS4_RECV, hs.receiving);
                    self.flags.0 = (self.flags.0 & !sess_flags::SOCKS4_SENT_MASK)
                        | ((u32::from(hs.sent) << sess_flags::SOCKS4_SENT_SHIFT) & sess_flags::SOCKS4_SENT_MASK);
                    return Ok(changed);
                }
                crate::socks4::Step::Done => {
                    self.clear_socks4();
                    if self.srv_xprt.is_ready() {
                        self.conn_exp = Tick::ETERNITY;
                        self.bc_err = Some(&BC_CONNECTED);
                        self.strm.log.connect.get_or_insert_with(crate::txnlog::loop_now);
                    }
                    changed = true;
                }
                crate::socks4::Step::Failed(f) => {
                    self.clear_socks4();
                    self.flags.set(sess_flags::SOCKS4_FAILED);
                    self.bc_err = Some(bc_socks4(f));
                    self.srv_state = ScState::Error;
                    return Err(io::Error::other(f.text()));
                }
            }
        }

        if self.srv_xprt.is_tls() && !self.srv_xprt.is_ready() {
            let sfd = self
                .core.srv
                .as_ref()
                .map(AsFd::as_fd)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
            match self.core.srv_xprt.handshake(sfd) {
                Ok(true) => {
                    // The connection is established only now: `timeout connect` covered
                    // the handshake (HAProxy: a TLS handshake that hangs is a connect
                    // timeout), and the server timer starts here.
                    self.conn_exp = Tick::ETERNITY;
                    self.bc_err.get_or_insert(&BC_CONNECTED);
                    self.strm.log.connect.get_or_insert_with(crate::txnlog::loop_now);
                    changed = true;
                }
                Ok(false) => {}
                Err(e) => {
                    // A connect failure, which the engine retries (`srv_xprt.handshake_failed`).
                    self.srv_state = ScState::Error;
                    return Err(e);
                }
            }
        }

        // A head the h2 server was to take as blocks goes as text after all when the connection
        // is not h2 (another server, a new connection), the request is kept for a retry, or the
        // h2 layer cannot take a send now: nothing goes then, and the text is what the layer takes
        // when it can (the layer's block can outlast its stream), so that no send is ever made
        // with the head not yet written.
        if self.req_head_deferred.is_some() && (self.srv_xprt.h2().is_none() || self.srv_xprt.send_blocked() || self.strm.txn.as_ref().is_some_and(|t| matches!(t.l7, txn::L7Retry::Armed))) {
            self.write_deferred_head();
        }
        let window = self.req_window();
        // `retry-on <status>`: the request is copied the first time it is sent, whole, so
        // that it can be sent again when the answer is one to retry on.
        if window > 0 && self.srv_state.can_write() && self.facts.mode == Mode::Http {
            if self.strm.txn.as_ref().is_some_and(|t| matches!(t.l7, txn::L7Retry::Armed)) {
                self.l7_keep(window);
            }
        }
        let mut head_gone = false;
        let mut window = window;
        // An h2 server takes the head as the HTX blocks it is held as (X8), the body after it.
        if window > 0 && self.srv_state.can_write() && !self.srv_xprt.send_blocked() {
            match self.send_h2_head(window)? {
                Some(Io::Closed) => {
                    self.srv_state = ScState::Closed;
                    self.ending.get_or_insert(Ending::ServerAbort);
                    changed = true;
                }
                // An upgrade that waits for the server's SETTINGS: a read brings them.
                Some(Io::WouldBlock) => window = 0,
                Some(_) => {
                    window = self.req_window();
                    changed = true;
                }
                None => {}
            }
        }
        // A head still held back was not sent as blocks: `send_h2_head` answers `None` only for a
        // session without HTX, a head not whole in the window or no h2 layer, none of which a
        // deferred head on a writable h2 layer (not blocked, else written above) can be.
        debug_assert!(self.req_head_deferred.is_none() || window == 0 || !self.srv_state.can_write(), "a deferred head the h2 layer did not take");
        if self.send_req_to_server(window)? {
            changed = true;
        }

        if self.srv_side_reads() && !self.rep.is_full() && self.reads_server() && !self.srv_cant_recv && self.alloc_or_wait_rep()? {
            let r = {
                let sfd = self
                    .core.srv
                    .as_ref()
                    .map(AsFd::as_fd)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
                let dst = self.core.rep.writable();
                let asked = dst.len();
                // A TLS protocol error *after* the handshake (a post-handshake alert,
                // such as a server that wanted a client certificate and the TLS 1.3
                // handshake completed on our side first) is the server hanging up:
                // HAProxy logs `SH` and answers 502. A failure *during* the handshake is
                // a connect failure instead, which the engine retries (`handshake_failed`),
                // so it is left to propagate.
                // Bytes behind a request for a tunnel tell how a refusal ends its stream (T548).
                if self.core.strm.txn.as_ref().is_some_and(|t| t.tunnel_attempt) {
                    if let Some(h2) = self.core.srv_xprt.h2_mut() {
                        h2.set_early_data(!self.core.req.is_empty());
                    }
                }
                let r = match self.core.srv_xprt.recv(sfd, dst) {
                    Err(e) if e.kind() == io::ErrorKind::InvalidData && self.srv_xprt.is_ready() => Io::Closed,
                    r => r?,
                };
                // TLS and h2 too (T708): the transport says whether its layers hold anything
                // no socket event announces (plaintext, frames a full response text left
                // unread, an error or an end kept for the next read).
                self.srv_cant_recv = self.facts.mode == Mode::Http && self.core.srv_xprt.drained(r, asked);
                r
            };
            match r {
                Io::Eof => {
                    // The end of an h2 tunnel is its stream's: the connection carries our side
                    // of it still, and the frames that side needs.
                    let h2_tunnel = self.srv_xprt.in_h2_tunnel() && self.srv_state != ScState::ShutR;
                    if let Some(sfd) = self.core.srv.as_ref().map(AsFd::as_fd).filter(|_| !h2_tunnel) {
                        self.core.srv_xprt.send_close_notify(sfd);
                        raw::shutdown_read(sfd);
                        raw::close_with_fin(sfd);
                    }
                    self.srv_state = match self.srv_state {
                        ScState::Ready | ScState::Established => ScState::ShutR,
                        // (`ShutR`: the connection under an h2 tunnel whose server side had ended.)
                        ScState::ShutW | ScState::ShutR => ScState::Closed,
                        other => other,
                    };
                    changed = true;
                }
                Io::Closed => {
                    self.srv_state = ScState::Closed;
                    self.ending.get_or_insert(Ending::ServerAbort);
                    changed = true;
                }
                Io::Done(n) if n > 0 => {
                    self.rep.commit(n);
                    self.dechunk_rep(self.rep.len() - n);
                    // The mask of the server the head came from, which the engine set there.
                    let hardening = self.strm.txn.as_ref().map_or(0, |t| t.rsp_hardening);
                    self.rewrite_rep_chunk_framing(hardening);
                    self.strm.log.bytes_from_server += n as u64;
                    // Trailers after a content-length body (T559): the codec has them when
                    // the body's last byte came; `h2_bridge` sends them to an h2/h3 client.
                    if let (Some(late), Some(H2Role::Child(ch))) = (self.srv_xprt.take_late_trailers(), self.h2_role.as_deref_mut()) {
                        ch.late_trailers = Some(late);
                    }
                    changed = true;
                }
                Io::Done(_) | Io::WouldBlock => {}
            }
        }

        Ok(changed)
    }

    fn process_srv_transitions(&mut self) -> bool {
        if self.facts.mode == Mode::Http {
            return false;
        }
        let mut changed = false;

        match self.srv_state {
            ScState::Ready | ScState::Established => {
                let cli_done_sending = matches!(
                    self.cli_state,
                    ScState::ShutR | ScState::Closed | ScState::Error
                );
                if cli_done_sending && self.req.is_empty() {
                    self.shutw_srv();
                    self.srv_state = if self.nolinger_srv() {
                        ScState::Closed
                    } else {
                        ScState::ShutW
                    };
                    changed = true;
                } else {
                    let cli_done_receiving = matches!(
                        self.cli_state,
                        ScState::ShutW | ScState::Closed | ScState::Error
                    );
                    if cli_done_receiving {
                        if let Some(sfd) = self.srv.as_ref().map(AsFd::as_fd) {
                            raw::shutdown_read(sfd);
                        }
                        self.srv_state = ScState::ShutR;
                        changed = true;
                    }
                }
            }
            ScState::ShutR => {
                let cli_done_sending = matches!(
                    self.cli_state,
                    ScState::ShutR | ScState::Closed | ScState::Error
                );
                if cli_done_sending && self.req.is_empty() {
                    self.shutw_srv();
                    self.srv_state = ScState::Closed;
                    changed = true;
                }
            }
            ScState::ShutW => {
                let cli_done_receiving = matches!(
                    self.cli_state,
                    ScState::ShutW | ScState::Closed | ScState::Error
                );
                if cli_done_receiving {
                    self.srv_state = ScState::Closed;
                    changed = true;
                }
            }
            _ => {}
        }

        changed
    }

    /// Runs both sides until neither changes state.
    ///
    /// Mirrors 1.0's `process_task()`. The iteration bound is not decoration: each pass
    /// is driven by data the peer controls, so an unbounded loop here is a
    /// denial-of-service primitive. On exhaustion we return normally and the engine
    /// requeues us ([`Self::wants_rerun`]), which costs a little latency and cannot hang the
    /// thread. The requeue is needed: what a pass would have moved on next may wait on no
    /// socket event at all, an HTTP/2 request body held in its stream's message with the
    /// server-bound buffer emptied and the client's socket drained (T221).
    ///
    /// An error on either connection ends that side here (its state and `ending`), for the
    /// engine's close paths to act on in the same pass: nothing is returned for a caller to
    /// drop. The engine dropped every error `process` returned, and an error ended nothing
    /// until a timeout fired (T261).
    /// One pass of the state machine and its re-arms. A side re-armed while its write
    /// direction is shut (`ScState::ShutW`) is left marked (`sess_flags::FIN_ARMED`) for the
    /// engine to apply `timeout client-fin`/`server-fin` over (the engine's `apply_fin_timeouts`).
    /// A pass that drives a `socks4` handshake rebuilds its request with the port offset the
    /// engine set for it ([`set_socks4_port_ofst`]).
    pub fn advance(&mut self, now: Tick) {
        if self.core.rare.is_some() {
            self.core.bwlim_stamp(now);
        }
        self.core.passes_ran_out = false;
        // The turn ends once two buffers have moved, and the session runs again after the
        // others that are ready: they wait for the whole turn, and 16 passes of a large
        // response held every small request next to it (p99 2.2 ms, 0.8 ms with this limit;
        // 2026-12-23). `HAProxy` moves one buffer a turn; one here cost 10-14% of the bulk
        // throughput, two 5-7% of it for 1 MB responses and ~2% for 16 KB ones. An HTTP/2
        // connection's bytes are those of all its streams, and keep the 16 passes.
        let moved_at_start = self.bytes_in + self.bytes_out;
        let held_at_start = self.req.len() + self.rep.len();
        let turn_bytes = if self.is_h2() { u64::MAX } else { 2 * self.facts.bufsize.saturating_sub(self.facts.maxrewrite).max(1) as u64 };
        for pass in 0..16 {
            let a = self.process_cli();
            let b = self.process_srv().unwrap_or_else(|e| {
                if crate::buf::is_oom(&e) {
                    self.fail_alloc();
                } else {
                    self.server_conn_failed();
                }
                true
            });
            if !a && !b {
                break;
            }
            self.core.passes_ran_out = pass == 15 || self.bytes_in + self.bytes_out - moved_at_start >= turn_bytes;
            // A stream of an HTTP/2 connection waits on its client alone: what its owner
            // moves for it re-arms its timer (`h2_bridge_moves`), its server's bytes do not
            // (`HAProxy` times out a stream whose response the client's window holds while
            // the server still sends, T300).
            let since = if half_closed(self.cli_state) || half_closed(self.srv_state) {
                self.io_since(now, moved_at_start, held_at_start)
            } else {
                self.local.last_io = now;
                now
            };
            if !self.is_h2_child()
                && matches!(
                    self.cli_state,
                    ScState::Ready | ScState::Established | ScState::ShutR | ScState::ShutW
                )
            {
                self.arm_client(since);
            }
            if matches!(
                self.srv_state,
                ScState::Ready | ScState::Established | ScState::ShutR | ScState::ShutW
            ) {
                self.arm_server(since);
            }
            if self.core.passes_ran_out {
                break;
            }
        }
        self.arm_request(now);
    }

    /// What a pass that changed something re-arms the timers from when a side is half-closed:
    /// now if a byte moved in this turn (it began with `moved` counted and `held` in the
    /// buffers: without a write, what was read adds to these), else the last time one did. A side that closed is no activity of the other's (`HAProxy` times
    /// both from `sedesc->lra`, which only bytes and the connection's completion move, T745).
    #[cold]
    #[inline(never)]
    fn io_since(&mut self, now: Tick, moved: u64, held: usize) -> Tick {
        let connecting = self.core.conn_timer_live();
        if !self.is_tunnel() || connecting || moved != self.bytes_in + self.bytes_out || held != self.req.len() + self.rep.len() {
            self.local.last_io = now;
        }
        self.local.last_io
    }

    /// Bytes go both ways with no message around them: `mode tcp`, or an HTTP/1 client's
    /// upgraded connection.
    fn is_tunnel(&self) -> bool {
        !self.is_h2()
            && !self.is_h2_child()
            && (self.facts.mode != Mode::Http || self.strm.txn.as_ref().is_some_and(|t| t.req == txn::MsgState::Tunnel && !t.local && !t.aborted))
    }

    /// `timeout client` or `timeout server` (or `tunnel`) is over for a side of a tunnel that
    /// could have sent: it is taken as done sending, as if its FIN had come, and the other side
    /// goes on until its own timer is over (`sc_abort` in `stream_handle_timeouts`; measured on
    /// HAProxy 3.6-dev1, T745). Not for one that does not take what it is sent: that ends both.
    #[cold]
    #[inline(never)]
    fn silent_side_ends(&mut self, side: Which) -> bool {
        let up = |s| matches!(s, ScState::Ready | ScState::Established);
        let connected = |s| up(s) || half_closed(s);
        if !self.is_tunnel()
            || !connected(self.cli_state)
            || !connected(self.srv_state)
            || self.core.conn_timer_live()
            || self.pending_resp.is_some()
            || self.res_inspect_pending()
        {
            return false;
        }
        if side == Which::Client {
            if !up(self.cli_state) || !self.rep.is_empty() {
                return false;
            }
            self.local.cli_exp = Tick::ETERNITY;
            // It cannot send more until the server takes what is here (`SC_FL_NEED_ROOM`).
            if self.req.is_full() {
                return true;
            }
            self.cli.shutdown_read();
            self.cli_state = ScState::ShutR;
        } else {
            if !up(self.srv_state) || !self.req.is_empty() {
                return false;
            }
            self.srv_exp = Tick::ETERNITY;
            if self.rep.is_full() {
                return true;
            }
            if let Some(sfd) = self.srv.as_ref().map(AsFd::as_fd) {
                raw::shutdown_read(sfd);
            }
            self.srv_state = ScState::ShutR;
        }
        self.ending.get_or_insert(Ending::Timeout(side));
        // An HTTP transaction's line is made of how it ends, which may be hours from now.
        if self.facts.mode == Mode::Http {
            self.strm.log.term.get_or_insert(if side == Which::Client { *b"cD" } else { *b"sD" });
        }
        true
    }

    /// [`Self::advance`], for callers written when it returned an error.
    ///
    /// # Errors
    /// None: an error ends its side of the session instead (T261).
    pub fn process(&mut self, now: Tick) -> io::Result<()> {
        // A test-only entry: it has no frontend/backend to read the fin timeouts from and no server slot
        // (no port offset), so
        // it applies none (the runtime does, after [`Self::advance`]).
        SOCKS4_PORT_OFST.set(0);
        self.advance(now);
        Ok(())
    }

    /// Applies whichever timeout has fired, if any. A timer that has expired but no
    /// longer applies (the server side released, or idle between transactions; the client
    /// while its response is awaited) is disarmed, as `HAProxy` sets a timer it does not
    /// need to `TICK_ETERNITY`: left armed and expired, it is the session's next expiry
    /// and wakes it at once, every pass. Progress, or a new server connection, re-arms it.
    pub fn check_timeouts(&mut self, now: Tick) -> bool {
        if self.core.rare.is_some() {
            self.bwlim_timers(now);
        }
        if self.core.expire_connect(now) {
            return true;
        }
        if self.local.cli_exp.is_expired(now) {
            if self.cli_timer_live() {
                // An HTTP/2 connection that is idle gets a GOAWAY (`NO_ERROR`, the last
                // stream it opened) at the end of `timeout client`, and the same again,
                // with the close, at the end of the next one (measured on HAProxy 3.5,
                // `h2c_timeout` in `src/mux_h2.c`).
                if let Some(h2) = self.h2_ctx.as_mut() {
                    let last = h2.last_client_stream_id;
                    // Of a connection with a part of a frame or of a head in, the first one is
                    // the last (measured on HAProxy 3.6-dev1, T704).
                    if self.core.flags.has(sess_flags::H2_IDLE_GOAWAY) || !h2.rx_buf.is_empty() || h2.continuation_stream != 0 {
                        // The second expiry: the GOAWAY is written if the socket takes it at
                        // once, and the connection is let go, as `h2_timeout_task` does ("try
                        // to send but no need to insist", then `h2_release`). Left to close
                        // when its output drained, a client that reads nothing was kept, and
                        // this timer, still expired, fired on every pass: a core spinning and
                        // a GOAWAY more queued each time (T288, MY-3).
                        h2.send_goaway(last, alcyon_proto::h2::H2Error::NoError, &[]);
                        if let Ok(Io::Done(n)) = self.cli.send(&mut self.cli_xprt, &h2.tx_buf[h2.tx_consumed..]) {
                            MuxH2.consume_output(h2, n);
                            self.bytes_out += n as u64;
                        }
                        self.cli_state = ScState::Closed;
                        self.local.cli_exp = Tick::ETERNITY;
                    } else {
                        h2.enqueue_frame(&alcyon_proto::h2::Frame::GoAway { last_stream_id: last, error_code: alcyon_proto::h2::H2Error::NoError, debug_data: Vec::new() });
                        self.flags.set(sess_flags::H2_IDLE_GOAWAY);
                        self.local.cli_exp = Tick::ETERNITY;
                        self.arm_client(now);
                    }
                    self.ending.get_or_insert(Ending::Timeout(Which::Client));
                    return true;
                }
                // An h2 mux still waiting for the preface times out silently once, and closes
                // at the end of the next `timeout client` (measured on HAProxy 3.5-dev8: no
                // byte at T, close at 2T; T501, VV-5).
                if self.h2_preface_pending() && !self.flags.has(sess_flags::H2_IDLE_GOAWAY) {
                    self.flags.set(sess_flags::H2_IDLE_GOAWAY);
                    self.local.cli_exp = Tick::ETERNITY;
                    self.arm_client(now);
                    return false;
                }
                if self.expire_body_wait(now) || self.expire_silent_client() {
                    return false;
                }
                if !self.silent_side_ends(Which::Client) {
                    self.core.fail_client_timeout();
                    return true;
                }
            }
            self.local.cli_exp = Tick::ETERNITY;
        }
        if self.req_exp.is_expired(now) && self.expire_request(now) {
            return true;
        }
        if self.srv_exp.is_expired(now) && self.core.srv_timer_live(&self.facts) && self.silent_side_ends(Which::Server) {
            return false;
        }
        self.core.expire_server(&self.facts, now)
    }

    /// `timeout client` is over while the request is held for its body: that is the end of the
    /// wait, as its own time limit is (`http_wait_for_msg_body`), and the request is answered
    /// for it by the pass that resumes its rules. Not a wait for the handshake of early data.
    #[cold]
    #[inline(never)]
    fn expire_body_wait(&mut self, now: Tick) -> bool {
        if self.early_pending() {
            return false;
        }
        let Some(txn) = self.core.strm.txn.as_mut().filter(|t| !t.local) else { return false };
        let Some(wait) = txn.body_wait.as_mut().filter(|w| !w.tarpit && !w.inspect && !w.resolve) else { return false };
        wait.deadline = now;
        txn.wait_client_gone = true;
        // The next `timeout client` is that of the answer, and of the body still to come.
        self.arm_client(now);
        true
    }

    /// `timeout client` is over in `mode tcp` while a server is being connected to, for a client
    /// that sent nothing: it is taken as done sending, and the attempts go on (`sc_abort` of the
    /// client's side; measured on HAProxy 3.6-dev1, T704). The stream is logged `cC` however it
    /// ends: a server that answers is still heard. In the queue the same goes for a client that
    /// sent something, logged `cQ`; one that sent nothing is let go there.
    #[cold]
    #[inline(never)]
    fn expire_silent_client(&mut self) -> bool {
        let queued = self.core.queue.is_some();
        if self.facts.mode == Mode::Http || !(queued || self.core.srv_state == ScState::Connecting) {
            return false;
        }
        self.core.strm.log.term.get_or_insert(if queued { *b"cQ" } else { *b"cC" });
        if queued && self.core.req.is_empty() {
            return false;
        }
        self.local.cli_exp = Tick::ETERNITY;
        self.cli_state = ScState::ShutR;
        true
    }

    /// Bytes the stream's limits hold are no one's silence: a client's or a server's timeout
    /// that ends meanwhile starts again. The server owes its answer to a request that is all
    /// here, held or not, and in TCP mode whatever is held of the client's (measured on
    /// `HAProxy` 3.6, T701).
    #[cold]
    #[inline(never)]
    fn bwlim_timers(&mut self, now: Tick) {
        let (up, down) = (self.core.bwlim_held(false), self.core.bwlim_held(true));
        if (up || down) && self.local.cli_exp.is_expired(now) {
            self.arm_client(now);
        }
        let more = || {
            let mut req = self.core.bwlim_msg(false, self.facts.mode).filter(|_| self.facts.mode == Mode::Http);
            req.as_mut().is_some_and(|m| {
                m.advance(self.req.readable());
                !m.is_done()
            })
        };
        if self.srv_exp.is_expired(now) && (down || up && more()) {
            self.arm_server(now);
        }
        if let Some(r) = self.core.rare.as_mut() {
            r.bwlim.expire(now);
        }
    }

    /// `timeout http-request` is over: if the head is still not complete, that is the
    /// client's timeout, `408` and all. Whether it fired.
    fn expire_request(&mut self, now: Tick) -> bool {
        self.req_exp = Tick::ETERNITY;
        // Armed before the connection was known to be HTTP/2: its waits are its own now.
        if self.h2_ctx.is_some() {
            return false;
        }
        if self.h2_preface_pending() {
            // One whose preface came in part is a mux idle since: this is the first of its two
            // waits, `timeout client` the next (`h2_timeout_task`, T704).
            if !self.req.is_empty() && !self.flags.has(sess_flags::H2_IDLE_GOAWAY) {
                self.flags.set(sess_flags::H2_IDLE_GOAWAY);
                self.arm_client(now);
            }
            return false;
        }
        let live = (self.head_pending() || self.idle_wait()) && self.cli_timer_live();
        self.req_idle = false;
        live.then(|| {
            self.cli_state = ScState::Error;
            self.ending.get_or_insert(Ending::Timeout(Which::Client));
        })
        .is_some()
    }

    /// The request, or what was read of it, is early data, and the handshake that proves its
    /// client is not done: that of the connection, or of the HTTP/3 one the stream is on.
    #[must_use]
    #[inline]
    pub fn early_pending(&self) -> bool {
        self.cli_xprt.early_pending() || self.h3_early_pending()
    }

    #[inline]
    fn h3_early_pending(&self) -> bool {
        self.h2_child().is_some_and(|c| c.tls.as_deref().is_some_and(|i| i.early_pending))
    }

    /// [`StreamCore::cli_timer_live`], with what the HTTP/2 mux owes it read here: whether this
    /// connection's streams are attached, and whether the mux holds output for the client.
    #[inline]
    fn cli_timer_live(&self) -> bool {
        let owner_busy = self.h2_owner().is_some_and(|o| !o.children.is_empty());
        self.core.cli_timer_live(&self.facts, owner_busy, self.mux_pending_output())
            // A whole request held by `wait-for-handshake`, or the answer to a refused one: the
            // client owes its `Finished`.
            || (self.cli_xprt.early_pending()
                && (self.has_pending_output() || self.strm.txn.as_ref().is_some_and(|t| t.body_wait.is_some_and(|w| !w.tarpit && !w.inspect))))
            || (self.strm.txn.as_ref().is_some_and(|t| t.body_wait.is_some_and(|w| !w.tarpit && !w.inspect)) && self.h3_early_pending())
    }

    /// The earliest deadline across both sides, for the scheduler's wait queue.
    #[must_use]
    pub fn next_expiry(&self) -> Tick {
        let mut exp = self.local.cli_exp.earliest(self.req_exp).earliest(self.srv_exp).earliest(self.conn_exp).earliest(self.retry_after).earliest(self.srv_park_exp);
        if let Some(d) = self.queue.deadline() {
            exp = exp.earliest(d);
        }
        if self.local.inspect_exp.is_set() && (!self.flags.has(sess_flags::TCP_INSPECT_DONE) || self.flags.has(sess_flags::BE_INSPECT)) {
            exp = exp.earliest(self.local.inspect_exp);
        }
        if let Some(r) = self.res_inspect.as_ref().filter(|r| r.pending && r.exp.is_set()) {
            exp = exp.earliest(r.exp);
        }
        // A request held for its body (`wait-for-body`) answers 408 when the time is up.
        if let Some(wait) = self.strm.txn.as_ref().and_then(|t| t.body_wait) {
            exp = exp.earliest(wait.deadline);
        }
        if self.core.rare.is_some() {
            exp = exp.earliest(self.core.bwlim_wake());
        }
        // So is a response, held for its body: `504`.
        if let Some(wait) = self.strm.txn.as_ref().and_then(|t| t.rsp_wait) {
            exp = exp.earliest(wait.deadline);
        }
        exp
    }

    /// What each side needs from the poller ([`Self::cli_want`], [`Self::srv_want`]).
    ///
    /// Derived from buffer occupancy, which is what makes backpressure work: a full
    /// request buffer stops us asking for client readability, the client's socket
    /// buffer fills, and TCP slows the sender.
    #[must_use]
    pub fn interests(&self) -> (Want, Want) {
        (self.cli_want(), self.srv_want())
    }

    /// What the client side needs from the poller. Derived only for a stream with a client
    /// socket: an HTTP/2 or HTTP/3 stream's is its owner's (T599).
    #[must_use]
    #[inline]
    pub fn cli_want(&self) -> Want {
        // An HTTP/2 client is written only what is framed in `tx_buf`: the response in
        // `rep` goes there as the flow-control windows allow (`h2_forward_response`), and
        // what they hold back cannot be written. Counting it asked the level-triggered
        // poller for writability with nothing to write, and a client whose window stayed
        // at 0 had a core spin on EPOLLOUT (T248). A `WINDOW_UPDATE` arrives as a read.
        let has_pending = if self.h2_ctx.is_some() {
            self.pending_resp.as_deref().is_some_and(PendingOut::has_output)
                || self.h2_ctx.as_ref().is_some_and(|h| h.tx_consumed < h.tx_buf.len())
        } else {
            self.has_pending_output()
        };
        // A response to a request in early data cannot be written before the client's `Finished`
        // is read: polling a writable socket for it would spin.
        // That is read by the write, also of an answer after which no request is (`fail_request`).
        let finished_due = has_pending && self.cli_xprt.early_pending();
        let writable = has_pending && !finished_due && !(self.core.rare.is_some() && self.core.bwlim_held(true));
        // `cli_xprt.wants_write()` is the TLS term. A handshake is mostly the server
        // talking, and the condition below it -- "we have a response queued" -- is false
        // throughout one, so without this the connection is never polled for writability
        // and the handshake never finishes. It is always false for a plaintext session.
        Want {
            // An HTTP/2 demux that is held reads nothing (`H2MuxContext::wants_input`): asked
            // for readability then, the level-triggered poller woke the session for the
            // bytes left in the socket over and over, a core spinning (T235).
            read: (self.cli_state.can_read() && !self.req.is_full() && self.h2_ctx.as_ref().is_none_or(|h| h.wants_input()))
                || (finished_due && self.cli_state.can_write()),
            write: self.cli_state.can_write() && (writable || self.cli_xprt.wants_write()),
        }
    }

    /// The server connection is to be read: while the server may send, and for the frames an
    /// h2 tunnel's request side needs once the server ended its own (T548).
    #[inline]
    fn srv_side_reads(&self) -> bool {
        self.srv_state.can_read() || (self.srv_state == ScState::ShutR && self.srv_xprt.in_h2_tunnel())
    }

    /// What the server side needs from the poller.
    #[must_use]
    #[inline]
    pub fn srv_want(&self) -> Want {
        match self.srv_state {
            ScState::Connecting => Want {
                read: false,
                write: true,
            },
            ScState::Ready | ScState::Established | ScState::ShutR | ScState::ShutW => {
                if self.socks4_active() {
                    // A tunnel in flight wants only its own bytes: the unsent request
                    // (the `SOCKS4_SEND` bit), the unread reply (the `SOCKS4_RECV` bit).
                    Want {
                        read: self.flags.has(sess_flags::SOCKS4_RECV),
                        write: self.flags.has(sess_flags::SOCKS4_SEND),
                    }
                } else {
                    Want {
                        read: self.srv_side_reads() && !self.rep.is_full() && self.reads_server(),
                        write: self.srv_state.can_write()
                            && ((self.req_window() > 0 && !self.srv_xprt.send_blocked() && !(self.core.rare.is_some() && self.core.bwlim_held(false)))
                                || self.srv_xprt.wants_write()),
                    }
                }
            }
            _ => Want::default(),
        }
    }
}

#[must_use]
pub fn find_eoh(buf: &[u8]) -> Option<(usize, usize)> {
    // Each end starts with a CR or an LF: the bytes before the next one are passed over.
    let mut i = 0;
    while let Some(n) = memchr::memchr2(b'\r', b'\n', &buf[i..]) {
        i += n;
        let rest = &buf[i..];
        if rest.starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        // A line ended by a bare LF, then the blank line as CRLF: HAProxy ends the head
        // there, and what follows is the next request (T291).
        if rest.starts_with(b"\n\r\n") {
            return Some((i, 3));
        }
        if rest.starts_with(b"\n\n") || rest.starts_with(b"\r\r") {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

/// [`find_eoh`] a byte at a time.
#[cfg(test)]
fn find_eoh_bytewise(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if i + 3 <= buf.len() && &buf[i..i + 3] == b"\n\r\n" {
            return Some((i, 3));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\r\r" {
            return Some((i, 2));
        }
    }
    None
}

#[must_use]
pub fn format_log_fmt(fmt: &str, client_addr: Option<SocketAddr>, elapsed_ms: u64) -> String {
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            if let Some(&next) = chars.peek() {
                match next {
                    'c' => {
                        chars.next();
                        if let Some(&sub) = chars.peek() {
                            if sub == 'i' {
                                chars.next();
                                if let Some(sa) = client_addr {
                                    out.push_str(&sa.ip().to_string());
                                }
                            } else if sub == 'p' {
                                chars.next();
                                if let Some(sa) = client_addr {
                                    out.push_str(&sa.port().to_string());
                                }
                            } else {
                                out.push('%');
                                out.push('c');
                            }
                        } else {
                            out.push('%');
                            out.push('c');
                        }
                    }
                    'T' => {
                        chars.next();
                        if let Some(&sub) = chars.peek() {
                            if sub == 'r' {
                                chars.next();
                                out.push_str(&elapsed_ms.to_string());
                            } else {
                                out.push('%');
                                out.push('T');
                            }
                        } else {
                            out.push('%');
                            out.push('T');
                        }
                    }
                    '%' => {
                        chars.next();
                        out.push('%');
                    }
                    other => {
                        out.push('%');
                        chars.next();
                        out.push(other);
                    }
                }
            } else {
                out.push('%');
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn modify_http_headers<F>(hdr_str: &str, mut transform: F) -> String
where
    F: FnMut(&str, &mut Vec<(String, String)>),
{
    let use_crlf = hdr_str.contains("\r\n");
    let line_sep = if use_crlf { "\r\n" } else { "\n" };

    let (first_line, rest) = match hdr_str.split_once(line_sep) {
        Some((fl, r)) => (fl, r),
        None => (hdr_str, ""),
    };

    let mut headers = Vec::new();
    for line in rest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    transform(first_line, &mut headers);

    let mut out = String::with_capacity(hdr_str.len() + 64);
    out.push_str(first_line);
    out.push_str("\r\n");
    for (k, v) in headers {
        out.push_str(&k);
        out.push_str(": ");
        out.push_str(&v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

#[must_use]
pub fn apply_set_header(hdr_str: &str, name: &str, val: &str) -> String {
    modify_http_headers(hdr_str, |_first_line, headers| {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.to_string(), val.to_string()));
    })
}

#[must_use]
pub fn apply_add_header(hdr_str: &str, name: &str, val: &str) -> String {
    modify_http_headers(hdr_str, |_first_line, headers| {
        headers.push((name.to_string(), val.to_string()));
    })
}

#[must_use]
pub fn apply_del_header(hdr_str: &str, name: &str) -> String {
    modify_http_headers(hdr_str, |_first_line, headers| {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclEvalResult {
    Matched,
    NotMatched,
    MissingData,
}

/// Whether `expr` reads the HTTP request (`smp_prefetch_htx`).
pub(crate) fn reads_http_head(expr: &Expr) -> bool {
    matches!(expr.fetch_name.as_str(), "method" | "req.ver" | "req_ver") || crate::rule_exprs::request_part(&expr.fetch_name, false).is_some()
}

/// Whether `expr` reads the HTTP request and `req_bytes`, received by a TCP proxy, do not hold
/// all of its head yet.
pub(crate) fn waits_for_http_head(expr: &Expr, req_bytes: &[u8]) -> bool {
    reads_http_head(expr) && alcyon_sample::raw_http_head_may_come(req_bytes)
}

/// Whether the sample of `expr` may be another when more data comes: it is one `HAProxy` flags
/// `SMP_F_MAY_CHANGE`, or is missing for want of data.
pub(crate) fn may_change_with_more(expr: &Expr, ctx: &SampleContext, req_bytes: &[u8]) -> bool {
    match expr.fetch_name.as_str() {
        // No sample until the rules cannot wait any longer; `smp_fetch_len` always sets the flag.
        "wait_end" | "req.len" | "req_len" => true,
        // `src/payload.c`: these read the raw request, which only a TCP stream has.
        _ if ctx.raw_req.is_none() => false,
        "req.payload" | "payload" => payload_may_change(expr, req_bytes),
        "req.proto_http" | "req_proto_http" => alcyon_sample::raw_http_head_may_come(req_bytes),
        fetch => alcyon_sample::raw_may_change(fetch, &expr.fetch_args, req_bytes) == Some(true) || waits_for_http_head(expr, req_bytes),
    }
}

/// Whether the sample `req.payload` or `res.payload` takes of `data` may change with more of it:
/// `smp_fetch_payload` says so of a range not received whole and of one with no end. The FIX
/// converters decide it themselves from the message (`sample_conv_fix_is_valid`,
/// `sample_conv_fix_tag_value`): only one that needs more data may change.
pub(crate) fn payload_may_change(expr: &Expr, data: &[u8]) -> bool {
    use alcyon_sample::fix;
    let payload = match alcyon_sample::rawpayload::payload(data, &expr.fetch_args) {
        alcyon_sample::rawpayload::Raw::Found(payload) => payload,
        alcyon_sample::rawpayload::Raw::TooShort => return true,
        alcyon_sample::rawpayload::Raw::No => return false,
    };
    match expr.converters.first().map(|(name, args)| (name.as_str(), args)) {
        Some(("fix_is_valid", _)) => fix::validate_message(payload) == fix::Validity::NeedMoreData,
        Some(("fix_tag_value", args)) => {
            let id = args.first().and_then(|a| fix::tag_id(a.trim()));
            id.is_some_and(|id| fix::tag_value(payload, id) == fix::TagValue::NeedMoreData)
        }
        _ => expr.fetch_args.get(1).is_none_or(|len| len.trim() == "0"),
    }
}

/// An ACL term already resolved to its expression (a condition compiled at load,
/// [`crate::rule_compiled::Cond::eval_extended`]), as `acl_exec_cond` (`src/acl.c`) judges it:
/// one line that matches decides, else one whose sample may still change makes the term a miss
/// while the rules can wait.
pub(crate) fn eval_expr_extended(expr: &Expr, negated: bool, registry: &Registry, ctx: &SampleContext, req_bytes: &[u8], can_wait: bool) -> AclEvalResult {
    let mut miss = false;
    let mut hit = false;
    for line in std::iter::once(expr).chain(&expr.alternates) {
        // `wait_end` has no sample while the rules can wait.
        if !(can_wait && line.fetch_name == "wait_end") && line.eval_line(registry, ctx) {
            hit = true;
            break;
        }
        miss |= can_wait && may_change_with_more(line, ctx, req_bytes);
    }
    if !hit && miss {
        AclEvalResult::MissingData
    } else if hit != negated {
        AclEvalResult::Matched
    } else {
        AclEvalResult::NotMatched
    }
}

/// `acl_exec_cond` (src/acl.c): within an alternative the first term that fails or is missing
/// data decides, and the terms after it are not looked at; across alternatives a passing one
/// passes and a miss leaves the condition a miss. `unless` inverts pass and fail; a miss stays a miss.
///
/// The alternatives are `suites`; the condition is an `if` when `is_if`, else an `unless`.
pub(crate) fn combine_suites<'t, T: 't>(
    is_if: bool,
    suites: impl Iterator<Item = &'t [T]>,
    mut term: impl FnMut(&T) -> AclEvalResult,
) -> AclEvalResult {
    let mut any_missing = false;
    let mut passed = false;
    // An alternative with no term in it (`if` and nothing, `if !`, a trailing `||`) is not
    // one: `HAProxy` builds no suite for it, so `if` is false and `unless` true when none
    // is left (measured: `http-request deny if` lets the request through).
    for suite in suites.filter(|s| !s.is_empty()) {
        let mut suite_res = AclEvalResult::Matched;
        for t in suite {
            match term(t) {
                AclEvalResult::NotMatched => {
                    suite_res = AclEvalResult::NotMatched;
                    break;
                }
                AclEvalResult::MissingData => {
                    suite_res = AclEvalResult::MissingData;
                    break;
                }
                AclEvalResult::Matched => {}
            }
        }
        match suite_res {
            AclEvalResult::Matched => {
                passed = true;
                break;
            }
            AclEvalResult::MissingData => any_missing = true,
            AclEvalResult::NotMatched => {}
        }
    }
    if passed {
        if is_if { AclEvalResult::Matched } else { AclEvalResult::NotMatched }
    } else if any_missing {
        AclEvalResult::MissingData
    } else if is_if {
        AclEvalResult::NotMatched
    } else {
        AclEvalResult::Matched
    }
}

/// The request line an HTTP/3 request is logged with: `HAProxy` keeps the absolute URI the
/// `:scheme` and `:authority` pseudo-headers make, and the version `HTTP/3.0`
/// (`"GET https://localhost:8443/ HTTP/3.0"`). The relay hands the engine an origin-form
/// HTTP/1.1 line, with `:authority` as `host`.
fn h3_log_line(line: &str, host: Option<&str>) -> String {
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(uri)) = (parts.next(), parts.next()) else {
        return line.to_string();
    };
    match host {
        Some(host) if uri.starts_with('/') => format!("{method} https://{host}{uri} HTTP/3.0"),
        _ => format!("{method} {uri} HTTP/3.0"),
    }
}

#[cfg(test)]
    use super::*;

    /// S3: a request that leaves the queue gives its box to the `pendconn` pool, the next one
    /// takes it, and the thread's list of waiting requests follows.
    #[test]
    fn a_queue_slot_reuses_the_pooled_box_and_leaves_the_list() {
        let stats = Arc::new(vec![crate::engine::ProxyStats::default()]);
        let mut slot = QueueSlot::default();
        assert!(!slot.leave() && slot.deadline().is_none() && !QueueWait::any());
        assert_eq!(slot.enter(alcyon_sched::TaskRef(1), 0, None, stats.clone(), None, false, false, Tick::ETERNITY, true), 1);
        assert!(slot.is_some() && QueueWait::any());
        assert_eq!(PENDCONN.local_count(), 0);
        assert!(slot.leave());
        assert!(!QueueWait::any());
        assert_eq!(PENDCONN.local_count(), 1, "the box went back to the pool");
        assert_eq!(slot.enter(alcyon_sched::TaskRef(2), 0, None, stats.clone(), None, false, false, Tick::ETERNITY, true), 1, "the queue length went down with the first");
        assert_eq!(PENDCONN.local_count(), 0, "the box came from the pool");
        drop(slot);
        assert!(!QueueWait::any());
        assert_eq!(PENDCONN.local_count(), 1);
        // A box that is in no queue (never used) is given back as it is: nothing to leave.
        PENDCONN.give(QueueWait::blank());
        assert_eq!(PENDCONN.local_count(), 2);
    }

mod tests {
    use super::sess_flags;
    use super::TrackedSc;
    use alcyon_stick_table::entry::StickKey;
    use std::net::Ipv4Addr;

    fn stick_key() -> alcyon_stick_table::KeyBytes {
        StickKey::Ip(Ipv4Addr::new(127, 0, 0, 1).into()).encode_cut(32)
    }

    #[test]
    fn tracked_sc_overflow_iter_and_clear() {
        let mut t = super::TrackedScInner::default();
        assert!(t.is_empty());
        t.set(3, Some((7, stick_key(), None)));
        t.set(9, Some((8, stick_key(), None)));
        t.set(0, Some((1, stick_key(), None)));
        assert!(!t.is_empty());
        let slots: Vec<usize> = t.iter().map(|(s, _)| s).collect();
        assert_eq!(slots, vec![0, 3, 9]);
        let slots: Vec<usize> = t.iter_mut().map(|(s, _)| s).collect();
        assert_eq!(slots, vec![0, 3, 9]);
        t.set(3, None);
        assert_eq!(t.get(3), None);
        assert_eq!(t.get(9), Some(&(8, stick_key(), None)));
        t.clear();
        assert!(t.is_empty());
        assert_eq!(t.get(9), None);
    }

    /// T436: `ReqText` keeps its buffer across `reset`, so the next request's text fits without
    /// a new allocation; `set_opt(None)` clears it as `reset` does.
    #[test]
    fn req_text_reuses_its_buffer() {
        let mut t = super::ReqText::default();
        assert_eq!(t.as_deref(), None);
        t.set("/a/longer/path");
        let cap = t.buf.capacity();
        t.reset();
        assert_eq!(t.as_deref(), None);
        t.set_opt(Some("/short"));
        assert_eq!((t.as_deref(), t.buf.capacity()), (Some("/short"), cap));
        t.set_opt(None);
        assert_eq!(t.as_deref(), None);
    }

    /// `bc_err` builds the `bc_err`/`bc_err_str` pair the oracle prints for a plain
    /// (non-TLS) connection. Runtime call: the table in `proxy.rs` evaluates it at compile
    /// time, where no coverage is counted. No oracle value: the arguments are made up here (the real
    /// table is pinned by the bc_err tests of the integration suite).
    #[test]
    fn bc_err_builds_a_plain_connection_error() {
        let e = super::bc_err(47, "EREFUSED", "ECONNREFUSED returned by OS");
        assert_eq!((e.code, e.name, e.text), (47, "EREFUSED", "ECONNREFUSED returned by OS"));
        assert!(!e.tls && e.ssl_code == 0 && e.ssl_text.is_none());
        assert_eq!(super::BC_CONNECTED.text, "Success");
        assert_eq!(super::bc_socks4(crate::socks4::Fail::Send).code, 39);
        assert_eq!(super::bc_socks4(crate::socks4::Fail::Recv).code, 40);
        assert_eq!(super::bc_socks4(crate::socks4::Fail::Deny).code, 41);
        assert_eq!(super::bc_socks4(crate::socks4::Fail::Abort).code, 42);
    }

    /// A stream of an HTTP/2 connection has no socket of its own (T280): reads and writes
    /// on its client side find nothing to do, its owner moves its bytes.
    #[test]
    fn an_h2_streams_client_side_reads_and_writes_nothing() {
        let (mut x, side) = (super::ClientXprt::Plain, super::ClientSide::H2Child);
        assert!(matches!(side.recv(&mut x, &mut [0u8; 8]), Ok(super::Io::WouldBlock)));
        assert!(matches!(side.send(&mut x, b"x"), Ok(super::Io::WouldBlock)));
        side.shutdown_read();
    }

    /// T433: heads long enough for a vectorised search, with their line ends anywhere.
    #[test]
    fn find_eoh_finds_the_same_end_in_long_heads() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..20_000 {
            let len = (next() % 200) as usize;
            let rare = 1 + next() % 40;
            let buf: Vec<u8> = (0..len)
                .map(|_| match next() % (rare * 2 + 2) {
                    0 => b'\r',
                    1 => b'\n',
                    _ => b"GET /x: Host\t"[(next() % 13) as usize],
                })
                .collect();
            assert_eq!(super::find_eoh(&buf), super::find_eoh_bytewise(&buf), "{buf:?}");
            for tail in [&b"\r\n\r\n"[..], b"\n\n", b"\n\r\n", b"\r\r", b"\r\n\r"] {
                let mut b = buf.clone();
                b.extend_from_slice(tail);
                b.extend_from_slice(b"body body body body body body body");
                assert_eq!(super::find_eoh(&b), super::find_eoh_bytewise(&b), "{b:?}");
            }
        }
    }

    /// Every string of up to eight bytes out of `a`, CR and LF.
    #[test]
    fn find_eoh_skips_to_line_ends_and_finds_the_same_end() {
        for len in 0..=8u32 {
            for mut code in 0..3usize.pow(len) {
                let mut buf = Vec::new();
                for _ in 0..len {
                    buf.push(b"a\r\n"[code % 3]);
                    code /= 3;
                }
                assert_eq!(super::find_eoh(&buf), super::find_eoh_bytewise(&buf), "{buf:?}");
            }
        }
    }
    use super::{h3_log_line, H2ReqBody};
    use crate::h2_bridge::pump_h2_body;
    use crate::buf::Buf;
    use alcyon_proto::htx::{Htx, HtxBlock};

    /// Pumps until the body is done, taking out what each pass wrote.
    fn pump_all(msg: &mut Htx, st: &mut H2ReqBody, req: &mut Buf, out: &mut Vec<u8>) {
        for _ in 0..64 {
            if st.done {
                break;
            }
            pump_h2_body(msg, st, req);
            out.extend_from_slice(req.readable());
            let n = req.readable().len();
            req.consume(n);
        }
        assert!(st.done, "the body never finished: {st:?}");
    }

    /// A chunk's size in upper-case hex, as `HAProxy` writes it (`1E` for a 30-byte body
    /// from an HTTP/2 client with no length, 3.5-dev8; T302).
    #[test]
    fn an_h2_request_chunk_size_is_upper_case_hex() {
        let mut msg = Htx::new();
        msg.push(HtxBlock::Eoh);
        msg.push(HtxBlock::Data(b"0123456789abcdefghij0123456789".to_vec()));
        msg.push(HtxBlock::Eom);
        let mut st = H2ReqBody { chunked: true, ..H2ReqBody::default() };
        let mut req = Buf::with_capacity(64);
        let mut out = Vec::new();
        pump_all(&mut msg, &mut st, &mut req, &mut out);
        assert_eq!(out, b"1E\r\n0123456789abcdefghij0123456789\r\n0\r\n\r\n");
    }

    /// A body bigger than the room left goes out a piece at a time, as chunks when there
    /// is no length; empty DATA frames and blocks that are not body are passed over, and the
    /// last chunk waits until it fits.
    #[test]
    fn an_h2_request_body_is_pumped_in_pieces_that_fit() {
        let mut msg = Htx::new();
        msg.push(HtxBlock::Eoh);
        msg.push(HtxBlock::Data(Vec::new()));
        msg.push(HtxBlock::Data(b"abcdefghij".to_vec()));
        msg.push(HtxBlock::Eom);

        let mut st = H2ReqBody { chunked: true, ..H2ReqBody::default() };
        let mut req = Buf::with_capacity(16);
        let mut out = Vec::new();
        pump_all(&mut msg.clone(), &mut st, &mut req, &mut out);
        assert_eq!(out, b"4\r\nabcd\r\n4\r\nefgh\r\n2\r\nij\r\n0\r\n\r\n");

        let mut st = H2ReqBody::default();
        let mut req = Buf::with_capacity(4);
        let mut out = Vec::new();
        pump_all(&mut msg.clone(), &mut st, &mut req, &mut out);
        assert_eq!(out, b"abcdefghij");
    }

    /// A turn ends once it has moved two buffers, with a run asked for to go on: the other
    /// sessions of the thread wait for the whole turn, and 16 buffers of a large response
    /// held every small request next to it. A small response is still done in one turn.
    #[test]
    fn a_turn_moves_two_buffers_and_asks_for_the_next() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let now = alcyon_sched::Tick(1000);
        for (size, turns) in [(100_000usize, 2..), (4_000, 1..)] {
            let (cli, mut client) = UnixStream::pair().expect("pair");
            let (srv, mut server) = UnixStream::pair().expect("pair");
            for s in [&cli, &srv, &client] {
                s.set_nonblocking(true).expect("nonblocking");
            }
            // A UNIX socket's default buffer holds less than the response on a BSD.
            for s in [&cli, &client, &srv, &server] {
                rustix::net::sockopt::set_socket_send_buffer_size(s, 200_000).expect("SO_SNDBUF");
                rustix::net::sockopt::set_socket_recv_buffer_size(s, 200_000).expect("SO_RCVBUF");
            }
            let mut s = super::TcpSession::new_with_mode(super::ClientSide::Fd(cli.into()), super::Mode::Tcp, Vec::new(), Vec::new(), super::Timeouts::default(), 0, now);
            s.attach_server(srv.into(), now);
            s.server_connected(now);
            // All of it fits the sockets' buffers: nothing but the turn's end holds it back.
            server.write_all(&vec![b'r'; size]).expect("the response");
            let (mut got, mut runs, mut buf) = (0, 0, vec![0u8; 1 << 18]);
            while got < size {
                s.process(now).expect("process");
                runs += 1;
                let n = client.read(&mut buf).expect("a turn moves something");
                assert!(n <= 2 * s.facts.bufsize, "turn {runs} moved {n} bytes");
                got += n;
                assert!(got == size || s.wants_rerun(), "{got} of {size} bytes moved, and nothing runs the session again");
            }
            assert!(turns.contains(&runs), "{size} bytes took {runs} turns");
            assert!(size > 10_000 || (runs == 1 && !s.wants_rerun()), "a small response is one turn: {runs}");
        }
    }

    /// T221: `process` stops after 16 passes, so a pass cannot be driven forever by a peer.
    /// An HTTP/2 request body held in the stream's message is moved on only by a pass; when
    /// the passes run out with body still held, the server-bound buffer emptied and the
    /// client's socket drained, no socket event is coming, and the session must ask to be
    /// run again. It did not: the upload stalled until `timeout client` (1 in ~150 runs of
    /// `h2_large_request_body` under load). Since each stream has an entry of its own
    /// (T280), the connection's owner moves the body into the stream's `req` once per run
    /// and runs the stream when it did; the stream runs its owner after each of its runs.
    /// Neither may be left with body held and nothing to run either.
    #[test]
    fn an_h2_body_left_when_the_passes_run_out_runs_the_session_again() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let frame = |kind: u8, flags: u8, sid: u32, pl: &[u8]| {
            let len = pl.len() as u32;
            let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
            f.extend_from_slice(&sid.to_be_bytes());
            f.extend_from_slice(pl);
            f
        };
        let body_len = 1_000_000usize;
        let mut head = Vec::new();
        for (n, v) in [(":method", "POST"), (":scheme", "http"), (":authority", "x"), (":path", "/up"), ("content-length", &body_len.to_string())] {
            head.extend_from_slice(&[0, n.len() as u8]);
            head.extend_from_slice(n.as_bytes());
            head.push(v.len() as u8);
            head.extend_from_slice(v.as_bytes());
        }
        let (cli, mut client) = UnixStream::pair().expect("pair");
        cli.set_nonblocking(true).expect("nonblocking");
        client.write_all(super::H2_CONN_PREFACE).expect("preface");
        client.write_all(&frame(4, 0, 0, &[])).expect("settings");
        client.write_all(&frame(1, 4, 1, &head)).expect("headers");
        let mut o = super::TcpSession::new_with_mode(super::ClientSide::Fd(cli.into()), super::Mode::Http, Vec::new(), Vec::new(), super::Timeouts::default(), 0, alcyon_sched::Tick(1000));
        o.cli_cant_recv = false;
        o.process(alcyon_sched::Tick(1000)).expect("process");
        let d = crate::h2_bridge::dispatch_next(o.h2_ctx.as_deref_mut().expect("h2"), false).expect("the request is dispatched");
        let mut s = super::TcpSession::h2_child_of(&mut o, (0, alcyon_sched::TaskRef::NONE), d.stream);
        let (core, conn, h2_child) = s.split_core_conn_h2();
        crate::h2_bridge::start_request(core, conn, h2_child, d);
        // The send writes the head (X4); this test goes there without the engine.
        let (core, _, h2_child) = s.split_core_conn_h2();
        assert!(crate::h2_bridge::write_pending_head(core, h2_child.map(|c| &mut c.stream), false, None));
        assert_eq!(s.h2_active().map(|a| a.id), Some(1), "the stream is the child's");
        s.strm.txn.as_mut().expect("txn").req_rules_done = true;

        // The body, as the mux would have stored it from DATA frames: more than 16 passes
        // move on (one buffer each), so the passes run out before it is all gone.
        let h2 = o.h2_ctx.as_mut().expect("h2");
        let st = h2.streams.get_mut(&1).expect("stream");
        for _ in 0..body_len / 10_000 {
            st.rx_htx.push(HtxBlock::Data(vec![b'b'; 10_000]));
        }
        st.rx_htx.push(HtxBlock::Eom);

        // A server that reads everything at once.
        let (srv, mut server) = UnixStream::pair().expect("pair");
        srv.set_nonblocking(true).expect("nonblocking");
        let reader = std::thread::spawn(move || {
            let mut got = 0usize;
            let mut buf = vec![0u8; 1 << 16];
            while let Ok(n) = server.read(&mut buf) {
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        });
        s.attach_server(srv.into(), alcyon_sched::Tick(1000));
        s.server_connected(alcyon_sched::Tick(1000));

        // Run the two as the engine does: the stream, then its owner, which every run of the
        // stream wakes (it moves the body on into the room the run made); then the stream
        // again only if the owner moved something, on a socket event (the server writable
        // while `req` holds bytes; the client has nothing more to send) or when it asks to
        // be. (The owner's pass was modelled before the stream's run, not after it: a run
        // that drained a `req` the pass had found full ended with nothing "to run it", while
        // the engine runs the owner after it -- 1 in ~8 runs failed, T300.)
        //
        // The socket event is the engine's: write interest as `interests` gives it
        // (`update_interests` registers it), and the run it brings comes when the server's
        // socket can take bytes, not at once. Running the stream again at once while the
        // reader thread had not drained the socket spun the 1000 runs through `EAGAIN`
        // with the body still held (1 in ~10 runs of the whole lib, most on busy cores).
        let done = |s: &super::TcpSession| s.h2_active().expect("served").body.done;
        for run in 0..1000 {
            s.process(alcyon_sched::Tick(1000)).expect("process");
            let moved = {
                let Some(super::H2Role::Child(ch)) = s.h2_role.as_deref_mut() else { panic!("a child") };
                crate::h2_bridge::pump_request_body(o.h2_ctx.as_deref_mut().expect("h2"), &mut ch.stream, &mut s.core.req).0
            };
            if done(&s) && s.req.is_empty() {
                break;
            }
            let srv_write_wanted = s.interests().1.write;
            let woken = moved || srv_write_wanted || s.wants_rerun();
            assert!(woken, "run {run}: {} body bytes moved on, the rest held with nothing to run the session again", s.h2_active().expect("served").body.consumed);
            // The socket event runs it: wait for the server's socket to take bytes, as the
            // poller does (at once when it can; the reader thread drains it).
            use rustix::event::{poll, PollFd, PollFlags};
            let mut fds = [PollFd::new(s.srv.as_ref().expect("the server's socket"), PollFlags::OUT)];
            assert_eq!(poll(&mut fds, 10_000).expect("poll"), 1, "run {run}: the server's socket never became writable");
        }
        assert!(done(&s), "the body was moved on whole");
        drop(s);
        assert!(reader.join().expect("reader") > body_len, "the server got the head and the body");
    }

    /// Found by T195: the DATA of an HTTP/2 request stayed in the stream's message after it
    /// was written towards the server, so a 50 MB upload was held whole until the stream
    /// ended. A block written out is released; what is still to go stays.
    #[test]
    fn a_forwarded_h2_body_is_released() {
        let mut msg = Htx::new();
        msg.push(HtxBlock::Eoh);
        msg.push(HtxBlock::Data(vec![b'x'; 100]));
        msg.push(HtxBlock::Data(vec![b'y'; 100]));
        let held = |m: &Htx| -> usize { m.blocks().iter().map(|b| if let HtxBlock::Data(d) = b { d.len() } else { 0 }).sum() };
        let mut st = H2ReqBody { cursor: 1, ..H2ReqBody::default() };
        let mut req = Buf::with_capacity(150);
        assert!(pump_h2_body(&mut msg, &mut st, &mut req));
        assert_eq!(req.readable().len(), 150);
        assert_eq!(held(&msg), 100, "the first block went out whole, the second in part");
        req.consume(150);
        assert!(pump_h2_body(&mut msg, &mut st, &mut req));
        assert_eq!(req.readable(), [b'y'; 50]);
        assert_eq!(held(&msg), 0);
    }

    /// An HTX grown past its class for a large request head is replaced, once the
    /// transaction is over, by an unallocated pooled one (T183): it does not stay at its
    /// size for the connection's idle time.
    #[test]
    fn a_grown_htx_is_released_with_the_transaction() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mut s = super::TcpSession::new(std::os::fd::OwnedFd::from(a), Default::default(), 0, alcyon_sched::Tick::ETERNITY);
        s.htx_reserve(20_000);
        assert_eq!(s.htx_buf.class(), crate::buf::BufClass::Custom);
        s.release_idle_buffers();
        assert_eq!(s.htx_buf.class(), crate::buf::BufClass::Standard);
        assert!(s.htx_buf.raw_slice().is_empty(), "the replacement holds no memory");
        // a pooled one that was used is emptied in place and keeps its class
        s.htx_buf.alloc_if_needed();
        assert!(!s.htx_buf.raw_slice().is_empty());
        s.release_idle_buffers();
        assert!(s.htx_buf.raw_slice().is_empty());
        assert_eq!(s.htx_buf.class(), crate::buf::BufClass::Standard);
        // an HTX still holding a message is kept
        s.htx_buf.alloc_if_needed();
        s.has_htx = true;
        s.release_idle_buffers();
        assert!(!s.htx_buf.raw_slice().is_empty());
    }

    /// The last chunk is not split: with less than its five bytes of room, nothing is
    /// written and the body is not done.
    #[test]
    fn the_last_chunk_waits_for_room() {
        let mut msg = Htx::new();
        msg.push(HtxBlock::Eom);
        let mut st = H2ReqBody { chunked: true, ..H2ReqBody::default() };
        let mut req = Buf::with_capacity(4);
        assert!(!pump_h2_body(&mut msg, &mut st, &mut req));
        assert!(!st.done);
        let mut req = Buf::with_capacity(16);
        assert!(pump_h2_body(&mut msg, &mut st, &mut req));
        assert_eq!(req.readable(), b"0\r\n\r\n");
    }

    /// Trailers follow the last chunk as `name: value` lines and a blank one, each written
    /// only when it fits; with a length they are dropped, and counted either way.
    #[test]
    fn trailers_are_written_when_they_fit_and_counted_either_way() {
        use alcyon_proto::htx::HeaderField;
        let mut msg = Htx::new();
        msg.push(HtxBlock::Eoh);
        msg.push(HtxBlock::Data(b"ab".to_vec()));
        msg.push(HtxBlock::Trailer(HeaderField { name: "x".into(), value: "y".into() }));
        msg.push(HtxBlock::Eot);
        msg.push(HtxBlock::Eom);
        for (cap, passes) in [(15, 2), (17, 2), (64, 1)] {
            let mut st = H2ReqBody { chunked: true, ..H2ReqBody::default() };
            let mut msg = msg.clone();
            let mut req = Buf::with_capacity(cap);
            let mut out = Vec::new();
            let mut n = 0;
            while !st.done {
                pump_h2_body(&mut msg, &mut st, &mut req);
                n += 1;
                out.extend_from_slice(req.readable());
                let len = req.readable().len();
                req.consume(len);
                assert!(n <= 5, "{st:?}");
            }
            assert_eq!(out, b"2\r\nab\r\n0\r\nx: y\r\n\r\n", "capacity {cap}");
            assert_eq!(n, passes, "capacity {cap}");
            assert_eq!(st.trailer_bytes, 3);
        }
        let mut st = H2ReqBody::default();
        let mut req = Buf::with_capacity(64);
        let mut out = Vec::new();
        pump_all(&mut msg.clone(), &mut st, &mut req, &mut out);
        assert_eq!(out, b"ab");
        assert_eq!(st.trailer_bytes, 3);
    }

    #[test]
    fn the_h3_log_line_is_absolute_when_it_can_be() {
        assert_eq!(h3_log_line("GET /a?b HTTP/1.1", Some("h:1")), "GET https://h:1/a?b HTTP/3.0");
        assert_eq!(h3_log_line("GET /a HTTP/1.1", None), "GET /a HTTP/3.0");
        assert_eq!(h3_log_line("OPTIONS * HTTP/1.1", Some("h")), "OPTIONS * HTTP/3.0");
        assert_eq!(h3_log_line("garbage", Some("h")), "garbage");
    }

    /// The rest of a local reply is output while bytes of it are left; a scrape begun with no box
    /// ready makes one, and one ended with no room on the free list drops it.
    #[test]
    fn pending_output_and_a_scrape_without_a_spare_box() {
        use super::PendingOut;
        assert!(PendingOut::Raw(vec![1, 2, 3], 1).has_output());
        assert!(!PendingOut::Raw(vec![1, 2, 3], 3).has_output());
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mut s = super::TcpSession::new(std::os::fd::OwnedFd::from(a), Default::default(), 0, alcyon_sched::Tick::ETERNITY);
        s.set_scrape(Some(crate::promex::Cursor::start()));
        assert!(s.scrape().is_some() && s.has_pending_output());
        s.set_scrape(None);
        assert!(s.scrape().is_none());
    }

    #[test]
    fn conn_view_reads_h1_h2_and_formats_debug() {
        use super::ConnView;
        use alcyon_sample::FrontConnState;
        let h1 = ConnView::H1 { glitches: 0 };
        assert_eq!(h1.nb_streams(), 1);
        assert_eq!(h1.max_concurrent_streams(), 1);
        assert_eq!(h1.glitches(), Some(0));
        let mut h2_ctx = alcyon_proto::mux_h2::H2MuxContext::new(alcyon_proto::ConnId(1), true);
        h2_ctx.max_concurrent_streams = 17;
        h2_ctx.glitch_count = 3;
        let mut st = alcyon_proto::mux_h2::H2StreamCtx::pooled(1, 65535, 65535).expect("h2s");
        st.state = alcyon_proto::h2::H2StreamState::Open;
        h2_ctx.streams.insert(1, st);
        let h2 = ConnView::H2(&h2_ctx);
        assert_eq!(h2.nb_streams(), 1);
        assert_eq!(h2.max_concurrent_streams(), 17);
        assert_eq!(h2.glitches(), Some(3));
        let fc_dyn: &dyn FrontConnState = &h2;
        assert_eq!(fc_dyn.nb_streams(), 1);
        assert!(format!("{fc_dyn:?}").contains("FrontConnState"));

        let h3_ctx = alcyon_proto::mux_h3::H3MuxContext::new();
        let h3 = ConnView::H3(&h3_ctx);
        assert_eq!(h3.nb_streams(), 0);
        assert_eq!(h3.max_concurrent_streams(), 100);
        assert_eq!(h3.glitches(), Some(0));

        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mut s = super::TcpSession::new(std::os::fd::OwnedFd::from(a), Default::default(), 0, alcyon_sched::Tick::ETERNITY);
        assert!(matches!(ConnView::from_conn(&s), Some(ConnView::H1 { .. })));
        s.h2_role = Some(Box::new(super::H2Role::Child(super::H2Child {
            owner: None,
            stream: super::H2ActiveStream { id: 1, body: Default::default(), chunk_out: false },
            late_trailers: None,
            rsp_head: None,
            reset: false,
            rst_code: None,
            finished: false,
            conn_end: None,
            owner_tx_pending: false,
            rst: None,
            goaway: None,
            tls: None,
            quic_ack: None,
            req_abs: Default::default(),
            owner_fd: None,
        })));
        assert!(ConnView::from_conn(&s).is_none());
    }

    #[test]
    fn cip_before_tls_handles_would_block_and_short_read() {
        use super::{CipError, Ending, Io, ScState};
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        use std::os::unix::net::UnixStream;

        let (a, _peer) = UnixStream::pair().expect("pair");
        let mut s = super::TcpSession::new(std::os::fd::OwnedFd::from(a), Default::default(), 0, alcyon_sched::Tick::ETERNITY);
        s.enable_accept_netscaler_cip(0x1234_5678);
        assert!(!s.read_cip_header_before_tls().expect("cant_recv"));
        s.cli_cant_recv = false;
        assert!(!s.read_cip_header_before_tls().expect("would_block"));
        assert_eq!(s.cip_state().and_then(|c| c.err), None);
        assert_ne!(s.cli_state, ScState::Error);

        let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1234));
        let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 80));
        assert!(!s.finish_cip_peek(Ok((src, dst, 52)), Io::Done(10)));
        assert_eq!(s.cip_state().and_then(|c| c.err), Some(CipError::Abort));
        assert_eq!(s.cli_state, ScState::Error);
        assert_eq!(s.ending, Some(Ending::Error));

        let (b, _peer2) = UnixStream::pair().expect("pair2");
        let mut s2 = super::TcpSession::new(std::os::fd::OwnedFd::from(b), Default::default(), 0, alcyon_sched::Tick::ETERNITY);
        s2.enable_accept_netscaler_cip(0x1234_5678);
        assert!(s2.finish_cip_peek(Ok((src, dst, 52)), Io::Done(52)));
        assert_eq!(s2.local.client_addr, Some(src));
        assert_eq!(s2.local.server_addr, Some(dst));
    }

    #[test]
    fn parse_netscaler_cip_ports_only_and_bounds() {
        use super::{parse_netscaler_cip, CipError};
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

        let magic = 0x1234_5678u32;
        let ports = [0x04u8, 0xd2, 0x00, 0x51]; // 1234 -> 81
        let make_ip4 = |ip_hl: u8| -> Vec<u8> {
            let mut v = vec![
                0x40 | (ip_hl & 0x0f),
                0x00,
                0x00,
                0x28,
                0x00,
                0x01,
                0x00,
                0x00,
                0x40,
                0x06,
                0x00,
                0x00,
                10,
                0,
                0,
                1,
                10,
                0,
                0,
                2,
            ];
            let target = usize::from(ip_hl) * 4;
            if target > 20 {
                v.resize(target, 0x01);
            }
            v
        };
        let ip6 = [
            0x60u8, 0x00, 0x00, 0x00, 0x00, 0x14, 0x06, 0x40,
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        let leg = |body: &[u8], trail: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&magic.to_be_bytes());
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(trail);
            out
        };
        let std = |body: &[u8], trail: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&magic.to_be_bytes());
            out.extend_from_slice(&[0u8; 6]);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(trail);
            out
        };

        let exp4 = (
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1234)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 81)),
        );
        let exp6 = (
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 1234, 0, 0)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2), 81, 0, 0)),
        );

        let mut b4 = make_ip4(5);
        b4.extend_from_slice(&ports);
        // Without trailing data: < 40 bytes total -> Truncated (matches HAProxy trash.data < 40).
        assert_eq!(parse_netscaler_cip(magic, &leg(&b4, &[])), Err(CipError::Truncated));
        assert_eq!(parse_netscaler_cip(magic, &std(&b4, &[])), Err(CipError::Truncated));
        // With trailing HTTP bytes (>= 40 total): accepted with consumed = line + 24.
        assert_eq!(parse_netscaler_cip(magic, &leg(&b4, b"GET / HTTP/1.1\r\n")), Ok((exp4.0, exp4.1, 32)));
        assert_eq!(parse_netscaler_cip(magic, &std(&b4, b"GET / HTTP/1.1\r\n")), Ok((exp4.0, exp4.1, 36)));

        // ip_hl = 15 (60-byte IPv4 header) + 4-byte ports = 64.
        let mut b4_15 = make_ip4(15);
        b4_15.extend_from_slice(&ports);
        assert_eq!(parse_netscaler_cip(magic, &leg(&b4_15, &[])), Ok((exp4.0, exp4.1, 72)));
        assert_eq!(parse_netscaler_cip(magic, &std(&b4_15, &[])), Ok((exp4.0, exp4.1, 76)));

        // IPv6 + 4-byte ports = 44.
        let mut b6 = ip6.to_vec();
        b6.extend_from_slice(&ports);
        assert_eq!(parse_netscaler_cip(magic, &std(&b6, &[])), Err(CipError::Truncated));
        assert_eq!(parse_netscaler_cip(magic, &leg(&b6, b"GET / HTTP/1.1\r\n")), Ok((exp6.0, exp6.1, 52)));
        assert_eq!(parse_netscaler_cip(magic, &std(&b6, b"GET / HTTP/1.1\r\n")), Ok((exp6.0, exp6.1, 56)));

        // Too-short announced header lengths (< ip_hl*4 + 4 / < 44) and ip_hl < 5 -> BadProto.
        let mut b4_23 = make_ip4(5);
        b4_23.extend_from_slice(&ports[..3]);
        assert_eq!(parse_netscaler_cip(magic, &leg(&b4_23, b"GET / HTTP/1.1\r\n")), Err(CipError::BadProto));
        assert_eq!(parse_netscaler_cip(magic, &std(&b4_23, b"GET / HTTP/1.1\r\n")), Err(CipError::BadProto));

        let mut b4_15_63 = make_ip4(15);
        b4_15_63.extend_from_slice(&ports[..3]);
        assert_eq!(parse_netscaler_cip(magic, &leg(&b4_15_63, b"GET /")), Err(CipError::BadProto));

        let mut b6_43 = ip6.to_vec();
        b6_43.extend_from_slice(&ports[..3]);
        assert_eq!(parse_netscaler_cip(magic, &std(&b6_43, b"GET / HTTP/1.1\r\n")), Err(CipError::BadProto));

        let mut b4_hl4 = make_ip4(4);
        b4_hl4.extend_from_slice(&ports);
        assert_eq!(parse_netscaler_cip(magic, &std(&b4_hl4, b"GET / HTTP/1.1\r\n")), Err(CipError::BadProto));
    }

    /// E3-2: `h2_child_done` never merges stream-level tracked slots back into the owner
    /// connection, and leaves the owner's own slots untouched.
    #[test]
    fn h2_child_done_does_not_merge_child_slots_to_owner() {
        use alcyon_stick_table::entry::StickKey;
        use std::net::Ipv4Addr;
        let key = StickKey::Ip(Ipv4Addr::new(127, 0, 0, 1).into()).encode_cut(32);
        let mut owner = super::TcpSession::new_with_mode(
            super::ClientSide::H2Child,
            super::Mode::Http,
            Vec::new(),
            Vec::new(),
            super::Timeouts::default(),
            0,
            alcyon_sched::Tick::ETERNITY,
        );
        let mut child = super::TcpSession::new_with_mode(
            super::ClientSide::H2Child,
            super::Mode::Http,
            Vec::new(),
            Vec::new(),
            super::Timeouts::default(),
            0,
            alcyon_sched::Tick::ETERNITY,
        );
        owner.tracked_sc.set(0, Some((5, key.clone(), None)));
        child.tracked_sc.set(1, Some((7, key.clone(), None)));
        child.tracked_sc.set(3, Some((8, key.clone(), None)));
        child.tracked_sc.set(100, Some((9, key.clone(), None)));
        owner.h2_child_done(&mut child, None, false);
        assert_eq!(owner.tracked_sc.get(0), Some(&(5, key.clone(), None)));
        assert!(owner.tracked_sc.get(1).is_none());
        assert!(owner.tracked_sc.get(3).is_none());
        assert!(owner.tracked_sc.get(100).is_none());
    }

    /// `TrackedScInner::clear` empties the slots and keeps an allocated overflow box for reuse,
    /// and `TrackedSc::clear` returns the outer box to `TRACKED_SC_POOL`.
    #[test]
    fn tracked_sc_clear_keeps_the_overflow_box() {
        use alcyon_stick_table::entry::StickKey;
        let mut t = super::TrackedScInner::default();
        t.set(3, Some((7, StickKey::Integer(1).encode_cut(32), None)));
        assert!(t.has_high());
        t.clear();
        assert!(t.get(3).is_none());
        assert!(t.has_high());
        t.set(2, Some((8, StickKey::Integer(2).encode_cut(32), None)));
        assert_eq!(t.get(2), Some(&(8, StickKey::Integer(2).encode_cut(32), None)));

        let mut cold = super::TrackedSc::default();
        assert!(!cold.is_allocated());
        cold.set(1, Some((7, StickKey::Integer(1).encode_cut(32), None)));
        assert!(cold.is_allocated());
        cold.clear();
        assert!(!cold.is_allocated());
        assert!(cold.is_empty());
    }

    /// Slot 2 tracked alone stays inline; tracking a slot above it moves slot 2 into the box.
    #[test]
    fn tracked_sc_slot2_moves_into_the_box() {
        use alcyon_stick_table::entry::StickKey;
        let mut t = super::TrackedScInner::default();
        t.set(2, Some((8, StickKey::Integer(2).encode_cut(32), None)));
        assert!(!t.has_high());
        t.set(5, Some((9, StickKey::Integer(5).encode_cut(32), None)));
        assert!(t.has_high());
        assert_eq!(t.get(2), Some(&(8, StickKey::Integer(2).encode_cut(32), None)));
        assert_eq!(t.get(5), Some(&(9, StickKey::Integer(5).encode_cut(32), None)));
        let slots: Vec<usize> = t.iter().map(|(s, _)| s).collect();
        assert_eq!(slots, vec![2, 5]);
        t.set(101, Some((1, StickKey::Integer(0).encode_cut(32), None)));
        assert!(t.get(101).is_none());
    }

    /// `TrackedSc` is a single cold pointer (8 bytes on 64-bit, E3-2); `TrackedScInner` is
    /// three inline slots wide, and the mask of the slots the current request took.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn tracked_sc_is_cold_pointer_wide() {
        assert_eq!(std::mem::size_of::<super::TrackedSc>(), std::mem::size_of::<usize>());
        assert_eq!(std::mem::size_of::<super::TrackedScInner>(), 3 * std::mem::size_of::<super::ScSlot>() + 16);
    }

    /// `TrackedSc::get_mut`, `set(_, None)`, and `has_high` work across empty, inline, and
    /// overflow (`tune.stick-counters` > 3) slots.
    #[test]
    fn tracked_sc_get_mut_clear_slot_and_high_slots() {
        use alcyon_stick_table::entry::StickKey;
        let mut t = super::TrackedSc::default();
        // Clearing on an unallocated TrackedSc is a no-op and does not allocate.
        assert!(t.get_mut(0).is_none());
        assert!(!t.has_high());
        t.set(0, None);
        assert!(!t.is_allocated());

        // Inline slot mutation and clearing.
        t.set(0, Some((1, StickKey::Integer(10).encode_cut(32), None)));
        t.set(1, Some((2, StickKey::Integer(20).encode_cut(32), None)));
        assert!(!t.has_high());
        let (tbl, key, _) = t.get_mut(0).expect("slot 0 must be present");
        *tbl = 11;
        *key = StickKey::Integer(110).encode_cut(32);
        assert_eq!(t.get(0), Some(&(11, StickKey::Integer(110).encode_cut(32), None)));
        t.set(0, None);
        assert!(t.get(0).is_none());
        assert_eq!(t.get(1), Some(&(2, StickKey::Integer(20).encode_cut(32), None)));

        // Slot above 2 (under `tune.stick-counters`) allocates the overflow box and flips `has_high`.
        t.set(5, Some((6, StickKey::Integer(50).encode_cut(32), None)));
        assert!(t.has_high());
        assert_eq!(t.get(5), Some(&(6, StickKey::Integer(50).encode_cut(32), None)));
        t.set(5, None);
        assert!(t.get(5).is_none());
    }

    /// The end of a request frees the slots its rules took, those above the inline ones too,
    /// and leaves the connection's; the box goes back once nothing is left in it.
    #[test]
    fn the_end_of_a_request_frees_its_own_slots_only() {
        use alcyon_stick_table::entry::StickKey;
        let entry = |n: u64| (1, StickKey::Integer(n).encode_cut(32), None);
        let ended = |t: &mut super::TrackedSc| {
            let mut seen = Vec::new();
            t.end_request(|v, over| seen.push((v.1.clone(), over)));
            seen
        };
        let mut t = super::TrackedSc::default();
        assert!(ended(&mut t).is_empty());
        t.set(1, Some(entry(1)));
        t.set_content(0, entry(0));
        t.set_content(7, entry(7));
        let key = |n: u64| StickKey::Integer(n).encode_cut(32);
        assert_eq!(ended(&mut t), [(key(0), true), (key(1), false), (key(7), true)]);
        assert_eq!((t.get(0), t.get(1), t.get(7)), (None, Some(&entry(1)), None));
        assert_eq!(ended(&mut t), [(key(1), false)]);
        t.clear();
        t.set_content(2, entry(2));
        assert_eq!(ended(&mut t), [(key(2), true)]);
        assert!(t.is_empty() && t.0.as_ref().is_none());
    }

    /// E3-3 covercheck: `PooledRspHead::deref_mut` / `try_new`, `H2Child::set_rsp_head`
    /// overwriting an existing pooled head in place, and `h2_child_done(..., keep=false)`
    /// clearing `rsp_head` and `late_trailers` before stashing `sp.role`.
    #[test]
    fn rsp_head_pool_helpers_and_h2_child_done_clear_spare_role() {
        use alcyon_alloc::Poolable;
        use alcyon_proto::response_head::{check_response_head, ResponseHead};

        assert!(super::PooledRspHead::try_new().is_none());

        let extract_index = |raw: &[u8]| match check_response_head(raw, false, 0, 0) {
            ResponseHead::Valid { index, .. } => index,
            ResponseHead::Invalid => None,
        };
        let h200 = extract_index(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n").expect("valid 200");
        let h201 = extract_index(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n").expect("valid 201");
        assert!(extract_index(b"NOT_HTTP\r\n\r\n").is_none());

        let mut owner = super::TcpSession::new_with_mode(
            super::ClientSide::H2Child,
            super::Mode::Http,
            Vec::new(),
            Vec::new(),
            super::Timeouts::default(),
            0,
            alcyon_sched::Tick::ETERNITY,
        );
        owner.h2_ctx = Some(Box::new(alcyon_proto::mux_h2::H2MuxContext::new(alcyon_proto::ConnId(1), true)));
        owner.h2_role = Some(Box::new(super::H2Role::Owner(super::H2Owner::default())));
        let mut child = super::TcpSession::new_with_mode(
            super::ClientSide::H2Child,
            super::Mode::Http,
            Vec::new(),
            Vec::new(),
            super::Timeouts::default(),
            0,
            alcyon_sched::Tick::ETERNITY,
        );
        child.h2_role = Some(Box::new(super::H2Role::Child(super::H2Child {
            owner: None,
            stream: super::H2ActiveStream { id: 1, body: Default::default(), chunk_out: false },
            late_trailers: None,
            rsp_head: None,
            reset: false,
            rst_code: None,
            finished: false,
            conn_end: None,
            owner_tx_pending: false,
            rst: None,
            goaway: None,
            tls: None,
            quic_ack: None,
            req_abs: super::ReqText::default(),
            owner_fd: None,
        })));
        let ch = child.h2_child_mut().expect("child role");
        ch.set_rsp_head(Some(h200));
        assert_eq!(ch.rsp_head.as_deref().map(|h| h.status), Some(200));
        // Overwrite existing pooled RspHead in place + exercise PooledRspHead::deref_mut.
        ch.set_rsp_head(Some(h201));
        assert_eq!(ch.rsp_head.as_deref().map(|h| h.status), Some(201));
        ch.rsp_head.as_deref_mut().expect("rsp_head present").status = 204;
        assert_eq!(ch.rsp_head.as_deref().map(|h| h.status), Some(204));

        // `h2_child_done` with `keep = false` stashes `sp.role` after clearing `rsp_head`.
        owner.h2_child_done(&mut child, None, false);
        let spare = owner.h2_owner().and_then(|o| o.spare.role.as_deref()).expect("spare role stashed");
        assert!(matches!(spare, super::H2Role::Child(sp_ch) if sp_ch.rsp_head.is_none() && sp_ch.late_trailers.is_none()));
    }

    #[test]
    fn conn_ref_and_split_core_disjoint_borrows() {
        let (cli, _peer) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mut s = super::TcpSession::new(cli.into(), super::Timeouts::default(), 2, alcyon_sched::Tick(1000));
        s.facts.so_id = 7;
        s.bytes_in = 123;
        let c0 = s.conn_ref();
        assert_eq!(c0.so_id, 7);
        assert_eq!(c0.bytes_in, 123);
        assert!(c0.cli_fd.is_some());
        {
            let (core, conn) = s.split_core_conn();
            assert_eq!(conn.so_id, 7);
            assert_eq!(conn.bytes_in, 123);
            core.conn_retries = 1;
        }
        assert_eq!(s.conn_retries, 1);
        {
            let (core, conn, h2_child) = s.split_core_conn_h2();
            assert!(h2_child.is_none());
            assert_eq!(conn.mode, super::Mode::Tcp);
            core.fail_request(400, false);
        }
        assert_eq!(s.strm.log.term, Some(*b"PR"));
        assert_eq!(s.ending, Some(super::Ending::Error));
    }

    /// covercheck (E3-4): a stats page's pending reply on an HTTP/2 stream goes into `rep` and
    /// is dropped once all of it is there.
    #[test]
    fn drain_pending_raw_h2_moves_the_reply_into_rep() {
        let (cli, _peer) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mut s = super::TcpSession::new(cli.into(), super::Timeouts::default(), 2, alcyon_sched::Tick(1000));
        assert!(s.rep.alloc_for(crate::buf_wait::Class::SeRx));
        s.pending_resp = Some(Box::new(super::PendingOut::Raw(b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), 0)));
        s.drain_pending_raw_h2();
        assert_eq!(s.rep.readable(), b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(s.pending_resp.is_none());
    }

    /// covercheck (E3-4): a `rep` whose tail is used up but whose head has gone out takes the
    /// rest of a pending reply after what it still holds.
    #[test]
    fn pump_pending_raw_compacts_a_used_up_tail() {
        let (cli, _peer) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mut s = super::TcpSession::new(cli.into(), super::Timeouts::default(), 2, alcyon_sched::Tick(1000));
        assert!(s.rep.alloc_for(crate::buf_wait::Class::SeRx));
        let cap = s.rep.writable().len();
        s.rep.commit(cap);
        s.rep.consume(cap - 4);
        s.pending_resp = Some(Box::new(super::PendingOut::Raw(b"abcdef".to_vec(), 0)));
        assert!(s.core.pump_pending_raw());
        assert_eq!(&s.rep.readable()[4..], b"abcdef");
        // All of it is in `rep`, which has not gone out yet: the reply is kept until it has.
        assert!(s.pending_resp.is_some());
    }

    /// E3-5b stage 3: a stream's addresses are the session's (PROXY header, `set-src`) over the
    /// connection's, and a stream of a connection takes what the owner has not credited yet.
    #[test]
    fn stream_local_addresses_and_owner_hand_over() {
        let a = |p: u16| Some(std::net::SocketAddr::from(([10, 0, 0, 1], p)));
        let mut f = super::TcpSession::new_with_mode(super::ClientSide::H2Child, alcyon_config::Mode::Http, Vec::new(), Vec::new(), super::Timeouts::default(), 0, alcyon_sched::Tick::ETERNITY).facts.clone();
        f.fc_src = a(1);
        f.fc_dst = a(2);
        let mut l = super::StreamLocal { stick_acct_in: 5, stick_out_pending: 7, created_at: 0, client_addr: None, server_addr: None, timeouts: super::Timeouts::default(), cli_exp: alcyon_sched::Tick::ETERNITY, inspect_exp: alcyon_sched::Tick(9), last_io: alcyon_sched::Tick(9) };
        l.reset_addrs(&f, None);
        assert_eq!((l.client_addr, l.server_addr), (a(1), a(2)));
        let sa = super::SessAddr { src: a(3), dst: None, ..Default::default() };
        l.reset_addrs(&f, Some(&sa));
        assert_eq!((l.client_addr, l.server_addr), (a(3), a(2)));
        let mut cs = super::TcpSession::new_with_mode(super::ClientSide::H2Child, alcyon_config::Mode::Http, Vec::new(), Vec::new(), super::Timeouts::default(), 0, alcyon_sched::Tick::ETERNITY);
        let c = &mut cs.local;
        c.take_from_owner(&mut l, 50);
        assert_eq!((c.stick_acct_in, c.stick_out_pending, c.inspect_exp), (5, 7, alcyon_sched::Tick(9)));
        assert_eq!((l.stick_acct_in, l.stick_out_pending, l.inspect_exp), (50, 0, alcyon_sched::Tick::ETERNITY));
    }

    /// T708 P3: `H2_RX_SCRATCH` keeps at most one 16 KiB buffer per thread, does not zero it
    /// when `wipe` is false, and zeroes only the used prefix when `wipe` is true.
    #[test]
    fn h2_rx_scratch_pool_reuses_one_buffer_and_respects_wipe() {
        use alcyon_alloc::{PoolDyn, Poolable};
        let _ = super::H2_RX_SCRATCH.drain_local();
        let mut a = super::H2_RX_SCRATCH.take().expect("take a");
        let b = super::H2_RX_SCRATCH.take().expect("take b");
        assert_eq!(a.buf.len(), super::H2_RX_SCRATCH_LEN);
        a.buf[..8].fill(0xAB);
        a.used = 8;
        a.reset(false);
        assert_eq!(a.used, 0);
        assert_eq!(&a.buf[..8], &[0xAB; 8]);
        a.used = 4;
        a.reset(true);
        assert_eq!(a.used, 0);
        assert_eq!(&a.buf[..4], &[0u8; 4]);
        assert_eq!(&a.buf[4..8], &[0xAB; 4]);
        drop(a);
        drop(b);
        assert!(super::H2_RX_SCRATCH.local_count() <= 1, "max_count(1) exceeded: {}", super::H2_RX_SCRATCH.local_count());
        let _ = super::H2_RX_SCRATCH.drain_local();
    }
}
