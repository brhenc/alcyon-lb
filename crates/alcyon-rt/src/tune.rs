// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The six global `tune.{rcvbuf,sndbuf,notsent-lowat}.{client,server}` keywords (T281): each sets
//! one socket option on every TCP connection of that side. The values are read once at startup
//! and stored in process-wide statics; connection setup reads them with write-free loads and
//! applies them with `setsockopt`. Like `HAProxy` (which ignores the result of each
//! `setsockopt`), the calls here are best effort. A value of 0 means "not set": that option is
//! left untouched, so with none of the six set a connection makes no extra `setsockopt` call.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};

use nix::{getsockopt_impl, setsockopt_impl, sockopt_impl};
use nix::libc;
use nix::sys::socket::setsockopt;
use rustix::net::sockopt;

/// `TCP_NOTSENT_LOWAT` (`IPPROTO_TCP`): a 32-bit option `HAProxy` sets on the client and server
/// connections. `rustix` has no getter/setter for it, so it is declared the way `nix` declares
/// its own socket options.
#[cfg(target_os = "linux")]
sockopt_impl!(
    TcpNotSentLowat,
    Both,
    nix::libc::IPPROTO_TCP,
    nix::libc::TCP_NOTSENT_LOWAT,
    u32
);

/// `tune.rcvbuf.client`: `SO_RCVBUF` of each accepted client connection (0 = not set).
static RCVBUF_CLIENT: AtomicUsize = AtomicUsize::new(0);
/// `tune.sndbuf.client`: `SO_SNDBUF` of each accepted client connection (0 = not set).
static SNDBUF_CLIENT: AtomicUsize = AtomicUsize::new(0);
/// `tune.notsent-lowat.client`: `TCP_NOTSENT_LOWAT` of each accepted client connection
/// (IPv4/IPv6 only; 0 = not set).
static NOTSENT_LOWAT_CLIENT: AtomicUsize = AtomicUsize::new(0);
/// `tune.rcvbuf.server`: `SO_RCVBUF` of each connection to a server (0 = not set).
static RCVBUF_SERVER: AtomicUsize = AtomicUsize::new(0);
/// `tune.sndbuf.server`: `SO_SNDBUF` of each connection to a server (0 = not set).
static SNDBUF_SERVER: AtomicUsize = AtomicUsize::new(0);
/// `tune.notsent-lowat.server`: `TCP_NOTSENT_LOWAT` of each connection to a server (0 = not set).
static NOTSENT_LOWAT_SERVER: AtomicUsize = AtomicUsize::new(0);

/// Stores the six `tune.*` values from the loaded global section. Run once per process (and on
/// each reload) by [`crate::engine::Engine::build_shared_state`]; 0 means "not set".
pub fn init_tune_buffers(global: Option<&alcyon_config::GlobalSection>) {
    let Some(global) = global else {
        return;
    };
    RCVBUF_CLIENT.store(global.rcvbuf_client.unwrap_or(0), Ordering::SeqCst);
    SNDBUF_CLIENT.store(global.sndbuf_client.unwrap_or(0), Ordering::SeqCst);
    NOTSENT_LOWAT_CLIENT.store(global.notsent_lowat_client.unwrap_or(0), Ordering::SeqCst);
    RCVBUF_SERVER.store(global.rcvbuf_server.unwrap_or(0), Ordering::SeqCst);
    SNDBUF_SERVER.store(global.sndbuf_server.unwrap_or(0), Ordering::SeqCst);
    NOTSENT_LOWAT_SERVER.store(global.notsent_lowat_server.unwrap_or(0), Ordering::SeqCst);
}

/// Applies the client-side `tune.*` options to an accepted connection: `SO_SNDBUF` and
/// `SO_RCVBUF` always (generic socket options, so unix connections get them too), and
/// `TCP_NOTSENT_LOWAT` only for IPv4/IPv6 connections (`is_tcp`). Each value is loaded once;
/// the result of every `setsockopt` is ignored, matching `HAProxy`.
pub fn apply_client_tuning<Fd: AsFd>(fd: &Fd, is_tcp: bool) {
    let sndbuf = SNDBUF_CLIENT.load(Ordering::Relaxed);
    if sndbuf != 0 {
        let _ = sockopt::set_socket_send_buffer_size(fd, sndbuf);
    }
    // `tune.notsent-lowat` is refused by the parser where there is no `TCP_NOTSENT_LOWAT`.
    #[cfg(not(target_os = "linux"))]
    let _ = is_tcp;
    #[cfg(target_os = "linux")]
    if is_tcp {
        let notsent = NOTSENT_LOWAT_CLIENT.load(Ordering::Relaxed);
        if notsent != 0 {
            let _ = setsockopt(fd, TcpNotSentLowat, &(notsent as u32));
        }
    }
    let rcvbuf = RCVBUF_CLIENT.load(Ordering::Relaxed);
    if rcvbuf != 0 {
        let _ = sockopt::set_socket_recv_buffer_size(fd, rcvbuf);
    }
}

/// Applies the server-side `tune.*` options to a connection to a server, before `connect()`.
/// This is the TCP path only, so all three options are set unconditionally (each guarded by a
/// zero check). Each value is loaded once; the result of every `setsockopt` is ignored,
/// matching `HAProxy`.
pub fn apply_server_tuning(fd: &OwnedFd) {
    let sndbuf = SNDBUF_SERVER.load(Ordering::Relaxed);
    if sndbuf != 0 {
        let _ = sockopt::set_socket_send_buffer_size(fd, sndbuf);
    }
    #[cfg(target_os = "linux")]
    let notsent = NOTSENT_LOWAT_SERVER.load(Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    if notsent != 0 {
        let _ = setsockopt(fd, TcpNotSentLowat, &(notsent as u32));
    }
    let rcvbuf = RCVBUF_SERVER.load(Ordering::Relaxed);
    if rcvbuf != 0 {
        let _ = sockopt::set_socket_recv_buffer_size(fd, rcvbuf);
    }
}
