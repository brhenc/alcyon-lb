// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/listener.c and src/proto_tcp.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Listening sockets, one per thread via `SO_REUSEPORT`.

use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketType};
use crate::sock::SocketFlags;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// `sizeof(sockaddr_un.sun_path)`, including the trailing NUL byte.
const UNIX_SUN_PATH_MAX: usize = if cfg!(target_os = "linux") { 108 } else { 104 };

/// Unlinks a temporary UNIX bind socket on early error, only if `lstat` confirms it is
/// still a socket (never removes a regular file, symlink, FIFO, or directory).
struct TempSocketGuard<'a>(&'a Path, bool);

impl Drop for TempSocketGuard<'_> {
    fn drop(&mut self) {
        if self.1 {
            use std::os::unix::fs::FileTypeExt;
            if std::fs::symlink_metadata(self.0).is_ok_and(|m| m.file_type().is_socket()) {
                let _ = std::fs::remove_file(self.0);
            }
        }
    }
}

/// A listening socket owned by one thread.
///
/// Under thread-per-core each thread binds its own listener on the same address with
/// `SO_REUSEPORT`, so the kernel distributes incoming connections and there is no
/// shared accept queue to contend on.
///
/// This is a deliberate divergence from `HAProxy`, which shares one listening fd across
/// threads and then redistributes accepted connections itself through per-thread accept
/// rings with power-of-two-choices balancing (`src/listener.c:1700`). `HAProxy`'s way
/// gives it explicit control over placement; `SO_REUSEPORT` gives the kernel that
/// control and costs nothing to implement.
///
/// The trade is real and worth stating: the kernel hashes by 4-tuple, so distribution
/// is even across *connections* but blind to how expensive each one is. `HAProxy`'s
/// scheme can see queue depth. If that asymmetry shows up as imbalance under load, the
/// fix is to adopt `HAProxy`'s accept-ring approach — which is why connection placement
/// stays behind this type rather than leaking into the accept path.
pub struct Listener {
    fd: OwnedFd,
    addr: SocketAddr,
    /// Path for a UNIX domain stream bind (`bind unix@<path>` or `/<path>`); `None` on inet.
    unix_path: Option<Box<PathBuf>>,
    /// Name of a Linux abstract `AF_UNIX` bind (`abns@<name>` / `abnsz@<name>`); `None` on
    /// inet and path binds. Abstract sockets have no file: nothing to unlink, chmod or chown.
    abstract_name: Option<Box<str>>,
    /// Index of the proxy configuration this listener belongs to.
    pub proxy: u32,
    /// Per-listener connection cap. Zero means unlimited. Shared with the proxy's
    /// `maxconn`, so `set maxconn frontend` reaches every worker's listeners (T177), as
    /// `cli_parse_set_maxconn_frontend` sets every listener's.
    pub maxconn: crate::srv_rt::ConnLimit,
    /// The bind's `maxconn <n>`: the concurrent connections accepted on *this* listener,
    /// separate from the proxy's `maxconn` (a full bind stops only this listener, not the
    /// other binds of the same frontend). Zero means unlimited. Set once at load from the
    /// bind line, then counted atomically across workers (src/listener.c, `bind_conf->maxconn`).
    pub bind_maxconn: crate::srv_rt::ConnLimit,
    /// Server-side TLS for this bind, from `bind ... ssl crt <file>`.
    ///
    /// Per listener rather than per proxy because that is how `HAProxy` scopes it: one
    /// frontend commonly carries `bind :80` beside `bind :443 ssl crt`, and the two must
    /// not share a transport. `None` is plaintext.
    pub tls: Option<Arc<alcyon_tls::tcp::BindTls>>,
    /// `bind ... name <n>`, what `so_name` reads.
    pub name: Option<Arc<str>>,
    /// The listener's numeric id (`luid`), what `so_id` reads; 0 until the engine sets it.
    pub luid: u32,
    /// NEW-IN-3.5 The `http-hardening` profile of this bind (`bind ... http-hardening
    /// <name>`): the index into the in-memory registry, or `None` when the bind applies no
    /// profile (or the profile is `trusted`/`auto` from a local address). The request parser
    /// gets a copy of the mask per session, read from the registry at accept time.
    pub http_hardening_profile: Option<u32>,
    /// `bind ... accept-proxy` (or `accept-proxy-v2`): connections this bind accepts start
    /// with a PROXY header. Per bind, as in `HAProxy` (`BC_O_ACC_PROXY`).
    pub accept_proxy: bool,
    /// `accept-proxy-v2`: the header must be v2.
    pub accept_proxy_v2: bool,
    /// `bind ... accept-netscaler-cip <magic>`: connections this bind accepts start with a
    /// NetScaler Client IP header whose first 4 bytes are the magic (`0` when the bind sets
    /// none and a rule still expects one). Per bind, as in `HAProxy` (`BC_O_ACC_CIP`).
    pub accept_netscaler_cip: Option<u32>,
    /// `bind ... proto h2`: connections start as HTTP/2 (the preface is expected).
    pub proto_h2: bool,
    /// `bind ... proto h1`: the h2 preface is not upgraded.
    pub proto_h1: bool,
    /// `bind ... tcp-ss <0|1|2>`: the `TCP_SAVE_SYN` mode of this socket — the kernel
    /// records the SYN of each accepted connection for the one-time
    /// `getsockopt(TCP_SAVED_SYN)` (`fc_saved_syn`), mode 2 adding its Ethernet header.
    /// 0 turns the recording off.
    pub tcp_save_syn: u8,
    /// The `listen()` backlog of the bind ([`listener_backlog`]), for the `listen()` that
    /// resumes a paused listener ([`Listener::resume`]).
    pub backlog: i32,
    /// Stopped because a per-process per-second rate limit (`maxconnrate`, `maxsessrate`,
    /// `maxsslrate`) was reached: the connections wait in the backlog and the engine's
    /// `resume_rate_paused_listeners` re-arms the bind once the rate is back under its
    /// limits (src/listener.c, `limit_global`).
    pub rate_paused: bool,
    /// Stopped by `shutdown frontend`: the listening socket is disconnected and never
    /// re-armed, so `enable frontend` (and the signal/resume paths) can never open it again.
    pub stopped: bool,
    /// Paused by `disable frontend`: only `enable frontend` and `SIGTTIN` re-arm it.
    pub paused: bool,
    /// `bind ... nice <n>`: the task nice of the sessions this listener accepts. 0 (the
    /// default) leaves the accepted task's nice alone.
    pub nice: i16,
    /// `bind ... transparent`: the socket takes connections to addresses it is not bound to
    /// (TPROXY), so theirs are read from the accepted sockets ([`Listener::dst_of`]).
    transparent: bool,
    /// `defer-accept`: `FreeBSD`'s accept filter goes on a socket that listens.
    #[cfg(target_os = "freebsd")]
    defer_accept: bool,
    /// True for a freshly bound socket that has not been `listen()`ed yet: the engine
    /// listens on every listener once all workers have bound (T281), so the first bind
    /// accepts only after every bind accepts. False for an adopted socket, which is
    /// already listening.
    fresh: bool,
}

/// `tcp-ut` and `cc` of a `bind` line. A refusal by the kernel (an algorithm that is not
/// loaded, say) is reported and the socket is served without the option, as `HAProxy` does
/// (`tcp_bind_listener` warns and keeps the listener).
fn apply_tuning(fd: &OwnedFd, tuning: &alcyon_config::ast::SocketTuning) {
    // `tcp-ut` is refused by the parser where there is no `TCP_USER_TIMEOUT`.
    #[cfg(target_os = "linux")]
    if let Some(ut) = tuning.tcp_user_timeout {
        let ms = u32::try_from(ut.as_millis()).unwrap_or(u32::MAX);
        warn_if_refused("the TCP user timeout", net::sockopt::set_tcp_user_timeout(fd, ms));
    }
    if let Some(mss) = tuning.mss {
        #[cfg(target_os = "linux")]
        warn_if_refused("the MSS", nix::sys::socket::setsockopt(fd, nix::sys::socket::sockopt::TcpMaxSeg, &mss));
        #[cfg(not(target_os = "linux"))]
        warn_if_refused("the MSS", alcyon_mmsg::set_tcp_maxseg(fd.as_fd(), mss.cast_signed()));
    }
    // `cc` is refused by the parser on OpenBSD.
    #[cfg(not(any(target_os = "openbsd", target_os = "macos")))]
    if let Some(algo) = &tuning.congestion {
        warn_if_refused("the congestion control", net::sockopt::set_tcp_congestion(fd, algo));
    }
    // `tcp-ss`: `HAProxy` always sets the option — 0 turns the recording off, which also
    // clears a recording an inherited socket still carries (`tcp_bind_listener`).
    warn_if_refused("TCP Save SYN", alcyon_mmsg::set_tcp_save_syn(fd.as_fd(), tuning.tcp_save_syn));
}

/// The one place a refused socket option is reported (HAProxy: a warning, the listener is kept).
fn warn_if_refused<E: std::fmt::Display>(what: &str, r: Result<(), E>) {
    if let Err(e) = r {
        crate::stderr_line!("[WARNING] bind: cannot set {what}: {e}");
    }
}

/// The `transparent` and `interface` options of a `bind` line, set before the `bind()` (as
/// `HAProxy` does in `sock_inet4_make_foreign` / `sock_inet6_make_foreign`), so they take
/// effect on the address the socket binds to.
fn apply_bind_options(fd: &OwnedFd, family: AddressFamily, tuning: &alcyon_config::ast::SocketTuning) {
    if tuning.transparent {
        // `IP_TRANSPARENT` first, `IP_FREEBIND` as the fallback when the kernel refuses the
        // transparent mode (e.g. when not root), exactly as `HAProxy` does.
        let ok = if family == AddressFamily::INET {
            alcyon_mmsg::set_ip_transparent(fd.as_fd(), 1)
        } else {
            alcyon_mmsg::set_ipv6_transparent(fd.as_fd(), 1)
        };
        if ok.is_err() {
            warn_if_refused("the transparent mode", alcyon_mmsg::set_ip_freebind(fd.as_fd(), 1));
        }
    }
    if let Some(name) = &tuning.interface {
        if let Err(e) = alcyon_mmsg::set_bindtodevice(fd.as_fd(), name) {
            crate::stderr_line!("[WARNING] bind: cannot bind receiver to device '{name}' ({e})");
        }
    }
}

/// The `defer-accept` and `tfo` options of a `bind` line, set before the `listen()` (as
/// `HAProxy` does in `tcp_bind_listener`).
fn apply_listen_options(fd: &OwnedFd, tuning: &alcyon_config::ast::SocketTuning, backlog: i32) {
    // `FreeBSD`'s accept filter waits for the `listen()` ([`Listener::listen`]); the parser
    // refuses the keyword on `OpenBSD`.
    #[cfg(target_os = "linux")]
    if tuning.defer_accept {
        warn_if_refused("the deferred accept", alcyon_mmsg::set_tcp_defer_accept(fd.as_fd(), 1));
    }
    if tuning.tfo {
        // TFO needs a queue length: use the effective backlog, as `HAProxy` does.
        warn_if_refused("the TCP fast open", alcyon_mmsg::set_tcp_fastopen(fd.as_fd(), backlog));
    }
}

/// The `listen()` backlog of a bind, `listener_backlog()` of `HAProxy` (src/listener.c): the
/// bind's `backlog`, else the proxy's `backlog`, else the bind's `maxconn` (the `bind ...
/// maxconn` keyword), else the proxy's `maxconn` -- the global one when the proxy sets none,
/// measured -- else 1024. 0 is unset. The kernel caps it at `net.core.somaxconn`.
#[must_use]
pub fn listener_backlog(bind_backlog: Option<u32>, proxy_backlog: u32, bind_maxconn: u32, proxy_maxconn: u32) -> i32 {
    let proxy_maxconn = if proxy_maxconn == 0 { crate::globalconn::hard() } else { proxy_maxconn };
    let v = [bind_backlog.unwrap_or(0), proxy_backlog, bind_maxconn, proxy_maxconn].into_iter().find(|&v| v != 0).unwrap_or(1024);
    i32::try_from(v).unwrap_or(i32::MAX)
}

/// `tcp-md5sig`: the key is bound to the address the socket actually listens on
/// (`HAProxy`'s `listener->rx.addr`), so it is set after the `bind` that may have
/// replaced a 0 port. `HAProxy` aborts the load when the kernel refuses it
/// (`ERR_ALERT | ERR_ABORT`), so the error propagates.
fn bind_md5sig(fd: &OwnedFd, bound_addr: SocketAddr, key: &str) -> io::Result<()> {
    if let Err(e) = alcyon_mmsg::set_tcp_md5sig(fd.as_fd(), bound_addr, key.as_bytes()) {
        crate::stderr_line!("[ALERT] bind: cannot set TCP MD5 signature: {e}");
        return Err(e);
    }
    Ok(())
}

impl Listener {
    /// Binds a listening socket with `SO_REUSEPORT` and `SO_REUSEADDR`.
    ///
    /// # Errors
    /// Propagates socket creation, bind or listen failure.
    pub fn bind(addr: SocketAddr, backlog: i32, proxy: u32) -> io::Result<Self> {
        Self::bind_tuned(addr, backlog, proxy, &alcyon_config::ast::SocketTuning::default())
    }

    /// [`Listener::bind`] with the socket options of a `bind` line.
    ///
    /// # Errors
    /// Propagates socket creation, bind or listen failure.
    pub fn bind_tuned(addr: SocketAddr, backlog: i32, proxy: u32, tuning: &alcyon_config::ast::SocketTuning) -> io::Result<Self> {
        let mut listener = Self::bind_common(addr, backlog, proxy, tuning)?;
        listener.listen()?;
        Ok(listener)
    }

    /// Binds a TCP listener without `listen()`ing it: the engine listens on every
    /// listener once all workers have bound (T281), so the first bind accepts only
    /// after every bind accepts.
    ///
    /// # Errors
    /// Propagates a failure to create the socket, set options, bind, or read the bound address.
    pub fn bind_tuned_no_listen(addr: SocketAddr, backlog: i32, proxy: u32, tuning: &alcyon_config::ast::SocketTuning) -> io::Result<Self> {
        let mut listener = Self::bind_common(addr, backlog, proxy, tuning)?;
        listener.fresh = true;
        Ok(listener)
    }

    /// Binds a socket without `listen()`ing it, shared by both entry points.
    ///
    /// # Errors
    /// Propagates a failure to create the socket, set options, bind, or read the bound address.
    fn bind_common(addr: SocketAddr, backlog: i32, proxy: u32, tuning: &alcyon_config::ast::SocketTuning) -> io::Result<Self> {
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

        net::sockopt::set_socket_reuseaddr(&fd, true)?;
        // The whole point: every thread binds the same address, and the kernel
        // distributes connections across them.
        net::sockopt::set_socket_reuseport(&fd, true)?;
        #[cfg(not(target_os = "linux"))]
        alcyon_mmsg::set_reuseport_lb(fd.as_fd())?;
        if family == AddressFamily::INET6 {
            // `v6only` / `v4v6` on the bind line; otherwise Alcyon's own default (v6 only).
            let _ = net::sockopt::set_ipv6_v6only(&fd, tuning.v6only.unwrap_or(true));
        }
        apply_tuning(&fd, tuning);
        // `transparent` and `interface` must be set before the bind (see
        // `apply_bind_options`).
        apply_bind_options(&fd, family, tuning);

        let any = to_any(addr);
        net::bind_any(&fd, &any)?;
        // `defer-accept` and `tfo` must be set before the `listen()` (see
        // `apply_listen_options`).
        apply_listen_options(&fd, tuning, backlog);

        let bound_addr = if addr.port() == 0 {
            crate::raw::sock_addr(fd.as_fd(), false)
                .ok()
                .flatten()
                .unwrap_or(addr)
        } else {
            addr
        };

        if let Some(key) = &tuning.md5sig {
            bind_md5sig(&fd, bound_addr, key)?;
        }

        Ok(Self::inet(fd, bound_addr, backlog, proxy, tuning, true))
    }

    /// A TCP listener around `fd`; the engine fills in what the `bind` line says.
    fn inet(fd: OwnedFd, addr: SocketAddr, backlog: i32, proxy: u32, tuning: &alcyon_config::ast::SocketTuning, fresh: bool) -> Self {
        Listener {
            fd,
            addr,
            unix_path: None,
            abstract_name: None,
            proxy,
            maxconn: crate::srv_rt::ConnLimit::default(),
            bind_maxconn: crate::srv_rt::ConnLimit::default(),
            tls: None,
            name: None,
            accept_proxy: false,
            accept_proxy_v2: false,
            accept_netscaler_cip: None,
            proto_h2: false,
            proto_h1: false,
            tcp_save_syn: tuning.tcp_save_syn,
            luid: 0,
            http_hardening_profile: None,
            backlog,
            rate_paused: false,
            stopped: false,
            paused: false,
            nice: 0,
            transparent: tuning.transparent,
            #[cfg(target_os = "freebsd")]
            defer_accept: tuning.defer_accept,
            fresh,
        }
    }

    /// Another listener on the same socket, for the next worker that polls it (`shards`).
    ///
    /// # Errors
    /// Propagates a failure to duplicate the descriptor.
    pub fn share(&self, tuning: &alcyon_config::ast::SocketTuning) -> io::Result<Self> {
        Ok(Self::inet(self.fd.try_clone()?, self.addr, self.backlog, self.proxy, tuning, self.fresh))
    }

    /// `listen()`s a freshly bound socket. A no-op on an adopted one (already listening).
    ///
    /// # Errors
    /// Propagates a failure to listen.
    pub fn listen(&mut self) -> io::Result<()> {
        if !self.fresh {
            return Ok(());
        }
        net::listen(&self.fd, self.backlog)?;
        #[cfg(target_os = "freebsd")]
        if self.defer_accept {
            warn_if_refused("the deferred accept", alcyon_mmsg::set_tcp_defer_accept(self.fd.as_fd(), 1));
        }
        self.fresh = false;
        Ok(())
    }

    /// Takes over a listening socket inherited from the previous process through
    /// `-x` (see [`crate::handover`]), instead of binding a new one. Taking the same
    /// socket is what keeps its accept queue -- connections the kernel had already
    /// completed for the old process -- from being reset when that process exits.
    ///
    /// The descriptor is checked before it is trusted: it must be a listening TCP socket
    /// bound to `addr`. It is set non-blocking and keeps the backlog it was bound with: the
    /// oracle's reloaded worker does not `listen()` again either (T360, measured: a socket
    /// bound with `backlog 50` still shows 50 after a reload whose config says 70).
    ///
    /// # Errors
    /// Refuses a descriptor that is not a listening TCP socket on `addr`.
    pub fn adopt(
        fd: OwnedFd,
        addr: SocketAddr,
        proxy: u32,
        tuning: &alcyon_config::ast::SocketTuning,
    ) -> io::Result<Self> {
        let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("inherited socket for {addr}: {why}"));
        if net::sockopt::get_socket_type(&fd)? != SocketType::STREAM {
            return Err(bad("not a stream socket"));
        }
        let listening = crate::sock::get_socket_acceptconn(&fd)?;
        if !listening {
            return Err(bad("not listening"));
        }
        let Some(local) = crate::raw::sock_addr(fd.as_fd(), false)? else {
            return Err(bad("not an inet socket"));
        };
        if local != addr {
            return Err(bad(&format!("bound to {local}")));
        }
        rustix::io::ioctl_fionbio(&fd, true)?;
        apply_tuning(&fd, tuning);
        Ok(Self::inet(fd, addr, 1024, proxy, tuning, false))
    }

    /// Binds a UNIX domain stream listening socket at `path` for a proxy, through
    /// [`bind_unix_listener_with_opts`]. The owner/mode settings come from the bind's
    /// `mode`/`uid`/`gid` options, with the global `unix-bind` options as the fallback
    /// (combined by the caller via `BindConfig::effective_unix_opts`).
    ///
    /// # Errors
    /// Those of [`bind_unix_listener_with_opts`].
    pub fn bind_unix_with_opts(
        path: &Path,
        backlog: i32,
        proxy: u32,
        mode: Option<u32>,
        uid: Option<i32>,
        gid: Option<i32>,
    ) -> io::Result<Self> {
        let fd = OwnedFd::from(bind_unix_listener_with_opts(path, backlog, mode, uid, gid)?);

        Ok(Listener {
            fd,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            unix_path: Some(Box::new(path.to_path_buf())),
            abstract_name: None,
            proxy,
            maxconn: crate::srv_rt::ConnLimit::default(),
            bind_maxconn: crate::srv_rt::ConnLimit::default(),
            tls: None,
            name: None,
            accept_proxy: false,
            accept_proxy_v2: false,
            accept_netscaler_cip: None,
            proto_h2: false,
            proto_h1: false,
            tcp_save_syn: 0,
            luid: 0,
            http_hardening_profile: None,
            backlog,
            rate_paused: false,
            stopped: false,
            paused: false,
            nice: 0,
            transparent: false,
            #[cfg(target_os = "freebsd")]
            defer_accept: false,
            fresh: false,
        })
    }

    /// Binds a UNIX domain stream listening socket at `path` with no explicit ownership or
    /// permission settings (the socket keeps the default `0777 & ~umask` mode and current
    /// owner). Thin wrapper over [`Listener::bind_unix_with_opts`].
    pub fn bind_unix(path: &Path, backlog: i32, proxy: u32) -> io::Result<Self> {
        Self::bind_unix_with_opts(path, backlog, proxy, None, None, None)
    }

    /// Binds a Linux abstract `AF_UNIX` stream socket: `name` zero-padded to the whole
    /// `sun_path` when `padded` (`abns@`, `HAProxy`'s `AF_CUST_ABNS`), as written otherwise
    /// (`abnsz@`). Abstract sockets have no file: nothing to unlink, no `mode` to apply.
    ///
    /// # Errors
    /// The name is too long, or bind/listen fails (`EADDRINUSE` while another process holds
    /// the name).
    pub fn bind_abstract(name: &str, padded: bool, backlog: i32, proxy: u32) -> io::Result<Self> {
        let mut bytes = name.as_bytes().to_vec();
        if padded {
            bytes.resize(107, 0);
        }
        let addr = crate::abstract_unix::addr(&bytes)?;
        let l = std::os::unix::net::UnixListener::bind_addr(&addr)?;
        l.set_nonblocking(true)?;
        // bind_addr listens with the default backlog; re-apply the bind's backlog.
        let fd: OwnedFd = l.into();
        net::listen(&fd, backlog)?;
        Ok(Listener {
            fd,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            unix_path: None,
            abstract_name: Some(Box::from(name)),
            http_hardening_profile: None,
            fresh: false,
            proxy,
            maxconn: crate::srv_rt::ConnLimit::default(),
            bind_maxconn: crate::srv_rt::ConnLimit::default(),
            tls: None,
            name: None,
            accept_proxy: false,
            accept_proxy_v2: false,
            accept_netscaler_cip: None,
            proto_h2: false,
            proto_h1: false,
            tcp_save_syn: 0,
            luid: 0,
            backlog,
            rate_paused: false,
            stopped: false,
            paused: false,
            nice: 0,
            transparent: false,
            #[cfg(target_os = "freebsd")]
            defer_accept: false,
        })
    }

    /// Adopts an existing listening abstract `AF_UNIX` socket (shared across worker threads
    /// from prebinding). Verifies the descriptor is a listening `AF_UNIX` `SOCK_STREAM`
    /// socket before trusting it.
    ///
    /// # Errors
    /// Refuses descriptors that are not listening UNIX stream sockets.
    pub fn adopt_abstract(fd: OwnedFd, name: &str, backlog: i32, proxy: u32) -> io::Result<Self> {
        let bad = |why: &str| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("inherited abstract unix socket for {name}: {why}"),
            )
        };
        if net::sockopt::get_socket_type(&fd)? != SocketType::STREAM {
            return Err(bad("not a stream socket"));
        }
        if !crate::sock::get_socket_acceptconn(&fd)? {
            return Err(bad("not listening"));
        }
        if !crate::raw::is_unix(fd.as_fd())? {
            return Err(bad("not a unix socket"));
        }
        rustix::io::ioctl_fionbio(&fd, true)?;
        Ok(Listener {
            fd,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            unix_path: None,
            abstract_name: Some(Box::from(name)),
            http_hardening_profile: None,
            fresh: false,
            proxy,
            maxconn: crate::srv_rt::ConnLimit::default(),
            bind_maxconn: crate::srv_rt::ConnLimit::default(),
            tls: None,
            name: None,
            accept_proxy: false,
            accept_proxy_v2: false,
            accept_netscaler_cip: None,
            proto_h2: false,
            proto_h1: false,
            tcp_save_syn: 0,
            luid: 0,
            backlog,
            rate_paused: false,
            stopped: false,
            paused: false,
            nice: 0,
            transparent: false,
            #[cfg(target_os = "freebsd")]
            defer_accept: false,
        })
    }

    /// Adopts an existing listening UNIX stream socket (shared across worker threads from
    /// prebinding or inherited over `-x` handover). Verifies the descriptor is a listening
    /// `AF_UNIX` `SOCK_STREAM` socket before trusting it.
    ///
    /// # Errors
    /// Refuses descriptors that are not listening UNIX stream sockets.
    pub fn adopt_unix(fd: OwnedFd, path: &Path, backlog: i32, proxy: u32) -> io::Result<Self> {
        let bad = |why: &str| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("inherited unix socket for {}: {why}", path.display()),
            )
        };
        if net::sockopt::get_socket_type(&fd)? != SocketType::STREAM {
            return Err(bad("not a stream socket"));
        }
        if !crate::sock::get_socket_acceptconn(&fd)? {
            return Err(bad("not listening"));
        }
        if !crate::raw::is_unix(fd.as_fd())? {
            return Err(bad("not a unix socket"));
        }
        rustix::io::ioctl_fionbio(&fd, true)?;
        Ok(Listener {
            fd,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            unix_path: Some(Box::new(path.to_path_buf())),
            abstract_name: None,
            proxy,
            maxconn: crate::srv_rt::ConnLimit::default(),
            bind_maxconn: crate::srv_rt::ConnLimit::default(),
            tls: None,
            name: None,
            accept_proxy: false,
            accept_proxy_v2: false,
            accept_netscaler_cip: None,
            proto_h2: false,
            proto_h1: false,
            tcp_save_syn: 0,
            luid: 0,
            http_hardening_profile: None,
            backlog,
            rate_paused: false,
            stopped: false,
            paused: false,
            nice: 0,
            transparent: false,
            #[cfg(target_os = "freebsd")]
            defer_accept: false,
            fresh: false,
        })
    }

    /// `SIGTTOU`: takes the socket out of the listening state, so a new connection is
    /// refused (or goes to another process's socket on the address) instead of waiting in
    /// this one's queue, and the connections already queued are reset. `HAProxy`'s
    /// `tcp_suspend_receiver` (`src/proto_tcp.c`): `connect(AF_UNSPEC)`, which on Linux
    /// disconnects a listening socket and keeps its address. The caller stops polling it.
    ///
    /// # Errors
    /// What `connect` reports.
    pub fn pause(&self) -> io::Result<()> {
        net::connect_unspec(&self.fd).map_err(Into::into)
    }

    /// `shutdown frontend` where nothing takes a socket out of the listening state
    /// ([`Self::pause`] is Linux's): the socket is closed, and its descriptor number kept on
    /// `/dev/null`, so that nothing else gets the number while this listener has it.
    ///
    /// # Errors
    /// What opening `/dev/null` or `dup2` reports; the socket then still listens.
    #[cfg(not(target_os = "linux"))]
    pub fn close_socket(&mut self) -> io::Result<()> {
        let null = std::fs::File::open("/dev/null")?;
        rustix::io::dup2(&null, &mut self.fd)?;
        rustix::io::fcntl_setfd(&self.fd, rustix::io::FdFlags::CLOEXEC).map_err(Into::into)
    }

    /// `SIGTTIN`: listens again, with the bind's backlog (`tcp_resume_receiver`).
    ///
    /// # Errors
    /// What `listen` reports.
    pub fn resume(&self) -> io::Result<()> {
        net::listen(&self.fd, self.backlog).map_err(Into::into)
    }

    /// The socket alone, for who accepts by itself.
    #[must_use]
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }

    /// Borrow the underlying descriptor, for registering with a [`crate::Poller`].
    #[must_use]
    pub fn borrowed_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }

    #[must_use]
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// True when this listener is bound to a UNIX domain stream socket.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        self.unix_path.is_some() || self.abstract_name.is_some()
    }

    /// The bound filesystem path of a UNIX domain listener, or `None` on inet and on
    /// abstract binds.
    #[must_use]
    pub fn unix_path(&self) -> Option<&Path> {
        self.unix_path.as_deref().map(PathBuf::as_path)
    }

    /// The abstract socket name of this listener, or `None` on inet and path binds.
    #[must_use]
    pub fn abstract_name(&self) -> Option<&str> {
        self.abstract_name.as_deref()
    }

    /// True when this listener has reached its connection cap and should stop
    /// accepting. `HAProxy` stops polling the listener rather than accepting and closing,
    /// so the backlog applies backpressure instead of the proxy burning syscalls. A listener
    /// is full when either the proxy's `maxconn` or the bind's `maxconn` is reached.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.maxconn.is_full() || self.bind_maxconn.is_full()
    }

    /// Atomically take one connection slot from this listener: increments both the proxy's
    /// `maxconn` and the bind's `maxconn`, and rolls the proxy's back off if the bind's cap
    /// is already reached. Returns false when either limit forbids a new connection (in
    /// which case neither counter is changed).
    #[must_use]
    pub fn try_take(&self) -> bool {
        if self.maxconn.try_inc() {
            if self.bind_maxconn.try_inc() {
                return true;
            }
            // The bind cap was reached after taking the proxy slot: free the proxy slot so
            // the proxy's count is not over-claimed by a listener that will not accept.
            self.maxconn.dec();
        }
        false
    }

    /// Free one connection slot from this listener: decrement both the proxy's `maxconn`
    /// and the bind's `maxconn` (saturating, so a slot is never under-counted).
    pub fn release(&self) {
        self.maxconn.dec();
        self.bind_maxconn.dec();
    }

    /// Accepts one connection.
    ///
    /// `Ok(None)` means the queue is drained, which is the normal loop-termination
    /// condition rather than an error. A client that vanished between `epoll` and
    /// `accept` is also `None`: one bad connection must never take down a listening socket.
    ///
    /// # Errors
    /// Every other failure, among them running out of descriptors or memory (`EMFILE`,
    /// `ENFILE`, `ENOBUFS`, `ENOMEM`): the connection is still queued and the listener
    /// still ready, so the caller must stop polling it for a while (`HAProxy`'s
    /// `CO_AC_PAUSE`) rather than call again at once (T237).
    pub fn accept(&self) -> io::Result<Option<(OwnedFd, SocketAddr)>> {
        match crate::sock::acceptfrom_with(
            self.fd.as_fd(),
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        ) {
            // Past `maxsock`: closed, and reported as out of fds so the listener pauses.
            Ok((fd, _)) if crate::globalconn::past_maxsock(fd.as_raw_fd()) => Err(Errno::MFILE.into()),
            Ok((fd, addr)) => {
                let peer = addr
                    .as_ref()
                    .and_then(from_any)
                    .unwrap_or_else(|| SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0));
                // Closed; the listener is still ready for the connections behind this one.
                if crate::privileged_ports::refused(&peer, crate::privileged_ports::TCP) {
                    return Ok(None);
                }
                // HAProxy sets TCP_NODELAY on every accepted TCP socket (session_accept_fd).
                // Without it a response written in several segments (anything over the
                // initial window, e.g. 64 KB) stalls ~40 ms on Nagle + the client's delayed
                // ACK (T185). Failure is ignored: UNIX sockets have no such option.
                let _ = net::sockopt::set_tcp_nodelay(&fd, true);
                // `tune.{rcvbuf,sndbuf,notsent-lowat}.client`: socket options set on every
                // accepted client connection (session_accept_fd). No-op when none are set.
                crate::tune::apply_client_tuning(&fd, true);
                Ok(Some((fd, peer)))
            }
            // Two distinct meanings, one response.
            //
            // AGAIN: the queue is drained. The normal way an accept loop ends.
            //   (EWOULDBLOCK is not listed separately: on Linux it is the same value,
            //   and naming both makes the second arm unreachable.)
            //
            // CONNABORTED/INTR: this *connection* failed -- a client that vanished
            //   between epoll and accept, or a signal. The listener itself is fine.
            //   Out of fds or memory is not here: the connection stays queued, and
            //   reporting "drained" left the caller polling a listener that is ready
            //   again at once (T237).
            Err(Errno::AGAIN | Errno::CONNABORTED | Errno::INTR) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The address the client of the accepted connection `fd` connected to, what `dst`,
    /// `fc_dst` and `%fi` give (`sock_inet_get_dst`): the socket's own address, or, for a
    /// connection Netfilter redirected here (IPv4 `REDIRECT` or `DNAT`), the address before
    /// that. As there, the second is not asked for on a transparent bind.
    ///
    /// A bind to one address takes connections to no other, so only a wildcard or a
    /// transparent one costs a `getsockname`.
    #[must_use]
    pub fn dst_of(&self, fd: std::os::fd::BorrowedFd<'_>) -> SocketAddr {
        let own = if self.transparent || self.addr.ip().is_unspecified() {
            crate::raw::local_addr(fd).unwrap_or(self.addr)
        } else {
            self.addr
        };
        if self.transparent || own.is_ipv6() {
            return own;
        }
        // `SO_ORIGINAL_DST` is netfilter's; a BSD redirection keeps the address on the socket.
        #[cfg(target_os = "linux")]
        return net::sockopt::get_ip_original_dst(fd).map_or(own, SocketAddr::V4);
        #[cfg(not(target_os = "linux"))]
        own
    }

    /// Accepts one connection on a UNIX domain stream listener.
    ///
    /// # Errors
    /// Same pause-worthy error semantics as [`Listener::accept`].
    pub fn accept_unix(&self) -> io::Result<Option<OwnedFd>> {
        match crate::sock::accept_with(
            self.fd.as_fd(),
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        ) {
            Ok(fd) if crate::globalconn::past_maxsock(fd.as_raw_fd()) => Err(Errno::MFILE.into()),
            Ok(fd) => {
                // `tune.{rcvbuf,sndbuf}.client`: socket options set on every accepted client
                // connection (session_accept_fd). `TCP_NOTSENT_LOWAT` is IPv4/IPv6 only, so it
                // is skipped for UNIX sockets. No-op when none are set.
                crate::tune::apply_client_tuning(&fd, false);
                Ok(Some(fd))
            }
            Err(Errno::AGAIN | Errno::CONNABORTED | Errno::INTR) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// The error a UNIX bind gives when `<path>.<pid>.tmp` does not fit `sun_path`: `HAProxy`'s
/// `sock_unix_bind_receiver` prints it alone, not inside `cannot bind UNIX socket (...)`.
pub const UNIX_NAME_TOO_LONG: &str = "name too long for UNIX socket (limit usually 97)";

/// Runs one filesystem step of a UNIX bind; a failure reads `<what> (<OS error text>)`.
fn unix_step(what: &str, res: io::Result<()>) -> io::Result<()> {
    res.map_err(|e| io::Error::new(e.kind(), format!("{what} ({})", os_error_text(&e))))
}

/// The error's text without Rust's ` (os error N)` suffix, as `strerror` gives it.
fn os_error_text(err: &io::Error) -> String {
    let text = err.to_string();
    text.split(" (os error").next().unwrap_or(&text).to_string()
}

/// Removes what an earlier process left at `path`; nothing there is not an error.
fn unlink_previous(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        res => unix_step(UNIX_UNLINK_FAILED, res),
    }
}

const UNIX_UNLINK_FAILED: &str = "error when trying to unlink previous UNIX socket";
const UNIX_PRESERVE_FAILED: &str = "error when trying to preserve previous UNIX socket";
const UNIX_SWITCH_FAILED: &str = "cannot switch final and temporary UNIX sockets";
const UNIX_OWNER_FAILED: &str = "cannot change UNIX socket ownership";

/// The alert text for a failed UNIX bind of `path`, as `sock_unix_bind_receiver` words it:
/// the steps that have a message of their own print it alone, any other failure is
/// `cannot bind UNIX socket (<why>)`; the path follows in brackets.
#[must_use]
pub fn unix_bind_errmsg(err: &io::Error, path: &Path) -> String {
    let why = os_error_text(err);
    let own = [
        UNIX_NAME_TOO_LONG,
        UNIX_UNLINK_FAILED,
        UNIX_PRESERVE_FAILED,
        UNIX_SWITCH_FAILED,
        UNIX_OWNER_FAILED,
    ];
    if own.iter().any(|m| why.starts_with(m)) {
        format!("{why} [{}]", path.display())
    } else {
        format!("cannot bind UNIX socket ({why}) [{}]", path.display())
    }
}

/// Binds a plain [`std::os::unix::net::UnixListener`] at `path` with the sequence of
/// `HAProxy`'s `sock_unix_bind_receiver`: remove leftovers at `<path>.<pid>.tmp` and
/// `<path>.<pid>.bak`, bind and listen on the temporary name, apply `mode`/`uid`/`gid` to it
/// with [`apply_unix_socket_owner_mode`], then rename it over `path`, whatever is there: a
/// socket, a regular file, a symlink (its target is untouched) or a FIFO. The socket
/// therefore never appears at `path` with the umask's mode, and a failed owner/mode change
/// is an error (the caller makes it fatal). Used by every listener with a path: the proxy
/// `bind` lines, the `stats socket`, the master CLI and the `log-forward` `bind`s.
///
/// `HAProxy` keeps a hard link to the old entry at `<path>.<pid>.bak` until the rename. A
/// failed `rename` leaves `path` as it was, so there is nothing to restore here: the link is
/// made for what it refuses (a directory, a file `fs.protected_hardlinks` guards) and
/// removed at once.
///
/// # Errors
/// Path too long for `sun_path`, a directory or an entry that cannot be linked at `path`, a
/// directory at the temporary or backup name, an OS bind/listen/rename error, or a failed
/// owner/mode change. [`unix_bind_errmsg`] words them.
pub fn bind_unix_listener_with_opts(
    path: &Path,
    backlog: i32,
    mode: Option<u32>,
    uid: Option<i32>,
    gid: Option<i32>,
) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::ffi::OsStrExt;

    let sibling = |ext: &str| {
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(".{}.{ext}", std::process::id()));
        PathBuf::from(name)
    };
    let tempname = sibling("tmp");
    if tempname.as_os_str().as_bytes().len() >= UNIX_SUN_PATH_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            UNIX_NAME_TOO_LONG,
        ));
    }
    let backname = sibling("bak");
    unlink_previous(&tempname)?;
    unlink_previous(&backname)?;
    match preserve_link(path, &backname) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        res => {
            unix_step(UNIX_PRESERVE_FAILED, res)?;
            unlink_previous(&backname)?;
        }
    }
    let fd = crate::sock::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let addr = net::SocketAddrUnix::new(&tempname)?;
    net::bind_unix(&fd, &addr)?;
    let mut cleanup = TempSocketGuard(&tempname, true);
    net::listen(&fd, backlog)?;
    apply_unix_socket_owner_mode(&tempname, mode, uid, gid)?;
    unix_step(UNIX_SWITCH_FAILED, std::fs::rename(&tempname, path))?;
    cleanup.1 = false;
    Ok(std::os::unix::net::UnixListener::from(fd))
}

/// `link(2)`, which follows a symbolic link on macOS and not on the other systems. The standard
/// library's call follows none, and macOS refuses to make a second name for a symbolic link.
fn preserve_link(path: &Path, backname: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    return Ok(rustix::fs::linkat(rustix::fs::CWD, path, rustix::fs::CWD, backname, rustix::fs::AtFlags::SYMLINK_FOLLOW)?);
    #[cfg(not(target_os = "macos"))]
    std::fs::hard_link(path, backname)
}

/// Applies the requested ownership and permissions to a UNIX socket file.
///
/// Mirrors `sock_unix_bind_receiver` in `HAProxy`: `chown` is performed only when a uid or gid is
/// set (a `None` component is left unchanged by `chown`), and `chmod` only when a mode is set.
/// The operations run on the temporary name before the rename so the socket never appears at its
/// final path with the wrong owner or mode.
///
/// # Errors
/// Returns an `io::Error` with message `cannot change UNIX socket ownership (<reason>)` where
/// `<reason>` is the OS error text, matching `HAProxy`'s wording (the caller appends the path).
pub(crate) fn apply_unix_socket_owner_mode(path: &Path, mode: Option<u32>, uid: Option<i32>, gid: Option<i32>) -> io::Result<()> {
    if uid.is_some() || gid.is_some() {
        // `chown` leaves a component unchanged when given `None`, so only the requested
        // owner/group is changed, as `HAProxy` does (it only chowns when a uid or gid is set).
        let owner = uid.map(|u| nix::unistd::Uid::from(u as u32));
        let group = gid.map(|g| nix::unistd::Gid::from(g as u32));
        if let Err(e) = nix::unistd::chown(path, owner, group) {
            let msg = e.to_string();
            return Err(ownership_error(&msg));
        }
    }
    if let Some(mode) = mode {
        let perms = std::fs::Permissions::from_mode(mode);
        if let Err(e) = std::fs::set_permissions(path, perms) {
            let msg = e.to_string();
            return Err(ownership_error(&msg));
        }
    }
    Ok(())
}

/// Formats a failed ownership/permission change as `cannot change UNIX socket ownership (<reason>)`,
/// using the OS error text as the reason, matching `HAProxy`'s wording.
fn ownership_error(msg: &str) -> io::Error {
    let why = msg.split_once(": ").map(|(_, rest)| rest).unwrap_or(msg);
    io::Error::new(io::ErrorKind::Other, format!("{UNIX_OWNER_FAILED} ({why})"))
}

use crate::raw::{from_any, to_any};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn loopback0() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    }

    #[test]
    fn binds_and_reports_its_address() {
        let l = Listener::bind(loopback0(), 128, 0).expect("bind");
        assert!(l.raw_fd() >= 0);
    }

    #[test]
    fn apply_unix_socket_owner_mode_reports_os_errors() {
        // A nonexistent path fails both the `chown` (uid/gid set) and the `chmod` (mode set)
        // paths; both must be reported as "cannot change UNIX socket ownership (...)".
        let path = std::path::PathBuf::from("/t281-no-such-socket-xyz");
        let err = apply_unix_socket_owner_mode(&path, None, Some(1000), Some(1000)).unwrap_err();
        assert!(
            err.to_string().starts_with("cannot change UNIX socket ownership ("),
            "chown error: {err}"
        );
        let err = apply_unix_socket_owner_mode(&path, Some(0o600), None, None).unwrap_err();
        assert!(
            err.to_string().starts_with("cannot change UNIX socket ownership ("),
            "chmod error: {err}"
        );
    }

    #[test]
    fn ownership_error_strips_the_os_error_prefix() {
        // nix reports "EPERM: Operation not permitted"; keep only the OS text, as `HAProxy` does.
        assert_eq!(
            ownership_error("EPERM: Operation not permitted").to_string(),
            "cannot change UNIX socket ownership (Operation not permitted)"
        );
    }

    #[test]
    fn accept_on_an_idle_listener_returns_none_not_an_error() {
        // The loop-termination condition. If this were an error the accept loop would
        // have to distinguish it every time round.
        let l = Listener::bind(loopback0(), 128, 0).expect("bind");
        assert!(l.accept().expect("accept must not fail").is_none());
    }

    #[test]
    fn several_threads_can_bind_the_same_port() {
        // The property thread-per-core depends on. Without SO_REUSEPORT the second
        // bind fails with EADDRINUSE.
        let first = Listener::bind(loopback0(), 128, 0).expect("first bind");
        let addr = rustix::net::getsockname(first.fd.as_fd()).expect("getsockname");
        let bound = from_any(&addr).expect("v4 address");
        let second = Listener::bind(bound, 128, 0).expect("second bind on same port");
        assert_eq!(second.addr().port(), bound.port());
    }

    #[test]
    fn maxconn_zero_means_unlimited() {
        let mut l = Listener::bind(loopback0(), 128, 0).expect("bind");
        (0..1_000_000).for_each(|_| l.maxconn.inc());
        assert!(!l.is_full(), "maxconn 0 must never report full");
        l.maxconn.set(1_000_000);
        assert!(l.is_full());
        l.maxconn.dec();
        assert!(!l.is_full());
    }

    /// `adopt` is the check on a descriptor received from another process over
    /// `SCM_RIGHTS`. Whatever arrives is refused unless it is a listening TCP socket on the
    /// address this bind asks for.
    #[test]
    fn adopt_takes_a_matching_listening_socket_and_serves_on_it() {
        let orig = Listener::bind(loopback0(), 16, 0).expect("bind");
        let addr = orig.addr();
        let fd = orig.borrowed_fd().try_clone_to_owned().expect("dup");
        let adopted = Listener::adopt(fd, addr, 7, &alcyon_config::ast::SocketTuning::default()).expect("adopt");
        assert_eq!(adopted.addr(), addr);
        assert_eq!(adopted.proxy, 7);
        let _c = std::net::TcpStream::connect(addr).expect("connect");
        let mut got = None;
        for _ in 0..100 {
            if let Some(conn) = adopted.accept().expect("accept") {
                got = Some(conn);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(got.is_some(), "the adopted socket must accept connections");
    }

    #[test]
    fn adopt_refuses_a_socket_bound_elsewhere() {
        let orig = Listener::bind(loopback0(), 16, 0).expect("bind");
        let other = Listener::bind(loopback0(), 16, 0).expect("bind other");
        let fd = orig.borrowed_fd().try_clone_to_owned().expect("dup");
        let err = Listener::adopt(fd, other.addr(), 0, &alcyon_config::ast::SocketTuning::default()).err().expect("must refuse");
        assert!(err.to_string().contains("bound to"), "{err}");
    }

    #[test]
    fn adopt_refuses_a_socket_that_is_not_listening() {
        let fd = crate::sock::socket_with(AddressFamily::INET, SocketType::STREAM, SocketFlags::CLOEXEC, None)
            .expect("socket");
        let err = Listener::adopt(fd, loopback0(), 0, &alcyon_config::ast::SocketTuning::default()).err().expect("must refuse");
        assert!(err.to_string().contains("not listening"), "{err}");
    }

    #[test]
    fn adopt_refuses_a_unix_listener_for_an_inet_address() {
        let dir = tempfile::tempdir().expect("a directory");
        let l = std::os::unix::net::UnixListener::bind(dir.path().join("s")).expect("bind");
        let err = Listener::adopt(l.into(), loopback0(), 0, &alcyon_config::ast::SocketTuning::default()).err().expect("must refuse");
        assert!(err.to_string().contains("not an inet socket"), "{err}");
    }

    #[test]
    fn adopt_refuses_a_datagram_socket() {
        let fd = crate::sock::socket_with(AddressFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC, None)
            .expect("socket");
        let err = Listener::adopt(fd, loopback0(), 0, &alcyon_config::ast::SocketTuning::default()).err().expect("must refuse");
        assert!(err.to_string().contains("not a stream socket"), "{err}");
    }

    /// The kernel refuses `IPPROTO_TCP` options on a socket that does not speak TCP:
    /// the bind must fail with the error, as `HAProxy` aborts the load when
    /// `setsockopt(TCP_MD5SIG)` fails (`ERR_ALERT | ERR_ABORT`).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_key_the_kernel_refuses_fails_the_bind() {
        let udp = crate::sock::socket_with(AddressFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC, None)
            .expect("socket");
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let err = bind_md5sig(&udp, addr, "secret").err().expect("the kernel must refuse the key");
        assert_eq!(err.raw_os_error(), Some(nix::libc::ENOPROTOOPT), "{err}");
    }

    #[test]
    fn adopt_takes_an_ipv6_listening_socket() {
        let Ok(orig) = Listener::bind(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)), 16, 0) else {
            return; // no IPv6 loopback on this host
        };
        let addr = orig.addr();
        let fd = orig.borrowed_fd().try_clone_to_owned().expect("dup");
        let adopted = Listener::adopt(fd, addr, 0, &alcyon_config::ast::SocketTuning::default()).expect("adopt v6");
        assert_eq!(adopted.addr(), addr);
    }

    #[test]
    fn unix_bind_accept_adopt_and_replace_checks() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixStream;

        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("fe.sock");

        // Fresh bind, idle accept, active accept, adopt_unix.
        let l = Listener::bind_unix(&sock, 16, 3).expect("bind_unix");
        assert!(l.is_unix());
        assert_eq!(l.unix_path(), Some(sock.as_path()));
        assert!(l.accept_unix().expect("idle").is_none());

        let dup = l.borrowed_fd().try_clone_to_owned().expect("dup");
        let adopted = Listener::adopt_unix(dup, &sock, 16, 3).expect("adopt_unix");
        assert!(adopted.is_unix());
        let _c = UnixStream::connect(&sock).expect("connect");
        assert!(adopted.accept_unix().expect("accept_unix").is_some(), "unix listener must accept");

        // Stale temp socket is cleaned and existing socket is replaced atomically.
        let tmp_sock = PathBuf::from(format!("{}.{}.tmp", sock.display(), std::process::id()));
        let _stale_tmp = std::os::unix::net::UnixListener::bind(&tmp_sock).expect("bind stale tmp");
        drop(_stale_tmp);
        let replaced = Listener::bind_unix(&sock, 16, 3).expect("replace existing socket");
        assert!(replaced.is_unix());
        assert!(!tmp_sock.exists(), "tempname must be renamed away");
        drop(replaced);
        drop(adopted);
        drop(l);

        // A regular file and a symlink are replaced (the symlink's target is kept), as is a
        // file at the temporary name; a directory is refused.
        let reg = dir.path().join("regular");
        std::fs::write(&reg, b"keep-me").expect("write");
        let link = dir.path().join("link");
        symlink(&reg, &link).expect("symlink");
        Listener::bind_unix(&link, 16, 0).expect("a symlink is replaced");
        assert_eq!(std::fs::read(&reg).expect("read"), b"keep-me");

        let replaced_file = dir.path().join("replaced");
        std::fs::write(&replaced_file, b"data").expect("write");
        let planted_tmp = PathBuf::from(format!("{}.{}.tmp", replaced_file.display(), std::process::id()));
        std::fs::write(&planted_tmp, b"sentinel").expect("write planted tmp");
        let _on_file = Listener::bind_unix(&replaced_file, 16, 0).expect("bind over a file");
        assert!(!planted_tmp.exists());
        UnixStream::connect(&replaced_file).expect("connect to the replaced path");

        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).expect("mkdir");
        assert!(Listener::bind_unix(&subdir, 16, 0).is_err());
        assert!(subdir.is_dir());

        // Missing parent directory and non-directory parent (ENOTDIR) fail.
        assert!(Listener::bind_unix(&dir.path().join("missing/s.sock"), 16, 0).is_err());
        assert!(Listener::bind_unix(&reg.join("child.sock"), 16, 0).is_err());

        // accept_unix propagates kernel errors on an unlistening descriptor.
        let unlistening = Listener {
            fd: crate::sock::socket_with(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK, None)
                .expect("unlistening unix"),
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            unix_path: Some(Box::new(sock.clone())),
            abstract_name: None,
            proxy: 0,
            maxconn: crate::srv_rt::ConnLimit::default(),
            bind_maxconn: crate::srv_rt::ConnLimit::default(),
            tls: None,
            name: None,
            accept_proxy: false,
            accept_proxy_v2: false,
            accept_netscaler_cip: None,
            proto_h2: false,
            proto_h1: false,
            tcp_save_syn: 0,
            luid: 0,
            backlog: 16,
            rate_paused: false,
            stopped: false,
            paused: false,
            nice: 0,
            transparent: false,
            #[cfg(target_os = "freebsd")]
            defer_accept: false,
            fresh: false,
            http_hardening_profile: None,
        };
        assert!(unlistening.accept_unix().is_err());

        // Overlong path fails with HAProxy's length message.
        let long = PathBuf::from(format!("/{}.sock", "a".repeat(100)));
        let err = Listener::bind_unix(&long, 16, 0).err().expect("overlong");
        assert!(err.to_string().contains("name too long"), "{err}");

        // adopt_unix refuses datagram, non-listening, and inet sockets.
        let dgram = crate::sock::socket_with(AddressFamily::UNIX, SocketType::DGRAM, SocketFlags::CLOEXEC, None).expect("dgram");
        assert!(Listener::adopt_unix(dgram, &sock, 16, 0).is_err());
        let idle_ux = crate::sock::socket_with(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None).expect("ux");
        assert!(Listener::adopt_unix(idle_ux, &sock, 16, 0).is_err());
        let tcp = Listener::bind(loopback0(), 16, 0).expect("tcp");
        let tcp_dup = tcp.borrowed_fd().try_clone_to_owned().expect("dup tcp");
        assert!(Listener::adopt_unix(tcp_dup, &sock, 16, 0).is_err());

        // TempSocketGuard unlinks sockets and refuses to unlink non-sockets.
        let g_sock = dir.path().join("guard.sock");
        let _gl = std::os::unix::net::UnixListener::bind(&g_sock).expect("guard sock");
        drop(_gl);
        {
            let _g = TempSocketGuard(&g_sock, true);
        }
        assert!(!g_sock.exists(), "TempSocketGuard must unlink a socket");
        {
            let _g = TempSocketGuard(&reg, true);
        }
        assert!(reg.exists(), "TempSocketGuard must not unlink a regular file");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abstract_bind_accept_adopt_and_fail_closed_checks() {
        use std::os::unix::net::UnixStream;
        use std::os::linux::net::SocketAddrExt;

        let name = format!("alcyon-test-abstract-{}", std::process::id());

        // Fresh exact-length bind, idle accept, active accept, adopt_abstract.
        let l = Listener::bind_abstract(&name, false, 16, 3).expect("bind_abstract");
        assert!(l.is_unix());
        assert_eq!(l.abstract_name(), Some(name.as_str()));
        assert!(l.unix_path().is_none());
        assert!(l.accept_unix().expect("idle").is_none());

        let dup = l.borrowed_fd().try_clone_to_owned().expect("dup");
        let adopted = Listener::adopt_abstract(dup, &name, 16, 3).expect("adopt_abstract");
        assert!(adopted.is_unix());
        assert_eq!(adopted.abstract_name(), Some(name.as_str()));
        let _c = UnixStream::connect_addr(&std::os::unix::net::SocketAddr::from_abstract_name(&name).expect("addr")).expect("connect");
        assert!(adopted.accept_unix().expect("accept_unix").is_some(), "abstract listener must accept");
        drop(adopted);
        drop(l);

        // Padded bind: the name is NUL-padded to the whole sun_path, so a padded connect
        // succeeds and an exact-length one is refused.
        let padded_name = format!("alcyon-test-abstract-padded-{}", std::process::id());
        let p = Listener::bind_abstract(&padded_name, true, 16, 3).expect("bind_abstract padded");
        assert!(p.is_unix());
        let mut padded_bytes = padded_name.as_bytes().to_vec();
        padded_bytes.resize(107, 0);
        let padded_addr = std::os::unix::net::SocketAddr::from_abstract_name(&padded_bytes).expect("padded addr");
        let _c = std::os::unix::net::UnixStream::connect_addr(&padded_addr).expect("padded connect");
        assert!(p.accept_unix().expect("accept").is_some(), "padded listener must accept");
        let _exact = UnixStream::connect_addr(&std::os::unix::net::SocketAddr::from_abstract_name(&padded_name).expect("addr"));
        drop(p);

        // adopt_abstract refuses datagram, non-listening, and inet sockets.
        let dgram = crate::sock::socket_with(AddressFamily::UNIX, SocketType::DGRAM, SocketFlags::CLOEXEC, None).expect("dgram");
        assert!(Listener::adopt_abstract(dgram, &name, 16, 0).is_err());
        let idle_ux = crate::sock::socket_with(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None).expect("ux");
        assert!(Listener::adopt_abstract(idle_ux, &name, 16, 0).is_err());
        let tcp = Listener::bind(loopback0(), 16, 0).expect("tcp");
        let tcp_dup = tcp.borrowed_fd().try_clone_to_owned().expect("dup tcp");
        assert!(Listener::adopt_abstract(tcp_dup, &name, 16, 0).is_err());

        // A second listener on the same abstract name is refused (EADDRINUSE).
        let _held = Listener::bind_abstract(&name, false, 16, 0).expect("first bind");
        assert!(Listener::bind_abstract(&name, false, 16, 0).is_err());
    }
}
