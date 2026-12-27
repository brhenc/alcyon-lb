// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Ports for tests (T766): on its own so that the other crates' tests can include it by path
//! (it needs `rustix` with `net` and `fs`, nothing of alcyon).
#![allow(dead_code)]

use std::fs::File;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// Ports handed out by [`reserve_addr`], as `(first, count)`: all outside the kernel's
/// ephemeral range (`/proc/sys/net/ipv4/ip_local_port_range`, 32768-60999 by default). A whole
/// run of the suite keeps about 11,400 of them until it exits, and two runs happen at once
/// (two worktrees), so one window is not enough (T766). The first is used up before the
/// others are tried: they hold more ports that tests write literally (8001..19999).
const WINDOWS: [(u16, u16); 3] = [(20000, 12768), (10000, 10000), (61000, 4000)];

/// How many ports the [`WINDOWS`] hold.
pub const CAPACITY: u32 = 26768;

/// Whether `port` is one [`reserve_addr`] can hand out, for a test that derives a second port.
pub fn in_window(port: u16) -> bool {
    WINDOWS.iter().any(|&(first, count)| port >= first && port - first < count)
}

/// The `i`th port a process tries, `i < CAPACITY`; `start` spreads processes apart.
pub fn candidate(start: u32, i: u32) -> u16 {
    let [(first, count), (low, low_count), (high, high_count)] = WINDOWS.map(|(f, c)| (u32::from(f), u32::from(c)));
    let port = if i < count {
        first + (start + i) % count
    } else {
        let k = (start + i - count) % (low_count + high_count);
        if k < low_count { low + k } else { high + k - low_count }
    };
    u16::try_from(port).expect("a window ends at or below 65535")
}

/// Lock files held until the process exits.
static HELD: Mutex<Vec<File>> = Mutex::new(Vec::new());

/// A loopback address on which the test can start a listener, for example the frontend
/// of an alcyon it is about to spawn.
///
/// Picking a port by binding `:0`, dropping the listener and binding again later loses a
/// race. Between the drop and the rebind, the kernel can hand the same port to any
/// `connect()` or `bind(:0)` in the test run, and the proxy then fails to start. And
/// because alcyon binds with `SO_REUSEPORT`, two proxies given the same port can both
/// start, so one test's requests reach another test's proxy. Both happened in the suite.
///
/// So a port here:
/// * comes from outside the ephemeral range, so the kernel never assigns it to anyone;
/// * is exclusively `flock`ed under the temp directory, so no other test in this
///   process or in a concurrently running test process (another worktree, an oracle run)
///   is given it. The lock is held until the process exits, and the kernel drops it then,
///   even after a crash;
/// * was bindable at the moment it was handed out, which skips ports that something
///   outside the tests is using.
///
/// The caller binds later, so a short window remains in which a process outside the tests
/// could take the port; the lock only excludes other users of this helper.
pub fn reserve_addr() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Start each process somewhere different so concurrent runs rarely contend for a lock.
    let start = std::process::id().wrapping_mul(97) % CAPACITY;
    for _ in 0..CAPACITY {
        let port = candidate(start, NEXT.fetch_add(1, Ordering::Relaxed) % CAPACITY);
        if reserve_this(port) {
            return SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        }
    }
    panic!("no free test port in {WINDOWS:?} (first, count)");
}

/// Reserves `port` as [`reserve_addr`] does, for a test that needs one at a distance from
/// another. `false` when some test has it or something outside the tests uses it.
pub fn reserve_this(port: u16) -> bool {
    let dir = std::env::temp_dir().join("alcyon-test-ports");
    std::fs::create_dir_all(&dir).expect("create the port lock directory");
    let Ok(file) = File::create(dir.join(port.to_string())) else { return false };
    if rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
        return false;
    }
    let free = bindable(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    if free {
        HELD.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(file);
    }
    free
}

/// A socket closed on `exec`: in the call itself, or just after it on macOS, which cannot.
pub fn socket(family: rustix::net::AddressFamily, kind: rustix::net::SocketType) -> rustix::io::Result<std::os::fd::OwnedFd> {
    #[cfg(not(target_os = "macos"))]
    return rustix::net::socket_with(family, kind, rustix::net::SocketFlags::CLOEXEC, None);
    #[cfg(target_os = "macos")]
    {
        let fd = rustix::net::socket(family, kind, None)?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        Ok(fd)
    }
}

/// Whether `addr` can be bound: for TCP the way alcyon binds (`SO_REUSEADDR`) and without
/// listening, and for UDP by anyone.
///
/// `TcpListener::bind` listens. A test that spawns a process at that moment forks a child
/// holding a copy of every open descriptor until it execs, so the probe could outlive its
/// drop by a few hundred microseconds, still listening, and alcyon's bind then failed with
/// `EADDRINUSE` (traced in `tcp_proxy` under concurrent runs). A socket that is only bound
/// does not conflict with a later `SO_REUSEADDR` bind, wherever copies of it live.
pub fn bindable(addr: SocketAddr) -> bool {
    use rustix::net::{AddressFamily, SocketType};
    let family = if addr.is_ipv4() { AddressFamily::INET } else { AddressFamily::INET6 };
    let Ok(fd) = socket(family, SocketType::STREAM)
    else {
        return false;
    };
    if !(rustix::net::sockopt::set_socket_reuseaddr(&fd, true).is_ok() && rustix::net::bind(&fd, &addr).is_ok()) {
        return false;
    }
    // The same port for UDP, with no reuse option, so the bind fails if anything holds it. A
    // QUIC listener holds only UDP, with `SO_REUSEPORT`: an alcyon a failed test left running
    // kept its port, the TCP probe alone handed it out again, and the next QUIC test's alcyon
    // joined the orphan's reuseport group and lost datagrams to it (2026-11-09,
    // tests/it/common_helpers.rs).
    let Ok(udp) = socket(family, SocketType::DGRAM)
    else {
        return false;
    };
    if rustix::net::bind(&udp, &addr).is_err() {
        return false;
    }
    // A child forked meanwhile has a copy until it execs (see above). With the option set now, the
    // copy does not stop a QUIC listener from binding the port.
    rustix::net::sockopt::set_socket_reuseport(&udp, true).is_ok()
}

/// [`reserve_addr`] on `[::1]`: the same port range and lock, and the port is free there too.
pub fn reserve_addr_v6() -> SocketAddr {
    for _ in 0..CAPACITY {
        let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, reserve_port(), 0, 0));
        if bindable(addr) {
            return addr;
        }
    }
    panic!("no free test port on [::1]");
}

/// A listener on a reserved port, for a fake server that the test closes while its proxy may
/// still dial it (a retry, a health check, a queued stream): no other test's server can be
/// given the port, as it could be after `bind("127.0.0.1:0")`.
pub fn reserved_listener() -> TcpListener {
    TcpListener::bind(reserve_addr()).expect("bind a reserved port")
}

/// The port of [`reserve_addr`].
pub fn reserve_port() -> u16 {
    reserve_addr().port()
}
