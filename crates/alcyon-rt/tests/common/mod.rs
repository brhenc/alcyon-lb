// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Shared helpers for the alcyon-rt integration tests.
//!
//! Each test file that uses this says `mod common;`; not every file uses every helper.
#![allow(dead_code)]

use std::fs::File;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Mutex;

/// Ports handed out by [`reserve_addr`]: below the kernel's ephemeral range
/// (`/proc/sys/net/ipv4/ip_local_port_range`, 32768-60999 by default).
const FIRST: u16 = 20000;
const COUNT: u16 = 12768;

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
/// * comes from below the ephemeral range, so the kernel never assigns it to anyone;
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
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Start each process somewhere different so concurrent runs rarely contend for a lock.
    let start = u16::try_from(std::process::id().wrapping_mul(97) % u32::from(COUNT)).unwrap_or(0);
    for _ in 0..COUNT {
        let i = NEXT.fetch_add(1, Ordering::Relaxed) % COUNT;
        let port = FIRST + (start + i) % COUNT;
        if reserve_this(port) {
            return SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        }
    }
    panic!("no free test port in {FIRST}..{}", FIRST + COUNT);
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

/// Whether `addr` can be bound: for TCP the way alcyon binds (`SO_REUSEADDR`) and without
/// listening, and for UDP by anyone.
///
/// `TcpListener::bind` listens. A test that spawns a process at that moment forks a child
/// holding a copy of every open descriptor until it execs, so the probe could outlive its
/// drop by a few hundred microseconds, still listening, and alcyon's bind then failed with
/// `EADDRINUSE` (traced in `tcp_proxy` under concurrent runs). A socket that is only bound
/// does not conflict with a later `SO_REUSEADDR` bind, wherever copies of it live.
pub fn bindable(addr: SocketAddr) -> bool {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let Ok(fd) = rustix::net::socket_with(AddressFamily::INET, SocketType::STREAM, SocketFlags::CLOEXEC, None)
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
    let Ok(udp) = rustix::net::socket_with(AddressFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC, None)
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

/// The port of [`reserve_addr`].
pub fn reserve_port() -> u16 {
    reserve_addr().port()
}

/// Steps an in-process engine until `done` holds, for up to two seconds.
///
/// A fixed number of steps is a guess at how long the kernel takes to deliver a connection
/// to the listener, and on a loaded machine (the whole suite runs in parallel) the guess is
/// short. Returns whether `done` held; the caller asserts on the value it wanted, so a real
/// failure still reports what it saw.
pub fn drive_until(engine: &mut alcyon_rt::engine::Engine, mut done: impl FnMut(&alcyon_rt::engine::Engine) -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        let _ = engine.run_once();
        if done(engine) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    false
}

/// Waits up to five seconds for something to accept connections on `addr`. The probe
/// connection is closed without sending anything.
pub fn wait_listening(addr: SocketAddr) -> bool {
    wait_listening_for(addr, std::time::Duration::from_secs(5))
}

/// [`wait_listening`] with its own deadline, for a configuration that takes long to load: an
/// 8 MiB `tcp-check send-lf` took 5.3 s to listen in a debug build on a slower host (12-12),
/// past the 5 s that is enough for everything else. A configuration that is refused takes the
/// whole deadline to fail, so keep it to tests that expect to listen.
pub fn wait_listening_for(addr: SocketAddr, limit: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    while std::time::Instant::now() < deadline {
        if accepts(addr, std::time::Duration::from_millis(200)) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

/// Whether something accepts a connection on `addr`. On a BSD `connect_timeout` may answer `Ok`
/// for a refused one (the error comes while it polls); such a socket has no other end.
pub fn accepts(addr: SocketAddr, limit: std::time::Duration) -> bool {
    std::net::TcpStream::connect_timeout(&addr, limit).is_ok_and(|s| cfg!(target_os = "linux") || s.peer_addr().is_ok())
}

/// Waits up to ten seconds until every address and socket file listed is listening, without
/// connecting: a test that counts connections or log lines sees none of this.
///
/// Sockets open one after the other. The stats sockets of `alcyon` listen before its
/// frontends do, so the first (or the file of one) being there says nothing of the next one:
/// name every one the test uses. `HAProxy` renames a socket file into place before it
/// listens, so there not even the file says that a connect will succeed.
pub fn wait_bound(tcp: &[SocketAddr], unix: &[&std::path::Path]) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if tcp.iter().all(|a| tcp_listens(*a)) && unix.iter().all(|p| unix_listens(p)) {
            return true;
        }
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// [`wait_bound`] for every `bind <ip>:<port>` and `stats socket <path>` line of the
/// configuration text `cfg`. A bind written any other way (a name, `*`, QUIC) is not waited
/// for.
pub fn wait_config(cfg: &str) -> bool {
    let (mut tcp, mut unix) = (Vec::new(), Vec::new());
    for line in cfg.lines() {
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["bind", addrs, ..] => tcp.extend(addrs.split(',').filter_map(|a| a.parse::<SocketAddr>().ok())),
            ["stats", "socket", path, ..] if path.starts_with('/') => unix.push(std::path::Path::new(path)),
            _ => {}
        }
    }
    wait_bound(&tcp, &unix)
}

/// Whether `/proc/net/tcp` (or `tcp6`) has a socket in the state LISTEN (`0A`) on `addr`.
#[cfg(target_os = "linux")]
pub fn tcp_listens(addr: SocketAddr) -> bool {
    // Each 32-bit word of the address as the host reads it, the port in host order.
    let word = |w: &[u8]| format!("{:08X}", u32::from_ne_bytes([w[0], w[1], w[2], w[3]]));
    let (table, ip): (_, String) = match addr.ip() {
        std::net::IpAddr::V4(ip) => ("/proc/net/tcp", word(&ip.octets())),
        std::net::IpAddr::V6(ip) => ("/proc/net/tcp6", ip.octets().chunks(4).map(word).collect()),
    };
    let local = format!("{ip}:{:04X}", addr.port());
    std::fs::read_to_string(table).unwrap_or_default().lines().any(|l| {
        let mut f = l.split_whitespace().skip(1);
        f.next() == Some(local.as_str()) && f.nth(1) == Some("0A")
    })
}

/// Waits up to ten seconds until the proxy has accepted `client` (an IPv4 connection on this host)
/// and read all that was sent on it so far, or has closed it.
///
/// The proxy's timers start when it does that, not when the client connects or writes, and on a
/// loaded host it can be hundreds of milliseconds later: a test that measures one starts its own
/// clock here.
pub fn wait_taken(client: &std::net::TcpStream) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        // States: 1 established, 3 a handshake not over. In the backlog a connection has no inode.
        if other_end(client).is_some_and(|(state, unread, inode)| unread == 0 && state != 3 && (state != 1 || inode != 0)) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    false
}

/// The state, the count of bytes not read yet and the inode of the socket at the other end of
/// `client`, asked of the kernel for that one socket (`sock_diag(7)`). `/proc/net/tcp` has them
/// too, but took 230 ms to read with 80,000 connections in TIME_WAIT on the host.
#[cfg(target_os = "linux")]
fn other_end(client: &std::net::TcpStream) -> Option<(u8, u32, u32)> {
    use rustix::net::{netlink, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
    let (Ok(SocketAddr::V4(me)), Ok(SocketAddr::V4(proxy))) = (client.local_addr(), client.peer_addr()) else {
        panic!("wait_taken is for IPv4 connections");
    };
    // `struct nlmsghdr`, a request of type SOCK_DIAG_BY_FAMILY, then `struct inet_diag_req_v2`.
    let mut req = Vec::with_capacity(72);
    req.extend(72u32.to_ne_bytes());
    req.extend(20u16.to_ne_bytes());
    req.extend(1u16.to_ne_bytes());
    req.extend([0; 8]);
    req.extend([2, 6, 0, 0]); // AF_INET, TCP
    req.extend(u32::MAX.to_ne_bytes()); // any state
    req.extend(proxy.port().to_be_bytes());
    req.extend(me.port().to_be_bytes());
    for ip in [proxy.ip(), me.ip()] {
        req.extend(ip.octets());
        req.extend([0; 12]);
    }
    req.extend([0; 4]); // any interface
    req.extend([0xff; 8]); // no cookie
    let nl = rustix::net::socket_with(AddressFamily::NETLINK, SocketType::DGRAM, SocketFlags::CLOEXEC, Some(netlink::SOCK_DIAG)).expect("netlink");
    rustix::net::send(&nl, &req, SendFlags::empty()).expect("ask sock_diag");
    let mut msg = [0u8; 1024];
    let n = rustix::net::recv(&nl, &mut msg[..], RecvFlags::empty()).expect("sock_diag's answer");
    let word = |at: usize| u32::from_ne_bytes([msg[at], msg[at + 1], msg[at + 2], msg[at + 3]]);
    // `struct inet_diag_msg` follows the header; an error (no such socket) has another type.
    (n >= 88 && msg[4..6] == 20u16.to_ne_bytes()).then(|| (msg[17], word(72), word(84)))
}

/// Whether the socket file `path` is there and its socket listens. `/proc/net/unix` keeps the
/// name a socket was bound with: `<path>.<pid>.tmp`, renamed since, for `alcyon` and `HAProxy`.
/// The flag is `__SO_ACCEPTCON`.
#[cfg(target_os = "linux")]
pub fn unix_listens(path: &std::path::Path) -> bool {
    let name = path.to_string_lossy();
    path.exists()
        && std::fs::read_to_string("/proc/net/unix").unwrap_or_default().lines().any(|l| {
            let mut f = l.split_whitespace().skip(3);
            let listens = f.next() == Some("00010000");
            listens && f.nth(3).and_then(|p| p.strip_prefix(&*name)).is_some_and(|rest| rest.is_empty() || rest.ends_with(".tmp"))
        })
}

/// The BSDs have no `/proc/net`: `netstat` lists the listening sockets, as `address.port`.
#[cfg(not(target_os = "linux"))]
pub fn tcp_listens(addr: SocketAddr) -> bool {
    let out = std::process::Command::new("netstat").args(["-an", "-p", "tcp"]).output().expect("netstat");
    let local = format!("{}.{}", addr.ip(), addr.port());
    String::from_utf8_lossy(&out.stdout).lines().any(|l| {
        let f: Vec<_> = l.split_whitespace().collect();
        f.get(3) == Some(&local.as_str()) && f.last() == Some(&"LISTEN")
    })
}

/// As on Linux, except that `netstat` does not tell a connection in the backlog from an accepted
/// one: a client that has sent nothing is only known to be connected.
#[cfg(not(target_os = "linux"))]
fn other_end(client: &std::net::TcpStream) -> Option<(u8, u32, u32)> {
    let name = |a: std::io::Result<SocketAddr>| a.map(|a| format!("{}.{}", a.ip(), a.port())).expect("address");
    let (me, proxy) = (name(client.local_addr()), name(client.peer_addr()));
    let out = std::process::Command::new("netstat").args(["-an", "-p", "tcp"]).output().expect("netstat");
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| {
        let f: Vec<_> = l.split_whitespace().collect();
        let state = match *f.get(5).filter(|_| f[3] == proxy && f[4] == me)? {
            "ESTABLISHED" => 1,
            "SYN_RCVD" => 3,
            _ => 8,
        };
        Some((state, f[1].parse().ok()?, 1))
    })
}

/// Whether the socket file `path` is there: the BSDs' `netstat` does not say who listens.
#[cfg(not(target_os = "linux"))]
pub fn unix_listens(path: &std::path::Path) -> bool {
    path.exists()
}

/// How many IPv4 connections made to one of `addrs` are established, counted at that end.
#[cfg(target_os = "linux")]
pub fn established_to(addrs: &[SocketAddr]) -> usize {
    let ports: Vec<String> = addrs.iter().map(|a| format!(":{:04X}", a.port())).collect();
    let table = std::fs::read_to_string("/proc/net/tcp").expect("tcp");
    let open = |l: &&str| {
        let mut words = l.split_whitespace().skip(1);
        let (local, state) = (words.next().unwrap_or(""), words.nth(1));
        state == Some("01") && ports.iter().any(|p| local.ends_with(p))
    };
    table.lines().filter(open).count()
}

#[cfg(not(target_os = "linux"))]
pub fn established_to(addrs: &[SocketAddr]) -> usize {
    let ports: Vec<String> = addrs.iter().map(|a| format!(".{}", a.port())).collect();
    let out = std::process::Command::new("netstat").args(["-an", "-p", "tcp"]).output().expect("netstat");
    let open = |l: &&str| {
        let f: Vec<_> = l.split_whitespace().collect();
        f.get(5) == Some(&"ESTABLISHED") && ports.iter().any(|p| f[3].ends_with(p.as_str()))
    };
    String::from_utf8_lossy(&out.stdout).lines().filter(open).count()
}

/// CPU time (user and system) `pid` has used, in hundredths of a second.
#[cfg(target_os = "linux")]
pub fn cpu_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("/proc/<pid>/stat");
    // The fields after the command name, which is in parentheses and may hold spaces: utime and
    // stime are the 14th and 15th of the line.
    let f: Vec<&str> = stat.rsplit_once(')').expect("comm").1.split_whitespace().collect();
    f[11].parse::<u64>().expect("utime") + f[12].parse::<u64>().expect("stime")
}

/// A line of `/proc/<pid>/status` in kB: `VmRSS`, or the peak of it, `VmHWM`.
#[cfg(target_os = "linux")]
fn status_kb(pid: u32, key: &str) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("/proc/<pid>/status");
    let line = s.lines().find(|l| l.starts_with(key)).expect(key);
    line.split_whitespace().nth(1).expect("value").parse().expect("number")
}

/// Resident memory of `pid` in kB.
#[cfg(target_os = "linux")]
pub fn rss_kb(pid: u32) -> u64 {
    status_kb(pid, "VmRSS:")
}

/// The most `pid` ever had resident, in kB.
#[cfg(target_os = "linux")]
pub fn peak_rss_kb(pid: u32) -> u64 {
    status_kb(pid, "VmHWM:")
}

/// How many descriptors `pid` has open; 0 once it is gone.
#[cfg(target_os = "linux")]
pub fn open_fds(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, Iterator::count)
}

/// Whether `pid` runs: neither gone nor waiting for its parent to ask how it ended.
#[cfg(target_os = "linux")]
pub fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, r)| !r.trim_start().starts_with('Z')))
}

/// One column of the BSDs' `ps` for `pid`; empty once it is gone.
#[cfg(not(target_os = "linux"))]
fn ps(pid: u32, column: &str) -> String {
    let out = std::process::Command::new("ps").args(["-ww", "-o", &format!("{column}="), "-p", &pid.to_string()]).output().expect("ps");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[cfg(not(target_os = "linux"))]
pub fn cpu_ticks(pid: u32) -> u64 {
    // [hours:]minutes:seconds.hundredths
    let t = ps(pid, "time");
    let (whole, hundredths) = t.rsplit_once('.').expect("ps time");
    whole.split(':').fold(0, |n, f| n * 60 + f.parse::<u64>().expect("ps time")) * 100 + hundredths.parse::<u64>().expect("ps time")
}

#[cfg(not(target_os = "linux"))]
pub fn rss_kb(pid: u32) -> u64 {
    ps(pid, "rss").parse().expect("ps rss")
}

#[cfg(not(target_os = "linux"))]
pub fn open_fds(pid: u32) -> usize {
    let out = std::process::Command::new("fstat").args(["-p", &pid.to_string()]).output().expect("fstat");
    // The fourth column is a number, with a star where it is no file; `text`, `wd` and `root` are not open.
    let is_fd = |l: &&str| l.split_whitespace().nth(3).is_some_and(|f| f.trim_end_matches('*').parse::<u32>().is_ok());
    String::from_utf8_lossy(&out.stdout).lines().filter(is_fd).count()
}

#[cfg(not(target_os = "linux"))]
pub fn alive(pid: u32) -> bool {
    let state = ps(pid, "state");
    !state.is_empty() && !state.starts_with('Z')
}

/// The command line of `pid`; empty once it is gone.
#[cfg(target_os = "linux")]
pub fn args_of(pid: u32) -> Vec<String> {
    let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    line.split(|&b| b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// As on Linux, for arguments without spaces.
#[cfg(not(target_os = "linux"))]
pub fn args_of(pid: u32) -> Vec<String> {
    ps(pid, "args").split_whitespace().map(str::to_string).collect()
}

/// The host's name, as `%[hostname]` gives it.
pub fn hostname() -> String {
    rustix::system::uname().nodename().to_string_lossy().into_owned()
}

/// Stops a spawned `alcyon` the way it exits cleanly -- `SIGUSR1`, the soft stop -- and waits
/// for it; `SIGKILL` only if it is still there after five seconds.
///
/// Under `cargo llvm-cov` the spawned binary is instrumented, but it writes its coverage
/// profile only on a normal exit. A test that ends the daemon with `SIGKILL` therefore runs
/// its code and counts for nothing: `harness/covercheck.py` reported the HTTP/2 client read
/// path (`proxy.rs`) as executed by no test while `h2_multiplexing` drove it on every run.
/// Every test that spawns the binary ends it through here.
pub fn stop(child: &mut std::process::Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    if let Some(pid) = i32::try_from(child.id()).ok().and_then(rustix::process::Pid::from_raw) {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::Usr1);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let dump = dump_slow_stop(child.id());
    let is_haproxy = std::fs::read_to_string(format!("/proc/{}/comm", child.id())).is_ok_and(|c| c.trim() == "haproxy");
    let _ = child.kill();
    let _ = child.wait();
    // 12-05: a SIGKILLed alcyon writes no coverage profile, so covercheck reports what the test
    // ran as run by no test -- and only under load, when the race is lost (TUNEBUFS: a held
    // connection and a 5 s origin sleep against this 5 s wait). Fail here instead, every time,
    // so the test's author sees it in a plain `cargo test`. Not during a panic (the test is
    // already failing), and not for the tests in SLOW_STOP_BACKLOG (they did this on 12-05;
    // fix one, then take it off the list). libtest names a test's thread after the test; with
    // --test-threads=1 the test runs on "main" and this check is off.
    // A reference `HAProxy` writes no profile, and at times takes longer to end its sessions.
    let me = std::thread::current();
    let name = me.name().unwrap_or("main");
    if !is_haproxy && !std::thread::panicking() && name != "main" && !SLOW_STOP_BACKLOG.contains(&name) {
        panic!(
            "{name}: alcyon was still running 5 s after SIGUSR1 (the soft stop) and had to be \
             killed, so its coverage profile is lost. Close the test's own client connections \
             (drop them, `let _ = conn;` does not) and make test servers close when alcyon \
             closes, before common::stop. What it was waiting on: {}",
            dump.as_deref().map_or_else(|| "<no dump>".to_string(), |p| p.display().to_string())
        );
    }
}

/// An alcyon that outlived its soft stop, before it is killed: each thread's `wchan` and
/// `syscall`, its sockets (`ss`) and the stacks of its threads (`eu-stack`), to
/// `slowstop-<time>-<pid>.txt` in the suite's hang-dump directory (`$ALCYON_HANG_DUMP_DIR`,
/// else `~/.cache/alcyon/gate-state`). T660: the soft-stop failures were seen only under the
/// gate's load and never reproduced, so the next one has to say what the proxy held. Never
/// panics; `None` when nothing could be written.
fn dump_slow_stop(pid: u32) -> Option<std::path::PathBuf> {
    use std::fmt::Write as _;
    let dir = std::env::var_os("ALCYON_HANG_DUMP_DIR").map(std::path::PathBuf::from).or_else(|| {
        let cache = std::env::var_os("XDG_CACHE_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::Path::new(&h).join(".cache")))?;
        Some(cache.join("alcyon").join("gate-state"))
    })?;
    std::fs::create_dir_all(&dir).ok()?;
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let path = dir.join(format!("slowstop-{secs}-{pid}.txt"));
    let test = std::thread::current().name().unwrap_or("main").to_string();
    let mut out = format!("test {test}\npid {pid}: still running 5 s after SIGUSR1\n");
    let mut tasks: Vec<u64> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map(|d| d.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default();
    tasks.sort_unstable();
    for tid in tasks {
        let read = |what: &str| {
            std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/{what}"))
                .map_or_else(|e| format!("<{e}>"), |v| v.trim().to_string())
        };
        let _ = writeln!(out, "  tid {tid} comm={} wchan={} syscall={}", read("comm"), read("wchan"), read("syscall"));
    }
    // A tool that hangs must not hold the test: each gets 10 s. Its output goes to a file, not
    // a pipe nobody reads while it runs (`ss` fills a pipe and blocks).
    let run = |cmd: &mut std::process::Command| -> String {
        let Ok(file) = tempfile::tempfile() else {
            return "<no temp file>\n".to_string();
        };
        let (Ok(o), Ok(e)) = (file.try_clone(), file.try_clone()) else {
            return "<no temp file>\n".to_string();
        };
        let Ok(mut c) = cmd.env("DEBUGINFOD_URLS", "").stdin(std::process::Stdio::null()).stdout(o).stderr(e).spawn() else {
            return "<not run>\n".to_string();
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline && matches!(c.try_wait(), Ok(None)) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if matches!(c.try_wait(), Ok(None)) {
            let _ = c.kill();
        }
        let _ = c.wait();
        let mut file = file;
        let mut got = String::new();
        let _ = std::io::Seek::rewind(&mut file);
        let _ = std::io::Read::read_to_string(&mut file, &mut got);
        got
    };
    let tag = format!("pid={pid},");
    let ss = run(std::process::Command::new("ss").args(["-tuanpx"]));
    let _ = writeln!(out, "==== sockets (ss)");
    for line in ss.lines().filter(|l| l.contains(&tag)) {
        let _ = writeln!(out, "  {line}");
    }
    let _ = writeln!(out, "==== stacks (eu-stack)\n{}", run(std::process::Command::new("eu-stack").args(["-p", &pid.to_string()])));
    std::fs::write(&path, out).ok()?;
    Some(path)
}

/// Tests that ended alcyon with SIGKILL on 12-05 (a full `cargo test -p alcyon-rt --tests` run
/// with every fallback logged), before `stop` failed on it. A backlog, not a permission: take a
/// test off when it stops cleanly; add none.
const SLOW_STOP_BACKLOG: &[&str] = &[
    "abortonclose::a_connecting_request_is_dropped_only_with_abortonclose",
    // 12-05 22:12: failed this way in 3 gate runs in a row (never alone, 0 in 60 under load);
    // same cause as the line above, worked in case C0193-CHECKSTOP. Take both off together.
    "client_gone_while_blocked::a_client_reset_while_its_socket_is_not_polled_costs_no_cpu",
    "h2_alpn_settings::an_h2_alpn_client_that_sends_nothing_is_sent_nothing",
    "h3_connection_session::the_transport_windows_follow_bufsize_and_the_stream_data_ratio::mux",
    "h3_connection_session::the_transport_windows_follow_bufsize_and_the_stream_data_ratio::relay",
    "h3_field_validity::a_huffman_name_with_a_byte_that_is_not_utf8_resets_the_stream::relay",
    "h3_field_validity::a_literal_name_with_a_byte_that_is_not_utf8_resets_the_stream::relay",
    "h3_field_validity::a_path_with_a_byte_that_is_not_utf8_resets_the_stream_only::relay",
    "h3_field_validity::a_utf8_value_is_forwarded_byte_for_byte::relay",
    "h3_field_validity::a_value_with_a_byte_that_is_not_utf8_is_forwarded_byte_for_byte::relay",
    "h3_field_validity::many_bad_streams_do_not_cost_the_connection::relay",
    "h3_field_validity::valid_requests_with_unusual_fields_are_served::relay",
    "h3_mux_drain::a_reset_from_the_client_aborts_its_stream_as_on_h2",
    "h3_mux_drain::the_stream_after_an_idle_gap_is_timed_from_its_own_start",
    "h3_mux_drain::the_stream_after_a_reset_stream_is_timed_from_its_own_start",
    "h3_mux_edges::a_close_delimited_response_ends_the_stream_with_its_fin::mux",
    "h3_mux_edges::a_close_delimited_response_ends_the_stream_with_its_fin::relay",
    "h3_mux_edges::an_upload_the_client_resets_ends_its_server_connection",
    "h3_mux_edges::a_response_larger_than_the_clients_window_arrives_whole::mux",
    "h3_mux_edges::a_response_larger_than_the_clients_window_arrives_whole::relay",
    "h3_mux_edges::a_response_the_server_cuts_short_resets_the_stream",
    "h3_mux_edges::a_response_without_a_body_ends_with_its_head::mux",
    "h3_mux_edges::a_response_without_a_body_ends_with_its_head::relay",
    "h3_mux_edges::retry_on_empty_response_serves_every_stream::mux",
    "h3_mux_edges::retry_on_empty_response_serves_every_stream::relay",
    "h3_mux_edges::stop_sending_on_a_response_ends_its_server_connection::mux",
    "h3_mux_edges::stop_sending_on_a_response_ends_its_server_connection::relay",
    "h3_owner_close_counters::reject_releases_the_slot::mux",
    "h3_owner_close_counters::reject_releases_the_slot::relay",
    "h3_port_reuse::a_new_client_on_the_source_port_of_a_pinned_peer_is_served_by_the_stopping_process",
    "h3_request_framing_to_backend::a_chunked_response_arrives_as_its_payload::relay",
    "h3_request_framing_to_backend::a_chunked_response_trailer_is_reframed::relay",
    "h3_request_framing_to_backend::an_oversized_data_frame_is_refused_before_its_payload::relay",
    "h3_request_framing_to_backend::connection_specific_fields_never_reach_the_server::relay",
    "h3_request_framing_to_backend::content_length_matches_the_data_frames::relay",
    "hostile_peer_stalls::an_h2_client_with_a_spent_connection_window_costs_no_cpu_and_resumes_on_window_update",
    "hostile_peer_stalls::an_h2_client_with_a_zero_stream_window_costs_no_cpu_and_resumes_on_window_update",
    "quic_ack_frequency_compliance::a_waiting_stream_sees_live_counts_in_the_response_rules",
    "rate_limit::rate_pause_with_global_maxconn",
    "request_framing_smuggling::chunk_syntax",
    "server_disabled_use_server::force_be_switch_in_tcp_mode_and_on_a_default_backend",
    "server_init_state::row04_init_state_down_one_ok_is_up",
    "server_init_state::row05_init_state_fully_down_one_ok_still_down",
    "server_init_state::row06_init_state_fully_down_two_oks_is_up",
    "server_init_state::row08_default_server_init_state_fully_down",
    "server_init_state::row09_disabled_overrides_init_state",
    "server_init_state::row14_init_state_down_without_check",
    "server_init_state::row16_enabled_after_init_state_down",
    "stats_page_streaming::an_h2_page_waits_for_a_closed_window_in_a_buffer",
    "tcp_keepalive::keepalive_options_on_a_tcp_mode_frontend",
    "tos_mark_actions::mode_tcp_tcp_request_content_set_bc_tos",
];

/// A spawned `alcyon` that is stopped when it goes out of scope, also when the test panics
/// before it reaches its own `stop` call. Derefs to `Child`, so `common::stop(&mut alcyon)`,
/// `alcyon.id()` and `alcyon.stdout.take()` keep working. `stop` is a no-op on a child that has
/// already exited, so an explicit `common::stop` followed by the drop is harmless.
pub struct Alcyon(pub std::process::Child);

impl std::ops::Deref for Alcyon {
    type Target = std::process::Child;
    fn deref(&self) -> &std::process::Child {
        &self.0
    }
}

impl std::ops::DerefMut for Alcyon {
    fn deref_mut(&mut self) -> &mut std::process::Child {
        &mut self.0
    }
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        stop(&mut self.0);
    }
}

thread_local! {
    /// The HTTP/3 path (`relay` or `mux`) of the alcyon the test on this thread starts, set by
    /// [`h3_both_paths!`]; empty, the environment's `ALCYON_H3_PATH` decides as in alcyon.
    static H3_PATH: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
}

/// Runs `test` with every alcyon this thread starts through [`alcyon_command`] on the HTTP/3
/// path `path` (T511: `tune.alcyon.h3-path`, through `ALCYON_H3_PATH` in the child's
/// environment).
pub fn on_h3_path(path: &'static str, test: impl FnOnce()) {
    H3_PATH.with(|p| p.set(path));
    test();
}

/// The test on this thread runs its alcyon with HTTP/3 streams through the mux.
pub fn h3_mux() -> bool {
    match H3_PATH.with(std::cell::Cell::get) {
        "" => std::env::var("ALCYON_H3_PATH").map_or(true, |v| v != "relay"),
        p => p == "mux",
    }
}

/// `mux` or `relay`: the HTTP/3 path of the alcyon the test on this thread starts, for names
/// (directories, sockets) that must not collide between the two copies of a [`h3_both_paths!`]
/// test running in parallel.
pub fn h3_path_name() -> &'static str {
    if h3_mux() { "mux" } else { "relay" }
}

/// `Command::new` for the alcyon under test, on this thread's HTTP/3 path.
pub fn alcyon_command(bin: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut c = std::process::Command::new(bin);
    let path = H3_PATH.with(std::cell::Cell::get);
    if !path.is_empty() {
        c.env("ALCYON_H3_PATH", path);
    }
    c
}

/// Each test fn twice, `<name>::relay` and `<name>::mux` (T511): the HTTP/3 tests run on
/// both paths of `tune.alcyon.h3-path`, in parallel as any two tests, so the gate's coverage
/// sees the mux's lines and the relay keeps its tests until it is removed (slice H5).
#[macro_export]
macro_rules! h3_both_paths {
    ($(#[$m:meta])* fn $name:ident() $body:block) => {
        mod $name {
            #[allow(unused_imports)]
            use super::*;
            fn both_paths_body() $body
            $(#[$m])*
            #[test]
            fn relay() {
                $crate::common::on_h3_path("relay", both_paths_body);
            }
            $(#[$m])*
            #[test]
            fn mux() {
                $crate::common::on_h3_path("mux", both_paths_body);
            }
        }
    };
}

/// `$ALCYON_REFERENCE/<rel>`: a file of the reference `HAProxy` builds (T630; README, "Running the
/// oracle tests"), for example `haproxy/haproxy`, `haproxy-quic/haproxy` or
/// `haproxy-1.0.2/haproxy102`. `None`, after a line saying why the caller skips, when the
/// variable is unset or empty or the file is not there. There is no default under anyone's
/// home; the gate checks the files exist before its suite runs (`harness/reference.py
/// --require`), so a skip cannot pass a gate.
pub fn reference(rel: &str) -> Option<std::path::PathBuf> {
    let Some(root) = std::env::var_os("ALCYON_REFERENCE").filter(|v| !v.is_empty()) else {
        println!("skipped: ALCYON_REFERENCE is not set (this test needs $ALCYON_REFERENCE/{rel})");
        return None;
    };
    let p = std::path::Path::new(&root).join(rel);
    if p.exists() {
        Some(p)
    } else {
        println!("skipped: {} does not exist (ALCYON_REFERENCE)", p.display());
        None
    }
}

/// Accepts one connection (a backend's, from the proxy), or gives up once `released` is set. A
/// plain `accept()` blocks forever when the proxy never connects (a row whose client could
/// not connect, a proxy that died), and the coordinator then hangs joining this thread.
pub fn accept_until_released(listener: &std::net::TcpListener, released: &std::sync::atomic::AtomicBool) -> Option<std::net::TcpStream> {
    listener.set_nonblocking(true).ok()?;
    loop {
        match listener.accept() {
            Ok((conn, _)) => {
                conn.set_nonblocking(false).ok()?;
                return Some(conn);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if released.load(std::sync::atomic::Ordering::SeqCst) {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

/// The children of `pid`, those of all its threads.
#[cfg(target_os = "linux")]
pub fn children(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        for t in tasks.flatten() {
            let text = std::fs::read_to_string(t.path().join("children")).unwrap_or_default();
            out.extend(text.split_whitespace().filter_map(|s| s.parse::<u32>().ok()));
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn children(pid: u32) -> Vec<u32> {
    let out = std::process::Command::new("ps").args(["-ax", "-o", "pid=", "-o", "ppid="]).output().expect("ps");
    let of = |l: &str| match l.split_whitespace().collect::<Vec<_>>()[..] {
        [child, parent] if parent == pid.to_string() => child.parse().ok(),
        _ => None,
    };
    String::from_utf8_lossy(&out.stdout).lines().filter_map(of).collect()
}

/// The umask of this process, asked of a shell: a child inherits it, and reading it here
/// would set it for the other tests too.
pub fn umask() -> u32 {
    let out = std::process::Command::new("sh").args(["-c", "umask"]).output().expect("sh");
    u32::from_str_radix(String::from_utf8_lossy(&out.stdout).trim(), 8).expect("umask")
}

/// Gives `dir` the group of this process. On a BSD a new file has the group of its directory,
/// and that of a temporary one is wheel's.
pub fn own_group(dir: &std::path::Path) {
    if cfg!(not(target_os = "linux")) {
        std::os::unix::fs::chown(dir, None, Some(rustix::process::getgid().as_raw())).expect("chgrp");
    }
}
