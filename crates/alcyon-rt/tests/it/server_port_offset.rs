// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Server port offsets: `server s1 127.0.0.1:+1000` (or `:-1000`) makes the proxy connect to
//! the port the client connected to, plus the offset. Everything below was measured on the
//! reference HAProxy 3.5-dev11; set `T281_ORACLE` to the HAProxy binary to run this file
//! against the oracle (it must pass there too -- the oracle is the judge).
//!
//! The frontend binds `B` and `B+1`; listeners on `B+L` and `B+1+L` answer `hi\n` and close.
//! The client connects once to each bind. Checked per row: which listener got each
//! connection, the two `%si:%sp %bi` syslog lines, `srv_addr`/`srv_port` of `show servers
//! state be` (offset printed as unsigned 32-bit) and `addr` of `be/s1` in `show stat`
//! (offset printed signed, with the address).
//!
//! The load-time rows check `bin -c -f cfg`: HAProxy's exact messages (Alcyon may drop the
//! prefix up to the first quote), the `check` refusals on a server with no fixed port, and
//! the accepted forms (`+`, `-`, `-70000`, `check port`, `check addr ... port`).
//!
//! No `+0`/`-0` row: the server would connect to the proxy's own bind port and loop.

use crate::common;

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Row {
    /// the `server` line address token.
    addr: &'static str,
    /// effective offset the listeners sit at: B+l and B+1+l (row 4: +70000 wraps to 4464).
    l: i32,
    /// the IP as `%si`/`%bi` and `srv_addr` print it.
    ip: &'static str,
    /// `srv_port` of `show servers state` (offset as unsigned 32-bit).
    state_port: &'static str,
    /// `addr` of `be/s1` in `show stat` (signed, with the address).
    stat_addr: &'static str,
    v6: bool,
}

const ROWS: [Row; 7] = [
    Row { addr: "127.0.0.1:+1000", l: 1000, ip: "127.0.0.1", state_port: "1000", stat_addr: "127.0.0.1:1000", v6: false },
    Row { addr: "127.0.0.1:-1000", l: -1000, ip: "127.0.0.1", state_port: "4294966296", stat_addr: "127.0.0.1:-1000", v6: false },
    Row { addr: "127.0.0.1:+00100", l: 100, ip: "127.0.0.1", state_port: "100", stat_addr: "127.0.0.1:100", v6: false },
    Row { addr: "127.0.0.1:+70000", l: 4464, ip: "127.0.0.1", state_port: "70000", stat_addr: "127.0.0.1:70000", v6: false },
    Row { addr: "[::1]:+5", l: 5, ip: "::1", state_port: "5", stat_addr: "[::1]:5", v6: true },
    Row { addr: "[::1]:-300", l: -300, ip: "::1", state_port: "4294966996", stat_addr: "[::1]:-300", v6: true },
    Row { addr: "::1:+7", l: 7, ip: "::1", state_port: "7", stat_addr: "[::1]:7", v6: true },
];

fn ip_addr(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
}

fn bindable6(port: u16) -> bool {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let Ok(fd) = rustix::net::socket_with(AddressFamily::INET6, SocketType::STREAM, SocketFlags::CLOEXEC, None)
    else {
        return false;
    };
    if rustix::net::sockopt::set_socket_reuseaddr(&fd, true).is_err() {
        return false;
    }
    rustix::net::bind(&fd, &SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))).is_ok()
}

/// File locks on `/tmp/alcyon-test-ports/<port>`, same scheme as `common::reserve_addr`.
fn lock_ports(ports: &[u16]) -> Option<Vec<File>> {
    let dir = std::env::temp_dir().join("alcyon-test-ports");
    std::fs::create_dir_all(&dir).ok()?;
    let mut out = Vec::new();
    for &p in ports {
        let f = OpenOptions::new().create(true).write(true).open(dir.join(p.to_string())).ok()?;
        if rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
            return None;
        }
        out.push(f);
    }
    Some(out)
}

/// B such that B, B+1, B+l and B+1+l (mod 65536) are all in-range, bindable and locked.
/// B stays below 37232 so row 4's B+4464 never wraps.
fn pick_base(row: &Row) -> (u16, [u16; 4], Vec<File>) {
    let mut state = (std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(1))
        ^ row.l.unsigned_abs() as u64;
    // Four ports free at once: with the whole suite running, 128 tries were not always enough.
    for _ in 0..4096 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = 20000u16 + (state % 12700) as u16;
        let ports = [
            b,
            b.wrapping_add(1),
            (b as i32 + row.l).rem_euclid(65536) as u16,
            (b as i32 + 1 + row.l).rem_euclid(65536) as u16,
        ];
        if ports.iter().any(|&p| p < 1024) {
            continue;
        }
        let ok = if row.v6 {
            ports.iter().all(|&p| bindable6(p))
        } else {
            ports.iter().all(|&p| common::bindable(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)))
        };
        if !ok {
            continue;
        }
        if let Some(locks) = lock_ports(&ports) {
            return (b, ports, locks);
        }
    }
    panic!("no free base port for server address {0}", row.addr)
}

/// A UDP socket on a port that is locked AND actually bound as UDP: the syslog target
/// must be bindable as UDP, and `common::reserve_port` only checks TCP bindability
/// (a SO_REUSEADDR TCP socket on the same port makes the UDP bind fail).
fn reserve_udp() -> (UdpSocket, File) {
    let mut state = (std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(7);
    for _ in 0..256 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let p = 20000u16 + (state % 12700) as u16;
        let mut locks = match lock_ports(std::slice::from_ref(&p)) {
            Some(l) => l,
            None => continue,
        };
        if let Ok(s) = UdpSocket::bind(("127.0.0.1", p)) {
            return (s, locks.pop().expect("one lock"));
        }
    }
    panic!("no free UDP port for syslog")
}

/// A listener that answers `hi\n` and closes; counts the accepted connections.
fn answer(addr: SocketAddr, seen: &std::sync::Arc<AtomicUsize>) {
    let listener = TcpListener::bind(addr).unwrap_or_else(|e| panic!("bind {addr}: {e}"));
    let seen = std::sync::Arc::clone(seen);
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = c.set_read_timeout(Some(Duration::from_millis(200)));
            let mut buf = [0u8; 64];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"hi\n");
        }
    });
}

/// Wait for `addr` to be LISTEN in /proc/net/tcp[6] -- a connect probe would be forwarded
/// to the offset server and pollute the listener counts and the syslog lines.
fn listening(addr: SocketAddr) -> bool {
    let port = format!("{:04X}", addr.port());
    let local = match addr {
        SocketAddr::V4(a) => {
            let o = a.ip().octets();
            format!("{:02X}{:02X}{:02X}{:02X}", o[3], o[2], o[1], o[0])
        }
        SocketAddr::V6(a) => {
            let s = a.ip().segments();
            let words = [
                (s[0] as u32) << 16 | s[1] as u32,
                (s[2] as u32) << 16 | s[3] as u32,
                (s[4] as u32) << 16 | s[5] as u32,
                (s[6] as u32) << 16 | s[7] as u32,
            ];
            words
                .iter()
                .map(|w| format!("{:02X}{:02X}{:02X}{:02X}", w & 0xFF, (w >> 8) & 0xFF, (w >> 16) & 0xFF, (w >> 24) & 0xFF))
                .collect::<String>()
        }
    };
    let file = if addr.is_ipv4() { "/proc/net/tcp" } else { "/proc/net/tcp6" };
    let Ok(data) = std::fs::read_to_string(file) else {
        return false;
    };
    let needle = format!("{local}:{port}");
    data.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() > 4 && f[1] == needle && f[3] == "0A"
    })
}

fn cli(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).unwrap_or_else(|e| panic!("connect stats socket: {e}"));
    s.write_all(cmd.as_bytes()).unwrap();
    s.write_all(b"\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn next_log_line(udp: &UdpSocket) -> String {
    let mut buf = [0u8; 2048];
    let (n, _) = udp
        .recv_from(&mut buf)
        .unwrap_or_else(|e| panic!("syslog datagram: {e}"));
    let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
    // Both binaries write RFC3164: `<PRI>Nov 25 14:31:15 haproxy[pid]: <log-format line>`.
    // The log-format line is what follows the first `]: `.
    msg
        .split("]: ")
        .nth(1)
        .map(|s| s.trim_end().to_string())
        .unwrap_or_else(|| msg.trim_end().to_string())
}

fn run_row(row: &Row, idx: usize) {
    let (b, [p_b, p_b1, p_l, p_l1], _locks) = pick_base(row);
    let ip = ip_addr(row.v6);

    let seen_l = std::sync::Arc::new(AtomicUsize::new(0));
    let seen_l1 = std::sync::Arc::new(AtomicUsize::new(0));
    answer(SocketAddr::new(ip, p_l), &seen_l);
    answer(SocketAddr::new(ip, p_l1), &seen_l1);

    let (udp, _udp_lock) = reserve_udp();
    let udp_port = udp.local_addr().unwrap().port();
    udp.set_read_timeout(Some(Duration::from_secs(8))).unwrap();

    let dir = std::env::temp_dir().join(format!("alcyon-portofs-{}-{idx}-{b}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("s");
    let cfg_path = dir.join("cfg");
    let bind = if row.v6 {
        format!("[::1]:{b}")
    } else {
        format!("127.0.0.1:{b}")
    };
    let bind1 = if row.v6 {
        format!("[::1]:{}", b.wrapping_add(1))
    } else {
        format!("127.0.0.1:{}", b.wrapping_add(1))
    };
    let cfg = format!(
        "global\n\
         \x20 stats socket {s} mode 600 level admin\n\
         defaults\n\
         \x20 mode tcp\n\
         \x20 timeout connect 1s\n\
         \x20 timeout client 3s\n\
         \x20 timeout server 3s\n\
         frontend f\n\
         \x20 bind {bind}\n\
         \x20 bind {bind1}\n\
         \x20 log 127.0.0.1:{udp} local0 debug\n\
         \x20 log-format \"%si:%sp %bi\"\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 {addr}\n",
        s = sock.display(),
        udp = udp_port,
        addr = row.addr
    );
    std::fs::write(&cfg_path, &cfg).unwrap();

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn proxy");

    let a0 = SocketAddr::new(ip, p_b);
    let a1 = SocketAddr::new(ip, p_b1);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !listening(a0) || !listening(a1) {
        if Instant::now() > deadline {
            let mut err = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut err);
            }
            let _ = common::stop(&mut child);
            panic!("row {idx} ({}): never listened on {} / {}:\n{}", row.addr, a0, a1, err);
        }
        thread::sleep(Duration::from_millis(25));
    }

    // Client to B: the connection must reach B+l (p_l).
    let mut c = TcpStream::connect(a0).unwrap_or_else(|e| panic!("row {idx}: client to {a0}: {e}"));
    let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
    let mut got = String::new();
    let _ = c.read_to_string(&mut got);
    assert_eq!(got, "hi\n", "row {idx} ({}): reply from {a0}", row.addr);
    drop(c);
    let line1 = next_log_line(&udp);
    assert_eq!(
        line1,
        format!("{}:{} {}", row.ip, p_l, row.ip),
        "row {idx} ({}): log of the connection to {a0}",
        row.addr
    );

    // Client to B+1: the connection must reach B+1+l (p_l1).
    let mut c = TcpStream::connect(a1).unwrap_or_else(|e| panic!("row {idx}: client to {a1}: {e}"));
    let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
    let mut got = String::new();
    let _ = c.read_to_string(&mut got);
    assert_eq!(got, "hi\n", "row {idx} ({}): reply from {a1}", row.addr);
    drop(c);
    let line2 = next_log_line(&udp);
    assert_eq!(
        line2,
        format!("{}:{} {}", row.ip, p_l1, row.ip),
        "row {idx} ({}): log of the connection to {a1}",
        row.addr
    );

    // The offset listeners are the only ones to have been reached, once each.
    assert_eq!(seen_l.load(Ordering::SeqCst), 1, "row {idx}: listener on {p_l}");
    assert_eq!(seen_l1.load(Ordering::SeqCst), 1, "row {idx}: listener on {p_l1}");

    // show servers state: srv_addr and srv_port (offset as unsigned 32-bit).
    let out = cli(&sock, "show servers state be");
    let sline = out
        .lines()
        .find(|l| !l.starts_with('#') && l.split_whitespace().any(|f| f == "s1"))
        .unwrap_or_else(|| panic!("row {idx}: no s1 row in:\n{out}"));
    let f: Vec<&str> = sline.split_whitespace().collect();
    assert_eq!(f.get(3).copied(), Some("s1"), "row {idx}: {sline}");
    assert_eq!(f.get(4).copied(), Some(row.ip), "row {idx}: srv_addr: {sline}");
    assert_eq!(
        f.get(18).copied(),
        Some(row.state_port),
        "row {idx}: srv_port: {sline}"
    );

    // show stat: addr of be/s1 (signed offset, with the address).
    let out = cli(&sock, "show stat");
    let mut lines = out.lines();
    let hdr = lines
        .find(|l| l.starts_with("# pxname"))
        .unwrap_or_else(|| panic!("row {idx}: no stat header"));
    let cols: Vec<&str> = hdr[2..].split(',').collect();
    let ai = cols
        .iter()
        .position(|c| *c == "addr")
        .unwrap_or_else(|| panic!("row {idx}: no addr column in {hdr}"));
    let s1 = lines
        .find(|l| l.starts_with("be,s1,"))
        .unwrap_or_else(|| panic!("row {idx}: no be/s1 row in show stat"));
    let cell = s1.split(',').nth(ai).unwrap_or("");
    assert_eq!(cell, row.stat_addr, "row {idx}: show stat addr: {cell}");

    let _ = common::stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn runtime_rows() {
    let mut handles = Vec::new();
    for (i, row) in ROWS.iter().enumerate() {
        handles.push(thread::spawn(move || run_row(row, i)));
    }
    for (i, h) in handles.into_iter().enumerate() {
        if let Err(payload) = h.join() {
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_else(|| "non-string panic".to_string());
            panic!("row {i}: {msg}");
        }
    }
}

fn load_cfg_simple(server: &str, port: u16) -> String {
    format!(
        "defaults\n\
         \x20 mode tcp\n\
         \x20 timeout connect 1s\n\
         \x20 timeout client 3s\n\
         \x20 timeout server 3s\n\
         frontend f\n\
         \x20 bind 127.0.0.1:{port}\n\
         \x20 default_backend b\n\
         backend b\n\
         \x20 {server}\n"
    )
}

/// `backend b` with a fixed-port server plus extra body lines for the backend.
fn load_cfg_multi(body: &str) -> String {
    format!(
        "defaults\n\
         \x20 mode tcp\n\
         \x20 timeout connect 1s\n\
         \x20 timeout client 3s\n\
         \x20 timeout server 3s\n\
         frontend f\n\
         \x20 bind 127.0.0.1:24500\n\
         \x20 default_backend b\n\
         backend b\n\
         {body}\n"
    )
}

fn load_cfg_bind(bind_line: &str) -> String {
    let p = common::reserve_port();
    format!(
        "defaults\n\
         \x20 mode tcp\n\
         \x20 timeout connect 1s\n\
         \x20 timeout client 3s\n\
         \x20 timeout server 3s\n\
         frontend f\n\
         \x20 {bind_line}\n\
         \x20 default_backend b\n\
         backend b\n\
         \x20 server s1 127.0.0.1:{p}\n"
    )
}

fn load_cfg_log(log_line: &str) -> String {
    let p = common::reserve_port();
    format!(
        "defaults\n\
         \x20 mode tcp\n\
         \x20 timeout connect 1s\n\
         \x20 timeout client 3s\n\
         \x20 timeout server 3s\n\
         frontend f\n\
         \x20 bind 127.0.0.1:{p}\n\
         \x20 {log_line}\n\
         \x20 default_backend b\n\
         backend b\n\
         \x20 server s1 127.0.0.1:{p}\n"
    )
}

fn check_cfg(bin: &str, cfg: &str) -> (i32, String) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("cfg");
    std::fs::write(&p, cfg).unwrap();
    let o = Command::new(bin)
        .arg("-c")
        .arg("-f")
        .arg(&p)
        .output()
        .expect("run -c");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn load_time_rows() {
    let bin = bin();

    // l1: server s1 127.0.0.1:+1x
    let (rc, err) = check_cfg(&bin, &load_cfg_simple("server s1 127.0.0.1:+1x", common::reserve_port()));
    assert_ne!(rc, 0, "l1: rc={rc}\n{err}");
    assert!(
        err.contains("invalid character 'x' in port number '1x' in '127.0.0.1:+1x'"),
        "l1: {err}"
    );

    // l2/l3: `+` and `-` alone are valid (offset 0). l4: -70000 valid.
    for (name, line) in [
        ("l2 +", "server s1 127.0.0.1:+"),
        ("l3 -", "server s1 127.0.0.1:-"),
        ("l4 -70000", "server s1 127.0.0.1:-70000"),
    ] {
        let (rc, err) = check_cfg(&bin, &load_cfg_simple(line, common::reserve_port()));
        assert_eq!(rc, 0, "{name}: rc={rc}\n{err}");
    }

    // l5: bind 127.0.0.1:+1
    let (rc, err) = check_cfg(&bin, &load_cfg_bind("bind 127.0.0.1:+1"));
    assert_ne!(rc, 0, "l5: rc={rc}\n{err}");
    assert!(
        err.contains("port offset not permitted here in '127.0.0.1:+1'"),
        "l5: {err}"
    );

    // l6: log 127.0.0.1:+5 local0
    let (rc, err) = check_cfg(&bin, &load_cfg_log("log 127.0.0.1:+5 local0"));
    assert_ne!(rc, 0, "l6: rc={rc}\n{err}");
    assert!(
        err.contains("port offset not permitted here in '127.0.0.1:+5'"),
        "l6: {err}"
    );

    // l7/l8: check on a server whose port is not fixed: refused.
    for (name, line) in [
        ("l7 check", "server s1 127.0.0.1:+1000 check"),
        ("l8 no-port check", "server s1 127.0.0.1 check"),
    ] {
        let (rc, err) = check_cfg(&bin, &load_cfg_simple(line, common::reserve_port()));
        assert_ne!(rc, 0, "{name}: rc={rc}\n{err}");
        assert!(
            err.contains("backend 'b': server 's1' has neither service port nor check port"),
            "{name}: {err}"
        );
    }

    // l9/l10: check with its own port: valid.
    for (name, line) in [
        ("l9 check port", "server s1 127.0.0.1:+1000 check port 18995"),
        (
            "l10 check addr port",
            "server s1 127.0.0.1:+1000 check addr 127.0.0.1 port 18995",
        ),
    ] {
        let (rc, err) = check_cfg(&bin, &load_cfg_simple(line, common::reserve_port()));
        assert_eq!(rc, 0, "{name}: rc={rc}\n{err}");
    }

    // l11: with `option tcp-check`, a first rule that is a `connect` without port.
    let (rc, err) = check_cfg(
        &bin,
        &load_cfg_multi("  option tcp-check\n  tcp-check connect\n  server s1 127.0.0.1 check"),
    );
    assert_ne!(rc, 0, "l11: rc={rc}\n{err}");
    assert!(
        err.contains("has neither service port nor check port nor tcp_check rule 'connect' with port information"),
        "l11: {err}"
    );

    // l12: the first rule carries a port, a later `connect` does not.
    let (rc, err) = check_cfg(
        &bin,
        &load_cfg_multi("  option tcp-check\n  tcp-check connect port 18995\n  tcp-check connect\n  server s1 127.0.0.1 check"),
    );
    assert_ne!(rc, 0, "l12: rc={rc}\n{err}");
    assert!(
        err.contains("has neither service port nor check port, and a tcp_check rule 'connect' with no port information"),
        "l12: {err}"
    );

    // l13: every `connect` carries a port: valid.
    let (rc, err) = check_cfg(
        &bin,
        &load_cfg_multi("  option tcp-check\n  tcp-check connect port 18995\n  server s1 127.0.0.1 check"),
    );
    assert_eq!(rc, 0, "l13: rc={rc}\n{err}");

    // l14/l15: a second sign in the offset number flips it (`strtol`, then negated for
    // `-N`): `--5` is +5, `+-5` is -5. Both valid.
    for (name, line) in [
        ("l14 --5", "server s1 127.0.0.1:--5"),
        ("l15 +-5", "server s1 127.0.0.1:+-5"),
    ] {
        let (rc, err) = check_cfg(&bin, &load_cfg_simple(line, common::reserve_port()));
        assert_eq!(rc, 0, "{name}: rc={rc}\n{err}");
    }

    // l16/l18/l19: an empty or missing port is port 0 (no port, no offset).
    for (name, line) in [
        ("l16 [::1]:", "server s1 [::1]:"),
        ("l18 [::1]", "server s1 [::1]"),
        ("l19 127.0.0.1:", "server s1 127.0.0.1:"),
    ] {
        let (rc, err) = check_cfg(&bin, &load_cfg_simple(line, common::reserve_port()));
        assert_eq!(rc, 0, "{name}: rc={rc}\n{err}");
    }

    // l17/l20: a fixed port above 65535 is refused.
    for (name, line) in [
        ("l17 [::1]:70000", "server s1 [::1]:70000"),
        ("l20 127.0.0.1:70000", "server s1 127.0.0.1:70000"),
    ] {
        let (rc, err) = check_cfg(&bin, &load_cfg_simple(line, common::reserve_port()));
        assert_ne!(rc, 0, "{name}: rc={rc}\n{err}");
        assert!(err.contains("invalid port '70000'"), "{name}: {err}");
    }

    // l21: `bind quic+` is refused by both binaries (the messages differ, only the
    // refusal is asserted).
    let (rc, err) = check_cfg(&bin, &load_cfg_bind("bind quic+"));
    assert_ne!(rc, 0, "l21: rc={rc}\n{err}");

    // l22: a check on a server whose address is a name: no port test, but the name must
    // still resolve, which it does not without resolvers.
    let (rc, err) = check_cfg(&bin, &load_cfg_simple("server s1 s1name check", common::reserve_port()));
    assert_ne!(rc, 0, "l22: rc={rc}\n{err}");
    assert!(err.contains("could not resolve address 's1name'"), "l22: {err}");

    // l23/l24: `default-server check` gives every server a check: a server whose port is
    // not fixed (offset, or none) is refused.
    for (name, body) in [
        ("l23 default-server check", "  default-server check\n  server s1 127.0.0.1"),
        (
            "l24 default-server check + offset",
            "  default-server check\n  server s1 127.0.0.1:+1000",
        ),
    ] {
        let (rc, err) = check_cfg(&bin, &load_cfg_multi(body));
        assert_ne!(rc, 0, "{name}: rc={rc}\n{err}");
        assert!(
            err.contains("backend 'b': server 's1' has neither service port nor check port"),
            "{name}: {err}"
        );
    }
}

/// `init_srv_check` returns `ERR_ABORT` for the first server with neither service port nor
/// check port, and the configuration check stops there: one alert, not one per server.
#[test]
fn only_the_first_portless_check_is_reported() {
    let bin = bin();
    let (rc, err) = check_cfg(
        &bin,
        &load_cfg_multi("  server s1 127.0.0.1 check\n  server s2 127.0.0.1 check\n  server-template t 2 127.0.0.1:+10 check"),
    );
    assert_ne!(rc, 0, "rc={rc}\n{err}");
    assert_eq!(err.matches("has neither service port nor check port").count(), 1, "{err}");
    assert!(err.contains("server 's1' has neither"), "{err}");
}

/// A connect that fails at once (`ENETUNREACH`: TCP to the broadcast address) leaves the
/// stream with its target but no server connection, so the log line takes the server's
/// slot from the log stamp. `%sp` is still the bind port plus the offset. HAProxy 3.5-dev11,
/// `server s1 255.255.255.255:+1`, `retries 0`, bind port P:
///
///     255.255.255.255:<P+1> - s1 SC
#[test]
fn a_connect_that_fails_at_once_logs_the_offset_port() {
    let probe = std::net::TcpStream::connect_timeout(&"255.255.255.255:81".parse().unwrap(), Duration::from_millis(100));
    if !matches!(&probe, Err(e) if e.raw_os_error() == Some(rustix::io::Errno::NETUNREACH.raw_os_error())) {
        eprintln!("skipped: a connect to 255.255.255.255 does not fail with ENETUNREACH here ({probe:?})");
        return;
    }
    let port = common::reserve_port();
    let (udp, _udp_lock) = reserve_udp();
    udp.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let dir = std::env::temp_dir().join(format!("alcyon-portofs-bcast-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("cfg");
    let cfg = format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n  retries 0\n\
         frontend f\n  bind 127.0.0.1:{port}\n  log 127.0.0.1:{udp} local0 debug\n  \
         log-format \"%si:%sp %bi %s %ts\"\n  default_backend be\n\
         backend be\n  server s1 255.255.255.255:+1\n",
        udp = udp.local_addr().unwrap().port()
    );
    std::fs::write(&cfg_path, &cfg).unwrap();
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn proxy");
    let fe = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !listening(fe) {
        assert!(Instant::now() < deadline, "never listened on {fe}");
        thread::sleep(Duration::from_millis(20));
    }
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let mut buf = [0u8; 16];
    let _ = c.read(&mut buf);
    let line = next_log_line(&udp);
    let _ = common::stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(line, format!("255.255.255.255:{} - s1 SC", port + 1));
}
