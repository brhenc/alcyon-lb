// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `disable frontend <name>`, `enable frontend <name>` and `shutdown frontend <name>`:
//! pause, resume and permanently stop a frontend's listeners, and report their state in
//! `show stat` (`PAUSED`, `OPEN`, `STOP`).
//!
//! Every expected reply was measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-11-26. A `listen` section counts as a
//! frontend (the last test). Set `T281_ORACLE=/path/to/haproxy` to run these tests against
//! `HAProxy`: they pass.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A backend answering every request `200` with `ok`.
fn backend(addr: SocketAddr) {
    let listener = TcpListener::bind(addr).expect("bind backend");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut r = BufReader::new(&mut c);
                let mut line = String::new();
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });
}

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    fe: u16,
    li: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// The configuration: a `frontend`, a `listen` (a frontend too) and a backend-only proxy.
/// `nbthread` sets the worker count.
fn start(nbthread: usize) -> Proxy {
    let (fe, li, srv) = (common::reserve_port(), common::reserve_port(), common::reserve_port());
    backend(SocketAddr::from(([127, 0, 0, 1], srv)));
    let dir = std::env::temp_dir();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = format!("alcyon_cli_frontend_control_{}-{}", std::process::id(), n);
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread {nbthread}\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend f\n  bind 127.0.0.1:{fe}\n  default_backend be\n\
             backend be\n  server s1 127.0.0.1:{srv}\n\
             listen l1\n  bind 127.0.0.1:{li}\n  server s1 127.0.0.1:{srv}\n",
            sock.display()
        ),
    )
    .expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, sock, cfg, fe, li };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", p.fe)).is_err()
        || TcpStream::connect(("127.0.0.1", p.li)).is_err()
        || !p.sock.exists()
    {
        assert!(Instant::now() < deadline, "the proxy never listened");
        thread::sleep(Duration::from_millis(20));
    }
    p
}

/// One request, expected to be answered `200` (the frontend serves).
fn request(p: &Proxy, port: u16) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = Vec::new();
    s.read_to_end(&mut out).expect("read");
    assert!(out.starts_with(b"HTTP/1.1 200"), "the answer: {out:?}");
}

/// Whether a connect is accepted on the port.
fn accepts(p: &Proxy, port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// One CLI command, its own connection (closed by the proxy afterwards).
fn cli(p: &Proxy, cmd: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

/// The `status` column of the named frontend's `show stat` row.
fn status(p: &Proxy, fe: &str) -> String {
    let out = cli(p, "show stat");
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let si = header.iter().position(|h| *h == "status").expect("status column");
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split(',').collect();
        if f[0] == fe && f[1] == "FRONTEND" {
            return f[si].to_string();
        }
    }
    panic!("no row for {fe} in show stat: {out:?}");
}

/// Send a signal to the proxy process.
fn signal(p: &Proxy, sig: rustix::process::Signal) {
    let pid = rustix::process::Pid::from_raw(i32::try_from(p.child.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, sig).unwrap();
}

/// Wait until every `port` is in its `want` accept state (`true` = connects, `false` = refused).
fn wait_accepts(p: &Proxy, ports: &[(u16, bool)]) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if ports.iter().all(|(port, want)| accepts(p, *port) == *want) {
            return;
        }
        assert!(Instant::now() < deadline, "accept state timed out: {ports:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD cannot pause a TCP listener, nor can HAProxy there; bsd.rs has the tests")]
fn frontend_disable_enable_shutdown() {
    let p = start(2);

    // Row 1: `disable frontend` without a name.
    assert_eq!(cli(&p, "disable frontend"), "A frontend name is expected.\n\n");
    assert_eq!(status(&p, "f"), "OPEN");
    request(&p, p.fe);

    // Row 2: a name that is not a frontend.
    assert_eq!(cli(&p, "disable frontend nope"), "No such frontend.\n\n");
    assert_eq!(status(&p, "f"), "OPEN");

    // Row 3: `GLOBAL` is not a frontend.
    assert_eq!(cli(&p, "disable frontend GLOBAL"), "No such frontend.\n\n");

    // A backend-only proxy is not a frontend.
    assert_eq!(cli(&p, "disable frontend be"), "No such frontend.\n\n");

    // Row 4: `disable frontend f` pauses its listeners.
    assert_eq!(cli(&p, "disable frontend f"), "\n");
    assert_eq!(status(&p, "f"), "PAUSED");
    assert!(!accepts(&p, p.fe), "a paused frontend still accepts");

    // Row 5: disabling it again.
    assert_eq!(cli(&p, "disable frontend f"), "All sockets are already disabled.\n\n");
    assert_eq!(status(&p, "f"), "PAUSED");

    // Row 6: `enable frontend f` resumes it.
    assert_eq!(cli(&p, "enable frontend f"), "\n");
    assert_eq!(status(&p, "f"), "OPEN");
    request(&p, p.fe);

    // Row 7: enabling it again.
    assert_eq!(cli(&p, "enable frontend f"), "All sockets are already enabled.\n\n");
    assert_eq!(status(&p, "f"), "OPEN");

    // Row 8: `shutdown frontend f` stops it for good.
    assert_eq!(cli(&p, "shutdown frontend f"), "\n");
    assert_eq!(status(&p, "f"), "STOP");
    assert!(!accepts(&p, p.fe), "a stopped frontend still accepts");

    // `shutdown` again: the frontend is already stopped.
    assert_eq!(cli(&p, "shutdown frontend f"), "Frontend was already shut down.\n\n");
    assert_eq!(status(&p, "f"), "STOP");

    // Row 9: `enable` after the shutdown.
    assert_eq!(cli(&p, "enable frontend f"), "Frontend was previously shut down, cannot enable.\n\n");
    assert_eq!(status(&p, "f"), "STOP");
    assert!(!accepts(&p, p.fe), "a stopped frontend still accepts");

    // Row 10: `disable` after the shutdown.
    assert_eq!(cli(&p, "disable frontend f"), "Frontend was previously shut down, cannot disable.\n\n");
    assert_eq!(status(&p, "f"), "STOP");

    // Missing names on the other two commands.
    assert_eq!(cli(&p, "enable frontend"), "A frontend name is expected.\n\n");
    assert_eq!(cli(&p, "shutdown frontend"), "A frontend name is expected.\n\n");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD cannot pause a TCP listener, nor can HAProxy there; bsd.rs has the tests")]
fn listen_is_a_frontend() {
    let p = start(2);

    // Row 12: a `listen` counts as a frontend.
    assert_eq!(cli(&p, "disable frontend l1"), "\n");
    assert_eq!(status(&p, "l1"), "PAUSED");
    assert!(!accepts(&p, p.li), "a paused listen still accepts");
    assert_eq!(cli(&p, "enable frontend l1"), "\n");
    assert_eq!(status(&p, "l1"), "OPEN");
    request(&p, p.li);
    assert_eq!(cli(&p, "shutdown frontend l1"), "\n");
    assert_eq!(status(&p, "l1"), "STOP");
    assert!(!accepts(&p, p.li), "a stopped listen still accepts");
}

#[test]
fn frontend_control_is_admin_only() {
    let p = start(2);

    // Row 11: at `operator` level the command is refused, the frontend untouched.
    assert_eq!(cli(&p, "operator; disable frontend l1"), "\nPermission denied\n\n");
    assert_eq!(status(&p, "l1"), "OPEN");
    request(&p, p.li);
}

/// A `shutdown frontend` is permanent: a later `SIGTTOU`/`SIGTTIN` pauses and resumes the engine
/// but never re-opens the stopped frontend (the other one returns).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD cannot pause a TCP listener, nor can HAProxy there; bsd.rs has the tests")]
fn stopped_frontend_survives_signal_pause_and_resume() {
    let p = start(2);

    assert_eq!(cli(&p, "shutdown frontend f"), "\n");
    assert_eq!(status(&p, "f"), "STOP");

    signal(&p, rustix::process::Signal::Ttou);
    wait_accepts(&p, &[(p.fe, false), (p.li, false)]);

    signal(&p, rustix::process::Signal::Ttin);
    wait_accepts(&p, &[(p.fe, false), (p.li, true)]);

    assert_eq!(status(&p, "f"), "STOP");
    assert_eq!(status(&p, "l1"), "OPEN");
    request(&p, p.li);
}



/// Review row: the replies carry `HAProxy`'s severities under `set severity-output number`:
/// `cli_err` (3) for a missing or unknown frontend and for `enable` after a shutdown, and
/// `cli_msg(LOG_NOTICE)` (5) for the "already" notices (measured on 3.5-dev11-ce79f339c,
/// 2026-11-29).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD cannot pause a TCP listener, nor can HAProxy there; bsd.rs has the tests")]
fn replies_carry_haproxys_severities() {
    let p = start(1);
    let sev = |cmd: &str| cli(&p, &format!("set severity-output number; {cmd}"));
    assert_eq!(sev("disable frontend"), "\n[3]: A frontend name is expected.\n\n");
    assert_eq!(sev("disable frontend nope"), "\n[3]: No such frontend.\n\n");
    assert_eq!(sev("disable frontend f"), "\n\n");
    assert_eq!(sev("disable frontend f"), "\n[5]: All sockets are already disabled.\n\n");
    assert_eq!(sev("enable frontend f"), "\n\n");
    assert_eq!(sev("enable frontend f"), "\n[5]: All sockets are already enabled.\n\n");
    assert_eq!(sev("shutdown frontend f"), "\n\n");
    assert_eq!(sev("enable frontend f"), "\n[3]: Frontend was previously shut down, cannot enable.\n\n");
    assert_eq!(sev("disable frontend f"), "\n[5]: Frontend was previously shut down, cannot disable.\n\n");
    assert_eq!(sev("shutdown frontend f"), "\n[5]: Frontend was already shut down.\n\n");
}

/// Review row: `SIGTTOU` then `SIGTTIN` resumes every proxy, a frontend `disable frontend`
/// paused too: it serves, `show stat` says `OPEN`, and `enable frontend` finds it already
/// enabled (measured on 3.5-dev11-ce79f339c, 2026-11-29).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD cannot pause a TCP listener, nor can HAProxy there; bsd.rs has the tests")]
fn a_signal_resume_reopens_a_disabled_frontend() {
    let p = start(2);
    assert_eq!(cli(&p, "disable frontend f"), "\n");
    wait_accepts(&p, &[(p.fe, false)]);
    signal(&p, rustix::process::Signal::Ttou);
    thread::sleep(Duration::from_millis(300));
    signal(&p, rustix::process::Signal::Ttin);
    wait_accepts(&p, &[(p.fe, true)]);
    request(&p, p.fe);
    assert_eq!(status(&p, "f"), "OPEN");
    assert_eq!(cli(&p, "enable frontend f"), "All sockets are already enabled.\n\n");
}
