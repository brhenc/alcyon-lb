// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What differs on FreeBSD, OpenBSD and macOS: keywords refused at load, listeners that cannot be
//! paused, one listening socket for all threads (OpenBSD), the accept filter (FreeBSD), and
//! what Linux reads from `/proc`. Expected values measured on the systems' own `HAProxy`
//! packages (3.4.4 on FreeBSD 15.2, 3.2.31 on OpenBSD 8.0) on 2026-12-26. Not compiled on Linux.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Run {
    child: Child,
    dir: tempfile::TempDir,
    fe: SocketAddr,
}

impl Drop for Run {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

impl Run {
    fn stderr(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("err")).unwrap_or_default()
    }

    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(self.dir.path().join("s")).expect("stats socket");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).expect("CLI answer");
        out
    }

    fn signal(&self, sig: rustix::process::Signal) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap();
        rustix::process::kill_process(pid, sig).expect("kill");
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// An alcyon with one frontend whose lines are `fe` after a `bind` with the options `bind`.
fn start(global: &str, bind: &str, fe: &str) -> Run {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = common::reserve_addr();
    let cfg = dir.path().join("cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {}/s level admin expose-fd listeners\n{global}\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend f\n  bind {addr} {bind}\n{fe}\n",
            dir.path().display()
        ),
    )
    .unwrap();
    let err = std::fs::File::create(dir.path().join("err")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(err).spawn().expect("spawn");
    let run = Run { child, dir, fe: addr };
    assert!(common::wait_listening(addr), "never listened: {}", run.stderr());
    run
}

/// The answer to one request on a new connection, which stays open; `None` when refused.
fn request(addr: SocketAddr) -> Option<(TcpStream, String)> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").ok()?;
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).expect("connected, but no answer");
    Some((s, String::from_utf8_lossy(&buf[..n]).into_owned()))
}

fn serves(addr: SocketAddr) -> bool {
    request(addr).is_some_and(|(_, r)| r.starts_with("HTTP/1.1 200"))
}

const OK: &str = "  http-request return status 200";

/// The socket is closed, the copy kept for `_getsocks` included: a connection is refused, not
/// left waiting in a queue nobody reads.
#[test]
fn shutdown_frontend_refuses_connections() {
    let run = start("  nbthread 4", "", OK);
    assert!(serves(run.fe));
    run.cli("shutdown frontend f");
    assert!(TcpStream::connect(run.fe).is_err(), "still listening");
    assert_eq!(run.cli("shutdown frontend f").trim(), "Frontend was already shut down.");
}

/// Only Linux disconnects a listening socket: the command fails and the frontend serves.
#[test]
fn disable_frontend_fails_and_the_frontend_serves() {
    let run = start("  nbthread 4", "", OK);
    assert_eq!(run.cli("disable frontend f").trim(), "Failed to pause frontend, check logs for precise cause.");
    assert!(run.stderr().contains("frontend f failed to enter pause mode."), "{}", run.stderr());
    assert!(serves(run.fe));
    assert_eq!(run.cli("enable frontend f").trim(), "All sockets are already enabled.");
}

/// `SIGTTOU` pauses the stats sockets only, and says so; a full listener is still re-armed.
#[test]
fn sigttou_leaves_tcp_listeners_serving() {
    let run = start("  nbthread 2", "", &format!("  maxconn 1\n{OK}"));
    run.signal(rustix::process::Signal::Ttou);
    for _ in 0..3 {
        assert!(serves(run.fe));
    }
    run.signal(rustix::process::Signal::Ttin);
    assert!(serves(run.fe));
    let err = run.stderr();
    assert!(err.contains("Paused frontend GLOBAL.") && err.contains("Resumed frontend GLOBAL."), "{err}");
    assert!(!err.contains("frontend f."), "{err}");
}

/// 64 connections held open at the same time are not all on one thread. (Not a claim of an
/// even spread: which thread wakes first is the kernel's choice.)
#[test]
fn connections_spread_over_the_threads() {
    let run = start("  nbthread 4", "", "  http-request return status 200 hdr x-thread %[thread]");
    let held: Vec<_> = (0..64).map(|_| request(run.fe).expect("served")).collect();
    let threads: std::collections::BTreeSet<&str> =
        held.iter().map(|(_, r)| r.split("x-thread: ").nth(1).expect("the header").split('\r').next().unwrap()).collect();
    assert!(threads.len() > 1, "all on thread {threads:?}");
}

/// `defer-accept`: with `accf_data` loaded, a connection reaches the proxy with its first
/// bytes; without it the kernel's refusal is a warning and the bind serves.
#[cfg(target_os = "freebsd")]
#[test]
fn defer_accept_is_the_dataready_filter() {
    let run = start("  nbthread 1", "defer-accept", OK);
    let loaded = Command::new("kldstat").args(["-q", "-m", "accf_data"]).status().expect("kldstat").success();
    assert_eq!(run.stderr().contains("cannot set the deferred accept"), !loaded, "{}", run.stderr());
    let count = || run.cli("show info").lines().find_map(|l| l.strip_prefix("CumConns: ").map(|v| v.parse::<u32>().unwrap())).unwrap();
    let before = count();
    let mut silent = TcpStream::connect(run.fe).expect("connect");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(count() - before, u32::from(!loaded), "the silent connection was accepted, or not");
    silent.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let mut out = String::new();
    silent.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.0 200") || out.starts_with("HTTP/1.1 200"), "{out}");
}

/// What Linux reads from `/proc`: the start is silent about the watchdog, the worker has an
/// identifier of its own, and `hostname` is the system's.
#[test]
fn what_proc_gives_on_linux_is_there() {
    let run = start("  nbthread 2", "", "  http-request return status 200 hdr x-host %[hostname]");
    let (_, r) = request(run.fe).expect("served");
    let host = rustix::system::uname().nodename().to_string_lossy().into_owned();
    assert!(r.contains(&format!("x-host: {host}\r")), "{r}");
    assert!(!run.stderr().contains("watchdog"), "{}", run.stderr());
    let info = run.cli("show info");
    let id = info.lines().find_map(|l| l.strip_prefix("Worker_id: ")).expect("Worker_id");
    assert!(id.len() == 36 && !id.starts_with("00000000"), "{id}");
}

/// A process with more threads than `maxconn` allows for still accepts (the descriptor
/// ceiling counts its own).
#[test]
fn a_small_maxconn_with_many_threads_serves() {
    let run = start("  nbthread 32\n  maxconn 1", "", OK);
    let end = Instant::now() + Duration::from_secs(5);
    while !serves(run.fe) {
        assert!(Instant::now() < end, "never served");
    }
}

/// The exit status and stderr of `-c` on a frontend and a backend with these words.
fn check(global: &str, bind: &str, server: &str, defaults: &str) -> (bool, String) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n{global}\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n{defaults}\n\
             frontend f\n  bind 127.0.0.1:1 {bind}\n  default_backend b\nbackend b\n  server s 127.0.0.1:2 {server}\n"
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-c").arg("-f").arg(&cfg).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// A keyword the system has nothing behind is refused at load, by name.
#[test]
fn keywords_without_a_system_call_behind_them_are_refused() {
    let openbsd = cfg!(target_os = "openbsd");
    let macos = cfg!(target_os = "macos");
    let refused = |what: &str, r: (bool, String), want: bool| {
        assert_eq!(!r.0, want, "{what}: {}", r.1);
        assert_eq!(r.1.contains(&format!("'{}' is not supported on this system.", what.split(' ').next().unwrap())), want, "{what}: {}", r.1);
    };
    let (yes, no) = (true, false);
    refused("nothing", check("", "", "", ""), no);
    for (w, want) in [("tcp-ut 5s", yes), ("tcp-md5sig k", yes), ("tcp-ss 1", yes), ("interface lo0", yes), ("tfo", openbsd || macos), ("defer-accept", openbsd || macos), ("cc cubic", openbsd || macos), ("v4v6", openbsd), ("mss 1400", no), ("transparent", macos)] {
        refused(w, check("", w, "", ""), want);
    }
    for (w, want) in [("tcp-ut 5s", yes), ("tcp-md5sig k", yes), ("tfo", yes), ("cc cubic", openbsd || macos)] {
        refused(w, check("", "", w, ""), want);
    }
    for w in ["tune.notsent-lowat.client 1000", "tune.notsent-lowat.server 1000"] {
        refused(w, check(w, "", "", ""), yes);
    }
    for w in ["clitcpka-cnt 3", "clitcpka-idle 5s", "clitcpka-intvl 5s", "srvtcpka-cnt 3", "srvtcpka-idle 5s", "srvtcpka-intvl 5s"] {
        refused(w, check("", "", "", w), openbsd);
    }
}

/// The rules that mark a connection: the BSDs have something to set, macOS has nothing.
#[test]
fn marks_are_refused_where_there_are_none() {
    let macos = cfg!(target_os = "macos");
    for rule in ["http-request set-fc-mark 1", "http-request set-bc-mark 1", "http-response set-fc-mark 1", "tcp-request connection set-fc-mark 1",
        "tcp-request session set-fc-mark 1", "tcp-request content set-mark 1", "tcp-request content set-bc-mark 1"]
    {
        let (ok, err) = check("", "", &format!("\nfrontend g\n  bind 127.0.0.1:3\n  {rule}"), "");
        assert_eq!(err.contains("not supported on this platform (SO_MARK|SO_USER_COOKIE|SO_RTABLE undefined)"), macos, "{rule}: {err}");
        assert!(!macos || !ok, "{rule}: {err}");
    }
}

/// `sun_path` has 104 bytes on a BSD, 4 less than on Linux: `HAProxy` leaves room for
/// `.<pid>.tmp` and refuses a path of more than 93 when it reads it.
#[test]
fn a_unix_path_has_93_bytes_at_most() {
    for (len, ok) in [(93, true), (94, false)] {
        let path = format!("/tmp/{}", "z".repeat(len - 5));
        let of = |r: (bool, String), what: &str| {
            assert_eq!(r.0, ok, "{what} of {len} bytes: {}", r.1);
            assert_eq!(r.1.contains("too long (max 93)"), !ok, "{what} of {len} bytes: {}", r.1);
        };
        of(check(&format!("stats socket {path}"), "", "", ""), "stats socket");
        of(check("", &format!("\n  bind unix@{path}"), "", ""), "bind");
        of(check("", "", &format!("\n  server u unix@{path}"), ""), "server");
    }
}
