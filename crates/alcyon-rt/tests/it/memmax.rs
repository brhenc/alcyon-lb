// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `-m <megs>` as `HAProxy` means it: a budget that sizes `maxconn`, shown as `Memmax_MB` and
//! `Memmax_bytes`, and `RLIMIT_DATA` soft and hard (T465b; never `RLIMIT_AS`). Every expected value was measured on `haproxy` 3.5-dev8-885761-29
//! (2026-10-17, `nbthread 1`, `tune.bufsize` 16384):
//!
//! | config                         | `-m` | Maxconn | Memmax_bytes | other                           |
//! |--------------------------------|------|---------|--------------|---------------------------------|
//! | cleartext bind                 | 64   | 1800    | 67108864     | Hard_maxconn 1800               |
//! | cleartext bind                 | 8    | 220     | 8388608      |                                 |
//! | `bind ... ssl crt`             | 64   | 470     |              | `[NOTICE] Automatically setting global.maxconn to 470 and global.maxsslconn to 470.` |
//! | `bind ... ssl crt`             | 8    | 32      |              |                                 |
//! | cleartext, `maxconn 100000`    | 64   | 100000  |              | loads                           |
//! | `bind ... ssl crt`, `maxconn 100000` | 64 | exit 1 | | `[ALERT] Cannot compute the automatic maxsslconn because global.maxconn is already too high for the global.memmax value (64 MB). The absolute maximum possible value without SSL is 1713, but 100000 was found and SSL is in use.` |

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};

/// Per user: another one may have run the tests before.
fn dir() -> String {
    let d = std::env::temp_dir().join(format!("mem-show-info-{}", rustix::process::getuid().as_raw()));
    std::fs::create_dir_all(&d).unwrap();
    d.display().to_string()
}

struct Run {
    child: Child,
    sock: String,
}

impl Drop for Run {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

fn pem() -> String {
    let dir = dir();
    let path = format!("{dir}/memmax-{}.pem", std::process::id());
    let key = rcgen::KeyPair::generate().unwrap();
    let c = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key).unwrap();
    std::fs::write(&path, format!("{}{}", c.pem(), key.serialize_pem())).unwrap();
    path
}

fn config(name: &str, port: u16, tls: bool, global_extra: &str) -> (String, String) {
    config_threads(name, port, tls, global_extra, 1)
}

fn config_threads(name: &str, port: u16, tls: bool, global_extra: &str, nbthread: usize) -> (String, String) {
    let dir = dir();
    let sock = format!("{dir}/{name}-{}.sock", std::process::id());
    let ssl = if tls { format!(" ssl crt {}", pem()) } else { String::new() };
    let cfg = format!("{dir}/{name}-{}.cfg", std::process::id());
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread {nbthread}\n  stats socket {sock} level admin\n{global_extra}\
             defaults\n  mode http\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n\
             frontend f\n  bind 127.0.0.1:{port}{ssl}\n  http-request return status 200 content-type text/plain string ok\n"
        ),
    )
    .unwrap();
    (cfg, sock)
}

/// The alcyon a budget of `megs` is measured on. Under the gate's coverage build the binary's
/// counters take ~3.8 MB of data (11-09: 8.07 MB before serving against 8.19 MB at `-m 8`, the
/// plain binary 4.2 MB), so a small budget would measure the instrumentation: below 16 MB the
/// plain alcyon the suite builds beside it (`harness/suite.py`, `ALCYON_PLAIN_BIN`) runs.
fn binary_for(megs: &str) -> String {
    let instrumented = env!("CARGO_BIN_EXE_alcyon").to_string();
    match std::env::var("ALCYON_PLAIN_BIN") {
        Ok(plain) if megs.parse::<u32>().is_ok_and(|m| m < 16) => plain,
        _ => instrumented,
    }
}

fn spawn(megs: &str, cfg: &str, sock: String, port: u16) -> Run {
    let child = Command::new(binary_for(megs))
        .args(["-m", megs, "-f", cfg])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn alcyon");
    let run = Run { child, sock };
    assert!(common::wait_listening(format!("127.0.0.1:{port}").parse().unwrap()), "alcyon never listened");
    run
}

fn show_info(sock: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("stats socket");
    s.write_all(b"show info\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn field(info: &str, name: &str) -> String {
    info.lines().find_map(|l| l.strip_prefix(&format!("{name}: "))).unwrap_or_else(|| panic!("no {name} in {info}")).to_string()
}

fn check(name: &str, port: u16, tls: bool, megs: &str, maxconn: &str, bytes: &str) {
    let (cfg, sock) = config(name, port, tls, "");
    let run = spawn(megs, &cfg, sock, port);
    let info = show_info(&run.sock);
    assert_eq!(field(&info, "Memmax_MB"), megs, "{info}");
    assert_eq!(field(&info, "Memmax_bytes"), bytes, "{info}");
    assert_eq!(field(&info, "Maxconn"), maxconn, "{info}");
    assert_eq!(field(&info, "Hard_maxconn"), maxconn, "{info}");
}

#[test]
fn m64_cleartext() {
    check("m64", common::reserve_port(), false, "64", "1800", "67108864");
}

#[test]
fn m8_cleartext() {
    check("m8", common::reserve_port(), false, "8", "220", "8388608");
}

#[test]
fn m64_tls() {
    check("m64tls", common::reserve_port(), true, "64", "470", "67108864");
}

#[test]
fn m8_tls() {
    check("m8tls", common::reserve_port(), true, "8", "32", "8388608");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a process gets fewer than 200,000 descriptors, and the start is refused")]
fn explicit_maxconn_cleartext_is_kept() {
    let port = common::reserve_port();
    let (cfg, sock) = config("m64mc", port, false, "  maxconn 100000\n");
    let run = spawn("64", &cfg, sock, port);
    let info = show_info(&run.sock);
    assert_eq!(field(&info, "Maxconn"), "100000", "{info}");
    assert_eq!(field(&info, "Memmax_MB"), "64", "{info}");
}

/// A configured `maxconn` that leaves room for the TLS connections is kept (the oracle,
/// `-m 64`, `maxconn 100`, one `bind ... ssl`: `Maxconn: 100`, `Hard_maxconn: 100`).
#[test]
fn explicit_maxconn_with_room_for_tls_is_kept() {
    let port = common::reserve_port();
    let (cfg, sock) = config("m64mctls", port, true, "  maxconn 100\n");
    let run = spawn("64", &cfg, sock, port);
    let info = show_info(&run.sock);
    assert_eq!(field(&info, "Maxconn"), "100", "{info}");
    assert_eq!(field(&info, "Hard_maxconn"), "100", "{info}");
    assert_eq!(field(&info, "Memmax_MB"), "64", "{info}");
}

/// A budget that cannot hold one connection of the configured buffer size is refused with
/// the oracle's alert (`-m 1`, `tune.bufsize 2000000`, cleartext: exit 1, "The absolute
/// maximum possible value is 10, but 0 was found.").
#[test]
fn budget_too_small_for_one_connection_is_refused() {
    let port = common::reserve_port();
    let (cfg, _sock) = config("m1big", port, false, "  tune.bufsize 2000000\n");
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon")).args(["-m", "1", "-f", &cfg]).output().expect("run alcyon");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {err}");
    assert!(
        err.contains("Cannot compute the automatic maxconn because global.maxsslconn is already too high for the global.memmax value (1 MB). The absolute maximum possible value is 10, but 0 was found."),
        "stderr: {err}"
    );
}

#[test]
fn explicit_maxconn_too_high_for_tls_is_refused() {
    let (cfg, _sock) = config("m64refuse", common::reserve_port(), true, "  maxconn 100000\n");
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon")).args(["-m", "64", "-f", &cfg]).output().expect("run alcyon");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {err}");
    assert!(
        err.contains(
            "Cannot compute the automatic maxsslconn because global.maxconn is already too high for the global.memmax value (64 MB). The absolute maximum possible value without SSL is 1713, but 100000 was found and SSL is in use."
        ),
        "stderr: {err}"
    );
}

/// `-m 8` used to be `setrlimit(RLIMIT_AS, 8 MB)`: the worker died of `memory allocation of
/// N bytes failed` (exit 134) under 200 connections. `HAProxy` sets `RLIMIT_DATA` to 8 MiB (its
/// `VmData` is already 43 MB then); its `maxconn` is 220 and it serves all 200 (measured 2026-10-25).
/// Alcyon does the same, under the same limit.
#[test]
fn m8_with_200_keepalive_connections_does_not_abort() {
    let port = common::reserve_port();
    let (cfg, sock) = config("m8abort", port, false, "");
    let mut run = spawn("8", &cfg, sock, port);
    let mut conns = Vec::new();
    for i in 0..200 {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        c.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut buf = [0u8; 512];
        let n = c.read(&mut buf).unwrap_or(0);
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "connection {i}: {:?}", String::from_utf8_lossy(&buf[..n]));
        conns.push(c);
    }
    assert!(run.child.try_wait().unwrap().is_none(), "alcyon exited: {:?}", run.child.try_wait());
    let info = show_info(&run.sock);
    assert_eq!(field(&info, "Maxconn"), "220", "{info}");
    // The clients hang up first, so the TIME_WAIT entries are theirs and the port stays
    // bindable for the next run.
    drop(conns);
    std::thread::sleep(std::time::Duration::from_millis(300));
}

/// `-m N` sets `RLIMIT_DATA`, soft and hard, to N MiB, as `HAProxy` 3.5-dev8 does (measured:
/// `Max data size 67108864 67108864 bytes` for `-m 64`, 8388608 for `-m 8`; T465).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the limits of the process in /proc")]
fn m_sets_rlimit_data_soft_and_hard() {
    for (megs, bytes) in [("64", "67108864"), ("8", "8388608")] {
        let port = common::reserve_port();
        let (cfg, sock) = config(&format!("mlimit{megs}"), port, false, "");
        let run = spawn(megs, &cfg, sock, port);
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", run.child.id())).expect("limits");
        let line = limits.lines().find(|l| l.starts_with("Max data size")).expect("Max data size");
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields[3..5], [bytes, bytes], "-m {megs}: {line}");
    }
}

/// A hard `RLIMIT_DATA` below the `-m` budget cannot be raised unprivileged: `HAProxy` 3.5-dev8
/// exits 1 with `[ALERT] ... : [haproxy.main()] Cannot fix MEM limit to 300 megs.` (measured
/// under `prlimit --data=200000000`; T465).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "starts the program under prlimit")]
fn m_above_the_hard_data_limit_is_refused() {
    let port = common::reserve_port();
    let (cfg, _sock) = config("mhard", port, false, "");
    let out = Command::new("prlimit")
        .args(["--data=200000000", env!("CARGO_BIN_EXE_alcyon"), "-m", "300", "-f", &cfg])
        .output()
        .expect("prlimit");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {err}");
    assert!(err.contains("[haproxy.main()] Cannot fix MEM limit to 300 megs."), "stderr: {err}");
}

/// T508: under a very small `-m` the start either serves, with its watchdog, or is refused
/// with an `[ALERT]` and exit 1: never a panic or abort (exit 134, "failed to spawn thread"),
/// never a warning that lockup detection is off. HAProxy 3.5-dev8 serves at every `-m` from 1
/// to 8 (measured 2026-10-25, 503 from a dead server); its watchdog is a timer, Alcyon's a thread.
#[test]
fn a_tiny_m_serves_or_refuses_cleanly() {
    for megs in 1..=8 {
        let port = common::reserve_port();
        let (cfg, sock) = config(&format!("tiny{megs}"), port, false, "");
        let dir = dir();
        let errfile = format!("{dir}/tiny{megs}-{}.err", std::process::id());
        // The plain binary below 16 MB, as `spawn` does: under the gate's coverage build the
        // counters alone outgrow `-m 1` (12-05: an abort on "memory allocation of 8208 bytes").
        let child = Command::new(binary_for(&megs.to_string()))
            .args(["-m", &megs.to_string(), "-f", &cfg])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&errfile).unwrap())
            .spawn()
            .expect("spawn alcyon");
        let mut run = Run { child, sock };
        let addr = format!("127.0.0.1:{port}").parse().unwrap();
        let start = std::time::Instant::now();
        let exited = loop {
            if let Some(st) = run.child.try_wait().unwrap() {
                break Some(st);
            }
            if crate::common::accepts(addr, std::time::Duration::from_millis(100)) || start.elapsed().as_secs() > 10 {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let err = std::fs::read_to_string(&errfile).unwrap();
        let _ = std::fs::remove_file(&errfile);
        assert!(!err.contains("panicked") && !err.contains("disabling lockup"), "-m {megs}: stderr: {err}");
        if let Some(st) = exited {
            assert_eq!(st.code(), Some(1), "-m {megs}: {st:?} stderr: {err}");
            assert!(err.contains("[ALERT]") && err.contains("thread"), "-m {megs}: stderr: {err}");
        }
    }
}

/// T557 (VV-29): under `-m` at 16 and 32 threads the start aborted (exit 134, a core): "memory
/// allocation of 86400 bytes failed" in a worker's setup, or "failed to allocate an alternative
/// stack", and not every time (workers were spawned without waiting, so one worker's setup raced
/// the probe for the next). The start must serve or be refused with an `[ALERT]` naming `-m` and
/// the threads, exit 1. `HAProxy` 3.5-dev8 at 16/32 threads under `-m 4` or `64` stays up and serves
/// nothing (V&V 2026-11-01 00:25): refusing loudly is a deliberate divergence (tradeoff.md).
#[test]
fn many_threads_under_m_serve_or_refuse_cleanly() {
    for nbthread in [16usize, 32] {
        for megs in [8u32, 64, 128, 192, 384, 512, 768] {
            for round in 0..3 {
                let port = common::reserve_port();
                let name = format!("thr{nbthread}m{megs}r{round}");
                let (cfg, sock) = config_threads(&name, port, false, "", nbthread);
                let dir = dir();
                let errfile = format!("{dir}/{name}-{}.err", std::process::id());
                let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
                    .args(["-m", &megs.to_string(), "-f", &cfg])
                    .stdout(Stdio::null())
                    .stderr(std::fs::File::create(&errfile).unwrap())
                    .spawn()
                    .expect("spawn alcyon");
                let mut run = Run { child, sock };
                let addr = format!("127.0.0.1:{port}").parse().unwrap();
                let start = std::time::Instant::now();
                let (exited, served) = loop {
                    if let Some(st) = run.child.try_wait().unwrap() {
                        break (Some(st), false);
                    }
                    if crate::common::accepts(addr, std::time::Duration::from_millis(100)) {
                        break (None, true);
                    }
                    if start.elapsed().as_secs() > 20 {
                        break (None, false);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                };
                let err = std::fs::read_to_string(&errfile).unwrap();
                let _ = std::fs::remove_file(&errfile);
                let at = format!("nbthread {nbthread} -m {megs} round {round}");
                assert!(!err.contains("panicked") && !err.contains("memory allocation") && !err.contains("alternative stack"), "{at}: stderr: {err}");
                match exited {
                    Some(st) => {
                        assert_eq!(st.code(), Some(1), "{at}: {st:?} stderr: {err}");
                        assert!(err.contains("[ALERT]") && err.contains("-m") && err.contains("thread"), "{at}: stderr: {err}");
                    }
                    None => assert!(served, "{at}: neither served nor exited in 20 s; stderr: {err}"),
                }
            }
        }
    }
}

/// The budget is the process's, so each worker presizes its session arenas for its share of it
/// (VV-36). Every worker took the whole budget's worth: 16 threads were refused below `-m 3072`
/// with 11 MB resident. `HAProxy` 3.6-dev1 starts at every one of these.
#[test]
fn many_threads_start_under_a_budget_that_holds_them() {
    for (nbthread, megs) in [(16usize, 512u32), (16, 1024), (32, 1024), (64, 2048)] {
        let port = common::reserve_port();
        let (cfg, sock) = config_threads(&format!("share{nbthread}m{megs}"), port, false, "", nbthread);
        let run = spawn(&megs.to_string(), &cfg, sock, port);
        let info = show_info(&run.sock);
        assert_eq!(field(&info, "Nbthread"), nbthread.to_string(), "{info}");
        assert_eq!(field(&info, "Memmax_MB"), megs.to_string(), "{info}");
    }
}

/// A worker thread that cannot be created (`RLIMIT_NPROC` 1: the user already runs more than
/// one task, so every `clone` fails with EAGAIN, whatever the host's memory) fails the start
/// with the alert and exit 1, never a panic (T508; the path `-m` only reaches by chance).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "the limit of processes of a BSD does not count threads")]
fn a_thread_that_cannot_be_created_fails_the_start_cleanly() {
    let port = common::reserve_port();
    let (cfg, _sock) = config("nproc", port, false, "");
    let out = Command::new("sh")
        .args(["-c", "ulimit -u 1 && exec \"$0\" -f \"$1\"", env!("CARGO_BIN_EXE_alcyon"), &cfg])
        .stdout(Stdio::null())
        .output()
        .expect("run alcyon");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {err}");
    assert!(err.contains("[ALERT]") && err.contains("Failed to create thread 0"), "stderr: {err}");
    assert!(!err.contains("panicked"), "stderr: {err}");
}

/// T511: the session arena a worker pre-sizes for `maxconn` at its start is the largest
/// allocation there (272000 bytes under `-m 6`); one the memory cannot hold leaves the arena
/// empty, to grow on use, instead of aborting the process (`memory allocation of 272000
/// bytes failed`, exit 134, seen under the gate's instrumented build).
#[test]
fn a_session_arena_the_memory_cannot_hold_starts_empty() {
    let arena = alcyon_rt::engine::SessionArena::with_capacity(usize::MAX / 4096);
    assert_eq!(arena.capacity(), 0);
}

/// The HPACK literal (never indexed by either side) of a short field.
fn literal(name: &str, value: &str) -> Vec<u8> {
    let mut v = vec![0u8, name.len() as u8];
    v.extend_from_slice(name.as_bytes());
    v.push(value.len() as u8);
    v.extend_from_slice(value.as_bytes());
    v
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    v.extend_from_slice(&[kind, flags]);
    v.extend_from_slice(&stream.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// VV-37: many HTTP/2 connections with ten streams each, all held by a server that never
/// answers, need more memory than `-m` allows. The process aborted ("memory allocation of 256
/// bytes failed", exit 134) and every connection of every thread was lost with it. `HAProxy`
/// 3.6-dev1 under the same load stays up (measured 2026-12-24, `-m 96`, `nbthread 4`); so must
/// Alcyon, and it serves again once the load is gone.
#[test]
fn many_h2_streams_under_a_small_m_do_not_abort() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let server_port = server.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((c, _)) = server.accept() {
            held.push(c);
        }
    });
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend(h2_frame(4, 0, 0, &[]));
    let head = [(":method", "GET"), (":scheme", "http"), (":path", "/hold"), (":authority", "a")].map(|(n, v)| literal(n, v)).concat();
    for i in 0..10 {
        hello.extend(h2_frame(1, 5, 2 * i + 1, &head));
    }
    for (megs, nbthread) in [("64", 1usize), ("96", 4)] {
        let port = common::reserve_port();
        let (cfg, sock) = config_threads(&format!("h2many{megs}"), port, false, "", nbthread);
        let mut text = std::fs::read_to_string(&cfg).unwrap();
        text = text.replace("  http-request return", "  use_backend hold if { path /hold }\n  http-request return");
        text = text.replace("string ok\n", "string ok if !{ path /hold }\n");
        text.push_str(&format!("backend hold\n  server s 127.0.0.1:{server_port}\n"));
        std::fs::write(&cfg, text).unwrap();
        let mut run = spawn(megs, &cfg, sock, port);
        let mut conns = Vec::new();
        for _ in 0..1000 {
            // A connection that waits in a full backlog is a fair answer of a full process.
            let addr = format!("127.0.0.1:{port}").parse().unwrap();
            let Ok(mut c) = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)) else { break };
            let _ = c.write_all(&hello);
            conns.push(c);
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(run.child.try_wait().unwrap().is_none(), "-m {megs}, {nbthread} threads: alcyon exited: {:?}", run.child.try_wait());
        drop(conns);
        let served = (0..50).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let addr = format!("127.0.0.1:{port}").parse().unwrap();
            let Ok(mut c) = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)) else { return false };
            let _ = c.set_read_timeout(Some(std::time::Duration::from_millis(500)));
            let _ = c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            out.starts_with(b"HTTP/1.1 200")
        });
        assert!(run.child.try_wait().unwrap().is_none(), "-m {megs}: alcyon exited after the load");
        assert!(served, "-m {megs}, {nbthread} threads: not served after the load ended");
    }
}

/// While memory is short a worker takes no connection (VV-37): the connection waits in the
/// backlog and is served, not lost, once there is memory again. The limit is lowered under the
/// running process, so the state lasts as long as the test needs it: the load of
/// `many_h2_streams_under_a_small_m_do_not_abort` meets it only now and then.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "changes the limit of a running process with prlimit")]
fn a_connection_waits_in_the_backlog_while_memory_is_short() {
    fn limit(pid: u32, soft: &str) {
        let st = Command::new("prlimit").args(["--pid", &pid.to_string(), &format!("--data={soft}:67108864")]).status().expect("prlimit");
        assert!(st.success(), "prlimit: {st:?}");
    }
    /// The start of the answer, empty if the proxy closed; `None` when the connection is still
    /// open and nothing came within `wait`.
    fn answer(c: &mut std::net::TcpStream, wait: std::time::Duration) -> Option<Vec<u8>> {
        c.set_read_timeout(Some(wait)).unwrap();
        let mut buf = [0u8; 512];
        match c.read(&mut buf) {
            Ok(n) => Some(buf[..n].to_vec()),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => None,
            Err(_) => Some(Vec::new()),
        }
    }
    let port = common::reserve_port();
    let (cfg, sock) = config("mshort", port, false, "");
    let text = std::fs::read_to_string(&cfg).unwrap().replace("timeout client 5s", "timeout client 60s");
    std::fs::write(&cfg, text).unwrap();
    let mut run = spawn("64", &cfg, sock, port);
    // The port listens before the worker takes its reserve of memory (`reserve::arm`), and a
    // worker that serves has it: without one, connections are closed and none waits.
    let mut first = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    first.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert!(answer(&mut first, std::time::Duration::from_secs(10)).is_some_and(|a| a.starts_with(b"HTTP/1.1 200")), "not served at first");
    // Not 0, which Linux takes for no limit. What the process has it keeps; it gets no more.
    limit(run.child.id(), "4096");
    // Each connection keeps a request's unfinished head, until one is not taken. One
    // before it may be closed: taken while there was memory, and the first refused a buffer.
    let mut held = Vec::new();
    let mut closed = 0;
    let mut waiting = None;
    for _ in 0..1500 {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        match answer(&mut c, std::time::Duration::from_secs(1)) {
            None => {
                waiting = Some(c);
                break;
            }
            Some(a) if a.is_empty() => {
                closed += 1;
                assert_eq!(closed, 1, "a second connection was closed instead of left waiting");
                continue;
            }
            Some(_) => {}
        }
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Unfinished: ").unwrap();
        held.push(c);
    }
    let mut waiting = waiting.expect("memory never became short");
    assert!(run.child.try_wait().unwrap().is_none(), "alcyon exited after {} connections", held.len());
    assert_eq!(answer(&mut waiting, std::time::Duration::from_millis(500)), None, "served or closed while memory was short");
    limit(run.child.id(), "67108864");
    let got = answer(&mut waiting, std::time::Duration::from_secs(5)).expect("still waiting once there was memory");
    assert!(got.starts_with(b"HTTP/1.1 200"), "not served once there was memory: {:?}", String::from_utf8_lossy(&got));
    drop((held, waiting));
    std::thread::sleep(std::time::Duration::from_millis(300));
}
