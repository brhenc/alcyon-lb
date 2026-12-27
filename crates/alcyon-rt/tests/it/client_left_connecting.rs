// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A client that leaves before its stream has a server connection (T704): while a server is
//! being connected to, between two attempts, in the queue, or held by a tarpit. The stream is
//! logged by where it was, without a status (`-1 CC`, `-1 CQ`; the tarpit's own `500 PT`), and a
//! `mode tcp` client that had sent something is still connected for.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::Write;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n";
const PART: &[u8] = b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 4\r\n\r\nabc";

fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0, 0, u8::try_from(payload.len()).expect("short"), kind, flags, 0, 0, 0, u8::from(kind != 4)];
    f.extend(payload);
    f
}

fn h2(rest: &[Vec<u8>]) -> Vec<u8> {
    [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), frame(4, 0, b""), rest.concat()].concat()
}

fn h2_get() -> Vec<u8> {
    h2(&[frame(1, 5, b"\x82\x86\x84\x41\x01x")])
}

fn h2_part() -> Vec<u8> {
    h2(&[frame(1, 4, b"\x83\x86\x84\x41\x01x\x0f\x0d\x013"), frame(0, 0, b"ab")])
}

/// How the client leaves, 300 ms after what it sent.
#[derive(Clone, Copy, Debug)]
enum Leave {
    /// Its sending side only.
    Fin,
    Close,
    Rst,
    /// By a reset before it is accepted.
    Early,
    /// `RST_STREAM` on its HTTP/2 stream.
    Stream,
    /// Not at all: `timeout client`, 500 ms, does it.
    Not,
}

/// What stands between the stream and its server.
#[derive(Clone, Copy, Debug)]
enum Hold {
    /// A listener whose backlog is full: the connect does not complete.
    Connecting,
    /// A refused connect: the wait between two attempts.
    Retry,
    /// A server of one connection, which another client has.
    Queue,
    /// `http-request tarpit`.
    Tarpit,
    /// A server that answers nothing.
    Server,
}

/// Waits until every thread of `child` has entered stopped state `T` after `SIGSTOP`,
/// or `connect()` can race ahead of `SIGSTOP`.
fn stop_and_wait(child: &std::process::Child) -> rustix::process::Pid {
    let pid = rustix::process::Pid::from_child(child);
    rustix::process::kill_process(pid, rustix::process::Signal::Stop).expect("stop");
    let task_dir = format!("/proc/{}/task", child.id());
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let all_stopped = std::fs::read_dir(&task_dir).is_ok_and(|entries| {
            let mut any = false;
            for entry in entries.flatten() {
                let st = std::fs::read_to_string(entry.path().join("status")).unwrap_or_default();
                if !st.is_empty() {
                    any = true;
                    if !st.lines().any(|l| l.starts_with("State:\tT")) {
                        return false;
                    }
                }
            }
            any
        });
        if all_stopped || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pid
}

/// Waits until the kernel has handled the reset the client `me` sent to `fe`: on a busy machine
/// it may still be on its way when `close()` returns, and the proxy would find a live client.
fn wait_reset(fe: SocketAddr, me: &str) {
    let me: SocketAddr = me.parse().expect("addr");
    let ends = [fe, me].map(|a| format!(":{:04X}", a.port()));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let there = || {
        std::fs::read_to_string("/proc/net/tcp").expect("/proc/net/tcp").lines().any(|l| {
            let mut f = l.split_whitespace().skip(1);
            ends.iter().all(|e| f.next().is_some_and(|a| a.ends_with(e.as_str())))
        })
    };
    while there() {
        assert!(std::time::Instant::now() < deadline, "the reset of {me} never arrived");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Runs one stream; returns its log line, `<status> <termination state> <retries>`.
fn line(mode: &str, extra: &str, hold: Hold, sent: &[u8], leave: Leave) -> String {
    let server = TcpListener::bind("127.0.0.1:0").expect("server");
    let mut kept = Vec::new();
    let mut addr = server.local_addr().expect("addr").to_string();
    let (mut keyword, mut rule) = ("", "");
    match hold {
        Hold::Connecting => {
            // `listen(fd, 0)` holds one connection; the next SYNs are dropped.
            rustix::net::listen(&server, 0).expect("listen");
            let to: SocketAddr = addr.parse().expect("addr");
            kept.extend((0..4).filter_map(|_| TcpStream::connect_timeout(&to, Duration::from_millis(50)).ok()));
        }
        Hold::Retry => addr = "127.0.0.1:1".into(),
        Hold::Queue => keyword = " maxconn 1",
        Hold::Tarpit => rule = "  timeout tarpit 3s\n  http-request tarpit\n",
        Hold::Server => {}
    }
    let client = if matches!(leave, Leave::Not) { "500ms" } else { "9s" };
    let fe = common::reserve_addr();
    let log = UdpSocket::bind("127.0.0.1:0").expect("log");
    log.set_read_timeout(Some(Duration::from_secs(15))).expect("timeout");
    let mut cfg = tempfile::NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n  nbthread 1\n  log {} local0\ndefaults\n  mode {mode}\n  log global\n  log-format \"%ST %ts %rc %ci:%cp\"\n\
         \x20 timeout connect 1s\n  timeout client {client}\n  timeout server 9s\n  retries 2\n\
         listen l\n  bind {fe}\n{extra}{rule}  server s {addr}{keyword}\n",
        log.local_addr().expect("addr")
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    let stop = std::sync::atomic::AtomicBool::new(false);
    let got = std::thread::scope(|t| {
        if matches!(hold, Hold::Queue) {
            // The check of the listener may have had the server's one connection first.
            std::thread::sleep(Duration::from_millis(100));
            let mut c = TcpStream::connect(fe).expect("connect");
            c.write_all(GET).expect("send");
            if matches!(leave, Leave::Not) {
                // This one's own `timeout client` must not free the slot.
                let (mut c, stop) = (c.try_clone().expect("clone"), &stop);
                t.spawn(move || while !stop.load(std::sync::atomic::Ordering::Relaxed) && c.write_all(b"x").is_ok() { std::thread::sleep(Duration::from_millis(100)) });
            }
            kept.push(c);
            std::thread::sleep(Duration::from_millis(100));
        }
        let pid = if matches!(leave, Leave::Early) {
            Some(stop_and_wait(&child))
        } else {
            None
        };
        let mut s = TcpStream::connect(fe).expect("connect");
        s.write_all(sent).expect("send");
        let me = s.local_addr().expect("addr").to_string();
        std::thread::sleep(Duration::from_millis(300));
        let mut s = Some(s);
        match leave {
            Leave::Fin => s.as_ref().expect("open").shutdown(Shutdown::Write).expect("shutdown"),
            Leave::Rst | Leave::Early => rustix::net::sockopt::set_socket_linger(s.as_ref().expect("open"), Some(Duration::ZERO)).expect("linger"),
            Leave::Stream => s.as_mut().expect("open").write_all(&frame(3, 0, &[0, 0, 0, 8])).expect("reset"),
            Leave::Close | Leave::Not => {}
        }
        if matches!(leave, Leave::Close | Leave::Rst | Leave::Early) {
            s = None;
        }
        if let Some(pid) = pid {
            wait_reset(fe, &me);
            rustix::process::kill_process(pid, rustix::process::Signal::Cont).expect("continue");
        }
        let mut b = [0u8; 1024];
        let got = loop {
            let Ok(n) = log.recv(&mut b) else { break "no line".into() };
            if let Some(l) = String::from_utf8_lossy(&b[..n]).trim_end().strip_suffix(&me) {
                break l.split("]: ").nth(1).expect("a message").trim_end().to_string();
            }
        };
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        drop(s);
        got
    });
    // A client or a server still there would hold the stop until it is killed.
    drop((kept, server));
    common::stop(&mut child);
    got
}

type Row<'a> = (&'a str, &'a str, Hold, Vec<u8>, &'a [Leave], &'a str);

fn check(rows: &[Row<'_>]) {
    let wrong = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|t| {
        for (mode, extra, hold, sent, leaves, want) in rows {
            for &leave in *leaves {
                let wrong = &wrong;
                t.spawn(move || {
                    let got = line(mode, extra, *hold, sent, leave);
                    if got != *want {
                        let sent = String::from_utf8_lossy(sent).into_owned();
                        wrong.lock().expect("lock").push(format!("mode {mode} {hold:?} {leave:?} {extra:?} {sent:?}: got {got:?}, not {want:?}"));
                    }
                });
            }
        }
    });
    let wrong = wrong.into_inner().expect("lock");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

use Hold::{Connecting, Queue, Retry, Server, Tarpit};
use Leave::{Close, Early, Fin, Not, Rst, Stream};
const NO_ABORT: &str = "  no option abortonclose\n";

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs a connect() held up by a full accept queue, which a BSD refuses")]
fn an_http_request_is_dropped_without_a_status() {
    check(&[
        ("http", "", Connecting, GET.to_vec(), &[Fin, Rst], "-1 CC 0"),
        ("http", "", Connecting, PART.to_vec(), &[Fin, Close, Rst], "-1 CC 0"),
        ("http", "", Retry, PART.to_vec(), &[Fin, Rst], "-1 CC 1"),
        // Whatever the option says, for a request that will never be whole.
        ("http", NO_ABORT, Connecting, PART.to_vec(), &[Fin, Rst], "-1 CC 0"),
        ("http", NO_ABORT, Retry, GET.to_vec(), &[Fin], "503 SC 2"),
        ("http", "", Queue, PART.to_vec(), &[Fin], "-1 CQ 0"),
        // A server had it: a 400 nobody reads.
        ("http", "", Server, PART.to_vec(), &[Fin], "400 CH 0"),
        ("http", NO_ABORT, Server, PART.to_vec(), &[Fin], "400 CH 0"),
    ]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs a connect() held up by a full accept queue, which a BSD refuses")]
fn an_h2_request_is_dropped_without_a_status() {
    check(&[
        ("http", "", Connecting, h2_get(), &[Fin, Close, Stream], "-1 CC 0"),
        ("http", "", Connecting, h2_part(), &[Fin, Rst, Stream], "-1 CC 0"),
        ("http", "", Retry, h2_get(), &[Fin, Stream], "-1 CC 1"),
        ("http", "", Retry, h2_part(), &[Fin, Stream], "-1 CC 1"),
        ("http", "", Queue, h2_part(), &[Fin, Close, Stream], "-1 CQ 0"),
        ("http", "", Server, h2_get(), &[Close, Stream], "400 CH 0"),
        ("http", "", Server, h2_part(), &[Fin, Close, Stream], "400 CH 0"),
        ("http", "  option http-buffer-request\n", Server, h2_part(), &[Fin, Stream], "400 CR 0"),
    ]);
}

#[test]
fn a_tarpit_ends_when_its_client_leaves() {
    check(&[
        ("http", "", Tarpit, GET.to_vec(), &[Fin, Close, Rst], "500 PT 0"),
        ("http", "", Tarpit, PART.to_vec(), &[Fin, Rst], "500 PT 0"),
        ("http", "", Tarpit, h2_get(), &[Fin, Close, Stream], "500 PT 0"),
        ("http", "", Tarpit, h2_part(), &[Fin, Stream], "500 PT 0"),
    ]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs a connect() held up by a full accept queue, which a BSD refuses")]
fn a_tcp_client_is_dropped_only_if_it_sent_nothing() {
    check(&[
        ("tcp", "", Connecting, vec![], &[Fin, Close], "0 CC 0"),
        ("tcp", "", Connecting, vec![], &[Rst], "0 CD 0"),
        ("tcp", "", Connecting, vec![], &[Early], "0 CR 0"),
        ("tcp", "", Connecting, vec![], &[Not], "0 cC 2"),
        ("tcp", "", Connecting, b"abc".to_vec(), &[Fin, Close, Rst, Not], "0 sC 2"),
        ("tcp", "", Retry, vec![], &[Fin], "0 CC 1"),
        ("tcp", "", Retry, vec![], &[Rst], "0 CD 1"),
        ("tcp", "", Retry, vec![], &[Not], "0 cC 1"),
        ("tcp", "", Retry, b"abc".to_vec(), &[Fin, Rst], "0 SC 2"),
        ("tcp", "", Queue, vec![], &[Fin, Close], "0 CQ 0"),
        ("tcp", "", Queue, vec![], &[Rst], "0 CD 0"),
        ("tcp", "", Queue, vec![], &[Not], "0 cQ 0"),
        ("tcp", "", Queue, b"abc".to_vec(), &[Fin, Close], "0 sQ 0"),
        ("tcp", "", Queue, b"abc".to_vec(), &[Rst], "0 CD 0"),
        ("tcp", "", Queue, b"abc".to_vec(), &[Not], "0 cQ 0"),
    ]);
}

fn connect_and_reset(addr: SocketAddr) -> String {
    let c = TcpStream::connect(addr).expect("connect");
    let peer = c.local_addr().expect("addr").to_string();
    rustix::net::sockopt::set_socket_linger(&c, Some(Duration::ZERO)).expect("linger");
    drop(c);
    peer
}

/// A `mode tcp` client that had already reset before `accept()` must still be logged `CR`
/// when its first read runs in a later event-loop pass (T716): `tune.maxaccept 400` lets one
/// pass accept 320 early-reset connections, exceeding `RUNQUEUE_DEPTH` (280) so the remaining
/// 40 run their first `recv()` in the next pass with a newer loop timestamp. Also checks a
/// routed `frontend` + `default_backend` early reset (`srv_state == Init` on the first read),
/// and a control client that stays open across its first read and resets afterward (`CD`).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "places the threads through /proc")]
fn an_early_reset_whose_first_read_runs_in_a_later_pass_is_still_cr() {
    const BURST: usize = 320;
    let server = TcpListener::bind("127.0.0.1:0").expect("server");
    rustix::net::listen(&server, 0).expect("listen");
    let addr = server.local_addr().expect("addr");
    let kept: Vec<_> = (0..4).filter_map(|_| TcpStream::connect_timeout(&addr, Duration::from_millis(50)).ok()).collect();
    let (fe, routed_fe) = (common::reserve_addr(), common::reserve_addr());
    let log = UdpSocket::bind("127.0.0.1:0").expect("log");
    log.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut cfg = tempfile::NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n  nbthread 1\n  tune.maxaccept 400\n  log {} local0\n\
         defaults\n  mode tcp\n  log global\n  log-format \"%ST %ts %rc %ci:%cp\"\n\
         \x20 timeout connect 1s\n  timeout client 9s\n  timeout server 9s\n  retries 2\n\
         listen l\n  bind {fe} backlog 512\n  server s {addr}\n\
         frontend f\n  bind {routed_fe}\n  default_backend b\n\
         backend b\n  server s {addr}\n",
        log.local_addr().expect("addr")
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "listen listener never listened");
    assert!(common::wait_listening(routed_fe), "frontend listener never listened");
    std::thread::sleep(Duration::from_millis(100));

    let pid = stop_and_wait(&child);
    let mut burst_addrs: std::collections::HashSet<String> = (0..BURST).map(|_| connect_and_reset(fe)).collect();
    let routed_peer = connect_and_reset(routed_fe);

    let (tx, rx) = std::sync::mpsc::channel::<(String, String)>();
    let (log_reader, log_addr) = (log.try_clone().expect("clone log"), log.local_addr().expect("log addr"));
    let (early_wrong, early_seen, routed_got, later_got) = std::thread::scope(|sc| {
        sc.spawn(move || {
            let mut b = [0u8; 1024];
            while let Ok(n) = log_reader.recv(&mut b) {
                let s = String::from_utf8_lossy(&b[..n]);
                let pair = s
                    .trim_end()
                    .split("]: ")
                    .nth(1)
                    .and_then(|msg| msg.rsplit_once(' '))
                    .map_or_else(Default::default, |(st, peer)| (peer.to_string(), st.to_string()));
                if tx.send(pair).is_err() {
                    break;
                }
            }
        });

        rustix::process::kill_process(pid, rustix::process::Signal::Cont).expect("continue");

        let (mut early_wrong, mut early_seen, mut routed_got) = (Vec::new(), 0usize, None);
        while early_seen < BURST || routed_got.is_none() {
            let Ok((peer, line)) = rx.recv_timeout(Duration::from_secs(10)) else { break };
            if burst_addrs.remove(&peer) {
                early_seen += 1;
                if line != "0 CR 0" {
                    early_wrong.push(line);
                }
            } else if peer == routed_peer {
                routed_got = Some(line);
            }
        }

        // Control: a client still open during its first read that resets afterward is still `CD`.
        let later = TcpStream::connect(fe).expect("later connect");
        let later_peer = later.local_addr().expect("later addr").to_string();
        std::thread::sleep(Duration::from_millis(200));
        rustix::net::sockopt::set_socket_linger(&later, Some(Duration::ZERO)).expect("linger");
        drop(later);

        let mut later_got = None;
        while later_got.is_none() {
            let Ok((peer, line)) = rx.recv_timeout(Duration::from_secs(10)) else { break };
            if peer == later_peer {
                later_got = Some(line);
            }
        }
        drop(rx);
        let _ = log.send_to(b"", log_addr);
        (early_wrong, early_seen, routed_got, later_got)
    });

    drop((kept, server));
    common::stop(&mut child);

    assert_eq!(early_seen, BURST, "expected {BURST} burst log lines, saw {early_seen}");
    assert!(early_wrong.is_empty(), "early resets in a later pass not all \"0 CR 0\": {} of {BURST} wrong (first: {:?})", early_wrong.len(), early_wrong.first());
    assert_eq!(routed_got.as_deref(), Some("0 CR 0"), "routed frontend+default_backend early reset logged {routed_got:?}");
    assert_eq!(later_got.as_deref(), Some("0 CD 0"), "control post-first-read reset logged {later_got:?}");
}
