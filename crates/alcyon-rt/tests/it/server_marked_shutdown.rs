// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `server on-marked-down shutdown-sessions` and `server on-marked-up shutdown-backup-sessions`.
//!
//! Measured on `HAProxy 3.5-dev11` on 2026-11-23: a client holding an open stream on a server
//! sees EOF the instant the server is marked down -- by the admin state
//! (`set server be/s1 state maint`) or by a failed health check -- when the server has
//! `on-marked-down shutdown-sessions`; without the keyword the stream outlives 600 ms. When a
//! non-backup server with weight > 0 that has `on-marked-up shutdown-backup-sessions` is
//! marked up (`set server be/s1 state ready`), every stream on the backend's backup servers
//! gets EOF at once; without the keyword it does not, and a backup server holding the keyword
//! shuts nothing down. `default-server` accepts both. The load-time lines refuse the wrong or
//! missing argument with `expects 'shutdown-sessions' but got '...'`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

static N: AtomicUsize = AtomicUsize::new(0);
fn tag() -> String {
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!("alcyon_srvmark_{}_{n}", std::process::id())
}

struct Proxy {
    child: Child,
    sock: PathBuf,
    cfg: PathBuf,
    fe: SocketAddr,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// A `{mode}` proxy, `nbthread` workers, `defaults` carrying `defaults_extra` (e.g. a
/// `default-server` line) and one backend whose body is `backend` (its `server` lines).
fn start(mode: &str, nbthread: u8, defaults_extra: &str, backend: &str) -> Proxy {
    let t = tag();
    let tmp = std::env::temp_dir();
    let (sock, cfg) = (tmp.join(format!("{t}.sock")), tmp.join(format!("{t}.cfg")));
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  stats socket {sock} mode 600 level admin\n  nbthread {nbthread}\n\
         defaults\n  mode {mode}\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n{defaults_extra}\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n{backend}\n",
        sock = sock.display(),
    );
    std::fs::write(&cfg, &text).expect("write the config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the proxy");
    let px = Proxy { child, sock, cfg, fe };
    assert!(common::wait_listening(px.fe), "the proxy never listened:\n{text}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !px.sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    px
}

fn cli(px: &Proxy, cmd: &str) -> String {
    let mut s = UnixStream::connect(&px.sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("send the command");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Whether the proxy closed `c` within `wait` (EOF or an error; a quiet 600 ms is `false`).
fn closed(c: &mut TcpStream, wait: Duration) -> bool {
    c.set_read_timeout(Some(wait)).expect("set the read timeout");
    let mut b = [0u8; 16];
    match c.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}

/// A server that accepts and holds TCP connections, reading and discarding, until the peer
/// closes.
fn hold(addr: SocketAddr) {
    let l = TcpListener::bind(addr).expect("bind the holding server");
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while matches!(conn.read(&mut buf), Ok(n) if n > 0) {}
            });
        }
    });
}

/// An HTTP server answering every request with the 40-byte `200 OK` (two bytes of body) and
/// holding the keep-alive connection open until the proxy closes it.
fn http_hold(addr: SocketAddr) {
    let l = TcpListener::bind(addr).expect("bind the http server");
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                if conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").is_err() {
                    return;
                }
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
}

/// Connects to the frontend, sends `data`, and gives the stream time to be forwarded.
fn client(px: &Proxy, data: &[u8]) -> TcpStream {
    let mut c = TcpStream::connect(px.fe).expect("connect to the frontend");
    c.write_all(data).expect("send");
    std::thread::sleep(Duration::from_millis(250));
    c
}

fn hold_at() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], common::reserve_port()))
}

/// The five measured rows: `marked_down` via the CLI with and without the keyword,
/// `marked_down` via a failed health check, and `marked_up` via the CLI with and without the
/// keyword. Run in parallel threads.
#[test]
fn marked_down_and_up_close_the_matching_streams() {
    let on = std::thread::spawn(marked_down_cli_on);
    let off = std::thread::spawn(marked_down_cli_off);
    let health = std::thread::spawn(marked_down_health_check);
    let up = std::thread::spawn(marked_up_cli_on);
    let up_off = std::thread::spawn(marked_up_cli_off);
    for (name, h) in [
        ("marked_down_cli_on", on),
        ("marked_down_cli_off", off),
        ("marked_down_health_check", health),
        ("marked_up_cli_on", up),
        ("marked_up_cli_off", up_off),
    ] {
        h.join().expect(name);
    }
}

/// The keyword's own row: a client through `s1` sees EOF when the admin state moves it to
/// maintenance, at `nbthread 2` so the streams sit on other workers than the CLI's.
fn marked_down_cli_on() {
    let s1 = hold_at();
    hold(s1);
    let px = start(
        "tcp",
        2,
        "",
        &format!("  server s1 {s1} on-marked-down shutdown-sessions\n"),
    );
    let mut c = client(&px, b"ping");
    cli(&px, "set server be/s1 state maint");
    assert!(
        closed(&mut c, Duration::from_millis(600)),
        "on-marked-down: the session on s1 survived `set server be/s1 state maint`"
    );
}

/// The same without the keyword: nothing closes the stream, on either binary.
fn marked_down_cli_off() {
    let s1 = hold_at();
    hold(s1);
    let px = start("tcp", 1, "", &format!("  server s1 {s1}\n"));
    let mut c = client(&px, b"ping");
    cli(&px, "set server be/s1 state maint");
    assert!(
        !closed(&mut c, Duration::from_millis(600)),
        "without on-marked-down the session on s1 was closed by `set server be/s1 state maint`"
    );
}

/// The check listener drops under the server's feet; with `fall 1` the next failed check
/// marks it down and its streams end at once. `check port` takes a bare port number: the
/// check connects to the server's address on that port.
fn marked_down_health_check() {
    let chk_port = common::reserve_port();
    let chk_listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], chk_port))).expect("bind the check port");
    let s1 = hold_at();
    hold(s1);
    let px = start(
        "tcp",
        1,
        "",
        &format!("  server s1 {s1} check port {chk_port} inter 150 rise 1 fall 1 on-marked-down shutdown-sessions\n"),
    );
    // rise 1: the first check passes well before this.
    std::thread::sleep(Duration::from_millis(500));
    let mut c = client(&px, b"ping");
    drop(chk_listener);
    assert!(
        closed(&mut c, Duration::from_secs(3)),
        "on-marked-down: the failed check marked s1 down, its session survived"
    );
}

/// `s1` starts `disabled`; the client sits on the only usable server, backup `b1`. Marking
/// `s1` ready must end the streams on the backend's backup servers.
fn marked_up_cli_on() {
    let s1 = hold_at();
    let b1 = hold_at();
    hold(s1);
    hold(b1);
    let px = start(
        "tcp",
        2,
        "",
        &format!("  server s1 {s1} disabled on-marked-up shutdown-backup-sessions\n  server b1 {b1} backup\n"),
    );
    let mut c = client(&px, b"ping");
    cli(&px, "set server be/s1 state ready");
    assert!(
        closed(&mut c, Duration::from_millis(600)),
        "on-marked-up: the session on backup b1 survived `set server be/s1 state ready`"
    );
}

/// The same without the keyword: the backup's stream outlives 600 ms.
fn marked_up_cli_off() {
    let s1 = hold_at();
    let b1 = hold_at();
    hold(s1);
    hold(b1);
    let px = start(
        "tcp",
        1,
        "",
        &format!("  server s1 {s1} disabled\n  server b1 {b1} backup\n"),
    );
    let mut c = client(&px, b"ping");
    cli(&px, "set server be/s1 state ready");
    assert!(
        !closed(&mut c, Duration::from_millis(600)),
        "without on-marked-up the session on backup b1 was closed by `set server be/s1 state ready`"
    );
}

/// The keyword on a backup server shuts nothing down: it is read on the server that is
/// marked up, which here is `s1`, keyword-less.
#[test]
fn on_marked_up_on_a_backup_server_keeps_the_backup_streams() {
    let s1 = hold_at();
    let b1 = hold_at();
    hold(s1);
    hold(b1);
    let px = start(
        "tcp",
        1,
        "",
        &format!("  server s1 {s1} disabled\n  server b1 {b1} backup on-marked-up shutdown-backup-sessions\n"),
    );
    let mut c = client(&px, b"ping");
    cli(&px, "set server be/s1 state ready");
    assert!(
        !closed(&mut c, Duration::from_millis(600)),
        "a backup server's on-marked-up closed its own session when s1 came up"
    );
}

/// `default-server on-marked-down shutdown-sessions` reaches the plain `server` line.
#[test]
fn default_server_on_marked_down_closes_the_streams() {
    let s1 = hold_at();
    hold(s1);
    let px = start(
        "tcp",
        1,
        "  default-server on-marked-down shutdown-sessions\n",
        &format!("  server s1 {s1}\n"),
    );
    let mut c = client(&px, b"ping");
    cli(&px, "set server be/s1 state maint");
    assert!(
        closed(&mut c, Duration::from_millis(600)),
        "default-server on-marked-down: the session on s1 survived `set server be/s1 state maint`"
    );
}

/// An HTTP server answering with `content-length: 1000` and only `partial` of body, then
/// holding the connection open: the response is still streaming when the state changes.
fn http_stream(addr: SocketAddr) {
    let l = TcpListener::bind(addr).expect("bind the streaming server");
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                if conn
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\npartial")
                    .is_err()
                {
                    return;
                }
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
}

/// A mid-response (streaming) HTTP session is still held on the server: the admin `maint`
/// ends it. Measured on the oracle: EOF at ~0 ms after `set server be/s1 state maint`.
#[test]
fn http_streaming_session_ends_on_marked_down() {
    let s1 = hold_at();
    http_stream(s1);
    let px = start("http", 1, "", &format!("  server s1 {s1} on-marked-down shutdown-sessions\n"));
    let mut c = TcpStream::connect(px.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    c.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").expect("send the request");
    // Wait until the response has started streaming (35-byte header plus body).
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while got.len() < 40 {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    assert!(got.len() >= 40, "the streaming response never started: {got:?}");
    cli(&px, "set server be/s1 state maint");
    assert!(
        closed(&mut c, Duration::from_millis(600)),
        "on-marked-down: the streaming HTTP session survived `set server be/s1 state maint`"
    );
}

/// An HTTP session idle between transactions (response complete, server connection already
/// released to the pool) is **not** touched: HAProxy's `srv_shutdown_streams` only reaches
/// streams still attached to the server (`stream->srv_conn == srv`). Measured on the oracle:
/// the client socket outlives the admin `maint`.
#[test]
fn http_idle_keepalive_survives_the_admin_maint() {
    let s1 = hold_at();
    http_hold(s1);
    let px = start("http", 1, "", &format!("  server s1 {s1} on-marked-down shutdown-sessions\n"));
    let mut c = TcpStream::connect(px.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    c.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").expect("send the request");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while got.len() < 40 {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    assert_eq!(&got, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    std::thread::sleep(Duration::from_millis(250));
    cli(&px, "set server be/s1 state maint");
    assert!(
        !closed(&mut c, Duration::from_millis(400)),
        "the idle keep-alive session was ended by `set server be/s1 state maint`"
    );
}

fn check_cfg(server_extra: &str, default_extra: &str) -> (Option<i32>, String) {
    let t = tag();
    let cfg = std::env::temp_dir().join(format!("{t}.cfg"));
    let text = format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n{default_extra}\
         frontend f\n  bind 127.0.0.1:1\n  default_backend be\n\
         backend be\n  server s1 127.0.0.1:8080 {server_extra}\n",
    );
    std::fs::write(&cfg, &text).expect("write the config");
    let out = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .arg("-c")
        .stdin(Stdio::null())
        .output()
        .expect("run the proxy with -c");
    let _ = std::fs::remove_file(&cfg);
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The four load-time rows the oracle ALERTs on.
const BAD_ROWS: &[(&str, &str)] = &[
    (
        "on-marked-down bad",
        "'on-marked-down' expects 'shutdown-sessions' but got 'bad'",
    ),
    (
        "on-marked-up bad",
        "'on-marked-up' expects 'shutdown-backup-sessions' but got 'bad'",
    ),
    (
        "on-marked-down",
        "'on-marked-down' expects 'shutdown-sessions' but got ''",
    ),
    (
        "on-marked-up",
        "'on-marked-up' expects 'shutdown-backup-sessions' but got ''",
    ),
];

/// The proxy refuses each line and its message carries HAProxy's
/// `expects '...' but got '...'` text.
#[test]
fn load_time_rows_refuse_wrong_arguments() {
    let a = std::thread::spawn(|| {
        for &(kw, want) in &BAD_ROWS[..2] {
            let (code, err) = check_cfg(kw, "");
            assert_eq!(code, Some(1), "{kw:?}: stderr {err:?}");
            assert!(err.contains(want), "{kw:?}: wanted {want:?} in {err:?}");
        }
    });
    let b = std::thread::spawn(|| {
        for &(kw, want) in &BAD_ROWS[2..] {
            let (code, err) = check_cfg(kw, "");
            assert_eq!(code, Some(1), "{kw:?}: stderr {err:?}");
            assert!(err.contains(want), "{kw:?}: wanted {want:?} in {err:?}");
        }
    });
    a.join().expect("load rows");
    b.join().expect("load rows");
}

/// Both keywords are accepted on `server` and on `default-server`.
#[test]
fn load_time_rows_accept_the_keywords() {
    let rows = [
        ("on-marked-down shutdown-sessions", ""),
        ("on-marked-up shutdown-backup-sessions", ""),
        (
            "",
            "  default-server on-marked-down shutdown-sessions\n  default-server on-marked-up shutdown-backup-sessions\n",
        ),
    ];
    for (srv, def) in rows {
        let (code, err) = check_cfg(srv, def);
        assert_eq!(code, Some(0), "server `{srv}` default `{def}`: stderr {err:?}");
    }
}

/// A draining server is still running (`SRV_ST_RUNNING` with the drain flag): only a move to
/// `SRV_ST_STOPPED` (`down`, `maint`) runs `on-marked-down`, so `set server ... state drain`
/// leaves the streams alone (measured on the oracle).
#[test]
fn drain_does_not_run_on_marked_down() {
    let s1 = hold_at();
    hold(s1);
    let px = start(
        "tcp",
        1,
        "",
        &format!("  server s1 {s1} on-marked-down shutdown-sessions\n"),
    );
    let mut c = client(&px, b"ping");
    cli(&px, "set server be/s1 state drain");
    assert!(
        !closed(&mut c, Duration::from_millis(600)),
        "on-marked-down: `set server be/s1 state drain` closed the session on s1"
    );
}
