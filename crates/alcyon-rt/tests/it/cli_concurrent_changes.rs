// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Several admin connections that change one backend at the same time, on several threads.
//! `HAProxy` runs such commands one at a time (`thread_isolate`), so each of them sees the
//! result of the one before (`T281_ORACLE=<haproxy>` runs this file against it).

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn cli(sock: &Path, cmd: &str) -> String {
    let mut out = String::new();
    let Ok(mut s) = UnixStream::connect(sock) else { return out };
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = s.write_all(format!("{cmd}\n").as_bytes());
    let _ = s.read_to_string(&mut out);
    out
}

fn setup(name: &str) -> (Proc, PathBuf, std::net::SocketAddr) {
    let fe = common::reserve_addr();
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("origin");
    let port = origin.local_addr().expect("origin address").port();
    std::thread::spawn(move || {
        for c in origin.incoming() {
            let Ok(mut c) = c else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(1..) = c.read(&mut buf) {
                    std::thread::sleep(Duration::from_millis(2));
                    if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        break;
                    }
                }
            });
        }
    });
    let dir = std::env::temp_dir().join(format!("cli-changes-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let sock = dir.join("cli.sock");
    let cfg = format!(
        "global\n  nbthread 4\n  stats socket {} mode 600 level admin\ndefaults\n  mode http\n  timeout connect 2s\n  \
         timeout client 5s\n  timeout server 5s\n  timeout queue 200ms\nfrontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  balance roundrobin\n  dynamic-cookie-key k0\n  cookie C insert dynamic\n  server keep 127.0.0.1:{port}\n",
        sock.display()
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).expect("configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start");
    let p = Proc(child, dir);
    assert!(common::wait_bound(&[fe], &[&sock]), "never listened");
    (p, sock, fe)
}

/// A server that `add server` confirmed is there, and one that `del server` confirmed is not,
/// whatever other connections change in the backend meanwhile.
#[test]
fn a_confirmed_change_is_not_undone_by_another_connections() {
    let (mut p, sock, _) = setup("lost");
    let stop = AtomicBool::new(false);
    let mut wrong = Vec::new();
    std::thread::scope(|sc| {
        for i in 0..3 {
            let (stop, sock) = (&stop, &sock);
            sc.spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    cli(sock, &format!("set dynamic-cookie-key backend b k{i}x{n}"));
                    cli(sock, "disable dynamic-cookie backend b");
                    cli(sock, "enable dynamic-cookie backend b");
                }
            });
        }
        let end = Instant::now() + Duration::from_secs(4);
        for n in 0.. {
            if Instant::now() > end || !wrong.is_empty() {
                break;
            }
            let there = |sock: &Path| cli(sock, "show servers state b").contains(&format!(" n{n} "));
            let added = cli(&sock, &format!("add server b/n{n} 127.0.0.1:9"));
            if !added.contains("New server registered.") || !there(&sock) {
                wrong.push(format!("n{n} added ({}) and not listed", added.trim()));
            }
            let deleted = cli(&sock, &format!("del server b/n{n}"));
            if !deleted.contains("Server deleted.") || there(&sock) {
                wrong.push(format!("n{n} deleted ({}) and still listed", deleted.trim()));
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert!(p.0.try_wait().expect("status").is_none(), "the proxy ended");
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Servers purged while requests run on them, re-enabled, deleted and added again under the
/// same names by other connections: the proxy goes on, and its counts come back to zero.
#[test]
fn purges_beside_other_changes_leave_the_proxy_whole() {
    let (mut p, sock, fe) = setup("purge");
    let port = {
        let state = cli(&sock, "show servers state b");
        let row = state.lines().find(|l| l.contains(" keep ")).expect("the configured server").to_string();
        row.split_whitespace().nth(18).expect("srv_port").to_string()
    };
    let stop = AtomicBool::new(false);
    std::thread::scope(|sc| {
        for i in 0..6usize {
            let (stop, sock, port) = (&stop, &sock, &port);
            sc.spawn(move || {
                let mut n = i;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let s = format!("b/a{}", n % 3);
                    cli(sock, &format!("add server {s} 127.0.0.1:{port}"));
                    cli(sock, &format!("enable server {s}"));
                    match (n / 3 + i) % 4 {
                        0 => cli(sock, "purge all servers b"),
                        1 => cli(sock, &format!("purge server {s}")),
                        2 => cli(sock, &format!("disable server {s};del server {s}")),
                        _ => cli(sock, &format!("purge server {s};enable server {s};show stat")),
                    };
                }
            });
        }
        for _ in 0..8 {
            let stop = &stop;
            sc.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let Ok(mut c) = TcpStream::connect_timeout(&fe, Duration::from_secs(2)) else { continue };
                    let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 2048];
                    for _ in 0..5 {
                        if c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_err() || !matches!(c.read(&mut buf), Ok(1..)) {
                            break;
                        }
                    }
                }
            });
        }
        let end = Instant::now() + Duration::from_secs(8);
        while Instant::now() < end && p.0.try_wait().expect("status").is_none() {
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert!(p.0.try_wait().expect("status").is_none(), "the proxy ended");
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        // `show stat`: field 5 is the row's current sessions.
        let busy: Vec<String> = cli(&sock, "show stat")
            .lines()
            .filter(|l| l.starts_with("b,") && l.split(',').nth(4) != Some("0"))
            .map(|l| l.chars().take(60).collect())
            .collect();
        if busy.is_empty() {
            break;
        }
        assert!(Instant::now() < end, "sessions left with no client: {busy:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}
