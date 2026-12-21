// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Live rows for C0379: `defaults` `disabled` inherited by frontends and backends, with
//! `enabled` clearing it for one proxy. Measured on HAProxy 3.6-dev1 with `T281_ORACLE`.
//! E3: the enabled frontend binds, but its backend stays disabled, so requests get 503.
//! E4: with no `enabled` anywhere, nothing binds.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// A backend that answers every request with `be!`.
fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbe!\n");
            });
        }
    });
    addr
}

fn start(tag: &str, defaults_extra: &str, frontend_extra: &str) -> (Proc, SocketAddr) {
    let fe = common::reserve_addr();
    let be = spawn_backend();
    let dir = std::env::temp_dir().join(format!("proxy-enabled-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = format!(
        "global\n  stats socket {dir}/cli.sock level admin\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n{defaults_extra}\
         frontend fe\n  bind {fe}\n{frontend_extra}  default_backend be\nbackend be\n  server s1 {be}\n",
        dir = dir.display()
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    (Proc(child, dir), fe)
}

fn get(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(b"GET /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn e3_defaults_disabled_frontend_enabled_gives_503() {
    let (_p, fe) = start("e3", "  disabled\n", "  enabled\n");
    assert!(common::wait_listening(fe), "the enabled frontend must bind");
    let resp = get(fe);
    assert!(
        resp.starts_with("HTTP/1.1 503"),
        "backend stays disabled, expected 503, got: {resp:?}"
    );
}

#[test]
fn e4_defaults_disabled_only_binds_nothing() {
    let (p, fe) = start("e4", "  disabled\n", "");
    // The process must have started (stats socket up): binding nothing because the
    // config was refused would pass the check below for the wrong reason.
    let sock = p.1.join("cli.sock");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !sock.exists() {
        assert!(std::time::Instant::now() < deadline, "stats socket never appeared; config refused?");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !common::wait_listening_for(fe, Duration::from_secs(2)),
        "no proxy may listen when everything inherits `disabled`"
    );
}
