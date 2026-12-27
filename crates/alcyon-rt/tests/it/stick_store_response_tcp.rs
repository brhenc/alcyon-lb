// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `stick store-response` in `mode tcp` (S1-S6).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run the same rows against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child, PathBuf, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_file(&self.1);
        let _ = std::fs::remove_file(&self.2);
    }
}

/// Start the proxy and wait for its stats socket to answer. Connecting to the frontend
/// to wait for readiness would consume a turn of the round robin, so the socket is used
/// instead.
fn start(cfg: &str, sock: &PathBuf) -> Proc {
    let mut f = tempfile::NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if UnixStream::connect(sock).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "proxy never listened on {sock:?}");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_config(&cfg), "the proxy never listened on all of its sockets");
    Proc(child, f.path().to_path_buf(), sock.clone())
}

fn check(cfg: &str) -> Result<(), String> {
    let mut f = tempfile::NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run");
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    }
}

fn cli(sock: &PathBuf, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn show_table_used(sock: &PathBuf, table: &str) -> u32 {
    let out = cli(sock, &format!("show table {table}"));
    out.lines()
        .find_map(|l| l.split_whitespace().find_map(|w| w.strip_prefix("used:")))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn show_table_entries(sock: &PathBuf, table: &str) -> Vec<(String, String)> {
    let out = cli(sock, &format!("show table {table}"));
    out.lines()
        .filter(|l| l.contains("key="))
        .map(|l| {
            let mut key = String::new();
            let mut srv = String::new();
            for w in l.split_whitespace() {
                if let Some(v) = w.strip_prefix("key=") {
                    key = v.to_string();
                }
                if let Some(v) = w.strip_prefix("server_id=").or_else(|| w.strip_prefix("srv_id=")) {
                    srv = v.to_string();
                }
            }
            (key, srv)
        })
        .collect()
}

/// A TCP server that answers every connection with `body`.
fn tcp_server(body: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let body = body.to_vec();
            thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&body);
            });
        }
    });
    addr
}

/// Send `req` through `fe` and read the response (or EOF).
fn send(fe: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    c.write_all(req).expect("send");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    got
}

/// S1: `-c` accepts `stick store-response` in `mode tcp`.
#[test]
fn s1_check_accepts_store_response_in_tcp_mode() {
    let fe = common::reserve_addr();
    let cfg = format!("defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
             frontend f\n  bind {fe}\n  default_backend b\n\
             backend b\n  stick-table type string len 16 size 100\n  tcp-request inspect-delay 1s\n  tcp-response inspect-delay 1s\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4)\n  server s1 127.0.0.1:1\n");
    check(&cfg).expect("S1: stick store-response in mode tcp must be accepted");
}

/// S5: a nonexistent table is refused.
#[test]
fn s5_nonexistent_table_is_refused() {
    let fe = common::reserve_addr();
    let cfg = format!("defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
             frontend f\n  bind {fe}\n  default_backend b\n\
             backend b\n  stick-table type string len 16 size 100\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4) table nosuch\n  server s1 127.0.0.1:1\n");
    let e = check(&cfg).expect_err("S5: a nonexistent table must be refused");
    assert!(e.contains("unable to find stick-table 'nosuch'"), "S5: {e}");
}

/// S2: a live `mode tcp` backend; `init` stores the response key, `KEY1`/`KEY2` stick.
#[test]
fn s2_live_store_response_sticks() {
    let s1 = tcp_server(b"KEY1:s1");
    let s2 = tcp_server(b"KEY2:s2");
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("cct-s2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("stats.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  balance roundrobin\n  stick-table type string len 16 size 100\n  tcp-request inspect-delay 1s\n  tcp-response inspect-delay 1s\n  tcp-request content accept if {{ req.len ge 4 }}\n  tcp-response content accept if {{ res.len ge 4 }}\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4)\n  server s1 {s1}\n  server s2 {s2}\n",
        sock = sock.display()
    );
    let _proc = start(&cfg, &sock);
    // Repeated `init` connections store the key of whichever server answered. The
    // roundrobin may land on the same server twice, so keep going until both keys
    // appear; each stored key must then stick to its server.
    let mut keys: Vec<String> = Vec::new();
    for _ in 0..10 {
        let r = send(fe, b"init");
        let r = String::from_utf8_lossy(&r).to_string();
        assert!(r.starts_with("KEY"), "S2: unexpected response {r:?}");
        let key = r[..4].to_string();
        if !keys.contains(&key) {
            keys.push(key);
        }
        if keys.len() == 2 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(keys.len(), 2, "S2: expected both keys stored, got {keys:?}");
    for key in &keys {
        thread::sleep(Duration::from_millis(100));
        let r = send(fe, key.as_bytes());
        let r = String::from_utf8_lossy(&r).to_string();
        assert!(r.starts_with(key.as_str()), "S2: stored key {key:?} must stick to its server, got {r:?}");
    }
    let used = show_table_used(&sock, "b");
    assert_eq!(used, 2, "S2: expected 2 stored keys, got {used}");
    let entries = show_table_entries(&sock, "b");
    let key1_srv = entries.iter().find(|(k, _)| k == &keys[0]).map(|(_, s)| s.clone());
    let key2_srv = entries.iter().find(|(k, _)| k == &keys[1]).map(|(_, s)| s.clone());
    assert!(key1_srv.is_some() && key2_srv.is_some(), "S2: {entries:?}");
    assert_ne!(key1_srv, key2_srv, "S2: KEY1 and KEY2 must map to different servers");
}

/// S3: a false condition on the store rule does not store the key.
#[test]
fn s3_conditional_store_is_skipped() {
    let s1 = tcp_server(b"SKIP:s1");
    let s2 = tcp_server(b"KEY1:s1");
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("cct-s3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("stats.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  balance roundrobin\n  stick-table type string len 16 size 100\n  tcp-request inspect-delay 1s\n  tcp-response inspect-delay 1s\n  tcp-request content accept if {{ req.len ge 4 }}\n  tcp-response content accept if {{ res.len ge 4 }}\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4) if {{ res.payload(0,3) -m str KEY }}\n  server s1 {s1}\n  server s2 {s2}\n",
        sock = sock.display()
    );
    let _proc = start(&cfg, &sock);
    // The roundrobin may not land on the same server twice, so keep sending until
    // both a SKIP and a KEY1 response show up.
    let mut saw_skip = false;
    let mut saw_key1 = false;
    for _ in 0..10 {
        let r = send(fe, b"init");
        let r = String::from_utf8_lossy(&r).to_string();
        if r.starts_with("SKIP") {
            saw_skip = true;
        } else if r.starts_with("KEY1") {
            saw_key1 = true;
        }
        if saw_skip && saw_key1 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(saw_skip, "S3: expected a SKIP response");
    assert!(saw_key1, "S3: expected a KEY1 response");
    let r3 = send(fe, b"KEY1");
    assert!(String::from_utf8_lossy(&r3).starts_with("KEY1"), "S3: {r3:?}");
    let used = show_table_used(&sock, "b");
    assert_eq!(used, 1, "S3: SKIP must not be stored, got {used}");
    let entries = show_table_entries(&sock, "b");
    assert!(entries.iter().any(|(k, _)| k == "KEY1"), "S3: {entries:?}");
}

/// S4: a `table` pointing at another proxy's stick-table stores the key there.
#[test]
fn s4_store_response_into_a_shared_table() {
    let s1 = tcp_server(b"KEY1:s1");
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("cct-s4-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("stats.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         backend shared\n  stick-table type string len 16 size 100\n\
         backend b\n  stick match req.payload(0,4) table shared\n  stick store-response res.payload(0,4) table shared\n  tcp-request inspect-delay 1s\n  tcp-response inspect-delay 1s\n  tcp-request content accept if {{ req.len ge 4 }}\n  tcp-response content accept if {{ res.len ge 4 }}\n  server s1 {s1}\n\
         frontend f\n  bind {fe}\n  default_backend b\n",
        sock = sock.display()
    );
    let _proc = start(&cfg, &sock);
    let _ = send(fe, b"init");
    let _ = send(fe, b"KEY1");
    let used = show_table_used(&sock, "shared");
    assert_eq!(used, 1, "S4: expected 1 stored key in shared, got {used}");
    let entries = show_table_entries(&sock, "shared");
    assert!(entries.iter().any(|(k, _)| k == "KEY1"), "S4: {entries:?}");
}

/// S6: `listen` section with `stick store-response`.
#[test]
fn s6_listen_section_store_response() {
    let s1 = tcp_server(b"KEY1:s1");
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("cct-s6-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("stats.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         listen l\n  bind {fe}\n  stick-table type string len 16 size 100\n  tcp-request inspect-delay 1s\n  tcp-response inspect-delay 1s\n  tcp-request content accept if {{ req.len ge 4 }}\n  tcp-response content accept if {{ res.len ge 4 }}\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4)\n  server s1 {s1}\n",
        sock = sock.display()
    );
    let _proc = start(&cfg, &sock);
    let r1 = send(fe, b"init");
    let r2 = send(fe, b"KEY1");
    assert!(String::from_utf8_lossy(&r1).starts_with("KEY1"), "S6: {r1:?}");
    assert!(String::from_utf8_lossy(&r2).starts_with("KEY1"), "S6: {r2:?}");
    let used = show_table_used(&sock, "l");
    assert_eq!(used, 1, "S6: expected 1 stored key, got {used}");
}

/// S6b: the key is in the table before the client has the response, whether the server
/// closes with its answer (one pass reads both, and the stream ends in it) or stays open.
#[test]
fn s6b_the_key_is_stored_before_the_response_is_forwarded() {
    for close in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let s1 = listener.local_addr().expect("addr");
        let fe = common::reserve_addr();
        let dir = std::env::temp_dir().join(format!("cct-s6b-{close}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("stats.sock");
        let cfg = format!(
            "global\n  nbthread 1\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
             listen l\n  bind {fe}\n  stick-table type string len 16 size 100\n  tcp-response inspect-delay 1s\n  tcp-response content accept if {{ res.len ge 4 }}\n  stick store-response res.payload(0,4)\n  server s1 {s1}\n",
            sock = sock.display()
        );
        let proc = start(&cfg, &sock);
        // `start` probed the listener: those connections reached the server too.
        listener.set_nonblocking(true).unwrap();
        thread::sleep(Duration::from_millis(100));
        while listener.accept().is_ok() {}
        listener.set_nonblocking(false).unwrap();
        for i in 0..20u32 {
            let mut c = TcpStream::connect(fe).expect("connect");
            c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            c.write_all(b"init").expect("send");
            let (mut s, _) = listener.accept().expect("accept");
            s.read_exact(&mut [0u8; 4]).expect("the request");
            s.write_all(format!("K{i:03}:s1").as_bytes()).expect("answer");
            let held = if close {
                drop(s);
                None
            } else {
                Some(s)
            };
            let mut got = [0u8; 7];
            c.read_exact(&mut got).expect("the response");
            let used = show_table_used(&sock, "l");
            assert_eq!(used, i + 1, "S6b: close={close}: {:?} is not in the table", String::from_utf8_lossy(&got));
            drop((held, c));
        }
        drop(proc);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A TCP server that accepts and closes without sending anything.
fn tcp_server_close() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = s.read(&mut [0u8; 1024]);
            });
        }
    });
    addr
}

/// S7: a backend with only `stick store-response` rules (no `tcp-response content`):
/// HAProxy holds the response only for `tcp-response content` inspection, so the store
/// never runs and nothing is stored.
#[test]
fn s7_store_response_without_content_rules() {
    let s1 = tcp_server(b"KEY1:s1");
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("cct-s7-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("stats.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  stick-table type string len 16 size 100\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4)\n  server s1 {s1}\n",
        sock = sock.display()
    );
    let _proc = start(&cfg, &sock);
    let r = send(fe, b"init");
    assert!(String::from_utf8_lossy(&r).starts_with("KEY1"), "S7: {r:?}");
    let used = show_table_used(&sock, "b");
    assert_eq!(used, 0, "S7: expected no stored keys, got {used}");
}

/// S8: a server that closes without sending a response: nothing is stored, the client
/// sees EOF. The `tcp-response content` rule makes the response analyser run, so the
/// store-response pass is reached with an empty response.
#[test]
fn s8_store_response_with_an_empty_response() {
    let s1 = tcp_server_close();
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("cct-s8-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("stats.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  stick-table type string len 16 size 100\n  tcp-response inspect-delay 1s\n  tcp-response content accept if {{ res.len ge 0 }}\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4)\n  server s1 {s1}\n",
        sock = sock.display()
    );
    let _proc = start(&cfg, &sock);
    let r = send(fe, b"init");
    assert!(r.is_empty(), "S8: {r:?}");
    let used = show_table_used(&sock, "b");
    assert_eq!(used, 0, "S8: expected no stored keys, got {used}");
}

/// S10: the second `store-response` rule for the same table is skipped.
#[test]
fn s10_second_store_response_rule_for_a_table_is_skipped() {
    let s1 = tcp_server(b"KEY1:s1");
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("cct-s10-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("stats.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  stick-table type string len 16 size 100\n  tcp-response inspect-delay 1s\n  tcp-response content accept if {{ res.len ge 4 }}\n  stick match req.payload(0,4)\n  stick store-response res.payload(0,4)\n  stick store-response res.payload(0,4)\n  server s1 {s1}\n",
        sock = sock.display()
    );
    let _proc = start(&cfg, &sock);
    let r = send(fe, b"init");
    assert!(String::from_utf8_lossy(&r).starts_with("KEY1"), "S10: {r:?}");
    let used = show_table_used(&sock, "b");
    assert_eq!(used, 1, "S10: expected 1 stored key, got {used}");
}
