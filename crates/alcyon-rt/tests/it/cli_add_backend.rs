// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show defaults`, `add backend <name> from <defaults> [mode ..] [guid ..]`, and GUID tree
//! (T637 S6b, Decision P3).
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`. Covers §6.3 and §S6b texts:
//! `show defaults` order (ignoring unnamed defaults), `add backend` argument/mode/defaults/name
//! and GUID refusals, `UP (UNPUB)` initial state, `show stat` listing order and `iid`
//! monotonicity, `force-be-switch` vs `publish backend`, full S6 lifecycle (`add backend` ->
//! `add server` -> `enable server` -> `publish backend` -> dynamic route -> `unpublish backend`
//! -> `del server` -> `del backend` -> re-add listed last), hash-balanced dynamic backend,
//! and GUID cleanup on `del backend`.

use crate::common;

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn is_oracle() -> bool {
    std::env::var_os("T281_ORACLE").is_some()
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const CFG: &str = r####"global
  stats socket {sock} mode 600 level admin
  nbthread 2

defaults
  timeout connect 1s
  timeout client 9s
  timeout server 9s

defaults dnomode
  timeout connect 1s
  timeout client 9s
  timeout server 9s

defaults dflt
  mode http
  timeout connect 1s
  timeout client 9s
  timeout server 9s

defaults d_static
  mode http
  balance static-rr
  timeout connect 1s
  timeout client 9s
  timeout server 9s

defaults d_hash
  mode http
  balance uri
  hash-type consistent
  timeout connect 1s
  timeout client 9s
  timeout server 9s

frontend fe
  bind {fe}
  mode http
  guid g_fe
  force-be-switch if { req.hdr(x-admin) 1 }
  use_backend %[req.hdr(x-be)] if { req.hdr(x-be) -m found }
  default_backend be

{prom}
backend be
  mode http
  guid g_be
  server s1 127.0.0.1:{o1} guid g_srv

listen li
  bind {li}
  mode http
  guid g_li
  server l1 127.0.0.1:{o1}
"####;

const ANON_ONLY_CFG: &str = r####"global
  stats socket {sock} mode 600 level admin

defaults
  mode http
  timeout connect 1s
  timeout client 9s
  timeout server 9s

frontend fe
  bind {fe}
"####;

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn get(addr: SocketAddr, path: &str, extra: &str) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n{extra}Connection: close\r\n\r\n").as_bytes())
        .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn count_origin(body: &str) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("origin");
    let port = l.local_addr().expect("origin addr").port();
    let n = Arc::new(AtomicUsize::new(0));
    let b = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let c = Arc::clone(&n);
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { continue };
            c.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(b.as_bytes());
            let _ = conn.flush();
        }
    });
    (port, n)
}

struct Rig {
    sock: String,
    fe: SocketAddr,
    prom: SocketAddr,
    o2: u16,
    _p: Proc,
}

fn start_rig(tag: &str) -> Rig {
    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let prom = common::reserve_addr();
    let (o1, _) = count_origin("O1\n");
    let (o2, _) = count_origin("O2\n");
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "addbe-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let oracle = is_oracle();
    let prom_cfg = if oracle {
        String::new()
    } else {
        format!("frontend prom\n  bind {prom}\n  mode http\n  http-request use-service prometheus-exporter if {{ path /metrics }}\n")
    };
    let cfg = CFG
        .replace("{sock}", &sock)
        .replace("{fe}", &fe.to_string())
        .replace("{li}", &li.to_string())
        .replace("{prom}", &prom_cfg)
        .replace("{o1}", &o1.to_string());
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(dir.join("proxy.err")).unwrap()))
        .spawn()
        .unwrap();
    let p = Proc(child, dir);
    assert!(common::wait_listening(fe), "no listener on fe");
    if !oracle {
        assert!(common::wait_listening(prom), "no listener on prom");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket at {sock}");
        std::thread::sleep(Duration::from_millis(20));
    }
    Rig { sock, fe, prom, o2, _p: p }
}

/// Parses `show stat -1 2 -1` rows as maps keyed by column name, preserving declaration order.
fn stat_backends(sock: &str) -> Vec<HashMap<String, String>> {
    let raw = cli(sock, "show stat -1 2 -1");
    let mut lines = raw.lines();
    let header_line = lines.next().expect("stat header");
    let cols: Vec<&str> = header_line
        .trim_start_matches("# ")
        .split(',')
        .collect();
    let mut out = Vec::new();
    for line in lines {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let vals: Vec<&str> = line.split(',').collect();
        let mut row = HashMap::new();
        for (k, v) in cols.iter().zip(vals.iter()) {
            row.insert((*k).to_string(), (*v).to_string());
        }
        out.push(row);
    }
    out
}

#[test]
fn show_defaults_and_add_backend_errors() {
    // 1. Config with only unnamed `defaults` returns an empty list (`\n`).
    {
        let fe = common::reserve_addr();
        let dir = std::env::temp_dir().join(format!("addbe-anon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("cli.sock").display().to_string();
        let cfg = ANON_ONLY_CFG
            .replace("{sock}", &sock)
            .replace("{fe}", &fe.to_string());
        let path = dir.join("c.cfg");
        std::fs::write(&path, cfg).unwrap();
        let child = Command::new(binary())
            .arg("-f")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let _p = Proc(child, dir);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !std::path::Path::new(&sock).exists() {
            assert!(Instant::now() < deadline, "no stats socket");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(cli(&sock, "show defaults"), "\n", "anonymous defaults only");
    }

    // 2. Named defaults order and all §6.3 error texts.
    let r = start_rig("errs");
    let s = &r.sock;

    assert_eq!(
        cli(s, "show defaults"),
        "dnomode\ndflt\nd_static\nd_hash\n\n",
        "named defaults in written order, ignoring unnamed defaults"
    );

    assert_eq!(cli(s, "add backend"), "Require backend name.\n\n");
    assert_eq!(
        cli(s, "add backend bad@name from dflt"),
        "Invalid character '@' in backend name.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2"),
        "Usage: add backend <name> from <defproxy>.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from"),
        "Usage: add backend <name> from <defproxy>.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 x dflt"),
        "Usage: add backend <name> from <defproxy>.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from nope"),
        "Cannot find default proxy 'nope'.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from dnomode"),
        "Mode is required as 'dnomode' default proxy does not explicitly defines it.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from dnomode mode log"),
        "Dynamic backends are compatible with only TCP or HTTP mode.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from dnomode mode bogus"),
        "Unknown proxy mode.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from dnomode mode tcp extra"),
        "Usage: add backend <name> from <defproxy> [mode <px_mode>] [guid <val>].\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from dnomode mode tcp mode http"),
        "Usage: add backend <name> from <defproxy> [mode <px_mode>] [guid <val>].\n\n"
    );

    // Name collisions across frontend, backend, listen, and named defaults.
    assert_eq!(
        cli(s, "add backend fe from dflt"),
        "Error during backend creation : name is already used by other proxy 'frontend fe'.\n\n"
    );
    assert_eq!(
        cli(s, "add backend be from dflt"),
        "Error during backend creation : name is already used by other proxy 'backend be'.\n\n"
    );
    assert_eq!(
        cli(s, "add backend li from dflt"),
        "Error during backend creation : name is already used by other proxy 'proxy li'.\n\n"
    );
    assert_eq!(
        cli(s, "add backend dflt from dflt"),
        "Error during backend creation : name is already used by other proxy 'defaults dflt'.\n\n"
    );

    // GUID validation, duplicate detection (dynamic & configured), and cleanup on `del backend`.
    assert_eq!(
        cli(s, "add backend nb2 from dflt guid bad@guid"),
        "Error during backend creation : GUID insertion : invalid character '@'.\n\n"
    );
    let too_long = "a".repeat(128);
    assert_eq!(
        cli(s, &format!("add backend nb2 from dflt guid {too_long}")),
        "Error during backend creation : GUID insertion : invalid length.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb2 from dflt guid g1"),
        "New backend registered.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb3 from dflt guid g1"),
        "Error during backend creation : GUID insertion : duplicate entry with backend nb2.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb3 from dflt guid g_be"),
        "Error during backend creation : GUID insertion : duplicate entry with backend be.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb3 from dflt guid g_fe"),
        "Error during backend creation : GUID insertion : duplicate entry with frontend fe.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb3 from dflt guid g_li"),
        "Error during backend creation : GUID insertion : duplicate entry with proxy li.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb3 from dflt guid g_srv"),
        "Error during backend creation : GUID insertion : duplicate entry with server be/s1.\n\n"
    );

    // Deleting `nb2` releases its GUID `g1`.
    assert_eq!(cli(s, "del backend nb2"), "Backend deleted.\n\n");
    assert_eq!(
        cli(s, "add backend nb3 from dflt guid g1"),
        "New backend registered.\n\n"
    );
    // Deleting server `be/s1` releases its GUID `g_srv`.
    let _ = cli(s, "disable server be/s1");
    assert_eq!(cli(s, "del server be/s1"), "Server deleted.\n\n");
    assert_eq!(
        cli(s, "add backend nb_srv_guid from dflt guid g_srv"),
        "New backend registered.\n\n"
    );

    // Mode override and non-dynamic LB notice.
    assert_eq!(
        cli(s, "add backend nb4 from dflt mode tcp"),
        "New backend registered.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb_http from dnomode mode http"),
        "New backend registered.\n\n"
    );
    assert_eq!(
        cli(s, "add backend nb_static from d_static"),
        "New backend registered (no support for dynamic servers: backend 'nb_static' uses a non dynamic load balancing method).\n\n"
    );
}

#[test]
fn add_backend_lifecycle_routing_stats_iid_and_readd() {
    let r = start_rig("life");
    let s = &r.sock;

    let before = stat_backends(s);
    let last_iid: u32 = before
        .iter()
        .map(|row| row["iid"].parse::<u32>().unwrap())
        .max()
        .unwrap();

    // Add `nb` from `dflt`: starts UP (UNPUB), listed last, algo unknown, iid = last_iid + 1.
    assert_eq!(cli(s, "add backend nb from dflt"), "New backend registered.\n\n");

    let rows = stat_backends(s);
    let last = rows.last().expect("nb row");
    assert_eq!(last["pxname"], "nb");
    assert_eq!(last["status"], "UP (UNPUB)");
    assert_eq!(last["algo"], "unknown");
    assert_eq!(last["mode"], "http");
    let nb_iid: u32 = last["iid"].parse().unwrap();
    assert_eq!(nb_iid, last_iid + 1, "iid is one past last given");

    // Add and enable a server on `nb`.
    assert_eq!(
        cli(s, &format!("add server nb/a 127.0.0.1:{}", r.o2)),
        "New server registered.\n\n"
    );
    assert_eq!(cli(s, "enable server nb/a"), "\n");

    // While unpublished: normal use_backend misses (503/falls through? fe's default_backend is `be`
    // unless rule hits? Wait: `use_backend %[req.hdr(x-be)]` skips unpublished `nb` and falls
    // through to `default_backend be` -> O1! With `force-be-switch` `x-admin: 1`, reaches `nb` -> O2!).
    let normal = get(r.fe, "/", "x-be: nb\r\n");
    assert!(normal.ends_with("O1\n"), "unpublished backend skipped by normal rule, falls back to be: {normal:?}");

    let forced = get(r.fe, "/", "x-be: nb\r\nx-admin: 1\r\n");
    assert!(forced.ends_with("O2\n"), "force-be-switch reaches unpublished backend: {forced:?}");

    // Publish backend -> normal rule reaches `nb` -> O2!
    assert_eq!(cli(s, "publish backend nb"), "Backend published.\n\n");
    let rows = stat_backends(s);
    let nb_row = rows.iter().find(|row| row["pxname"] == "nb").unwrap();
    assert_eq!(nb_row["status"], "UP");

    let pub_rsp = get(r.fe, "/", "x-be: nb\r\n");
    assert!(pub_rsp.ends_with("O2\n"), "published backend reached by dynamic rule: {pub_rsp:?}");

    // `show backend` and Prometheus exporter (Alcyon only) list `nb`.
    let show_be = cli(s, "show backend");
    assert!(show_be.lines().any(|l| l == "nb"), "show backend missing nb: {show_be:?}");
    if !is_oracle() {
        let metrics = get(r.prom, "/metrics", "");
        assert!(metrics.contains("proxy=\"nb\""), "promex missing nb");
    }

    // Add `nb_mid` so `dynpx_next_id` advances past `nb_iid`, then delete `nb` and re-add `nb`:
    // `nb` is listed LAST and its old `iid` is NEVER reused.
    assert_eq!(cli(s, "add backend nb_mid from dflt"), "New backend registered.\n\n");

    // Full teardown: unpublish -> del server -> del backend.
    assert_eq!(cli(s, "unpublish backend nb"), "Backend unpublished.\n\n");
    let unpub_rsp = get(r.fe, "/", "x-be: nb\r\n");
    assert!(unpub_rsp.ends_with("O1\n"), "unpublished backend skipped again: {unpub_rsp:?}");

    assert_eq!(cli(s, "disable server nb/a"), "\n");
    assert_eq!(cli(s, "del server nb/a"), "Server deleted.\n\n");
    let del_out = cli(s, "del backend nb");
    assert!(
        del_out.ends_with("Backend deleted.\n\n") && (is_oracle() || del_out == "Backend deleted.\n\n"),
        "unexpected del backend output: {del_out:?}"
    );

    let after_del = stat_backends(s);
    assert!(!after_del.iter().any(|row| row["pxname"] == "nb"), "deleted nb still in show stat");
    let show_be_after = cli(s, "show backend");
    assert!(!show_be_after.lines().any(|l| l == "nb"), "deleted nb still in show backend");
    if !is_oracle() {
        let metrics = get(r.prom, "/metrics", "");
        assert!(!metrics.contains("proxy=\"nb\""), "promex still lists deleted nb");
    }

    assert_eq!(cli(s, "add backend nb from dflt"), "New backend registered.\n\n");
    let final_rows = stat_backends(s);
    let names: Vec<&str> = final_rows.iter().map(|row| row["pxname"].as_str()).collect();
    assert_eq!(names.last().copied(), Some("nb"), "re-added nb must be listed last: {names:?}");
    let readd_iid: u32 = final_rows.last().unwrap()["iid"].parse().unwrap();
    assert_eq!(readd_iid, nb_iid + 2, "iid must never be reused: {readd_iid} vs {nb_iid}");

    // Hash-balanced dynamic backend (`d_hash`: balance uri + hash-type consistent) works end-to-end.
    assert_eq!(cli(s, "add backend nb_hash from d_hash"), "New backend registered.\n\n");
    assert_eq!(
        cli(s, &format!("add server nb_hash/h1 127.0.0.1:{}", r.o2)),
        "New server registered.\n\n"
    );
    assert_eq!(cli(s, "enable server nb_hash/h1"), "\n");
    assert_eq!(cli(s, "publish backend nb_hash"), "Backend published.\n\n");
    let hash_rsp = get(r.fe, "/some/uri", "x-be: nb_hash\r\n");
    assert!(hash_rsp.ends_with("O2\n"), "hash-balanced dynamic backend failed: {hash_rsp:?}");
}

#[test]
fn add_backend_concurrent_commands_both_succeed() {
    let r = start_rig("conc");
    let mut handles = Vec::new();
    for i in 0..8 {
        let sock = r.sock.clone();
        handles.push(std::thread::spawn(move || {
            cli(&sock, &format!("add backend conc_{i} from dflt"))
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap(), "New backend registered.\n\n");
    }
    let rows = stat_backends(&r.sock);
    for i in 0..8 {
        assert!(rows.iter().any(|row| row["pxname"] == format!("conc_{i}")));
    }
}

#[test]
fn add_backend_per_thread_counters_hash_lb_and_clear() {
    if is_oracle() {
        return;
    }
    let (o1, _) = count_origin("O1\n");
    let (o2, _) = count_origin("O2\n");
    let fe = common::reserve_addr();
    let prom = common::reserve_addr();
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("addbe-pt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let cfg = format!(
        "global\n  stats socket {sock} mode 600 level admin\n  nbthread 2\n  tune.alcyon.counters per-thread\n\
         defaults d_pt\n  mode http\n  log 127.0.0.1:514 local0\n  balance uri\n  hash-type consistent\n  timeout connect 1s\n  timeout client 9s\n  timeout server 9s\n\
         listen li_first\n  bind 127.0.0.1:{port}\n  mode http\n  server l1 127.0.0.1:{o1}\n\
         frontend fe\n  bind {fe}\n  mode http\n  use_backend %[req.hdr(x-be)] if {{ req.hdr(x-be) -m found }}\n  default_backend be\n\
         frontend prom_fe\n  bind {prom}\n  mode http\n  http-request use-service prometheus-exporter\n\
         backend be\n  mode http\n  server s1 127.0.0.1:{o1}\n"
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _p = Proc(child, dir);
    assert!(common::wait_listening(fe), "no listener on fe");
    assert!(common::wait_listening(prom), "no listener on prom");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(cli(&sock, "add backend pt1 from d_pt"), "New backend registered.\n\n");
    assert_eq!(cli(&sock, "add backend pt2 from d_pt"), "New backend registered.\n\n");
    assert_eq!(cli(&sock, &format!("add server pt1/s1 127.0.0.1:{o1}")), "New server registered.\n\n");
    assert_eq!(cli(&sock, &format!("add server pt2/s2 127.0.0.1:{o2}")), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server pt1/s1"), "\n");
    assert_eq!(cli(&sock, "enable server pt2/s2"), "\n");
    assert_eq!(cli(&sock, "publish backend pt1"), "Backend published.\n\n");
    assert_eq!(cli(&sock, "publish backend pt2"), "Backend published.\n\n");

    assert!(get(fe, "/a", "x-be: pt1\r\n").ends_with("O1\n"));
    assert!(get(fe, "/b", "x-be: pt2\r\n").ends_with("O2\n"));
    assert!(stat_backends(&sock).iter().any(|r| r["pxname"] == "pt1" && r["stot"] == "1"));

    assert_eq!(cli(&sock, "clear counters"), "\n");
    assert_eq!(cli(&sock, "clear counters all"), "\n");
    assert!(stat_backends(&sock).iter().any(|r| r["pxname"] == "pt1" && r["stot"] == "0"));

    // Delete `pt1` so `!sorted` promex walk visits `li_first`, `be`, and `pt2`.
    assert_eq!(cli(&sock, "unpublish backend pt1"), "Backend unpublished.\n\n");
    assert_eq!(cli(&sock, "disable server pt1/s1"), "\n");
    assert_eq!(cli(&sock, "del server pt1/s1"), "Server deleted.\n\n");
    assert_eq!(cli(&sock, "del backend pt1"), "Backend deleted.\n\n");
    let metrics = get(prom, "/metrics", "");
    assert!(metrics.contains("proxy=\"pt2\""), "promex missing pt2");
    assert!(!metrics.contains("proxy=\"pt1\""), "promex still lists deleted pt1");
}
