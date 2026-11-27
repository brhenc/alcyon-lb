// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `add server <backend>/<server> <addr>[:<port>] [options...]` on the stats socket (T637 S5b).
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`. Covers §6.2 error hierarchy,
//! `listen` acceptance (`li/l2`), dynamic LB support vs static/map refusals, `weight` and
//! `id` validation/collision, lowest free `puid`, P1 slot reuse & listing order (last in
//! `show servers state` & `show stat`), 1,100 add/del cycles, P2 concurrent `del server` /
//! `add server`, roundrobin add/enable/disable/`set server weight`/`del server`/traffic, and
//! dynamic server TLS (`ssl`).

use crate::common;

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
  mode http
  timeout connect 1s
  timeout client 10s
  timeout server 10s
frontend fe
  bind {fe}
  default_backend be
backend be
  balance roundrobin
  server s1 127.0.0.1:{o1}
  server s2 127.0.0.1:{o2}
  server s3 127.0.0.1:{o3} id 7
backend be_static
  balance static-rr
  server x1 127.0.0.1:{o1}
backend be_uri
  balance uri
  server u1 127.0.0.1:{o1}
backend be_src
  balance source
  server c1 127.0.0.1:{o1}
backend be_chash
  balance source
  hash-type consistent
  server h1 127.0.0.1:{o1}
backend be_lc
  balance leastconn
  server l1 127.0.0.1:{o1}
backend be_rnd
  balance random
  server r1 127.0.0.1:{o1}
backend be_first
  balance first
  server f1 127.0.0.1:{o1}
backend be_tcp
  mode tcp
  server t1 127.0.0.1:{o1}
listen li
  bind {li}
  server l1 127.0.0.1:{o1}
"####;

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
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

fn start(tag: &str, ports: &[(&str, &str)]) -> (Proc, String) {
    let dir = std::env::temp_dir().join(format!("addsrv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let mut cfg = CFG.replace("{sock}", &sock);
    for (k, v) in ports {
        cfg = cfg.replace(&format!("{{{k}}}"), v);
    }
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(dir.join("proxy.err")).unwrap()))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket at {sock}");
        std::thread::sleep(Duration::from_millis(20));
    }
    (Proc(child, dir), sock)
}

#[test]
fn add_server_validation_keywords_and_algorithms() {
    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let (o1, _) = count_origin("O1\n");
    let (o2, _) = count_origin("O2\n");
    let (o3, _) = count_origin("O3\n");
    let (_p, sock) = start(
        "val",
        &[
            ("fe", &fe.to_string()),
            ("li", &li.to_string()),
            ("o1", &o1.to_string()),
            ("o2", &o2.to_string()),
            ("o3", &o3.to_string()),
        ],
    );

    let help = cli(&sock, "add server help");
    assert!(
        help.starts_with("List of keywords supported for dynamic server:\n"),
        "help header: {help:?}"
    );
    for kw in ["weight", "maxconn", "maxqueue", "backup", "cookie", "ssl", "verify", "ca-file", "id"] {
        assert!(help.contains(&format!("{kw}\n")), "help missing {kw}: {help}");
    }

    assert_eq!(cli(&sock, "add server"), "Require 'backend/server'.\n\n");
    assert_eq!(cli(&sock, "add server be"), "Require 'backend/server'.\n\n");
    assert_eq!(cli(&sock, "add server be/"), "Require 'backend/server'.\n\n");
    assert_eq!(cli(&sock, "add server nope/x 1.2.3.4:1"), "No such backend.\n\n");
    assert_eq!(cli(&sock, "add server fe/x 1.2.3.4:1"), "No such backend.\n\n");

    // Algorithm support.
    for (be, expect) in [
        ("be_static", "Backend does not support dynamic servers : backend 'be_static' uses a non dynamic load balancing method.\n\n"),
        ("be_uri", "Backend does not support dynamic servers : backend 'be_uri' uses a non dynamic load balancing method.\n\n"),
        ("be_src", "Backend does not support dynamic servers : backend 'be_src' uses a non dynamic load balancing method.\n\n"),
        ("be_chash", "New server registered.\n\n"),
        ("be_lc", "New server registered.\n\n"),
        ("be_rnd", "New server registered.\n\n"),
        ("be_first", "New server registered.\n\n"),
        ("be_tcp", "New server registered.\n\n"),
        ("li", "New server registered.\n\n"),
    ] {
        let got = cli(&sock, &format!("add server {be}/dyn 127.0.0.1:{o1}"));
        assert_eq!(got, expect, "add server on {be}");
    }

    // Name collision & missing addr.
    assert_eq!(
        cli(&sock, &format!("add server be/s1 127.0.0.1:{o1}")),
        "Already exists a server with the same name in backend.\n\n"
    );
    assert_eq!(
        cli(&sock, "add server be/bad"),
        "'server' expects <name> and <addr>[:<port>] as arguments.\n\n"
    );

    // Keyword errors.
    let foo = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} foo"));
    assert!(foo.starts_with("unknown keyword 'foo'; did you mean 'tfo' maybe ?"), "foo: {foo:?}");
    assert_eq!(
        cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} socks4 127.0.0.1:1080")),
        "'socks4' option is not accepted for dynamic server\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} resolvers r")),
        "'resolvers' option is not accepted for dynamic server\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} enabled")),
        "'enabled' option is not accepted for dynamic server\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} weight 300")),
        "weight of server bad is not within 0 and 256 (300)..\n\n"
    );
    let id_dup = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} id 7"));
    assert!(id_dup.contains("custom id 7 already used"), "id_dup: {id_dup:?}");
    let id_zero = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} id 0"));
    assert!(id_zero.contains("custom id has to be between 1 and 4294967295"), "id_zero: {id_zero:?}");
    let slash = cli(&sock, &format!("add server be/a/b 127.0.0.1:{o1}"));
    assert!(slash.contains("not permitted in server name"), "slash: {slash:?}");

    // `from` refused until T641.
    let from = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} from be/s1"));
    assert!(from.contains("'from'"), "from refused: {from:?}");

    // S5d keywords refused in S5b on Alcyon.
    if !is_oracle() {
        for kw in ["check", "track be/s1", "agent-check", "agent-inter 1s", "inter 200ms", "rise 2", "fall 3", "port 8080", "addr 127.0.0.1"] {
            let r = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} {kw}"));
            let k = kw.split_whitespace().next().unwrap();
            assert!(r.contains(&format!("'{k}'")), "S5b must refuse {kw}: {r:?}");
        }
        // Other refused HAProxy dynamic_ok keywords not implemented or not silently dropped.
        for kw in ["guid g1", "ws auto", "idle-ping 1s", "minconn 2", "shard 1", "slowstart 1s", "strict-maxconn", "ciphers AES"] {
            let r = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} {kw}"));
            let k = kw.split_whitespace().next().unwrap();
            assert!(r.contains(&format!("'{k}'")), "must refuse {kw}: {r:?}");
        }
    }

    // TLS without CA file refused.
    let ssl_noca = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} ssl"));
    assert!(ssl_noca.contains("no CA file specified"), "ssl_noca: {ssl_noca:?}");
    assert_eq!(
        cli(&sock, &format!("add server be/tls_ok 127.0.0.1:{o1} ssl verify none")),
        "New server registered.\n\n"
    );
}

#[test]
fn add_server_puid_listing_order_slot_reuse_and_bounded_churn() {
    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let (o1, _) = count_origin("O1\n");
    let (o2, _) = count_origin("O2\n");
    let (o3, _) = count_origin("O3\n");
    let (_p, sock) = start(
        "p1",
        &[
            ("fe", &fe.to_string()),
            ("li", &li.to_string()),
            ("o1", &o1.to_string()),
            ("o2", &o2.to_string()),
            ("o3", &o3.to_string()),
        ],
    );

    // Delete s1 (puid 1) and re-add it -> lowest free puid 1, listed LAST (after s2 and s3), starts in maint (op 0 admin 1).
    assert_eq!(cli(&sock, "disable server be/s1"), "\n");
    assert_eq!(cli(&sock, "del server be/s1"), "Server deleted.\n\n");
    assert_eq!(cli(&sock, &format!("add server be/s1 127.0.0.1:{o1}")), "New server registered.\n\n");
    assert_eq!(cli(&sock, &format!("add server be/n4 127.0.0.1:{o1}")), "New server registered.\n\n");

    let state = cli(&sock, "show servers state be");
    let rows: Vec<Vec<&str>> = state
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "1")
        .map(|l| l.split_whitespace().collect())
        .collect();
    // Expect order: s2 (id 2), s3 (id 7), then s1 (lowest free id 1), then n4 (lowest free id 3).
    let names: Vec<&str> = rows.iter().map(|r| r[3]).collect();
    assert_eq!(names, vec!["s2", "s3", "s1", "n4"], "show servers state order: {state}");
    let puids: Vec<&str> = rows.iter().map(|r| r[2]).collect();
    assert_eq!(puids, vec!["2", "7", "1", "3"], "puids in state: {state}");
    // s1 & n4 start in forced maintenance (srv_op_state=0, srv_admin_state=1).
    assert_eq!((rows[2][5], rows[2][6]), ("0", "1"), "s1 maint: {state}");
    assert_eq!((rows[3][5], rows[3][6]), ("0", "1"), "n4 maint: {state}");

    // `show stat` must also list s2, s3, s1, n4 in listing order!
    let stat = cli(&sock, "show stat -1 4 -1");
    let stat_names: Vec<&str> = stat
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(',').collect();
            (f.len() > 2 && f[0] == "be").then(|| f[1])
        })
        .collect();
    assert_eq!(stat_names, vec!["s2", "s3", "s1", "n4"], "show stat order: {stat}");

    // Delete & re-add 1,100 times on Alcyon to verify P1 slot reuse stays bounded without leaking slots or memory.
    if !is_oracle() {
        for i in 0..1_100 {
            let name = format!("cyc_{}", i % 3);
            assert_eq!(cli(&sock, &format!("add server be/{name} 127.0.0.1:{o1}")), "New server registered.\n\n");
            assert_eq!(cli(&sock, &format!("del server be/{name}")), "Server deleted.\n\n");
        }
        let after = cli(&sock, "show servers state be");
        let after_names: Vec<&str> = after
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "1")
            .filter_map(|l| l.split_whitespace().nth(3))
            .collect();
        assert_eq!(after_names, vec!["s2", "s3", "s1", "n4"], "clean after 1100 cycles: {after}");
    }
}

#[test]
fn add_server_roundrobin_traffic_enable_disable_weight_and_delete() {
    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let (o1, c1) = count_origin("O1\n");
    let (o2, c2) = count_origin("O2\n");
    let (o3, c3) = count_origin("O3\n");
    let (o4, c4) = count_origin("O4\n");
    let (_p, sock) = start(
        "rr",
        &[
            ("fe", &fe.to_string()),
            ("li", &li.to_string()),
            ("o1", &o1.to_string()),
            ("o2", &o2.to_string()),
            ("o3", &o3.to_string()),
            ("o4", &o4.to_string()),
        ],
    );

    // Disable s2 and s3 so only s1 is active, then add s4.
    assert_eq!(cli(&sock, "disable server be/s2"), "\n");
    assert_eq!(cli(&sock, "disable server be/s3"), "\n");
    assert_eq!(cli(&sock, &format!("add server be/s4 127.0.0.1:{o4} weight 2")), "New server registered.\n\n");

    // While s4 is in maintenance, traffic only goes to s1.
    for _ in 0..4 {
        let r = get(fe, "/");
        assert!(r.ends_with("O1\n"), "before enable: {r:?}");
    }
    assert_eq!(c4.load(Ordering::Relaxed), 0);

    // Enable s4 -> receives traffic (weight 2 vs s1's weight 1).
    assert_eq!(cli(&sock, "enable server be/s4"), "\n");
    c1.store(0, Ordering::Relaxed);
    c4.store(0, Ordering::Relaxed);
    for _ in 0..9 {
        let r = get(fe, "/");
        assert!(r.contains("200 OK"), "resp: {r:?}");
    }
    assert_eq!((c1.load(Ordering::Relaxed), c4.load(Ordering::Relaxed)), (3, 6), "weight 1 vs 2 roundrobin");

    // `set server be/s4 weight 0` -> stops balanced traffic.
    assert_eq!(cli(&sock, "set server be/s4 weight 0"), "\n");
    c4.store(0, Ordering::Relaxed);
    for _ in 0..4 {
        let r = get(fe, "/");
        assert!(r.ends_with("O1\n"), "after weight 0: {r:?}");
    }
    assert_eq!(c4.load(Ordering::Relaxed), 0);

    // `set server be/s4 weight 1`, then disable, then del server -> counters reset when re-added!
    assert_eq!(cli(&sock, "set server be/s4 weight 1"), "\n");
    assert_eq!(cli(&sock, "disable server be/s4"), "\n");
    assert_eq!(cli(&sock, "del server be/s4"), "Server deleted.\n\n");
    assert_eq!(cli(&sock, &format!("add server be/s4_new 127.0.0.1:{o4}")), "New server registered.\n\n");

    // Verify P1 counter reset: `stot` of the reused slot must be 0.
    let _ = cli(&sock, "show stat -1 2 -1");
    let stat = cli(&sock, "show stat -1 4 -1");
    let stot_new = stat
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(',').collect();
            (f.len() > 7 && f[0] == "be" && f[1] == "s4_new").then(|| f[7])
        })
        .expect("s4_new row");
    assert_eq!(stot_new, "0", "reused slot must have reset stot: {stat}");

    // Also verify `li/l2` works and `c2`/`c3` stayed unused.
    assert_eq!((c2.load(Ordering::Relaxed), c3.load(Ordering::Relaxed)), (0, 0));
    assert_eq!(cli(&sock, &format!("add server li/l2 127.0.0.1:{o4}")), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server li/l2"), "\n");
    let mut saw_o1 = false;
    let mut saw_o4 = false;
    for _ in 0..6 {
        let r = get(li, "/");
        if r.ends_with("O1\n") {
            saw_o1 = true;
        } else if r.ends_with("O4\n") {
            saw_o4 = true;
        }
    }
    assert!(saw_o1 && saw_o4, "listen li balanced over l1 and dynamic l2");
}

#[test]
fn concurrent_del_server_and_add_server_both_succeed_p2() {
    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let (o1, _) = count_origin("O1\n");
    let (o2, _) = count_origin("O2\n");
    let (o3, _) = count_origin("O3\n");
    let (_p, sock) = start(
        "p2",
        &[
            ("fe", &fe.to_string()),
            ("li", &li.to_string()),
            ("o1", &o1.to_string()),
            ("o2", &o2.to_string()),
            ("o3", &o3.to_string()),
        ],
    );

    assert_eq!(cli(&sock, "disable server be/s1"), "\n");
    let s_del = sock.clone();
    let s_add = sock.clone();
    let t_del = std::thread::spawn(move || cli(&s_del, "del server be/s1"));
    let t_add = std::thread::spawn(move || cli(&s_add, &format!("add server be/s4 127.0.0.1:{o1}")));
    assert_eq!(t_del.join().unwrap(), "Server deleted.\n\n");
    assert_eq!(t_add.join().unwrap(), "New server registered.\n\n");
}

#[test]
fn add_server_tls_verify_and_custom_id_paths() {
    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let (o1, _) = count_origin("O1\n");
    let (_p, sock) = start(
        "tls",
        &[
            ("fe", &fe.to_string()),
            ("li", &li.to_string()),
            ("o1", &o1.to_string()),
            ("o2", &o1.to_string()),
            ("o3", &o1.to_string()),
        ],
    );

    // Custom id collision & explicit custom id.
    let dup = cli(&sock, &format!("add server be/s_dup 127.0.0.1:{o1} id 7"));
    assert!(dup.contains("already used") && dup.contains("'server s3'"), "got: {dup}");
    assert_eq!(cli(&sock, &format!("add server be/s_id42 127.0.0.1:{o1} id 42")), "New server registered.\n\n");

    // Default `ssl` without CA fails; explicit nonexistent `ca-file` fails TLS build.
    let no_ca = cli(&sock, &format!("add server be/s_noca 127.0.0.1:{o1} ssl"));
    assert!(no_ca.contains("no CA file specified"), "got: {no_ca}");
    let bad_ca = cli(&sock, &format!("add server be/s_badca 127.0.0.1:{o1} ssl ca-file /nonexistent/ca.pem"));
    assert!(!bad_ca.contains("New server registered."), "got: {bad_ca}");

    // With `global ssl-server-verify none`, `ssl` succeeds while `ssl verify required` without CA is refused.
    if !is_oracle() {
        let dir = std::env::temp_dir().join(format!("addsrv-vnone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock2 = dir.join("cli.sock").display().to_string();
        let cfg2 = format!(
            "global\n  stats socket {sock2} mode 600 level admin\n  ssl-server-verify none\n\
             defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
             backend be\n  balance roundrobin\n  server s1 127.0.0.1:{o1}\n"
        );
        let cfg_path = dir.join("h.cfg");
        File::create(&cfg_path).unwrap().write_all(cfg2.as_bytes()).unwrap();
        let child = Command::new(binary())
            .args(["-f", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let _p2 = Proc(child, dir);
        let start_t = Instant::now();
        while start_t.elapsed() < Duration::from_secs(5) {
            if UnixStream::connect(&sock2).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let req_err = cli(&sock2, &format!("add server be/s_req 127.0.0.1:{o1} ssl verify required"));
        assert!(req_err.contains("no CA file specified"), "got: {req_err}");
        assert_eq!(cli(&sock2, &format!("add server be/s_ssl 127.0.0.1:{o1} ssl")), "New server registered.\n\n");
    }
}
