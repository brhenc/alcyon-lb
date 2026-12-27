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
  balance roundrobin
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
    std::fs::write(&path, &cfg).unwrap();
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
    // The frontends listen after it.
    assert!(common::wait_config(&cfg), "never listened:\n{cfg}");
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

    // `from` that names nothing (`cli_add_server_from.rs` has the rest).
    let from = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} from be/s1"));
    assert!(from.contains("'from'"), "from refused: {from:?}");

    // Unimplemented S5d / dynamic_ok keywords refused cleanly without silent drops.
    if !is_oracle() {
        for kw in ["healthcheck hc1", "check-reuse-pool", "check-pool-conn-name foo"] {
            let r = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} {kw}"));
            let k = kw.split_whitespace().next().unwrap();
            assert!(r.contains(&format!("'{k}'")), "must refuse {kw}: {r:?}");
        }
        // Other refused HAProxy dynamic_ok keywords not implemented or not silently dropped.
        for kw in ["guid g1", "idle-ping 1s", "minconn 2", "shard 1", "slowstart 1s", "strict-maxconn", "ciphers AES:DES-CBC3-SHA"] {
            let r = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} {kw}"));
            let k = kw.split_whitespace().next().unwrap();
            assert!(r.contains(&format!("'{k}'")), "must refuse {kw}: {r:?}");
        }
        // A list with nothing Alcyon has.
        for (kw, list) in [("ciphers foo", "foo"), ("curves P-521", "P-521")] {
            let r = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} {kw}"));
            assert!(r.contains("unable to set SSL") && r.contains(&format!("'{list}'")), "must refuse {kw}: {r:?}");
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

fn get_with_headers(addr: SocketAddr, path: &str, hdrs: &[(&str, &str)]) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    for (k, v) in hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn start_cfg(tag: &str, cfg: String) -> (Proc, String) {
    let dir = std::env::temp_dir().join(format!("addsrv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let cfg = cfg.replace("{sock}", &sock);
    let path = dir.join("c.cfg");
    std::fs::write(&path, &cfg).unwrap();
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
    // The frontends listen after it.
    assert!(common::wait_config(&cfg), "never listened:\n{cfg}");
    (Proc(child, dir), sock)
}

#[test]
fn add_server_dynamic_lb_algorithms_and_be_srch() {
    let fe = common::reserve_addr();
    let (o1, c1) = count_origin("O1\n");
    let (o2, c2) = count_origin("O2\n");
    let (o3, c3) = count_origin("O3\n");
    let cfg = format!(
        "global\n  stats socket {{sock}} mode 600 level admin\n  nbthread 2\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
         frontend fe\n  bind {fe}\n  use_backend %[req.hdr(x-be)] if {{ req.hdr(x-be) -m found }}\n  default_backend be_rr\n\
         backend be_rr\n  balance roundrobin\n  server s1 127.0.0.1:{o1}\n\
         backend be_lc\n  balance leastconn\n  server s1 127.0.0.1:{o1}\n\
         backend be_first\n  balance first\n  server s1 127.0.0.1:{o1}\n\
         backend be_rnd\n  balance random\n  server s1 127.0.0.1:{o1}\n\
         backend be_uri_c\n  balance uri\n  hash-type consistent\n  server s1 127.0.0.1:{o1}\n\
         backend be_srch\n  balance source\n  hash-type consistent\n  server c1 127.0.0.1:{o1}\n"
    );
    let (_p, sock) = start_cfg("lbs", cfg);

    // 1. roundrobin, leastconn, random: add + enable -> receives traffic; disable -> stops.
    for be in ["be_rr", "be_lc", "be_rnd"] {
        assert_eq!(cli(&sock, &format!("add server {be}/dyn 127.0.0.1:{o2}")), "New server registered.\n\n");
        c2.store(0, Ordering::Relaxed);
        for _ in 0..4 {
            let r = get_with_headers(fe, "/", &[("x-be", be)]);
            assert!(r.ends_with("O1\n"), "{be} before enable: {r:?}");
        }
        assert_eq!(c2.load(Ordering::Relaxed), 0, "{be} dyn in maint");

        assert_eq!(cli(&sock, &format!("enable server {be}/dyn")), "\n");
        c1.store(0, Ordering::Relaxed);
        c2.store(0, Ordering::Relaxed);
        for _ in 0..16 {
            let r = get_with_headers(fe, "/", &[("x-be", be)]);
            assert!(r.contains("200 OK"), "{be} after enable: {r:?}");
        }
        assert!(c2.load(Ordering::Relaxed) > 0, "{be} added server must receive traffic");

        assert_eq!(cli(&sock, &format!("disable server {be}/dyn")), "\n");
        c2.store(0, Ordering::Relaxed);
        for _ in 0..8 {
            let r = get_with_headers(fe, "/", &[("x-be", be)]);
            assert!(r.ends_with("O1\n"), "{be} after disable: {r:?}");
        }
        assert_eq!(c2.load(Ordering::Relaxed), 0, "{be} disabled server must stop receiving traffic");
    }

    // 2. first: while s1 is UP, dyn is untouched; disable s1 -> dyn takes 100%; disable dyn -> 503.
    assert_eq!(cli(&sock, &format!("add server be_first/dyn 127.0.0.1:{o2}")), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server be_first/dyn"), "\n");
    c2.store(0, Ordering::Relaxed);
    for _ in 0..4 {
        let r = get_with_headers(fe, "/", &[("x-be", "be_first")]);
        assert!(r.ends_with("O1\n"), "be_first with s1 up: {r:?}");
    }
    assert_eq!(c2.load(Ordering::Relaxed), 0);
    assert_eq!(cli(&sock, "disable server be_first/s1"), "\n");
    for _ in 0..4 {
        let r = get_with_headers(fe, "/", &[("x-be", "be_first")]);
        assert!(r.ends_with("O2\n"), "be_first after disable s1: {r:?}");
    }
    assert_eq!(cli(&sock, "disable server be_first/dyn"), "\n");
    let r = get_with_headers(fe, "/", &[("x-be", "be_first")]);
    assert!(r.contains("503 "), "be_first all disabled: {r:?}");

    // 3. balance uri + hash-type consistent: add + enable -> some URIs hit dyn; disable -> stops.
    assert_eq!(cli(&sock, &format!("add server be_uri_c/dyn 127.0.0.1:{o2}")), "New server registered.\n\n");
    c2.store(0, Ordering::Relaxed);
    for i in 0..12 {
        let r = get_with_headers(fe, &format!("/p{i}"), &[("x-be", "be_uri_c")]);
        assert!(r.ends_with("O1\n"), "be_uri_c before enable: {r:?}");
    }
    assert_eq!(c2.load(Ordering::Relaxed), 0);
    assert_eq!(cli(&sock, "enable server be_uri_c/dyn"), "\n");
    c1.store(0, Ordering::Relaxed);
    c2.store(0, Ordering::Relaxed);
    for i in 0..24 {
        let r = get_with_headers(fe, &format!("/key_{i}"), &[("x-be", "be_uri_c")]);
        assert!(r.contains("200 OK"), "be_uri_c after enable: {r:?}");
    }
    assert!(c1.load(Ordering::Relaxed) > 0 && c2.load(Ordering::Relaxed) > 0, "be_uri_c splits keys across s1 and dyn");
    assert_eq!(cli(&sock, "disable server be_uri_c/dyn"), "\n");
    c2.store(0, Ordering::Relaxed);
    for i in 0..24 {
        let r = get_with_headers(fe, &format!("/key_{i}"), &[("x-be", "be_uri_c")]);
        assert!(r.ends_with("O1\n"), "be_uri_c after disable: {r:?}");
    }
    assert_eq!(c2.load(Ordering::Relaxed), 0);

    // 4. be_srch (balance source + hash-type consistent, §6.2): matches oracle exactly.
    assert_eq!(cli(&sock, &format!("add server be_srch/n 127.0.0.1:{o2}")), "New server registered.\n\n");
    assert_eq!(cli(&sock, &format!("add server be_srch/n3 127.0.0.1:{o3}")), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server be_srch/n"), "\n");
    assert_eq!(cli(&sock, "enable server be_srch/n3"), "\n");
    // Consistent hash from 127.0.0.1 with puids 1 (c1), 2 (n), 3 (n3): deterministic & matches oracle.
    let mut picked = std::collections::HashSet::new();
    for _ in 0..6 {
        let r = get_with_headers(fe, "/", &[("x-be", "be_srch")]);
        let body = r.split("\r\n\r\n").nth(1).unwrap_or("").trim().to_string();
        picked.insert(body);
    }
    assert_eq!(picked.len(), 1, "consistent source hash must pick one server: {picked:?}");
    // Specifically verify with id 1 (c1) disabled: traffic reaches n / n3, and disabling them stops it.
    assert_eq!(cli(&sock, "disable server be_srch/c1"), "\n");
    c1.store(0, Ordering::Relaxed);
    c2.store(0, Ordering::Relaxed);
    c3.store(0, Ordering::Relaxed);
    for _ in 0..4 {
        let r = get_with_headers(fe, "/", &[("x-be", "be_srch")]);
        assert!(r.contains("200 OK"), "be_srch with c1 disabled: {r:?}");
    }
    assert_eq!(c1.load(Ordering::Relaxed), 0);
    assert!(c2.load(Ordering::Relaxed) + c3.load(Ordering::Relaxed) == 4);
    assert_eq!(cli(&sock, "disable server be_srch/n"), "\n");
    for _ in 0..4 {
        let r = get_with_headers(fe, "/", &[("x-be", "be_srch")]);
        assert!(r.ends_with("O3\n"), "be_srch with only n3 up: {r:?}");
    }
    assert_eq!(cli(&sock, "disable server be_srch/n3"), "\n");
    let r = get_with_headers(fe, "/", &[("x-be", "be_srch")]);
    assert!(r.contains("503 "), "be_srch all disabled: {r:?}");
}

#[test]
fn add_server_counters_in_both_modes() {
    let modes: &[(&str, &str)] = if is_oracle() {
        &[("shared", "")]
    } else {
        &[
            ("shared", "  tune.alcyon.counters shared\n"),
            ("per_thread", "  tune.alcyon.counters per-thread\n"),
        ]
    };
    for (tag, counter_line) in modes {
        let fe = common::reserve_addr();
        let (o1, _) = count_origin("O1\n");
        let (o2, _) = count_origin("O2\n");
        let cfg = format!(
            "global\n  stats socket {{sock}} mode 600 level admin\n  nbthread 2\n{counter_line}\
             defaults\n  mode http\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
             frontend fe\n  bind {fe}\n  default_backend be\n\
             backend be\n  balance roundrobin\n  server s1 127.0.0.1:{o1} disabled\n"
        );
        let (_p, sock) = start_cfg(&format!("cnt-{tag}"), cfg);

        assert_eq!(cli(&sock, &format!("add server be/dyn 127.0.0.1:{o2}")), "New server registered.\n\n");
        assert_eq!(cli(&sock, "enable server be/dyn"), "\n");
        for _ in 0..5 {
            let r = get(fe, "/");
            assert!(r.ends_with("O2\n"), "{tag} resp: {r:?}");
        }
        let stat = cli(&sock, "show stat -1 4 -1");
        let row: Vec<&str> = stat
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split(',').collect();
                (f.len() > 9 && f[0] == "be" && f[1] == "dyn").then_some(f)
            })
            .expect("dyn row in show stat");
        let stot: u64 = row[7].parse().expect("stot");
        let bin: u64 = row[8].parse().expect("bin");
        assert_eq!(stot, 5, "{tag}: stot should be 5 in {stat}");
        assert!(bin > 0, "{tag}: bin should be > 0 in {stat}");

        // Delete & reuse slot under per-thread/shared -> counters reset to 0 then increment again.
        assert_eq!(cli(&sock, "disable server be/dyn"), "\n");
        assert_eq!(cli(&sock, "del server be/dyn"), "Server deleted.\n\n");
        assert_eq!(cli(&sock, &format!("add server be/dyn2 127.0.0.1:{o2}")), "New server registered.\n\n");
        let stat0 = cli(&sock, "show stat -1 4 -1");
        let stot0: u64 = stat0
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split(',').collect();
                (f.len() > 9 && f[0] == "be" && f[1] == "dyn2").then(|| f[7].parse().unwrap())
            })
            .expect("dyn2 row");
        assert_eq!(stot0, 0, "{tag}: reused slot must start at stot 0");
        assert_eq!(cli(&sock, "enable server be/dyn2"), "\n");
        for _ in 0..3 {
            let r = get(fe, "/");
            assert!(r.ends_with("O2\n"));
        }
        let stat1 = cli(&sock, "show stat -1 4 -1");
        let stot1: u64 = stat1
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split(',').collect();
                (f.len() > 9 && f[0] == "be" && f[1] == "dyn2").then(|| f[7].parse().unwrap())
            })
            .expect("dyn2 row after traffic");
        assert_eq!(stot1, 3, "{tag}: reused slot stot should be 3 in {stat1}");
    }
}

#[test]
fn add_server_stick_table_reused_id_and_cookie_persistence() {
    let fe = common::reserve_addr();
    let (o1, _) = count_origin("O1\n");
    let (o2, _) = count_origin("O2\n");
    let (o3, _) = count_origin("O3\n");
    let cfg = format!(
        "global\n  stats socket {{sock}} mode 600 level admin\n  nbthread 2\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
         frontend fe\n  bind {fe}\n  use_backend %[req.hdr(x-be)] if {{ req.hdr(x-be) -m found }}\n  default_backend be_stick\n\
         backend be_stick\n  balance roundrobin\n  stick-table type string len 16 size 10\n\
           stick match req.hdr(x-k)\n  stick store-request req.hdr(x-k) if {{ req.hdr(x-store) 1 }}\n\
           server s1 127.0.0.1:{o1}\n  server s2 127.0.0.1:{o2} disabled\n\
         backend be_ck\n  balance roundrobin\n  cookie SRV insert indirect nocache\n\
           server s1 127.0.0.1:{o1} cookie ck1\n  server s2 127.0.0.1:{o2} cookie ck2\n"
    );
    let (_p, sock) = start_cfg("persist", cfg);

    // Stick-table: store key k1 pointing to s1 (puid 1), enable s2, delete s1, re-add new server (gets puid 1).
    let r = get_with_headers(fe, "/", &[("x-be", "be_stick"), ("x-k", "k1"), ("x-store", "1")]);
    assert!(r.ends_with("O1\n"), "initial stick store: {r:?}");
    assert_eq!(cli(&sock, "enable server be_stick/s2"), "\n");
    assert_eq!(cli(&sock, "disable server be_stick/s1"), "\n");
    assert_eq!(cli(&sock, "del server be_stick/s1"), "Server deleted.\n\n");

    // While puid 1 is absent, k1 falls back to s2 (O2).
    let r_miss = get_with_headers(fe, "/", &[("x-be", "be_stick"), ("x-k", "k1")]);
    assert!(r_miss.ends_with("O2\n"), "deleted server id must not route: {r_miss:?}");

    // Add s1_new -> gets lowest free puid 1, starts in Maint (still O2 until enabled).
    assert_eq!(cli(&sock, &format!("add server be_stick/s1_new 127.0.0.1:{o3}")), "New server registered.\n\n");
    let r_maint = get_with_headers(fe, "/", &[("x-be", "be_stick"), ("x-k", "k1")]);
    assert!(r_maint.ends_with("O2\n"), "reused puid in maint must not route: {r_maint:?}");

    // Enable s1_new -> stick-table server_id=1 resolves to s1_new (O3) via by_puid!
    assert_eq!(cli(&sock, "enable server be_stick/s1_new"), "\n");
    for _ in 0..4 {
        let r_hit = get_with_headers(fe, "/", &[("x-be", "be_stick"), ("x-k", "k1")]);
        assert!(r_hit.ends_with("O3\n"), "reused puid must route to s1_new: {r_hit:?}");
    }

    // Cookie persistence: delete s1, verify ck1 falls back to s2; add s3 with cookie ck3 & enable -> routes to O3;
    // also add s1_re reusing deleted slot with cookie ck1 -> routes to O3.
    assert_eq!(cli(&sock, "disable server be_ck/s1"), "\n");
    assert_eq!(cli(&sock, "del server be_ck/s1"), "Server deleted.\n\n");
    let r_ck_gone = get_with_headers(fe, "/", &[("x-be", "be_ck"), ("Cookie", "SRV=ck1")]);
    assert!(r_ck_gone.ends_with("O2\n"), "deleted cookie routes to s2: {r_ck_gone:?}");

    assert_eq!(cli(&sock, &format!("add server be_ck/s3 127.0.0.1:{o3} cookie ck3")), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server be_ck/s3"), "\n");
    for _ in 0..4 {
        let r_ck3 = get_with_headers(fe, "/", &[("x-be", "be_ck"), ("Cookie", "SRV=ck3")]);
        assert!(r_ck3.ends_with("O3\n"), "added server cookie ck3: {r_ck3:?}");
    }
    assert_eq!(cli(&sock, "disable server be_ck/s3"), "\n");
    assert_eq!(cli(&sock, &format!("add server be_ck/s1_re 127.0.0.1:{o3} cookie ck1")), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server be_ck/s1_re"), "\n");
    for _ in 0..4 {
        let r_ck1 = get_with_headers(fe, "/", &[("x-be", "be_ck"), ("Cookie", "SRV=ck1")]);
        assert!(r_ck1.ends_with("O3\n"), "reused slot cookie ck1: {r_ck1:?}");
    }
}

fn srv_state_row(sock: &str, be: &str, srv: &str) -> Vec<String> {
    let state = cli(sock, &format!("show servers state {be}"));
    for line in state.lines() {
        if line.is_empty() || line.starts_with('#') || line == "1" {
            continue;
        }
        let cols: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        if cols.get(3).map(String::as_str) == Some(srv) {
            return cols;
        }
    }
    panic!("server {be}/{srv} missing in show servers state:\n{state}");
}

fn wait_srv_state(sock: &str, be: &str, srv: &str, op: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let row = srv_state_row(sock, be, srv);
        if row.get(5).map(String::as_str) == Some(op) {
            return;
        }
        assert!(Instant::now() < deadline, "timeout waiting {be}/{srv} op={op}, got {row:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn drain_udp(sink: &std::net::UdpSocket, wait: Duration) -> Vec<String> {
    let mut lines = Vec::new();
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        if let Ok(n) = sink.recv(&mut buf) {
            for line in String::from_utf8_lossy(&buf[..n]).lines() {
                if !line.is_empty() {
                    lines.push(line.to_string());
                }
            }
        }
    }
    lines
}

/// What arrives until `want` lines contain `what`, and in the 250 ms after them (a line too
/// many shows up there).
fn drain_udp_until(sink: &std::net::UdpSocket, what: &str, want: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut lines = Vec::new();
    while lines.iter().filter(|l: &&String| l.contains(what)).count() < want && Instant::now() < deadline {
        lines.extend(drain_udp(sink, Duration::from_millis(20)));
    }
    lines.extend(drain_udp(sink, Duration::from_millis(250)));
    lines
}

fn info_tasks(sock: &str) -> i64 {
    let out = cli(sock, "show info");
    out.lines()
        .find_map(|l| l.strip_prefix("Tasks:"))
        .expect("Tasks line in show info")
        .trim()
        .parse()
        .expect("Tasks integer")
}

#[test]
fn add_server_s5d_check_disabled_until_enable_health_and_del_purges() {
    let (o1, c1) = count_origin("O1\n");
    let (o2, c2) = count_origin("O2\n");
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
    sink.set_read_timeout(Some(Duration::from_millis(25))).unwrap();
    let sink_port = sink.local_addr().unwrap().port();
    let cfg = format!(
        "global\n  stats socket {{sock}} mode 600 level admin\n  nbthread 2\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
         backend be\n  option log-health-checks\n  option httpchk GET /\n  log 127.0.0.1:{sink_port} daemon\n  \
         server s1 127.0.0.1:{o1}\n"
    );
    let (_p, sock) = start_cfg("s5d-chk", cfg);

    // 1. Added server with `check` starts disabled (`srv_check_state == 2`), no check connections hit origin.
    assert_eq!(
        cli(&sock, &format!("add server be/ck 127.0.0.1:{o2} check inter 50ms rise 1 fall 1")),
        "New server registered.\n\n"
    );
    let row0 = srv_state_row(&sock, "be", "ck");
    assert_eq!(row0[5], "0", "ck op_state starts stopped: {row0:?}");
    assert_eq!(row0[6], "1", "ck admin_state starts maint: {row0:?}");
    assert_eq!(row0[13], "2", "ck srv_check_state starts configured+disabled (2): {row0:?}");

    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(c2.load(Ordering::Relaxed), 0, "no check connections may reach origin before enable health");

    // 2. Enable server + enable health -> checks start running and mark server UP.
    assert_eq!(cli(&sock, "enable server be/ck"), "\n");
    assert_eq!(cli(&sock, "enable health be/ck"), "\n");
    let deadline = Instant::now() + Duration::from_secs(3);
    while c2.load(Ordering::Relaxed) < 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    wait_srv_state(&sock, "be", "ck", "2");
    assert!(c2.load(Ordering::Relaxed) >= 1, "origin should receive check connections after enable health");
    let row_up = srv_state_row(&sock, "be", "ck");
    let chk_state: u32 = row_up[13].parse().unwrap();
    assert_eq!(chk_state & 6, 6, "ck srv_check_state must have configured+enabled (6): {row_up:?}");

    let logs_up = drain_udp(&sink, Duration::from_millis(200));
    assert!(
        logs_up.iter().any(|l| l.contains("Health check for server be/ck succeeded")),
        "expected health-check success syslog for be/ck: {logs_up:?}"
    );

    // 3. `del server` purges the check task cleanly: no further connections or log lines.
    assert_eq!(cli(&sock, "disable server be/ck"), "\n");
    assert_eq!(cli(&sock, "del server be/ck"), "Server deleted.\n\n");
    let _ = drain_udp(&sink, Duration::from_millis(100));
    let count_at_del = c2.load(Ordering::Relaxed);
    let logs_after = drain_udp(&sink, Duration::from_millis(250));
    assert_eq!(c2.load(Ordering::Relaxed), count_at_del, "deleted server check must not connect to origin");
    assert!(
        !logs_after.iter().any(|l| l.contains("be/ck") || l.contains("be/ ") || l.contains("be/,")),
        "deleted server check logged after del server: {logs_after:?}"
    );

    // 4. Re-adding under the same name gets a fresh disabled check that activates cleanly on enable health.
    let c2_before_readd = c2.load(Ordering::Relaxed);
    assert_eq!(
        cli(&sock, &format!("add server be/ck 127.0.0.1:{o2} check inter 50ms rise 1 fall 1")),
        "New server registered.\n\n"
    );
    assert_eq!(srv_state_row(&sock, "be", "ck")[13], "2", "re-added check starts disabled (2)");
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(c2.load(Ordering::Relaxed), c2_before_readd, "re-added check must stay quiet before enable health");
    assert_eq!(cli(&sock, "enable server be/ck"), "\n");
    assert_eq!(cli(&sock, "enable health be/ck"), "\n");
    let deadline = Instant::now() + Duration::from_secs(3);
    while c2.load(Ordering::Relaxed) <= c2_before_readd && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    wait_srv_state(&sock, "be", "ck", "2");
    assert!(c2.load(Ordering::Relaxed) > c2_before_readd, "re-added check must run after enable health");
    assert_eq!(cli(&sock, "disable server be/ck"), "\n");
    assert_eq!(cli(&sock, "del server be/ck"), "Server deleted.\n\n");

    // 5. 1,100 add/check/del cycles on Alcyon stay bounded in tasks & slots.
    if !is_oracle() {
        std::thread::sleep(Duration::from_millis(100));
        let tasks_before = info_tasks(&sock);
        for i in 0..1_100 {
            let name = format!("chk_{}", i % 3);
            assert_eq!(
                cli(&sock, &format!("add server be/{name} 127.0.0.1:{o2} check inter 200ms")),
                "New server registered.\n\n"
            );
            assert_eq!(cli(&sock, &format!("del server be/{name}")), "Server deleted.\n\n");
        }
        std::thread::sleep(Duration::from_millis(100));
        let tasks_after = info_tasks(&sock);
        assert_eq!(
            tasks_after, tasks_before,
            "1100 add/check/del cycles must not leak tasks ({tasks_before} -> {tasks_after})"
        );
    }
    let _ = c1;
}

#[test]
fn add_server_s5d_agent_check_disabled_until_enable_agent_and_del_purges() {
    let (o1, _) = count_origin("O1\n");
    let agent_l = TcpListener::bind("127.0.0.1:0").expect("agent");
    let agent_port = agent_l.local_addr().unwrap().port();
    let agent_hits = Arc::new(AtomicUsize::new(0));
    let seen_send = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let hits_bg = Arc::clone(&agent_hits);
    let send_bg = Arc::clone(&seen_send);
    std::thread::spawn(move || {
        for conn in agent_l.incoming() {
            let Ok(mut conn) = conn else { continue };
            hits_bg.fetch_add(1, Ordering::Relaxed);
            let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).unwrap_or(0);
            if n > 0 && send_bg.lock().unwrap().is_empty() {
                *send_bg.lock().unwrap() = buf[..n].to_vec();
            }
            let _ = conn.write_all(b"ready up\n");
            let _ = conn.flush();
        }
    });

    let cfg = format!(
        "global\n  stats socket {{sock}} mode 600 level admin\n  nbthread 2\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
         backend be\n  server s1 127.0.0.1:{o1}\n"
    );
    let (_p, sock) = start_cfg("s5d-agent", cfg);

    // Error paths for enable agent and missing agent-port.
    assert_eq!(cli(&sock, "enable agent"), "Require 'backend/server'.\n\n");
    assert_eq!(cli(&sock, "enable agent badtarget"), "Require 'backend/server'.\n\n");
    assert_eq!(cli(&sock, "enable agent nope/s1"), "No such backend.\n\n");
    assert_eq!(cli(&sock, "enable agent be/nope"), "No such server.\n\n");
    assert_eq!(
        cli(&sock, "enable agent be/s1"),
        "Agent was not configured on this server, cannot enable.\n\n"
    );
    assert_eq!(cli(&sock, "disable agent be/s1"), "\n");
    let no_port = cli(&sock, &format!("add server be/bad 127.0.0.1:{o1} agent-check agent-inter 100ms"));
    assert!(no_port.contains("does not have agent port"), "missing agent-port: {no_port:?}");
    assert_eq!(cli(&sock, "disable agent"), "Require 'backend/server'.\n\n");
    assert_eq!(
        cli(&sock, &format!("add server be/ag_p 127.0.0.1 agent-check port {agent_port} agent-inter 100ms")),
        "New server registered.\n\n"
    );
    let ag_p_row = srv_state_row(&sock, "be", "ag_p");
    assert_eq!(ag_p_row[14], "18", "agent-check using `port` fallback starts configured+disabled: {ag_p_row:?}");
    assert_eq!(cli(&sock, "del server be/ag_p"), "Server deleted.\n\n");

    // Add server with agent-check -> starts disabled (`srv_agent_state == 18`), 0 connections until enable agent.
    assert_eq!(
        cli(
            &sock,
            &format!(
                "add server be/ag 127.0.0.1:{o1} agent-check agent-addr 127.0.0.1 agent-port {agent_port} agent-send hello agent-inter 50ms rise 1 fall 1"
            )
        ),
        "New server registered.\n\n"
    );
    let row0 = srv_state_row(&sock, "be", "ag");
    assert_eq!(row0[14], "18", "srv_agent_state starts configured+agent+disabled (18): {row0:?}");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(agent_hits.load(Ordering::Relaxed), 0, "agent-check must not connect before enable agent");

    // Enable agent -> connects, sends "hello", applies "ready up" -> server becomes UP!
    assert_eq!(cli(&sock, "enable agent be/ag"), "\n");
    wait_srv_state(&sock, "be", "ag", "2");
    assert_eq!(seen_send.lock().unwrap().as_slice(), b"hello");
    let row_up = srv_state_row(&sock, "be", "ag");
    let ag_state: u32 = row_up[14].parse().unwrap();
    assert_eq!(ag_state & 22, 22, "srv_agent_state must have configured+enabled+agent (22): {row_up:?}");

    // Disable agent -> stops connections without deleting; then disable server + del server -> purges task.
    assert_eq!(cli(&sock, "disable agent be/ag"), "\n");
    let paused_row = srv_state_row(&sock, "be", "ag");
    assert_eq!(paused_row[14], "18", "srv_agent_state after disable agent: {paused_row:?}");
    std::thread::sleep(Duration::from_millis(80));
    let hits_while_disabled = agent_hits.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(160));
    assert_eq!(agent_hits.load(Ordering::Relaxed), hits_while_disabled, "disabled agent must stay idle");
    assert_eq!(cli(&sock, "disable server be/ag"), "\n");
    assert_eq!(cli(&sock, "del server be/ag"), "Server deleted.\n\n");
    std::thread::sleep(Duration::from_millis(100));
    let hits_at_del = agent_hits.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        agent_hits.load(Ordering::Relaxed),
        hits_at_del,
        "deleted server agent-check must not connect to agent origin"
    );
}

#[test]
fn add_server_s5d_track_validation_and_newest_first_order() {
    let (o1, _) = count_origin("O1\n");
    let s1 = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp1");
    let s2 = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp2");
    let s3 = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp3");
    for s in [&s1, &s2, &s3] {
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    }
    let cfg = format!(
        "global\n  stats socket {{sock}} mode 600 level admin\n\
         defaults\n  mode http\n  timeout connect 10s\n  timeout client 30s\n  timeout server 30s\n\
         backend be_check\n  server srv_check 127.0.0.1:{o1} check\n  server srv_no_check 127.0.0.1:{o1}\n  \
         server srv_agent 127.0.0.1:{o1} agent-check agent-port {o1}\n\
         backend be1\n  log 127.0.0.1:{} daemon\n  server srv 127.0.0.1:{o1} check\n\
         backend be2\n  log 127.0.0.1:{} daemon\n  server srv 127.0.0.1:{o1} check\n\
         backend be3\n  log 127.0.0.1:{} daemon\n  server srv 127.0.0.1:{o1} check\n",
        s1.local_addr().unwrap().port(),
        s2.local_addr().unwrap().port(),
        s3.local_addr().unwrap().port(),
    );
    let (_p, sock) = start_cfg("s5d-trk", cfg);

    // Track refusals matching oracle (§6.2 + cli_add_track_server.vtc).
    assert_eq!(
        cli(&sock, &format!("add server be_check/s1 127.0.0.1:{o1} track be_check/srv_no_check")),
        "unable to use be_check/srv_no_check for tracking as it does not have any check nor agent enabled.\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be_check/s1 127.0.0.1:{o1} track nope/x")),
        "unable to find required proxy 'nope' for tracking.\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be_check/s1 127.0.0.1:{o1} track be_check/nope")),
        "unable to find required server 'nope' for tracking.\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be_check/s1 127.0.0.1:{o1} check track be_check/srv_check")),
        "unable to enable checks and tracking at the same time!\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be_check/s1 127.0.0.1:{o1} track be_check/srv_check")),
        "New server registered.\n\n"
    );
    assert_eq!(
        cli(&sock, &format!("add server be_check/s3 127.0.0.1:{o1} track be_check/s1")),
        "unable to use be_check/s1 for tracking as it is a dynamic server.\n\n"
    );
    // Static agent-check server can be tracked, and dynamic server with agent-check + track works.
    assert_eq!(
        cli(&sock, &format!("add server be_check/s_ag 127.0.0.1:{o1} agent-check agent-port {o1} track be_check/srv_agent")),
        "New server registered.\n\n"
    );

    // Scenario 1: 3 dynamic servers, delete first (s1) -> newest-first notification order (srv, s3, s2, s1; then srv, s3, s2).
    for sv in ["s1", "s2", "s3"] {
        assert_eq!(cli(&sock, &format!("add server be1/{sv} 127.0.0.1:{o1} track be1/srv")), "New server registered.\n\n");
        assert_eq!(cli(&sock, &format!("enable server be1/{sv}")), "\n");
    }
    assert_eq!(cli(&sock, "disable server be1/srv"), "\n");
    assert_eq!(cli(&sock, "del server be1/s1"), "Server deleted.\n\n");
    assert_eq!(cli(&sock, "enable server be1/srv"), "\n");
    let expect1 = [
        "Server be1/s1 is UP/READY (leaving forced maintenance).",
        "Server be1/s2 is UP/READY (leaving forced maintenance).",
        "Server be1/s3 is UP/READY (leaving forced maintenance).",
        "Server be1/srv is going DOWN for maintenance.",
        "Server be1/s3 is going DOWN for maintenance via be1/srv.",
        "Server be1/s2 is going DOWN for maintenance via be1/srv.",
        "Server be1/s1 is going DOWN for maintenance via be1/srv.",
        "Server be1/srv is UP/READY (leaving forced maintenance).",
        "Server be1/s3 is UP/READY (leaving maintenance).",
        "Server be1/s2 is UP/READY (leaving maintenance).",
    ];
    let l1 = drain_udp_until(&s1, "Server be1/", expect1.len());
    let filtered1: Vec<&str> = l1
        .iter()
        .filter(|l| l.contains("Server be1/"))
        .map(String::as_str)
        .collect();
    assert_eq!(filtered1.len(), expect1.len(), "be1 syslog count: {l1:?}");
    for (got, want) in filtered1.iter().zip(expect1.iter()) {
        assert!(got.contains(want), "be1 order mismatch: got {got:?}, want {want:?}\nall: {l1:?}");
    }

    // Scenario 2: 3 dynamic servers, delete middle (s2) -> newest-first (srv, s3, s1).
    for sv in ["s1", "s2", "s3"] {
        assert_eq!(cli(&sock, &format!("add server be2/{sv} 127.0.0.1:{o1} track be2/srv")), "New server registered.\n\n");
        assert_eq!(cli(&sock, &format!("enable server be2/{sv}")), "\n");
    }
    assert_eq!(cli(&sock, "disable server be2/srv"), "\n");
    assert_eq!(cli(&sock, "del server be2/s2"), "Server deleted.\n\n");
    assert_eq!(cli(&sock, "enable server be2/srv"), "\n");
    let expect2 = [
        "Server be2/s1 is UP/READY (leaving forced maintenance).",
        "Server be2/s2 is UP/READY (leaving forced maintenance).",
        "Server be2/s3 is UP/READY (leaving forced maintenance).",
        "Server be2/srv is going DOWN for maintenance.",
        "Server be2/s3 is going DOWN for maintenance via be2/srv.",
        "Server be2/s2 is going DOWN for maintenance via be2/srv.",
        "Server be2/s1 is going DOWN for maintenance via be2/srv.",
        "Server be2/srv is UP/READY (leaving forced maintenance).",
        "Server be2/s3 is UP/READY (leaving maintenance).",
        "Server be2/s1 is UP/READY (leaving maintenance).",
    ];
    let l2 = drain_udp_until(&s2, "Server be2/", expect2.len());
    let filtered2: Vec<&str> = l2
        .iter()
        .filter(|l| l.contains("Server be2/"))
        .map(String::as_str)
        .collect();
    assert_eq!(filtered2.len(), expect2.len(), "be2 syslog count: {l2:?}");
    for (got, want) in filtered2.iter().zip(expect2.iter()) {
        assert!(got.contains(want), "be2 order mismatch: got {got:?}, want {want:?}\nall: {l2:?}");
    }

    // Scenario 3: delete all 3 trackers -> disable/enable srv only logs srv.
    for sv in ["s1", "s2", "s3"] {
        assert_eq!(cli(&sock, &format!("add server be3/{sv} 127.0.0.1:{o1} track be3/srv")), "New server registered.\n\n");
        assert_eq!(cli(&sock, &format!("enable server be3/{sv}")), "\n");
    }
    assert_eq!(cli(&sock, "disable server be3/s1; del server be3/s1"), "\nServer deleted.\n\n");
    assert_eq!(cli(&sock, "disable server be3/s3; del server be3/s3"), "\nServer deleted.\n\n");
    assert_eq!(cli(&sock, "disable server be3/s2; del server be3/s2"), "\nServer deleted.\n\n");
    assert_eq!(cli(&sock, "disable server be3/srv"), "\n");
    assert_eq!(cli(&sock, "enable server be3/srv"), "\n");
    let expect3 = [
        "Server be3/s1 is UP/READY",
        "Server be3/s2 is UP/READY",
        "Server be3/s3 is UP/READY",
        "Server be3/s1 is going DOWN for maintenance.",
        "Server be3/s3 is going DOWN for maintenance.",
        "Server be3/s2 is going DOWN for maintenance.",
        "Server be3/srv is going DOWN for maintenance.",
        "Server be3/srv is UP/READY",
    ];
    let l3 = drain_udp_until(&s3, "Server be3/", expect3.len());
    let filtered3: Vec<&str> = l3
        .iter()
        .filter(|l| l.contains("Server be3/"))
        .map(String::as_str)
        .collect();
    assert_eq!(filtered3.len(), expect3.len(), "be3 syslog count: {l3:?}");
    for (got, want) in filtered3.iter().zip(expect3.iter()) {
        assert!(got.contains(want), "be3 order mismatch: got {got:?}, want {want:?}\nall: {l3:?}");
    }
}

#[test]
fn add_server_s5d_cli_add_check_server_vtc_and_keywords() {
    let (o1, _) = count_origin("OK\n");
    // Silent origin that accepts and holds connections open until closed -> Layer7 timeout.
    let silent_l = TcpListener::bind("127.0.0.1:0").expect("silent");
    let silent_port = silent_l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for conn in silent_l.incoming().flatten() {
            held.push(conn);
            if held.len() > 32 {
                held.remove(0);
            }
        }
    });
    // Agent server: reads "hello" and replies "ready up\n".
    let agent_l = TcpListener::bind("127.0.0.1:0").expect("agent");
    let agent_port = agent_l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in agent_l.incoming().flatten() {
            let mut c = conn;
            let _ = c.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buf = [0u8; 32];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"ready up\n");
            let _ = c.flush();
        }
    });
    let fe_proxy = common::reserve_addr();
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
    sink.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
    let sink_port = sink.local_addr().unwrap().port();
    let cfg = format!(
        "global\n  stats socket {{sock}} mode 600 level admin\n\
         defaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 1s\n  timeout check 150ms\n\
         backend be1\n  option log-health-checks\n  option httpchk GET /\n  log 127.0.0.1:{sink_port} daemon\n\
         frontend fe-proxy\n  mode http\n  bind {fe_proxy} accept-proxy\n  http-request return status 200\n"
    );
    let (_p, sock) = start_cfg("s5d-vtc", cfg);

    // Check `add server help` includes S5d keywords.
    let help = cli(&sock, "add server help");
    for kw in [
        "check", "inter", "fastinter", "downinter", "rise", "fall", "port", "addr",
        "on-error", "error-limit", "observe", "check-ssl", "check-sni", "no-check-sni-auto",
        "check-alpn", "check-proto", "check-send-proxy", "check-via-socks4",
        "agent-check", "agent-inter", "agent-port", "agent-addr", "agent-send", "track",
    ] {
        assert!(help.contains(&format!("{kw}\n")), "help missing {kw}: {help}");
    }

    let wait_log = |logs: &mut Vec<String>, needle: &str| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            logs.extend(drain_udp(&sink, Duration::from_millis(40)));
            if logs.iter().any(|l| l.contains(needle)) {
                return;
            }
        }
        panic!("timeout waiting for log {needle:?}; got:\n{logs:?}");
    };
    let mut logs = Vec::new();

    // 1. s1: check on functional HTTP server -> Layer7 check passed, code: 200 -> delete.
    assert_eq!(
        cli(&sock, &format!("add server be1/s1 127.0.0.1:{o1} check inter 100ms rise 1 fall 1")),
        "New server registered.\n\n"
    );
    assert_eq!(cli(&sock, "enable server be1/s1; enable health be1/s1"), "\n\n");
    wait_log(&mut logs, "Health check for server be1/s1 succeeded");
    assert_eq!(cli(&sock, "disable server be1/s1; del server be1/s1"), "\nServer deleted.\n\n");

    // 2. s2: check on silent server -> Layer7 timeout -> disable server -> delete.
    assert_eq!(
        cli(&sock, &format!("add server be1/s2 127.0.0.1:{silent_port} check inter 100ms rise 1 fall 1")),
        "New server registered.\n\n"
    );
    assert_eq!(cli(&sock, "enable server be1/s2; enable health be1/s2"), "\n\n");
    wait_log(&mut logs, "Health check for server be1/s2 failed");
    assert!(
        logs.iter().any(|l| l.contains("Health check for server be1/s2 failed") && l.contains("Layer7 timeout")),
        "expected s2 Layer7 timeout log: {logs:?}"
    );
    assert_eq!(cli(&sock, "disable server be1/s2; del server be1/s2"), "\nServer deleted.\n\n");

    // 3. s3: agent check -> enable agent -> via agent : up -> disable & delete.
    assert_eq!(
        cli(
            &sock,
            &format!(
                "add server be1/s3 127.0.0.1:{o1} agent-check agent-addr 127.0.0.1 agent-port {agent_port} agent-send hello agent-inter 100ms rise 1 fall 1"
            )
        ),
        "New server registered.\n\n"
    );
    assert_eq!(cli(&sock, "enable agent be1/s3"), "\n");
    wait_log(&mut logs, "Agent check for server be1/s3 succeeded");
    assert_eq!(cli(&sock, "disable agent be1/s3; disable server be1/s3; del server be1/s3"), "\n\nServer deleted.\n\n");

    // 4. s4: send-proxy WITHOUT check-send-proxy -> check fails against accept-proxy frontend!
    assert_eq!(
        cli(&sock, &format!("add server be1/s4 {fe_proxy} send-proxy check inter 100ms rise 1 fall 1")),
        "New server registered.\n\n"
    );
    assert_eq!(cli(&sock, "enable server be1/s4; enable health be1/s4"), "\n\n");
    wait_log(&mut logs, "Health check for server be1/s4 failed");
    assert_eq!(cli(&sock, "disable server be1/s4; del server be1/s4"), "\nServer deleted.\n\n");

    // 5. s5: send-proxy WITH check-send-proxy -> check succeeds against accept-proxy frontend!
    assert_eq!(
        cli(
            &sock,
            &format!("add server be1/s5 {fe_proxy} send-proxy check inter 100ms rise 1 fall 1 check-send-proxy")
        ),
        "New server registered.\n\n"
    );
    assert_eq!(cli(&sock, "enable server be1/s5; enable health be1/s5"), "\n\n");
    wait_log(&mut logs, "Health check for server be1/s5 succeeded");

    // 6. All remaining enabled S5d options accepted & wired.
    assert_eq!(
        cli(
            &sock,
            &format!(
                "add server be1/full 127.0.0.1:{o1} check inter 500ms fastinter 200ms downinter 300ms rise 2 fall 3 \
                 port {o1} addr 127.0.0.1 observe layer7 error-limit 5 on-error mark-down \
                 check-ssl verify none check-sni chk.example no-check-sni-auto check-alpn http/1.1 \
                 check-proto h1 check-via-socks4"
            )
        ),
        "New server registered.\n\n"
    );
    let full_row = srv_state_row(&sock, "be1", "full");
    assert_eq!(full_row[13], "2", "full check starts disabled: {full_row:?}");
    assert_eq!(full_row[21], o1.to_string(), "check port wired: {full_row:?}");
    assert_eq!(full_row[22], "127.0.0.1", "check addr wired: {full_row:?}");

    // Verify syslog expectations from s1, s2, s3, s5.
    logs.extend(drain_udp(&sink, Duration::from_millis(250)));
    assert!(logs.iter().any(|l| l.contains("Health check for server be1/s1 succeeded") && l.contains("code: 200")), "{logs:?}");
    assert!(logs.iter().any(|l| l.contains("Server be1/s2 was DOWN and now enters maintenance.")), "{logs:?}");
    assert!(logs.iter().any(|l| l.contains("Agent check for server be1/s3 succeeded") && l.contains("via agent : up")), "{logs:?}");
    assert!(logs.iter().any(|l| l.contains("Health check for server be1/s5 succeeded")), "{logs:?}");

    // 7. Extra S5d coverage: check port refusal, check-ssl error, tcp-check connect port, TCP check-send-proxy, and failed agent log.
    assert_eq!(
        cli(&sock, "add server be1/noport 127.0.0.1 check"),
        "config: backend 'be1': server 'noport' has neither service port nor check port nor tcp_check rule 'connect' with port information.\n\n"
    );
    let bad_ssl = cli(&sock, &format!("add server be1/badssl 127.0.0.1:{o1} check check-ssl verify required ca-file /nonexistent-s5d.pem"));
    assert!(bad_ssl.contains("ca-file") || bad_ssl.contains("No such file") || !bad_ssl.contains("New server registered"), "{bad_ssl:?}");

    // Failing agent reply ("down\n") emits `Agent check for server ... failed`.
    let down_agent_l = TcpListener::bind("127.0.0.1:0").expect("down agent");
    let down_agent_p = down_agent_l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in down_agent_l.incoming() {
            let Ok(mut c) = conn else { continue };
            let _ = c.write_all(b"down\n");
        }
    });
    assert_eq!(
        cli(&sock, &format!("add server be1/ag_fail 127.0.0.1:{o1} agent-check agent-port {down_agent_p} agent-inter 80ms")),
        "New server registered.\n\n"
    );
    assert_eq!(cli(&sock, "enable server be1/ag_fail; enable agent be1/ag_fail"), "\n\n");
    wait_log(&mut logs, "Agent check for server be1/ag_fail failed");
    assert_eq!(cli(&sock, "disable agent be1/ag_fail; disable server be1/ag_fail; del server be1/ag_fail"), "\n\nServer deleted.\n\n");
}

#[test]
fn add_server_s5d_tcp_connect_port_and_tcp_check_send_proxy() {
    let (o1, _) = count_origin("TCP_OK\n");
    let proxy_l = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let proxy_p = proxy_l.local_addr().unwrap().port();
    let saw_proxy = Arc::new(AtomicUsize::new(0));
    let saw_bg = Arc::clone(&saw_proxy);
    std::thread::spawn(move || {
        for conn in proxy_l.incoming() {
            let Ok(mut c) = conn else { continue };
            let _ = c.set_read_timeout(Some(Duration::from_millis(200)));
            let mut buf = [0u8; 128];
            if let Ok(n) = c.read(&mut buf) {
                if std::str::from_utf8(&buf[..n]).is_ok_and(|s| s.starts_with("PROXY TCP4 ")) {
                    saw_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    let cfg = format!(
        "global\n  stats socket {{sock}} mode 600 level admin\n\
         defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
         backend be_tcp_rule\n  option tcp-check\n  tcp-check connect port {o1}\n\
         backend be_http_rule\n  mode http\n  option httpchk\n  http-check connect port {o1}\n\
         backend be_tcp_plain\n  mode tcp\n"
    );
    let (_p, sock) = start_cfg("s5d-tcp", cfg);

    assert_eq!(cli(&sock, "add server be_tcp_rule/r1 127.0.0.1 check inter 80ms rise 1 fall 1"), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server be_tcp_rule/r1; enable health be_tcp_rule/r1"), "\n\n");
    wait_srv_state(&sock, "be_tcp_rule", "r1", "2");

    assert_eq!(cli(&sock, "add server be_http_rule/h1 127.0.0.1 check inter 80ms rise 1 fall 1"), "New server registered.\n\n");
    assert_eq!(cli(&sock, "enable server be_http_rule/h1; enable health be_http_rule/h1"), "\n\n");
    wait_srv_state(&sock, "be_http_rule", "h1", "2");

    assert_eq!(
        cli(&sock, &format!("add server be_tcp_plain/p1 127.0.0.1:{proxy_p} check check-send-proxy inter 80ms rise 1 fall 1")),
        "New server registered.\n\n"
    );
    assert_eq!(cli(&sock, "enable server be_tcp_plain/p1; enable health be_tcp_plain/p1"), "\n\n");
    wait_srv_state(&sock, "be_tcp_plain", "p1", "2");
    let deadline = Instant::now() + Duration::from_secs(2);
    while saw_proxy.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_proxy.load(Ordering::Relaxed) >= 1, "TCP check-send-proxy must send PROXY TCP4 header");
}

/// A dynamic server cannot take a UNIX socket address yet: the dynamic path does not carry
/// the path to the connect side, so `add server` refuses it instead of registering a
/// server that would connect to its placeholder address (grading fix on C0312). `HAProxy`
/// accepts it; this row is Alcyon-only until the dynamic path carries the path.
#[test]
fn add_server_unix_address_is_refused_until_the_dynamic_path_carries_it() {
    if is_oracle() {
        return;
    }
    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let (o1, _) = count_origin("O1\n");
    let (o2, _) = count_origin("O2\n");
    let (o3, _) = count_origin("O3\n");
    let (_p, sock) = start(
        "unixdyn",
        &[
            ("fe", &fe.to_string()),
            ("li", &li.to_string()),
            ("o1", &o1.to_string()),
            ("o2", &o2.to_string()),
            ("o3", &o3.to_string()),
        ],
    );
    for addr in ["unix@/tmp/alcyon-no-such.sock", "/tmp/alcyon-no-such.sock"] {
        let out = cli(&sock, &format!("add server be/u1 {addr}"));
        assert!(
            out.contains("UNIX socket address is not supported on a dynamic server"),
            "add server with {addr}: {out:?}"
        );
        assert!(!cli(&sock, "show servers state be").contains(" u1 "), "u1 must not exist after {addr}");
    }
}
