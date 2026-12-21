// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `slowstart` at run time (`server_recalc_eweight`, `srv_get_throttle`,
//! `srv_dynamic_maxconn` in HAProxy): after a server comes back from stopped
//! (`Down`/`Maint`) to running, its effective weight ramps from `ceil(weight /
//! 16)` to the full weight over the `slowstart` seconds, and `throttle` in
//! `show stat` follows. A server that never went down is not warmed up.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Proxy {
    child: common::Alcyon,
    sock: String,
    fe: SocketAddr,
}

impl Proxy {
    fn query(&self, cmd: &str) -> String {
        let mut c = UnixStream::connect(&self.sock).expect("connect cli");
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// `(weight, uweight, throttle)` of server `name` in `show stat`. `throttle` is
    /// empty outside a warm-up (`SRV_ST_STARTING` only, stats-proxy.c), so `None`.
    fn server_stats(&self, name: &str) -> (u32, u32, Option<u32>) {
        let out = self.query("show stat");
        let mut lines = out.lines();
        let header = lines.next().expect("header");
        let cols: Vec<&str> = header.trim_start_matches('#').trim().split(',').collect();
        let at = |c: &str| cols.iter().position(|x| *x == c).expect(c);
        for line in lines {
            let f: Vec<&str> = line.split(',').collect();
            if f[at("svname")] == name {
                return (
                    f[at("weight")].parse().unwrap(),
                    f[at("uweight")].parse().unwrap(),
                    (!f[at("throttle")].is_empty()).then(|| f[at("throttle")].parse().unwrap()),
                );
            }
        }
        panic!("no row for {name} in {out}");
    }

    fn get(&self) -> u16 {
        let mut s = TcpStream::connect(self.fe).expect("connect frontend");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let first = String::from_utf8_lossy(&buf);
        assert!(first.starts_with("HTTP/1.1 200"), "got {first:?}");
        200
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// A backend that counts accepts and answers `200` with an empty body.
fn counting_backend() -> (SocketAddr, Arc<Mutex<u64>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("local addr");
    let count = Arc::new(Mutex::new(0u64));
    let bg = Arc::clone(&count);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            *bg.lock().unwrap() += 1;
            let mut s = conn;
            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    (addr, count)
}

fn start(slowstart_s: u32) -> (Proxy, Arc<Mutex<u64>>, Arc<Mutex<u64>>) {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let id = format!("{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let sock = format!("/tmp/alcyon-slowstart-{id}.sock");
    let cfg = std::env::temp_dir().join(format!("alcyon-slowstart-{id}.cfg"));
    let fe = common::reserve_addr();
    let (s1, s1_count) = counting_backend();
    let (s2, s2_count) = counting_backend();
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {sock} level admin\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 3s\n  timeout server 3s\n\
             frontend f\n  bind {fe}\n  default_backend b\n\
             backend b\n  balance roundrobin\n  server s1 {s1} check inter 200ms slowstart {slowstart_s}s weight 100\n  server s2 {s2} check inter 200ms weight 100\n"
        ),
    )
    .expect("write cfg");
    let child = common::Alcyon(Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    assert!(common::wait_listening(fe), "proxy never listened on {fe}");
    let proxy = Proxy { child, sock, fe };
    // Both servers UP.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if proxy.server_stats("s1").2.is_none() && proxy.server_stats("s2").2.is_none() {
            break;
        }
        assert!(Instant::now() < deadline, "servers never settled");
        std::thread::sleep(Duration::from_millis(100));
    }
    (proxy, s1_count, s2_count)
}

#[test]
fn slowstart_ramps_weight_and_throttle_after_enable() {
    let (proxy, _, _) = start(3);
    proxy.query("disable server b/s1");
    proxy.query("enable server b/s1");
    // First second of the warm-up: w = 1, so weight = ceil(100/16) = 7 and
    // throttle = (100*100+15)/(16*100) = 6, while the user weight stays 100.
    let (weight, uweight, throttle) = proxy.server_stats("s1");
    assert_eq!((weight, uweight, throttle), (7, 100, Some(6)), "first warm-up second");
    assert_eq!(proxy.server_stats("s2"), (100, 100, None), "s2 has no slowstart");
    // The warm-up ends: full weight, and no throttle any more.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if proxy.server_stats("s1") == (100, 100, None) {
            break;
        }
        assert!(Instant::now() < deadline, "warm-up never ended: {:?}", proxy.server_stats("s1"));
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn slowstart_limits_the_share_of_a_warming_server() {
    let (proxy, s1_count, s2_count) = start(10);
    proxy.query("disable server b/s1");
    proxy.query("enable server b/s1");
    // 200 requests inside the first second of the warm-up: s1's effective
    // weight is 7 against s2's 100, so s1 takes roughly 1 in 15, not half.
    // Health checks also accept, so count only what arrives with the requests.
    let (before1, before2) = (*s1_count.lock().unwrap(), *s2_count.lock().unwrap());
    for _ in 0..200 {
        proxy.get();
    }
    let s1 = *s1_count.lock().unwrap() - before1;
    let s2 = *s2_count.lock().unwrap() - before2;
    assert!(s1 + s2 >= 200, "requests reached a backend ({s1}+{s2})");
    assert!(s1 < 40, "s1 took {s1}/200 during slowstart");
    assert!(s2 > 160, "s2 took {s2}/200 during slowstart");
}
