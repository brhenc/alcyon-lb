// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! An IPv6 address that carries an IPv4 one (`v6tov4`: `::ffff:a.b.c.d`, `::a.b.c.d`, the
//! 6to4 `2002:abcd:efgh::/48`) is that address wherever an IPv4 one is wanted: `ipmask`, an
//! ACL's network, a map's, an `ip` stick-table. And an IPv4 address is looked up among the
//! IPv6 networks of a map in its `::ffff:` form (`pat_match_ip`).
//!
//! Every value was measured on HAProxy 3.6-dev1; `T697_ORACLE=/path/to/haproxy` runs the
//! test on it.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// The `v` header of the answer to a request with `a: <addr>`.
fn ask(fe: SocketAddr, addr: &str) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(format!("GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\na: {addr}\r\n\r\n").as_bytes()).expect("send");
    let mut all = String::new();
    c.read_to_string(&mut all).expect("answer");
    all.lines().find_map(|l| l.strip_prefix("v: ")).unwrap_or("none").to_string()
}

#[test]
fn an_embedded_ipv4_address_is_that_address() {
    let mut map = NamedTempFile::new().expect("tmp");
    map.write_all(b"192.168.1.0/24 four\n::ffff:10.0.0.0/104 mapped\n2002:c0a8:200::/40 six\n2001:db8::/32 doc\n").expect("map");
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         listen l\n  bind {fe}\n\
         \x20 http-request track-sc0 req.hdr_ip(a) table t4\n\
         \x20 http-request set-var(txn.net) str(net) if {{ req.hdr_ip(a) 192.168.1.0/24 }}\n\
         \x20 http-request return status 200 hdr v \"mask=%[req.hdr_ip(a),ipmask(24)] mask6=%[req.hdr_ip(a),ipmask(24,64)] key=%[sc0_key] acl=%[var(txn.net)] map=%[req.hdr_ip(a),map_ip({})]\"\n\
         backend t4\n  stick-table type ip size 100 expire 60s store gpc0\n",
        map.path().display()
    )
    .expect("cfg");
    let bin = std::env::var("T697_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let _p = Proxy(child);
    assert!(common::wait_listening(fe), "the proxy did not start");
    let four = "mask=192.168.1.0 mask6=192.168.1.0 key=192.168.1.101 acl=net map=four";
    let want = [
        ("192.168.1.101", four),
        ("::ffff:192.168.1.101", four),
        ("::192.168.1.101", four),
        ("2002:c0a8:165::", four),
        ("2002:c0a8:165:1::7", four),
        ("10.1.2.3", "mask=10.1.2.0 mask6=10.1.2.0 key=10.1.2.3 acl= map=mapped"),
        ("::10.1.2.3", "mask=10.1.2.0 mask6=10.1.2.0 key=10.1.2.3 acl= map="),
        ("2002:c0a8:201::1", "mask=192.168.2.0 mask6=192.168.2.0 key=192.168.2.1 acl= map=six"),
        ("::1", "mask=0.0.0.0 mask6=0.0.0.0 key=0.0.0.1 acl= map="),
        ("::fffe:1.2.3.4", "mask= mask6=:: key= acl= map="),
        ("2001:db8::9", "mask= mask6=2001:db8:: key= acl= map=doc"),
    ];
    let got: Vec<_> = want.iter().map(|(a, _)| (*a, ask(fe, a))).collect();
    let want: Vec<_> = want.iter().map(|(a, v)| (*a, (*v).to_string())).collect();
    assert_eq!(got, want);
}
