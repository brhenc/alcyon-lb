// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl-default-bind-options` words other than versions: `strict-sni`, `no-strict-sni`,
//! `prefer-client-ciphers`, `tls-tickets` (T685).
//!
//! `HAProxy` adds the defaults to a bind at its `ssl` word: a `no-strict-sni` behind it takes
//! `strict-sni` away again, one before it does not. Several lines add up.
//!
//! `T281_ORACLE=<haproxy>` runs the same cases on the oracle.

use crate::common;

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};

struct Proxy {
    child: Child,
    addrs: Vec<SocketAddr>,
    _dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A proxy with these global lines and one bind per entry of `binds` (`{crt}` = the certificate
/// of `a.test`).
fn start(global: &[&str], binds: &[&str]) -> Proxy {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
    let crt = dir.path().join("a.pem");
    std::fs::write(&crt, format!("{}{}", key.cert.pem(), key.key_pair.serialize_pem())).unwrap();
    let addrs: Vec<SocketAddr> = binds.iter().map(|_| common::reserve_addr()).collect();
    let mut cfg = String::from("global\n");
    for line in global {
        cfg.push_str(&format!("  ssl-default-bind-options {line}\n"));
    }
    cfg.push_str("defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\nfrontend f\n");
    for (addr, bind) in addrs.iter().zip(binds) {
        cfg.push_str(&format!("  bind {addr} {}\n", bind.replace("{crt}", crt.to_str().unwrap())));
    }
    cfg.push_str("  http-request return status 200\n");
    let path = dir.path().join("h.cfg");
    std::fs::write(&path, cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-f").arg(&path).stdout(Stdio::null()).spawn().expect("spawn proxy");
    for addr in &addrs {
        assert!(common::wait_listening(*addr), "{global:?}: not listening on {addr}");
    }
    Proxy { child, addrs, _dir: dir }
}

/// The TLS 1.3 suite of a handshake for `sni`, `None` when it was refused.
fn suite(addr: SocketAddr, sni: &str) -> Option<String> {
    let out = Command::new("openssl")
        .args(["s_client", "-brief", "-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"])
        .args(["-servername", sni, "-connect", &addr.to_string()])
        .stdin(Stdio::null())
        .output()
        .expect("openssl s_client");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    text.lines().find_map(|l| l.strip_prefix("Ciphersuite: ")).map(str::to_string)
}

#[test]
fn a_default_strict_sni_is_added_at_the_ssl_word() {
    let binds = ["ssl crt {crt}", "ssl crt {crt} no-strict-sni", "no-strict-sni ssl crt {crt}", "no-strict-sni ssl no-strict-sni crt {crt}"];
    let p = start(&["strict-sni"], &binds);
    for a in &p.addrs {
        assert!(suite(*a, "a.test").is_some(), "the certificate's own name");
    }
    let served: Vec<bool> = p.addrs.iter().map(|a| suite(*a, "z.test").is_some()).collect();
    assert_eq!(served, [false, true, false, true]);
}

#[test]
fn the_last_word_counts_and_lines_add_up() {
    let bind = ["ssl crt {crt}", "ssl crt {crt} strict-sni", "strict-sni ssl crt {crt}"];
    let p = start(&["strict-sni", "no-strict-sni"], &bind);
    let served: Vec<bool> = p.addrs.iter().map(|a| suite(*a, "z.test").is_some()).collect();
    assert_eq!(served, [true, false, false]);
    // The second line leaves what the first one set.
    let p = start(&["strict-sni", "ssl-min-ver TLSv1.2 tls-tickets"], &bind[..1]);
    assert_eq!(suite(p.addrs[0], "z.test"), None);
}

#[test]
fn a_default_prefer_client_ciphers_follows_the_client() {
    let binds = ["ssl crt {crt} ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"];
    let p = start(&["no-tls-tickets"], &binds);
    assert_eq!(suite(p.addrs[0], "a.test").as_deref(), Some("TLS_AES_128_GCM_SHA256"));
    let p = start(&["prefer-client-ciphers no-tls-tickets"], &binds);
    assert_eq!(suite(p.addrs[0], "a.test").as_deref(), Some("TLS_AES_256_GCM_SHA384"));
}
