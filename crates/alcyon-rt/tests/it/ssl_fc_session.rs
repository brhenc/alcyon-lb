// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_fc_session_key`, `ssl_fc_client_random`, `ssl_fc_session_id` and `ssl_fc_unique_id`
//! (C0365), and the key log format made of the first two and the fetches of C0366.
//!
//! Measured on `HAProxy` 3.6-dev1-c28e778eb on 2026-12-23, against `openssl s_client -keylogfile`:
//! all four load with or without `tune.ssl.keylog on`. On TLS 1.2 the session key is the master
//! secret of the client's key log, the same over a resumption. On TLS 1.3 it is 48 bytes that
//! are not in the key log. A plaintext connection gives no sample.
//!
//! Alcyon answers the session key and the client random under `tune.ssl.keylog on` only, and
//! refuses them at load without it: the key decrypts the connection. On TLS 1.3 its session key
//! gives no sample. The two identifiers are refused, as rustls does not give them.
//!
//! No secret is printed. Set `T281_ORACLE=/path/to/haproxy` to run against the oracle.

use crate::ssl_fc_keysched::{check, client, client_config, connect, header, read_all, start_with, Log, GET};

use std::io::Write;
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;

const ON: &str = "  tune.ssl.keylog on\n";
const HDRS: &str = " hdr x-key \"%[ssl_fc_session_key,hex]\" hdr x-random \"%[ssl_fc_client_random,hex]\"";

fn oracle() -> bool {
    std::env::var_os("T281_ORACLE").is_some()
}

fn load(global: &str, fetch: &str, rule: &str) -> (Option<i32>, String) {
    let rule = rule.replace("FETCH", fetch);
    check(&format!(
        "global\n{global}  nbthread 1\ndefaults\n  mode http\n  timeout client 1s\n  timeout connect 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:1\n  {rule}\n"
    ))
}

const RULES: [&str; 3] =
    ["http-request set-header X \"%[FETCH,hex]\"", "http-request deny if { FETCH,hex -m found }", "log-format \"%[FETCH,hex]\""];

#[test]
fn the_key_and_the_random_need_the_key_log() {
    for fetch in ["ssl_fc_session_key", "ssl_fc_client_random"] {
        for rule in RULES {
            let (rc, out) = load(ON, fetch, rule);
            assert_eq!(rc, Some(0), "{fetch}, {rule}: {out}");
            for global in ["", "  tune.ssl.keylog off\n"] {
                let (rc, out) = load(global, fetch, rule);
                if oracle() {
                    assert_eq!(rc, Some(0), "{fetch}, {rule}: {out}");
                } else {
                    assert_eq!(rc, Some(1), "{fetch}, {rule}: {out}");
                    assert!(out.contains(&format!("'{fetch}' : needs 'tune.ssl.keylog on'")), "{rule}: {out}");
                }
            }
        }
    }
}

#[test]
fn the_identifiers_rustls_does_not_give_are_refused() {
    for fetch in ["ssl_fc_session_id", "ssl_fc_unique_id"] {
        for rule in RULES {
            let (rc, out) = load(ON, fetch, rule);
            if oracle() {
                assert_eq!(rc, Some(0), "{fetch}, {rule}: {out}");
            } else {
                assert_eq!(rc, Some(1), "{fetch}, {rule}: {out}");
                assert!(out.contains(&format!("'{fetch}' : not implemented in Alcyon (rustls does not give")), "{rule}: {out}");
            }
        }
    }
}

#[track_caller]
fn same(resp: &str, name: &str, log: &Log, label: &str) {
    let (got, want) = (header(resp, name).unwrap_or_default(), log.0.lock().unwrap()[label].to_uppercase());
    assert!(got == want, "x-{name}: {} bytes, not the client's {label} ({} bytes)", got.len(), want.len());
}

#[test]
fn tls12_gives_the_master_secret_also_when_resumed() {
    let p = start_with(ON, "", HDRS);
    let cfg = client_config(&p, &rustls::version::TLS12);
    let mut seen = Vec::new();
    for kind in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
        let mut c = connect(&p, &cfg);
        let r = c.get();
        assert_eq!(c.conn.handshake_kind(), Some(kind));
        same(&r, "key", &c.log, "CLIENT_RANDOM");
        same(&r, "random", &c.log, "random");
        seen.push((header(&r, "key"), header(&r, "random")));
    }
    assert!(seen[0].0 == seen[1].0, "a resumed session has the key of the first");
    assert!(seen[0].1 != seen[1].1, "each connection has its own random");
}

#[test]
fn tls13_gives_the_random_and_plaintext_nothing() {
    let p = start_with(ON, "", HDRS);
    let mut c = client(&p, &rustls::version::TLS13);
    let r = c.get();
    same(&r, "random", &c.log, "random");
    assert_eq!(header(&r, "key").map(|k| k.len()), oracle().then_some(96));
    let mut tcp = TcpStream::connect(p.plain).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(GET).unwrap();
    let r = read_all(tcp);
    assert_eq!(header(&r, "key").map(|k| k.len()), None);
    assert_eq!(header(&r, "random"), None);
}

/// `HAPROXY_KEYLOG_FC_LOG_FMT` gives the lines a packet analyser reads: each the client has in
/// its own key log is in the log.
#[test]
fn the_key_log_format_has_the_clients_lines() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let fe = format!(
        "  log {} len 8192 format raw local0\n  log-format \"${{HAPROXY_KEYLOG_FC_LOG_FMT}}\"\n",
        udp.local_addr().unwrap()
    );
    let p = start_with(ON, &fe, "");
    for (version, lines) in [(&rustls::version::TLS12, 1), (&rustls::version::TLS13, 5)] {
        let mut c = client(&p, version);
        c.get();
        // The probes of `start_with` that found the ports open are logged too, without a secret.
        let random = c.log.0.lock().unwrap()["random"].clone();
        let text = loop {
            let mut buf = [0u8; 16384];
            let n = udp.recv(&mut buf).expect("the connection's log line");
            let text = String::from_utf8_lossy(&buf[..n]).to_lowercase();
            if text.contains(&random) {
                break text;
            }
        };
        let log = c.log.0.lock().unwrap();
        let mut found = 0;
        for (label, secret) in log.iter().filter(|(l, _)| *l != "random") {
            let want = format!("{} {random} {secret}", label.to_lowercase());
            assert!(text.lines().any(|l| l.trim() == want), "no line with the client's {label}");
            found += 1;
        }
        assert_eq!(found, lines);
    }
}
