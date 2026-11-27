// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `use-server` with a log-format server name, in a `backend` and a `listen`.
//!
//! The specification is `process_server_rules` (`src/stream.c`): a rule whose name is a
//! log-format builds it per request and looks the server up by name. Every expectation below
//! was measured on the oracle (`/var/tmp/qwen-next-eval/oracle/haproxy`, 3.5-dev11) on
//! 2026-11-26:
//!
//! * a name that renders to a server that is up picks it (`x-s: s2` -> `srv-s2` -> `S2`,
//!   `x-s: s1` -> `srv-s1` -> `S1`);
//! * a name that renders to a server that does not exist **breaks** out of the `use-server`
//!   rules, so the backend's load balancer runs and the remaining rules are not tried
//!   (`x-s: missing` -> `srv-missing` -> round-robin over `S1`/`S2`/`S3`, **not** pinned to
//!   `S3` even on `/fallback`);
//! * a name that renders to a server the configuration disables **continues** to the next
//!   rule (`x-s: down` -> `srv-down` -> `S3` via the `/fallback` rule);
//! * a rule whose condition does not match is simply skipped to the next one (`/fallback`
//!   with no `x-s` -> `S3`);
//! * a name that renders to the empty string breaks too, exactly like an unknown one
//!   (`use-server %[req.hdr(x-empty)] if TRUE` on `/fallback` -> round-robin, not `S3`);
//! * static names keep the load-time validation (`unable to find server 'nonexistent'`),
//!   while a dynamic name passes `-c` even if no server matches at run time; a malformed
//!   `%[...]` fails the load (`failed to parse sample expression`).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

struct Proxy {
    child: Child,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A server answering every request with `X-Server: <label>` and closing the connection.
fn server(label: &str) -> SocketAddr {
    let label = label.to_string();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for c in listener.incoming().flatten() {
            let label = label.clone();
            thread::spawn(move || handle_once(c, label));
        }
    });
    addr
}

fn handle_once(c: TcpStream, label: String) {
    let mut c = c;
    let mut buf = [0u8; 4096];
    let mut data = Vec::new();
    loop {
        if data.windows(4).position(|w| w == b"\r\n\r\n").is_some() {
            break;
        }
        match c.read(&mut buf) {
            Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Server: {label}\r\nConnection: close\r\n\r\n{label}",
        label.len()
    );
    let _ = c.write_all(resp.as_bytes());
    let _ = c.shutdown(std::net::Shutdown::Both);
}

/// `start` with the given config; `{fe}` is the frontend address and `{s1}`, `{s2}`, `{s3}`,
/// `{sdown}` are the backend server addresses (each answers with its label).
fn start(cfg: &str) -> (Proxy, SocketAddr) {
    let fe = common::reserve_addr();
    let s1 = server("S1");
    let s2 = server("S2");
    let s3 = server("S3");
    let sdown = server("S3"); // a disabled server never answers; label is irrelevant
    let mut text = cfg
        .replace("{fe}", &fe.to_string())
        .replace("{s1}", &s1.to_string())
        .replace("{s2}", &s2.to_string())
        .replace("{s3}", &s3.to_string())
        .replace("{sdown}", &sdown.to_string());
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = common::alcyon_command(&bin)
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the proxy");
    let proxy = Proxy { child, _cfg: f };
    assert!(common::wait_listening(fe), "the proxy never listened on {fe} with:\n{text}");
    (proxy, fe)
}

/// The answer to `GET <path>` with `headers`: the `X-Server` it carries, or the status line.
fn get(fe: SocketAddr, path: &str, headers: &[&str]) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let extra: String = headers.iter().map(|h| format!("{h}\r\n")).collect();
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n{extra}Connection: close\r\n\r\n").as_bytes()).expect("send");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(&got);
    text.split("\r\n")
        .find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case("x-server")).map(|(_, v)| v))
        .map_or_else(|| text.lines().next().unwrap_or("<nothing>").to_string(), str::to_string)
}

fn gets(fe: SocketAddr, path: &str, headers: &[&str], n: usize) -> Vec<String> {
    (0..n).map(|_| get(fe, path, headers)).collect()
}

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

/// `alcyon -c -f`: (exit code, stdout + stderr).
fn check(cfg: &str) -> (Option<i32>, String) {
    let p = std::env::temp_dir().join(format!("alcyon_use_server_lf_{}.cfg", std::process::id()));
    std::fs::write(&p, cfg).expect("write config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(&bin).arg("-c").arg("-f").arg(&p).output().expect("run alcyon -c");
    let _ = std::fs::remove_file(&p);
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// The backend with the dynamic and the fallback `use-server` rules of the measured rows.
fn backend_cfg() -> String {
    format!(
        "{DEFAULTS}frontend f\n  bind {{fe}}\n  default_backend be\n\
         backend be\n  balance roundrobin\n  use-server srv-%[req.hdr(x-s)] if {{ req.hdr(x-s) -m found }}\
         \n  use-server srv-s3 if {{ path /fallback }}\n\
         server srv-s1 {{s1}}\n  server srv-s2 {{s2}}\n  server srv-s3 {{s3}}\n  server srv-down {{sdown}} disabled\n",
    )
}

#[test]
fn use_server_log_format_backend_rows() {
    let (_proxy, fe) = start(&backend_cfg());
    // row 1: renders `srv-s2`, found and up -> assigned.
    assert!(gets(fe, "/", &["x-s: s2"], 4).iter().all(|s| s == "S2"), "row 1");
    // row 2: renders `srv-s1`, found and up -> assigned.
    assert!(gets(fe, "/", &["x-s: s1"], 4).iter().all(|s| s == "S1"), "row 2");
    // row 3: renders `srv-missing`, unknown -> breaks, round-robin (not pinned to S3).
    let got = gets(fe, "/fallback", &["x-s: missing"], 6);
    assert!(got.contains(&"S1".to_string()) && got.contains(&"S2".to_string()), "row 3 round-robin: {got:?}");
    // row 4: renders `srv-down`, exists but disabled -> continues -> the /fallback rule -> S3.
    assert!(gets(fe, "/fallback", &["x-s: down"], 4).iter().all(|s| s == "S3"), "row 4");
    // row 5: first rule's condition false -> /fallback rule -> S3.
    assert!(gets(fe, "/fallback", &[], 4).iter().all(|s| s == "S3"), "row 5");
}

#[test]
fn use_server_log_format_empty_expression_breaks_to_balancer() {
    let cfg = format!(
        "{DEFAULTS}frontend f\n  bind {{fe}}\n  default_backend be\n\
         backend be\n  balance roundrobin\n  use-server %[req.hdr(x-empty)] if TRUE\n\
         use-server srv-s3 if {{ path /fallback }}\n\
         server srv-s1 {{s1}}\n  server srv-s2 {{s2}}\n  server srv-s3 {{s3}}\n",
    );
    let (_proxy, fe) = start(&cfg);
    // The format renders the empty string -> break, round-robin (not pinned to S3).
    let got = gets(fe, "/fallback", &[], 6);
    assert!(got.contains(&"S1".to_string()) && got.contains(&"S2".to_string()), "empty expr round-robin: {got:?}");
}

#[test]
fn use_server_log_format_in_listen() {
    let cfg = format!(
        "{DEFAULTS}listen l\n  bind {{fe}}\n  balance roundrobin\n\
         use-server srv-%[req.hdr(x-s)] if {{ req.hdr(x-s) -m found }}\n\
         use-server srv-s3 if {{ path /fallback }}\n\
         server srv-s1 {{s1}}\n  server srv-s2 {{s2}}\n  server srv-s3 {{s3}}\n  server srv-down {{sdown}} disabled\n",
    );
    let (_proxy, fe) = start(&cfg);
    assert!(gets(fe, "/", &["x-s: s2"], 4).iter().all(|s| s == "S2"), "listen row 1");
    assert!(gets(fe, "/", &["x-s: s1"], 4).iter().all(|s| s == "S1"), "listen row 2");
    let got = gets(fe, "/fallback", &["x-s: missing"], 6);
    assert!(got.contains(&"S1".to_string()) && got.contains(&"S2".to_string()), "listen row 3 round-robin: {got:?}");
    assert!(gets(fe, "/fallback", &["x-s: down"], 4).iter().all(|s| s == "S3"), "listen row 4");
    assert!(gets(fe, "/fallback", &[], 4).iter().all(|s| s == "S3"), "listen row 5");
}

#[test]
fn use_server_log_format_load_checks() {
    // Static name that names no server: fails the load (backend and listen).
    let static_missing = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:1\n  default_backend be\n\
         backend be\n  use-server nonexistent if TRUE\n  server s1 127.0.0.1:2\n",
    );
    let (code, out) = check(&static_missing);
    assert_ne!(code, Some(0), "static missing must be refused: {out}");
    assert!(out.contains("unable to find server 'nonexistent' referenced in a 'use-server' rule."), "{out:?}");

    let listen_static_missing = format!(
        "{DEFAULTS}listen l\n  bind 127.0.0.1:1\n  use-server nonexistent if TRUE\n  server s1 127.0.0.1:2\n",
    );
    let (code, out) = check(&listen_static_missing);
    assert_ne!(code, Some(0), "listen static missing must be refused: {out}");
    assert!(out.contains("unable to find server 'nonexistent' referenced in a 'use-server' rule."), "{out:?}");

    // Dynamic name that matches no server at run time: passes the load.
    let dynamic_nomatch = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:1\n  default_backend be\n\
         backend be\n  use-server srv-%[req.hdr(x-s)] if {{ req.hdr(x-s) -m found }}\n  server s1 127.0.0.1:2\n",
    );
    let (code, out) = check(&dynamic_nomatch);
    assert_eq!(code, Some(0), "dynamic name must load: {out}");

    // Malformed %[..] sample expression: fails the load.
    let malformed = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:1\n  default_backend be\n\
         backend be\n  use-server srv-%[req.hdr(x] if TRUE\n  server s1 127.0.0.1:2\n",
    );
    let (code, out) = check(&malformed);
    assert_ne!(code, Some(0), "malformed dynamic name must be refused: {out}");
    assert!(out.contains("failed to parse"), "{out:?}");
}
