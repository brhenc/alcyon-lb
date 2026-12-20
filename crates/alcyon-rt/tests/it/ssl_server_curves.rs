// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `curves` on a server line and `ssl-default-server-curves` (T281): restrict the backend
//! TLS key-exchange groups.
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-12
//! (one process; `b` connects over TLS to `tlsfe`):
//!
//! | global line | server extras | oracle x-bc-curve |
//! |---|---|---|
//! | `ssl-default-server-curves secp384r1` | — | `secp384r1` |
//! | `ssl-default-server-curves P-256` | — | `secp256r1` |
//! | `ssl-default-server-curves prime256v1` | — | `secp256r1` |
//! | `ssl-default-server-curves x25519` | — | `x25519` |
//! | `ssl-default-server-curves P-384:P-256` | — | `secp384r1` |
//! | `ssl-default-server-curves X25519:secp384r1` | — | `x25519` |
//! | — | `curves secp384r1` | `secp384r1` |
//! | — | `curves P-256:X25519` | `secp256r1` |
//! | `ssl-default-server-curves secp384r1` | `curves X25519` | `x25519` |
//! | `ssl-default-server-curves secp384r1` | `curves P-256` | `secp256r1` |
//! | — | — | `X25519MLKEM768` (Alcyon: `x25519`; no ML-KEM in ring) |
//!
//! Load checks: the bad lists are refused with `unable to set SSL curves list to '<list>'`
//! (L1-L3, L6), the missing argument with `global statement 'ssl-default-server-curves'
//! expects a curves suite as an arguments.` (L4), and the extra argument with
//! `'ssl-default-server-curves' cannot handle unexpected argument 'extra'.` (L5).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the `HAProxy` oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn cert_pem() -> &'static str {
    // RSA cert+key PEM (tests/data/ssl_f_common.pem).
    include_str!("../data/ssl_f_common.pem")
}

/// Writes the cert to a temp file and returns it (and the path).
fn write_pem() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cert_pem().as_bytes()).expect("write pem");
    f
}

/// The proxy config of the oracle rows: `fe` proxies to `b`, which connects over TLS to
/// `tlsfe`. `fe` sets `x-bc-curve` from the backend connection; `tlsfe` answers with
/// a bare 200 (Alcyon has no `hdr` in `http-request return`, so the front-side curve is not
/// echoed back).
fn cfg(global_line: &str, server_extras: &str, fe: SocketAddr, be: SocketAddr, pem: &str) -> String {
    format!(
        "global\n    {global_line}\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n\
         frontend fe\n    bind {fe}\n    http-response set-header x-bc-curve %[ssl_bc_curve]\n    default_backend b\n\
         backend b\n    server s1 127.0.0.1:{} ssl verify none {server_extras}\n\
         frontend tlsfe\n    bind 127.0.0.1:{} ssl crt {pem}\n    http-request return status 200\n",
        be.port(),
        be.port(),
    )
}

fn start(cfg: &str, listening: &[SocketAddr]) -> (Proc, NamedTempFile) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut p = Proc(child);
    for a in listening {
        if !common::wait_listening(*a) {
            let mut err = String::new();
            if let Some(mut e) = p.0.stderr.take() {
                use std::io::Read;
                let _ = e.read_to_string(&mut err);
            }
            panic!("proxy never listened on {a}: {err}");
        }
    }
    (p, f)
}

fn header(resp: &str, name: &str) -> Option<String> {
    resp.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

fn get(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_lowercase()
}

fn run_row(global_line: &str, server_extras: &str, expected: Option<&str>) {
    let pem = write_pem();
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = cfg(global_line, server_extras, fe, be, pem.path().to_str().unwrap());
    let (_proxy, _cfg_file) = start(&cfg, &[fe, be]);
    let r = get(fe, "/");
    assert!(r.starts_with("http/1.1 200") || r.starts_with("http/1.0 200"), "{r}");
    let bc = header(&r, "x-bc-curve");
    assert!(bc.is_some() && !bc.as_deref().unwrap().is_empty(), "{r}");
    if let Some(want) = expected {
        assert_eq!(bc.as_deref(), Some(want), "{r}");
    }
}

#[test]
fn v1_default_server_curves_secp384r1() {
    run_row("ssl-default-server-curves secp384r1", "", Some("secp384r1"));
}

#[test]
fn v2_default_server_curves_nist_alias() {
    run_row("ssl-default-server-curves P-256", "", Some("secp256r1"));
}

#[test]
fn v3_default_server_curves_ansi_alias() {
    run_row("ssl-default-server-curves prime256v1", "", Some("secp256r1"));
}

#[test]
fn v4_default_server_curves_x25519_case_insensitive() {
    run_row("ssl-default-server-curves x25519", "", Some("x25519"));
}

#[test]
fn v5_default_server_curves_first_of_list() {
    run_row("ssl-default-server-curves P-384:P-256", "", Some("secp384r1"));
}

#[test]
fn v6_default_server_curves_list_order() {
    run_row("ssl-default-server-curves X25519:secp384r1", "", Some("x25519"));
}

#[test]
fn v7_server_curves_alone() {
    run_row("", "curves secp384r1", Some("secp384r1"));
}

#[test]
fn v8_server_curves_list_order() {
    run_row("", "curves P-256:X25519", Some("secp256r1"));
}

#[test]
fn v9_server_curves_overrides_default() {
    run_row("ssl-default-server-curves secp384r1", "curves X25519", Some("x25519"));
}

#[test]
fn v10_server_curves_overrides_default_other_group() {
    run_row("ssl-default-server-curves secp384r1", "curves P-256", Some("secp256r1"));
}

#[test]
fn v11_default_is_the_provider_default() {
    // The oracle negotiates X25519MLKEM768; ring has no ML-KEM, so Alcyon negotiates x25519.
    // Assert a 200 and a non-empty header only.
    run_row("", "", None);
}

fn check(global_line: &str, server_line: &str) -> (Option<i32>, String) {
    let mut f = NamedTempFile::new().unwrap();
    let global = if global_line.is_empty() {
        String::new()
    } else {
        format!("global\n    {global_line}\n")
    };
    write!(f, "{global}defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n\
              frontend fe\n  bind 127.0.0.1:1\n  default_backend b\n\
              backend b\n  {server_line}\n").unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn l1_bogus_global_list_refused() {
    let (code, err) = check("ssl-default-server-curves bogus", "server s1 127.0.0.1:1 ssl verify none");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("unable to set SSL curves list to 'bogus'"), "{err}");
}

#[test]
fn l2_mixed_global_list_refused() {
    let (code, err) = check("ssl-default-server-curves secp384r1:bogus", "server s1 127.0.0.1:1 ssl verify none");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("unable to set SSL curves list to 'secp384r1:bogus'"), "{err}");
}

#[test]
fn l3_bogus_global_list_refused_without_ssl() {
    let (code, err) = check("ssl-default-server-curves bogus", "server s1 127.0.0.1:1");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("unable to set SSL curves list to 'bogus'"), "{err}");
}

#[test]
fn l4_missing_argument_refused() {
    let (code, err) = check("ssl-default-server-curves", "server s1 127.0.0.1:1 ssl verify none");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("global statement 'ssl-default-server-curves' expects a curves suite as an arguments."), "{err}");
}

#[test]
fn l5_unexpected_argument_refused() {
    let (code, err) = check("ssl-default-server-curves X25519 extra", "server s1 127.0.0.1:1 ssl verify none");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("'ssl-default-server-curves' cannot handle unexpected argument 'extra'."), "{err}");
}

#[test]
fn l6_bogus_server_curves_refused() {
    let (code, err) = check("", "server s1 127.0.0.1:1 ssl verify none curves bogus");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("unable to set SSL curves list to 'bogus'"), "{err}");
}

#[test]
fn l7_group_the_provider_lacks_refused() {
    if std::env::var("T281_ORACLE").is_ok() {
        // The oracle negotiates secp521r1; Alcyon's ring provider has no such group.
        return;
    }
    let (code, err) = check("ssl-default-server-curves secp521r1", "server s1 127.0.0.1:1 ssl verify none");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("secp521r1"), "{err}");
}
