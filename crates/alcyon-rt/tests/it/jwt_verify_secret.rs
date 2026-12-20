// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T281: `jwt_verify_secret(<alg>,<secret>)` (HAProxy 3.5-dev14).
//!
//! Measured on the oracle (3.5-dev14, 2026-12-08):
//! - V1: valid HS256 JWT signed with "mysecret" -> 1
//! - V2: tampered signature -> 0
//! - V3: HS384/HS512 valid -> 1, wrong secret -> 0
//! - V4: malformed token (not 3 dot-separated parts) -> -3
//! - L1: `req.hdr(x-tok),jwt_verify_secret(HS256,mysecret)` loads (exit 0)
//! - L2: missing secret arg -> refused (exit 1)
//! - L3: non-HMAC alg (RS256) -> refused (exit 1)
//!
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they all pass there.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Alcyon(Child, std::path::PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Starts the proxy with `cfg`, waits for `addr` to listen, then returns the child and the
/// response header `x-jwt-ok` of one GET with `tok` as `x-tok`.
fn start(tag: &str, cfg: &str, addr: SocketAddr, tok: &str) -> String {
    let dir = std::env::temp_dir().join(format!("qh-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg.replace("{sock}", &sock)).unwrap();
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let alcyon = Alcyon(child, dir);
    assert!(common::wait_listening(addr), "proxy did not listen on {addr}");
    let mut out = String::new();
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-Tok: {tok}\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let _ = s.read_to_string(&mut out);
    drop(alcyon);
    // Extract the x-jwt-ok response header (case-insensitive).
    let header_end = out.find("\r\n\r\n").unwrap_or(out.len());
    let head = &out[..header_end];
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("x-jwt-ok") {
                return v.trim().to_string();
            }
        }
    }
    panic!("no x-jwt-ok header in answer: {out:?}");
}

const GET_CFG: &str = "global\n  stats socket {sock} level admin\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nfrontend fe\n  bind {addr}\n  http-request return status 200 hdr x-jwt-ok \"%[req.hdr(x-tok),jwt_verify_secret({alg})]\"\n";

fn cfg_for(addr: SocketAddr, alg: &str) -> String {
    GET_CFG.replace("{addr}", &addr.to_string()).replace("{alg}", alg)
}

const HS256_VALID: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.4A5SOmVnc2AHQtfwrGVXy5gjzoZ71zvi8_Pr8JRkiVQ";
const HS256_TAMPERED: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.AAAA";
const HS384_VALID: &str = "eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.fYB68Ndz9x2vpfKfN08t1LuPY912jhcXiqgdb9H_7BCG3MGONZYz_OvpPubCc86q";
const HS384_WRONG: &str = "eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.Vcy-7ArCKAnzPqVUxl9bLpXf81aoVmyQ3V4lqKa2wyP-ewmlwo9P2fXvYqLa8QgQ";
const HS512_VALID: &str = "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.txRrF95RHMSaPmYBzHrII3mFFPrhu6z0gBG7YMN19EKpTgzMAn--I4-BJXY7ZEH0WNHEF-oITdzQGyd6iUjB9w";
const HS512_WRONG: &str = "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.PrRSSgOb0adZ7D5L2moVZ2dBXzFwgJ0EJsWCTbCILAnXY2fMxyHGe7LU1hWJBJyYd61-T1LNWYAIcFL2W502OQ";

#[test]
fn v1_valid_hs256() {
    let a = common::reserve_addr();
    let cfg = cfg_for(a, "HS256,mysecret");
    assert_eq!(start("v1", &cfg, a, HS256_VALID), "1");
}

#[test]
fn v2_tampered_signature() {
    let a = common::reserve_addr();
    let cfg = cfg_for(a, "HS256,mysecret");
    assert_eq!(start("v2", &cfg, a, HS256_TAMPERED), "0");
}

#[test]
fn v3_hs384_hs512() {
    let a = common::reserve_addr();
    let cfg = cfg_for(a, "HS384,mysecret");
    assert_eq!(start("v3a", &cfg, a, HS384_VALID), "1");
    let a = common::reserve_addr();
    let cfg = cfg_for(a, "HS384,mysecret");
    assert_eq!(start("v3b", &cfg, a, HS384_WRONG), "0");
    let a = common::reserve_addr();
    let cfg = cfg_for(a, "HS512,mysecret");
    assert_eq!(start("v3c", &cfg, a, HS512_VALID), "1");
    let a = common::reserve_addr();
    let cfg = cfg_for(a, "HS512,mysecret");
    assert_eq!(start("v3d", &cfg, a, HS512_WRONG), "0");
}

#[test]
fn v4_malformed_token() {
    let a = common::reserve_addr();
    let cfg = cfg_for(a, "HS256,mysecret");
    assert_eq!(start("v4", &cfg, a, "abc"), "-3");
}

/// Load checks: the binary is run with `-c -f`; exit 0 is accepted, exit 1 is refused.
fn load_check(tag: &str, expr: &str) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!("qh-lc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend fe\n  bind 127.0.0.1:1\n  http-request return status 200 hdr x-jwt-ok \"%[{expr}]\"\n"
    );
    std::fs::write(&path, cfg).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn l1_valid_load() {
    let (ok, err) = load_check("l1", "req.hdr(x-tok),jwt_verify_secret(HS256,mysecret)");
    assert!(ok, "L1 refused: {err}");
}

#[test]
fn l2_missing_secret_refused() {
    let (ok, err) = load_check("l2", "req.hdr(x-tok),jwt_verify_secret(HS256)");
    assert!(!ok, "L2 accepted");
}

#[test]
fn l3_non_hmac_alg_refused() {
    let (ok, err) = load_check("l3", "req.hdr(x-tok),jwt_verify_secret(RS256,mysecret)");
    assert!(!ok, "L3 accepted");
}
