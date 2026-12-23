// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! C0351-C0353: `jwt_decrypt_secret`, `jwt_decrypt_jwk` and `jwt_decrypt_cert` through the
//! binary: what a rule that uses them answers, and what the load refuses.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same rows against the reference (3.6-dev1); the
//! tests of a documented difference (docs/differences.md, "JWE") are skipped there.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

const HEAD: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n";

/// `before` is what precedes `defaults`, `rules` the lines of the one frontend.
fn config(before: &str, rules: &str, addr: SocketAddr) -> String {
    format!("global\n  nbthread 1\n{before}{HEAD}frontend fe\n  bind {addr}\n{rules}")
}

fn start(before: &str, rules: &str) -> Proxy {
    let dir = tempfile::tempdir().unwrap();
    let addr = common::reserve_addr();
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, config(before, rules, addr)).unwrap();
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let p = Proxy { child, addr, _dir: dir };
    assert!(common::wait_listening(addr), "nothing listens on {addr}");
    p
}

/// The `x-out` header of the answer to `GET <path>` with `token` in `x-tok`, or the status line.
fn get(p: &Proxy, path: &str, token: &str) -> String {
    let mut s = TcpStream::connect_timeout(&p.addr, Duration::from_secs(2)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-Tok: {token}\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let x = out.lines().find_map(|l| l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case("x-out")));
    x.map_or_else(|| out.lines().next().unwrap_or("").to_string(), |(_, v)| v.to_string())
}

/// `-c` on a configuration whose one rule evaluates `expr`: accepted, or the messages.
fn check(before: &str, expr: &str) -> Result<(), String> {
    check_rules(before, &format!("  http-request set-header X-Foo %[{expr}]\n"))
}

fn check_rules(before: &str, rules: &str) -> Result<(), String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, config(before, rules, "127.0.0.1:1".parse().unwrap())).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().unwrap();
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).into_owned()) }
}

fn assert_refused(got: Result<(), String>, text: &str) {
    let err = got.expect_err(text);
    assert!(err.contains(text), "wanted {text:?} in:\n{err}");
}

/// Runs every row of a `name, argument, token, plain text` file, one rule each, `conv` giving
/// the converter call for an argument.
fn run_rows(file: &str, conv: impl Fn(&str) -> String) {
    let rows: Vec<Vec<&str>> = file.lines().filter(|l| !l.starts_with('#')).map(|l| l.split('\t').collect()).collect();
    let rules: String = rows
        .iter()
        .enumerate()
        .map(|(i, r)| format!("  http-request return status 200 hdr x-out [%[req.hdr(x-tok),{}]] if {{ path /{i} }}\n", conv(r[1])))
        .collect();
    let p = start("", &rules);
    let wrong: Vec<String> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r[0], get(&p, &format!("/{i}"), r[2]), format!("[{}]", r[3])))
        .filter(|(_, got, want)| got != want)
        .map(|(name, got, want)| format!("{name}: got {got}, want {want}"))
        .collect();
    assert!(wrong.is_empty(), "{} of {} rows differ:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
}

const SECRET_ROWS: &str = include_str!("../../../alcyon-sample/tests/data/jwe_secret.tsv");
/// The `dir` + `A128GCM` row of `jwe_secret.tsv`.
fn secret_row() -> Vec<&'static str> {
    SECRET_ROWS.lines().find(|l| l.starts_with("dir-A128GCM\t")).unwrap().split('\t').collect()
}

#[test]
fn secret_rows() {
    run_rows(SECRET_ROWS, |secret| format!("jwt_decrypt_secret({secret})"));
}

#[test]
fn secret_in_a_variable_and_in_an_acl() {
    let r = secret_row();
    let rules = format!(
        "  http-request set-var(txn.k) str({})\n  http-request deny deny_status 401 unless {{ req.hdr(x-tok),jwt_decrypt_secret(\"{0}\") -m str \"dir A128GCM\" }}\n  http-request return status 200 hdr x-out [%[req.hdr(x-tok),jwt_decrypt_secret(txn.k)]]\n",
        r[1]
    );
    let p = start("", &rules);
    assert_eq!(get(&p, "/", r[2]), "[dir A128GCM]");
    assert!(get(&p, "/", "a.b.c.d.e").contains(" 401 "));
}

#[test]
fn secret_load() {
    // D0, D1: the documentation's example lacks its padding, and is refused.
    assert_eq!(check("", "src,jwt_decrypt_secret(c2VjcmV0)"), Ok(()));
    assert_eq!(check("", "src,jwt_decrypt_secret(\"GawgguFyGrWKav7AX4VKUg==\")"), Ok(()));
    assert_eq!(check("", "src,jwt_decrypt_secret(txn.k)"), Ok(()));
    for bad in ["\"GawgguFyGrWKav7AX4VKUg\"", "a*bc"] {
        assert_refused(
            check("", &format!("src,jwt_decrypt_secret({bad})")),
            "invalid args in converter 'jwt_decrypt_secret' : failed to parse secret: argument needs to be base64 encoded, and can either be a string or a variable.",
        );
    }
    assert_refused(check("", "src,jwt_decrypt_secret(c2VjcmV0,b)"), "invalid arg 2 in converter 'jwt_decrypt_secret' : expected ')' before ',b)");
}

const JWK_ROWS: &str = include_str!("../../../alcyon-sample/tests/data/jwe_jwk.tsv");

/// A JWK as a converter argument, quoted as the documentation has it: `\'{\"kty\":...}\'`.
fn jwk_arg(jwk: &str) -> String {
    format!("jwt_decrypt_jwk(\\'{}\\')", jwk.replace('"', "\\\""))
}

#[test]
fn jwk_rows() {
    run_rows(JWK_ROWS, jwk_arg);
}

#[test]
fn jwk_in_a_variable() {
    let rows: Vec<Vec<&str>> = JWK_ROWS.lines().map(|l| l.split('\t').collect()).collect();
    let row = |name: &str| rows.iter().find(|r| r[0] == name).unwrap();
    for name in ["oct-dir", "ec384-ECDH-ES-A128GCM"] {
        let r = row(name);
        let rules = format!(
            "  http-request set-var(txn.jwk) str(\\'{}\\')\n  http-request return status 200 hdr x-out [%[req.hdr(x-tok),jwt_decrypt_jwk(txn.jwk)]]\n",
            r[1].replace('"', "\\\"")
        );
        assert_eq!(get(&start("", &rules), "/", r[2]), format!("[{}]", r[3]), "{name}");
    }
}

#[test]
fn jwk_load() {
    // K0: the argument is the JSON itself, not its base64.
    let missing = "invalid args in converter 'jwt_decrypt_jwk' : Missing key type (expected 'oct', 'RSA' or 'EC').";
    assert_refused(check("", "src,jwt_decrypt_jwk(eyJraWQiOiJ4In0=)"), missing);
    assert_refused(check("", &format!("src,{}", jwk_arg("{\"kid\":\"x\"}"))), missing);
    // K2, K4.
    assert_eq!(check("", "src,jwt_decrypt_jwk(txn.jwk)"), Ok(()));
    assert_refused(
        check("", &format!("src,{}", jwk_arg("{\"kty\":\"RSA\",\"k\":\"AAAA\"}"))),
        "invalid args in converter 'jwt_decrypt_jwk' : Failed to parse RSA JWK.",
    );
}
