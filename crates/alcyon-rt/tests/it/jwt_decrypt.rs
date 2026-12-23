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

/// Runs `openssl`, which must succeed.
fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("openssl");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Certificates whose keys are those of the JWK rows, for the tokens there: `ec256.pem` and
/// `ec384.pem` (PKCS#8), `ec256-sec1.pem`; and `rsa.pem` and `ec521.pem`, of any key.
fn certificates() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let f = |name: &str| dir.path().join(name).display().to_string();
    let bundle = |name: &str, key: &str| {
        openssl(&["req", "-x509", "-new", "-key", &f(key), "-subj", "/CN=t", "-days", "30", "-out", &f("crt")]);
        let pem = std::fs::read_to_string(f("crt")).unwrap() + &std::fs::read_to_string(f(key)).unwrap();
        std::fs::write(f(name), pem).unwrap();
    };
    for (name, len, curve) in [("ec256", 32u8, "06082a8648ce3d030107"), ("ec384", 48, "06052b81040022")] {
        // ECPrivateKey (RFC 5915): the scalar the vectors were made with, and the curve.
        let oid: Vec<u8> = (0..curve.len() / 2).map(|i| u8::from_str_radix(&curve[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut der = vec![0x30, 7 + len + oid.len() as u8, 2, 1, 1, 4, len, 0];
        der.extend((0..len - 1).map(|i| 0x11u8.wrapping_add(i.wrapping_mul(7))));
        der.extend([0xa0, oid.len() as u8]);
        der.extend(oid);
        std::fs::write(f("der"), der).unwrap();
        openssl(&["ec", "-inform", "DER", "-in", &f("der"), "-out", &f("sec1")]);
        openssl(&["pkcs8", "-topk8", "-nocrypt", "-in", &f("sec1"), "-out", &f("pkcs8")]);
        bundle(&format!("{name}-sec1.pem"), "sec1");
        bundle(&format!("{name}.pem"), "pkcs8");
    }
    openssl(&["genpkey", "-algorithm", "RSA", "-out", &f("k")]);
    bundle("rsa.pem", "k");
    openssl(&["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521", "-out", &f("k")]);
    bundle("ec521.pem", "k");
    dir
}

fn cert_arg(cert: &str) -> String {
    format!("jwt_decrypt_cert(\"{cert}\")")
}

/// T1, T3: the tokens of the `ec*` JWK rows, decrypted with the same key in a certificate.
#[test]
fn cert_rows() {
    let certs = certificates();
    let d = certs.path().display();
    let store = format!(
        "crt-store\n  load crt {d}/ec256.pem jwt on\ncrt-store web\n  crt-base {d}\n  load crt ec256-sec1.pem alias a jwt on\n  load crt ec384.pem jwt on\n  load crt ec384-sec1.pem alias b jwt on\n  load crt rsa.pem alias unused jwt on\n"
    );
    let tokens: Vec<Vec<&str>> = JWK_ROWS.lines().map(|l| l.split('\t').collect()).collect();
    let (abs, by_path) = (format!("{d}/ec256.pem"), "@web/ec384.pem".to_string());
    let names = [(256, abs), (256, "@web/a".to_string()), (384, by_path), (384, "@web/b".to_string())];
    let mut rules = String::new();
    for (i, (_, name)) in names.iter().enumerate() {
        rules += &format!("  http-request return status 200 hdr x-out [%[req.hdr(x-tok),{}]] if {{ path /{i} }}\n", cert_arg(name));
        rules += &format!("  http-request set-var(txn.c) str({name}) if {{ path /v{i} }}\n");
    }
    rules += "  http-request set-var(txn.c) str(@web/none) if { path /none }\n";
    rules += "  http-request return status 200 hdr x-out [%[req.hdr(x-tok),jwt_decrypt_cert(txn.c)]]\n";
    let p = start(&store, &rules);
    let mut run = 0;
    for r in &tokens {
        // The rows of these keys, without those about the JWK's own form.
        let of = |n: u32| r[0].starts_with(&format!("ec{n}-ECDH"));
        let epk = r[0].starts_with("ec-epk");
        for (i, (bits, name)) in names.iter().enumerate() {
            let want = if of(*bits) || (epk && *bits == 256) { r[3] } else if of(640 - *bits) { "" } else { continue };
            assert_eq!(get(&p, &format!("/{i}"), r[2]), format!("[{want}]"), "{} with {name}", r[0]);
            assert_eq!(get(&p, &format!("/v{i}"), r[2]), format!("[{want}]"), "{} with {name} in a variable", r[0]);
            run += 1;
        }
    }
    assert!(run > 60, "{run} rows");
    let ok = tokens.iter().find(|r| r[0] == "ec256-ECDH-ES-A128GCM").unwrap()[2];
    assert_eq!(get(&p, "/none", ok), "[]", "a variable that names no certificate");
    assert_eq!(get(&p, "/unset", ok), "[]", "an unset variable");
    assert_eq!(get(&p, "/0", secret_row()[2]), "[]", "a token for a secret");
}

#[test]
fn cert_load() {
    let certs = certificates();
    let d = certs.path().display().to_string();
    let store = |load: &str| format!("crt-store\n  load crt {d}/{load}\n");
    let path = format!("{d}/ec256.pem");
    let conv = |cert: &str| format!("src,{}", cert_arg(cert));
    let unknown = |cert: &str| format!("invalid args in converter 'jwt_decrypt_cert' : unknown certificate {cert}.");
    let unusable = |cert: &str| {
        format!("invalid args in converter 'jwt_decrypt_cert' : unusable certificate {cert} (missing private key or \"jwt\" option not set to \"on\").")
    };
    // T0, T2.
    assert_refused(check("", "src,jwt_decrypt_cert(c2VjcmV0)"), &unknown("c2VjcmV0"));
    assert_refused(check("", &conv("/foo/bar.pem")), &unknown("/foo/bar.pem"));
    assert_refused(check("", "src,jwt_decrypt_cert"), &unknown(""));
    assert_eq!(check("", "src,jwt_decrypt_cert(txn.c)"), Ok(()));

    assert_eq!(check(&store("ec256.pem jwt on"), &conv(&path)), Ok(()));
    assert_refused(check(&store("ec256.pem"), &conv(&path)), &unusable(&path));
    let bind = format!("  bind 127.0.0.1:2 ssl crt {path}\n  http-request set-header X-Foo %[{}]\n", conv(&path));
    assert_refused(check_rules("", &bind), &unusable(&path));
    // The name of an entry is its alias or its path under the store's name, not its file.
    let named = format!("crt-store web\n  load crt {path} jwt on\n");
    assert_eq!(check(&named, &conv(&format!("@web{path}"))), Ok(()));
    assert_refused(check(&named, &conv(&path)), &unknown(&path));
    // Without a store name, the global `crt-base` is part of the name; the store's is not.
    let global_base = format!("  crt-base {d}\ncrt-store\n  load crt ec256.pem jwt on\n");
    assert_eq!(check(&global_base, &conv(&path)), Ok(()));
    assert_refused(check(&global_base, &conv("ec256.pem")), &unknown("ec256.pem"));
    let store_base = format!("crt-store\n  crt-base {d}\n  load crt ec256.pem jwt on\n");
    assert_eq!(check(&store_base, &conv("ec256.pem")), Ok(()));
    assert_refused(check(&store_base, &conv(&path)), &unknown(&path));

    for bad in ["yes", "On", ""] {
        assert_refused(check(&store(&format!("ec256.pem jwt {bad}")), "src"), &format!("cannot parse 'jwt' value '{bad}', 'on' or 'off' is expected."));
    }
    assert!(check(&store("nosuch.pem jwt on"), "src").unwrap_err().contains("nosuch.pem"));
}

/// What docs/differences.md says of `jwt_decrypt_cert`.
#[test]
fn cert_load_differences() {
    if is_oracle() {
        eprintln!("SKIP: documented differences, only checked against Alcyon");
        return;
    }
    let certs = certificates();
    let d = certs.path().display();
    let refused = |name: &str, jwt: &str, why: &str| {
        let got = check(&format!("crt-store\n  load crt {d}/{name} jwt {jwt}\n"), &format!("src,{}", cert_arg(&format!("{d}/{name}"))));
        assert_refused(got, &format!("invalid args in converter 'jwt_decrypt_cert' : unusable certificate {d}/{name} ({why})."));
    };
    refused("rsa.pem", "on", "RSA private keys are not implemented by Alcyon, only EC ones on P-256 and P-384 are");
    refused("ec521.pem", "on", "its private key is not an EC one on P-256 or P-384, the only ones implemented by Alcyon");
    // HAProxy 3.6-dev1 takes `jwt off` for `jwt on`.
    refused("ec256.pem", "off", "missing private key or \"jwt\" option not set to \"on\"");
}

/// `jwt.decrypt_alg_list` and `jwt.decrypt_enc_list` (C0422): only the algorithms they leave
/// enabled decrypt; each keyword starts again from none.
#[test]
fn algorithm_lists() {
    let rows: Vec<Vec<&str>> = SECRET_ROWS.lines().map(|l| l.split('\t').collect()).collect();
    let row = |name: &str| rows.iter().find(|r| r[0] == name).unwrap();
    let names = ["dir-A128GCM", "dir-A128CBC-HS256", "A128KW-A128CBC-HS256", "A128GCMKW-A128GCM"];
    let rules: String = names
        .iter()
        .map(|n| format!("  http-request return status 200 hdr x-out [%[req.hdr(x-tok),jwt_decrypt_secret({})]] if {{ path /{n} }}\n", row(n)[1]))
        .collect();
    for (lists, open) in [
        ("jwt.decrypt_alg_list ALL", [true, true, true, true]),
        ("jwt.decrypt_alg_list ALL:!dir", [false, false, true, true]),
        ("jwt.decrypt_alg_list !dir:ALL", [true, true, true, true]),
        // As HAProxy reads it, `!ALL` is `ALL`.
        ("jwt.decrypt_alg_list !ALL", [true, true, true, true]),
        ("jwt.decrypt_alg_list dir:A128GCMKW", [true, true, false, true]),
        ("jwt.decrypt_alg_list dir:!dir", [false, false, false, false]),
        ("jwt.decrypt_alg_list A128KW:", [false, false, true, false]),
        ("jwt.decrypt_alg_list", [false, false, false, false]),
        ("jwt.decrypt_enc_list A128GCM", [true, false, false, true]),
        ("jwt.decrypt_enc_list ALL:!A128GCM", [false, true, true, false]),
        ("jwt.decrypt_enc_list ALL\n  jwt.decrypt_enc_list A128GCM", [true, false, false, true]),
        ("jwt.decrypt_alg_list dir\n  jwt.decrypt_enc_list A128GCM", [true, false, false, false]),
    ] {
        let p = start(&format!("  {lists}\n"), &rules);
        for (name, open) in names.iter().zip(open) {
            let want = if open { row(name)[3] } else { "" };
            assert_eq!(get(&p, &format!("/{name}"), row(name)[2]), format!("[{want}]"), "{name} with {lists}");
        }
    }
}

#[test]
fn algorithm_lists_load() {
    // Names Alcyon has no key for are still names; words after the list are ignored.
    for ok in ["alg_list RSA-OAEP:RSA1_5:RSA-OAEP-256:PBES2-HS256+A128KW", "alg_list A128KW foo", "enc_list A128GCM:!A192GCM"] {
        assert_eq!(check(&format!("  jwt.decrypt_{ok}\n"), "src"), Ok(()), "{ok}");
    }
    for (bad, name) in [
        ("alg_list foo", "foo"),
        ("alg_list all", "all"),
        ("alg_list A128K", "A128K"),
        ("alg_list A128KW::A192KW", ""),
        ("alg_list !", ""),
        ("alg_list :", ""),
        ("alg_list A128GCM", "A128GCM"),
        ("enc_list A128GCM:A128KW", "A128KW"),
    ] {
        let got = check(&format!("  jwt.decrypt_{bad}\n"), "src");
        assert_refused(got, &format!("c.cfg:3] : Unknown algorithm/encoding {name}\n"));
    }
}
