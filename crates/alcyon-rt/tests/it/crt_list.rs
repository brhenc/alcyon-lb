// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T685: `crt-list <file>` on a `bind` line and `show`, `add` and `del ssl crt-list`: which
//! certificate a name gets by the filters of the list, what a bad list says, and the same list
//! changed at runtime.
//!
//! Measured on HAProxy 3.6-dev1; run with `T281_ORACLE=/path/to/haproxy` to check against it.

use crate::cert_commit_live::{on_haproxy, served, Any, Cert, Proxy, OK};
use crate::common;
use rustls::pki_types::ServerName;
use std::net::{SocketAddr, TcpStream};
use std::process::Stdio;
use std::sync::Arc;

/// `-c` with `list` as the list of a bind and `a.pem` beside it: whether it passes, and what it
/// says, with `{d}` for the directory.
fn check(global: &str, list: &str) -> (bool, String) {
    let dir = Proxy::dir();
    std::fs::write(dir.join("a.pem"), Cert::new("a.test", &["a.test"]).full()).unwrap();
    std::fs::write(dir.join("l"), list.replace("{d}", &dir.display().to_string())).unwrap();
    let d = dir.display().to_string();
    let cfg = format!("global\n{global}defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nfrontend f\n  bind {} ssl crt-list {{d}}/l\n{OK}", common::reserve_addr()).replace("{d}", &d);
    std::fs::write(dir.join("c.cfg"), cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = common::alcyon_command(&bin).arg("-c").arg("-f").arg(dir.join("c.cfg")).stdin(Stdio::null()).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    (out.status.success(), text.replace(&d, "{d}"))
}

#[test]
fn t685_a_bad_crt_list_is_refused_with_its_line() {
    for (list, why) in [
        ("{d}/a.pem\n[] {d}/a.pem\n", "'crt-list' : parsing [{d}/l:2]: file must start with a cert"),
        ("{d}/a.pem [ [\n", "'crt-list' : parsing [{d}/l:1]: too many '['"),
        ("{d}/a.pem [ ] ]\n", "'crt-list' : parsing [{d}/l:1]: too many ']'"),
        ("{d}/a.pem ]\n", "'crt-list' : parsing [{d}/l:1]: missing '['"),
        ("# x\n\n{d}/a.pem", "'crt-list' : parsing [{d}/l:3]: Missing LF on last line, file might have been truncated at position "),
        ("{d}/none.pem\n", "{d}/none.pem"),
        ("# nothing\n", ""),
    ] {
        let (ok, text) = check("", list);
        assert!(!ok && text.contains(why), "{list:?}: {text}");
    }
}

#[test]
fn t685_a_crt_list_that_is_not_there_is_refused() {
    let dir = Proxy::dir();
    let (list, cfg) = (dir.join("none"), dir.join("c.cfg"));
    std::fs::write(&cfg, format!("defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nfrontend f\n  bind 127.0.0.1:1 ssl crt-list {}\n", list.display())).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = common::alcyon_command(&bin).arg("-c").arg("-f").arg(&cfg).stdin(Stdio::null()).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && text.contains(&format!("'crt-list' : cannot open file '{}' : No such file or directory", list.display())), "{text}");
}

#[test]
fn t685_a_good_crt_list_passes_with_its_warnings() {
    let (ok, text) = check("", "{d}/a.pem [ca-file {d}/a.pem ca-verify-file {d}/a.pem verify optional] x.test\n");
    assert!(ok, "{text}");
    let (ok, text) = check("", "# a comment\n\n   \n{d}/a.pem [] x.test\n");
    assert!(ok && !text.contains("crt-list"), "{text}");
    let (ok, text) = check("", "{d}/a.pem !x.test\n");
    assert!(ok && text.contains("without a positive wildcard filter won't do anything!"), "{text}");
    let (ok, text) = check("", "{d}/a.pem !*.x.test\n");
    assert!(ok && text.contains("Unsupported exclusion (!) on a wildcard filter \"!*.x.test\""), "{text}");
    let (ok, text) = check("", "{d}/a.pem x.test []\n");
    assert!(ok && text.contains("malformated line, filters can't be between filename and options!"), "{text}");
    // `crt-base` is for the certificates, not for the list.
    let (ok, text) = check("  crt-base {d}\n", "a.pem\n");
    assert!(ok, "{text}");
}

#[test]
fn t685_the_filters_say_what_a_certificate_is_served_for() {
    let certs = ["a", "b", "c", "d"].map(|n| Cert::new(&format!("{n}.own"), &[&format!("{n}.own")]));
    let all: Vec<(&'static str, &Cert)> = ["a", "b", "c", "d"].into_iter().zip(&certs).collect();
    let dir = Proxy::dir();
    for (n, c) in &all {
        std::fs::write(dir.join(format!("{n}.pem")), c.full()).unwrap();
    }
    let list = "# the first is the default\n{d}/a.pem\n{d}/b.pem *.wild.test !not.wild.test B.test\n\n{d}/c.pem *.wild.test not.b.test\n{d}/d.pem d.test\n{d}/d.pem more.test !*\n";
    std::fs::write(dir.join("l"), list.replace("{d}", &dir.display().to_string())).unwrap();
    let (one, strict, star) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    std::fs::write(dir.join("s"), "{d}/a.pem x.test\n{d}/b.pem y.test\n".replace("{d}", &dir.display().to_string())).unwrap();
    let _p = Proxy::start(
        dir,
        "",
        &format!(
            "frontend f1\n  bind {one} ssl crt-list {{d}}/l\n{OK}\
             frontend f2\n  bind {strict} ssl strict-sni crt-list {{d}}/l\n{OK}\
             frontend f3\n  bind {star} ssl crt {{d}}/c.pem crt-list {{d}}/s crt {{d}}/d.pem\n{OK}"
        ),
        star,
    );
    for (addr, sni, want) in [
        (one, "a.own", Some("a")),
        (one, "b.own", Some("a")), // the filters replace its names
        (one, "b.test", Some("b")),
        (one, "x.wild.test", Some("b")), // the first of two
        (one, "not.wild.test", Some("c")), // not the one that excludes it
        (one, "x.y.wild.test", Some("a")),
        (one, "d.test", Some("d")),
        (one, "more.test", Some("d")),
        (strict, "a.own", Some("a")),
        (strict, "b.own", None),
        (strict, "not.wild.test", Some("c")),
        (star, "c.own", Some("c")),
        (star, "x.test", Some("a")),
        (star, "y.test", Some("b")),
        (star, "d.own", Some("d")),
        (star, "else.test", Some("c")),
    ] {
        assert_eq!(served(addr, sni, &all), want, "{sni} on {addr}");
    }
}

/// A client that verifies only what `schemes` says; the certificate it gets.
fn served_to(addr: SocketAddr, sni: &str, rsa_only: bool) -> Option<Vec<u8>> {
    let mut provider = rustls::crypto::ring::default_provider();
    if rsa_only {
        provider.cipher_suites.retain(|s| !format!("{:?}", s.suite()).contains("ECDSA"));
    }
    #[derive(Debug)]
    struct Rsa(bool);
    impl rustls::client::danger::ServerCertVerifier for Rsa {
        fn verify_server_cert(&self, a: &rustls::pki_types::CertificateDer<'_>, b: &[rustls::pki_types::CertificateDer<'_>], c: &ServerName<'_>, d: &[u8], e: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Any.verify_server_cert(a, b, c, d, e)
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Any.verify_tls12_signature(m, c, d)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Any.verify_tls13_signature(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            let mut s = Any.supported_verify_schemes();
            s.retain(|s| !self.0 || format!("{s:?}").starts_with("RSA"));
            s
        }
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Rsa(rsa_only)))
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from(sni.to_string()).unwrap()).unwrap();
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).ok()?;
    }
    conn.peer_certificates().map(|c| c[0].to_vec())
}

/// Two certificates for one name: ECDSA for who verifies it, RSA for the others, whatever the
/// order; the same among the default ones.
#[test]
fn t685_a_name_with_an_rsa_and_an_ecdsa_certificate_serves_both_kinds_of_clients() {
    let pem = std::process::Command::new("openssl").args(["genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]).output().expect("openssl");
    let rsa_key = rcgen::KeyPair::from_pem(&String::from_utf8_lossy(&pem.stdout)).expect("rsa key");
    let (rsa, ecdsa) = (Cert::over("both.test", &["both.test"], &rsa_key), Cert::new("both.test", &["both.test"]));
    let dir = Proxy::dir();
    std::fs::write(dir.join("rsa.pem"), rsa.full()).unwrap();
    std::fs::write(dir.join("ecdsa.pem"), ecdsa.full()).unwrap();
    let d = dir.display().to_string();
    std::fs::write(dir.join("l"), format!("{d}/rsa.pem both.test\n{d}/ecdsa.pem both.test *\n")).unwrap();
    let (a, b, c) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let _p = Proxy::start(
        dir,
        "",
        &format!(
            "frontend f1\n  bind {a} ssl crt {{d}}/rsa.pem crt {{d}}/ecdsa.pem\n{OK}\
             frontend f2\n  bind {b} ssl crt {{d}}/ecdsa.pem crt {{d}}/rsa.pem\n{OK}\
             frontend f3\n  bind {c} ssl crt-list {{d}}/l\n{OK}"
        ),
        c,
    );
    for addr in [a, b, c] {
        assert_eq!(served_to(addr, "both.test", false).as_deref(), Some(&*ecdsa.der), "{addr}");
        assert_eq!(served_to(addr, "both.test", true).as_deref(), Some(&*rsa.der), "{addr} RSA only");
    }
    assert_eq!(served_to(c, "other.test", false).as_deref(), Some(&*ecdsa.der), "the best default");
    assert_eq!(served_to(c, "other.test", true).as_deref(), Some(&*rsa.der), "the RSA default");
    assert_eq!(served_to(a, "other.test", false).as_deref(), Some(&*rsa.der), "the only default");
}

#[test]
fn t685_a_crt_list_changes_at_runtime() {
    let certs = ["a", "b", "new"].map(|n| Cert::new(&format!("{n}.own"), &[&format!("{n}.own")]));
    let [a, b, new] = &certs;
    let all = [("a", a), ("b", b), ("new", new)];
    let dir = Proxy::dir();
    let d = dir.display().to_string();
    std::fs::create_dir(dir.join("certs")).unwrap();
    std::fs::write(dir.join("certs/a.pem"), a.full()).unwrap();
    std::fs::write(dir.join("b.pem"), b.full()).unwrap();
    std::fs::write(dir.join("l"), format!("# one\n{d}/certs/a.pem\n{d}/b.pem b.test !x.b.test *.b.test\n{d}/b.pem b2.test\n")).unwrap();
    let (one, strict, of_dir) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let p = Proxy::start(
        dir,
        "  crt-base {d}\n",
        &format!(
            "frontend f1\n  bind {one} ssl crt-list {{d}}/l\n{OK}\
             frontend f2\n  bind {strict} ssl strict-sni crt-list {{d}}/l\n{OK}\
             frontend f3\n  bind {of_dir} ssl crt {{d}}/certs/\n{OK}"
        ),
        of_dir,
    );
    assert_eq!(p.cli("show ssl crt-list"), "{d}/certs\n{d}/l\n\n");
    assert_eq!(p.cli("show ssl crt-list {d}/l//"), "# {d}/l\n{d}/certs/a.pem\n{d}/b.pem b.test !x.b.test *.b.test\n{d}/b.pem b2.test\n\n");
    assert_eq!(p.cli("show ssl crt-list -n {d}/l"), "# {d}/l\n{d}/certs/a.pem:2\n{d}/b.pem:3 b.test !x.b.test *.b.test\n{d}/b.pem:4 b2.test\n\n");
    assert_eq!(p.cli("show ssl crt-list -n {d}/certs"), "# {d}/certs\n{d}/certs/a.pem:0\n\n");
    assert_eq!(p.cli("show ssl crt-list -n"), "'show ssl crt-list -n' expects a filename or a directory\n\n");
    assert_eq!(p.cli("show ssl crt-list nope"), "didn't find the specified filename\n\n");

    let add = |line: &str| p.cli(&format!("add ssl crt-list {{d}}/l <<\n{line}\n"));
    // What is refused.
    assert_eq!(p.cli("add ssl crt-list"), "'add ssl crtlist' expects a filename and a certificate name\n\n");
    assert_eq!(p.cli("add ssl crt-list {d}/l"), "'add ssl crtlist' expects a filename and a certificate name\n\n");
    assert_eq!(p.cli("add ssl crt-list nope new.pem"), "Can't edit the crt-list: crt-list 'nope' does not exist!\n\n");
    assert_eq!(p.cli("add ssl crt-list {d}/l new.pem"), "Can't edit the crt-list: certificate '{d}/new.pem' does not exist!\n\n");
    assert_eq!(add("b.pem x\nb.pem y"), "Can't edit the crt-list: only one line of payload is supported!\n\n");
    assert_eq!(add("b.pem [ ["), "Can't edit the crt-list: parsing [CLI:1]: too many '['\n\n");
    assert_eq!(p.cli("new ssl cert {d}/new.pem"), "New empty certificate store '{d}/new.pem'!\n\n");
    assert_eq!(add("new.pem x.test"), "Can't edit the crt-list: certificate '{d}/new.pem' is empty!\n\n");

    // One without its key cannot be served, and the list stays as it was.
    assert_eq!(p.cli("new ssl cert {d}/nokey.pem"), "New empty certificate store '{d}/nokey.pem'!\n\n");
    p.set("{d}/nokey.pem", &new.pem);
    assert_eq!(p.cli("commit ssl cert {d}/nokey.pem"), "Committing {d}/nokey.pem\nSuccess!\n\n");
    let failed = add("nokey.pem x.test");
    assert!(failed.starts_with("Inserting certificate '{d}/nokey.pem' in crt-list '{d}/l'") && failed.ends_with("Failed!\n\n"), "{failed}");
    assert!(failed.contains("unable to load SSL private key into SSL Context '{d}/nokey.pem'"), "{failed}");
    assert!(!p.cli("show ssl crt-list {d}/l").contains("nokey"));

    // A certificate the binds never had, from the runtime only.
    assert!(p.set("{d}/new.pem", &new.full()).starts_with("Transaction created"));
    assert_eq!(p.cli("commit ssl cert {d}/new.pem"), "Committing {d}/new.pem\nSuccess!\n\n");
    assert_eq!(served(strict, "new.test", &all), None);
    assert_eq!(add("new.pem new.test *.new.test"), "Inserting certificate '{d}/new.pem' in crt-list '{d}/l'..\nSuccess!\n\n");
    assert_eq!(p.cli("add ssl crt-list {d}/l {d}/new.pem"), "Inserting certificate '{d}/new.pem' in crt-list '{d}/l'..\nSuccess!\n\n");
    assert_eq!(
        p.cli("show ssl crt-list -n {d}/l"),
        "# {d}/l\n{d}/certs/a.pem:2\n{d}/b.pem:3 b.test !x.b.test *.b.test\n{d}/b.pem:4 b2.test\n{d}/new.pem:5 new.test *.new.test\n{d}/new.pem:6\n\n"
    );
    for (addr, sni, want) in [
        (one, "x.new.test", Some("new")),
        (one, "else.test", Some("a")),
        (strict, "new.test", Some("new")),
        (strict, "new.own", Some("new")),
        (strict, "x.b.test", None),
        (of_dir, "new.test", Some("a")),
    ] {
        assert_eq!(served(addr, sni, &all), want, "{sni} on {addr}");
    }
    assert!(p.cli("show ssl cert {d}/new.pem").contains("Status: Used\n"));
    assert_eq!(p.cli("del ssl cert {d}/new.pem"), "Can't remove the certificate: certificate '{d}/new.pem' in use, can't be deleted!\n\n");

    // A commit reaches what was added.
    p.renew("{d}/new.pem", &b.full());
    assert_eq!(served(strict, "new.test", &all), Some("b"));
    p.renew("{d}/new.pem", &new.full());

    // A directory takes a certificate, once, without filters.
    let dir_add = |line: &str| p.cli(&format!("add ssl crt-list {{d}}/certs/ <<\n{line}\n"));
    assert_eq!(dir_add("new.pem x.test"), "Can't edit the crt-list: this is a directory, SSL configuration, crt-store keywords and filters are not allowed\n\n");
    assert_eq!(dir_add("new.pem"), "Inserting certificate '{d}/new.pem' in crt-list '{d}/certs'.\nSuccess!\n\n");
    assert_eq!(dir_add("new.pem"), "Can't edit the crt-list: file already exists in this directory!\n\n");
    assert_eq!(served(of_dir, "new.own", &all), Some("new"));

    let del = |crt: &str| p.cli(&format!("del ssl crt-list {{d}}/l {crt}"));
    assert_eq!(p.cli("del ssl crt-list {d}/l"), "'del ssl crtlist' expects a filename and a certificate name\n\n");
    assert_eq!(p.cli("del ssl crt-list nope {d}/b.pem"), "Can't delete the entry: crt-list 'nope' does not exist!\n\n");
    assert_eq!(del("{d}/none.pem"), "Can't delete the entry: certificate '{d}/none.pem' does not exist!\n\n");
    assert_eq!(p.cli("del ssl crt-list {d}/certs {d}/b.pem"), "Can't delete the entry: certificate '{d}/b.pem' can't be found in crt-list '{d}/certs'!\n\n");
    let several = del("{d}/new.pem");
    assert!(several.starts_with("Can't delete the entry: found the certificate '{d}/new.pem' in several entries, please specify a line number preceded by colons ("), "{several}");
    let wrong = del("{d}/new.pem:9");
    assert!(wrong.starts_with("Can't delete the entry: found a certificate '{d}/new.pem' but the line number is incorrect, please specify a correct line number preceded by colons ("), "{wrong}");
    assert!(several.contains('5') && several.contains('6') && wrong.contains('5') && wrong.contains('6'));
    let default = del("{d}/certs/a.pem");
    assert!(default.starts_with("Can't delete the entry: certificate '{d}/certs/a.pem' cannot be deleted, it is used as default certificate by the following frontends:\n\t- {d}/c.cfg:"), "{default}");
    assert_eq!(default.lines().filter(|l| l.contains("c.cfg")).count(), 1, "not the strict-sni one: {default}");

    assert_eq!(del("{d}/new.pem:5"), "Entry '{d}/new.pem' deleted in crtlist '{d}/l'!\n\n");
    assert_eq!(served(strict, "new.test", &all), None);
    assert_eq!(served(strict, "new.own", &all), Some("new"), "the other line stays");
    assert_eq!(del("{d}/new.pem"), "Entry '{d}/new.pem' deleted in crtlist '{d}/l'!\n\n");
    assert_eq!(served(strict, "new.own", &all), None);
    assert_eq!(p.cli("del ssl crt-list {d}/certs {d}/new.pem"), "Entry '{d}/new.pem' deleted in crtlist '{d}/certs'!\n\n");
    // Nothing uses it now.
    assert_eq!(p.cli("del ssl cert {d}/new.pem"), "Certificate '{d}/new.pem' deleted!\n\n");
    assert_eq!(p.cli("add ssl crt-list {d}/l {d}/new.pem"), "Can't edit the crt-list: certificate '{d}/new.pem' does not exist!\n\n");
}

/// `crt-base` is for a `default-crt` as for a `crt`.
#[test]
fn t685_a_default_crt_is_under_the_crt_base() {
    let (a, b) = (Cert::new("a.own", &["a.own"]), Cert::new("b.own", &["b.own"]));
    let dir = Proxy::dir();
    std::fs::write(dir.join("a.pem"), a.full()).unwrap();
    std::fs::write(dir.join("b.pem"), b.full()).unwrap();
    let addr = common::reserve_addr();
    let _p = Proxy::start(dir, "  crt-base {d}\n", &format!("frontend f1\n  bind {addr} ssl default-crt b.pem crt a.pem\n{OK}"), addr);
    assert_eq!(served(addr, "else.test", &[("a", &a), ("b", &b)]), Some("b"));
    assert_eq!(served(addr, "a.own", &[("a", &a), ("b", &b)]), Some("a"));
}

/// A `strict-sni` bind may start with an empty list, and gets its first certificate at runtime.
#[test]
fn t685_a_strict_sni_bind_starts_with_an_empty_list() {
    let cert = Cert::new("a.own", &["a.own"]);
    let all = [("a", &cert)];
    let dir = Proxy::dir();
    std::fs::write(dir.join("l"), "# nothing yet\n").unwrap();
    std::fs::write(dir.join("a.pem"), cert.full()).unwrap();
    let addr = common::reserve_addr();
    let p = Proxy::start(dir, "", &format!("frontend f1\n  bind {addr} ssl strict-sni crt-list {{d}}/l\n{OK}"), addr);
    assert_eq!(served(addr, "a.own", &all), None);
    p.cli("new ssl cert {d}/a.pem");
    p.set("{d}/a.pem", &cert.full());
    p.cli("commit ssl cert {d}/a.pem");
    assert_eq!(p.cli("add ssl crt-list {d}/l {d}/a.pem"), "Inserting certificate '{d}/a.pem' in crt-list '{d}/l'.\nSuccess!\n\n");
    assert_eq!(served(addr, "a.own", &all), Some("a"));
}

/// Alcyon only: a swap of the crypto provider keeps what the runtime made of the list.
#[test]
fn t685_a_provider_swap_keeps_the_list_as_it_is() {
    if on_haproxy() {
        return;
    }
    let certs = ["a", "b", "new"].map(|n| Cert::new(&format!("{n}.own"), &[&format!("{n}.own")]));
    let [a, b, new] = &certs;
    let all = [("a", a), ("b", b), ("new", new)];
    let dir = Proxy::dir();
    let d = dir.display().to_string();
    std::fs::write(dir.join("a.pem"), a.full()).unwrap();
    std::fs::write(dir.join("b.pem"), b.full()).unwrap();
    std::fs::write(dir.join("l"), format!("{d}/a.pem\n{d}/b.pem\n")).unwrap();
    let addr = common::reserve_addr();
    let p = Proxy::start(dir, "", &format!("frontend f1\n  bind {addr} ssl strict-sni crt-list {{d}}/l\n{OK}"), addr);
    p.cli("new ssl cert {d}/new.pem");
    p.set("{d}/new.pem", &new.full());
    p.cli("commit ssl cert {d}/new.pem");
    p.cli("add ssl crt-list {d}/l {d}/new.pem");
    p.cli("del ssl crt-list {d}/l {d}/b.pem");
    for provider in ["ring-alcyon", "ring"] {
        let swapped = p.cli(&format!("set ssl crypto-provider {provider}"));
        assert!(swapped.contains(&format!("is now '{provider}'")), "{swapped}");
        for (sni, want) in [("a.own", Some("a")), ("b.own", None), ("new.own", Some("new"))] {
            assert_eq!(served(addr, sni, &all), want, "{sni} on {provider}");
        }
    }
}

/// What a client offering h2 and http/1.1 gets for `sni`: the ALPN, the version and the suite,
/// once a request was answered; `None` when it is refused. `auth`: its certificate.
fn settled(addr: SocketAddr, sni: &str, auth: Option<&Cert>) -> Option<String> {
    use rustls::pki_types::pem::PemObject;
    use std::io::{Read, Write};
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any));
    let mut cfg = match auth {
        Some(c) => cfg.with_client_auth_cert(vec![c.der.clone()], rustls::pki_types::PrivateKeyDer::from_pem_slice(c.key.as_bytes()).unwrap()).unwrap(),
        None => cfg.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from(sni.to_string()).unwrap()).unwrap();
    let tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"").ok()?;
    tls.flush().ok()?;
    let alpn = tls.conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
    // HTTP/2: the server's SETTINGS come unasked; else a request.
    tls.write_all(if alpn == "h2" { b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0" } else { b"GET / HTTP/1.1\r\nHost: t\r\n\r\n" }).ok()?;
    let n = tls.read(&mut [0; 256]).ok()?;
    let version = if tls.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_2) { "1.2" } else { "1.3" };
    (n > 0).then(|| format!("{alpn} {version} {:?}", tls.conn.negotiated_cipher_suite().unwrap().suite()))
}

/// The options in brackets are the ones of the names of that line, whatever the bind and the
/// other lines say.
#[test]
fn t685_the_options_of_a_line_are_for_its_names() {
    let (one, client, stranger) = (Cert::new("one.own", &["one.own"]), Cert::new("client", &["client"]), Cert::new("stranger", &["stranger"]));
    let dir = Proxy::dir();
    let d = dir.display().to_string();
    std::fs::write(dir.join("one.pem"), one.full()).unwrap();
    std::fs::write(dir.join("ca.pem"), &client.pem).unwrap();
    std::fs::write(
        dir.join("l"),
        format!(
            "{d}/one.pem\n\
             {d}/one.pem [alpn http/1.1] h1.test\n\
             {d}/one.pem [no-alpn] none.test\n\
             {d}/one.pem [ssl-max-ver TLSv1.2 ciphers ECDHE-ECDSA-AES256-GCM-SHA384] old.test\n\
             {d}/one.pem [ciphersuites TLS_AES_128_GCM_SHA256 ssl-min-ver TLSv1.3] suite.test\n\
             {d}/one.pem [ca-file ca.pem verify required] auth.test\n\
             {d}/one.pem [alpn http/1.1] h1too.test\n"
        ),
    )
    .unwrap();
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let p = Proxy::start(
        dir,
        "  ca-base {d}\n",
        &format!(
            "frontend f1\n  bind {a} ssl alpn h2,http/1.1 crt-list {{d}}/l\n{OK}\
             frontend f2\n  bind {b} ssl crt {{d}}/one.pem verify required ca-file {{d}}/ca.pem crt-list {{d}}/l\n{OK}"
        ),
        b,
    );
    let got = |addr, sni: &str| settled(addr, sni, None).unwrap_or_default();
    assert!(got(a, "one.own").starts_with("h2 1.3 "), "{}", got(a, "one.own"));
    for sni in ["h1.test", "h1too.test"] {
        assert!(got(a, sni).starts_with("http/1.1 1.3 "), "{sni}: {}", got(a, sni));
    }
    assert!(got(a, "none.test").starts_with(" 1.3 "), "{}", got(a, "none.test"));
    assert_eq!(got(a, "old.test"), "h2 1.2 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");
    assert_eq!(got(a, "suite.test"), "h2 1.3 TLS13_AES_128_GCM_SHA256");
    assert_eq!(settled(a, "auth.test", None), None);
    assert_eq!(settled(a, "auth.test", Some(&stranger)), None);
    assert!(settled(a, "auth.test", Some(&client)).is_some());
    // Without a `verify` of its own a line has the bind's.
    assert_eq!(settled(b, "h1.test", None), None);
    assert!(settled(b, "h1.test", Some(&client)).is_some_and(|s| s.starts_with("http/1.1 1.3")));

    // HAProxy leaves a NUL behind the protocols.
    assert_eq!(
        p.cli("show ssl crt-list {d}/l").replace('\0', ""),
        "# {d}/l\n{d}/one.pem\n{d}/one.pem [alpn http/1.1] h1.test\n{d}/one.pem [no-alpn] none.test\n\
         {d}/one.pem [ciphers ECDHE-ECDSA-AES256-GCM-SHA384 ssl-max-ver TLSv1.2] old.test\n\
         {d}/one.pem [ciphersuites TLS_AES_128_GCM_SHA256 ssl-min-ver TLSv1.3] suite.test\n\
         {d}/one.pem [verify required ca-file {d}/ca.pem] auth.test\n{d}/one.pem [alpn http/1.1] h1too.test\n\n"
    );
    // Added with options; no file is read for that.
    let add = |line: &str| p.cli(&format!("add ssl crt-list {{d}}/l <<\n{line}\n"));
    let done = "Inserting certificate '{d}/one.pem' in crt-list '{d}/l'..\nSuccess!\n\n";
    assert_eq!(add("{d}/one.pem [verify none alpn http/1.1] free.test"), done);
    assert_eq!(add("{d}/one.pem [verify optional ca-file {d}/ca.pem no-alpn] may.test"), done);
    assert!(add("{d}/one.pem [ca-file {d}/one.pem] x.test").contains("unable to load {d}/one.pem"));
    assert!(add("{d}/one.pem [crl-file {d}/one.pem] x.test").contains("unable to load {d}/one.pem"));
    assert!(add("{d}/one.pem [nope] x.test").contains("parsing [CLI:1]: unknown ssl keyword nope"));
    assert!(add("{d}/one.pem [alpn] x.test").contains("parsing [CLI:1]: ssl args out of '[]' for alpn"));
    assert!(got(b, "free.test").starts_with("http/1.1 1.3 "), "{}", got(b, "free.test"));
    assert!(got(b, "may.test").starts_with(" 1.3 "), "{}", got(b, "may.test"));
    // A new certificate keeps them, and a line removed takes them along.
    p.renew("{d}/one.pem", &stranger.full());
    assert!(got(a, "h1.test").starts_with("http/1.1 1.3 "), "{}", got(a, "h1.test"));
    assert_eq!(p.cli("del ssl crt-list {d}/l {d}/one.pem:2"), "Entry '{d}/one.pem' deleted in crtlist '{d}/l'!\n\n");
    assert!(got(a, "h1.test").starts_with("h2 1.3 "), "{}", got(a, "h1.test"));
    assert!(got(a, "h1too.test").starts_with("http/1.1 1.3 "), "{}", got(a, "h1too.test"));
}

/// Alcyon only: a swap of the crypto provider keeps the options, those added at runtime too.
#[test]
fn t685_a_provider_swap_keeps_the_options() {
    if on_haproxy() {
        return;
    }
    let cert = Cert::new("a.own", &["a.own"]);
    let dir = Proxy::dir();
    let d = dir.display().to_string();
    std::fs::write(dir.join("a.pem"), cert.full()).unwrap();
    std::fs::write(dir.join("l"), format!("{d}/a.pem\n{d}/a.pem [alpn http/1.1] h1.test\n")).unwrap();
    let addr = common::reserve_addr();
    let p = Proxy::start(dir, "", &format!("frontend f1\n  bind {addr} ssl crt-list {{d}}/l\n{OK}"), addr);
    assert!(p.cli("add ssl crt-list {d}/l <<\n{d}/a.pem [no-alpn] none.test\n").contains("Success!"));
    for provider in ["ring-alcyon", "ring"] {
        assert!(p.cli(&format!("set ssl crypto-provider {provider}")).contains(&format!("is now '{provider}'")));
        for (sni, want) in [("a.own", "h2 1.3 "), ("h1.test", "http/1.1 1.3 "), ("none.test", " 1.3 ")] {
            let got = settled(addr, sni, None).unwrap_or_default();
            assert!(got.starts_with(want), "{sni} on {provider}: {got}");
        }
    }
}

/// Alcyon only: what the options cannot do here is refused, not dropped.
#[test]
fn t685_options_alcyon_does_not_have_are_refused() {
    if on_haproxy() {
        return;
    }
    let (ok, text) = check("", "{d}/a.pem [sigalgs RSA+SHA256]\n");
    assert!(!ok && text.contains("'crt-list' : parsing [{d}/l:1]: 'sigalgs' is not supported"), "{text}");
    let (ok, text) = check("", "{d}/a.pem [ssl-min-ver TLSv1.0]\n");
    assert!(!ok && text.contains("TLSv1.0' is not supported"), "{text}");
    let (ok, text) = check("  tune.ssl.cachesize 0\n", "{d}/a.pem [allow-0rtt]\n");
    assert!(!ok && text.contains("error processing line 1 in file '{d}/l' : 'allow-0rtt' needs the session cache"), "{text}");
    let (ok, text) = check("", "{d}/a.pem [allow-0rtt]\n");
    assert!(ok, "{text}");
}

/// Alcyon only: a swap of the crypto provider keeps a certificate that a list got from what
/// another bind has loaded, also an Ed25519 one.
#[test]
fn t685_a_provider_swap_keeps_what_came_from_another_bind() {
    if on_haproxy() {
        return;
    }
    let a = Cert::new("a.own", &["a.own"]);
    let other = Cert::over("other.own", &["other.own"], &rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap());
    let all = [("a", &a), ("other", &other)];
    let dir = Proxy::dir();
    let d = dir.display().to_string();
    std::fs::write(dir.join("a.pem"), a.full()).unwrap();
    std::fs::write(dir.join("other.pem"), other.full()).unwrap();
    for l in ["l1", "l3"] {
        std::fs::write(dir.join(l), format!("{d}/a.pem\n")).unwrap();
    }
    let addrs = [common::reserve_addr(), common::reserve_addr(), common::reserve_addr()];
    let [one, two, three] = addrs;
    let p = Proxy::start(
        dir,
        "",
        &format!(
            "frontend f1\n  bind {one} ssl crt-list {{d}}/l1\n{OK}\
             frontend f2\n  bind {two} ssl crt {{d}}/other.pem\n{OK}\
             frontend f3\n  bind {three} ssl crt-list {{d}}/l3\n{OK}"
        ),
        three,
    );
    for l in ["l1", "l3"] {
        let added = p.cli(&format!("add ssl crt-list {{d}}/{l} {{d}}/other.pem"));
        assert!(added.ends_with("Success!\n\n"), "{l}: {added}");
    }
    for provider in ["ring-alcyon", "ring"] {
        let swapped = p.cli(&format!("set ssl crypto-provider {provider}"));
        assert!(swapped.contains(&format!("is now '{provider}'")), "{swapped}");
        for addr in addrs {
            assert_eq!(served(addr, "other.own", &all), Some("other"), "{addr} on {provider}");
        }
        assert_eq!(served(one, "a.own", &all), Some("a"), "{provider}");
    }
}
