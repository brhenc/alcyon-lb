// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T281: `show ssl ca-file` and `show ssl ca-file <file>[:<index>]`
//!
//! Mirrors the HAProxy 3.5-dev `show ssl ca-file` command. The CA files are generated with
//! `openssl` in a temporary directory; the per-certificate values (serial, dates, SHA-1
//! fingerprint) are computed from those files and compared against the CLI answer.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Alcyon(Child, PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Run `openssl <args>` and return its stdout, panicking on a non-zero exit.
fn openssl(args: &[&str]) -> String {
    let out = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl")
        .wait_with_output()
        .expect("wait openssl");
    assert!(
        out.status.success(),
        "openssl {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A self-signed RSA 2048 certificate and key; the key is appended to the certificate so the
/// single file can be used as a `crt` for a bind.
fn gen_rsa_cert(dir: &Path, name: &str, subj: &str) -> PathBuf {
    let cert = dir.join(name);
    let key = dir.join(format!("{name}.key"));
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
            "-days", "365", "-subj", subj,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl")
        .wait_with_output()
        .expect("wait openssl");
    assert!(
        out.status.success(),
        "openssl req {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Merge the key into the certificate so the file serves as a `crt`.
    let mut cert_data = std::fs::read(&cert).unwrap();
    let key_data = std::fs::read(&key).unwrap();
    cert_data.extend_from_slice(&key_data);
    std::fs::write(&cert, cert_data).unwrap();
    cert
}

/// A self-signed EC P-256 certificate.
fn gen_ec_cert(dir: &Path, name: &str, subj: &str) -> PathBuf {
    let cert = dir.join(name);
    let key = dir.join(format!("{name}.key"));
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
            "-days", "365", "-subj", subj,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl")
        .wait_with_output()
        .expect("wait openssl");
    assert!(
        out.status.success(),
        "openssl req {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    cert
}

/// The values HAProxy prints for a certificate, computed from the PEM file with `openssl`.
struct CertInfo {
    serial: String,
    not_before: String,
    not_after: String,
    fp: String,
}

fn cert_info(path: &Path) -> CertInfo {
    // `openssl x509 -noout -serial` prints `serial=<hex>\n`.
    let serial = openssl(&["x509", "-noout", "-serial", "-in", path.to_str().unwrap()])
        .trim()
        .trim_start_matches("serial=")
        .to_uppercase()
        .replace(':', "");
    let dates = openssl(&["x509", "-noout", "-dates", "-in", path.to_str().unwrap()]);
    let mut not_before = String::new();
    let mut not_after = String::new();
    for line in dates.lines() {
        if let Some(v) = line.strip_prefix("notBefore=") {
            not_before = v.to_string();
        } else if let Some(v) = line.strip_prefix("notAfter=") {
            not_after = v.to_string();
        }
    }
    // `openssl x509 -noout -fingerprint -sha1` prints `sha1 Fingerprint=<hex with colons>\n`.
    let fp = openssl(&["x509", "-noout", "-fingerprint", "-sha1", "-in", path.to_str().unwrap()])
        .trim()
        .trim_start_matches("sha1 Fingerprint=")
        .to_uppercase()
        .replace(':', "");
    CertInfo { serial, not_before, not_after, fp }
}

/// The eight detail lines of one certificate (`Serial:` through `Issuer:`), in HAProxy's order.
fn cert_fields(info: &CertInfo, algo: &str, subject: &str, issuer: &str) -> String {
    format!(
        "Serial: {serial}\n\
         notBefore: {not_before}\n\
         notAfter: {not_after}\n\
         Subject Alternative Name: \n\
         Algorithm: {algo}\n\
         SHA1 FingerPrint: {fp}\n\
         Subject: {subject}\n\
         Issuer: {issuer}\n",
        serial = info.serial,
        not_before = info.not_before,
        not_after = info.not_after,
        fp = info.fp,
    )
}

/// The detail block for one CA file: header, then each certificate (each preceded by a
/// single-space line) in the requested order.
fn cafile_detail(
    path: &str,
    status: &str,
    certs: &[(&CertInfo, &str, &str, &str)], // (info, algo, subject, issuer)
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Filename: {path}\n"));
    out.push_str(&format!("Status: {status}\n"));
    for (i, (info, algo, subject, issuer)) in certs.iter().enumerate() {
        out.push(' ');
        out.push('\n');
        out.push_str(&format!("Certificate #{}:\n", i + 1));
        out.push_str(&cert_fields(info, algo, subject, issuer));
    }
    // The CLI sends the content, then `finish_raw` + `close_command` each append a newline,
    // so a non-empty answer ends with two newlines.
    out.push('\n');
    out
}

struct Env {
    ca1: String,
    two: String,
    bundle: String,
    crt: String,
    sock: String,
}

fn start() -> (Alcyon, Env) {
    start_with("server s2 127.0.0.1:{port2} ssl ca-file {bundle} verify required\n")
}

/// [`start`] with the backend's server lines (`{port2}` and `{bundle}` replaced).
fn start_with(servers: &str) -> (Alcyon, Env) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "qh-sslcafile-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let certs_dir = dir.join("certs");
    std::fs::create_dir_all(&certs_dir).unwrap();

    let sock = dir.join("cli.sock").display().to_string();

    // The bind's certificate (server cert + key), and the CA files.
    let crt = gen_rsa_cert(&certs_dir, "crt", "/CN=server");
    let ca1 = gen_rsa_cert(&certs_dir, "ca1", "/CN=t");
    let two = gen_ec_cert(&certs_dir, "two", "/CN=two");
    let bundle = certs_dir.join("bundle.crt");
    let mut ca1_data = std::fs::read(&ca1).unwrap();
    let two_data = std::fs::read(&two).unwrap();
    ca1_data.extend_from_slice(&two_data);
    std::fs::write(&bundle, ca1_data).unwrap();

    let port = common::reserve_port();
    let port2 = common::reserve_port();
    let cfg = format!(
        "global\n  stats socket {sock} level admin\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{port} ssl crt {} ca-file {} verify optional\n  default_backend b\n\
         backend b\n  {}",
        crt.display(),
        ca1.display(),
        servers.replace("{port2}", &port2.to_string()).replace("{bundle}", &bundle.display().to_string()),
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();

    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let alcyon = Alcyon(child, dir);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    assert!(common::wait_listening(addr), "did not listen on {addr}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }

    (
        alcyon,
        Env {
            ca1: ca1.to_string_lossy().into_owned(),
            two: two.to_string_lossy().into_owned(),
            bundle: bundle.to_string_lossy().into_owned(),
            crt: crt.to_string_lossy().into_owned(),
            sock,
        },
    )
}

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

// A1: list of CA files.
#[test]
fn a1_list() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, "show ssl ca-file");
    // Sorted by path (`bundle.crt` < `ca1.crt`), then the `@system-ca` pseudo-entry last.
    let expected = format!(
        "# filename\n{} - 2 certificate(s)\n{} - 1 certificate(s)\n@system-ca - 0 certificate(s)\n\n",
        e.bundle, e.ca1
    );
    assert_eq!(out, expected, "A1 list mismatch:\n{out:?}");
}

// A2: detail of a single-cert CA file used by a bind -> Status: Used.
#[test]
fn a2_bind_ca_file() {
    let (_alcyon, e) = start();
    let info = cert_info(Path::new(&e.ca1));
    let expected = cafile_detail(&e.ca1, "Used", &[(&info, "RSA2048", "/CN=t", "/CN=t")]);
    let out = cli(&e.sock, &format!("show ssl ca-file {}", e.ca1));
    assert_eq!(out, expected, "A2 mismatch:\n{out:?}");
}

// The order of the certificates inside a CA file is the oracle's X509_STORE iteration order,
// an OpenSSL internal: measured 2026-12-20 on 3.5-dev11, five certificates give a different
// order for each file order, sorted neither by file position, name nor subject hash. Alcyon
// lists them in file order. The tests that run on both compare the certificates as a set
// (review, C0217).

/// The header of a `show ssl ca-file <file>` answer and its certificate blocks, each without
/// its `Certificate #<n>:` line, checking that the blocks are numbered `first`, `first + 1`, ...
/// in turn (an indexed answer keeps the certificate's number, as `show_cafile_detail` does).
fn split_blocks(out: &str, first: usize) -> (String, Vec<String>) {
    let mut parts = out.split(" \nCertificate #");
    let header = parts.next().unwrap().to_string();
    let mut blocks = Vec::new();
    for (i, part) in parts.enumerate() {
        let (num, body) = part.split_once(":\n").unwrap();
        assert_eq!(num, (first + i).to_string(), "blocks numbered in turn:\n{out}");
        blocks.push(body.trim_end_matches('\n').to_string());
    }
    (header, blocks)
}

/// `split_blocks` with the blocks sorted, for comparing two answers as sets.
fn as_set(out: &str) -> (String, Vec<String>) {
    let (header, mut blocks) = split_blocks(out, 1);
    blocks.sort();
    (header, blocks)
}

// A3: detail of the two-certificate bundle used only by a server -> Status: Unused.
#[test]
fn a3_server_ca_file() {
    let (_alcyon, e) = start();
    let two = cert_info(Path::new(&e.two));
    let ca1 = cert_info(Path::new(&e.ca1));
    let expected = cafile_detail(&e.bundle, "Unused", &[
        (&ca1, "RSA2048", "/CN=t", "/CN=t"),
        (&two, "EC256", "/CN=two", "/CN=two"),
    ]);
    let out = cli(&e.sock, &format!("show ssl ca-file {}", e.bundle));
    assert_eq!(as_set(&out), as_set(&expected), "A3 mismatch:\n{out:?}");
}

// A4: on Alcyon, the bundle's certificates come in file order (CN=t, then CN=two). The
// oracle's order is its store's (see above), so this row is Alcyon's own.
#[test]
fn a4_alcyon_lists_in_file_order() {
    if std::env::var_os("T281_ORACLE").is_some() {
        return;
    }
    let (_alcyon, e) = start();
    let out = cli(&e.sock, &format!("show ssl ca-file {}", e.bundle));
    let (_, blocks) = split_blocks(&out, 1);
    assert_eq!(blocks.len(), 2, "A4:\n{out}");
    assert!(blocks[0].contains("Subject: /CN=t\n"), "A4: #1 should be CN=t, got:\n{out}");
    assert!(blocks[1].contains("Subject: /CN=two\n"), "A4: #2 should be CN=two, got:\n{out}");
}

// A5: an index shows only that certificate, the one the full answer numbers so.
#[test]
fn a5_indexed() {
    let (_alcyon, e) = start();
    let full = cli(&e.sock, &format!("show ssl ca-file {}", e.bundle));
    let (header, blocks) = split_blocks(&full, 1);
    assert_eq!(blocks.len(), 2, "A5: the bundle's two certificates, got:\n{full:?}");
    assert!(header.contains("Status: Unused"), "A5: status should be Unused, got:\n{full:?}");
    for (i, block) in blocks.iter().enumerate() {
        let out = cli(&e.sock, &format!("show ssl ca-file {}:{}", e.bundle, i + 1));
        let (h, b) = split_blocks(&out, i + 1);
        assert_eq!((h, b), (header.clone(), vec![block.clone()]), "A5 :{}:\n{out:?}", i + 1);
    }
}

// A6: index past the end -> empty answer.
#[test]
fn a6_index_past_end() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, &format!("show ssl ca-file {}:2", e.ca1));
    assert_eq!(out, "\n", "A6: expected empty, got:\n{out:?}");
}

// A7: invalid index (0 or non-numeric) -> error message.
#[test]
fn a7_invalid_index() {
    let (_alcyon, e) = start();
    let out0 = cli(&e.sock, &format!("show ssl ca-file {}:0", e.bundle));
    assert_eq!(out0, format!("wrong CA index after colons in '{}:0'!\n\n", e.bundle), "A7:0:\n{out0:?}");
    let outx = cli(&e.sock, &format!("show ssl ca-file {}:x", e.bundle));
    assert_eq!(outx, format!("wrong CA index after colons in '{}:x'!\n\n", e.bundle), "A7:x:\n{outx:?}");
}

// A8: a file that is not loaded -> Not found.
#[test]
fn a8_not_found() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, "show ssl ca-file /nope.pem");
    assert_eq!(out, "Can't display the CA file : Not found!\n\n", "A8:\n{out:?}");
}

// A9: @system-ca -> empty answer.
#[test]
fn a9_system_ca() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, "show ssl ca-file @system-ca");
    assert_eq!(out, "\n", "A9: expected empty, got:\n{out:?}");
}

// A10: `show ssl cert` is unchanged (must not regress to "Unknown command").
#[test]
fn a10_ssl_cert_unchanged() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, "show ssl cert");
    assert!(out.contains("# filename"), "A10: show ssl cert list, got:\n{out:?}");
    assert!(out.contains(&e.crt), "A10: crt listed, got:\n{out:?}");
    let out2 = cli(&e.sock, &format!("show ssl cert {}", e.crt));
    assert!(out2.contains(&format!("Filename: {}", e.crt)), "A10: show ssl cert detail, got:\n{out2:?}");
    assert!(!out2.contains("Unknown command"), "A10: unexpected unknown command, got:\n{out2:?}");
}

// Review (C0217), measured 2026-12-20 on 3.5-dev11: a server's ca-file is loaded and listed
// with `verify none` too, and `ca-file @system-ca` names the pseudo-entry, listed once.
#[test]
fn a1_lists_a_verify_none_server_ca_file_and_system_ca_once() {
    let (_alcyon, e) = start_with(
        "server s2 127.0.0.1:{port2} ssl ca-file {bundle} verify none\n  \
         server s3 127.0.0.1:{port2} ssl ca-file @system-ca verify required\n",
    );
    let out = cli(&e.sock, "show ssl ca-file");
    let want = format!(
        "# filename\n{} - 2 certificate(s)\n{} - 1 certificate(s)\n@system-ca - 0 certificate(s)\n\n",
        e.bundle, e.ca1
    );
    assert_eq!(out, want);
}
