// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl-load-extra-files` and `ssl-load-extra-del-ext`: when a `crt` PEM has no private key,
//! `HAProxy` looks for it in a second file next to it, `<crt>.key` (with
//! `ssl-load-extra-del-ext`, the `.crt` extension is removed first: `a.crt` -> `a.key`).
//! `ssl-load-extra-files` chooses which extra files are looked for; `none` turns the `.key`
//! lookup off. Measured on `HAProxy` 3.5-dev11 with `haproxy -c` (11-29):
//!
//! | #  | `<global>`                  | `<crt>`   | rc | text |
//! |----|-----------------------------|-----------|----|------|
//! | K1 | (none)                      | a.crt     | 0  | |
//! | K2 | (none)                      | b.crt     | 1  | `No Private Key found in '<dir>/b.crt.key'.` |
//! | K3 | (none)                      | c.crt     | 1  | `inconsistencies between private key and certificate loaded '<dir>/c.crt'.` |
//! | K4 | (none)                      | full.pem  | 0  | (the key in the PEM wins; `full.pem.key` is not read) |
//! | K5 | (none)                      | e.crt     | 1  | (any text) |
//! | D1 | `ssl-load-extra-del-ext`    | b.crt     | 0  | |
//! | D2 | `ssl-load-extra-del-ext`    | a.crt     | 1  | `No Private Key found in '<dir>/a.key'.` |
//! | D3 | `ssl-load-extra-del-ext foo`| a.crt     | 1  | same as D2 (the extra argument is ignored) |
//! | X1 | `ssl-load-extra-files none` | a.crt     | 1  | `No Private Key found in '<dir>/a.crt'.` |
//! | X2 | `ssl-load-extra-files key`  | a.crt     | 0  | |
//! | X3 | `ssl-load-extra-files all`  | a.crt     | 0  | |
//! | X4 | `ssl-load-extra-files bundle`| a.crt    | 1  | as X1 (`key` is not in the list) |
//! | X5 | `ssl-load-extra-files none` | full.pem  | 0  | |
//! | L1 | `ssl-load-extra-files foo`  | a.crt     | 1  | `'ssl-load-extra-files' expects one or multiple arguments (none, all, bundle, sctl, ocsp, issuer).` |
//! | L2 | `ssl-load-extra-files`      | a.crt     | 1  | same as L1 |
//! | O1 | (none), `full.pem.ocsp` present | full.pem | 0 | a `[WARNING]` naming `<dir>/full.pem.ocsp` (Alcyon: not loaded) |
//! | O2 | `ssl-load-extra-files none`, `full.pem.ocsp` present | full.pem | 0 | nothing about `ocsp` |
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use std::io::Write;
use std::path::Path;
use std::process::Command;

const DEFAULTS: &str = "defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n";

/// The files `HAProxy` checks in for the extra-file lookup, all built from one certificate
/// (`main`) and one different key (`other`):
///
/// * `a.crt` (cert only) with `a.crt.key` (its key);
/// * `b.crt` (cert only) with `b.key`;
/// * `c.crt` (cert only) with `c.crt.key` holding a *different* key;
/// * `full.pem` (cert and key) with `full.pem.key` holding the different key;
/// * `e.crt` (cert only) with `e.crt.key` containing `garbage`.
fn extra_files_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    let main = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("main cert");
    let other = rcgen::generate_simple_self_signed(vec!["other".to_string()]).expect("other key");
    let main_cert = main.cert.pem();
    let main_key = main.key_pair.serialize_pem();
    let other_key = other.key_pair.serialize_pem();
    let w = |name: &str, data: &str| std::fs::write(dir.path().join(name), data).expect("write");
    w("a.crt", &main_cert);
    w("a.crt.key", &main_key);
    w("b.crt", &main_cert);
    w("b.key", &main_key);
    w("c.crt", &main_cert);
    w("c.crt.key", &other_key);
    w("full.pem", &format!("{}{}", main_cert, main_key));
    w("full.pem.key", &other_key);
    w("e.crt", &main_cert);
    w("e.crt.key", "garbage\n");
    dir
}

/// Runs the binary (the oracle when `T281_ORACLE` is set) with `-c -f <cfg>` and returns the
/// exit code and the combined output.
fn check(cfg: &str) -> (Option<i32>, String) {
    let mut f = tempfile::NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin).arg("-c").arg("-f").arg(f.path()).output().expect("run");
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code(), output)
}

/// A `frontend` that binds `127.0.0.1:18090` over TLS with the given `crt`.
fn fe(crt: &str) -> String {
    format!("frontend f\n  bind 127.0.0.1:18090 ssl crt {}\n  http-request return status 200\n", crt)
}

/// The global section with the given extra-file keyword line (empty when `None`).
fn global(line: Option<&str>) -> String {
    let mut s = String::from("global\n");
    if let Some(line) = line {
        s.push_str(&format!("  {}\n", line));
    }
    s
}

fn run(global_line: Option<&str>, crt: &str) -> (Option<i32>, String) {
    check(&format!("{}{}{}", global(global_line), DEFAULTS, fe(crt)))
}

#[test]
fn k1_key_in_crt_key_file() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(None, &format!("{d}/a.crt"));
    assert_eq!(c, Some(0), "{o}");
}

#[test]
fn k2_no_key_looks_in_crt_key() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(None, &format!("{d}/b.crt"));
    assert_ne!(c, Some(0), "{o}");
    // Without `ssl-load-extra-del-ext` the lookup is for `<crt>.key`.
    assert!(o.contains("b.crt.key"), "{o}");
}

#[test]
fn k3_mismatched_key_in_crt_key() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(None, &format!("{d}/c.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("inconsistencies between private key and certificate"), "{o}");
}

#[test]
fn k4_key_in_pem_wins() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(None, &format!("{d}/full.pem"));
    assert_eq!(c, Some(0), "{o}");
}

#[test]
fn k5_garbage_key_file() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(None, &format!("{d}/e.crt"));
    assert_ne!(c, Some(0), "{o}");
}

#[test]
fn d1_del_ext_uses_b_key() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-del-ext"), &format!("{d}/b.crt"));
    assert_eq!(c, Some(0), "{o}");
}

#[test]
fn d2_del_ext_looks_in_a_key() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-del-ext"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    // With `ssl-load-extra-del-ext` the `.crt` extension is removed: `a.crt` -> `a.key`.
    assert!(o.contains("a.key"), "{o}");
    assert!(!o.contains("a.crt.key"), "{o}");
}

#[test]
fn d3_del_ext_ignores_extra_argument() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-del-ext foo"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("a.key"), "{o}");
    assert!(!o.contains("a.crt.key"), "{o}");
}

#[test]
fn x1_none_disables_key_lookup() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files none"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    // The key lookup is off, so the error names the crt, not the key file.
    assert!(o.contains("a.crt"), "{o}");
    assert!(!o.contains("a.crt.key"), "{o}");
}

#[test]
fn x2_key_enables_key_lookup() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files key"), &format!("{d}/a.crt"));
    assert_eq!(c, Some(0), "{o}");
}

#[test]
fn x3_all_enables_key_lookup() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files all"), &format!("{d}/a.crt"));
    assert_eq!(c, Some(0), "{o}");
}

#[test]
fn x4_bundle_does_not_enable_key_lookup() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files bundle"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("a.crt"), "{o}");
    assert!(!o.contains("a.crt.key"), "{o}");
}

#[test]
fn x5_none_with_key_in_pem() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files none"), &format!("{d}/full.pem"));
    assert_eq!(c, Some(0), "{o}");
}

#[test]
fn l1_extra_files_rejects_unknown_argument() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files foo"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(
        o.contains("expects one or multiple arguments (none, all, bundle, sctl, ocsp, issuer)"),
        "{o}"
    );
}

#[test]
fn l2_extra_files_requires_argument() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(
        o.contains("expects one or multiple arguments (none, all, bundle, sctl, ocsp, issuer)"),
        "{o}"
    );
}

#[test]
fn x6_sctl_ocsp_issuer_no_key_lookup() {
    // `sctl`/`ocsp`/`issuer` are accepted (they name files Alcyon does not load) but they do not
    // enable the `.key` lookup, so `a.crt` still fails without its key -- same as `none`.
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files sctl ocsp issuer"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("a.crt"), "{o}");
    assert!(!o.contains("a.crt.key"), "{o}");
}

#[test]
fn x7_none_after_key_rejected() {
    // `none` and `all` can only be used alone.
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files key none"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("can be only used alone"), "{o}");
}

#[test]
fn x8_all_after_key_rejected() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files key all"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("can be only used alone"), "{o}");
}

#[test]
fn x9_none_before_key_rejected() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run(Some("ssl-load-extra-files none key"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("can be only used alone"), "{o}");
}

/// A `backend` whose only server talks TLS with the given `crt`, with no client-CA check
/// (`verify none`) so the only thing that can fail is the certificate/key load. In `HAProxy`
/// the `server ... ssl crt` line goes through the same extra-file lookup as `bind ... ssl crt`.
fn be(crt: &str) -> String {
    format!("backend be\n  server s1 127.0.0.1:8080 ssl crt {} verify none\n", crt)
}

/// Run the binary with the global keyword line and the given backend.
fn run_be(global_line: Option<&str>, crt: &str) -> (Option<i32>, String) {
    check(&format!("{}{}{}", global(global_line), DEFAULTS, be(crt)))
}

#[test]
fn s1_server_ssl_crt_key_default_all() {
    // Default (`all`) enables the `.key` lookup on a server: `a.crt` + `a.crt.key` loads.
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run_be(None, &format!("{d}/a.crt"));
    assert_eq!(c, Some(0), "{o}");
}

#[test]
fn s2_server_ssl_crt_no_key_none() {
    // With `ssl-load-extra-files none` the `.key` lookup is off for a server too.
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run_be(Some("ssl-load-extra-files none"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("a.crt"), "{o}");
    assert!(!o.contains("a.crt.key"), "{o}");
}

/// A `listen` whose bind and server both talk TLS with the given `crt` (`verify none` so the
/// only thing that can fail is the certificate/key load).
fn ln(crt: &str) -> String {
    format!(
        "listen ls\n  bind 127.0.0.1:18091 ssl crt {}\n  server s1 127.0.0.1:8080 ssl crt {} verify none\n",
        crt, crt
    )
}

/// Run the binary with the global keyword line and the given listen.
fn run_ln(global_line: Option<&str>, crt: &str) -> (Option<i32>, String) {
    check(&format!("{}{}{}", global(global_line), DEFAULTS, ln(crt)))
}

#[test]
fn s3_listen_ssl_crt_no_key_none() {
    // The keyword reaches the bind and server of a `listen` too.
    let dir = extra_files_dir();
    let d = dir.path().display();
    let (c, o) = run_ln(Some("ssl-load-extra-files none"), &format!("{d}/a.crt"));
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("a.crt"), "{o}");
    assert!(!o.contains("a.crt.key"), "{o}");
}

/// O1: an OCSP response next to the certificate (`<crt>.ocsp`) is named in a load warning.
/// `HAProxy` loads it (here it cannot use it: no issuer, so it warns too); Alcyon does not staple
/// OCSP responses and says that it ignores the file (`docs/differences.md`).
#[test]
fn o1_ocsp_file_is_warned_about() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    std::fs::write(dir.path().join("full.pem.ocsp"), "garbage\n").expect("ocsp");
    let (c, o) = run(None, &format!("{d}/full.pem"));
    assert_eq!(c, Some(0), "{o}");
    assert!(o.contains("[WARNING]") && o.contains(&format!("{d}/full.pem.ocsp")), "{o}");
}

/// O2: with `ssl-load-extra-files none` the `.ocsp` file is not looked for, so nothing names it.
#[test]
fn o2_none_does_not_look_for_ocsp() {
    let dir = extra_files_dir();
    let d = dir.path().display();
    std::fs::write(dir.path().join("full.pem.ocsp"), "garbage\n").expect("ocsp");
    let (c, o) = run(Some("ssl-load-extra-files none"), &format!("{d}/full.pem"));
    assert_eq!(c, Some(0), "{o}");
    assert!(!o.contains("ocsp"), "{o}");
}
