// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Global `issuers-chain-path` and `ssl-skip-self-issued-ca` (T281).
//!
//! The two keywords change the certificate chain a `bind ... ssl crt` sends:
//! `issuers-chain-path <dir>` completes a chain that the PEM does not carry, from issuer
//! certificates kept in a directory (indexed by Subject Key Identifier); `ssl-skip-self-issued-ca`
//! leaves the self-issued root out of the chain.
//!
//! Every row below was measured on `HAProxy` 3.5-dev11 (`T281_ORACLE=<haproxy>` runs this file
//! against the oracle too):
//!
//! * C1-C4 (no keyword): the PEM's chain is sent as written.
//! * S1-S3 (`ssl-skip-self-issued-ca`): the self-issued root is dropped from the sent chain;
//!   S4: a self-signed leaf stays (it is the certificate, not part of the chain).
//! * I1-I6 (`issuers-chain-path`): a single-cert PEM gets the issuer's whole chain appended,
//!   unless the PEM already carries a chain or the issuer is not in the directory.
//! * L1-L4: config-check (`-c`) exit codes and messages.
//! * W1: an issuer file without a Subject Key Identifier is skipped with a warning and does
//!   not complete the chain.

use crate::common;

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct CertFiles {
    p_leaf: PathBuf,
    p_li: PathBuf,
    p_lir: PathBuf,
    p_l2r: PathBuf,
    dir: PathBuf,
    dir2: PathBuf,
    dir3: PathBuf,
    dir4: PathBuf,
}

fn write_pem(path: &Path, items: &[&str]) {
    let mut s = String::new();
    for item in items {
        s.push_str(item);
    }
    std::fs::write(path, s).expect("write pem");
}

/// Generates the root/intermediate/leaf/leaf2 certificates and the PEM bundles and issuer
/// directories used by the rows. Every certificate carries a Subject Key Identifier and an
/// Authority Key Identifier (the last, `dir4`, is the exception: it has no SKI, for W1).
fn make_certs(dir: &Path) -> CertFiles {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    // Root CA (self-signed).
    let mut root_p = CertificateParams::new(Vec::<String>::new()).expect("root params");
    root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_p.use_authority_key_identifier_extension = true;
    root_p.distinguished_name.push(DnType::CommonName, "Root");
    let root_k = KeyPair::generate().expect("root key");
    let root_c = root_p.self_signed(&root_k).expect("root cert");

    // Intermediate CA (signed by root).
    let mut inter_p = CertificateParams::new(Vec::<String>::new()).expect("inter params");
    inter_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inter_p.use_authority_key_identifier_extension = true;
    inter_p.distinguished_name.push(DnType::CommonName, "Inter");
    let inter_k = KeyPair::generate().expect("inter key");
    let inter_c = inter_p.signed_by(&inter_k, &root_c, &root_k).expect("inter cert");

    // Leaf (signed by the intermediate), SAN localhost.
    let mut leaf_p = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
    leaf_p.is_ca = IsCa::ExplicitNoCa;
    leaf_p.use_authority_key_identifier_extension = true;
    leaf_p.subject_alt_names.push(rcgen::SanType::DnsName("localhost".try_into().unwrap()));
    leaf_p.distinguished_name.push(DnType::CommonName, "leaf");
    let leaf_k = KeyPair::generate().expect("leaf key");
    let leaf_c = leaf_p.signed_by(&leaf_k, &inter_c, &inter_k).expect("leaf cert");

    // Leaf2 (signed by the root directly), SAN localhost.
    let mut leaf2_p = CertificateParams::new(Vec::<String>::new()).expect("leaf2 params");
    leaf2_p.is_ca = IsCa::ExplicitNoCa;
    leaf2_p.use_authority_key_identifier_extension = true;
    leaf2_p.subject_alt_names.push(rcgen::SanType::DnsName("localhost".try_into().unwrap()));
    leaf2_p.distinguished_name.push(DnType::CommonName, "leaf2");
    let leaf2_k = KeyPair::generate().expect("leaf2 key");
    let leaf2_c = leaf2_p.signed_by(&leaf2_k, &root_c, &root_k).expect("leaf2 cert");

    // An intermediate without a Subject Key Identifier (W1). `is_ca` left at its default
    // (`NoCa`) so rcgen writes no SKI; the SAN keeps the extension block non-empty so the
    // parser walks the extensions and finds no SKI among them.
    let mut noski_p = CertificateParams::new(Vec::<String>::new()).expect("noski params");
    noski_p.subject_alt_names.push(rcgen::SanType::DnsName("localhost".try_into().unwrap()));
    noski_p.distinguished_name.push(DnType::CommonName, "Inter");
    let noski_k = KeyPair::generate().expect("noski key");
    let noski_c = noski_p.signed_by(&noski_k, &root_c, &root_k).expect("noski cert");

    let p_leaf = dir.join("p-leaf.pem");
    let p_li = dir.join("p-li.pem");
    let p_lir = dir.join("p-lir.pem");
    let p_l2r = dir.join("p-l2r.pem");
    let dir1 = dir.join("dir");
    let dir2 = dir.join("dir2");
    let dir3 = dir.join("dir3");
    let dir4 = dir.join("dir4");
    for d in [&dir1, &dir2, &dir3, &dir4] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    // PEM bundles: certificate, key, then the chain in that order.
    write_pem(&p_leaf, &[leaf_c.pem().as_str(), leaf_k.serialize_pem().as_str()]);
    write_pem(&p_li, &[leaf_c.pem().as_str(), leaf_k.serialize_pem().as_str(), inter_c.pem().as_str()]);
    write_pem(
        &p_lir,
        &[leaf_c.pem().as_str(), leaf_k.serialize_pem().as_str(), inter_c.pem().as_str(), root_c.pem().as_str()],
    );
    write_pem(&p_l2r, &[leaf2_c.pem().as_str(), leaf2_k.serialize_pem().as_str(), root_c.pem().as_str()]);

    // Issuer directories.
    std::fs::write(dir1.join("int.crt"), inter_c.pem()).expect("int.crt");
    write_pem(&dir2.join("int-chain.crt"), &[inter_c.pem().as_str(), root_c.pem().as_str()]);
    std::fs::write(dir3.join("notca.crt"), leaf_c.pem()).expect("notca.crt");
    std::fs::write(dir4.join("int-noski.crt"), noski_c.pem()).expect("int-noski.crt");

    CertFiles { p_leaf, p_li, p_lir, p_l2r, dir: dir1, dir2, dir3, dir4 }
}

/// Runs `openssl s_client -showcerts` against `addr`, sends one `GET /`, and returns the
/// subjects of the certificates the server sent, in order.
fn s_client_chain(addr: SocketAddr) -> Vec<String> {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client")
        .arg("-connect")
        .arg(addr.to_string())
        .arg("-showcerts")
        .arg("-ign_eof");
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }
    let out = child.wait_with_output().expect("wait openssl s_client");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    let mut subjects = Vec::new();
    for line in combined.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Subject lines look like " 0 s:CN=leaf".
        if parts.len() >= 2
            && parts[0].chars().all(|c| c.is_ascii_digit())
            && parts[1].starts_with("s:CN=")
        {
            subjects.push(parts[1]["s:CN=".len()..].to_string());
        }
    }
    subjects
}

/// Starts a proxy with the given global lines and `crt` file on a reserved address, returns
/// the address, the child, the working dir and the stderr file; the caller must stop it.
fn start_proxy(global: &str, crt: &Path) -> (SocketAddr, Child, PathBuf, PathBuf) {
    let addr = common::reserve_addr();
    // Port-based: each test reserves a unique port, so the dir is unique per test and safe to
    // share in parallel. It must outlive the spawned child (the child reads the config at
    // startup), so it is a plain PathBuf that the caller removes, not a self-deleting TempDir.
    let dir = std::env::temp_dir().join(format!("alcyon-sslchain-{}-{}", std::process::id(), addr.port()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let cfg_path = dir.join("cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "global\n{}\n\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\nfrontend f\n  bind {} ssl crt {}\n  http-request return status 200\n",
            global, addr, crt.display()
        ),
    )
    .expect("write cfg");
    let err_path = dir.join("stderr");
    let err_file = std::fs::File::create(&err_path).expect("create stderr file");
    let child = Command::new(proxy_bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(err_file))
        .spawn()
        .expect("spawn proxy");
    (addr, child, dir, err_path)
}

/// Runs one runtime row: start the proxy with `global` and `crt`, and assert that the chain
/// the server sends is exactly `expected`.
fn run_runtime(global: &str, crt: &Path, expected: &[&str]) {
    let (addr, mut child, dir, _err) = start_proxy(global, crt);
    assert!(common::wait_listening(addr), "proxy never listened on {addr}");
    let chain = s_client_chain(addr);
    common::stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
    let expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
    assert_eq!(chain, expected, "global {global:?} crt {crt:?}: expected {expected:?}, got {chain:?}");
}

/// Runs one config-check row: `haproxy -c` with the given global lines; assert the exit code
/// and that the output contains `expected` (when `Some`).
fn run_config_check(global: &str, crt: &Path, expected_rc: Option<i32>, expected: Option<&str>) {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let cfg_path = dir.path().join("cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "global\n{}\n\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\nfrontend f\n  bind 127.0.0.1:1 ssl crt {}\n  http-request return status 200\n",
            global,
            crt.display()
        ),
    )
    .expect("write cfg");
    let out = Command::new(proxy_bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .expect("alcyon -c");
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let rc = out.status.code();
    if let Some(exp) = expected_rc {
        assert_eq!(rc, Some(exp), "global {global:?}: expected rc {exp}, got {rc:?}:\n{combined}");
    }
    if let Some(expected) = expected {
        assert!(combined.contains(expected), "global {global:?}: expected `{expected}` in output:\n{combined}");
    }
}

/// A unique working directory per test: the tests run in parallel and must not share a path.
fn tmp_dir() -> tempfile::TempDir {
    tempfile::TempDir::new().expect("tmpdir")
}

#[test]
fn c1_none_leaf_only() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime("", &fx.p_leaf, &["leaf"]);
}

#[test]
fn c2_none_leaf_inter() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime("", &fx.p_li, &["leaf", "Inter"]);
}

#[test]
fn c3_none_leaf_inter_root() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime("", &fx.p_lir, &["leaf", "Inter", "Root"]);
}

#[test]
fn c4_none_leaf2_root() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime("", &fx.p_l2r, &["leaf2", "Root"]);
}

#[test]
fn s1_skip_self_issued_ca_leaf_inter_root() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime("  ssl-skip-self-issued-ca", &fx.p_lir, &["leaf", "Inter"]);
}

#[test]
fn s2_skip_self_issued_ca_leaf2_root() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime("  ssl-skip-self-issued-ca", &fx.p_l2r, &["leaf2"]);
}

#[test]
fn s3_skip_self_issued_ca_leaf_inter() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime("  ssl-skip-self-issued-ca", &fx.p_li, &["leaf", "Inter"]);
}

#[test]
fn i1_issuers_chain_path_dir_leaf() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime(&format!("  issuers-chain-path {}", fx.dir.display()), &fx.p_leaf, &["leaf", "Inter"]);
}

#[test]
fn i2_issuers_chain_path_dir2_leaf() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime(&format!("  issuers-chain-path {}", fx.dir2.display()), &fx.p_leaf, &["leaf", "Inter", "Root"]);
}

#[test]
fn i3_issuers_chain_path_dir_leaf_inter() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime(&format!("  issuers-chain-path {}", fx.dir.display()), &fx.p_li, &["leaf", "Inter"]);
}

#[test]
fn i4_issuers_chain_path_dir2_skip_leaf() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime(
        &format!("  issuers-chain-path {}\n  ssl-skip-self-issued-ca", fx.dir2.display()),
        &fx.p_leaf,
        &["leaf", "Inter"],
    );
}

#[test]
fn i5_issuers_chain_path_dir_leaf2_root() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime(&format!("  issuers-chain-path {}", fx.dir.display()), &fx.p_l2r, &["leaf2", "Root"]);
}

#[test]
fn i6_issuers_chain_path_dir3_leaf() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_runtime(&format!("  issuers-chain-path {}", fx.dir3.display()), &fx.p_leaf, &["leaf"]);
}

#[test]
fn l1_issuers_chain_path_no_arg() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_config_check(
        "  issuers-chain-path",
        &fx.p_leaf,
        Some(1),
        Some("global statement 'issuers-chain-path' expects a directory path as an argument."),
    );
}

#[test]
fn l2_issuers_chain_path_no_such_dir() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_config_check(
        "  issuers-chain-path /no/such/dir",
        &fx.p_leaf,
        Some(1),
        Some("global statement 'issuers-chain-path' expects a directory path as an argument."),
    );
}

#[test]
fn l3_issuers_chain_path_two_args() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_config_check(
        &format!("  issuers-chain-path {} {}", fx.dir.display(), fx.dir2.display()),
        &fx.p_leaf,
        Some(1),
        Some(&format!("'issuers-chain-path' cannot handle unexpected argument '{}'.", fx.dir2.display())),
    );
}

#[test]
fn l4_skip_self_issued_ca_extra_arg() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    run_config_check("  ssl-skip-self-issued-ca foo", &fx.p_leaf, Some(0), None);
}

#[test]
fn l5_issuers_chain_path_not_a_dir() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    // `p-leaf` is a file, not a directory: `HAProxy` stats the path and rejects it.
    run_config_check(
        &format!("  issuers-chain-path {}", fx.p_leaf.display()),
        &fx.p_leaf,
        Some(1),
        Some(&format!("global statement 'issuers-chain-path': {} is not a directory.", fx.p_leaf.display())),
    );
}

#[test]
fn w1_issuers_chain_path_no_ski() {
    let dir = tmp_dir();
    let fx = make_certs(dir.path());
    let (addr, mut child, cdir, err_path) = start_proxy(&format!("  issuers-chain-path {}", fx.dir4.display()), &fx.p_leaf);
    assert!(common::wait_listening(addr), "proxy never listened on {addr}");
    let chain = s_client_chain(addr);
    common::stop(&mut child);
    let stderr = std::fs::read_to_string(&err_path).expect("read stderr");
    assert!(
        stderr.contains("unable to load issuers-chain"),
        "expected `unable to load issuers-chain` warning, got:\n{stderr}"
    );
    assert!(
        stderr.contains("SubjectKeyIdentifier not found."),
        "expected `SubjectKeyIdentifier not found.` warning, got:\n{stderr}"
    );
    let _ = std::fs::remove_dir_all(&cdir);
    assert_eq!(chain, vec!["leaf".to_string()], "expected the chain to be not completed, got {chain:?}");
}

/// S4: a self-signed leaf is the certificate itself, not part of the chain:
/// `ssl-skip-self-issued-ca` (`SSL_BUILD_CHAIN_FLAG_NO_ROOT`) leaves it in place.
#[test]
fn s4_skip_self_issued_ca_self_signed_leaf() {
    use rcgen::{CertificateParams, DnType, KeyPair};
    let dir = tmp_dir();
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    p.distinguished_name.push(DnType::CommonName, "self");
    let k = KeyPair::generate().expect("key");
    let c = p.self_signed(&k).expect("cert");
    let pem = dir.path().join("self.pem");
    write_pem(&pem, &[c.pem().as_str(), k.serialize_pem().as_str()]);
    run_runtime("  ssl-skip-self-issued-ca", &pem, &["self"]);
}
