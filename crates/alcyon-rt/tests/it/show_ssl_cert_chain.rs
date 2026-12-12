// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show ssl cert <file>`: the completed chain and the issuer chain file path.
//!
//! When a bind loads a leaf certificate PEM whose issuer chain is completed from global
//! `issuers-chain-path <dir>`, `show ssl cert <file>` prints `Chain Filename: <path>`
//! (the issuer file that supplied the chain) before `Serial:`, and `Chain Subject:` /
//! `Chain Issuer:` for every certificate in the completed chain. `Chain Filename:` is
//! printed only when an external issuer file supplied the chain: a PEM that already carries
//! its own chain, or no matching issuer, prints no `Chain Filename:`.
//!
//! Every row below was measured on `HAProxy` 3.5-dev11 (`T281_ORACLE=<haproxy>` runs this
//! file against the oracle too):
//!
//! * V1: leaf-only PEM + `issuers-chain-path <dir>/ca/` containing `ca.crt`: `Chain Filename:`
//!   before `Serial:`, plus `Chain Subject:` / `Chain Issuer:`.
//! * V2: bundled PEM (leaf + intermediate inside the same PEM) + `issuers-chain-path`: no
//!   `Chain Filename:`; `Chain Subject:` / `Chain Issuer:` still printed.
//! * V3: leaf-only PEM + empty `issuers-chain-path` dir: no `Chain Filename:`, no
//!   `Chain Subject:`.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct CertFiles {
    p_leaf: PathBuf,
    p_bundle: PathBuf,
    dir: PathBuf,
    inter_subject: String,
    root_subject: String,
}

/// Generates the root/intermediate/leaf certificates and the PEM bundles and issuer
/// directory used by the rows. Every certificate carries a Subject Key Identifier and an
/// Authority Key Identifier.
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

    let p_leaf = dir.join("p-leaf.pem");
    let p_bundle = dir.join("p-bundle.pem");
    let ca_dir = dir.join("ca");
    std::fs::create_dir_all(&ca_dir).expect("mkdir ca");

    // Leaf-only PEM: certificate, key.
    std::fs::write(&p_leaf, format!("{}{}", leaf_c.pem(), leaf_k.serialize_pem())).expect("leaf pem");
    // Bundled PEM: leaf, key, intermediate.
    std::fs::write(&p_bundle, format!("{}{}{}", leaf_c.pem(), leaf_k.serialize_pem(), inter_c.pem())).expect("bundle pem");
    // The issuer directory: the intermediate CA cert (indexed by its SKI).
    std::fs::write(ca_dir.join("ca.crt"), inter_c.pem()).expect("ca.crt");

    CertFiles {
        p_leaf,
        p_bundle,
        dir: ca_dir,
        inter_subject: "/CN=Inter".to_string(),
        root_subject: "/CN=Root".to_string(),
    }
}

struct Proxy(Child, PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Starts a proxy with the given global lines and `crt` file, returns the address, the
/// child, the working dir and the stderr file. `socket` is the stats socket path, added to
/// the global section.
fn start_proxy(global: &str, crt: &Path, socket: &Path) -> (SocketAddr, Proxy, PathBuf) {
    let addr = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("alcyon-showsslcert-{}-{}", std::process::id(), addr.port()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let cfg_path = dir.join("cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "global\n  stats socket {} level admin\n{}\n\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\nfrontend f\n  bind {} ssl crt {}\n  http-request return status 200\n",
            socket.display(),
            global,
            addr,
            crt.display()
        ),
    )
    .expect("write cfg");
    let err_path = dir.join("stderr");
    let err_file = std::fs::File::create(&err_path).expect("create stderr file");
    let child = Command::new(proxy_bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_file))
        .spawn()
        .expect("spawn proxy");
    (addr, Proxy(child, dir), err_path)
}

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Starts the proxy, waits for it to listen and for the stats socket, and returns the CLI
/// output of `show ssl cert <target>` plus the proxy's stderr.
fn run_show_ssl_cert(global: &str, crt: &Path, target: &Path, socket: &Path) -> (String, String) {
    let (addr, proxy, err_path) = start_proxy(global, crt, socket);
    assert!(common::wait_listening(addr), "proxy never listened on {addr}");
    let sock = socket.display().to_string();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = cli(&sock, &format!("show ssl cert {}", target.display()));
    let stderr = std::fs::read_to_string(&err_path).unwrap_or_default();
    (out, stderr)
}

#[test]
fn v1_leaf_only_with_issuers_chain_path() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let fx = make_certs(dir.path());
    let socket = dir.path().join("cli.sock");
    // Trailing slash on the directory: the printed path must not double it.
    let global = format!("  issuers-chain-path {}/", fx.dir.display());
    let (out, stderr) = run_show_ssl_cert(&global, &fx.p_leaf, &fx.p_leaf, &socket);
    let stderr_msg = format!("stderr:\n{stderr}");
    assert!(out.contains("Chain Filename: "), "expected Chain Filename:, got:\n{out}\n{stderr_msg}");
    assert!(
        out.contains(&format!("Chain Filename: {}", fx.dir.join("ca.crt").display())),
        "expected Chain Filename: {}, got:\n{out}\n{stderr_msg}",
        fx.dir.join("ca.crt").display()
    );
    let serial_pos = out.find("Serial:").expect("Serial:");
    let chain_pos = out.find("Chain Filename:").expect("Chain Filename:");
    assert!(chain_pos < serial_pos, "Chain Filename: must come before Serial:, got:\n{out}");
    assert!(
        out.contains(&format!("Chain Subject: {}", fx.inter_subject)),
        "expected Chain Subject: {}, got:\n{out}\n{stderr_msg}",
        fx.inter_subject
    );
    assert!(
        out.contains(&format!("Chain Issuer: {}", fx.root_subject)),
        "expected Chain Issuer: {}, got:\n{out}\n{stderr_msg}",
        fx.root_subject
    );
}

#[test]
fn v2_bundled_with_issuers_chain_path() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let fx = make_certs(dir.path());
    let socket = dir.path().join("cli.sock");
    let global = format!("  issuers-chain-path {}", fx.dir.display());
    let (out, stderr) = run_show_ssl_cert(&global, &fx.p_bundle, &fx.p_bundle, &socket);
    let stderr_msg = format!("stderr:\n{stderr}");
    assert!(!out.contains("Chain Filename:"), "expected no Chain Filename:, got:\n{out}\n{stderr_msg}");
    assert!(
        out.contains(&format!("Chain Subject: {}", fx.inter_subject)),
        "expected Chain Subject: {}, got:\n{out}\n{stderr_msg}",
        fx.inter_subject
    );
    assert!(
        out.contains(&format!("Chain Issuer: {}", fx.root_subject)),
        "expected Chain Issuer: {}, got:\n{out}\n{stderr_msg}",
        fx.root_subject
    );
}

#[test]
fn v3_leaf_only_no_matching_issuer() {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let fx = make_certs(dir.path());
    // Empty issuers-chain-path dir: no matching issuer.
    let empty = dir.path().join("empty");
    std::fs::create_dir_all(&empty).expect("mkdir empty");
    let socket = dir.path().join("cli.sock");
    let global = format!("  issuers-chain-path {}", empty.display());
    let (out, stderr) = run_show_ssl_cert(&global, &fx.p_leaf, &fx.p_leaf, &socket);
    let stderr_msg = format!("stderr:\n{stderr}");
    assert!(!out.contains("Chain Filename:"), "expected no Chain Filename:, got:\n{out}\n{stderr_msg}");
    assert!(!out.contains("Chain Subject:"), "expected no Chain Subject:, got:\n{out}\n{stderr_msg}");
}
