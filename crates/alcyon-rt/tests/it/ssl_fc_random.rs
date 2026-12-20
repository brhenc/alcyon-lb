// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_fc_client_random` and `ssl_fc_server_random` fetches (T281).
//!
//! HAProxy answers the client and server random values of the front connection. The randoms
//! are public handshake fields (not secrets), so no security gate is needed. Alcyon's TLS
//! stack is rustls 0.24.0-dev.3, which exposes neither the ClientHello nor the ServerHello
//! random to the application (`rustls::Connection` has no accessor for either; the client
//! random lives in `ClientHelloInput` and the server random in `server/hs.rs`, neither of
//! which is copied into `ConnectionOutputs`). Both fetches are therefore refused at load
//! with a message naming the missing exposure.
//!
//! Measured on HAProxy 3.5-dev11 (oracle, 2026-12-12):
//!
//! * Z1: `%[ssl_fc_client_random]` renders the 32 raw bytes (header value is 32 bytes); with
//!   the `hex` converter it renders 64 uppercase hex digits (`70A31CFE...`).
//! * Z2: two connections give different client and server randoms.
//! * Z3: a plaintext request gives no headers (the fetch yields no sample).
//! * Z4: the client random and the server random differ within one connection.
//!
//! The oracle accepts both fetches (rc=0); Alcyon refuses them at load (rc=1). The tests
//! assert each binary's own behavior.

use std::io::Write;
use std::process::Command;
use tempfile::NamedTempFile;

/// A certificate for `localhost` and 127.0.0.1 (ECDSA, as rcgen makes it).
fn cert() -> NamedTempFile {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().unwrap();
    let c = params.self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    f
}

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

/// Runs `<bin> -c -f` with the given rule; returns the exit code and the combined output.
fn config_check(rule: &str) -> (Option<i32>, String) {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let crt = cert();
    let cfg_path = dir.path().join("cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "global\n  nbthread 1\n\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\n\
             frontend fe_tls\n  bind 127.0.0.1:1 ssl crt {}\n  {}\n",
            crt.path().display(),
            rule
        ),
    )
    .expect("write cfg");
    let out = Command::new(proxy_bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .expect("proxy -c");
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.code(), combined)
}

#[test]
fn r1_client_random_load() {
    let (rc, out) = config_check("http-request set-header X-CRAND \"%[ssl_fc_client_random]\"");
    if oracle() {
        assert_eq!(rc, Some(0), "{out}");
    } else {
        assert_eq!(rc, Some(1), "{out}");
        assert!(
            out.contains("ssl_fc_client_random") && out.contains("rustls") && out.contains("random"),
            "{out}"
        );
    }
}

#[test]
fn r2_server_random_load() {
    let (rc, out) = config_check("http-request set-header X-SRAND \"%[ssl_fc_server_random]\"");
    if oracle() {
        assert_eq!(rc, Some(0), "{out}");
    } else {
        assert_eq!(rc, Some(1), "{out}");
        assert!(
            out.contains("ssl_fc_server_random") && out.contains("rustls") && out.contains("random"),
            "{out}"
        );
    }
}
