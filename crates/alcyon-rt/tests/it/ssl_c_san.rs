// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_c_san` fetch: the client certificate's Subject Alternative Name extension,
//! formatted like OpenSSL's `GENERAL_NAME_print` (`DNS:a, DNS:b, IP Address:127.0.0.1`),
//! joined by `", "`.
//!
//! Measured on `HAProxy` 3.5-dev11 (`T281_ORACLE=<haproxy>` runs this file against the
//! oracle too):
//!
//! * V1: client presents `CN=cli.example` with `subjectAltName=DNS:cli.example,DNS:alt.example,IP:127.0.0.1`:
//!   `200`, body `san=DNS:cli.example, DNS:alt.example, IP Address:127.0.0.1`;
//! * V2: no client certificate: `200`, body `san=`;
//! * L1: `http-request return status 200 lf-string "san=%[ssl_c_san]"` loads (rc=0);
//! * L2: `http-request return status 200 lf-string "san=%[ssl_c_san(dns)]"` is refused at
//!   load (rc=1, `ssl_c_san` takes 0 arguments).

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn openssl_ok(args: &[&str], dir: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Generates the test fixtures in `dir`: a CA, a server cert (`CN=srv.example`) and a
/// client cert (`CN=cli.example`, SAN `DNS:cli.example,DNS:alt.example,IP:127.0.0.1`).
fn fixtures(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca = dir.join("ca.pem");
    let srv = dir.join("srv.pem");
    let cli = dir.join("cli.pem");
    openssl_ok(
        &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-batch",
          "-keyout", "ca.key", "-out", "ca.pem",
          "-subj", "/CN=Alcyon Test SAN CA", "-days", "3650"],
        dir,
    );
    std::fs::write(
        dir.join("srv.cnf"),
        "[v3]\nsubjectAltName=DNS:srv.example\n",
    ).expect("write srv.cnf");
    openssl_ok(
        &["req", "-newkey", "rsa:2048", "-nodes", "-batch",
          "-keyout", "srv.key", "-out", "srv.csr",
          "-subj", "/CN=srv.example"],
        dir,
    );
    openssl_ok(
        &["x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
          "-CAcreateserial", "-out", "srv.crt", "-days", "3650",
          "-extensions", "v3", "-extfile", "srv.cnf"],
        dir,
    );
    std::fs::copy(dir.join("srv.crt"), &srv).expect("copy srv.crt");
    let mut srv_pem = std::fs::read_to_string(&srv).expect("read srv.crt");
    srv_pem.push_str(&std::fs::read_to_string(dir.join("srv.key")).expect("read srv.key"));
    std::fs::write(&srv, srv_pem).expect("write srv.pem");

    std::fs::write(
        dir.join("cli.cnf"),
        "[v3]\nsubjectAltName=DNS:cli.example,DNS:alt.example,IP:127.0.0.1\n",
    ).expect("write cli.cnf");
    openssl_ok(
        &["req", "-newkey", "rsa:2048", "-nodes", "-batch",
          "-keyout", "cli.key", "-out", "cli.csr",
          "-subj", "/CN=cli.example"],
        dir,
    );
    openssl_ok(
        &["x509", "-req", "-in", "cli.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
          "-CAcreateserial", "-out", "cli.crt", "-days", "3650",
          "-extensions", "v3", "-extfile", "cli.cnf"],
        dir,
    );
    let mut cli_pem = std::fs::read_to_string(dir.join("cli.crt")).expect("read cli.crt");
    cli_pem.push_str(&std::fs::read_to_string(dir.join("cli.key")).expect("read cli.key"));
    std::fs::write(&cli, cli_pem).expect("write cli.pem");

    (srv, cli, dir.join("ca.pem"))
}

struct Daemon {
    child: std::process::Child,
    dir: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start(addr: SocketAddr, srv: &Path, ca: &Path) -> Daemon {
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {addr} ssl crt {srv} ca-file {ca} verify optional\n\
         \x20 http-request return status 200 content-type text/plain lf-string \"san=%[ssl_c_san]\"\n",
        addr = addr,
        srv = srv.display(),
        ca = ca.display(),
    );
    let dir = std::env::temp_dir().join(format!("alcyon-ssl-c-san-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let cfg_path = dir.join("cfg");
    std::fs::write(&cfg_path, &cfg).expect("write cfg");

    let child = Command::new(proxy_bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let daemon = Daemon { child, dir };
    assert!(common::wait_listening(addr), "proxy never listened on {addr}");
    daemon
}

/// Runs `openssl s_client` against `addr`, optionally presenting `cert`, and returns the
/// response body (the bytes after the blank line).
fn s_client_body(addr: SocketAddr, cert: Option<&Path>) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client")
        .arg("-connect")
        .arg(addr.to_string())
        .arg("-ign_eof")
        .arg("-quiet");
    if let Some(c) = cert {
        cmd.arg("-cert").arg(c).arg("-key").arg(c);
    }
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
    let combined = String::from_utf8_lossy(&out.stdout).into_owned();
    let body_start = combined.find("\r\n\r\n").map(|i| i + 4).unwrap_or(combined.len());
    combined[body_start..].trim().to_string()
}

#[test]
fn ssl_c_san_formats_the_client_certificate_san() {
    let dir = std::env::temp_dir().join(format!("alcyon-ssl-c-san-fx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let (srv, cli, ca) = fixtures(&dir);

    let addr = common::reserve_addr();
    let _daemon = start(addr, &srv, &ca);

    let body = s_client_body(addr, Some(&cli));
    assert_eq!(body, "san=DNS:cli.example, DNS:alt.example, IP Address:127.0.0.1", "V1");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ssl_c_san_is_empty_without_a_client_certificate() {
    let dir = std::env::temp_dir().join(format!("alcyon-ssl-c-san-fx2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let (srv, _cli, ca) = fixtures(&dir);

    let addr = common::reserve_addr();
    let _daemon = start(addr, &srv, &ca);

    let body = s_client_body(addr, None);
    assert_eq!(body, "san=", "V2");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ssl_c_san_load_checks_match_oracle() {
    let dir = std::env::temp_dir().join(format!("alcyon-ssl-c-san-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let (srv, _cli, ca) = fixtures(&dir);

    let check = |name: &str, rule: &str| -> (i32, String) {
        let path = dir.join(format!("{name}.cfg"));
        let cfg = format!(
            "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
             frontend f\n  bind 127.0.0.1:19443 ssl crt {srv} ca-file {ca} verify optional\n\
             \x20 {rule}\n",
            srv = srv.display(),
            ca = ca.display(),
        );
        std::fs::write(&path, cfg).expect("write cfg");
        let out = Command::new(proxy_bin())
            .arg("-c")
            .arg("-f")
            .arg(&path)
            .output()
            .expect("run -c");
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(-1), text)
    };

    let (code, text) = check("l1", "http-request return status 200 content-type text/plain lf-string \"san=%[ssl_c_san]\"");
    assert_eq!(code, 0, "L1 must load:\n{text}");

    let (code, text) = check("l2", "http-request return status 200 content-type text/plain lf-string \"san=%[ssl_c_san(dns)]\"");
    assert_eq!(code, 1, "L2 must be refused (ssl_c_san takes 0 arguments):\n{text}");

    let _ = std::fs::remove_dir_all(&dir);
}
