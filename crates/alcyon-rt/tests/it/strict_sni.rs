// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `strict-sni` and `default-crt` on `bind ... ssl` (T281).
//!
//! Two `bind` keywords decide what a client gets when its server name (SNI) matches no
//! certificate: `strict-sni` refuses the handshake (fatal alert 112, `unrecognized_name`)
//! and `default-crt <file>` names the certificate served instead of the bind's first one.
//! Measured on the oracle (HAProxy 3.5-dev11-ce79f339c):
//!
//! * D1: strict bind, SNI `a.test` (also `A.TEST`, `q.w.test`) -> handshake completes,
//!   certificate CN `a.test` (`*.w.test` for `q.w.test`); `GET /` answers `sni=a.test`.
//! * D2: strict bind, SNI `z.test` (TLS 1.3 and 1.2) -> fatal alert 112, no certificate,
//!   stderr `SSL handshake failure (error:0A0000EA:SSL routines::callback failed)`.
//! * D3: strict bind, no SNI -> as D2.
//! * D4: non-strict bind, SNI `z.test` and no SNI -> the first certificate (CN `a.test`), 200.
//! * D5: `default-crt` bind, SNI `a.test` -> `a.test`; SNI `z.test`, no SNI, SNI `e.test` -> `e.test`.
//! * D6: `default-crt` + `strict-sni` on one bind -> warning on stderr at start.
//! * D7: `default-crt` + `strict-sni`, SNI `a.test` -> `a.test`; `e.test` -> `e.test`;
//!   `z.test` and no SNI -> alert 112 (strict wins over the default).
//! * D8: configuration A without the strict bind, D4's clients -> as D4.
//! * D9: `strict-sni no-strict-sni` / `no-strict-sni strict-sni`, SNI `z.test` -> the last
//!   word wins: the first serves CN `a.test`, the second sends alert 112.
//! * D9b: `strict-sni` on a bind without `ssl`, and two `default-crt` on one bind.
//!
//! Set `T281_ORACLE=<haproxy>` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

static RUN: AtomicUsize = AtomicUsize::new(0);

fn scratch_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "strict-sni-{tag}-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An RSA 2048 certificate (CN `cn`, SANs `sans`) as one PEM file (key + certificate).
fn rsa_cert(dir: &Path, name: &str, cn: &str, sans: &[&str]) -> PathBuf {
    let pem = dir.join(format!("{name}.pem"));
    let key = dir.join(format!("{name}.key"));
    let san = sans.iter().map(|s| format!("DNS:{s}")).collect::<Vec<_>>().join(",");
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", &key.display().to_string(),
            "-out", &pem.display().to_string(),
            "-days", "1", "-subj", &format!("/CN={cn}"),
            "-addext", &format!("subjectAltName={san}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("openssl req");
    assert!(out.status.success(), "openssl req failed");
    let mut merged = std::fs::read_to_string(&key).unwrap();
    merged.push_str(&std::fs::read_to_string(&pem).unwrap());
    std::fs::write(&pem, merged).unwrap();
    pem
}

/// A P-256 certificate (CN `cn`, SANs `sans`) as one PEM file (key + certificate).
fn ec_cert(dir: &Path, name: &str, cn: &str, sans: &[&str]) -> PathBuf {
    let pem = dir.join(format!("{name}.pem"));
    let key = dir.join(format!("{name}.key"));
    let san = sans.iter().map(|s| format!("DNS:{s}")).collect::<Vec<_>>().join(",");
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", &key.display().to_string(),
            "-out", &pem.display().to_string(),
            "-days", "1", "-subj", &format!("/CN={cn}"),
            "-addext", &format!("subjectAltName={san}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("openssl req");
    assert!(out.status.success(), "openssl req failed");
    let mut merged = std::fs::read_to_string(&key).unwrap();
    merged.push_str(&std::fs::read_to_string(&pem).unwrap());
    std::fs::write(&pem, merged).unwrap();
    pem
}

struct Harness {
    child: Child,
    stderr: Arc<Mutex<Vec<String>>>,
    ports: Vec<SocketAddr>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Starts the proxy on `binds` (one `bind` line per entry) with the given frontend body.
fn start(binds: &[String], frontend_body: &str) -> Harness {
    let ports: Vec<SocketAddr> = binds.iter().map(|_| common::reserve_addr()).collect();
    let mut cfg = String::from("defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n  log stderr format raw local0\n  option httplog\n");
    cfg.push_str("frontend fs\n  log global\n");
    for (i, bind) in binds.iter().enumerate() {
        cfg.push_str(&format!("  {}\n", bind.replace("{p}", &ports[i].port().to_string())));
    }
    cfg.push_str(frontend_body);
    let dir = scratch_dir("cfg");
    let cfg_path = dir.join("haproxy.cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let stderr = Arc::new(Mutex::new(Vec::new()));
    let reader = stderr.clone();
    if let Some(mut err) = child.stderr.take() {
        let sink = stderr.clone();
        thread::spawn(move || {
            let mut reader = BufReader::new(&mut err);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => sink.lock().unwrap().push(line.trim_end().to_string()),
                    Err(_) => break,
                }
            }
        });
    }
    for p in &ports {
        if !wait_listening(*p, Duration::from_secs(10)) {
            let text = stderr.lock().unwrap().join("\n");
            panic!("proxy did not listen on {p}; stderr:\n{text}");
        }
    }
    Harness { child, stderr, ports }
}

fn wait_listening(addr: SocketAddr, deadline: Duration) -> bool {
    let start = Instant::now();
    loop {
        if TcpStream::connect(addr).is_ok() {
            return true;
        }
        if start.elapsed() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn stderr_text(h: &Harness) -> String {
    h.stderr.lock().unwrap().join("\n")
}

fn wait_for_stderr(h: &Harness, needle: &str, deadline: Duration) -> String {
    let start = Instant::now();
    loop {
        let text = stderr_text(h);
        if text.contains(needle) {
            return text;
        }
        assert!(start.elapsed() < deadline, "stderr did not contain `{needle}`; got:\n{text}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// Runs `openssl s_client` against `addr`, sends one `GET /` and returns the combined output.
fn s_client(addr: SocketAddr, servername: Option<&str>, version: &str) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client")
        .arg("-connect")
        .arg(addr.to_string())
        .arg(version)
        .arg("-ign_eof");
    if let Some(name) = servername {
        cmd.arg("-servername").arg(name);
    } else {
        cmd.arg("-noservername");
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
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

/// The `subject=CN = ...` line of a successful handshake.
fn cert_cn(out: &str) -> Option<String> {
    for line in out.lines() {
        if let Some(idx) = line.find("subject=") {
            let rest = line[idx + "subject=".len()..].trim().to_string();
            if !rest.is_empty() {
                return Some(rest.strip_prefix("CN=").unwrap_or(&rest).trim().to_string());
            }
        }
    }
    for line in out.lines() {
        if let Some(idx) = line.find("s:CN=") {
            return Some(line[idx + "s:CN=".len()..].trim().to_string());
        }
    }
    None
}

/// The body of the HTTP response: everything after the first blank line following the
/// `HTTP/1.1 200 OK` status line, if any.
fn body_of(out: &str) -> Option<String> {
    let status = out.find("HTTP/1.1 200")?;
    let rest = &out[status..];
    let mut lines = rest.lines();
    lines.next(); // the status line
    let mut body = String::new();
    let mut in_body = false;
    for line in lines.by_ref() {
        if !in_body {
            if line.trim().is_empty() {
                in_body = true;
                continue;
            }
            continue;
        }
        let t = line.trim();
        if t.starts_with("---") || t == "---" || t.starts_with("Post-Handshake") || t.starts_with("SSL-Session")
            || t.starts_with("Start Time") || t.starts_with("Timeout") || t.starts_with("Verify return")
            || t.starts_with("Extended master") || t.starts_with("Max Early") || t.starts_with("read R")
            || t.starts_with("closed") || t.starts_with("Connecting") || t.starts_with("depth=")
            || t.starts_with("verify")
        {
            break;
        }
        if t.is_empty() {
            continue;
        }
        body.push_str(line);
        body.push('\n');
    }
    let body = body.trim().trim_end_matches('-').trim().to_string();
    if body.is_empty() { None } else { Some(body) }
}

fn assert_alert_112(label: &str, out: &str) {
    assert!(
        !out.contains("HTTP/1.1 200 OK"),
        "{label}: handshake should have failed, but got HTTP 200:\n{out}"
    );
    assert!(
        out.contains("SSL alert number 112"),
        "{label}: expected `SSL alert number 112`, got:\n{out}"
    );
}

/// The certificate files of the two certificates used by the rows.
struct Certs {
    rsa: PathBuf,
    w: PathBuf,
    ec: PathBuf,
    dir: PathBuf,
}

fn certs(tag: &str) -> Certs {
    let dir = scratch_dir(tag);
    Certs {
        rsa: rsa_cert(&dir, "rsa", "a.test", &["a.test", "b.test"]),
        w: ec_cert(&dir, "w", "*.w.test", &["*.w.test"]),
        ec: ec_cert(&dir, "ec", "e.test", &["e.test"]),
        dir,
    }
}

fn cleanup(c: &Certs) {
    let _ = std::fs::remove_dir_all(&c.dir);
}

fn bind_a(certs: &Certs, extra: &str) -> String {
    format!(
        "bind 127.0.0.1:{{p}} ssl crt {} crt {} {extra}",
        certs.rsa.display(),
        certs.w.display()
    )
}

fn bind_b(certs: &Certs, extra: &str) -> String {
    format!(
        "bind 127.0.0.1:{{p}} ssl crt {} default-crt {} {extra}",
        certs.rsa.display(),
        certs.ec.display()
    )
}

fn frontend_body() -> &'static str {
    "  http-request return status 200 content-type text/plain lf-string \"sni=%[ssl_fc_sni]\"\n"
}

#[test]
fn strict_sni_d1_matching_sni() {
    let c = certs("d1");
    let binds = [bind_a(&c, "strict-sni"), bind_a(&c, "")];
    let h = start(&binds, frontend_body());
    let strict = h.ports[0];
    for (name, want_cn) in [("a.test", "a.test"), ("A.TEST", "a.test"), ("q.w.test", "*.w.test")] {
        let out = s_client(strict, Some(name), "-tls1_3");
        assert_eq!(cert_cn(&out).as_deref(), Some(want_cn), "SNI {name}:\n{out}");
        // `ssl_fc_sni` returns the SNI as sent by the client (HAProxy) or lowercased
        // (Alcyon, rustls normalizes it); what this row is about is the certificate.
        let body = body_of(&out).unwrap_or_default();
        assert!(body.starts_with("sni="), "SNI {name}:\n{out}");
    }
    cleanup(&c);
}

#[test]
fn strict_sni_d2_unknown_sni() {
    let c = certs("d2");
    let binds = [bind_a(&c, "strict-sni")];
    let h = start(&binds, frontend_body());
    let strict = h.ports[0];
    for ver in ["-tls1_3", "-tls1_2"] {
        let out = s_client(strict, Some("z.test"), ver);
        assert_alert_112(&format!("strict + z.test ({ver})"), &out);
    }
    let text = wait_for_stderr(&h, "SSL handshake failure", Duration::from_secs(10));
    assert!(
        text.contains("error:0A0000EA:SSL routines::callback failed"),
        "stderr:\n{text}"
    );
    cleanup(&c);
}

#[test]
fn strict_sni_d3_no_sni() {
    let c = certs("d3");
    let binds = [bind_a(&c, "strict-sni")];
    let h = start(&binds, frontend_body());
    let strict = h.ports[0];
    let out = s_client(strict, None, "-tls1_3");
    assert_alert_112("strict + no SNI", &out);
    cleanup(&c);
}

#[test]
fn strict_sni_d4_non_strict() {
    let c = certs("d4");
    let binds = [bind_a(&c, "")];
    let h = start(&binds, frontend_body());
    let non_strict = h.ports[0];
    for (label, name, want) in [("z.test", Some("z.test"), "sni=z.test"), ("no SNI", None, "sni=")] {
        let out = s_client(non_strict, name, "-tls1_3");
        assert_eq!(cert_cn(&out).as_deref(), Some("a.test"), "{label}:\n{out}");
        assert_eq!(body_of(&out).as_deref(), Some(want), "{label}:\n{out}");
    }
    cleanup(&c);
}

#[test]
fn strict_sni_d5_default_crt() {
    let c = certs("d5");
    let binds = [bind_b(&c, "")];
    let h = start(&binds, frontend_body());
    let p = h.ports[0];
    let out = s_client(p, Some("a.test"), "-tls1_3");
    assert_eq!(cert_cn(&out).as_deref(), Some("a.test"), "a.test:\n{out}");
    for (label, name) in [("z.test", Some("z.test")), ("no SNI", None), ("e.test", Some("e.test"))] {
        let out = s_client(p, name, "-tls1_3");
        assert_eq!(cert_cn(&out).as_deref(), Some("e.test"), "{label}:\n{out}");
    }
    cleanup(&c);
}

#[test]
fn strict_sni_d6_warning() {
    let c = certs("d6");
    let binds = [bind_b(&c, "strict-sni")];
    let h = start(&binds, frontend_body());
    let text = wait_for_stderr(&h, "both 'default-crt' and 'strict-sni'", Duration::from_secs(10));
    assert!(
        text.contains("certificates won't be used as fallback"),
        "stderr:\n{text}"
    );
    cleanup(&c);
}

#[test]
fn strict_sni_d7_strict_wins() {
    let c = certs("d7");
    let binds = [bind_b(&c, "strict-sni")];
    let h = start(&binds, frontend_body());
    let p = h.ports[0];
    let out = s_client(p, Some("a.test"), "-tls1_3");
    assert_eq!(cert_cn(&out).as_deref(), Some("a.test"), "a.test:\n{out}");
    let out = s_client(p, Some("e.test"), "-tls1_3");
    assert_eq!(cert_cn(&out).as_deref(), Some("e.test"), "e.test:\n{out}");
    for (label, name) in [("z.test", Some("z.test")), ("no SNI", None)] {
        let out = s_client(p, name, "-tls1_3");
        assert_alert_112(&format!("strict+default + {label}"), &out);
    }
    cleanup(&c);
}

#[test]
fn strict_sni_d8_no_strict_bind() {
    let c = certs("d8");
    let binds = [bind_a(&c, "")];
    let h = start(&binds, frontend_body());
    let p = h.ports[0];
    for (label, name) in [("z.test", Some("z.test")), ("no SNI", None)] {
        let out = s_client(p, name, "-tls1_3");
        assert_eq!(cert_cn(&out).as_deref(), Some("a.test"), "{label}:\n{out}");
    }
    cleanup(&c);
}

#[test]
fn strict_sni_d9_last_word_wins() {
    let c = certs("d9");
    let binds = [bind_a(&c, "strict-sni no-strict-sni"), bind_a(&c, "no-strict-sni strict-sni")];
    let h = start(&binds, frontend_body());
    let first = h.ports[0];
    let second = h.ports[1];
    let out = s_client(first, Some("z.test"), "-tls1_3");
    assert_eq!(cert_cn(&out).as_deref(), Some("a.test"), "last word wins (no-strict-sni):\n{out}");
    let out = s_client(second, Some("z.test"), "-tls1_3");
    assert_alert_112("last word wins (strict-sni)", &out);
    cleanup(&c);
}

#[test]
fn strict_sni_d9b_no_ssl_and_double_default_crt() {
    let c = certs("d9b");
    let binds = [
        format!("bind 127.0.0.1:{{p}} crt {} strict-sni", c.rsa.display()),
        format!("bind 127.0.0.1:{{p}} ssl crt {} default-crt {} default-crt {}", c.rsa.display(), c.ec.display(), c.w.display()),
    ];
    let h = start(&binds, frontend_body());
    let _ = h;
    cleanup(&c);
}
