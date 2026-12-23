// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tls-ticket-keys`, `show tls-keys` and `set ssl tls-key` (T281).
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`), 2026-12-06:
//! `bind ... tls-ticket-keys <file>` reads TLS session-ticket keys from a file (one base64
//! key of 48 bytes per line) so that several processes sharing the file resume each other's
//! sessions; `show tls-keys` lists the files and keys; `set ssl tls-key <file> <key>` rotates
//! a new key in at run time.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the `HAProxy` oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A tiny base64 encoder (no external crate in the test).
fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(T[(b0 >> 2) as usize] as char);
        out.push(T[((b0 << 4) | (b1 >> 4)) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 { T[((b1 << 6) | (b2 >> 2)) as usize & 0x3f] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(b2 << 6) as usize & 0x3f] as char } else { '=' });
    }
    out
}

/// An RSA certificate for `localhost`, as one PEM file each.
fn rsa_cert() -> (NamedTempFile, NamedTempFile) {
    let mut cert = NamedTempFile::new().unwrap();
    let mut key = NamedTempFile::new().unwrap();
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", &key.path().display().to_string(),
            "-out", &cert.path().display().to_string(),
            "-days", "1", "-subj", "/CN=localhost",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("openssl req");
    assert!(out.status.success(), "openssl req failed");
    (cert, key)
}

/// Three 48-byte keys, base64 one per line, as a file. Returns the file and the keys in order.
fn key_file() -> (NamedTempFile, Vec<String>) {
    let mut keys = Vec::new();
    let mut content = String::new();
    for _ in 0..3 {
        let raw = Command::new("openssl").arg("rand").arg("48").output().expect("openssl rand");
        assert!(raw.status.success(), "openssl rand failed");
        assert_eq!(raw.stdout.len(), 48, "openssl rand gave {} bytes", raw.stdout.len());
        let b = b64(&raw.stdout);
        content.push_str(&b);
        content.push('\n');
        keys.push(b);
    }
    let f = NamedTempFile::new().unwrap();
    std::fs::write(f.path(), content).unwrap();
    (f, keys)
}

struct Env {
    _dir: tempfile::TempDir,
    sock: PathBuf,
    keys: PathBuf,
    keys_in_order: Vec<String>,
    cert: PathBuf,
    addr: SocketAddr,
    g_addr: SocketAddr,
}

fn setup() -> Env {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert, key) = rsa_cert();
    let (keys, keys_in_order) = key_file();
    let cert_path = dir.path().join("cert.pem");
    let keys_path = dir.path().join("keys.txt");
    // A single PEM file with cert and key, as `ssl crt` expects.
    let mut combined = std::fs::read_to_string(cert.path()).unwrap();
    combined.push_str(&std::fs::read_to_string(key.path()).unwrap());
    std::fs::write(&cert_path, combined).unwrap();
    std::fs::copy(keys.path(), &keys_path).unwrap();
    let sock = dir.path().join("sock");
    let addr = common::reserve_addr();
    let g_addr = common::reserve_addr();
    Env {
        _dir: dir,
        sock,
        keys: keys_path,
        keys_in_order,
        cert: cert_path,
        addr,
        g_addr,
    }
}

fn config(env: &Env, with_keys: bool) -> String {
    let bind_opts = if with_keys {
        format!(" ssl crt {} tls-ticket-keys {}", env.cert.display(), env.keys.display())
    } else {
        format!(" ssl crt {}", env.cert.display())
    };
    format!(
        "global\n  stats socket {} level admin\ndefaults\n  mode http\n  \
         timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{}{}\n  http-request return status 200\n\
         frontend g\n  bind 127.0.0.1:{} ssl crt {}\n  http-request return status 200\n",
        env.sock.display(),
        env.addr.port(),
        bind_opts,
        env.g_addr.port(),
        env.cert.display()
    )
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(env: &Env, with_keys: bool) -> Proc {
    let cfg = env._dir.path().join("cfg.txt");
    std::fs::write(&cfg, config(env, with_keys)).expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let err = child.stderr.take().expect("stderr");
    let stderr = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = std::sync::Arc::clone(&stderr);
    thread::spawn(move || {
        let mut r = std::io::BufReader::new(err);
        let mut chunk = vec![0u8; 65536];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut s = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    s.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
                Err(_) => break,
            }
        }
    });
    let started = Instant::now();
    while !env.sock.exists() {
        assert!(started.elapsed() < Duration::from_secs(10),
            "no stats socket ({}): {}", bin(), &*stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        thread::sleep(Duration::from_millis(20));
    }
    while std::os::unix::net::UnixStream::connect(&env.sock).is_err() {
        assert!(started.elapsed() < Duration::from_secs(10),
            "stats socket never accepted ({}): {}", bin(), &*stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_listening(env.addr),
        "proxy never listened ({}): {}", bin(), &*stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    thread::sleep(Duration::from_millis(100));
    Proc(child)
}

fn cli_cmd(sock: &Path, cmd: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).expect("connect cli");
    s.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write cli");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}


/// Runs `openssl s_client` against `addr`. For TLS 1.3 the stdin is held open ~0.4 s so the
/// session ticket arrives (as the measured client); for TLS 1.2 stdin is empty with
/// `-ign_eof`. Returns the combined stdout+stderr.
fn s_client(
    addr: SocketAddr,
    tls_flag: &str,
    sess_out: Option<&Path>,
    sess_in: Option<&Path>,
) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client")
        .arg("-connect")
        .arg(addr.to_string())
        .arg(tls_flag)
        .arg("-ign_eof");
    if let Some(f) = sess_out {
        cmd.arg("-sess_out").arg(f);
    }
    if let Some(f) = sess_in {
        cmd.arg("-sess_in").arg(f);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    if tls_flag == "-tls1_3" {
        thread::sleep(Duration::from_millis(400));
    }
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"");
    }
    let out = child.wait_with_output().expect("wait openssl s_client");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

fn was_resumed(out: &str) -> bool {
    out.lines().any(|l| l.contains("Reused, TLSv1"))
}

fn new_session(out: &str) -> bool {
    out.lines().any(|l| l.contains("New, TLSv1"))
}

fn sess_file(dir: &Path) -> PathBuf {
    dir.join("sess.pem")
}

fn ticket_and_resume(env: &Env, addr: SocketAddr, tls_flag: &str, label: &str) -> String {
    let sess = sess_file(env._dir.path());
    let _out1 = s_client(addr, tls_flag, Some(&sess), None);
    let out2 = s_client(addr, tls_flag, None, Some(&sess));
    assert!(was_resumed(&out2), "{label}: session was not resumed:\n{out2}");
    out2
}

#[test]
fn k1() {
    let env = setup();
    let _p = start(&env, true);
}

#[test]
fn k2() {
    let env = setup();
    let _p = start(&env, true);
    // A second process sharing the same key file, on other ports.
    let dir2 = tempfile::tempdir().expect("tmp");
    let sock2 = dir2.path().join("sock");
    let addr2 = common::reserve_addr();
    let cfg2 = dir2.path().join("cfg.txt");
    std::fs::write(
        &cfg2,
        format!(
            "global\n  stats socket {} level admin\ndefaults\n  mode http\n  \
             timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend f\n  bind 127.0.0.1:{} ssl crt {} tls-ticket-keys {}\n  http-request return status 200\n",
            sock2.display(),
            addr2.port(),
            env.cert.display(),
            env.keys.display()
        ),
    )
    .expect("cfg2");
    let mut child2 = Command::new(bin())
        .arg("-f")
        .arg(&cfg2)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy 2");
    let err2 = child2.stderr.take().expect("stderr");
    let stderr2 = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = std::sync::Arc::clone(&stderr2);
    thread::spawn(move || {
        let mut r = std::io::BufReader::new(err2);
        let mut chunk = vec![0u8; 65536];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut s = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    s.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
                Err(_) => break,
            }
        }
    });
    let started = Instant::now();
    while !sock2.exists() {
        assert!(started.elapsed() < Duration::from_secs(10),
            "no stats socket on proxy 2: {}", &*stderr2.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_listening(addr2), "proxy 2 never listened");
    let _guard = Proc(child2);

    ticket_and_resume(&env, env.addr, "-tls1_2", "k2 same process");
    ticket_and_resume(&env, addr2, "-tls1_2", "k2 second process");
    // The `g` frontend (no tls-ticket-keys) must not resume a ticket from `f`.
    let sess = sess_file(env._dir.path());
    let _out1 = s_client(env.addr, "-tls1_2", Some(&sess), None);
    let out2 = s_client(env.g_addr, "-tls1_2", None, Some(&sess));
    assert!(new_session(&out2), "k2 g: expected a New session:\n{out2}");
}

#[test]
fn k3() {
    let env = setup();
    let _p = start(&env, true);
    ticket_and_resume(&env, env.addr, "-tls1_3", "k3 same process");
    let sess = sess_file(env._dir.path());
    let _out1 = s_client(env.addr, "-tls1_3", Some(&sess), None);
    let out2 = s_client(env.g_addr, "-tls1_3", None, Some(&sess));
    assert!(new_session(&out2), "k3 g: expected a New session:\n{out2}");
}

#[test]
fn k4() {
    let env = setup();
    let _p = start(&env, true);
    let out = cli_cmd(&env.sock, "show tls-keys");
    let expected = format!("# id (file)\n0 ({})\n\n", env.keys.display());
    assert_eq!(out, expected, "k4");
}

#[test]
fn k5() {
    let env = setup();
    let _p = start(&env, true);
    for cmd in ["show tls-keys *", &format!("show tls-keys {}", env.keys.display()), "show tls-keys #0"] {
        let out = cli_cmd(&env.sock, cmd);
        let mut expected = format!("# id secret\n# 0 ({})\n", env.keys.display());
        for (i, k) in env.keys_in_order.iter().enumerate() {
            expected.push_str(&format!("0.{i} {k}\n"));
        }
        expected.push('\n');
        assert_eq!(out, expected, "k5: {cmd}");
    }
}

#[test]
fn k6() {
    let env = setup();
    let _p = start(&env, true);
    // A new 48-byte key, base64.
    let raw = Command::new("openssl").arg("rand").arg("48").output().expect("openssl rand");
    let new_key = b64(&raw.stdout);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} {new_key}", env.keys.display()));
    assert_eq!(out, "TLS ticket key updated!\n\n", "k6 set");
    let out = cli_cmd(&env.sock, "show tls-keys #0");
    let mut expected = format!("# id secret\n# 0 ({})\n", env.keys.display());
    expected.push_str(&format!("0.0 {}\n", env.keys_in_order[1]));
    expected.push_str(&format!("0.1 {}\n", env.keys_in_order[2]));
    expected.push_str(&format!("0.2 {new_key}\n"));
    expected.push('\n');
    assert_eq!(out, expected, "k6 show");
}

#[test]
fn k7() {
    let env = setup();
    let _p = start(&env, true);
    let sess = sess_file(env._dir.path());
    let _out1 = s_client(env.addr, "-tls1_2", Some(&sess), None);
    // After one set, the ticket must still resume (the encryption key is the second-to-last
    // of the ring, so the old key is still in the ring).
    let raw = Command::new("openssl").arg("rand").arg("48").output().expect("openssl rand");
    let new_key = b64(&raw.stdout);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} {new_key}", env.keys.display()));
    assert!(out.contains("TLS ticket key updated!"), "k7 set 1: {out}");
    let out2 = s_client(env.addr, "-tls1_2", None, Some(&sess));
    assert!(was_resumed(&out2), "k7 after 1 set: not resumed:\n{out2}");
    // After two sets, the encryption key is the third-to-last, so the old key is gone.
    let raw = Command::new("openssl").arg("rand").arg("48").output().expect("openssl rand");
    let new_key2 = b64(&raw.stdout);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} {new_key2}", env.keys.display()));
    assert!(out.contains("TLS ticket key updated!"), "k7 set 2: {out}");
    let out3 = s_client(env.addr, "-tls1_2", None, Some(&sess));
    assert!(new_session(&out3), "k7 after 2 sets: expected a New session:\n{out3}");
}

#[test]
fn k8() {
    let env = setup();
    let _p = start(&env, true);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} shortkey", env.keys.display()));
    assert_eq!(out, "'set ssl tls-key' received a key of wrong size.\n\n", "k8 shortkey");
    let raw = Command::new("openssl").arg("rand").arg("80").output().expect("openssl rand");
    let long = b64(&raw.stdout);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} {long}", env.keys.display()));
    assert_eq!(out, "'set ssl tls-key' received a key of wrong size.\n\n", "k8 80-byte key");
}

#[test]
fn k9() {
    let env = setup();
    let _p = start(&env, true);
    let out = cli_cmd(&env.sock, "set ssl tls-key nosuch abc");
    assert_eq!(out, "'set ssl tls-key' unable to locate referenced filename\n\n", "k9 set");
    let out = cli_cmd(&env.sock, "show tls-keys nosuch");
    assert_eq!(out, "'show tls-keys' unable to locate referenced filename\n\n", "k9 show");
}

#[test]
fn k10() {
    let env = setup();
    let _p = start(&env, true);
    let out = cli_cmd(&env.sock, "set ssl tls-key");
    assert_eq!(
        out,
        "'set ssl tls-key' expects a filename and the new TLS key in base64 encoding.\n\n",
        "k10"
    );
}

#[test]
fn k13_invalid_base64() {
    let env = setup();
    let _p = start(&env, true);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} !!!not-base64!!!", env.keys.display()));
    assert_eq!(
        out,
        "'set ssl tls-key' received invalid base64 encoded TLS key.\n\n",
        "k13 invalid base64"
    );
}

#[test]
fn k11() {
    let env = setup();
    // An `operator`-level socket.
    let cfg = env._dir.path().join("cfg_op.txt");
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {} level operator\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{} ssl crt {} tls-ticket-keys {}\n  http-request return status 200\n",
            env.sock.display(),
            env.addr.port(),
            env.cert.display(),
            env.keys.display()
        ),
    )
    .expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let err = child.stderr.take().expect("stderr");
    let stderr = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = std::sync::Arc::clone(&stderr);
    thread::spawn(move || {
        let mut r = std::io::BufReader::new(err);
        let mut chunk = vec![0u8; 65536];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut s = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    s.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
                Err(_) => break,
            }
        }
    });
    let started = Instant::now();
    while !env.sock.exists() {
        assert!(started.elapsed() < Duration::from_secs(10),
            "no stats socket: {}", &*stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        thread::sleep(Duration::from_millis(20));
    }
    let _guard = Proc(child);
    let out = cli_cmd(&env.sock, "show tls-keys *");
    assert_eq!(out, "Permission denied\n\n", "k11 show");
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} abc", env.keys.display()));
    assert_eq!(out, "Permission denied\n\n", "k11 set");
}

#[test]
fn k12() {
    let env = setup();
    let _p = start(&env, false);
    ticket_and_resume(&env, env.g_addr, "-tls1_2", "k12 g alone");
}

// Review (Claude, 2026-12-19). Measured on HAProxy 3.5-dev11 (~/reference/haproxy):
// a ticket from a `tls-ticket-keys` ring advertises `tune.ssl.lifetime` as its lifetime hint
// and is refused once it is older than that (a new session, TLS 1.2 and 1.3); `set ssl
// tls-key` takes `#<id>` as well as the filename, and ignores words after the key.

/// The proxy with `tune.ssl.lifetime <secs>` and the key file on `frontend f`.
fn start_with_lifetime(env: &Env, secs: u32) -> Proc {
    let cfg = config(env, true).replacen("global\n", &format!("global\n  tune.ssl.lifetime {secs}\n"), 1);
    let path = env._dir.path().join("cfg-lifetime.txt");
    std::fs::write(&path, cfg).expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proc(child);
    let started = Instant::now();
    while std::os::unix::net::UnixStream::connect(&env.sock).is_err() {
        assert!(started.elapsed() < Duration::from_secs(10), "stats socket never accepted ({})", bin());
        thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_listening(env.addr), "proxy never listened ({})", bin());
    p
}

/// `openssl s_client` that closes stdin after 0.4 s (the TLS 1.3 ticket arrives after the
/// handshake), so one run takes ~0.5 s rather than the client timeout.
fn s_client_quick(addr: SocketAddr, tls_flag: &str, sess_out: Option<&Path>, sess_in: Option<&Path>) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client").arg("-connect").arg(addr.to_string()).arg(tls_flag);
    if let Some(f) = sess_out {
        cmd.arg("-sess_out").arg(f);
    }
    if let Some(f) = sess_in {
        cmd.arg("-sess_in").arg(f);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    thread::sleep(Duration::from_millis(400));
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait openssl s_client");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

#[test]
fn review_ticket_lifetime_hint_is_tune_ssl_lifetime() {
    let env = setup();
    let _p = start_with_lifetime(&env, 3);
    for flag in ["-tls1_2", "-tls1_3"] {
        let out = s_client_quick(env.addr, flag, None, None);
        assert!(out.contains("TLS session ticket lifetime hint: 3 (seconds)"), "{flag}: {out}");
    }
}

#[test]
fn review_a_ticket_older_than_tune_ssl_lifetime_is_not_resumed() {
    let env = setup();
    let _p = start_with_lifetime(&env, 3);
    for flag in ["-tls1_2", "-tls1_3"] {
        let sess = env._dir.path().join(format!("sess{flag}.pem"));
        let issued = Instant::now();
        let _ = s_client_quick(env.addr, flag, Some(&sess), None);
        // The ticket was made somewhere between the two: at the latest now.
        let received = Instant::now();
        let out = s_client_quick(env.addr, flag, None, Some(&sess));
        assert!(issued.elapsed() < Duration::from_secs(3), "{flag}: too slow to test the fresh ticket");
        assert!(was_resumed(&out), "{flag}: a fresh ticket must resume:\n{out}");
        thread::sleep(Duration::from_secs(4).saturating_sub(received.elapsed()));
        let out = s_client_quick(env.addr, flag, None, Some(&sess));
        assert!(new_session(&out), "{flag}: a ticket older than tune.ssl.lifetime must not resume:\n{out}");
    }
}

#[test]
fn review_set_ssl_tls_key_takes_an_id_reference() {
    let env = setup();
    let _p = start(&env, true);
    let raw = Command::new("openssl").arg("rand").arg("48").output().expect("openssl rand");
    let new_key = b64(&raw.stdout);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key #0 {new_key}"));
    assert_eq!(out, "TLS ticket key updated!\n\n", "#0");
    let out = cli_cmd(&env.sock, "show tls-keys #0");
    assert!(out.contains(&format!("0.2 {new_key}\n")), "#0 not rotated in: {out}");
    // A bare "#" is id 0 on the oracle (strtol of an empty string).
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key # {new_key}"));
    assert_eq!(out, "TLS ticket key updated!\n\n", "#");
    for bad in ["#9", "#0x", "#-1"] {
        let out = cli_cmd(&env.sock, &format!("set ssl tls-key {bad} {new_key}"));
        assert_eq!(out, "'set ssl tls-key' unable to locate referenced filename\n\n", "{bad}");
    }
}

#[test]
fn review_set_ssl_tls_key_ignores_words_after_the_key() {
    let env = setup();
    let _p = start(&env, true);
    let raw = Command::new("openssl").arg("rand").arg("48").output().expect("openssl rand");
    let new_key = b64(&raw.stdout);
    let out = cli_cmd(&env.sock, &format!("set ssl tls-key {} {new_key} extra", env.keys.display()));
    assert_eq!(out, "TLS ticket key updated!\n\n");
}
