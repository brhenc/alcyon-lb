// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The global `tune.ssl.cachesize` and `tune.ssl.lifetime` (T281).
//!
//! Alcyon's TLS session cache is fixed at 20000 entries and 7200 s; the two global keywords
//! that change them were refused. This measures them against the oracle the way the task
//! table does: `openssl s_client` (first connection with `-sess_out`, the second with
//! `-sess_in`), the second handshake's resumption read from the `ssl_fc_is_resumed` fetch,
//! and the load rows through `haproxy -c`.
//!
//! "Resumed" means the second handshake reuses the first's session. `-no_ticket` makes TLS 1.2
//! resume by session ID only. The first connection is closed right after its handshake, and the
//! waits between the two handshakes are the ones in the task table (so T2/T4 are the slow rows).
//!
//! Run against `HAProxy` with `T281_ORACLE=/path/to/haproxy`.

use crate::common;

use std::io::Write;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::path::Path;
use tempfile::NamedTempFile;

/// The binary under test: `HAProxy` when `T281_ORACLE` is set, Alcyon otherwise.
fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A self-signed certificate for `localhost` and `127.0.0.1` (ECDSA, as rcgen makes it), one PEM.
fn cert() -> NamedTempFile {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().unwrap();
    let c = params.self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    f
}

/// Starts the binary with `cfg`, waits for it to listen on every address in `listening`.
fn start(cfg: &str, listening: &[SocketAddr]) -> (Proc, NamedTempFile) {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let child = Command::new(proxy_bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proc(child);
    for a in listening {
        assert!(common::wait_listening(*a), "proxy never listened on {a}");
    }
    (p, f)
}

/// One GET with `openssl s_client`, limited to `version` (`tls1_2` or `tls1_3`). `-no_ticket`
/// restricts 1.2 resumption to the session ID; `-sess_out`/`-sess_in` save/load the session.
/// The full output (handshake plus the HTTP response) is returned.
fn s_client(addr: SocketAddr, version: &str, no_ticket: bool, sess_out: Option<&Path>, sess_in: Option<&Path>) -> String {
    let mut args: Vec<String> = vec!["s_client".into(), "-connect".into(), addr.to_string(), format!("-{version}"), "-ign_eof".into()];
    if no_ticket {
        args.push("-no_ticket".into());
    }
    if let Some(p) = sess_out {
        args.push("-sess_out".into());
        args.push(p.to_str().unwrap().to_string());
    }
    if let Some(p) = sess_in {
        args.push("-sess_in".into());
        args.push(p.to_str().unwrap().to_string());
    }
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("openssl s_client");
    child.stdin.take().unwrap().write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let out = child.wait_with_output().unwrap();
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// The `x-resumed` value (`ssl_fc_is_resumed`) from the HTTP response, if any.
fn resumed(out: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.strip_prefix("x-resumed:").map(|v| v.trim().to_string()))
}

/// The session ID the server offered on this handshake; empty (but present) when the server sent
/// none. `None` when there was no `SSL-Session` block at all.
fn session_id(out: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("Session-ID:").map(|v| v.trim().to_string()))
}

/// The global section of the config: the `global` keyword, `thread-groups 1`, and the extra
/// keyword line (or nothing when `global` is empty).
fn global_section(keyword: &str) -> String {
    if keyword.is_empty() {
        "global\n  thread-groups 1\n".to_string()
    } else {
        format!("global\n  thread-groups 1\n  {keyword}\n")
    }
}

/// Runs one pair of handshakes against a fresh proxy configured with `keyword`: the first
/// connection saves its session, the second (after `wait` seconds) tries to resume it. Returns
/// the raw output of each connection; the second is empty when the first connection saved no
/// session to resume (a disabled cache hands out none, so there is no second connection).
fn handshake(keyword: &str, version: &str, no_ticket: bool, wait: u32) -> (String, String) {
    let crt = cert();
    let a = common::reserve_addr();
    let cfg = format!(
        "{}defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend f\n  bind {} ssl crt {}\n  http-request return status 200 hdr x-resumed \"%[ssl_fc_is_resumed]\"\n",
        global_section(keyword),
        a,
        crt.path().display()
    );
    let (_p, _f) = start(&cfg, &[a]);
    let sess = NamedTempFile::new().unwrap();
    let first = s_client(a, version, no_ticket, Some(sess.path()), None);
    std::thread::sleep(std::time::Duration::from_secs(u64::from(wait)));
    // `NamedTempFile` pre-creates the path, so "a session was saved" means the file is
    // non-empty: when the cache is off (or `-no_ticket`) the server hands out no session and
    // `s_client` writes nothing, leaving the file empty.
    let second = if std::fs::metadata(sess.path()).map(|m| m.len()).unwrap_or(0) > 0 {
        s_client(a, version, no_ticket, None, Some(sess.path()))
    } else {
        String::new()
    };
    (first, second)
}

/// Runs the proxy's config check on a config that only contains the global `keyword`; returns the
/// exit code and the combined output.
fn config_check(keyword: &str) -> (i32, String) {
    let crt = cert();
    let mut path = NamedTempFile::new().unwrap();
    let cfg = format!(
        "{}defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:1 ssl crt {}\n",
        global_section(keyword),
        crt.path().display()
    );
    path.write_all(cfg.as_bytes()).unwrap();
    let out = Command::new(proxy_bin())
        .arg("-c")
        .arg("-f")
        .arg(path.path())
        .output()
        .expect("run -c");
    let code = out.status.code().unwrap_or(-1);
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (code, text)
}

#[test]
fn r1_default_resumes_by_session_id() {
    let (first, second) = handshake("", "tls1_2", true, 0);
    assert_eq!(resumed(&first), Some("0".into()), "first must be new: {first}");
    assert_eq!(resumed(&second), Some("1".into()), "second must be resumed: {second}");
}

#[test]
fn r2_default_resumes_after_five_seconds() {
    let (_first, second) = handshake("", "tls1_2", true, 5);
    assert_eq!(resumed(&second), Some("1".into()), "second must be resumed: {second}");
}

#[test]
fn c1_cachesize_zero_offers_no_session_id() {
    let (first, second) = handshake("tune.ssl.cachesize 0", "tls1_2", true, 0);
    // The cache is off: no session ID is handed out at all, so there is nothing to resume.
    assert_eq!(session_id(&first), Some("".into()), "no session ID may be offered: {first}");
    assert!(second.is_empty(), "no session was saved, so no second connection: {second}");
}

#[test]
fn c2_cachesize_zero_tickets_still_resume() {
    let (_first, second) = handshake("tune.ssl.cachesize 0", "tls1_2", false, 0);
    assert_eq!(resumed(&second), Some("1".into()), "tickets must still resume: {second}");
}

#[test]
fn c3_cachesize_zero_tls13_still_resumes() {
    let (_first, second) = handshake("tune.ssl.cachesize 0", "tls1_3", false, 0);
    assert_eq!(resumed(&second), Some("1".into()), "TLS 1.3 tickets must still resume: {second}");
}

#[test]
fn c4_cachesize_non_numeric_loads_as_zero() {
    let (first, _second) = handshake("tune.ssl.cachesize abc", "tls1_2", true, 0);
    // `abc` loads and is read as 0, like C1: no session ID is offered.
    assert_eq!(session_id(&first), Some("".into()), "abc is read as 0, no session ID: {first}");
}

#[test]
fn t1_lifetime_six_seconds_resumes_at_two() {
    let (_first, second) = handshake("tune.ssl.lifetime 6s", "tls1_2", true, 2);
    assert_eq!(resumed(&second), Some("1".into()), "resumed within the lifetime: {second}");
}

#[test]
fn t2_lifetime_six_seconds_new_at_seven() {
    let (_first, second) = handshake("tune.ssl.lifetime 6s", "tls1_2", true, 7);
    assert_eq!(resumed(&second), Some("0".into()), "expired past the lifetime: {second}");
}

#[test]
fn t3_lifetime_six_seconds_tickets_resume_at_two() {
    let (_first, second) = handshake("tune.ssl.lifetime 6s", "tls1_2", false, 2);
    assert_eq!(resumed(&second), Some("1".into()), "ticket still valid: {second}");
}

#[test]
fn t4_lifetime_six_seconds_tickets_new_at_eight() {
    let (_first, second) = handshake("tune.ssl.lifetime 6s", "tls1_2", false, 8);
    assert_eq!(resumed(&second), Some("0".into()), "ticket expired too: {second}");
}

/// T5: a one-second lifetime still resumes by ticket at once (the session-ID cache is off, so
/// only the ticket can resume). The ticket keys must not rotate on every ticket.
#[test]
fn t5_lifetime_one_second_tickets_resume_at_once() {
    let (_first, second) = handshake("tune.ssl.lifetime 1\n  tune.ssl.cachesize 0", "tls1_2", false, 0);
    assert_eq!(resumed(&second), Some("1".into()), "ticket within its lifetime: {second}");
}

#[test]
fn l1_lifetime_without_argument_is_refused() {
    let (code, text) = config_check("tune.ssl.lifetime");
    assert_eq!(code, 1, "must exit 1:\n{text}");
    assert!(
        text.contains("'tune.ssl.lifetime' expects ssl sessions <lifetime> in seconds as argument."),
        "unexpected message:\n{text}"
    );
}

#[test]
fn l2_lifetime_bad_character_is_refused() {
    let (code, text) = config_check("tune.ssl.lifetime abc");
    assert_eq!(code, 1, "must exit 1:\n{text}");
    assert!(
        text.contains("unexpected character 'a' in argument to <tune.ssl.lifetime>."),
        "unexpected message:\n{text}"
    );
}

#[test]
fn l3_lifetime_negative_is_refused() {
    let (code, text) = config_check("tune.ssl.lifetime -1");
    assert_eq!(code, 1, "must exit 1:\n{text}");
    assert!(
        text.contains("unexpected character '-' in argument to <tune.ssl.lifetime>."),
        "unexpected message:\n{text}"
    );
}

#[test]
fn l4_cachesize_without_argument_is_refused() {
    let (code, text) = config_check("tune.ssl.cachesize");
    assert_eq!(code, 1, "must exit 1:\n{text}");
    assert!(
        text.contains("'tune.ssl.cachesize' expects an integer argument."),
        "unexpected message:\n{text}"
    );
}

#[test]
fn l5_cachesize_negative_is_refused() {
    let (code, text) = config_check("tune.ssl.cachesize -1");
    assert_eq!(code, 1, "must exit 1:\n{text}");
    assert!(
        text.contains("'tune.ssl.cachesize' expects a positive numeric value."),
        "unexpected message:\n{text}"
    );
}

#[test]
fn l6_lifetime_zero_loads() {
    let (code, text) = config_check("tune.ssl.lifetime 0");
    assert_eq!(code, 0, "must load:\n{text}");
}
