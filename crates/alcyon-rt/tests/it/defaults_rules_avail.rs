// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! Sample-fetch availability, warnings, and run-time values for `defaults` HTTP/TCP rules
//! (T720, `http-rules/default_rules`).
//!
//! Run with `T281_ORACLE=/path/to/haproxy` to verify every case against HAProxy itself.

use crate::common;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

static RUN: AtomicU32 = AtomicU32::new(0);

fn check_files(files: &[(&str, &str)]) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!(
        "defaults-rules-avail-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cmd = Command::new(bin());
    cmd.arg("-c").current_dir(&dir);
    for (name, body) in files {
        std::fs::write(dir.join(name), body).unwrap();
        cmd.arg("-f").arg(name);
    }
    let out = cmd.output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    (out.status.success(), combined)
}

fn check(cfg: &str) -> (bool, String) {
    check_files(&[("t.cfg", cfg)])
}

#[test]
fn defaults_backend_fetches_are_accepted_for_backend_and_frontend() {
    let port = common::reserve_port();
    let cfg = format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults common\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client 5s\n\
         \x20 timeout server 5s\n\
         defaults def_front from common\n\
         \x20 tcp-request content set-var(txn.tfe) be_name\n\
         \x20 tcp-request content set-var-fmt(txn.tff) \"%[be_name]\"\n\
         \x20 http-request set-header x-fe \"%[be_name]\"\n\
         \x20 http-request set-var(txn.fe) be_name\n\
         defaults def_back from common\n\
         \x20 tcp-request content set-var(txn.tbe) be_name\n\
         \x20 tcp-request content set-var-fmt(txn.tbf) \"%[be_name]\"\n\
         \x20 http-request set-header x-be \"%[be_name]\"\n\
         \x20 http-request set-var(txn.be) be_name\n\
         frontend fe from def_front\n\
         \x20 bind 127.0.0.1:{port}\n\
         \x20 default_backend be\n\
         backend be from def_back\n\
         \x20 server s1 127.0.0.1:1\n"
    );
    let (ok, out) = check(&cfg);
    assert!(ok, "expected defaults backend fetches to load, got:\n{out}");
}

#[test]
fn frontend_own_backend_fetches_are_still_refused() {
    let port = common::reserve_port();
    for (rule, want) in [
        (
            "http-request set-header x-be \"%[be_name]\"",
            "error detected in frontend 'fe' while parsing 'http-request set-header' rule : sample fetch <be_name> may not be reliably used here because it needs 'backend' which is not available here.",
        ),
        (
            "http-request set-var(txn.be) be_name",
            "error detected in frontend 'fe' while parsing 'http-request set-var(txn.be)' rule : fetch method 'set-var(txn.be)' extracts information from 'backend', none of which is available here.",
        ),
    ] {
        let cfg = format!(
            "global\n\
             \x20 maxconn 100\n\
             defaults d\n\
             \x20 mode http\n\
             \x20 timeout connect 5s\n\
             \x20 timeout client 5s\n\
             \x20 timeout server 5s\n\
             frontend fe from d\n\
             \x20 bind 127.0.0.1:{port}\n\
             \x20 {rule}\n"
        );
        let (ok, out) = check(&cfg);
        assert!(!ok, "{rule}: expected refusal, got:\n{out}");
        assert!(out.contains(want), "{rule}: expected {want:?}, got:\n{out}");
    }
}

#[test]
fn defaults_unavailable_fetches_are_still_refused_in_earlier_defaults() {
    let port = common::reserve_port();
    for (rule, want) in [
        (
            "http-request set-header x-st \"%[status]\"",
            "error detected in defaults 'd1' while parsing 'http-request set-header' rule : sample fetch <status> may not be reliably used here because it needs 'HTTP response' which is not available here.",
        ),
        (
            "http-request set-var(txn.st) status",
            "error detected in defaults 'd1' while parsing 'http-request set-var(txn.st)' rule : fetch method 'set-var(txn.st)' extracts information from 'HTTP response', none of which is available here.",
        ),
        (
            "http-request set-header x-srv \"%[srv_name]\"",
            "error detected in defaults 'd1' while parsing 'http-request set-header' rule : sample fetch <srv_name> may not be reliably used here because it needs 'server' which is not available here.",
        ),
    ] {
        let cfg = format!(
            "global\n\
             \x20 maxconn 100\n\
             defaults d1\n\
             \x20 mode http\n\
             \x20 timeout connect 5s\n\
             \x20 timeout client 5s\n\
             \x20 timeout server 5s\n\
             \x20 {rule}\n\
             defaults d2\n\
             \x20 mode http\n\
             \x20 timeout connect 5s\n\
             \x20 timeout client 5s\n\
             \x20 timeout server 5s\n\
             frontend fe from d2\n\
             \x20 bind 127.0.0.1:{port}\n"
        );
        let (ok, out) = check(&cfg);
        assert!(!ok, "{rule}: expected refusal, got:\n{out}");
        assert!(out.contains(want), "{rule}: expected {want:?}, got:\n{out}");
    }
}

#[test]
fn defaults_capture_unique_id_and_tcp_conn_sess_refuse_backend_fetches() {
    let port = common::reserve_port();
    let hdr = "  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";
    // http-request capture in defaults is frontend-only (SMP_VAL_FE_HRQ_HDR).
    let (ok, out) = check(&format!(
        "defaults d\n{hdr}  http-request capture be_name len 5\nfrontend fe from d\n  bind 127.0.0.1:{port}\n"
    ));
    let want = "error detected in defaults 'd' while parsing 'http-request capture' rule : fetch method 'be_name' extracts information from 'backend', none of which is available here.";
    assert!(!ok && out.contains(want), "capture in defaults: expected {want:?}, got:\n{out}");

    // unique-id-format %[be_name] in named and anonymous defaults inherited by a frontend.
    let uid_want = "failed to parse unique-id : sample fetch <be_name> may not be reliably used here because it needs 'backend' which is not available here.";
    for cfg in [
        format!("defaults d\n{hdr}  unique-id-format %[be_name]\nfrontend fe from d\n  bind 127.0.0.1:{port}\n"),
        format!("defaults\n{hdr}  unique-id-format %[be_name]\nfrontend fe\n  bind 127.0.0.1:{port}\n"),
    ] {
        let (ok, out) = check(&cfg);
        assert!(!ok && out.contains(uid_want), "unique-id-format: expected {uid_want:?}, got:\n{out}");
    }

    // unique-id-format %[be_name] in defaults inherited by a listen is accepted.
    let (ok, out) = check(&format!(
        "defaults d\n{hdr}  unique-id-format %[be_name]\nlisten li from d\n  bind 127.0.0.1:{port}\n  server s 127.0.0.1:1\n"
    ));
    assert!(ok, "unique-id-format in listen from defaults: expected ok, got:\n{out}");

    // tcp-request connection/session never have backend capability, even in defaults.
    for (rule, want) in [
        (
            "tcp-request connection set-var(txn.a) be_name",
            "fetch method 'set-var(txn.a)' extracts information from 'backend', none of which is available here",
        ),
        (
            "tcp-request session set-var(txn.a) be_name",
            "fetch method 'set-var(txn.a)' extracts information from 'backend', none of which is available here",
        ),
        (
            "tcp-request connection set-var-fmt(txn.a) %[be_name]",
            "sample fetch <be_name> may not be reliably used here because it needs 'backend' which is not available here",
        ),
    ] {
        let (ok, out) = check(&format!(
            "defaults d\n{hdr}  {rule}\nfrontend fe from d\n  bind 127.0.0.1:{port}\n"
        ));
        assert!(!ok && out.contains(want), "{rule}: expected {want:?}, got:\n{out}");
    }
}

#[test]
fn defaults_acl_warnings_match_haproxy() {
    let port = common::reserve_port();
    let hdr = "  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

    // http-request deny if { be_name x } in defaults inherited by a frontend: no warning.
    let (ok, out) = check(&format!(
        "defaults d\n{hdr}  http-request deny if {{ be_name x }}\nfrontend fe from d\n  bind 127.0.0.1:{port}\n"
    ));
    assert!(ok, "http-request acl in defaults: expected ok, got:\n{out}");
    assert!(!out.contains("will never match"), "unexpected warning:\n{out}");

    // tcp-request connection/session reject if { be_name x } in defaults: warns.
    for stage in ["connection", "session"] {
        let (ok, out) = check(&format!(
            "defaults d\n{hdr}  tcp-request {stage} reject if {{ be_name x }}\nfrontend fe from d\n  bind 127.0.0.1:{port}\n"
        ));
        let want = format!(
            "anonymous acl will never match in 'tcp-request {stage}' because it uses keyword 'be_name' which is incompatible with 'frontend tcp-request {stage} rule'"
        );
        assert!(ok, "tcp-request {stage} acl in defaults: expected ok, got:\n{out}");
        assert!(out.contains(&want), "tcp-request {stage}: expected {want:?}, got:\n{out}");
    }
}

#[test]
fn two_files_own_frontend_rule_on_same_line_as_defaults_rule_is_refused() {
    let port = common::reserve_port();
    let f0 = "defaults d\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n  http-request set-var(txn.a) str(x)\n";
    let f1 = format!(
        "#\n#\n#\nfrontend fe from d\n  bind 127.0.0.1:{port}\n  http-request set-var(txn.b) be_name\n"
    );
    let (ok, out) = check_files(&[("a.cfg", f0), ("b.cfg", &f1)]);
    let want = "error detected in frontend 'fe' while parsing 'http-request set-var(txn.b)' rule : fetch method 'set-var(txn.b)' extracts information from 'backend', none of which is available here.";
    assert!(!ok && out.contains(want), "two-file case: expected {want:?}, got:\n{out}");
}

#[test]
fn frontend_inherited_backend_fetches_return_haproxy_runtime_values() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bp = listener.local_addr().unwrap().port();
    let fp = common::reserve_port();
    let (tx, rx) = mpsc::channel::<String>();

    let srv = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = s.read(&mut tmp).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });

    let fetches = [
        ("be_name", "fe"),
        ("be_id", "2"),
        ("be_connect_timeout", "0"),
        ("be_max_retries", "3"),
        ("be_queue_timeout", "0"),
        ("be_server_timeout", "0"),
        ("be_tarpit_timeout", "5000"),
        ("be_tunnel_timeout", "0"),
        ("cur_connect_timeout", "0"),
        ("cur_max_retries", "0"),
        ("cur_queue_timeout", "0"),
        ("cur_server_timeout", "0"),
        ("cur_tarpit_timeout", "5000"),
        ("cur_tunnel_timeout", "0"),
    ];

    let mut tcp_rules = String::new();
    let mut http_rules = String::new();
    for (f, _) in fetches {
        tcp_rules.push_str(&format!("  tcp-request content set-var(txn.t_{f}) {f}\n"));
        http_rules.push_str(&format!("  http-request set-header x-h-{f} \"%[{f}]\"\n"));
        http_rules.push_str(&format!("  http-request set-header x-t-{f} \"%[var(txn.t_{f})]\"\n"));
    }

    let cfg = format!(
        "global\n\
         \x20 maxconn 100\n\
         defaults d\n\
         \x20 mode http\n\
         \x20 timeout connect 1s\n\
         \x20 timeout client 2s\n\
         \x20 timeout server 3s\n\
         \x20 timeout queue 4s\n\
         \x20 timeout tarpit 5s\n\
         \x20 timeout tunnel 6s\n\
         \x20 retries 7\n\
         {tcp_rules}\
         {http_rules}\
         frontend fe from d\n\
         \x20 bind 127.0.0.1:{fp}\n\
         \x20 default_backend be\n\
         defaults e\n\
         \x20 mode http\n\
         \x20 timeout connect 10s\n\
         \x20 timeout client 20s\n\
         \x20 timeout server 30s\n\
         backend be from e\n\
         \x20 server s 127.0.0.1:{bp}\n"
    );

    let dir = std::env::temp_dir().join(format!(
        "defaults-rules-rt-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("t.cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();

    let mut child = Command::new(bin())
        .args(["-db", "-f"])
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut cli = loop {
        match TcpStream::connect(("127.0.0.1", fp)) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = child.kill();
                let out = child.wait_with_output().unwrap();
                panic!("proxy did not listen ({e}): {}", String::from_utf8_lossy(&out.stderr));
            }
        }
    };
    let _ = cli.set_read_timeout(Some(Duration::from_secs(5)));
    cli.write_all(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").unwrap();
    let mut resp = Vec::new();
    let _ = cli.read_to_end(&mut resp);

    let req = rx.recv_timeout(Duration::from_secs(5)).expect("backend received request");
    let _ = srv.join();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);

    let mut hdrs = std::collections::HashMap::new();
    for line in req.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    for (f, want) in fetches {
        let got_h = hdrs.get(&format!("x-h-{f}")).map(String::as_str);
        let got_t = hdrs.get(&format!("x-t-{f}")).map(String::as_str);
        assert_eq!(got_h, Some(want), "http-request {f}: got {got_h:?}, want {want:?}\nreq:\n{req}");
        assert_eq!(got_t, Some(want), "tcp-request content {f}: got {got_t:?}, want {want:?}\nreq:\n{req}");
    }
}
