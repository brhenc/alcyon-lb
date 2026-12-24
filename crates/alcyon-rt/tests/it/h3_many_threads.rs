// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! An HTTP/3 client that connects the moment Alcyon answers, with many worker threads (T210).
//!
//! Each worker has its own `SO_REUSEPORT` QUIC socket. They used to be bound from inside the
//! worker threads, one after the other, while the first workers were already serving: a
//! client that came early had its first datagrams hashed over a partial set of sockets, and
//! once the rest had joined the group its later datagrams were hashed to a worker that had
//! never heard of the connection. At `nbthread` 64 that failed most handshakes made in the
//! first second.
//!
//! HAProxy (3.5-dev7 with QUIC, `nbthread 8`, strace): the QUIC listener is one UDP socket,
//! bound on the main thread before the first `clone3`, and `show fd` lists it with
//! `tmask=0xff`, shared by all threads. At `nbthread 64`, 20 of 20 HTTP/3 requests made as
//! soon as its TCP port answered succeeded (this test with `ALCYON_TEST_BIN` pointing at it).

use crate::common;

use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use tempfile::NamedTempFile;

const NBTHREAD: usize = 64;
const ATTEMPTS: usize = 20;

fn require_curl_http3() {
    let ok = Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP3"));
    assert!(ok, "this test needs a curl with HTTP/3; it fails rather than skips");
}

/// Starts Alcyon (or `ALCYON_TEST_BIN`, to run this against HAProxy) with an HTTP/3 frontend
/// that answers every request itself, and waits only for its TCP port.
fn start() -> (common::Alcyon, NamedTempFile, SocketAddr) {
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let tcp = common::reserve_addr();
    let quic = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread {NBTHREAD}\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 10s\n  timeout server 10s\n\
         frontend fe\n  bind {tcp}\n  bind quic4@{quic} ssl crt {crt} alpn h3\n\
         \x20 http-request return status 200 content-type text/plain string \"ok\"\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = common::alcyon_command(std::env::var("ALCYON_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string()))
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn().map(common::Alcyon)
        .expect("spawn alcyon");
    assert!(common::wait_listening(tcp), "alcyon never started listening on {tcp}");
    (child, f, quic)
}

/// Starts Alcyon, then makes one HTTP/3 request at once.
/// Returns `None` on success, or what curl said.
fn one_attempt() -> Option<String> {
    let (mut child, _cfg, quic) = start();
    let out = Command::new("curl")
        .args(["-sS", "-i", "--http3-only", "-k", "--max-time", "5", "--resolve"])
        .arg(format!("localhost:{}:127.0.0.1", quic.port()))
        .arg(format!("https://localhost:{}/", quic.port()))
        .output()
        .expect("curl");
    common::stop(&mut child);
    let body = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    if body.starts_with("HTTP/3 200") && body.ends_with("ok") {
        None
    } else {
        Some(format!("{body:?} / {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

crate::h3_both_paths! {
fn h3_client_right_after_start_with_many_threads() {
    require_curl_http3();
    let failures: Vec<String> = (0..ATTEMPTS).filter_map(|_| one_attempt()).collect();
    assert!(
        failures.is_empty(),
        "{} of {ATTEMPTS} HTTP/3 requests made as soon as alcyon answered (nbthread {NBTHREAD}) failed:\n{failures:#?}",
        failures.len()
    );
}
}

crate::h3_both_paths! {
/// A QUIC address that cannot be bound stops the start, before any worker runs, with
/// HAProxy's alert. HAProxy (3.5-dev7 with QUIC), the port held by a UDP socket without
/// `SO_REUSEPORT`: exit status 1 and
/// `[ALERT] ... : Binding [<file>:10] for frontend fe: protocol quic4: cannot bind socket (Address already in use) for [127.0.0.1:18443].`
fn an_unbindable_quic_address_stops_the_start() {
    let held = std::net::UdpSocket::bind("127.0.0.1:0").expect("hold a UDP port");
    let quic = held.local_addr().expect("addr");
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let tcp = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 4\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 10s\n  timeout server 10s\n\
         frontend fe\n  bind {tcp}\n  bind quic4@{quic} ssl crt {crt} alpn h3\n\
         \x20 http-request return status 200 content-type text/plain string \"ok\"\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(f.path())
        .stdin(Stdio::null())
        .output()
        .expect("run alcyon");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {err}");
    let want = format!("for frontend fe: protocol quic4: cannot bind socket (Address already in use) for [{quic}].");
    assert!(err.contains("[ALERT]") && err.contains(&want), "want {want:?} in:\n{err}");
}
}


crate::h3_both_paths! {
/// A ClientHello in two datagrams (curl's, with post-quantum key shares) that the worker reads
/// in one go is answered at once (T710). The second datagram used to be dropped while the
/// first waited to be accepted, so the client got an ACK, waited three round trips and sent
/// it again. The process is stopped while curl sends both: they are in the socket together.
/// HAProxy (3.5-dev11 with QUIC): connected 95 ms into a stop of 100 ms, 6 of 6.
fn a_client_hello_in_two_datagrams_read_together_is_answered_at_once() {
    require_curl_http3();
    const STOP: std::time::Duration = std::time::Duration::from_millis(400);
    let (mut child, _cfg, quic) = start();
    let request = || {
        Command::new("curl")
            .args(["-s", "-o", "/dev/null", "-w", "%{http_code} %{time_appconnect}", "--http3-only", "-k", "--max-time", "5"])
            .arg(format!("https://127.0.0.1:{}/", quic.port()))
            .stdout(Stdio::piped())
            .spawn()
            .expect("curl")
    };
    let signal = |s: &str| assert!(Command::new("kill").args([s, &child.id().to_string()]).status().expect("kill").success());
    // The first answer: every worker runs.
    assert!(request().wait_with_output().is_ok_and(|o| o.stdout.starts_with(b"200")));
    // The fastest of three: a busy machine can delay one, a lost datagram delays each to
    // three times the stop.
    let fastest = (0..3)
        .map(|_| {
            signal("-STOP");
            let curl = request();
            std::thread::sleep(STOP);
            signal("-CONT");
            let out = String::from_utf8(curl.wait_with_output().expect("curl").stdout).expect("text");
            let (code, connected) = out.split_once(' ').expect("two fields");
            assert_eq!(code, "200", "{out}");
            connected.parse::<f64>().expect("seconds")
        })
        .fold(f64::MAX, f64::min);
    common::stop(&mut child);
    assert!(fastest < 2.0 * STOP.as_secs_f64(), "connected {fastest} s after the first datagram, stopped for {STOP:?}");
}
}
