// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A frontend's `default_backend` (and `use_backend`) may not name a `mode spop` backend (C0417).
//!
//! The oracle (HAProxy 3.6-dev1-c28e778eb) refuses a proxy whose `default_backend` or static
//! `use_backend` names a backend of a different mode, with one exception: a `tcp` proxy may use
//! an `http` backend. The check lives in `proxy_finalize` (`src/proxy.c`), and a `use_backend`
//! name that is a log-format expression (it contains `%`) is not known at load time, so it is
//! left to the runtime. `spop` backends are only reached through the SPOE engine's
//! `use-backend`, so a frontend must not name one as its `default_backend` or `use_backend`.
//!
//! Every expectation below was measured on the oracle:
//!
//! * D1 a `mode http` frontend whose `default_backend` names a `mode spop` backend is refused:
//!   `http frontend 'fe' (file:N) tries to use incompatible spop backend 'spop-be' (file:M) as
//!   its default backend (see 'mode').`;
//! * D2 the same from a `mode tcp` frontend is refused the same way (proxy mode `tcp`);
//! * D3 a static `use_backend` naming the spop backend is refused: `... in a 'use_backend' rule
//!   (see 'mode').`;
//! * D4 a dynamic `use_backend %[str(spop-be)]` is accepted at load time (`-c` exits 0) and, at
//!   run time, the request is routed to the spop backend, which has no usable server, so the
//!   client never gets a `200`;
//! * D5 the SPOE engine's own `use-backend` naming the spop backend is still accepted (`spoe-agent`
//!   is only loaded through `filter spoe config <file>`).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the oracle: they pass on both.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The part every row shares: `global`, `defaults` with the given mode, and the `mode spop`
/// backend the rows point at. The `spop-be` backend's server has no listener, so a request
/// routed there at run time has no usable server.
fn base(mode: &str) -> String {
    format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode {mode}\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         backend spop-be\n  mode spop\n  server agent 127.0.0.1:1\n"
    )
}

/// A config that must be refused at load: the proxy exits non-zero, and the `-c` re-run's output
/// contains every `needle`.
fn refused_load(cfg: &str, needles: &[&str]) {
    let bin = bin();
    let mut f = NamedTempFile::new().expect("tmp file");
    f.write_all(cfg.as_bytes()).expect("write the config");
    let status = common::alcyon_command(&bin)
        .args(["-f", f.path().to_str().unwrap()])
        .spawn()
        .expect("spawn the proxy")
        .wait()
        .expect("wait for the proxy");
    assert!(!status.success(), "the load succeeded where a refusal was expected:\n{cfg}");
    let out = Command::new(&bin)
        .args(["-c", "-f", f.path().to_str().unwrap()])
        .output()
        .expect("re-run with -c");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for needle in needles {
        assert!(
            all.contains(needle),
            "no {needle:?} in the load output:\n{all}\n\nconfig:\n{cfg}"
        );
    }
}

/// A config that must be accepted at load: the proxy's `-c` re-run exits 0.
fn accepted_load(cfg: &str) {
    let bin = bin();
    let mut f = NamedTempFile::new().expect("tmp file");
    f.write_all(cfg.as_bytes()).expect("write the config");
    let out = Command::new(&bin)
        .args(["-c", "-f", f.path().to_str().unwrap()])
        .output()
        .expect("re-run with -c");
    assert!(
        out.status.success(),
        "the load was refused where an acceptance was expected:\n{}\n\nconfig:\n{cfg}",
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    );
}

/// The status line of `GET /` to `fe`, or `"<nothing>"` if the proxy sends no response.
fn status_of(fe: SocketAddr) -> String {
    let mut c = match TcpStream::connect_timeout(&fe, Duration::from_secs(3)) {
        Ok(s) => s,
        Err(_) => return "<no connection>".to_string(),
    };
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .expect("send the request");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&got)
        .lines()
        .next()
        .unwrap_or("<nothing>")
        .to_string()
}

#[test]
fn d1_http_frontend_default_backend_to_spop_is_refused() {
    let fe = common::reserve_addr();
    let cfg = format!(
        "{}frontend fe\n  bind 127.0.0.1:{}\n  default_backend spop-be\n",
        base("http"),
        fe
    );
    refused_load(
        &cfg,
        &[
            "tries to use incompatible spop backend 'spop-be'",
            "as its default backend (see 'mode').",
        ],
    );
}

#[test]
fn d2_tcp_frontend_default_backend_to_spop_is_refused() {
    let fe = common::reserve_addr();
    let cfg = format!(
        "{}frontend fe\n  bind 127.0.0.1:{}\n  default_backend spop-be\n",
        base("tcp"),
        fe
    );
    refused_load(
        &cfg,
        &[
            "tries to use incompatible spop backend 'spop-be'",
            "as its default backend (see 'mode').",
        ],
    );
}

#[test]
fn d3_static_use_backend_to_spop_is_refused() {
    let fe = common::reserve_addr();
    let cfg = format!(
        "{}frontend fe\n  bind 127.0.0.1:{}\n  use_backend spop-be\n",
        base("http"),
        fe
    );
    refused_load(
        &cfg,
        &[
            "tries to use incompatible spop backend 'spop-be'",
            "in a 'use_backend' rule (see 'mode').",
        ],
    );
}

#[test]
fn d4_dynamic_use_backend_to_spop_is_accepted_and_fails_at_run_time() {
    let fe = common::reserve_addr();
    let cfg = format!(
        "{}frontend fe\n  bind 127.0.0.1:{}\n  use_backend %[str(spop-be)]\n",
        base("http"),
        fe
    );
    // The dynamic name is not known at load time, so the load must be accepted.
    accepted_load(&cfg);

    // At run time the dynamic name resolves to the spop backend, which has no usable server, so
    // the client never gets a 200 (Alcyon answers 503, the oracle closes the connection).
    let mut f = NamedTempFile::new().expect("tmp file");
    f.write_all(cfg.as_bytes()).expect("write the config");
    let mut child = common::alcyon_command(&bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the proxy");
    assert!(common::wait_listening(fe), "the proxy did not start listening");
    let status = status_of(fe);
    assert!(
        !status.starts_with("HTTP/1.1 200"),
        "the client got a 200 from a spop backend: {status}"
    );
    common::stop(&mut child);
}

#[test]
fn d5_spoe_use_backend_to_spop_is_accepted() {
    // The SPOE engine's own `use-backend` naming the spop backend is the intended use, so it is
    // accepted. The agent is only loaded through `filter spoe config <file>`.
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("alcyon_spop_defaultbe_d5_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create dir");
    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        "spoe-agent sample\n  use-backend spop-be\n",
    )
    .expect("write the spoe config");
    let cfg = format!(
        "{}frontend fe\n  bind 127.0.0.1:{}\n  filter spoe config {}\n  default_backend be\n\
         backend be\n  server s1 127.0.0.1:1\n",
        base("http"),
        fe,
        spoe_cfg.display()
    );
    accepted_load(&cfg);
    let _ = std::fs::remove_dir_all(&dir);
}
