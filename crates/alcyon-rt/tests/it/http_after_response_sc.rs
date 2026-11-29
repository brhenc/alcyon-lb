// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The six stick-counter actions in `http-after-response`: `sc-inc-gpc0`, `sc-inc-gpc1`,
//! `sc-inc-gpc`, `sc-add-gpc`, `sc-set-gpt0` and `sc-set-gpt`.
//!
//! HAProxy 3.5-dev11 (measured 2026-11-23, `show table f` after one local `http-request
//! return` reply and one proxied backend reply): `gpt0=200 gpt1=9 gpt2=0 gpt3=0 gpc0=2
//! gpc1=2 gpc2=2 gpc3=8`. The rules run on both the proxy-generated reply and the forwarded
//! response, so each counter is hit twice and the gpts take the value of the last reply.
//!
//! Alcyon refused the whole set at load: `unknown http-after-response action <sc-inc-gpc0(0)>`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
    sock: PathBuf,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// A one-shot 200 backend: `<be port>` is a reserved port, answered through the channel.
fn be_server(port: u16) -> std::sync::mpsc::Receiver<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ln = std::net::TcpListener::bind(("127.0.0.1", port)).expect("bind be");
        tx.send(()).unwrap();
        for mut c in ln.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nx-srv: 1\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    rx
}

fn start(rules: &str) -> (Alcyon, SocketAddr) {
    let fe = common::reserve_addr();
    let be_port = common::reserve_port();
    let _ready = be_server(be_port);
    let _ = _ready.recv();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let sock = std::env::temp_dir().join(format!("alcyon_aftersc_{}_{n}.sock", std::process::id()));
    let text = format!(
        "global\n  nbthread 1\n  stats socket {sock} mode 600 level admin\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  stick-table type ip size 1k store gpc(4),gpt(4)\n  http-request track-sc0 src\n\
         {rules}  http-request return status 200 content-type text/plain string ret if {{ path /ret }}\n  default_backend b\n\
         backend b\n  server s1 127.0.0.1:{be_port}\n",
        sock = sock.display()
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let alcyon = Alcyon { child, _cfg: f, sock };
    assert!(common::wait_listening(fe), "alcyon never listened on {fe} with:\n{text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !alcyon.sock.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    (alcyon, fe)
}

fn cli(alcyon: &Alcyon, cmd: &str) -> String {
    let mut s = UnixStream::connect(&alcyon.sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn get(fe: SocketAddr, path: &str) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    out
}

/// The `gpc*`/`gpt*` fields of the table's single entry.
fn counters(alcyon: &Alcyon) -> Vec<String> {
    let out = cli(alcyon, "show table f");
    let row = out
        .lines()
        .find(|l| l.contains("gpc0="))
        .unwrap_or_else(|| panic!("no counters row in show table f:\n{out}"));
    row.split_whitespace()
        .filter(|f| f.starts_with("gpc") || f.starts_with("gpt"))
        .map(|f| f.to_string())
        .collect()
}

#[test]
fn the_six_sc_actions_run_after_local_and_proxied_replies() {
    let rules = "  http-after-response sc-inc-gpc0(0)\n  http-after-response sc-inc-gpc1(0)\n  http-after-response sc-inc-gpc(2,0)\n  http-after-response sc-add-gpc(3,0) 4\n  http-after-response sc-set-gpt0(0) status\n  http-after-response sc-set-gpt(1,0) 9\n";
    let (a, fe) = start(rules);
    let ret = get(fe, "/ret");
    assert!(ret.starts_with("HTTP/1.1 200 OK"), "local reply: {ret}");
    assert!(ret.contains("ret"), "local reply: {ret}");
    let ok = get(fe, "/ok");
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "proxied reply: {ok}");
    assert!(ok.contains("ok"), "proxied reply: {ok}");
    assert_eq!(
        counters(&a),
        ["gpt0=200", "gpt1=9", "gpt2=0", "gpt3=0", "gpc0=2", "gpc1=2", "gpc2=2", "gpc3=8"],
        "show table f"
    );
}

/// `sc-inc-gpc0(3)` is out of range for the three track slots: HAProxy 3.5-dev11's `-c`
/// says `invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)`.
#[test]
fn an_out_of_range_track_id_is_refused_at_load() {
    let cfg = "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  stick-table type ip size 1k store gpc(4),gpt(4)\nbackend b\n  http-after-response sc-inc-gpc0(3)\n  server s1 127.0.0.1:1\n";
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("alcyon -c");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(1), "refused at load: {text}");
    assert!(
        text.contains("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        "{text}"
    );
}
