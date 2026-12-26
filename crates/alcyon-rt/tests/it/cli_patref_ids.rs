// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show map`, `show acl` and the `#<id>` CLI commands: the reference ids are numbered in
//! configuration order (an inline ACL expression and the file its `-f` names share a line,
//! the file first), so the same `#<id>` names the same reference as in `HAProxy`.
//!
//! Measured on the reference `HAProxy` 3.5-dev11 (2026-12-06). The configuration writes
//! `m1.map` = `/a 1`, `m2.map` = `/b 2`, `a1.acl` = `10.0.0.0/8`, `a2.acl` = `x` (one line
//! each), and references them, in order, as:
//!   line 10 `acl inl path /x /y` (inline)
//!   line 11 `http-request set-var(txn.a) path,map(<D>/m1.map)`
//!   line 12 `http-request deny if { src -f <D>/a1.acl }`
//!   line 13 `acl named hdr(host) -f <D>/a2.acl`
//!   line 14 `http-request set-var(txn.b) path,map_beg(<D>/m2.map,z)`
//!   line 19 `acl bk path_beg -f <D>/a1.acl`
//!
//! `T281_ORACLE=/path/to/haproxy` runs every row against the oracle (all rows pass there);
//! the expected values below are the oracle's measured output, with the temporary directory
//! written as `<D>` and the `0x...` entry addresses left out.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// The temporary directory, written as `<D>` in the expected outputs, with the trailing
/// blank line the CLI appends to every answer trimmed away.
fn norm(raw: &str, dir: &Path) -> String {
    let d = dir.to_string_lossy().to_string();
    raw.replace(&d, "<D>")
        .trim_end()
        .to_string()
}

/// `show acl` / `show map`: the internal `httpclient` references the oracle also lists
/// (8-13) are dropped.
fn show_list(raw: &str, dir: &Path) -> String {
    let filtered = raw.lines()
        .filter(|l| !l.contains("httpclient"))
        .collect::<Vec<_>>()
        .join("\n");
    norm(&filtered, dir)
}

/// Drop the `0x...` address that prefixes every entry line of `show acl #<id>` / `show map
/// #<id>` / `show acl <file>` / `show map <file>`, plus the trailing blank line.
fn strip_addr(raw: &str) -> String {
    raw.lines()
        .map(|l| {
            if l.starts_with("0x") {
                l.split_whitespace().skip(1).collect::<Vec<_>>().join(" ")
            } else {
                l.to_string()
            }
        })
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// A single-line CLI answer (`get map`, the `Unknown ...` errors, `add acl`): the CLI
/// appends a trailing blank line, which is trimmed here.
fn line(raw: &str) -> String {
    raw.trim_end().to_string()
}

/// The configuration and its auxiliary files, started on the binary given by
/// `T281_ORACLE` (or `alcyon`), waiting for the frontend to listen.
struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    dir: PathBuf,
    stderr: Arc<Mutex<String>>,
}

impl Proxy {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pref_{}_{}", std::process::id(), n));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join("m1.map"), "/a 1\n").expect("write m1.map");
        std::fs::write(dir.join("m2.map"), "/b 2\n").expect("write m2.map");
        std::fs::write(dir.join("a1.acl"), "10.0.0.0/8\n").expect("write a1.acl");
        std::fs::write(dir.join("a2.acl"), "x\n").expect("write a2.acl");
        let sock = dir.join("stats.sock");
        let cfg = format!(
            "global\n\
             stats socket {sock} level admin\n\
             defaults\n\
             mode http\n\
             timeout client 3s\n\
             timeout server 3s\n\
             timeout connect 1s\n\
             frontend f\n\
             bind 127.0.0.1:{port}\n\
             acl inl path /x /y\n\
             http-request set-var(txn.a) path,map({d}/m1.map)\n\
             http-request deny if {{ src -f {d}/a1.acl }}\n\
             acl named hdr(host) -f {d}/a2.acl\n\
             http-request set-var(txn.b) path,map_beg({d}/m2.map,z)\n\
             http-request deny if named inl\n\
             http-request set-var(txn.c) path,map({d}/m1.map)\n\
             default_backend b\n\
             backend b\n\
             acl bk path_beg -f {d}/a1.acl\n\
             http-request deny if bk\n\
             http-request set-var(txn.d) path,map_str({d}/m2.map)\n\
             http-request return status 200\n",
            sock = sock.display(),
            port = common::reserve_port(),
            d = dir.display()
        );
        let cfg_path = dir.join("t.cfg");
        std::fs::write(&cfg_path, cfg).expect("write t.cfg");
        let bin = std::env::var("T281_ORACLE")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let stderr: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let err = Arc::clone(&stderr);
        let mut child = Command::new(&bin)
            .arg("-f")
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn proxy");
        let err_pipe = child.stderr.take().expect("stderr pipe");
        thread::spawn(move || {
            let mut r = std::io::BufReader::new(err_pipe);
            let mut buf = Vec::new();
            let _ = r.read_to_end(&mut buf);
            *err.lock().unwrap() = String::from_utf8_lossy(&buf).to_string();
        });
        // The stats socket is bound once the proxy starts; wait on it, not the port.
        wait_stats(&sock);
        Self {
            child,
            sock,
            dir,
            stderr,
        }
    }

    fn run(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(&self.sock).expect("connect stats socket");
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        s.write_all(cmd.as_bytes()).expect("write command");
        s.write_all(b"\n").expect("write newline");
        let mut buf = Vec::new();
        loop {
            let mut chunk = [0u8; 4096];
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    /// The proxy's captured stderr, cloned so the guard does not outlive an assertion panic.
    fn stderr(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }
}

/// Wait until the stats socket accepts a connection (the proxy is up).
fn wait_stats(sock: &Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if UnixStream::connect(sock).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("stats socket never came up: {:?}", sock);
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

#[test]
fn r1_show_acl() {
    let p = Proxy::new();
    let got = show_list(&p.run("show acl"), &p.dir);
    let want = "# id (file) description\n\
                 0 () acl 'path' file '<D>/t.cfg' line 10. curr_ver=0 next_ver=0 entry_cnt=2\n\
                 2 (<D>/a1.acl) pattern loaded from file '<D>/a1.acl' used by acl at file '<D>/t.cfg' line 12, by acl at file '<D>/t.cfg' line 19. curr_ver=0 next_ver=0 entry_cnt=2\n\
                 3 () acl 'src' file '<D>/t.cfg' line 12. curr_ver=0 next_ver=0 entry_cnt=0\n\
                 4 (<D>/a2.acl) pattern loaded from file '<D>/a2.acl' used by acl at file '<D>/t.cfg' line 13. curr_ver=0 next_ver=0 entry_cnt=1\n\
                 5 () acl 'hdr' file '<D>/t.cfg' line 13. curr_ver=0 next_ver=0 entry_cnt=0\n\
                 7 () acl 'path_beg' file '<D>/t.cfg' line 19. curr_ver=0 next_ver=0 entry_cnt=0";
    assert_eq!(got, want, "stderr: {}", p.stderr());
}

#[test]
fn r2_show_map() {
    let p = Proxy::new();
    let got = norm(&p.run("show map"), &p.dir);
    let want = "# id (file) description\n\
                 1 (<D>/m1.map) pattern loaded from file '<D>/m1.map' used by map at file '<D>/t.cfg' line 11, by map at file '<D>/t.cfg' line 16. curr_ver=0 next_ver=0 entry_cnt=1\n\
                 6 (<D>/m2.map) pattern loaded from file '<D>/m2.map' used by map at file '<D>/t.cfg' line 14, by map at file '<D>/t.cfg' line 21. curr_ver=0 next_ver=0 entry_cnt=2";
    assert_eq!(got, want, "stderr: {}", p.stderr());
}

#[test]
fn r6_show_acl_id0() {
    let p = Proxy::new();
    let got = strip_addr(&p.run("show acl #0"));
    assert_eq!(got, "/x\n/y", "stderr: {}", p.stderr());
}

#[test]
fn r7_show_acl_id2() {
    let p = Proxy::new();
    let got = strip_addr(&p.run("show acl #2"));
    assert_eq!(got, "10.0.0.0/8", "stderr: {}", p.stderr());
}

#[test]
fn r8_show_acl_id4() {
    let p = Proxy::new();
    let got = strip_addr(&p.run("show acl #4"));
    assert_eq!(got, "x", "stderr: {}", p.stderr());
}

#[test]
fn r9_show_map_id1() {
    let p = Proxy::new();
    let got = strip_addr(&p.run("show map #1"));
    assert_eq!(got, "/a 1", "stderr: {}", p.stderr());
}

#[test]
fn r10_get_map_id1() {
    let p = Proxy::new();
    let got = line(&p.run("get map #1 /a"));
    assert_eq!(got, "type=str, case=sensitive, found=yes, idx=tree, key=\"/a\", value=\"1\", type=\"str\"", "stderr: {}", p.stderr());
}

#[test]
fn r11_get_map_id0() {
    let p = Proxy::new();
    let got = line(&p.run("get map #0 /x"));
    assert_eq!(got, "type=str, case=sensitive, found=yes, idx=tree, key=\"/x\", value=none", "stderr: {}", p.stderr());
}

#[test]
fn r12a_show_map_id0() {
    let p = Proxy::new();
    let got = line(&p.run("show map #0"));
    assert_eq!(got, "Unknown map identifier. Please use #<id> or <file>.", "stderr: {}", p.stderr());
}

#[test]
fn r12b_show_acl_id1() {
    let p = Proxy::new();
    let got = line(&p.run("show acl #1"));
    assert_eq!(got, "Unknown ACL identifier. Please use #<id> or <file>.", "stderr: {}", p.stderr());
}

#[test]
fn r13_add_acl_id3() {
    let p = Proxy::new();
    let got = line(&p.run("add acl #3 y"));
    assert_eq!(got, "'y' is not a valid IPv4 or IPv6 address.", "stderr: {}", p.stderr());
}

#[test]
fn r14a_show_acl_by_file() {
    let p = Proxy::new();
    let got = strip_addr(&p.run(&format!("show acl {}", p.dir.join("a2.acl").display())));
    assert_eq!(got, "x", "stderr: {}", p.stderr());
}

#[test]
fn r14b_show_map_by_file() {
    let p = Proxy::new();
    let got = strip_addr(&p.run(&format!("show map {}", p.dir.join("m2.map").display())));
    assert_eq!(got, "/b 2", "stderr: {}", p.stderr());
}
