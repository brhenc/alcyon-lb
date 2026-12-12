// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show backend`, `show env [var]` and `set timeout cli <delay>` on the stats socket.
//!
//! One test per row B1..B6 in the task description, measured on the oracle (3.5-dev11) with
//! `ALCYON_TEST_ENV=hello_123` in the proxy environment.
//!
//! Run against the oracle with `T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy`.

use crate::common;

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

type Child = std::process::Child;

fn is_oracle() -> bool {
    std::env::var_os("T281_ORACLE").is_some()
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const CFG: &str = r####"global
  stats socket {adm} level admin
  stats socket {op} level operator
  stats socket {usr} level user

defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 1s

defaults dflt
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 1s

frontend fe_only
  bind {fe}
  default_backend be_pub

listen lst
  bind {lst}
  server s1 127.0.0.1:1

backend be_pub
  server s1 127.0.0.1:1
"####;

fn start() -> (String, String, String, String, String, Proc) {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "clishowmisc-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Keep every socket path short (under 97 bytes, the unix limit).
    let adm = dir.join("adm.sock");
    let op = dir.join("op.sock");
    let usr = dir.join("usr.sock");
    let fe = dir.join("fe.sock");
    let lst = dir.join("lst.sock");
    let cfg = CFG
        .replace("{adm}", &adm.to_string_lossy())
        .replace("{op}", &op.to_string_lossy())
        .replace("{usr}", &usr.to_string_lossy())
        .replace("{fe}", &fe.to_string_lossy())
        .replace("{lst}", &lst.to_string_lossy());
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .env("ALCYON_TEST_ENV", "hello_123")
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(dir.join("proxy.err")).unwrap()))
        .spawn()
        .unwrap();
    let p = Proc(child, dir);
    let deadline = Instant::now() + Duration::from_secs(10);
    for s in [&adm, &op, &usr, &fe, &lst] {
        while !s.exists() {
            assert!(Instant::now() < deadline, "no socket at {}", s.display());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    (
        adm.to_string_lossy().to_string(),
        op.to_string_lossy().to_string(),
        usr.to_string_lossy().to_string(),
        fe.to_string_lossy().to_string(),
        lst.to_string_lossy().to_string(),
        p,
    )
}

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Sends the lines in `prompt` mode and returns what came back plus how long after the last
/// byte was written the connection closed.
fn interactive(sock: &str, lines: &[&str]) -> (String, Duration) {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    for l in lines {
        s.write_all(format!("{l}\n").as_bytes()).unwrap();
    }
    let t0 = Instant::now();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    (out, t0.elapsed())
}

/// The backend names listed after the `# name` header, as a set.
fn backend_names(out: &str) -> Vec<&str> {
    out.lines()
        .skip_while(|l| l.starts_with("# "))
        .filter(|l| !l.is_empty())
        .collect()
}

#[test]
fn show_backend_lists_backends_only() {
    let (adm, _op, _usr, _fe, _lst, p) = start();
    let out = cli(&adm, "show backend");
    let names = backend_names(&out);
    assert!(!names.contains(&"fe_only"), "fe_only listed by show backend: {out:?}");
    assert!(names.contains(&"be_pub"), "be_pub not listed: {out:?}");
    assert!(names.contains(&"lst"), "lst not listed: {out:?}");
    assert!(out.ends_with("\n\n"), "no empty line in show backend: {out:?}");

    if !is_oracle() {
        // Alcyon-only: the dynamic backend set is reflected by `show backend`.
        assert_eq!(cli(&adm, "add backend be_unpub from dflt"), "New backend registered.\n\n");
        let out = cli(&adm, "show backend");
        assert!(backend_names(&out).contains(&"be_unpub"), "be_unpub not listed after add: {out:?}");
        assert_eq!(cli(&adm, "del backend be_unpub"), "Backend deleted.\n\n");
        let out = cli(&adm, "show backend");
        assert!(!backend_names(&out).contains(&"be_unpub"), "be_unpub still listed after del: {out:?}");
    }
    let _ = p;
}

#[test]
fn show_backend_extra_words_and_levels() {
    let (adm, op, usr, _fe, _lst, p) = start();
    // extra words are ignored.
    let out = cli(&adm, "show backend extra");
    let names = backend_names(&out);
    assert!(!names.contains(&"fe_only"), "fe_only listed by show backend: {out:?}");
    assert!(names.contains(&"be_pub"), "be_pub not listed: {out:?}");
    assert!(names.contains(&"lst"), "lst not listed: {out:?}");
    assert!(out.ends_with("\n\n"), "no empty line in show backend: {out:?}");

    // level user and operator sockets are allowed.
    for (name, sock) in [("op", &op), ("usr", &usr)] {
        let out = cli(sock, "show backend");
        let names = backend_names(&out);
        assert!(names.contains(&"be_pub"), "{name}: be_pub not listed: {out:?}");
        assert!(names.contains(&"lst"), "{name}: lst not listed: {out:?}");
        assert!(!names.contains(&"fe_only"), "{name}: fe_only listed: {out:?}");
        assert!(out.ends_with("\n\n"), "{name}: no empty line: {out:?}");
    }
    let _ = p;
}

#[test]
fn show_env_all() {
    let (adm, op, usr, _fe, _lst, p) = start();
    for (name, sock) in [("adm", &adm), ("op", &op)] {
        let out = cli(sock, "show env");
        assert!(out.contains("ALCYON_TEST_ENV=hello_123"), "{name}: missing ALCYON_TEST_ENV: {out:?}");
        assert!(out.ends_with("\n\n"), "{name}: no empty line: {out:?}");
    }
    // level user is denied.
    assert_eq!(cli(&usr, "show env"), "Permission denied\n\n");
    let _ = p;
}

#[test]
fn show_env_var() {
    let (adm, op, usr, _fe, _lst, p) = start();
    for (name, sock) in [("adm", &adm), ("op", &op)] {
        let out = cli(sock, "show env ALCYON_TEST_ENV");
        assert_eq!(out, "ALCYON_TEST_ENV=hello_123\n\n", "{name}: {out:?}");
        // extra words are ignored.
        let out = cli(sock, "show env ALCYON_TEST_ENV extra");
        assert_eq!(out, "ALCYON_TEST_ENV=hello_123\n\n", "{name}: {out:?}");
        // unknown variable.
        assert_eq!(cli(sock, "show env NO_SUCH_VAR_231"), "Variable not found\n\n", "{name}");
    }
    // level user is denied.
    assert_eq!(cli(&usr, "show env ALCYON_TEST_ENV"), "Permission denied\n\n");
    assert_eq!(cli(&usr, "show env NO_SUCH_VAR_231"), "Permission denied\n\n");
    let _ = p;
}

#[test]
fn set_timeout_cli() {
    let (adm, op, usr, _fe, _lst, p) = start();
    for (name, sock) in [("adm", &adm), ("op", &op), ("usr", &usr)] {
        for cmd in [
            "set timeout cli 1",
            "set timeout cli 1s",
            "set timeout cli 500ms",
            "set timeout cli 2000ms",
            "set timeout cli 1 extra",
            "set timeout cli 1us",
            "set timeout cli 500us",
            "set timeout cli 1m",
            "set timeout cli 1h",
            "set timeout cli 1d",
            "set timeout cli 2147483647s",
        ] {
            let out = cli(sock, cmd);
            assert_eq!(out, "\n", "{name} {cmd}: {out:?}");
        }
    }
    // In interactive (prompt) mode, an idle connection closes within 0.7..1.8 s after the
    // command sets the client timeout to 1 s. The exact reply bytes include the prompt, so
    // only the close timing is asserted here.
    for (name, sock) in [("adm", &adm), ("op", &op), ("usr", &usr)] {
        for cmd in ["set timeout cli 1", "set timeout cli 500ms"] {
            let (out, d) = interactive(sock, &["prompt", cmd]);
            assert!(out.starts_with("\n"), "{name} {cmd}: unexpected reply: {out:?}");
            assert!(
                d >= Duration::from_millis(700) && d <= Duration::from_millis(1800),
                "{name} {cmd}: closed after {d:?}, expected 0.7..1.8 s"
            );
        }
    }
    let _ = p;
}

#[test]
fn set_timeout_cli_errors() {
    let (adm, op, usr, _fe, _lst, p) = start();
    for (name, sock) in [("adm", &adm), ("op", &op), ("usr", &usr)] {
        // `set timeout` / `set timeout server` -> `'set timeout' only supports 'cli'.\n\n`
        assert_eq!(cli(sock, "set timeout"), "'set timeout' only supports 'cli'.\n\n", "{name}");
        assert_eq!(cli(sock, "set timeout server 5"), "'set timeout' only supports 'cli'.\n\n", "{name}");
        // `set timeout cli` (no value) -> `Expects an integer value.\n\n`
        assert_eq!(cli(sock, "set timeout cli"), "Expects an integer value.\n\n", "{name}");
        // invalid values -> `Invalid timeout value.\n\n`
        for cmd in [
            "set timeout cli 0",
            "set timeout cli 0ms",
            "set timeout cli -1",
            "set timeout cli abc",
            "set timeout cli 1x",
            "set timeout cli 2147483648s", // overflow (>= 0x80000000)
        ] {
            assert_eq!(cli(sock, cmd), "Invalid timeout value.\n\n", "{name} {cmd}");
        }
    }
    let _ = p;
}
