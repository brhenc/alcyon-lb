// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! C0412-COV1221CFG: configurations that reach the batch-1221 lines no test ran, each
//! measured on HAProxy 3.6-dev1 (`-c -f`, or a short start for the sockets):
//!
//! * R1 `tcp-request content set-retries <expr>` in a backend loads;
//! * R2 `send-spoe-group` naming no `filter spoe` engine, or no group of it, is refused;
//! * R3 `set-vars-from-map` with a missing map in a backend and a listen, on
//!   `http-request` and `http-after-response`, is refused;
//! * R4 the master CLI socket (`-S <path>,uid|gid|user|group,<v>`) with a bad owner;
//! * R5 a `stats socket` path whose temporary name does not fit `sun_path`.
//!
//! Every test passes on Alcyon. Set `T281_ORACLE=/path/to/haproxy` to run them against
//! `HAProxy`: it passes all but `r5_a_regular_file_at_the_socket_path_is_kept`, where
//! `HAProxy` replaces the file with the socket and Alcyon refuses (see that test).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const DEFAULTS: &str =
    "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

fn tmpdir(tag: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("ce1221-{tag}-"))
        .tempdir_in("/tmp")
        .expect("tempdir")
}

/// `<bin> -c -f <cfg>`: the exit code and stderr.
fn check(dir: &Path, cfg: &str) -> (i32, String) {
    let path = dir.join("cfg.txt");
    std::fs::write(&path, cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("run");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Starts `<bin> <args> -f <cfg>` and waits for it to exit (it must, within 5 s): the exit
/// code and stderr. A process still running at 5 s is killed and reported as -1.
fn start(dir: &Path, cfg: &str, args: &[String]) -> (i32, String) {
    let path = dir.join("cfg.txt");
    std::fs::write(&path, cfg).unwrap();
    let mut child = Command::new(bin())
        .args(args)
        .arg("-f")
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let code = loop {
        if let Some(st) = child.try_wait().expect("wait") {
            break st.code().unwrap_or(-1);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break -1;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut err = String::new();
    use std::io::Read;
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    (code, err)
}

fn listen(port: u16) -> String {
    format!("listen l\n  bind 127.0.0.1:{port}\n  server s 127.0.0.1:1\n")
}

/// R1. 3.6-dev1: `Configuration file is valid` (exit 0).
#[test]
fn r1_set_retries_from_an_expression_loads() {
    let dir = tmpdir("r1");
    let port = crate::common::reserve_port();
    let cfg = format!(
        "{DEFAULTS}{}backend b\n  tcp-request content set-retries int(2)\n  server s 127.0.0.1:1\n",
        listen(port)
    );
    let (code, err) = check(dir.path(), &cfg);
    assert_eq!(code, 0, "R1: {err}");
}

fn spoe_cfg(dir: &Path, port: u16, rule: &str, with_filter: bool) -> String {
    std::fs::write(
        dir.join("e.conf"),
        "[sample]\nspoe-agent sample\n  messages sample-message\n  groups sample-grp\n  \
         timeout processing 1s\n  use-backend spoe-be\n\
         spoe-message sample-message\n  args reqlen=req.len\n\
         spoe-group sample-grp\n  messages sample-message\n",
    )
    .unwrap();
    let filter = if with_filter {
        format!(
            "  filter spoe engine sample config {}\n",
            dir.join("e.conf").display()
        )
    } else {
        String::new()
    };
    format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:{port}\n{filter}  http-request {rule}\n  default_backend b\n\
         backend b\n  server s 127.0.0.1:1\nbackend spoe-be\n  mode spop\n  server a 127.0.0.1:2\n"
    )
}

/// R2. 3.6-dev1 (exit 1):
/// `Proxy 'f': unable to find SPOE engine 'e' used by the send-spoe-group 'grp'.`
/// `Proxy 'f': unable to find SPOE group 'nogrp' into SPOE engine 'sample' configuration.`
#[test]
fn r2_send_spoe_group_needs_its_engine_and_group() {
    let dir = tmpdir("r2");
    let port = crate::common::reserve_port();
    for (rule, with_filter, want) in [
        ("send-spoe-group e grp", false, "Proxy 'f': unable to find SPOE engine 'e' used by the send-spoe-group 'grp'."),
        ("send-spoe-group other sample-grp", true,
         "Proxy 'f': unable to find SPOE engine 'other' used by the send-spoe-group 'sample-grp'."),
        ("send-spoe-group sample nogrp", true,
         "Proxy 'f': unable to find SPOE group 'nogrp' into SPOE engine 'sample' configuration."),
    ] {
        let (code, err) = check(dir.path(), &spoe_cfg(dir.path(), port, rule, with_filter));
        assert_eq!(code, 1, "R2 {rule}: {err}");
        assert!(err.contains(want), "R2 {rule}: want {want:?}\n{err}");
    }
}

/// R3. 3.6-dev1 (exit 1): `error detected in backend 'b'` (`in proxy 'b'` for a listen)
/// `while parsing '<kw> set-vars-from-map(txn,/nonexistent_c0412.map)' rule : failed to
/// open pattern file </nonexistent_c0412.map>.` Alcyon says `parsing [line N]: failed to
/// open pattern file <...>` without the section and rule (as for a frontend, C0304): the
/// refusal and the file are compared, the prefix is a follow-up.
#[test]
fn r3_a_missing_map_is_refused_in_backends_and_listens() {
    let dir = tmpdir("r3");
    let port = crate::common::reserve_port();
    for kw in ["http-request", "http-after-response"] {
        let rule = format!("{kw} set-vars-from-map(txn,/nonexistent_c0412.map)");
        for (sect, cfg) in [
            ("backend", format!("{DEFAULTS}frontend f\n  bind 127.0.0.1:{port}\n  default_backend b\n\
                                 backend b\n  {rule}\n  server s 127.0.0.1:1\n")),
            ("proxy", format!("{DEFAULTS}listen b\n  bind 127.0.0.1:{port}\n  {rule}\n  server s 127.0.0.1:1\n")),
        ] {
            let (code, err) = check(dir.path(), &cfg);
            assert_eq!(code, 1, "R3 {sect} {kw}: {err}");
            assert!(err.contains("failed to open pattern file </nonexistent_c0412.map>"), "R3 {sect} {kw}: {err}");
        }
    }
}

/// R3. `tcp-request connection set-vars-from-map` with a missing map in a listen. 3.6-dev1
/// (exit 1): `parsing [cfg:N] : failed to open pattern file </nonexistent_c0412.map>`.
#[test]
fn r3_a_missing_map_on_a_connection_rule_is_refused() {
    let dir = tmpdir("r3c");
    let port = crate::common::reserve_port();
    let cfg = format!(
        "{DEFAULTS}listen b\n  bind 127.0.0.1:{port}\n  \
         tcp-request connection set-vars-from-map(txn,/nonexistent_c0412.map)\n  \
         server s 127.0.0.1:1\n"
    );
    let (code, err) = check(dir.path(), &cfg);
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("failed to open pattern file </nonexistent_c0412.map>"),
        "{err}"
    );
}

/// R4. The master CLI socket owned by the running user, or by its group, by name. 3.6-dev1
/// starts (`Loading success.`) and the socket belongs to that user and group.
#[test]
fn r4_master_socket_owned_by_a_known_user_or_group_starts() {
    use std::os::unix::fs::MetadataExt;
    let uid = nix::unistd::getuid();
    let gid = nix::unistd::getgid();
    let user = nix::unistd::User::from_uid(uid)
        .unwrap()
        .expect("user")
        .name;
    let group = nix::unistd::Group::from_gid(gid)
        .unwrap()
        .expect("group")
        .name;
    for (kw, name) in [("user", user), ("group", group)] {
        let dir = tmpdir("r4k");
        let port = crate::common::reserve_port();
        let sock = dir.path().join("m.sock");
        let path = dir.path().join("cfg.txt");
        std::fs::write(&path, format!("{DEFAULTS}{}", listen(port))).unwrap();
        let mut child = Command::new(bin())
            .arg("-W")
            .arg("-S")
            .arg(format!("{},{kw},{name}", sock.display()))
            .arg("-f")
            .arg(&path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !sock.exists() && std::time::Instant::now() < deadline {
            assert!(child.try_wait().unwrap().is_none(), "R4 {kw}: exited early");
            std::thread::sleep(Duration::from_millis(20));
        }
        let meta = std::fs::symlink_metadata(&sock);
        // SIGTERM, not SIGKILL: the master then stops its worker too.
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status();
        let _ = child.wait();
        let meta = meta.unwrap_or_else(|e| panic!("R4 {kw}: no socket: {e}"));
        assert_eq!(meta.uid(), uid.as_raw(), "R4 {kw}");
        assert_eq!(meta.gid(), gid.as_raw(), "R4 {kw}");
    }
}

/// R4. The master CLI socket with an owner that does not resolve. 3.6-dev1 (exit 1):
/// `'<path> user' : ''user' : unknown user name 'nosuchuserx''` then
/// `Can't create the master's CLI.` (and the same for `group`).
#[test]
fn r4_master_socket_unknown_user_or_group_is_fatal() {
    let dir = tmpdir("r4");
    let port = crate::common::reserve_port();
    let sock = dir.path().join("m.sock");
    for (kw, name) in [("user", "nosuchuserx"), ("group", "nosuchgroupx")] {
        let args = vec![
            "-W".to_string(),
            "-S".to_string(),
            format!("{},{kw},{name}", sock.display()),
        ];
        let (code, err) = start(dir.path(), &format!("{DEFAULTS}{}", listen(port)), &args);
        assert_eq!(code, 1, "R4 {kw}: {err}");
        let want = format!(
            "'{} {kw}' : ''{kw}' : unknown {kw} name '{name}''",
            sock.display()
        );
        assert!(err.contains(&want), "R4 {kw}: want {want:?}\n{err}");
        assert!(
            err.contains("Can't create the master's CLI."),
            "R4 {kw}: {err}"
        );
        assert!(!sock.exists(), "R4 {kw}: socket left behind");
    }
}

/// R4. `uid abc` / `gid abc` on the master CLI socket: 3.6-dev1 reads it with `atol` (0,
/// root) and fails the chown as a user (exit 1, `cannot change UNIX socket ownership`).
/// Alcyon refuses the word itself (`'abc' is not an integer.`), so the exit status is what
/// is compared: no socket is created for an owner that is not a number.
#[test]
fn r4_master_socket_non_numeric_uid_or_gid_does_not_start() {
    if nix::unistd::geteuid().is_root() {
        return; // as root HAProxy's uid 0 chown succeeds
    }
    let dir = tmpdir("r4n");
    let port = crate::common::reserve_port();
    let sock = dir.path().join("m.sock");
    for kw in ["uid", "gid"] {
        let args = vec![
            "-W".to_string(),
            "-S".to_string(),
            format!("{},{kw},abc", sock.display()),
        ];
        let (code, err) = start(dir.path(), &format!("{DEFAULTS}{}", listen(port)), &args);
        assert_eq!(code, 1, "R4 {kw}: {err}");
        assert!(!sock.exists(), "R4 {kw}: socket left behind");
    }
}

/// A path of exactly `len` bytes under `dir`.
fn path_of_len(dir: &Path, len: usize) -> PathBuf {
    let base = dir.display().to_string();
    assert!(base.len() + 2 < len, "tmpdir too long: {base}");
    PathBuf::from(format!("{base}/{}", "z".repeat(len - base.len() - 1)))
}

/// R5. A 97-byte `stats socket` path passes the parser's limit, but its temporary name
/// `<path>.<pid>.tmp` does not fit `sun_path`. 3.6-dev1 (exit 1):
/// `Binding [cfg.txt:2] for frontend GLOBAL: protocol unix_stream: name too long for UNIX
/// socket (limit usually 97) [<path>].`
#[test]
fn r5_a_stats_socket_whose_temporary_name_is_too_long_does_not_start() {
    let dir = tmpdir("r5");
    let port = crate::common::reserve_port();
    let sock = path_of_len(dir.path(), 97);
    let cfg = format!(
        "global\n  stats socket {}\n{DEFAULTS}{}",
        sock.display(),
        listen(port)
    );
    let (code, err) = start(dir.path(), &cfg, &[]);
    assert_eq!(code, 1, "R5: {err}");
    let want = format!(
        "for frontend GLOBAL: protocol unix_stream: name too long for UNIX socket (limit usually 97) [{}].",
        sock.display()
    );
    assert!(err.contains(&want), "R5: want {want:?}\n{err}");
}

/// R5. A regular file where the `stats socket` goes. 3.6-dev1 renames the socket over it
/// (the file is lost, the start succeeds). Alcyon keeps the file and does not start:
/// `cannot replace non-socket at '<path>'` -- a deliberate divergence (UNIXOWNER), so this
/// test is Alcyon's alone.
#[test]
fn r5_a_regular_file_at_the_socket_path_is_kept() {
    if std::env::var_os("T281_ORACLE").is_some() {
        return; // HAProxy replaces the file; see the doc comment
    }
    let dir = tmpdir("r5f");
    let port = crate::common::reserve_port();
    let file = dir.path().join("plain.file");
    std::fs::write(&file, "data\n").unwrap();
    let cfg = format!(
        "global\n  stats socket {}\n{DEFAULTS}{}",
        file.display(),
        listen(port)
    );
    let (code, err) = start(dir.path(), &cfg, &[]);
    assert_eq!(code, 1, "R5 file: {err}");
    assert!(
        err.contains(&format!(
            "cannot replace non-socket at '{}'",
            file.display()
        )),
        "R5 file: {err}"
    );
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "data\n",
        "R5 file: the file was touched"
    );
}

/// R5, the same on a proxy `bind unix@<path>` of 97 bytes. 3.6-dev1 (exit 1):
/// `Binding [cfg.txt:7] for proxy l: protocol unix_stream: name too long for UNIX socket
/// (limit usually 97) [<path>].`
#[test]
fn r5_a_unix_bind_whose_temporary_name_is_too_long_does_not_start() {
    let dir = tmpdir("r5b");
    let sock = path_of_len(dir.path(), 97);
    let cfg = format!(
        "{DEFAULTS}listen l\n  bind unix@{}\n  server s 127.0.0.1:1\n",
        sock.display()
    );
    let (code, err) = start(dir.path(), &cfg, &[]);
    assert_eq!(code, 1, "R5 bind: {err}");
    let want = format!(
        "for proxy l: protocol unix_stream: name too long for UNIX socket (limit usually 97) [{}].",
        sock.display()
    );
    assert!(err.contains(&want), "R5 bind: want {want:?}\n{err}");
}

/// R6. `deny_status` as the first word of `http-request deny` sets the status
/// (3.6-dev1 answers 404); `return deny_status` is refused (`unknown keyword
/// 'deny_status' in 'return'. Maybe you meant 'status' ?`).
#[test]
fn r6_deny_status_is_the_first_word_of_deny_only() {
    use std::io::{Read, Write};
    let dir = tmpdir("r6");
    let port = crate::common::reserve_port();
    let (code, err) = check(
        dir.path(),
        &format!("{DEFAULTS}frontend f\n  bind 127.0.0.1:{port}\n  http-request return deny_status 404\n"),
    );
    assert_eq!(code, 1, "R6 return: {err}");
    assert!(err.contains("unknown keyword 'deny_status' in 'return'. Maybe you meant 'status' ?"), "R6 return: {err}");

    let cfg = dir.path().join("r6.cfg");
    std::fs::write(&cfg, format!("{DEFAULTS}frontend f\n  bind 127.0.0.1:{port}\n  http-request deny deny_status 404\n"))
        .unwrap();
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut s = loop {
        if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(std::time::Instant::now() < deadline, "R6: not listening");
        std::thread::sleep(Duration::from_millis(20));
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut raw = String::new();
    let _ = s.read_to_string(&mut raw);
    crate::common::stop(&mut child);
    assert!(raw.starts_with("HTTP/1.1 404"), "R6 deny: {raw}");
}
