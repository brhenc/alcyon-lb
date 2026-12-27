// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The global `default-path` keyword.
//!
//! `default-path { current | config | parent | origin <path> }` decides where the files named by
//! a *relative* path in the configuration are loaded from. An absolute path (a leading `/`) is
//! never affected. Alcyon must not `chdir()` (it is multi-threaded); instead each relative path is
//! resolved against the current default-path base when the configuration names it, so the rest of
//! Alcyon only ever sees the resolved path.
//!
//! The layout (all under one directory `<d>`) is built in a temp dir, and the binary is started
//! with that working directory via `Command::current_dir` (the test process's directory is never
//! changed). Every expected value was measured on `HAProxy` 3.5-dev11. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::{NamedTempFile, TempDir};

/// A full HTTP 503 response whose body is `body`.
fn error_page(body: &str) -> String {
    format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Build the layout under a fresh temp dir and return it (and the root path).
fn build_layout() -> (TempDir, PathBuf) {
    let d = TempDir::new().expect("tempdir");
    let root = d.path().to_path_buf();
    std::fs::create_dir_all(root.join("pkg/conf")).expect("mkdir pkg/conf");
    std::fs::create_dir_all(root.join("pkg/files")).expect("mkdir pkg/files");
    std::fs::create_dir_all(root.join("elsewhere")).expect("mkdir elsewhere");
    std::fs::write(root.join("pkg/files/e503.http"), error_page("from-pkg")).expect("write");
    std::fs::write(root.join("pkg/files/r.txt"), "pkg-body").expect("write");
    std::fs::write(root.join("pkg/files/paths.lst"), "/allowed").expect("write");
    std::fs::write(root.join("pkg/e503.http"), error_page("from-par")).expect("write");
    (d, root)
}

/// A relative-path row: the global line, the working directory, the path prefix `<P>`, and the
/// errorfile `<E>`.
struct Row {
    global: String,
    cwd: PathBuf,
    p: String,
    e: String,
    allowed: (u16, String),
    x: (u16, String),
}

fn rows(root: &PathBuf) -> Vec<Row> {
    let elsewhere = root.join("elsewhere");
    vec![
        Row {
            global: format!("default-path origin {}/pkg/files", root.display()),
            cwd: elsewhere.clone(),
            p: "".into(),
            e: "e503.http".into(),
            allowed: (200, "pkg-body".into()),
            x: (503, "from-pkg".into()),
        },
        Row {
            global: "default-path config".into(),
            cwd: elsewhere.clone(),
            p: "../files/".into(),
            e: "../files/e503.http".into(),
            allowed: (200, "pkg-body".into()),
            x: (503, "from-pkg".into()),
        },
        Row {
            global: "default-path parent".into(),
            cwd: elsewhere.clone(),
            p: "files/".into(),
            e: "e503.http".into(),
            allowed: (200, "pkg-body".into()),
            x: (503, "from-par".into()),
        },
        Row {
            global: "default-path current".into(),
            cwd: root.clone(),
            p: "pkg/files/".into(),
            e: "pkg/files/e503.http".into(),
            allowed: (200, "pkg-body".into()),
            x: (503, "from-pkg".into()),
        },
    ]
}

/// The configuration for a row, bound to `fe`, with the relative paths already prefixed.
fn config(row: &Row, fe: SocketAddr) -> String {
    format!(
        "global\n\
         thread-groups 1\n\
         {global}\n\
         defaults\n\
         mode http\n\
         timeout client 2s\n\
         timeout server 2s\n\
         timeout connect 2s\n\
         frontend f\n\
         bind {fe}\n\
         acl ok path -f {p}paths.lst\n\
         http-request return status 200 content-type text/plain file {p}r.txt if ok\n\
         default_backend b\n\
         backend b\n\
         errorfile 503 {e}\n",
        global = row.global,
        fe = fe,
        p = row.p,
        e = row.e,
    )
}

/// A GET against the proxy, reading until close. Returns (status, body).
fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    c.set_write_timeout(Some(Duration::from_secs(5))).expect("write timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    c.write_all(req.as_bytes()).expect("write");
    let mut buf = Vec::new();
    let mut b = [0u8; 8192];
    loop {
        match c.read(&mut b) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&b[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

/// Start the binary with the given row and working directory; returns it once it listens. The
/// config is written into the layout's `pkg/conf` directory (not a temp dir), so that the
/// `config`/`parent` base -- the directory of the configuration file -- is what the row expects.
fn start(root: &PathBuf, row: &Row, idx: u32) -> (Child, SocketAddr, PathBuf) {
    let fe = common::reserve_addr();
    let cfg_text = config(row, fe);
    let cfg_path = root.join("pkg/conf").join(format!("row_{}.cfg", idx));
    std::fs::write(&cfg_path, cfg_text.as_bytes()).expect("write");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(&cfg_path)
        .current_dir(&row.cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    (child, fe, cfg_path)
}

#[test]
fn functional_rows() {
    let (_dir, root) = build_layout();
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let _ = bin;
    for (i, row) in rows(&root).into_iter().enumerate() {
        let (mut child, fe, _cfg) = start(&root, &row, i as u32);
        let (status, body) = http_get(fe, "/allowed");
        assert_eq!(
            (status, body.as_str()),
            (row.allowed.0, row.allowed.1.as_str()),
            "row {i} GET /allowed: status={status} body={body:?} (want {:?})",
            row.allowed,
        );
        let (status, body) = http_get(fe, "/x");
        assert_eq!(
            (status, body.as_str()),
            (row.x.0, row.x.1.as_str()),
            "row {i} GET /x: status={status} body={body:?} (want {:?})",
            row.x,
        );
        common::stop(&mut child);
    }
}

#[test]
fn error_rows() {
    let (_dir, root) = build_layout();
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let cases = [
        ("default-path", "missing default-path mode '' for 'default-path', supported modes include 'current', 'config', 'parent', and 'origin'."),
        ("default-path bogus", "unsupported default-path mode 'bogus' for 'default-path', supported modes include 'current', 'config', 'parent', and 'origin'."),
        ("default-path origin", "'default-path origin' expects a directory as an argument."),
        ("default-path origin /nonexistent-dp", "couldn't set 'default-path' to origin '/nonexistent-dp':"),
    ];
    for (i, (global_line, expect)) in cases.iter().enumerate() {
        let mut cfg = NamedTempFile::new().expect("tmp");
        cfg.write_all(format!("global\n thread-groups 1\n {global_line}\n").as_bytes()).expect("write");
        let out = Command::new(&bin)
            .arg("-f")
            .arg(cfg.path())
            .current_dir(&root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run");
        assert!(
            !out.status.success(),
            "row {i} ({global_line}): expected load failure, exited successfully"
        );
        let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(
            combined.contains(expect),
            "row {i} ({global_line}): expected stderr to contain '{expect}'; got:\n{combined}"
        );
    }
}

/// Start the binary with the configuration at `cfg_path` and working directory `cwd`; returns it
/// once it listens on `fe`.
fn start_cfg(cfg_path: &PathBuf, cwd: &PathBuf, fe: SocketAddr) -> Child {
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg_path)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    child
}

/// Start the binary with several configuration files (in order), working directory `cwd`.
fn start_multi(cfg_paths: &[PathBuf], cwd: &PathBuf, fe: SocketAddr) -> Child {
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut cmd = Command::new(bin);
    for p in cfg_paths {
        cmd.arg("-f").arg(p);
    }
    let mut child = cmd
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    child
}

#[test]
fn absolute_path_untouched() {
    // With `default-path config` the *relative* paths would resolve against the config
    // directory; the absolute paths below must still be used as-is.
    let (_dir, root) = build_layout();
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n\
         thread-groups 1\n\
         default-path config\n\
         defaults\n\
         mode http\n\
         timeout client 2s\n\
         timeout server 2s\n\
         timeout connect 2s\n\
         frontend f\n\
         bind {fe}\n\
         acl ok path -f {root}/pkg/files/paths.lst\n\
         http-request return status 200 content-type text/plain file {root}/pkg/files/r.txt if ok\n\
         default_backend b\n\
         backend b\n\
         errorfile 503 {root}/pkg/files/e503.http\n",
        fe = fe,
        root = root.display(),
    );
    let cfg_path = root.join("pkg/conf").join("abs.cfg");
    std::fs::write(&cfg_path, cfg).expect("write");
    let mut child = start_cfg(&cfg_path, &root.join("elsewhere"), fe);
    let (status, body) = http_get(fe, "/allowed");
    assert_eq!((status, body.as_str()), (200, "pkg-body"), "GET /allowed");
    let (status, body) = http_get(fe, "/x");
    assert_eq!((status, body.as_str()), (503, "from-pkg"), "GET /x");
    common::stop(&mut child);
}

#[test]
fn multiple_config_files() {
    // Two `-f` files with `default-path config`: each file's relative paths resolve against that
    // file's own directory, not the first file's and not the working directory.
    let d = TempDir::new().expect("tempdir");
    let root = d.path().to_path_buf();
    std::fs::create_dir_all(root.join("a/conf")).expect("mkdir a/conf");
    std::fs::create_dir_all(root.join("b/conf")).expect("mkdir b/conf");
    std::fs::create_dir_all(root.join("elsewhere")).expect("mkdir elsewhere");
    std::fs::write(root.join("b/conf/e503.http"), error_page("from-b")).expect("write");
    std::fs::write(root.join("b/conf/r.txt"), "pkg-body").expect("write");
    std::fs::write(root.join("b/conf/paths.lst"), "/allowed").expect("write");
    std::fs::write(
        root.join("a/conf/main.cfg"),
        "global\n\
         thread-groups 1\n\
         default-path config\n\
         defaults\n\
         mode http\n\
         timeout client 2s\n\
         timeout server 2s\n\
         timeout connect 2s\n",
    )
    .expect("write");
    let fe = common::reserve_addr();
    std::fs::write(
        root.join("b/conf/fe.cfg"),
        format!(
            "frontend f\n\
             bind {fe}\n\
             acl ok path -f paths.lst\n\
             http-request return status 200 content-type text/plain file r.txt if ok\n\
             default_backend b\n\
             backend b\n\
             errorfile 503 e503.http\n",
            fe = fe,
        ),
    )
    .expect("write");
    let main_cfg = root.join("a/conf/main.cfg");
    let fe_cfg = root.join("b/conf/fe.cfg");
    let mut child = start_multi(&[main_cfg, fe_cfg], &root.join("elsewhere"), fe);
    let (status, body) = http_get(fe, "/allowed");
    assert_eq!((status, body.as_str()), (200, "pkg-body"), "GET /allowed");
    let (status, body) = http_get(fe, "/x");
    assert_eq!((status, body.as_str()), (503, "from-b"), "GET /x");
    common::stop(&mut child);
}

/// A self-signed cert+key in one file, as `ssl crt` expects (embedded so the test needs no
/// `openssl` at runtime).
const STATIC_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIC6DCCAdCgAwIBAgIUZiln6rgvkizPvWgtwj0rwJ4+vLgwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTEyOTAwNDA1OFoXDTM2MTEy
NjAwNDA1OFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAlMgKoQNMPXkrKICGFXSc0IpLsreRoGNRXFaCR9lBlq1F
AsSwIbcoQMzzOng2v+me89UTPEpAzQ4mD9vLwNp8HE80UnDGkGIi0y9AWh0Ol6pl
YKenfqJkhC1nM5v6G86sfRQ0z7e5r63U07iyczxeISO88QD1lZjpCQJie4pb9YU4
rR1uSf3vtBscT1Z93kdUyvwFv5fWBej8xaurrfioEewqg7rdZNzngWmhq7VhLUYE
iTLzQ1RMmpV1H4A6LpL2HzGsooOR+jAquzQ9H1Vm2kdoCK5Mvh/ayuQQKf3Vq1uK
E4gOkZ48ka1OReBuG5im44CfrrAw78tBGm5WIuxCcQIDAQABozIwMDAdBgNVHQ4E
FgQUTf3TGU/krXIOBtkm/OWu7xK16cowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG
9w0BAQsFAAOCAQEAhXznsQyxIYGfDlM7OU62Ozv2LB1oqq3hvBX3VkRmJ0lbkFaI
nZLbFIvkI+Q5lO4iiSxaW8J9JyczkMuoJgB/Tuiauq0RZ7xoykRLgtk5Ek5IEASn
EgETMmT3GAOczZVOPsVFgJVd5cqMl9wMC9yw2MjnDFLbTXRHkkP6Z3HK7ICh2BhZ
qkjzYSgNi8h8+0ilOjm3DT9YtDwHdD//bxhgLTNKpmAFJRw7ySN6BUsWfKm+vVqt
900hVQnTgFHWMFWHcFkXJlDffbXd+fFGb0+JNivbsYlseYGaWW5EEHkyZJDI9RHi
i61fmN5ntCNkziu2nb74/LhyVwuvdCjyBJenfw==
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCUyAqhA0w9eSso
gIYVdJzQikuyt5GgY1FcVoJH2UGWrUUCxLAhtyhAzPM6eDa/6Z7z1RM8SkDNDiYP
28vA2nwcTzRScMaQYiLTL0BaHQ6XqmVgp6d+omSELWczm/obzqx9FDTPt7mvrdTT
uLJzPF4hI7zxAPWVmOkJAmJ7ilv1hTitHW5J/e+0GxxPVn3eR1TK/AW/l9YF6PzF
q6ut+KgR7CqDut1k3OeBaaGrtWEtRgSJMvNDVEyalXUfgDoukvYfMayig5H6MCq7
ND0fVWbaR2gIrky+H9rK5BAp/dWrW4oTiA6RnjyRrU5F4G4bmKbjgJ+usDDvy0Ea
blYi7EJxAgMBAAECggEAAzwRexcCw9K2vP6FARdpcgvnrGmFntU58ht8C/WDEbRl
ATPnLmcjLBF995dLKBimA4rDjHaCz9J5wl4sIQkUVLCQzyVeM8pmaRf9uq0nYZBr
UX1490MEPhlsmnh5fhGcD2tuiyuP5mwNlKgkfRE4F1lbD2mkF+NcrFJNyNN6agKP
IHrGk/clFWZxJG8EWl9yQr+svrnNcTZ9fPcVKDK7Jo/A3cXjxyKg/yj0wtHM2g7O
25YPdhy6SvMRMZv1DM51ZhwwJHXmBxfZzyTQQO86SXoz25txMa07NnArlmzrDEeO
RvdpHQS6gKpszqVo8HIWjZqQrguf4kXS9OwwOf6hSQKBgQDRgM5EEngvZxssuFKf
pwzvM2ey3Vlrf4Y2nhDJXKAwd/MGBW3QySpty5rNHU4h9Ai7FbCQ2t46Z5oBgr1u
5qRvdhyM//dh/2+T6LoLzJGYSoL6V3psJmr5BVUnYidevjopXoR8np6ZsnaLHMn1
OAvEpGjHGi1OwnsrxfBnBzM+/QKBgQC1zUBU71/zpf3kWlkKQTS2lppQWzaR/V6b
Aw8y0cUa3nmHoveyYRyMA7u9VEyJAPGpNFcLoFWoXx3NgWyGFy4ApOePz+/YuKAl
c4eRCv1w8lF4HgdigLE38/bQW7SKp4ypHDNgwyUX+dkZY65eNC/27xa3j5NWBdZ+
yDQQEyd9hQKBgESbn/De84jihR2yByzNcgjrlqwWnO/9RSChxvGKadM1lNqF8J6N
Il3ubXV6gVnRJwLNaZMmedw6jU6tWAf3dCYkUdlDAeqP0iRn9HVkutFapWYCO88r
DaEbQ/WvySDXvwhJMa317A59SSDpfqHVhtUQ2ldJlUjTm66MFdxHmVqpAoGAF/Cd
RhH3eqgjFMzo6LbJcDnIvEgmmXbZ3GO8vp5s7CrbqgbFw1GSZsWfFUFiiq/7IqLn
y3ojjXZpAETIu6eVwTP14jQpi0pUnFnoQitGUHc4Ty71Hf2AWLPhjnJlBdUmaqZy
BY3s9olKE1PTBEivAD9fqHBZoHxIUI2gfXVoP9kCgYAHJEhPtQn7/21hJkxGQ5wb
PHVoVIbN5eZznuTVJnvLKUXd0GG1K5PyPjl99EdbzPZqOqS2QJo6NrOxEWnH0OY9
qFsEdBt2CStnNuA0boXgeflpGumLDmx+YsFOh9S7i0P89u+eDb7D+0Y6zcnwOVYu
B+EUrxmiZKX78hpmTdpuxg==
-----END PRIVATE KEY-----
"#;

#[test]
fn tls_relative_crt() {
    // A `bind`'s `ssl crt` with a relative path resolves against the config directory. The
    // certificate lives only in the config directory (not the working directory), so the binary
    // starts only if the path is resolved there.
    let d = TempDir::new().expect("tempdir");
    let root = d.path().to_path_buf();
    std::fs::create_dir_all(root.join("pkg/conf")).expect("mkdir pkg/conf");
    std::fs::create_dir_all(root.join("elsewhere")).expect("mkdir elsewhere");
    std::fs::write(root.join("pkg/conf/cert.pem"), STATIC_CERT).expect("write");
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n\
         thread-groups 1\n\
         default-path config\n\
         defaults\n\
         mode http\n\
         timeout client 2s\n\
         timeout server 2s\n\
         timeout connect 2s\n\
         frontend f\n\
         bind {fe} ssl crt cert.pem\n\
         default_backend b\n\
         backend b\n",
        fe = fe,
    );
    let cfg_path = root.join("pkg/conf/m.cfg");
    std::fs::write(&cfg_path, cfg).expect("write");
    let mut child = start_cfg(&cfg_path, &root.join("elsewhere"), fe);
    common::stop(&mut child);
}

/// Sends one command on the stats socket at `cli` and returns the answer.
fn cli_cmd(cli: SocketAddr, cmd: &str) -> String {
    let mut c = TcpStream::connect(cli).expect("connect cli");
    c.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    out
}

/// Without `default-path` (mode `current`), a relative ACL file keeps the name it is written
/// with: `show acl` lists it as `paths.lst` and the CLI finds it by that name, as 3.5-dev11
/// does (it lists `0 (paths.lst) pattern loaded from file 'paths.lst' ...`).
#[test]
fn current_mode_keeps_the_written_acl_name() {
    let (_dir, root) = build_layout();
    let fe = common::reserve_addr();
    let cli = common::reserve_addr();
    let cfg = format!(
        "global\n\
         thread-groups 1\n\
         stats socket ipv4@{cli} level admin\n\
         defaults\n\
         mode http\n\
         timeout client 2s\n\
         timeout server 2s\n\
         timeout connect 2s\n\
         frontend f\n\
         bind {fe}\n\
         acl ok path -f paths.lst\n\
         http-request return status 200 content-type text/plain string ok if ok\n",
    );
    let cfg_path = root.join("pkg/conf").join("cur.cfg");
    std::fs::write(&cfg_path, cfg).expect("write");
    let mut child = start_cfg(&cfg_path, &root.join("pkg/files"), fe);
    let shown = cli_cmd(cli, "show acl");
    assert!(shown.contains("0 (paths.lst) pattern loaded from file 'paths.lst'"), "show acl: {shown}");
    let entries = cli_cmd(cli, "show acl paths.lst");
    assert!(entries.contains("/allowed"), "show acl paths.lst: {entries}");
    common::stop(&mut child);
}

/// One command on the stats socket.
fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).expect("connect stats");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

/// The files named in `( … )` in what `show map` or `show acl` prints, sorted.
fn listed(out: &str) -> Vec<String> {
    let mut names: Vec<String> = out
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('(')?.1.split_once(')'))
        .map(|(name, _)| name.to_string())
        .filter(|n| !n.is_empty())
        .collect();
    names.sort();
    names
}

/// The maps and pattern files of converters, actions and conditions are read from the
/// `default-path` directory of the configuration file that names them first, and keep the name
/// written there, which is the one the CLI knows them by.
#[test]
fn maps_and_acl_files_follow_the_mode() {
    let d = TempDir::new().expect("tempdir");
    let root = d.path().to_path_buf();
    for dir in ["a/conf", "b/conf", "o", "elsewhere"] {
        std::fs::create_dir_all(root.join(dir)).expect("mkdir");
        std::fs::write(root.join(dir).join("m.map"), format!("/k {dir}\n")).expect("write");
        std::fs::write(root.join(dir).join("n.map"), format!("/k n-{dir}\n")).expect("write");
        std::fs::write(root.join(dir).join("p.lst"), format!("/in-{dir}\n")).expect("write");
    }
    for dir in ["a", "b"] {
        std::fs::write(root.join(dir).join("m.map"), format!("/k {dir}\n")).expect("write");
        std::fs::write(root.join(dir).join("n.map"), format!("/k n-{dir}\n")).expect("write");
        std::fs::write(root.join(dir).join("p.lst"), format!("/in-{dir}\n")).expect("write");
    }
    // (mode, the directory the first file's names are in)
    let rows = [
        ("default-path config".to_string(), "a/conf"),
        ("default-path parent".to_string(), "a"),
        (format!("default-path origin {}/o", root.display()), "o"),
        ("default-path current".to_string(), "elsewhere"),
    ];
    for (i, (mode, dir)) in rows.iter().enumerate() {
        let (fe, fe2) = (common::reserve_addr(), common::reserve_addr());
        let sock = root.join(format!("{i}.sock"));
        let first = root.join("a/conf").join(format!("{i}.cfg"));
        std::fs::write(
            &first,
            format!(
                "global\n    thread-groups 1\n    stats socket {} level admin\n    {mode}\ndefaults\n    mode http\n    \
                 timeout client 2s\n    timeout server 2s\n    timeout connect 2s\n\
                 frontend f\n    bind {fe}\n    acl listed path -f p.lst\n    \
                 http-request set-map(m.map) /new set if {{ path /set }}\n    \
                 http-request add-acl(p.lst) /added if {{ path /set }}\n    \
                 http-request return status 200 content-type text/plain string in if listed\n    \
                 http-request return status 200 content-type text/plain lf-string \
                 \"%[path,map(m.map,none)] %[path,map_str(file@n.map,none)] %[path,map(opt@absent.map,none)]\"\n",
                sock.display()
            ),
        )
        .expect("write");
        let second = root.join("b/conf").join(format!("{i}.cfg"));
        std::fs::write(
            &second,
            format!(
                "frontend g\n    bind {fe2}\n    \
                 http-request return status 200 content-type text/plain lf-string \"%[path,map(m.map,none)]\"\n"
            ),
        )
        .expect("write");
        let mut child = start_multi(&[first, second], &root.join("elsewhere"), fe);
        assert_eq!(http_get(fe, "/k"), (200, format!("{dir} n-{dir} none")), "{mode}: values");
        assert_eq!(http_get(fe2, "/k"), (200, (*dir).to_string()), "{mode}: the same map from the second file");
        assert_eq!(http_get(fe, &format!("/in-{dir}")).1, "in", "{mode}: pattern file");
        http_get(fe, "/set");
        assert_eq!(http_get(fe2, "/new").1, "set", "{mode}: set-map");
        assert_eq!(http_get(fe, "/added").1, "in", "{mode}: add-acl");
        assert_eq!(listed(&cli(&sock, "show map")), ["absent.map", "m.map", "n.map"], "{mode}: show map");
        assert_eq!(listed(&cli(&sock, "show acl")), ["p.lst"], "{mode}: show acl");
        assert!(cli(&sock, "show map m.map").contains("/k "), "{mode}: show map m.map");
        common::stop(&mut child);
    }
}

/// A `crt-store`'s files too, whether `crt-base` is relative, absolute or not there.
#[test]
fn crt_store_follows_the_mode() {
    let d = TempDir::new().expect("tempdir");
    let root = d.path().to_path_buf();
    for dir in ["pkg/conf/certs", "elsewhere"] {
        std::fs::create_dir_all(root.join(dir)).expect("mkdir");
    }
    let key = STATIC_CERT.find("-----BEGIN PRIVATE KEY").expect("key");
    for (file, text) in [
        ("cert.pem", STATIC_CERT),
        ("certs/cert.pem", STATIC_CERT),
        ("certs/alone.crt", &STATIC_CERT[..key]),
        ("certs/alone.key", &STATIC_CERT[key..]),
    ] {
        std::fs::write(root.join("pkg/conf").join(file), text).expect("write");
    }
    let absolute = format!("    crt-base {}/pkg/conf/certs\n    load crt cert.pem\n", root.display());
    for (i, (store, name)) in [
        ("    load crt cert.pem\n", "cert.pem"),
        ("    crt-base certs\n    load crt cert.pem\n", "cert.pem"),
        ("    crt-base certs\n    key-base certs\n    load crt alone.crt key alone.key alias x\n", "x"),
        (absolute.as_str(), "cert.pem"),
    ]
    .iter()
    .enumerate()
    {
        let fe = common::reserve_addr();
        let cfg = root.join("pkg/conf").join(format!("{i}.cfg"));
        std::fs::write(
            &cfg,
            format!(
                "global\n    thread-groups 1\n    default-path config\ncrt-store web\n{store}defaults\n    mode http\n    \
                 timeout client 2s\n    timeout server 2s\n    timeout connect 2s\n\
                 frontend f\n    bind {fe} ssl crt @web/{name}\n    http-request return status 200\n"
            ),
        )
        .expect("write");
        let mut child = start_cfg(&cfg, &root.join("elsewhere"), fe);
        common::stop(&mut child);
    }
}
