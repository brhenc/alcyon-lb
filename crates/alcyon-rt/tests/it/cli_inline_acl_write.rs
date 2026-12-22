// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `add`/`del`/`clear acl #<id>` on an inline ACL (case C0228).
//!
//! `HAProxy` numbers every inline expression (`{ path /x }`, `acl n src 10.0.0.1`) as a
//! pattern reference, and the stats socket changes it at run time like an ACL file: the
//! change takes effect on the next request. Alcyon refused it with "the inline patterns of
//! an ACL cannot be changed at runtime". Measured on 3.6-dev1-c28e778eb (2026-12-20),
//! `<D>` a directory, `<D>/a.acl` holding `10.0.0.1` and `10.0.0.2`, `<D>/m.map` holding
//! `/a 1` and `/b 2`:
//!
//! ```text
//! global
//!   stats socket <D>/stats level admin
//! defaults
//!   mode http
//!   timeout client 3s
//!   timeout server 3s
//!   timeout connect 1s
//! frontend f
//!   bind 127.0.0.1:<p>
//!   http-request deny if { src -f <D>/a.acl } || { path /x }
//!   http-request set-var(txn.a) path,map(<D>/m.map)
//!   http-request return status 200
//! ```
//!
//! `show acl` lists the file reference, then a reference of its own for the `src` expression
//! (no inline patterns) and one for the `path` expression (`/x`); `show map` gives the map
//! its id. The rows, in order, on one running proxy:
//!
//! * `GET /y` answers 200; `add acl #<path> /y` answers empty and `GET /y` then 403;
//!   `show acl #<path>` lists `/x` and `/y`;
//! * `del acl #<path> /x` answers empty and `GET /x` then 200;
//! * `add acl #<src> 127.0.0.1` answers empty and `GET /z` then 403; `show acl` then
//!   counts the added pattern (`entry_cnt=1` for the `src` reference: the added pattern is
//!   indexed into the expression, as `pat_ref_load` does); `clear acl #<src>` and `GET /z`
//!   then 200 again;
//! * `add acl #<map> /y` is refused: "This ACL is shared with a map containing samples.
//!   You must use the command 'add map' to add values.";
//! * `add acl #<src> nosuch` is refused: "'nosuch' is not a valid IPv4 or IPv6 address.";
//! * `del acl #<file> 10.0.0.1` answers empty, `del acl #<file> 10.9.9.9` answers
//!   "Key not found.", `del acl #99 x` answers "Unknown ACL identifier. Please use
//!   #<id> or <file>.";
//! * an `acl n path /q` in a frontend and one in a backend are two references: adding to
//!   one changes only that proxy.
//!
//! With `T281_ORACLE=<haproxy>` the same rows run against `HAProxy` itself; a row the
//! oracle does not pass is a wrong row. The ids are found from `show acl` / `show map`,
//! never hard-coded.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    sock: PathBuf,
    fe: SocketAddr,
    dir: PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn fresh_dir(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("alcyon_c0228_{}_{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let _ = tag;
    dir
}

fn spawn(dir: &PathBuf, text: &str, fe: SocketAddr) -> Proxy {
    let sock = dir.join("stats");
    std::fs::write(dir.join("t.cfg"), text).expect("cfg");
    let child = Command::new(bin())
        .arg("-db")
        .arg("-f")
        .arg(dir.join("t.cfg"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let proxy = Proxy { child, sock, fe, dir: dir.clone() };
    assert!(common::wait_listening(fe), "proxy never listened with:\n{text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !proxy.sock.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(proxy.sock.exists(), "stats socket never appeared");
    proxy
}

/// The case config: a file `src` expression next to an inline `path` one, and a map.
fn start() -> Proxy {
    let dir = fresh_dir("case");
    std::fs::write(dir.join("a.acl"), "10.0.0.1\n10.0.0.2\n").expect("acl");
    std::fs::write(dir.join("m.map"), "/a 1\n/b 2\n").expect("map");
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  stats socket {dir}/stats level admin\n  nbthread 4\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 3s\n  timeout server 3s\n\
         frontend f\n  bind {fe}\n\
         \x20 http-request deny if {{ src -f {dir}/a.acl }} || {{ path /x }}\n\
         \x20 http-request set-var(txn.a) path,map({dir}/m.map)\n\
         \x20 http-request return status 200\n",
        dir = dir.display(),
        fe = fe,
    );
    spawn(&dir, &text, fe)
}

/// `acl n path /q` in a frontend and in a backend, each with its own return rule.
fn start_two_proxies() -> Proxy {
    let dir = fresh_dir("two");
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  stats socket {dir}/stats level admin\n  nbthread 4\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {fe}\n  acl n path /q\n\
         \x20 http-request return status 403 if n\n  use_backend be\n\
         backend be\n  acl n path /q\n\
         \x20 http-request return status 200 hdr x-be yes if n\n\
         \x20 http-request return status 200 hdr x-be no\n",
        dir = dir.display(),
        fe = fe,
    );
    spawn(&dir, &text, fe)
}

fn cli_raw(proxy: &Proxy, input: &str) -> String {
    let mut s = UnixStream::connect(&proxy.sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(input.as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn cli(proxy: &Proxy, cmd: &str) -> String {
    cli_raw(proxy, &format!("{cmd}\n"))
}

/// The id of the `show acl` line containing `frag` (e.g. `acl 'src'`), as `#<id>`.
fn acl_id(proxy: &Proxy, frag: &str) -> String {
    let out = cli(proxy, "show acl");
    out.lines()
        .find(|l| l.contains(frag))
        .and_then(|l| l.split_whitespace().next())
        .map(|id| format!("#{id}"))
        .unwrap_or_else(|| panic!("no `show acl` line containing {frag:?} in:\n{out}"))
}

/// The id of the `show map` line whose file is `path`, as `#<id>`.
fn map_id(proxy: &Proxy, path: &PathBuf) -> String {
    let out = cli(proxy, "show map");
    let want = format!("({})", path.display());
    out.lines()
        .find(|l| l.contains(&want))
        .and_then(|l| l.split_whitespace().next())
        .map(|id| format!("#{id}"))
        .unwrap_or_else(|| panic!("no `show map` line for {want} in:\n{out}"))
}

/// The `entry_cnt` of the `show acl` line containing `frag`.
fn entry_cnt(proxy: &Proxy, frag: &str) -> usize {
    let out = cli(proxy, "show acl");
    out.lines()
        .find(|l| l.contains(frag))
        .and_then(|l| l.split("entry_cnt=").nth(1)?.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("no entry_cnt for {frag:?} in:\n{out}"))
}

/// Entries of a `show acl <ref>` answer with the `0x...` addresses dropped.
fn entries(out: &str) -> Vec<String> {
    out.lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.split_once(' ').map_or_else(|| l.to_string(), |(_, rest)| rest.to_string()))
        .collect()
}

/// The status line and any `x-be` header of a `GET <path>`, as `(status, x-be)`.
fn get(proxy: &Proxy, path: &str) -> (String, String) {
    let mut c = TcpStream::connect(proxy.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).expect("send");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got).into_owned();
    let status = text.lines().next().unwrap_or("<empty>").to_string();
    let xbe = text
        .split("\r\n")
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("x-be: ").map(str::to_string))
        .unwrap_or_default();
    (status, xbe)
}

#[test]
fn w1_unmatched_inline_path_is_allowed() {
    let proxy = start();
    assert_eq!(get(&proxy, "/y").0, "HTTP/1.1 200 OK");
}

#[test]
fn w2_w3_add_acl_on_inline_path_denies_the_next_request() {
    let proxy = start();
    let id = acl_id(&proxy, "acl 'path'");
    assert_eq!(cli(&proxy, &format!("add acl {id} /y")), "\n");
    assert_eq!(get(&proxy, "/y").0, "HTTP/1.1 403 Forbidden");
    assert_eq!(get(&proxy, "/x").0, "HTTP/1.1 403 Forbidden");
}

#[test]
fn w4_show_acl_lists_the_added_pattern() {
    let proxy = start();
    let id = acl_id(&proxy, "acl 'path'");
    assert_eq!(cli(&proxy, &format!("add acl {id} /y")), "\n");
    assert_eq!(entries(&cli(&proxy, &format!("show acl {id}"))), ["/x", "/y"]);
}

#[test]
fn w5_del_acl_on_inline_path_allows_the_request_again() {
    let proxy = start();
    let id = acl_id(&proxy, "acl 'path'");
    assert_eq!(cli(&proxy, &format!("del acl {id} /x")), "\n");
    assert_eq!(get(&proxy, "/x").0, "HTTP/1.1 200 OK");
}

#[test]
fn w6_w7_w8_add_clear_on_patternless_src_and_entry_cnt() {
    let proxy = start();
    let id = acl_id(&proxy, "acl 'src'");
    assert_eq!(cli(&proxy, &format!("add acl {id} 127.0.0.1")), "\n");
    assert_eq!(get(&proxy, "/z").0, "HTTP/1.1 403 Forbidden");
    // The added pattern is indexed into the expression, so the oracle counts it.
    assert_eq!(entry_cnt(&proxy, "acl 'src'"), 1);
    assert_eq!(cli(&proxy, &format!("clear acl {id}")), "\n");
    assert_eq!(get(&proxy, "/z").0, "HTTP/1.1 200 OK");
}

#[test]
fn w9_add_acl_on_a_map_id_refuses() {
    let proxy = start();
    let id = map_id(&proxy, &proxy.dir.join("m.map"));
    assert_eq!(
        cli(&proxy, &format!("add acl {id} /y")),
        "This ACL is shared with a map containing samples. You must use the command 'add map' to add values.\n\n"
    );
}

#[test]
fn w10_add_acl_bad_ip_refuses() {
    let proxy = start();
    let id = acl_id(&proxy, "acl 'src'");
    assert_eq!(
        cli(&proxy, &format!("add acl {id} nosuch")),
        "'nosuch' is not a valid IPv4 or IPv6 address.\n\n"
    );
}

#[test]
fn w11_file_del_and_unknown_id_stay() {
    let proxy = start();
    let id = acl_id(&proxy, "pattern loaded from file");
    assert_eq!(cli(&proxy, &format!("del acl {id} 10.0.0.1")), "\n");
    assert_eq!(cli(&proxy, &format!("del acl {id} 10.9.9.9")), "Key not found.\n\n");
    assert_eq!(cli(&proxy, "del acl #99 x"), "Unknown ACL identifier. Please use #<id> or <file>.\n\n");
}

#[test]
fn two_proxies_acl_n_add_changes_only_its_own_proxy() {
    let proxy = start_two_proxies();
    // The two `acl 'path'` lines, in config order: the frontend's first, the backend's
    // second.
    let mut ids = Vec::new();
    for line in cli(&proxy, "show acl").lines() {
        if line.contains("acl 'path'") {
            let line_no: usize = line
                .split("line ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|n| n.trim_end_matches('.').parse().ok())
                .expect("line number");
            ids.push((line_no, line.split_whitespace().next().unwrap().to_string()));
        }
    }
    ids.sort();
    assert_eq!(ids.len(), 2, "two `acl n` references expected, got: {}", cli(&proxy, "show acl"));
    let (fe_id, be_id) = (format!("#{}", ids[0].1), format!("#{}", ids[1].1));
    assert_eq!(get(&proxy, "/q").0, "HTTP/1.1 403 Forbidden");
    assert_eq!(get(&proxy, "/z"), ("HTTP/1.1 200 OK".to_string(), "no".to_string()));
    // Adding to the frontend's reference denies /z before the backend sees it.
    assert_eq!(cli(&proxy, &format!("add acl {fe_id} /z")), "\n");
    assert_eq!(get(&proxy, "/z").0, "HTTP/1.1 403 Forbidden");
    // The backend's reference is untouched: adding to it marks /w there only.
    assert_eq!(cli(&proxy, &format!("add acl {be_id} /w")), "\n");
    assert_eq!(get(&proxy, "/w"), ("HTTP/1.1 200 OK".to_string(), "yes".to_string()));
    assert_eq!(entries(&cli(&proxy, &format!("show acl {fe_id}"))), ["/q", "/z"]);
    assert_eq!(entries(&cli(&proxy, &format!("show acl {be_id}"))), ["/q", "/w"]);
}
