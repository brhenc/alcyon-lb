// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! ACL `-u <id>` unique identifier option: parsing, duplicate/bad-id rejection,
//! auto-id collision avoidance, and runtime CLI `add acl`/`del acl`/`get acl`/`show acl`
//! reaching the data path (`http-rules/acl_icase_tree.vtc`, T720.4).
//!
//! Oracle: HAProxy 3.6-dev1-c28e778eb (`haproxy -c` and live stats socket):
//! - `-u 10`, `-u 0`, `-u +12`, `-u -5` are accepted; last `-u` wins when repeated on one ACL.
//! - `-u abc`, `-u 10x`, missing `-u` arg are refused with
//!   `"the argument of -u must be an integer"`.
//! - Duplicate `-u <id>` (across two named ACLs, same or different frontends, or between
//!   named and anonymous `{ ... }` ACLs) and `-u -1` after an unassigned ACL are refused
//!   with `"the id is already used"`.
//! - Auto-assigned IDs start at 0 and skip any ID claimed by `-u <id>` (`acl a0 ...` before
//!   `acl a_u0 ... -u 0` gets `#1`, while `a_u0` keeps `#0`), and `show acl` lists IDs in
//!   ascending numeric order.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("alcyon_acl_u_{tag}_{}_{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn check_cfg(tag: &str, body: &str) -> (bool, String) {
    let dir = temp_dir(tag);
    let cfg = format!(
        "global\n\
         defaults\n\
         mode http\n\
         timeout connect 5s\n\
         timeout client 5s\n\
         timeout server 5s\n\
         frontend fe\n\
         bind 127.0.0.1:{port}\n\
         {body}\n\
         http-request return status 200\n",
        port = common::reserve_port(),
    );
    let path = dir.join("test.cfg");
    std::fs::write(dir.join("f.acl"), "/f\n").expect("write f.acl");
    std::fs::write(dir.join("m.map"), "/f 1\n").expect("write m.map");
    std::fs::write(&path, cfg.replace("<D>", dir.to_str().expect("utf-8 path"))).expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin)
        .args(["-c", "-f", path.to_str().expect("utf-8 path")])
        .output()
        .expect("run alcyon -c");
    let _ = std::fs::remove_dir_all(&dir);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    writeln!(s, "{cmd}").expect("write cli cmd");
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut buf = String::new();
    s.read_to_string(&mut buf).expect("read cli reply");
    buf
}

fn http_status(port: u16, path: &str, headers: &[(&str, &str)]) -> u16 {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect frontend");
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("write request");
    let mut resp = String::new();
    s.read_to_string(&mut resp).expect("read response");
    let first = resp.lines().next().unwrap_or("");
    first
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("unexpected HTTP response: {resp:?}"))
}

#[test]
fn acl_u_reaches_cli_and_data_path() {
    let dir = temp_dir("runtime");
    let sock = dir.join("stats.sock");
    let acl_file = dir.join("mix.acl");
    std::fs::write(&acl_file, "Foo\n").expect("write mix.acl");
    let port = common::reserve_port();
    let cfg = format!(
        "global\n\
         stats socket {sock} mode 600 level admin\n\
         defaults\n\
         mode http\n\
         timeout connect 5s\n\
         timeout client 5s\n\
         timeout server 5s\n\
         frontend fe\n\
         bind 127.0.0.1:{port}\n\
         acl auto_first hdr(x-auto) -m str alpha\n\
         acl host_i hdr(host) -u 10 -i -m str www.Example.COM Other.example.org\n\
         acl path_i path -u 11 -i -m beg /Api/V1 /static\n\
         acl zero_id path -u 0 -i -m beg /Zero\n\
         acl neg_id hdr(x-neg) -u -5 -m str negval\n\
         acl two_u hdr(x-two) -u 20 -u 21 -m str twoval\n\
         acl ua_mix hdr(user-agent) -f {acl} -i -f {acl} test\n\
         http-request return status 201 if host_i\n\
         http-request return status 202 if path_i\n\
         http-request return status 203 if ua_mix\n\
         http-request return status 204 if zero_id\n\
         http-request return status 205 if neg_id\n\
         http-request return status 206 if two_u\n\
         http-request return status 207 if auto_first\n\
         http-request return status 200\n",
        sock = sock.display(),
        acl = acl_file.display(),
    );
    let cfg_path = dir.join("t.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");

    let mut child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .args(["-f", cfg_path.to_str().expect("utf-8 path")])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alcyon");

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut ok = false;
    while std::time::Instant::now() < deadline {
        if sock.exists() && TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ok = true;
            break;
        }
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !ok {
        let _ = child.kill();
        let out = child.wait_with_output().expect("wait");
        panic!(
            "alcyon failed to start on port {port}; stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Control: initial matches before CLI mutation.
    assert_eq!(http_status(port, "/", &[("Host", "WWW.EXAMPLE.COM")]), 201);
    assert_eq!(http_status(port, "/", &[("Host", "new.example.net")]), 200);
    assert_eq!(http_status(port, "/API/V1/users", &[("Host", "a")]), 202);
    assert_eq!(http_status(port, "/ADMIN/x", &[("Host", "a")]), 200);
    assert_eq!(http_status(port, "/", &[("Host", "a"), ("User-Agent", "FOO")]), 203);
    assert_eq!(http_status(port, "/", &[("Host", "a"), ("User-Agent", "TEST")]), 203);
    assert_eq!(http_status(port, "/ZERO/x", &[("Host", "a")]), 204);
    assert_eq!(http_status(port, "/", &[("Host", "a"), ("X-Neg", "negval")]), 205);
    assert_eq!(http_status(port, "/", &[("Host", "a"), ("X-Two", "twoval")]), 206);
    assert_eq!(http_status(port, "/", &[("Host", "a"), ("X-Auto", "alpha")]), 207);

    // `show acl` lists explicit IDs (-5, 0, 10, 11, 21) and auto-assigned IDs skipping 0.
    let list = cli(&sock, "show acl");
    let ids: Vec<i32> = list
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            l.split_whitespace()
                .next()
                .unwrap()
                .parse::<i32>()
                .unwrap_or_else(|e| panic!("bad id in show acl line {l:?}: {e}"))
        })
        .collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "show acl ids not strictly ascending: {ids:?}\n{list}");
    for expected in [-5, 0, 1, 10, 11, 21] {
        assert!(ids.contains(&expected), "expected id {expected} in show acl: {ids:?}\n{list}");
    }
    assert!(!ids.contains(&20), "overridden -u 20 should not be present: {ids:?}\n{list}");

    // `add acl #10` / `#11` reaches the data path immediately.
    assert_eq!(cli(&sock, "add acl #10 New.Example.NET").trim(), "");
    assert_eq!(cli(&sock, "add acl #11 /Admin").trim(), "");
    assert_eq!(http_status(port, "/", &[("Host", "NEW.example.net")]), 201);
    assert_eq!(http_status(port, "/ADMIN/x", &[("Host", "a")]), 202);

    // `del acl #10` / `#11` removes the added entries from the data path.
    assert_eq!(cli(&sock, "del acl #10 New.Example.NET").trim(), "");
    assert_eq!(cli(&sock, "del acl #11 /Admin").trim(), "");
    assert_eq!(http_status(port, "/", &[("Host", "new.example.net")]), 200);
    assert_eq!(http_status(port, "/admin/x", &[("Host", "a")]), 200);

    // `get acl` on explicit IDs (positive, zero, negative, last-wins, and overridden).
    let g10 = cli(&sock, "get acl #10 WWW.EXAMPLE.COM");
    assert!(
        g10.contains("type=str, case=insensitive, match=yes, idx=tree, pattern=\"www.Example.COM\""),
        "unexpected get acl #10: {g10:?}"
    );
    let g11 = cli(&sock, "get acl #11 /API/V1/x");
    assert!(
        g11.contains("type=beg, case=insensitive, match=yes, idx=tree, pattern=\"/Api/V1\""),
        "unexpected get acl #11: {g11:?}"
    );
    let gneg = cli(&sock, "get acl #-5 negval");
    assert!(gneg.contains("match=yes"), "unexpected get acl #-5: {gneg:?}");
    let g21 = cli(&sock, "get acl #21 twoval");
    assert!(g21.contains("match=yes"), "unexpected get acl #21: {g21:?}");
    let g20 = cli(&sock, "get acl #20 twoval");
    assert!(g20.contains("Unknown ACL identifier"), "expected #20 unknown, got: {g20:?}");

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn acl_u_rejects_bad_and_duplicate_ids() {
    for (tag, body, expected) in [
        ("non_numeric", "acl a hdr(host) -u abc -m str foo", "the argument of -u must be an integer"),
        ("trailing_junk", "acl a hdr(host) -u 10x -m str foo", "the argument of -u must be an integer"),
        ("missing_arg", "acl a hdr(host) -u", "the argument of -u must be an integer"),
        (
            "dup_named",
            "acl a hdr(host) -u 10 -m str foo\nacl b path -u 10 -m beg /x",
            "the id is already used",
        ),
        (
            "dup_named_and_anon",
            "acl a hdr(host) -u 10 -m str foo\nhttp-request return status 201 if { path -u 10 -m beg /x }",
            "the id is already used",
        ),
        (
            "neg_one_after_unassigned",
            "acl a hdr(host) -m str foo\nacl b path -u -1 -m beg /x",
            "the id is already used",
        ),
    ] {
        let (ok, out) = check_cfg(tag, body);
        assert!(
            !ok && out.contains(expected),
            "case {tag}: expected failure containing {expected:?}, got ok={ok}, output:\n{out}"
        );
    }

    // Control: distinct -u ids and valid +12 / -5 / 0 pass `alcyon -c`.
    let (ok, out) = check_cfg(
        "valid_control",
        "acl a hdr(host) -u 0 -m str foo\n\
         acl b path -u +12 -m beg /x\n\
         acl c path -u -5 -m beg /y",
    );
    assert!(ok, "valid -u control config was rejected:\n{out}");
}

/// Every `-u` is checked where it is read: against the ids above it, one that a later `-u`
/// replaces included, and `-1` against everything loaded so far that has no id yet, maps and
/// ACL files too. Measured on HAProxy 3.6-dev1 (`T281_ORACLE` runs the table there).
#[test]
fn acl_u_is_checked_in_the_order_it_is_read() {
    let used = "the id is already used";
    for (tag, body, refusal) in [
        ("first_taken", "acl a path -u 5 /x\nacl b path -u 5 -u 6 /y", used),
        ("replaced_is_free", "acl a path -u 5 -u 6 /x\nacl b path -u 5 /y", ""),
        ("own_twice", "acl a path -u 5 -u 5 /x", ""),
        ("two_on_a_line", "http-request return status 201 if { path -u 5 /x } or { path -u 5 /y }", used),
        ("negated", "acl a path -u 5 /x\nhttp-request return status 201 if !{ path -u 5 /y }", used),
        ("blank", "acl a path -u \" 7\" /x\nacl b path -u 7 /y", used),
        ("blank_only", "acl a path -u \" \" /x", "the argument of -u must be an integer"),
        ("m1_first", "acl a path -u -1 /x\nacl b path /y", ""),
        ("m1_after_map", "http-request set-header a %[path,map(<D>/m.map)]\nacl a path -u -1 /x", used),
        ("m1_after_map_expr", "http-request set-var(txn.a) path,map_beg(<D>/m.map)\nacl a path -u -1 /x", used),
        ("m1_before_map", "acl a path -u -1 /x\nhttp-request set-header a %[path,map(<D>/m.map)]", ""),
        ("m1_after_own_file", "acl a path -f <D>/f.acl -u -1 /x", used),
        ("m1_before_own_file", "acl a path -u -1 -f <D>/f.acl /x", ""),
        ("m1_after_set_map", "http-request set-map(<D>/m.map) %[path] 1\nacl a path -u -1 /x", ""),
        ("after_flags", "acl a path -i -m beg -u 5 /x\nacl b path -m beg -u 5 /y", used),
        ("after_dashes", "acl a path -u 5 /x\nacl b path -- -u 5 /y", ""),
    ] {
        let (ok, out) = check_cfg(tag, body);
        assert!(ok == refusal.is_empty() && out.contains(refusal), "{tag}: ok={ok}\n{out}");
    }
}
