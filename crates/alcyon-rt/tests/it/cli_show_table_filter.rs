// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show table` with `key`, up to four `data.*` filters, their errors, and the `level user`
//! gate.
//!
//! Measured on `HAProxy` 3.5-dev11 (with `T281_ORACLE=<haproxy>` this file runs against it).
//! One test per row (T1-T9), each on a fresh process. The entry address (`0x...`) and `exp=`
//! value vary per run, so `normalise` replaces them before comparing; the error rows have no
//! entry lines and are compared exactly.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn is_oracle() -> bool {
    std::env::var_os("T281_ORACLE").is_some()
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const CFG: &str = r####"global
  stats socket {adm} mode 600 level admin
  stats socket {op} mode 600 level operator
  stats socket {usr} mode 600 level user
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 1s
frontend fe
  bind {fe}
  default_backend be_ip
backend be_ip
  stick-table type ip size 100 expire 60s store gpc0,gpc1,conn_cnt,http_req_cnt
  server s1 127.0.0.1:1
backend be_v6
  stick-table type ipv6 size 100 expire 60s store gpc0
  server s1 127.0.0.1:1
backend be_str
  stick-table type string len 32 size 100 expire 60s store gpc0
  server s1 127.0.0.1:1
backend be_int
  stick-table type integer size 100 expire 60s store gpc0
  server s1 127.0.0.1:1
backend be_bin
  stick-table type binary len 4 size 100 expire 60s store gpc0
  server s1 127.0.0.1:1
"####;

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn start() -> (Proc, String, String, String, SocketAddr, PathBuf) {
    let fe = common::reserve_addr();
    let test = std::thread::current().name().unwrap_or("test").to_string();
    let dir = std::env::temp_dir().join(format!(
        "showtable-{}-{}-{}",
        std::process::id(),
        is_oracle().then(|| 1).unwrap_or(0),
        test
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let adm = dir.join("adm");
    let op = dir.join("op");
    let usr = dir.join("usr");
    let cfg = CFG
        .replace("{adm}", &adm.display().to_string())
        .replace("{op}", &op.display().to_string())
        .replace("{usr}", &usr.display().to_string())
        .replace("{fe}", &fe.to_string());
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let err = dir.join("proxy.err");
    let child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(&err).unwrap()))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !adm.exists() && !op.exists() && !usr.exists() {
        assert!(Instant::now() < deadline, "no stats sockets\n{dir:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    (Proc(child, dir), adm.display().to_string(), op.display().to_string(), usr.display().to_string(), fe, err)
}

/// Seed the tables over the admin socket, exactly as the oracle is seeded.
fn seed(adm: &str) {
    for cmd in [
        "set table be_ip key 127.0.0.1 data.gpc0 5 data.gpc1 10",
        "set table be_ip key 127.0.0.2 data.gpc0 5 data.gpc1 20",
        "set table be_ip key 127.0.0.3 data.gpc0 9 data.gpc1 20",
        "set table be_v6 key ::1 data.gpc0 7",
        "set table be_str key alpha data.gpc0 1",
        "set table be_str key beta data.gpc0 2",
        "set table be_int key 42 data.gpc0 3",
        "set table be_int key 99 data.gpc0 4",
    ] {
        let out = cli(&adm, cmd);
        assert!(out.trim().is_empty(), "seed `{cmd}` answered {out:?}");
    }
}

/// The non-empty lines of `out`, with the entry address and `exp=` value replaced.
fn normalise(out: &str) -> Vec<String> {
    out.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            if !l.starts_with("0x") {
                return l.to_string();
            }
            l.split(' ')
                .map(|w| {
                    if w.starts_with("exp=") {
                        "exp=N".to_string()
                    } else if w.starts_with("0x") {
                        "0xADDR:".to_string()
                    } else {
                        w.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

fn check(who: &str, got: &str, want: &[&str], err: &PathBuf) {
    let got = normalise(got);
    let want: Vec<&str> = want.to_vec();
    assert_eq!(got, want, "T: {who}\n got: {got:?}\nwant: {want:?}\nstderr: {}", std::fs::read_to_string(err).unwrap_or_default());
}

/// T1: `key <key>` shows only that entry (adm and op).
#[test]
fn t1_key_lookup() {
    let (proc, adm, op, _usr, _fe, err) = start();
    seed(&adm);
    for sock in [&adm, &op] {
        let out = cli(sock, "show table be_ip key 127.0.0.2");
        check(
            "T1",
            &out,
            &[
                "# table: be_ip, type: ip, size:100, used:3",
                "0xADDR: key=127.0.0.2 use=0 exp=N shard=0 gpc0=5 conn_cnt=0 http_req_cnt=0 gpc1=20",
            ],
            &err,
        );
    }
    let _ = proc;
}

/// T2: an absent key answers an empty line only, no header.
#[test]
fn t2_absent_key() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    let out = cli(&adm, "show table be_ip key 127.0.0.99");
    assert_eq!(out, "\n", "T2: got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}

/// T3: key lookup on the other key types; `be_int key 42xyz` is read as `42` (atoi).
#[test]
fn t3_key_lookup_other_types() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    let out = cli(&adm, "show table be_v6 key ::1");
    check(
        "T3a",
        &out,
        &["# table: be_v6, type: ipv6, size:100, used:1", "0xADDR: key=::1 use=0 exp=N shard=0 gpc0=7"],
        &err,
    );
    let out = cli(&adm, "show table be_str key alpha");
    check(
        "T3b",
        &out,
        &["# table: be_str, type: string, size:100, used:2", "0xADDR: key=alpha use=0 exp=N shard=0 gpc0=1"],
        &err,
    );
    let out = cli(&adm, "show table be_int key 42");
    check(
        "T3c",
        &out,
        &["# table: be_int, type: integer, size:100, used:2", "0xADDR: key=42 use=0 exp=N shard=0 gpc0=3"],
        &err,
    );
    let out = cli(&adm, "show table be_int key 42xyz");
    check(
        "T3d",
        &out,
        &["# table: be_int, type: integer, size:100, used:2", "0xADDR: key=42 use=0 exp=N shard=0 gpc0=3"],
        &err,
    );
    let _ = proc;
}

/// T4: bad keys and unsupported table types.
#[test]
fn t4_bad_keys() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    let out = cli(&adm, "show table be_ip key");
    assert_eq!(out, "Key value expected\n\n", "T4a got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip key notanip");
    assert_eq!(out, "Invalid key\n\n", "T4b got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_v6 key notv6");
    assert_eq!(out, "Invalid key\n\n", "T4c got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_bin key 01020304");
    assert_eq!(out, "Showing keys from tables of type other than ip, ipv6, string and integer is not supported\n\n", "T4d got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}

/// T5: the `ptr` form validates its syntax, then answers not-found (Alcyon has no raw pointers).
#[test]
fn t5_ptr() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    let out = cli(&adm, "show table be_ip ptr");
    assert_eq!(out, "Pointer expected (0xffff notation)\n\n", "T5a got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip ptr 0xzz");
    assert_eq!(out, "Malformed ptr.\n\n", "T5b got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip ptr 0x1");
    assert_eq!(out, "No entry can be found matching ptr.\n\n", "T5c got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}

/// T6: up to four `data.*` filters are ANDed.
#[test]
fn t6_four_filters() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    let out = cli(&adm, "show table be_ip data.gpc0 eq 5 data.gpc1 eq 20 data.conn_cnt eq 0 data.http_req_cnt eq 0");
    check(
        "T6",
        &out,
        &[
            "# table: be_ip, type: ip, size:100, used:3",
            "0xADDR: key=127.0.0.2 use=0 exp=N shard=0 gpc0=5 conn_cnt=0 http_req_cnt=0 gpc1=20",
        ],
        &err,
    );
    let _ = proc;
}

/// T7: five filters are rejected.
#[test]
fn t7_five_filters() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    let out = cli(&adm, "show table be_ip data.gpc0 eq 5 data.gpc1 eq 20 data.conn_cnt eq 0 data.http_req_cnt eq 0 data.gpc0 ne 0");
    assert_eq!(out, "Detected extra data in filter, 16th word of input, after '0'\n\n", "T7 got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}

/// T8: filter validation errors and the "optional argument" error.
#[test]
fn t8_filter_errors() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    let out = cli(&adm, "show table be_ip data.nosuch eq 5");
    assert_eq!(out, "Filter entry #1: Unknown data type\n\n", "T8a got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip data.gpc0 eq 5 key 127.0.0.2");
    assert_eq!(out, "Filter entry #2: Unknown data type\n\n", "T8b got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip data.sess_cnt eq 0");
    assert_eq!(out, "Filter entry #1: Data type not stored in this table\n\n", "T8c got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip data.gpc0 badop 5");
    assert_eq!(out, "Filter entry #1: Require and operator among \"eq\", \"ne\", \"le\", \"ge\", \"lt\", \"gt\"\n\n", "T8d got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip data.gpc0 eq abc");
    assert_eq!(out, "Filter entry #1: Require a valid integer value to compare against\n\n", "T8e got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&adm, "show table be_ip bogus");
    assert_eq!(out, "Optional argument only supports \"data.<store_data_type>\" <operator> <value> or key <key> or ptr <ptr>\n\n", "T8f got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}

/// T9: `level user` hides the contents.
#[test]
fn t9_user_level() {
    let (proc, adm, _op, usr, _fe, err) = start();
    seed(&adm);
    // bare `show table` on the user socket: the summary of every table, no entries.
    let out = cli(&usr, "show table");
    let want = [
        "# table: be_ip, type: ip, size:100, used:3",
        "# table: be_v6, type: ipv6, size:100, used:1",
        "# table: be_str, type: string, size:100, used:2",
        "# table: be_int, type: integer, size:100, used:2",
        "# table: be_bin, type: binary, size:100, used:0",
    ];
    // The order the tables are listed in varies by build, so compare as a set.
    let (mut got, mut wantv) = (normalise(&out), want.to_vec());
    got.sort();
    wantv.sort();
    assert_eq!(got, wantv, "T9a got {got:?} want {wantv:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    // a named table on the user socket: header + "contents not dumped".
    let out = cli(&usr, "show table be_ip");
    check(
        "T9b",
        &out,
        &[
            "# table: be_ip, type: ip, size:100, used:3",
            "# contents not dumped due to insufficient privileges",
        ],
        &err,
    );
    let out = cli(&usr, "show table be_ip data.gpc0 eq 5");
    check(
        "T9c",
        &out,
        &[
            "# table: be_ip, type: ip, size:100, used:3",
            "# contents not dumped due to insufficient privileges",
        ],
        &err,
    );
    let out = cli(&usr, "show table be_ip key 127.0.0.2");
    assert_eq!(out, "Permission denied\n\n", "T9d got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}

/// T10: the other comparison operators (`ne`, `le`) and signed integer keys.
///
/// `ne`/`le` are covered here because the existing `show_table` filter test only uses
/// `eq`/`ge`/`lt`/`gt`; `key -5` / `key +5` exercise the `atoi` sign handling (a negative
/// key wraps to the two's-complement value and is not stored, so it answers empty).
#[test]
fn t10_operators_and_signed_integer_keys() {
    let (proc, adm, _op, _usr, _fe, err) = start();
    seed(&adm);
    // `ne`: only the entry whose gpc0 differs from 5.
    let out = cli(&adm, "show table be_ip data.gpc0 ne 5");
    check(
        "T10a ne",
        &out,
        &[
            "# table: be_ip, type: ip, size:100, used:3",
            "0xADDR: key=127.0.0.3 use=0 exp=N shard=0 gpc0=9 conn_cnt=0 http_req_cnt=0 gpc1=20",
        ],
        &err,
    );
    // `le`: only the entry whose gpc1 is <= 10.
    let out = cli(&adm, "show table be_ip data.gpc1 le 10");
    check(
        "T10b le",
        &out,
        &[
            "# table: be_ip, type: ip, size:100, used:3",
            "0xADDR: key=127.0.0.1 use=0 exp=N shard=0 gpc0=5 conn_cnt=0 http_req_cnt=0 gpc1=10",
        ],
        &err,
    );
    // `atoi` of a negative key wraps to a huge value; not stored, so empty.
    let out = cli(&adm, "show table be_int key -5");
    assert_eq!(out, "\n", "T10c got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    // `+5` parses to 5; not stored, so empty.
    let out = cli(&adm, "show table be_int key +5");
    assert_eq!(out, "\n", "T10d got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}

/// T281_ORACLE: `show table <unknown> key <k>` at `level user` answers `No such
/// table` (the table lookup precedes the level check), and the key-type check precedes
/// the level check too: a binary table answers the "other than ip, ipv6, string and
/// integer" error, not `Permission denied`. `ptr` and the `data.*` filter path follow
/// the same order. Measured on `HAProxy` 3.6-dev1 (with `T281_ORACLE=<haproxy>` this
/// file runs against it).
#[test]
fn t281_oracle_user_level() {
    let (proc, adm, _op, usr, _fe, err) = start();
    seed(&adm);
    // U1: unknown table, key action, level user.
    let out = cli(&usr, "show table nosuch key 1.2.3.4");
    assert_eq!(out, "No such table\n\n", "T281 U1 got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    // U2: binary table, key action, level user.
    let out = cli(&usr, "show table be_bin key 01020304");
    assert_eq!(out, "Showing keys from tables of type other than ip, ipv6, string and integer is not supported\n\n", "T281 U2 got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    // U3: real ip table, key action, level user (control: still requires operator).
    let out = cli(&usr, "show table be_ip key 127.0.0.2");
    assert_eq!(out, "Permission denied\n\n", "T281 U3 got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    // U4: bare dump and unknown table still answer at user level.
    let out = cli(&usr, "show table be_ip");
    check(
        "T281 U4a",
        &out,
        &[
            "# table: be_ip, type: ip, size:100, used:3",
            "# contents not dumped due to insufficient privileges",
        ],
        &err,
    );
    let out = cli(&usr, "show table nosuch");
    assert_eq!(out, "No such table\n\n", "T281 U4b got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    // U5: unknown table with a data filter, and a ptr that does not match.
    let out = cli(&usr, "show table nosuch data.gpc0 gt 0");
    assert_eq!(out, "No such table\n\n", "T281 U5a got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let out = cli(&usr, "show table be_ip ptr 0x1");
    assert_eq!(out, "No entry can be found matching ptr.\n\n", "T281 U5b got {out:?} stderr: {}", std::fs::read_to_string(&err).unwrap_or_default());
    let _ = proc;
}
