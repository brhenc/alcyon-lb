// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show stat` flags: `up` (`STAT_F_HIDE_DOWN`), `no-maint` (`STAT_F_HIDE_MAINT`),
//! the `domain` word and the three-word filter (`cli_parse_show_stat`).
//!
//! HAProxy reads the filter only when three words follow `stat` (after an optional
//! `domain proxy`); the keyword loop then takes `typed`/`json`/`desc`/`no-maint`/`up`
//! and skips every other word. With `up` or `no-maint`, a BACKEND row's status gains
//! ` (usable/total)`. Measured on 3.6-dev1 (and 3.5-dev11) with the configuration
//! below: `up` goes UP, `dn` goes DOWN (poll, do not sleep), `mt` is `disabled`,
//! `nc` has no check. Set `T281_ORACLE=/path/to/haproxy` to run against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: common::Alcyon,
    sock: String,
}

impl Proxy {
    fn query(&self, cmd: &str) -> String {
        let mut c = UnixStream::connect(&self.sock).expect("connect cli");
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

fn start() -> Proxy {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let id = format!("{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let sock = format!("/tmp/alcyon-ssflags-{id}.sock");
    let cfg = std::env::temp_dir().join(format!("alcyon-ssflags-{id}.cfg"));
    let fe = common::reserve_addr();
    let q = common::reserve_addr();
    let dead = common::reserve_addr();
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {sock} level admin\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend f\n  bind {fe}\n  default_backend b\n\
             backend b\n  server up {q} check inter 200ms\n  server dn {dead} check inter 200ms\n  server mt {q} disabled\n  server nc {q}\n\
             listen l\n  bind {q}\n  http-request return status 200\n"
        ),
    )
    .expect("write cfg");
    let child = common::Alcyon(Command::new(bin()).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    assert!(common::wait_listening(fe), "proxy never listened on {fe}");
    let proxy = Proxy { child, sock };
    // `up` UP and `dn` DOWN, by polling with a deadline.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let out = proxy.query("show stat");
        let rows = csv_rows(&out);
        if rows.iter().any(|r| r == &("b".to_string(), "up".to_string(), "UP".to_string()))
            && rows.iter().any(|r| r == &("b".to_string(), "dn".to_string(), "DOWN".to_string()))
        {
            break;
        }
        assert!(Instant::now() < deadline, "checks never settled: {rows:#?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    proxy
}

/// CSV rows of a `show stat` answer, as `(pxname, svname, status)`.
fn csv_rows(out: &str) -> Vec<(String, String, String)> {
    let mut lines = out.lines();
    let header = lines.next().expect("header");
    let cols: Vec<&str> = header.trim_start_matches('#').trim().split(',').collect();
    let (px, sv, st) = (cols.iter().position(|c| *c == "pxname").unwrap(), cols.iter().position(|c| *c == "svname").unwrap(), cols.iter().position(|c| *c == "status").unwrap());
    lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let f: Vec<&str> = l.split(',').collect();
            f.get(px).zip(f.get(sv)).zip(f.get(st)).map(|((p, s), t)| (p.to_string(), s.to_string(), t.to_string()))
        })
        .collect()
}

fn header_of(out: &str) -> &str {
    out.lines().next().unwrap_or("")
}

/// Rows of a `show stat typed` answer, in order: each field is its own line
/// (`F.2.0.0.pxname.1:KNSV:str:f`); a row is closed by its `status` field.
fn typed_rows(out: &str) -> Vec<(String, String, String)> {
    let (mut px, mut sv) = ("", "");
    let mut rows = Vec::new();
    for line in out.lines() {
        let (head, rest) = line.split_once(':').unwrap_or((line, ""));
        let value = rest.rsplit_once(':').map_or(rest, |(_, v)| v);
        match head.split('.').nth(4).unwrap_or("") {
            "pxname" => px = value,
            "svname" => sv = value,
            "status" => rows.push((px.to_string(), sv.to_string(), value.to_string())),
            _ => {}
        }
    }
    rows
}

/// Rows of a `show stat json` answer: a flat array of field objects in row order.
fn json_rows(out: &str) -> Vec<(String, String, String)> {
    let (mut px, mut sv, mut rows) = ("", "", Vec::new());
    for chunk in out.split("{\"objType\"") {
        let Some(name) = chunk.split_once("\"name\":\"").and_then(|(_, r)| r.split_once('"').map(|(n, _)| n)) else { continue };
        if !matches!(name, "pxname" | "svname" | "status") {
            continue;
        }
        let Some(value) = chunk.split_once("\"type\":\"str\",\"value\":\"").and_then(|(_, r)| r.split_once('"').map(|(v, _)| v)) else { continue };
        match name {
            "pxname" => px = value,
            "svname" => sv = value,
            "status" => rows.push((px.to_string(), sv.to_string(), value.to_string())),
            _ => unreachable!(),
        }
    }
    rows
}

fn assert_rows(got: Vec<(String, String, String)>, want: &[(&str, &str, &str)]) {
    let got: Vec<(&str, &str, &str)> = got.iter().map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str())).collect();
    assert_eq!(got, want);
}

const FULL: &[(&str, &str, &str)] = &[
    ("f", "FRONTEND", "OPEN"),
    ("b", "up", "UP"),
    ("b", "dn", "DOWN"),
    ("b", "mt", "MAINT"),
    ("b", "nc", "no check"),
    ("b", "BACKEND", "UP"),
    ("l", "FRONTEND", "OPEN"),
    ("l", "BACKEND", "UP"),
];

const UP_ROWS: &[(&str, &str, &str)] = &[
    ("f", "FRONTEND", "OPEN"),
    ("b", "up", "UP"),
    ("b", "nc", "no check"),
    ("b", "BACKEND", "UP (2/4)"),
    ("l", "FRONTEND", "OPEN"),
    ("l", "BACKEND", "UP (0/0)"),
];

const NO_MAINT_ROWS: &[(&str, &str, &str)] = &[
    ("f", "FRONTEND", "OPEN"),
    ("b", "up", "UP"),
    ("b", "dn", "DOWN"),
    ("b", "nc", "no check"),
    ("b", "BACKEND", "UP (2/4)"),
    ("l", "FRONTEND", "OPEN"),
    ("l", "BACKEND", "UP (0/0)"),
];

#[test]
fn show_stat_up_hides_down_and_maint() {
    let p = start();
    let out = p.query("show stat up");
    assert_eq!(header_of(&out), header_of(&p.query("show stat")), "header must match `show stat`");
    assert_rows(csv_rows(&out), UP_ROWS);
}

#[test]
fn show_stat_no_maint_hides_maint_only() {
    let p = start();
    let out = p.query("show stat no-maint");
    assert_eq!(header_of(&out), header_of(&p.query("show stat")), "header must match `show stat`");
    assert_rows(csv_rows(&out), NO_MAINT_ROWS);
}

#[test]
fn show_stat_up_and_no_maint_in_either_order() {
    let p = start();
    assert_rows(csv_rows(&p.query("show stat up no-maint")), UP_ROWS);
    assert_rows(csv_rows(&p.query("show stat no-maint up")), UP_ROWS);
}

#[test]
fn show_stat_flags_with_typed_and_json() {
    let p = start();
    let typed = typed_rows(&p.query("show stat typed up"));
    let names: Vec<&str> = typed.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(names, ["FRONTEND", "up", "nc", "BACKEND", "FRONTEND", "BACKEND"]);
    let be: Vec<&str> = typed.iter().filter(|r| r.1 == "BACKEND").map(|r| r.2.as_str()).collect();
    assert_eq!(be, ["UP (2/4)", "UP (0/0)"]);
    let json = json_rows(&p.query("show stat json no-maint"));
    let names: Vec<&str> = json.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(names, ["FRONTEND", "up", "dn", "nc", "BACKEND", "FRONTEND", "BACKEND"]);
    let be: Vec<&str> = json.iter().filter(|r| r.1 == "BACKEND").map(|r| r.2.as_str()).collect();
    assert_eq!(be, ["UP (2/4)", "UP (0/0)"]);
}

#[test]
fn show_stat_iid_filter_with_up() {
    let p = start();
    let out = p.query("show stat");
    let mut lines = out.lines();
    let header = lines.next().expect("header");
    let iid_col = header.trim_start_matches('#').trim().split(',').position(|c| c == "iid").expect("iid column");
    let iid = lines
        .find_map(|l| {
            let f: Vec<&str> = l.split(',').collect();
            (f.first() == Some(&"b") && f.get(1) == Some(&"BACKEND")).then(|| f.get(iid_col).copied())
        })
        .expect("b BACKEND row with iid");
    let iid = iid.expect("b BACKEND iid");
    assert_rows(
        csv_rows(&p.query(&format!("show stat {iid} -1 -1 up"))),
        &[("b", "up", "UP"), ("b", "nc", "no check"), ("b", "BACKEND", "UP (2/4)")],
    );
}

#[test]
fn show_stat_domain_proxy() {
    let p = start();
    assert_rows(csv_rows(&p.query("show stat domain proxy")), FULL);
    assert_rows(csv_rows(&p.query("show stat domain proxy up")), UP_ROWS);
}

#[test]
fn show_stat_bad_domain_is_an_error() {
    let p = start();
    for cmd in ["show stat domain dns", "show stat domain", "show stat domain nosuch"] {
        assert_eq!(p.query(cmd), "Invalid statistics domain.\n\n", "{cmd}");
    }
}

#[test]
fn show_stat_fewer_than_three_words_is_not_a_filter() {
    let p = start();
    for cmd in ["show stat b", "show stat b 4", "show stat nosuch", "show stat float"] {
        assert_rows(csv_rows(&p.query(cmd)), FULL);
    }
}

#[test]
fn show_stat_first_three_words_are_the_filter() {
    let p = start();
    assert_eq!(p.query("show stat up b 4 -1"), "No such proxy.\n\n");
}

#[test]
fn show_stat_unfiltered_and_empty_filters_unchanged() {
    let p = start();
    assert_rows(csv_rows(&p.query("show stat")), FULL);
    // Type 4 is the servers bit: only `b`'s servers, no FRONTEND/BACKEND row.
    assert_rows(
        csv_rows(&p.query("show stat b 4 -1")),
        &[("b", "up", "UP"), ("b", "dn", "DOWN"), ("b", "mt", "MAINT"), ("b", "nc", "no check")],
    );
    assert!(csv_rows(&p.query("show stat 99 -1 -1")).is_empty(), "no such iid");
}
