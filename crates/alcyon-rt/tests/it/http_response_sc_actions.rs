// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `http-response` stick-counter actions: `sc-inc-gpc0`, `sc-inc-gpc1`, `sc-set-gpt0`,
//! `sc-inc-gpc`, `sc-add-gpc`, `sc-set-gpt` and `track-sc0/1/2`. `http-request` has them,
//! `http-response` runs them when the server's response arrives, after the `http-response`
//! rules before them. Measured on the reference `HAProxy` 3.5-dev11
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-23), the configuration of the task and
//! `show table` on the stats socket; each entry is compared by its key and stored values,
//! without its address, `use`, `exp` and `shard`.
//!
//! Rows 1 to 12 (the task's table) and 13 to 22: the `<rules>` of the `frontend` (rows
//! 15 and 16: of `backend be`), the number of one-connection `GET /` requests and the
//! status the backend answers.
//!
//! * Row 2: `sc-set-gpt0(0) status` reads the response's status, because the rule runs on
//!   the response; `sc-inc-gpc1` with no number is counter 0.
//! * Row 3: an action on a counter nothing tracks does nothing and fails nothing.
//! * Row 8: `track-sc0` in `http-response` does nothing when counter 0 is already tracked;
//!   the counter stays on the table the request tracked it on.
//! * Rows 9 to 11: an `http-response track-sc` that starts tracking counts the request in
//!   `http_req_cnt` and the response as an error (`http_err_cnt`, 4xx) or a failure
//!   (`http_fail_cnt`, 5xx), because the response that would have counted it has already
//!   gone by. Row 12 is the same counters tracked from the request.
//! * Row 13: `track-sc2`, the third slot, from the response. Rows 15 and 16 run the
//!   actions in the backend's own `http-response` list; row 16's `track-sc` names no
//!   table, so it takes the list's own proxy's table (`check_trk_action`). Rows 17 to 19:
//!   bare `track-sc` (no digits, counter 0) and the `if`/`unless` condition of a
//!   response `track-sc`. Row 20: the table's rate counters move with the actions. Row
//!   21: a final action (`deny`) earlier in the list ends it; the `sc-inc-gpc0` after it
//!   never runs. Row 22: the same with `http-response return`, the other final action.
//!
//! The load-time rows (`haproxy -c`): the error contains `HAProxy`'s message;
//! `http-response` parses them with the same parsers as `http-request`. The last one
//! refuses a `track-sc` whose list's proxy has no table.
//!
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

/// One row of the task's table: the `frontend`'s rules (and the backend's own, rows 15 and
/// 16), the requests, the status the backend answers, and per table the expected entry
/// (or `None`: empty). `be_extra` is a line the row adds to `backend be` (row 16's table).
#[derive(Clone, Copy)]
struct Row {
    id: u32,
    rules: &'static str,
    be_rules: &'static str,
    be_extra: &'static str,
    n: u32,
    status: u16,
    expect: &'static [(&'static str, Option<&'static str>)],
}

const ROWS: &[Row] = &[
    Row { id: 1, rules: "http-request track-sc0 src table b\nhttp-response sc-inc-gpc0(0)", be_rules: "", be_extra: "", n: 2, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=2 gpc1=0")), ("b2", None), ("b3", None)] },
    Row { id: 2, rules: "http-request track-sc0 src table b\nhttp-response sc-inc-gpc1\nhttp-response sc-set-gpt0(0) status", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=200 gpc0=0 gpc1=1")), ("b2", None), ("b3", None)] },
    Row { id: 3, rules: "http-response sc-inc-gpc0(0)", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", None), ("b2", None), ("b3", None)] },
    Row { id: 4, rules: "http-response track-sc1 src table b2\nhttp-response sc-inc-gpc0(1)", be_rules: "", be_extra: "", n: 3, status: 200,
          expect: &[("b", None), ("b2", Some("key=127.0.0.1 gpc0=3 http_req_cnt=3 http_err_cnt=0 gpc1=0 http_fail_cnt=0")), ("b3", None)] },
    Row { id: 5, rules: "http-request track-sc0 src table b3\nhttp-response sc-inc-gpc(1,0)\nhttp-response sc-add-gpc(0,0) int(5)\nhttp-response sc-set-gpt(1,0) int(9)", be_rules: "", be_extra: "", n: 2, status: 200,
          expect: &[("b", None), ("b2", None), ("b3", Some("key=127.0.0.1 gpt0=0 gpt1=9 gpc0=10 gpc1=2"))] },
    Row { id: 6, rules: "http-request track-sc0 src table b\nhttp-response sc-inc-gpc0(0) if { status 500 }", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=0 gpc1=0")), ("b2", None), ("b3", None)] },
    Row { id: 7, rules: "http-request track-sc0 src table b\nhttp-response sc-inc-gpc0(0) if { status 500 }", be_rules: "", be_extra: "", n: 1, status: 500,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=1 gpc1=0")), ("b2", None), ("b3", None)] },
    Row { id: 8, rules: "http-request track-sc0 src table b\nhttp-response track-sc0 src table b2\nhttp-response sc-inc-gpc0(0)", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=1 gpc1=0")), ("b2", None), ("b3", None)] },
    Row { id: 9, rules: "http-response track-sc1 src table b2", be_rules: "", be_extra: "", n: 2, status: 200,
          expect: &[("b", None), ("b2", Some("key=127.0.0.1 gpc0=0 http_req_cnt=2 http_err_cnt=0 gpc1=0 http_fail_cnt=0")), ("b3", None)] },
    Row { id: 10, rules: "http-response track-sc1 src table b2", be_rules: "", be_extra: "", n: 2, status: 404,
          expect: &[("b", None), ("b2", Some("key=127.0.0.1 gpc0=0 http_req_cnt=2 http_err_cnt=2 gpc1=0 http_fail_cnt=0")), ("b3", None)] },
    Row { id: 11, rules: "http-response track-sc1 src table b2", be_rules: "", be_extra: "", n: 2, status: 503,
          expect: &[("b", None), ("b2", Some("key=127.0.0.1 gpc0=0 http_req_cnt=2 http_err_cnt=0 gpc1=0 http_fail_cnt=2")), ("b3", None)] },
    Row { id: 12, rules: "http-request track-sc1 src table b2", be_rules: "", be_extra: "", n: 2, status: 404,
          expect: &[("b", None), ("b2", Some("key=127.0.0.1 gpc0=0 http_req_cnt=2 http_err_cnt=2 gpc1=0 http_fail_cnt=0")), ("b3", None)] },
    // Row 13: `track-sc2`, the third slot, tracked from the response and incremented there.
    Row { id: 13, rules: "http-response track-sc2 src table b\nhttp-response sc-inc-gpc0(2)", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=1 gpc1=0")), ("b2", None), ("b3", None)] },
    // Row 15: the same actions in the backend's own `http-response` list, which runs
    // before the frontend's.
    Row { id: 15, rules: "", be_rules: "http-response track-sc1 src table b2\nhttp-response sc-inc-gpc1(1)", be_extra: "", n: 3, status: 200,
          expect: &[("b2", Some("key=127.0.0.1 gpc0=0 http_req_cnt=3 http_err_cnt=0 gpc1=3 http_fail_cnt=0"))] },
    // Row 16: a `track-sc` without `table <name>` takes the list's own proxy's table
    // (`check_trk_action`: `px->table`); the backend's here.
    Row { id: 16, rules: "", be_rules: "http-response track-sc0 src\nhttp-response sc-inc-gpc0(0)",
          be_extra: "stick-table type ip size 1k store gpc0,gpc1,gpt0", n: 1, status: 200,
          expect: &[("be", Some("key=127.0.0.1 gpt0=0 gpc0=1 gpc1=0"))] },
    // Row 17: bare `track-sc`, no digits, is counter 0 (`cfg_parse_track_sc_num`).
    Row { id: 17, rules: "http-response track-sc src table b\nhttp-response sc-inc-gpc0(0)", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=1 gpc1=0")), ("b2", None), ("b3", None)] },
    // Row 18: `track-sc` with an `unless` condition, from the response.
    Row { id: 18, rules: "http-request track-sc0 src table b\nhttp-response track-sc1 src table b2 unless { status 500 }", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=0 gpc1=0")),
                    ("b2", Some("key=127.0.0.1 gpc0=0 http_req_cnt=1 http_err_cnt=0 gpc1=0 http_fail_cnt=0")), ("b3", None)] },
    // Row 19: the `if` spelling.
    Row { id: 19, rules: "http-response track-sc1 src table b2 if { status 200 }", be_rules: "", be_extra: "", n: 2, status: 200,
          expect: &[("b", None), ("b2", Some("key=127.0.0.1 gpc0=0 http_req_cnt=2 http_err_cnt=0 gpc1=0 http_fail_cnt=0")), ("b3", None)] },
    // Row 20: the rate counters of the table move with the actions: `sc-inc-gpc0` bumps
    // `gpc0_rate`, and a response `track-sc` counts the 4xx in `http_err_rate`.
    Row { id: 20, rules: "http-response track-sc0 src table b4\nhttp-response sc-inc-gpc0(0)", be_rules: "", be_extra: "", n: 2, status: 404,
          expect: &[("b4", Some("key=127.0.0.1 gpc0_rate(10000)=2 http_err_cnt=2 http_err_rate(10000)=2"))] },
    // Row 21: a final action earlier in the list (`deny`) ends it: the `track-sc` before
    // it bound the counter, the `sc-inc-gpc0` after it never ran.
    Row { id: 21, rules: "http-response track-sc0 src table b\nhttp-response deny\nhttp-response sc-inc-gpc0(0)", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=0 gpc1=0")), ("b2", None), ("b3", None)] },
    // Row 22: the other final action earlier in the list, `http-response return`, ends
    // it: the `track-sc` before it bound the counter, the `sc-inc-gpc0` after it never
    // ran.
    Row { id: 22, rules: "http-response track-sc0 src table b\nhttp-response return status 404 content-type text/plain string \"no\"\nhttp-response sc-inc-gpc0(0)", be_rules: "", be_extra: "", n: 1, status: 200,
          expect: &[("b", Some("key=127.0.0.1 gpt0=0 gpc0=0 gpc1=0")), ("b2", None), ("b3", None)] },
];

/// The task's load-time rows: the `frontend`'s line, and the message the binary's `-c`
/// error must contain.
const CHECKS: &[(&'static str, &'static str)] = &[
    ("http-response sc-inc-gpc0(3)",
     "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
    ("http-response sc-set-gpt0(9) 1",
     "invalid stick table track ID 'sc-set-gpt0(9)'. The max allowed ID is 2"),
    ("http-response track-sc3 src",
     "3 track-sc number exceeding 2 (tune.stick-counters-1) value"),
    // A `track-sc` without `table <name>` names the rule's own proxy's table, which the
    // frontend has not defined: the load is refused.
    ("http-response track-sc2 src",
     "unable to find table 'f' referenced by track-sc2"),
    // The `track-sc` argument errors (`cfg_parse_track_sc_num` and the rule's tail): the
    // number rejects the whole remainder after the prefix, the missing fetch and the
    // unexpected token are refused.
    ("http-response track-sc0",
     "missing fetch method."),
    ("http-response track-sc2x src",
     "Wrong track-sc number '2x'."),
    ("http-response track-sc0 src bogus",
     "expects either 'if' or 'unless' followed by a condition but found 'bogus'."),
    // The tail of a rule in the `http-response` list must say `http-response`, like the
    // oracle does, not `http-request`: the message carries the rule list's name.
    ("http-response sc-inc-gpc0(0) x",
     "'http-response sc-inc-gpc0(0)' expects either 'if' or 'unless' followed by a condition but found 'x'."),
    ("http-response sc-inc-gpc1 x",
     "'http-response sc-inc-gpc1' expects either 'if' or 'unless' followed by a condition but found 'x'."),
    ("http-response sc-inc-gpc(0,0) x",
     "'http-response sc-inc-gpc(0,0)' expects either 'if' or 'unless' followed by a condition but found 'x'."),
];

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The backend: answers every request with `status`, `content-length: 2` and `ok`.
fn backend(status: u16) -> u16 {
    let port = common::reserve_port();
    thread::spawn(move || {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind the backend");
        for mut c in listener.incoming().flatten() {
            c.set_read_timeout(Some(Duration::from_millis(500))).ok();
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    port
}

fn config(rules: &str, be_rules: &str, be_extra: &str, fe: u16, srv: u16, sock: &Path) -> String {
    let indented = |lines: &str| lines.lines().map(|l| format!("  {l}\n")).collect::<String>();
    format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 3s\n  timeout server 3s\n\
         frontend f\n  bind 127.0.0.1:{fe}\n{rules}  default_backend be\n\
         backend be\n{extra}{be}  server s1 127.0.0.1:{srv}\n\
         backend b\n  stick-table type ip size 1k store gpc0,gpc1,gpt0\n\
         backend b2\n  stick-table type ip size 1k store gpc0,gpc1,http_req_cnt,http_err_cnt,http_fail_cnt\n\
         backend b3\n  stick-table type ip size 1k store gpc(2),gpt(2)\n\
         backend b4\n  stick-table type ip size 1k store gpc0_rate(10s),http_err_cnt,http_err_rate(10s)\n",
        sock = sock.display(),
        rules = indented(rules),
        extra = indented(be_extra),
        be = indented(be_rules)
    )
}

/// `show table <t>` on the stats socket.
fn show_table(sock: &Path, table: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(format!("show table {table}\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The entry lines without the address, `use`, `exp` and `shard` fields.
fn entries(out: &str) -> Vec<String> {
    out.lines()
        .filter(|l| l.starts_with("0x"))
        .map(|l| {
            l.split_whitespace()
                .skip(1)
                .filter(|f| !f.starts_with("use=") && !f.starts_with("exp=") && !f.starts_with("shard="))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// One data row: start the proxy, send the requests, and compare the tables.
fn run_row(row: &Row) -> Vec<String> {
    let fe = common::reserve_addr();
    let srv = backend(row.status);
    let sock = std::env::temp_dir().join(format!("alcyon_hres_sc_{}_{}.sock", std::process::id(), row.id));
    let _ = std::fs::remove_file(&sock);
    let cfg = config(row.rules, row.be_rules, row.be_extra, fe.port(), srv, &sock);
    let mut f = NamedTempFile::new().expect("a temporary config");
    f.write_all(cfg.as_bytes()).expect("write the config");
    let mut child = common::alcyon_command(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn the proxy");
    let mut wrong = Vec::new();
    if !common::wait_listening(fe) {
        common::stop(&mut child);
        return vec![format!("row {}: never listened; the configuration is refused:\n{cfg}", row.id)];
    }
    for _ in 0..row.n {
        let mut c = TcpStream::connect(("127.0.0.1", fe.port())).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
        let mut buf = [0u8; 4096];
        while c.read(&mut buf).expect("read") > 0 {}
    }
    thread::sleep(Duration::from_millis(100));
    for (table, want) in row.expect {
        let have = entries(&show_table(&sock, table));
        match want {
            None => {
                if !have.is_empty() {
                    wrong.push(format!("row {}: table {table} is {:?}, {} gives nothing", row.id, have.join(" / "), bin()));
                }
            }
            Some(want) => {
                if have != [want.to_string()] {
                    wrong.push(format!("row {}: table {table} is {:?}, {} gives {want:?}", row.id, have.join(" / "), bin()));
                }
            }
        }
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    wrong
}

/// One load-time row: the binary refuses the configuration and its error contains the
/// measured message.
fn run_check(i: usize, line: &str, want: &str) -> Vec<String> {
    let fe = common::reserve_addr();
    let srv = backend(200);
    let sock = PathBuf::from("/nonexistent-never-used");
    let cfg = config(line, "", "", fe.port(), srv, &sock);
    let mut f = NamedTempFile::new().expect("a temporary config");
    f.write_all(cfg.as_bytes()).expect("write the config");
    let r = common::alcyon_command(bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("run the proxy in check mode");
    if r.status.success() || !String::from_utf8_lossy(&r.stderr).contains(want) {
        return vec![format!(
            "check {}: {line:?} : the error is {:?}, it must contain {want:?}",
            i + 1,
            String::from_utf8_lossy(&r.stderr)
        )];
    }
    Vec::new()
}

#[test]
fn http_response_sc_actions_match_haproxy() {
    let wrong = std::sync::Mutex::new(Vec::new());
    let shared = &wrong;
    std::thread::scope(|s| {
        for row in ROWS.iter().copied() {
            s.spawn(move || shared.lock().unwrap().extend(run_row(&row)));
        }
        for (i, (line, want)) in CHECKS.iter().copied().enumerate() {
            s.spawn(move || shared.lock().unwrap().extend(run_check(i, line, want)));
        }
    });
    let wrong = wrong.into_inner().expect("not poisoned");
    assert!(wrong.is_empty(), "rows that differ from the oracle's:\n{}", wrong.join("\n\n"));
}
