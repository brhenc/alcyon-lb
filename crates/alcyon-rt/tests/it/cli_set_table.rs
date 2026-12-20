// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `set table <table> key <key> [data.<type> <value>]*` on the stats socket.
//!
//! Measured on `HAProxy` 3.5-dev11, the no-key rows on 3.6-dev1 (with `T281_ORACLE=<haproxy>` this file runs against it). The
//! command creates the entry for `<key>` when it does not exist, stores each `data.<type> <value>`
//! pair in order (stopping at the first error), and refreshes the entry's expiration. The `ptr`
//! form is out of scope: it answers the same text `clear table` gives for `ptr`. One test per row,
//! each on a fresh process (so the `used:` count and the entry addresses are deterministic).

use crate::common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, std::path::PathBuf);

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
  stats socket {sock} mode 600 level admin
defaults
  mode http
  timeout client 10s
  timeout server 5s
  timeout connect 5s
frontend fe
  bind {fe}
  http-request track-sc0 src table b
  http-request return status 200 content-type text/plain lf-string "gpc0=%[sc_get_gpc0(0)]"
backend b
  stick-table type ip size 10 expire 30s store gpc0,http_req_cnt,http_req_rate(10s),gpt(2),server_id
backend bs
  stick-table type string len 8 size 10 store gpc0
# Every store data type, so a single `set table` can exercise each of them.
backend all
  stick-table type ip size 100 expire 30s store server_id,gpc0,gpc1,gpt0,conn_cnt,conn_cur,sess_cnt,http_req_cnt,http_err_cnt,bytes_in_cnt,bytes_out_cnt,http_fail_cnt,glitch_cnt,conn_rate(10s),sess_rate(10s),http_req_rate(10s),http_err_rate(10s),bytes_in_rate(10s),bytes_out_rate(10s),http_fail_rate(10s),glitch_rate(10s),gpc0_rate(10s),gpc1_rate(10s)
backend arr
  stick-table type ip size 100 expire 30s store gpc(2),gpt(2),gpc_rate(2,10s)
backend t6
  stick-table type ipv6 size 10 store gpc0
backend ti
  stick-table type integer size 10 store gpc0
backend tb
  stick-table type binary len 8 size 10 store gpc0
"####;

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn get(fe: SocketAddr) -> String {
    let mut s = std::net::TcpStream::connect_timeout(&fe, Duration::from_secs(3)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn start(tag: &str) -> (Proc, String, SocketAddr) {
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("settable-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let cfg = CFG.replace("{sock}", &sock).replace("{fe}", &fe.to_string());
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(dir.join("proxy.err")).unwrap()))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket at {sock}");
        std::thread::sleep(Duration::from_millis(20));
    }
    (Proc(child, dir), sock, fe)
}

/// The `key=`/`field=value` tokens of a single `show table` entry line, as a map.
fn fields(line: &str) -> HashMap<String, String> {
    line.split_whitespace()
        .filter_map(|t| {
            let Some(eq) = t.find('=') else { return None };
            Some((t[..eq].to_string(), t[eq + 1..].to_string()))
        })
        .collect()
}

/// The entry line of `table` whose key is `key`, or None.
fn entry_line(sock: &str, table: &str, key: &str) -> Option<String> {
    cli(sock, &format!("show table {table}"))
        .lines()
        .find(|l| l.contains(&format!("key={key}")))
        .map(|l| l.to_string())
}

const REQ: &str = "Required arguments: <table> key <key> [data.<store_data_type> <value>]* or <table> ptr <ptr> [data.<store_data_type> <value>]*";

#[test]
fn s1_set_creates_entry_with_data() {
    let (_p, sock, _fe) = start("s1");
    assert_eq!(
        cli(&sock, "set table b key 1.2.3.4 data.gpc0 5 data.http_req_cnt 7"),
        "\n"
    );
}

#[test]
fn s2_show_after_set() {
    let (_p, sock, _fe) = start("s2");
    cli(&sock, "set table b key 1.2.3.4 data.gpc0 5 data.http_req_cnt 7");
    let out = cli(&sock, "show table b");
    assert!(out.contains("# table: b, type: ip, size:10, used:1"), "header: {out}");
    let line = entry_line(&sock, "b", "1.2.3.4").expect("entry 1.2.3.4");
    let f = fields(&line);
    assert_eq!(f.get("gpc0").map(String::as_str), Some("5"), "line: {line}");
    assert_eq!(f.get("http_req_cnt").map(String::as_str), Some("7"), "line: {line}");
    let exp: u64 = f.get("exp").and_then(|v| v.parse().ok()).expect("exp");
    assert!(exp > 28000, "exp should be near 30000, got {exp}: {line}");
}

#[test]
fn s3_set_updates_existing_entry() {
    let (_p, sock, _fe) = start("s3");
    cli(&sock, "set table b key 1.2.3.4 data.gpc0 5 data.http_req_cnt 7");
    cli(&sock, "set table b key 1.2.3.4 data.gpc0 9");
    let out = cli(&sock, "show table b");
    assert!(out.contains("# table: b, type: ip, size:10, used:1"), "header: {out}");
    let line = entry_line(&sock, "b", "1.2.3.4").expect("entry 1.2.3.4");
    let f = fields(&line);
    assert_eq!(f.get("gpc0").map(String::as_str), Some("9"), "line: {line}");
    assert_eq!(f.get("http_req_cnt").map(String::as_str), Some("7"), "line: {line}");
    let exp: u64 = f.get("exp").and_then(|v| v.parse().ok()).expect("exp");
    assert!(exp > 28000, "exp refreshed near 30000, got {exp}: {line}");
}

#[test]
fn s4_set_array_rate_server_id_and_truncation() {
    let (_p, sock, _fe) = start("s4");
    assert_eq!(
        cli(&sock, "set table b key 1.2.3.4 data.gpt[1] 3 data.http_req_rate 4 data.server_id 2 data.gpc0 -3"),
        "\n"
    );
    let out = cli(&sock, "show table b");
    assert!(out.contains("# table: b, type: ip, size:10, used:1"), "header: {out}");
    let line = entry_line(&sock, "b", "1.2.3.4").expect("entry 1.2.3.4");
    let f = fields(&line);
    assert_eq!(f.get("server_id").map(String::as_str), Some("2"), "line: {line}");
    assert_eq!(f.get("gpc0").map(String::as_str), Some("4294967293"), "line: {line}");
    assert_eq!(f.get("http_req_cnt").map(String::as_str), Some("0"), "line: {line}");
    assert_eq!(f.get("http_req_rate(10000)").map(String::as_str), Some("4"), "line: {line}");
    assert_eq!(f.get("gpt0").map(String::as_str), Some("0"), "line: {line}");
    assert_eq!(f.get("gpt1").map(String::as_str), Some("3"), "line: {line}");
}

#[test]
fn s5_set_no_data() {
    let (_p, sock, _fe) = start("s5");
    assert_eq!(cli(&sock, "set table b key 1.2.3.5"), "\n");
    let out = cli(&sock, "show table b");
    assert!(out.contains("# table: b, type: ip, size:10, used:1"), "header: {out}");
    let line = entry_line(&sock, "b", "1.2.3.5").expect("entry 1.2.3.5");
    let f = fields(&line);
    assert_eq!(f.get("gpc0").map(String::as_str), Some("0"), "line: {line}");
    assert_eq!(f.get("http_req_cnt").map(String::as_str), Some("0"), "line: {line}");
    assert_eq!(f.get("gpt0").map(String::as_str), Some("0"), "line: {line}");
    assert_eq!(f.get("gpt1").map(String::as_str), Some("0"), "line: {line}");
    assert_eq!(f.get("server_id").map(String::as_str), Some("0"), "line: {line}");
}

#[test]
fn s6_set_string_table_truncated_key_no_expire() {
    let (_p, sock, _fe) = start("s6");
    assert_eq!(cli(&sock, "set table bs key abcdefghijk data.gpc0 2"), "\n");
    let out = cli(&sock, "show table bs");
    assert!(out.contains("# table: bs, type: string, size:10, used:1"), "header: {out}");
    let line = entry_line(&sock, "bs", "abcdefgh").expect("entry abcdefgh");
    let f = fields(&line);
    assert_eq!(f.get("gpc0").map(String::as_str), Some("2"), "line: {line}");
    assert_eq!(f.get("exp").map(String::as_str), Some("0"), "line: {line}");
}

#[test]
fn e1_unknown_data_type() {
    let (_p, sock, _fe) = start("e1");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 data.nosuch 1"), "Unknown data type\n\n");
}

#[test]
fn e2_unknown_data_type_bad_array_index() {
    let (_p, sock, _fe) = start("e2");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 data.gpt[x] 3"), "Unknown data type\n\n");
}

#[test]
fn e3_array_index_out_of_range() {
    let (_p, sock, _fe) = start("e3");
    assert_eq!(
        cli(&sock, "set table b key 1.2.3.4 data.gpt[5] 3"),
        "index out of range in this data array\n\n"
    );
}

#[test]
fn e4_type_not_stored() {
    let (_p, sock, _fe) = start("e4");
    assert_eq!(
        cli(&sock, "set table bs key k data.http_req_cnt 1"),
        "Data type not stored in this table\n\n"
    );
}

#[test]
fn e5_invalid_value() {
    let (_p, sock, _fe) = start("e5");
    assert_eq!(
        cli(&sock, "set table b key 1.2.3.4 data.gpc0 abc"),
        "Require a valid integer value to store\n\n"
    );
}

#[test]
fn e6_missing_value() {
    let (_p, sock, _fe) = start("e6");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 data.gpc0"), "Require a valid integer value to store\n\n");
}

#[test]
fn e7_missing_data_prefix() {
    let (_p, sock, _fe) = start("e7");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 gpc0 3"), "\"data.<type>\" followed by a value expected\n\n");
}

#[test]
fn e8_invalid_key() {
    let (_p, sock, _fe) = start("e8");
    assert_eq!(cli(&sock, "set table b key 300.1.1.1 data.gpc0 1"), "Invalid key\n\n");
}

#[test]
fn e9_key_value_expected() {
    let (_p, sock, _fe) = start("e9");
    assert_eq!(cli(&sock, "set table b key"), "Key value expected\n\n");
}

#[test]
fn e10_required_arguments() {
    let (_p, sock, _fe) = start("e10");
    assert_eq!(cli(&sock, "set table b 1.2.3.4"), format!("{REQ}\n\n"));
}

#[test]
fn e11_required_arguments_bare() {
    let (_p, sock, _fe) = start("e11");
    assert_eq!(cli(&sock, "set table"), format!("{REQ}\n\n"));
}

#[test]
fn e12_no_such_table() {
    let (_p, sock, _fe) = start("e12");
    assert_eq!(cli(&sock, "set table nosuch key 1.2.3.4 data.gpc0 1"), "No such table\n\n");
}

#[test]
fn set_then_traffic_reads_value() {
    // A value set through the CLI is what traffic then reads (Rule 5).
    let (_p, sock, fe) = start("r5");
    assert_eq!(cli(&sock, "set table b key 127.0.0.1 data.gpc0 5"), "\n");
    let resp = get(fe);
    assert!(resp.contains("gpc0=5"), "response: {resp}");
}

// The remaining data types, the `ptr` form, the no-key form, and the other key types. These
// cover the parts of `set table` that the rows above do not touch; each is measured on the
// oracle (with `T281_ORACLE`), so the same assertions hold on both.

#[test]
fn all_scalar_rate_types() {
    let (_p, sock, _fe) = start("all");
    let cmd = concat!(
        "set table all key 1.2.3.4 ",
        "data.server_id 1 data.gpc0 2 data.gpc1 3 data.gpt0 4 ",
        "data.conn_cnt 5 data.conn_cur 6 data.sess_cnt 7 data.http_req_cnt 8 ",
        "data.http_err_cnt 9 data.bytes_in_cnt 10 data.bytes_out_cnt 11 ",
        "data.http_fail_cnt 12 data.glitch_cnt 13 data.conn_rate 14 data.sess_rate 15 ",
        "data.http_req_rate 16 data.http_err_rate 17 data.bytes_in_rate 18 ",
        "data.bytes_out_rate 19 data.http_fail_rate 20 data.glitch_rate 21 ",
        "data.gpc0_rate 22 data.gpc1_rate 23",
    );
    assert_eq!(cli(&sock, cmd), "\n");
    let line = entry_line(&sock, "all", "1.2.3.4").expect("entry");
    let f = fields(&line);
    assert_eq!(f.get("server_id").map(String::as_str), Some("1"), "line: {line}");
    assert_eq!(f.get("gpc0").map(String::as_str), Some("2"), "line: {line}");
    assert_eq!(f.get("gpc1").map(String::as_str), Some("3"), "line: {line}");
    assert_eq!(f.get("gpt0").map(String::as_str), Some("4"), "line: {line}");
    assert_eq!(f.get("conn_cnt").map(String::as_str), Some("5"), "line: {line}");
    assert_eq!(f.get("conn_cur").map(String::as_str), Some("6"), "line: {line}");
    assert_eq!(f.get("sess_cnt").map(String::as_str), Some("7"), "line: {line}");
    assert_eq!(f.get("http_req_cnt").map(String::as_str), Some("8"), "line: {line}");
    assert_eq!(f.get("http_err_cnt").map(String::as_str), Some("9"), "line: {line}");
    assert_eq!(f.get("bytes_in_cnt").map(String::as_str), Some("10"), "line: {line}");
    assert_eq!(f.get("bytes_out_cnt").map(String::as_str), Some("11"), "line: {line}");
    assert_eq!(f.get("http_fail_cnt").map(String::as_str), Some("12"), "line: {line}");
    assert_eq!(f.get("glitch_cnt").map(String::as_str), Some("13"), "line: {line}");
    assert_eq!(f.get("conn_rate(10000)").map(String::as_str), Some("14"), "line: {line}");
    assert_eq!(f.get("sess_rate(10000)").map(String::as_str), Some("15"), "line: {line}");
    assert_eq!(f.get("http_req_rate(10000)").map(String::as_str), Some("16"), "line: {line}");
    assert_eq!(f.get("http_err_rate(10000)").map(String::as_str), Some("17"), "line: {line}");
    assert_eq!(f.get("bytes_in_rate(10000)").map(String::as_str), Some("18"), "line: {line}");
    assert_eq!(f.get("bytes_out_rate(10000)").map(String::as_str), Some("19"), "line: {line}");
    assert_eq!(f.get("http_fail_rate(10000)").map(String::as_str), Some("20"), "line: {line}");
    assert_eq!(f.get("glitch_rate(10000)").map(String::as_str), Some("21"), "line: {line}");
    assert_eq!(f.get("gpc0_rate(10000)").map(String::as_str), Some("22"), "line: {line}");
    assert_eq!(f.get("gpc1_rate(10000)").map(String::as_str), Some("23"), "line: {line}");
}

#[test]
fn array_types() {
    let (_p, sock, _fe) = start("arr");
    assert_eq!(
        cli(&sock, "set table arr key 1.2.3.4 data.gpc[0] 1 data.gpc[1] 2 data.gpt[0] 3 data.gpt[1] 4 data.gpc_rate[0] 5 data.gpc_rate[1] 6"),
        "\n"
    );
    let line = entry_line(&sock, "arr", "1.2.3.4").expect("entry");
    let f = fields(&line);
    assert_eq!(f.get("gpc0").map(String::as_str), Some("1"), "line: {line}");
    assert_eq!(f.get("gpc1").map(String::as_str), Some("2"), "line: {line}");
    assert_eq!(f.get("gpt0").map(String::as_str), Some("3"), "line: {line}");
    assert_eq!(f.get("gpt1").map(String::as_str), Some("4"), "line: {line}");
    assert_eq!(f.get("gpc0_rate(10000)").map(String::as_str), Some("5"), "line: {line}");
    assert_eq!(f.get("gpc1_rate(10000)").map(String::as_str), Some("6"), "line: {line}");
}

#[test]
fn ptr_form() {
    // The `ptr` form is out of scope: it answers the same text `clear table` gives for `ptr`.
    let (_p, sock, _fe) = start("ptr");
    assert_eq!(cli(&sock, "set table b ptr 0x1"), "No entry can be found matching ptr.\n\n");
    assert_eq!(cli(&sock, "set table b ptr 0x1 data.gpc0 1"), "No entry can be found matching ptr.\n\n");
}

/// `set` needs a key or a ptr (3.5-dev13 "BUG/MEDIUM: stick-tables/cli: "set table" without key
/// must not clear the table"): with neither, the usage text, and the table keeps its entries.
#[test]
fn no_key_after_table() {
    let (_p, sock, _fe) = start("nokey");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 data.gpc0 5"), "\n");
    assert_eq!(
        cli(&sock, "set table b"),
        "Required arguments: <table> key <key> [data.<store_data_type> <value>]* or <table> ptr <ptr> [data.<store_data_type> <value>]*\n\n"
    );
    assert!(entry_line(&sock, "b", "1.2.3.4").is_some(), "the entry was cleared");
}

/// A `data.` filter is the content-based lookup of `show`/`clear` (`table_prepare_data_request`).
#[test]
fn data_filter_after_table() {
    let (_p, sock, _fe) = start("nokeydata");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 data.gpc0 5"), "\n");
    assert_eq!(
        cli(&sock, "set table b data.gpc0 7"),
        "content-based lookup is only supported with the \"show\" and \"clear\" actions\n\n"
    );
    let line = entry_line(&sock, "b", "1.2.3.4").expect("entry");
    assert_eq!(fields(&line).get("gpc0").map(String::as_str), Some("5"), "line: {line}");
}

#[test]
fn ipv6_key() {
    let (_p, sock, _fe) = start("t6");
    assert_eq!(cli(&sock, "set table t6 key ::1 data.gpc0 5"), "\n");
    let line = entry_line(&sock, "t6", "::1").expect("entry");
    let f = fields(&line);
    assert_eq!(f.get("gpc0").map(String::as_str), Some("5"), "line: {line}");
}

#[test]
fn integer_key() {
    let (_p, sock, _fe) = start("ti");
    assert_eq!(cli(&sock, "set table ti key 42 data.gpc0 5"), "\n");
    let line = entry_line(&sock, "ti", "42").expect("entry");
    let f = fields(&line);
    assert_eq!(f.get("gpc0").map(String::as_str), Some("5"), "line: {line}");
}

#[test]
fn binary_key() {
    let (_p, sock, _fe) = start("tb");
    assert_eq!(
        cli(&sock, "set table tb key abc data.gpc0 5"),
        "Inserting keys into tables of type other than ip, ipv6, string and integer is not supported\n\n"
    );
}

#[test]
fn overflow_value() {
    // Out of the `i64` range, in either direction.
    let (_p, sock, _fe) = start("overflow");
    assert_eq!(
        cli(&sock, "set table b key 1.2.3.4 data.gpc0 99999999999999999999999"),
        "Require a valid integer value to store\n\n"
    );
    assert_eq!(
        cli(&sock, "set table b key 1.2.3.4 data.gpc0 -99999999999999999999999"),
        "Require a valid integer value to store\n\n"
    );
}

#[test]
fn dash_only_value() {
    let (_p, sock, _fe) = start("dash");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 data.gpc0 -"), "Require a valid integer value to store\n\n");
}

#[test]
fn unknown_array_prefix() {
    // A bracketed name whose prefix is not a data type (the index is valid, so the `Unknown data
    // type` check is the one that fires, not the missing-index one).
    let (_p, sock, _fe) = start("noprefix");
    assert_eq!(cli(&sock, "set table b key 1.2.3.4 data.nosuch[0] 3"), "Unknown data type\n\n");
}
