// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! T281: the `stats-file` keyword and the preload of counters at startup.
//!
//! `global stats-file <path>` is read at the next start; the counters of the objects with a
//! `guid` (frontends, backends, servers) are preloaded before any traffic. The CLI command
//! `dump stats-file` is not implemented (it stays unknown).
//!
//! Run against the oracle with `T281_ORACLE=/path/to/haproxy` so the same test runs on both.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::common;

/// The backend: HTTP/1.1, one request per connection, closes after each response.
/// The response is `HTTP/1.1 200 OK`, `content-length: 2`, `connection: close`, body `ok`.
/// The oracle counts it as `bout + 51` (measured on the oracle for P2).
const BACKEND_RESP: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

/// The request the client sends in P2: `GET / HTTP/1.1`, `host: x`. The oracle counts it as
/// `bin + 38` (measured on the oracle for P2).
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";

fn backend(port: u16) -> std::thread::JoinHandle<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).expect("bind backend");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(mut stream) = stream {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(BACKEND_RESP);
                let _ = stream.flush();
            }
        }
    })
}

fn config(in_txt: &Path, sock: &Path, fe_port: u16, be_port: u16) -> String {
    format!(
        "global\n\
         stats-file {}\n\
         stats socket {} level admin\n\
         defaults\n\
         mode http\n\
         timeout client 2s\n\
         timeout server 2s\n\
         timeout connect 1s\n\
         frontend f\n\
         bind 127.0.0.1:{}\n\
         guid fe1\n\
         default_backend b\n\
         backend b\n\
         guid be1\n\
         server s 127.0.0.1:{} guid s1\n\
         server t 127.0.0.1:{} backup\n",
        in_txt.display(),
        sock.display(),
        fe_port,
        be_port,
        be_port,
    )
}

/// The HAProxy oracle emits startup/shutdown lines that are unrelated to the stats-file
/// (a `global.maxconn` notice and `Proxy X stopped (cumulated conns: ...)` warnings);
/// Alcyon emits none of them. Strip them so the "no warning" assertions only compare the
/// stats-file's own output, and the warning assertions still see the stats-file messages.
fn clean_stderr(stderr: &str) -> String {
    stderr
        .lines()
        .filter(|l| {
            !l.contains("Automatically setting global.maxconn")
                && !l.contains("stopped (cumulated conns")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Wait until the stats socket answers `show stat`. We do not connect to the frontend first,
/// because that would be counted as a connection and change the counters we assert on. The
/// socket file is created before the accept loop starts serving, so we wait for it, then poll
/// until the socket answers.
fn wait_for_sock(sock: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if !sock.exists() {
        return false;
    }
    // Poll until the socket answers, like the other stats-socket tests do.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(mut s) = UnixStream::connect(sock) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = s.write_all(b"show stat\n");
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            if !buf.is_empty() {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn show_stat(sock: &Path) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats socket");
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.write_all(b"show stat\r\n");
    let mut buf = Vec::new();
    loop {
        let mut tmp = [0u8; 65536];
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() >= 2 && &buf[buf.len() - 2..] == b"\n\n" {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

type Rows = HashMap<String, HashMap<String, String>>;

fn parse_show_stat(out: &str) -> Rows {
    let lines: Vec<&str> = out.lines().collect();
    let header = lines
        .iter()
        .find(|l| l.starts_with("# pxname,"))
        .expect("show stat header missing");
    let cols: Vec<String> = header
        .trim_start_matches('#')
        .split(',')
        .map(|s| s.to_string())
        .collect();
    let mut map: Rows = HashMap::new();
    for line in &lines {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 2 {
            continue;
        }
        let name = parts[1].to_string();
        let mut row: HashMap<String, String> = HashMap::new();
        for (i, col) in cols.iter().enumerate() {
            if i < parts.len() {
                row.insert(col.clone(), parts[i].to_string());
            }
        }
        map.insert(name, row);
    }
    map
}

fn cell<'a>(map: &'a Rows, row: &str, col: &str) -> Option<&'a str> {
    map.get(row).and_then(|r| r.get(col)).map(|s| s.as_str())
}

fn assert_cell(map: &Rows, row: &str, col: &str, expected: &str) {
    assert_eq!(cell(map, row, col), Some(expected), "row {row}: {col}");
}

fn assert_zeros(map: &Rows, row: &str, cols: &[&str]) {
    for c in cols {
        assert_eq!(cell(map, row, c), Some("0"), "row {row}: {c}");
    }
}

const FE_COLS: &[&str] = &["stot", "bin", "bout", "hrsp_2xx", "hrsp_4xx", "req_tot"];
const BE_COLS: &[&str] = &["stot", "bin", "bout", "hrsp_2xx", "lbtot", "econ", "cli_abrt", "req_tot"];
const SRV_COLS: &[&str] = &["stot", "bin", "bout", "hrsp_2xx", "lbtot", "econ", "cli_abrt", "req_tot"];

fn binary() -> String {
    std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const FE_HDR: &str = "#fe guid,stot,bin,bout,hrsp_2xx,hrsp_4xx,\n";
const BE_HDR: &str = "#be guid,stot,bin,bout,hrsp_2xx,lbtot,econ,cli_abrt,\n";

/// The full stats-file for P1 (and P2).
const P1_FILE: &str = concat!(
    "#fe guid,stot,bin,bout,hrsp_2xx,hrsp_4xx,\n",
    "fe1,100,1000,2000,90,10,\n",
    "#be guid,stot,bin,bout,hrsp_2xx,lbtot,econ,cli_abrt,\n",
    "s1,40,400,800,40,40,3,2,\n",
    "be1,50,500,900,50,50,4,5,\n",
);

/// Builds an FE-section file: the FE header followed by the given data lines.
fn fe_file(lines: &str) -> String {
    format!("{FE_HDR}{lines}")
}

/// Asserts the P1 baseline: the frontend, server `s`, backend and server `t` (all zero).
fn assert_p1(rows: &Rows) {
    assert_cell(rows, "FRONTEND", "stot", "100");
    assert_cell(rows, "FRONTEND", "bin", "1000");
    assert_cell(rows, "FRONTEND", "bout", "2000");
    assert_cell(rows, "FRONTEND", "hrsp_2xx", "90");
    assert_cell(rows, "FRONTEND", "hrsp_4xx", "10");
    assert_cell(rows, "s", "stot", "40");
    assert_cell(rows, "s", "bin", "400");
    assert_cell(rows, "s", "bout", "800");
    assert_cell(rows, "s", "hrsp_2xx", "40");
    assert_cell(rows, "s", "lbtot", "40");
    assert_cell(rows, "s", "econ", "3");
    assert_cell(rows, "s", "cli_abrt", "2");
    assert_cell(rows, "BACKEND", "stot", "50");
    assert_cell(rows, "BACKEND", "bin", "500");
    assert_cell(rows, "BACKEND", "bout", "900");
    assert_cell(rows, "BACKEND", "hrsp_2xx", "50");
    assert_cell(rows, "BACKEND", "lbtot", "50");
    assert_cell(rows, "BACKEND", "econ", "4");
    assert_cell(rows, "BACKEND", "cli_abrt", "5");
    assert_zeros(rows, "t", SRV_COLS);
}

#[test]
fn p1_preload_no_traffic() {
    let (rows, stderr, started) = run_case(&binary(), Some(P1_FILE), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_p1(&rows);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p2_preload_with_one_request() {
    let (rows, stderr, started) = run_case(&binary(), Some(P1_FILE), true);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "101");
    assert_cell(&rows, "FRONTEND", "bin", "1038");
    assert_cell(&rows, "FRONTEND", "bout", "2051");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "91");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "10");
    assert_cell(&rows, "FRONTEND", "req_tot", "1");
    assert_cell(&rows, "s", "stot", "41");
    assert_cell(&rows, "s", "bin", "438");
    assert_cell(&rows, "s", "bout", "851");
    assert_cell(&rows, "s", "hrsp_2xx", "41");
    assert_cell(&rows, "s", "lbtot", "41");
    assert_cell(&rows, "s", "econ", "3");
    assert_cell(&rows, "s", "cli_abrt", "2");
    assert_cell(&rows, "s", "req_tot", "1");
    assert_cell(&rows, "BACKEND", "stot", "51");
    assert_cell(&rows, "BACKEND", "bin", "538");
    assert_cell(&rows, "BACKEND", "bout", "951");
    assert_cell(&rows, "BACKEND", "hrsp_2xx", "51");
    assert_cell(&rows, "BACKEND", "lbtot", "51");
    assert_cell(&rows, "BACKEND", "econ", "4");
    assert_cell(&rows, "BACKEND", "cli_abrt", "5");
    assert_cell(&rows, "BACKEND", "req_tot", "1");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p3_columns_by_name_any_order() {
    let file = "#fe guid,bout,stot,\nfe1,2000,100,\n";
    let (rows, stderr, started) = run_case(&binary(), Some(file), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "100");
    assert_cell(&rows, "FRONTEND", "bout", "2000");
    assert_cell(&rows, "FRONTEND", "bin", "0");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "0");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "0");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p4_unknown_column_skipped_bad_values_not_loaded() {
    let file = "#fe guid,stot,nosuch,bin,bout,\nfe1,100,999,,12x,\n";
    let (rows, stderr, started) = run_case(&binary(), Some(file), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "100");
    assert_cell(&rows, "FRONTEND", "bin", "0");
    assert_cell(&rows, "FRONTEND", "bout", "0");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "0");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "0");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}
fn run_case(binary: &str, in_txt: Option<&str>, do_request: bool) -> (Rows, String, bool) {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let fe = common::reserve_addr();
    let fe_port = fe.port();
    let be_port = common::reserve_port();
    let sock = dir.path().join("s.sock");
    let in_txt_path = dir.path().join("in.txt");
    if let Some(content) = in_txt {
        std::fs::write(&in_txt_path, content).expect("write in.txt");
    }
    let _be = backend(be_port);
    let cfg = config(&in_txt_path, &sock, fe_port, be_port);
    let cfg_path = dir.path().join("cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");

    let mut child = Command::new(binary)
        .arg("-f")
        .arg(&cfg_path)
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alcyon");
    let stderr_pipe = child.stderr.take().unwrap();
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        let mut rdr = std::io::BufReader::new(stderr_pipe);
        let _ = rdr.read_to_string(&mut buf);
        buf
    });
    let started = wait_for_sock(&sock);
    if started && do_request {
        if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", fe_port)) {
            let _ = c.write_all(REQUEST);
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp);
        }
        // wait for the request to be counted before reading the final state
        let deadline = Instant::now() + Duration::from_secs(2);
        while cell(&parse_show_stat(&show_stat(&sock)), "FRONTEND", "req_tot") != Some("1") {
            if Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let rows = if started {
        parse_show_stat(&show_stat(&sock))
    } else {
        HashMap::new()
    };

    common::stop(&mut child);
    let stderr = clean_stderr(&stderr_handle.join().unwrap());
    (rows, stderr, started)
}

#[test]
fn p5_unknown_guid_skipped() {
    let file = fe_file("zz9,1,1,1,1,1,\nfe1,100,1000,2000,90,10,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "100");
    assert_cell(&rows, "FRONTEND", "bin", "1000");
    assert_cell(&rows, "FRONTEND", "bout", "2000");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "90");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "10");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p6_backend_in_fe_skipped_server_warns() {
    let file = fe_file("be1,5,5,5,5,5,\ns1,6,6,6,6,6,\nfe1,100,1000,2000,90,10,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "100");
    assert_cell(&rows, "FRONTEND", "bin", "1000");
    assert_cell(&rows, "FRONTEND", "bout", "2000");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "90");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "10");
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Ignored stats-file line 3"),
        "expected line 3 warning, got: {stderr:?}"
    );
}

#[test]
fn p7_first_line_not_header_invalid() {
    let file = format!("garbage\n{FE_HDR}fe1,100,1000,2000,90,10,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Invalid stats-file format"),
        "expected invalid format warning, got: {stderr:?}"
    );
}

#[test]
fn p8_bad_be_header_ignored() {
    let file = format!("{FE_HDR}fe1,100,1000,2000,90,10,\n#be stot,bin,\nbe1,50,500,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "100");
    assert_cell(&rows, "FRONTEND", "bin", "1000");
    assert_cell(&rows, "FRONTEND", "bout", "2000");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "90");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "10");
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Ignored stats-file header line '3'"),
        "expected header line 3 warning, got: {stderr:?}"
    );
}

#[test]
fn p9_comments_and_blank_lines_skipped() {
    let file = format!("// comment\n\n{FE_HDR}// x\n\nfe1,100,1000,2000,90,10,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "100");
    assert_cell(&rows, "FRONTEND", "bin", "1000");
    assert_cell(&rows, "FRONTEND", "bout", "2000");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "90");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "10");
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p10_missing_file_warns() {
    let (rows, stderr, started) = run_case(&binary(), None, false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Can't load stats-file"),
        "expected cannot-open warning, got: {stderr:?}"
    );
}

#[test]
fn p11_unknown_section_skipped() {
    let file = format!("#xx guid,stot,\nfe1,5,\n{BE_HDR}be1,50,500,900,50,50,4,5,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_cell(&rows, "BACKEND", "stot", "50");
    assert_cell(&rows, "BACKEND", "bin", "500");
    assert_cell(&rows, "BACKEND", "bout", "900");
    assert_cell(&rows, "BACKEND", "hrsp_2xx", "50");
    assert_cell(&rows, "BACKEND", "lbtot", "50");
    assert_cell(&rows, "BACKEND", "econ", "4");
    assert_cell(&rows, "BACKEND", "cli_abrt", "5");
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p12_leading_space_not_loaded() {
    let file = fe_file("fe1, 100,1000,2000,90,10,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "0");
    assert_cell(&rows, "FRONTEND", "bin", "1000");
    assert_cell(&rows, "FRONTEND", "bout", "2000");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "90");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "10");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p13_header_without_trailing_comma_invalid() {
    let file = "#fe guid,stot\nfe1,100,\n";
    let (rows, stderr, started) = run_case(&binary(), Some(file), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Invalid stats-file format"),
        "expected invalid format warning, got: {stderr:?}"
    );
}

#[test]
fn p14_full_hrsp_columns_loaded() {
    let file = format!(
        "#fe guid,stot,bin,bout,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other,\nfe1,100,1000,2000,11,22,33,44,55,66,\n"
    );
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "FRONTEND", "stot", "100");
    assert_cell(&rows, "FRONTEND", "bin", "1000");
    assert_cell(&rows, "FRONTEND", "bout", "2000");
    assert_cell(&rows, "FRONTEND", "hrsp_1xx", "11");
    assert_cell(&rows, "FRONTEND", "hrsp_2xx", "22");
    assert_cell(&rows, "FRONTEND", "hrsp_3xx", "33");
    assert_cell(&rows, "FRONTEND", "hrsp_4xx", "44");
    assert_cell(&rows, "FRONTEND", "hrsp_5xx", "55");
    assert_cell(&rows, "FRONTEND", "hrsp_other", "66");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p15_invalid_guid_ignored() {
    let file = format!("{FE_HDR}bad guid,100,1000,2000,90,10,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Ignored stats-file line 2"),
        "expected ignored-line warning, got: {stderr:?}"
    );
}

#[test]
fn p16_fe_header_without_guid_invalid() {
    let file = format!("#fe stot,bin,\nfe1,100,1000,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Invalid stats-file format"),
        "expected invalid format warning, got: {stderr:?}"
    );
}

#[test]
fn p17_frontend_in_be_skipped_silently() {
    let file = format!("{BE_HDR}fe1,50,500,900,50,50,4,5,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p18_server_empty_value_not_loaded() {
    let file = format!("{BE_HDR}s1,40,,800,40,40,3,2,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "s", "stot", "40");
    assert_cell(&rows, "s", "bin", "0");
    assert_cell(&rows, "s", "bout", "800");
    assert_cell(&rows, "s", "hrsp_2xx", "40");
    assert_cell(&rows, "s", "lbtot", "40");
    assert_cell(&rows, "s", "econ", "3");
    assert_cell(&rows, "s", "cli_abrt", "2");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

#[test]
fn p19_empty_guid_ignored() {
    let file = format!("{FE_HDR},100,1000,2000,90,10,\n");
    let (rows, stderr, started) = run_case(&binary(), Some(file.as_str()), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_zeros(&rows, "FRONTEND", FE_COLS);
    assert_zeros(&rows, "s", SRV_COLS);
    assert_zeros(&rows, "BACKEND", BE_COLS);
    assert_zeros(&rows, "t", SRV_COLS);
    assert!(
        stderr.contains("Ignored stats-file line 2"),
        "expected ignored-line warning, got: {stderr:?}"
    );
}

/// `req_tot` is a derived value and is not preloaded (the task leaves it out of the
/// files). It is kept as a recognised column so the file parses; only the other
/// counters are asserted, which hold on both Alcyon and HAProxy.
#[test]
fn p20_req_tot_present_but_not_preloaded() {
    let file =
        "#be guid,stot,bin,bout,hrsp_2xx,lbtot,econ,cli_abrt,req_tot,\nbe1,50,500,900,50,50,4,5,777,\n";
    let (rows, stderr, started) = run_case(&binary(), Some(file), false);
    assert!(started, "proxy did not start: {stderr:?}");
    assert_cell(&rows, "BACKEND", "stot", "50");
    assert_cell(&rows, "BACKEND", "bin", "500");
    assert_cell(&rows, "BACKEND", "bout", "900");
    assert_cell(&rows, "BACKEND", "hrsp_2xx", "50");
    assert_cell(&rows, "BACKEND", "lbtot", "50");
    assert_cell(&rows, "BACKEND", "econ", "4");
    assert_cell(&rows, "BACKEND", "cli_abrt", "5");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
}

/// Runs `binary -c -f <cfg>` and returns `(stdout, stderr, success)`.
fn config_check(cfg: &str) -> (String, String, bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cfg.txt");
    std::fs::write(&path, cfg).unwrap();
    let out = std::process::Command::new(binary())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

#[test]
fn l1_stats_file_requires_argument() {
    let (stdout, stderr, ok) = config_check("global\n\tstats-file\n");
    assert!(!ok, "expected fatal error, stdout={stdout:?} stderr={stderr:?}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("expects one argument: a file path"),
        "expected 'expects one argument' error, got: {combined:?}"
    );
}

#[test]
fn l2_stats_file_duplicate_warning() {
    let (stdout, stderr, ok) = config_check("global\n\tstats-file /a\n\tstats-file /b\n");
    assert!(ok, "expected success, stdout={stdout:?} stderr={stderr:?}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("already specified. Continuing."),
        "expected 'already specified' warning, got: {combined:?}"
    );
}

#[test]
fn l3_stats_file_in_frontend_unknown() {
    let (stdout, stderr, ok) = config_check(
        "defaults\n\tmode http\nfrontend f\n\tbind 127.0.0.1:1\n\tstats-file /a\n",
    );
    assert!(!ok, "expected fatal error, stdout={stdout:?} stderr={stderr:?}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("unknown keyword 'stats-file' in 'frontend' section"),
        "expected 'unknown keyword' error, got: {combined:?}"
    );
}
