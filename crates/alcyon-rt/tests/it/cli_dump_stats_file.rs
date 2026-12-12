// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! T281: the `dump stats-file` CLI command.
//!
//! `dump stats-file` emits the `#fe`/`#be` sections (with `#li`/`#sv` when listeners/servers
//! carry GUIDs), one row per object that carries a `guid`, so that saving the output and
//! loading it via `global stats-file <path>` restores the counters across restarts.
//!
//! Run against the oracle with `T281_ORACLE=/path/to/haproxy` so the same test runs on both.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::common;

fn binary() -> String {
    std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The backend: HTTP/1.1, one request per connection, closes after each response.
fn backend(port: u16) -> std::thread::JoinHandle<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).expect("bind backend");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(mut stream) = stream {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
                let _ = stream.flush();
            }
        }
    })
}

fn config(sock: &Path, fe_port: u16, be_port: u16, guids: bool, level: &str, stats_file: Option<&Path>) -> String {
    config_with(sock, fe_port, be_port, guids, level, stats_file, false)
}

fn config_with(sock: &Path, fe_port: u16, be_port: u16, guids: bool, level: &str, stats_file: Option<&Path>, proxy_to_backend: bool) -> String {
    let guid_fe = if guids { "    guid fe-1\n" } else { "" };
    let guid_be = if guids { "    guid be-1\n" } else { "" };
    let guid_sv = if guids { " guid s1-1" } else { "" };
    let stats_file_line = match stats_file {
        Some(p) => format!("    stats-file {}\n", p.display()),
        None => String::new(),
    };
    let fe_action = if proxy_to_backend {
        "    default_backend be\n"
    } else {
        "    http-request return status 200\n"
    };
    format!(
        "global\n\
         {stats_file_line}\
         stats socket {} level {}\n\
         defaults\n\
         mode http\n\
         timeout connect 1s\n\
         timeout client  1s\n\
         timeout server  1s\n\
         frontend fe\n\
         {guid_fe}\
         bind 127.0.0.1:{fe_port}\n\
         {fe_action}\
         backend be\n\
         {guid_be}\
         server s1 127.0.0.1:{be_port}{guid_sv}\n",
        sock.display(),
        level,
    )
}

fn wait_for_sock(sock: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if !sock.exists() {
        return false;
    }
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

fn cmd(sock: &Path, command: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats socket");
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.write_all(command.as_bytes());
    let _ = s.write_all(b"\n");
    let mut buf = Vec::new();
    loop {
        let mut tmp = [0u8; 65536];
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

struct Spawned {
    dir: tempfile::TempDir,
    child: std::process::Child,
    sock: std::path::PathBuf,
    fe_port: u16,
    stderr_handle: std::thread::JoinHandle<String>,
}

fn spawn(binary: &str, guids: bool, level: &str, stats_file: Option<&Path>, do_request: bool) -> (Spawned, String) {
    spawn_with(binary, guids, level, stats_file, do_request, false)
}

fn spawn_with(binary: &str, guids: bool, level: &str, stats_file: Option<&Path>, do_request: bool, proxy_to_backend: bool) -> (Spawned, String) {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let fe = common::reserve_addr();
    let fe_port = fe.port();
    let be_port = common::reserve_port();
    let sock = dir.path().join("s.sock");
    let _be = backend(be_port);
    let cfg = config_with(&sock, fe_port, be_port, guids, level, stats_file, proxy_to_backend);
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
        for _ in 0..2 {
            if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", fe_port)) {
                let _ = c.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n");
                let mut resp = Vec::new();
                let _ = c.read_to_end(&mut resp);
            }
        }
        // wait for the requests to be counted
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let out = cmd(&sock, "show stat");
            if let Some(n) = fe_stot(&out) {
                if n >= 2 { break; }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    (Spawned { dir, child, sock, fe_port, stderr_handle }, String::new())
}

/// The frontend's `stot` from a `show stat` dump, if any.
fn fe_stot(show_stat: &str) -> Option<u64> {
    let lines: Vec<&str> = show_stat.lines().collect();
    let header = lines.iter().find(|l| l.starts_with("# pxname,"))?;
    let cols: Vec<&str> = header.trim_start_matches('#').split(',').collect();
    let i_stot = cols.iter().position(|c| *c == "stot")?;
    for line in &lines {
        if line.is_empty() || line.starts_with('#') { continue; }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() <= i_stot { continue; }
        if parts.get(1) == Some(&"FRONTEND") {
            return parts[i_stot].parse::<u64>().ok();
        }
    }
    None
}

fn stop(s: &mut Spawned) -> String {
    common::stop(&mut s.child);
    // Take the handle so `join` can move it out of the struct.
    let h = std::mem::replace(&mut s.stderr_handle, std::thread::spawn(|| String::new()));
    h.join().unwrap_or_default()
}

/// The `#fe`/`#be` sections of a `dump stats-file` output: (header line, data lines).
fn sections(out: &str) -> Vec<(String, Vec<String>)> {
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    for line in out.lines() {
        if line.starts_with("#") {
            sections.push((line.to_string(), Vec::new()));
        } else if !line.trim().is_empty() {
            if let Some((_, rows)) = sections.last_mut() {
                rows.push(line.to_string());
            }
        }
    }
    sections
}

fn row_value<'a>(row: &'a str, header: &str, col: &str) -> Option<&'a str> {
    let cols: Vec<&str> = header.trim_start_matches('#').split(',').collect();
    let i = cols.iter().position(|c| *c == col)?;
    let parts: Vec<&str> = row.split(',').collect();
    parts.get(i).copied()
}

#[test]
fn v1_dump_stats_file_emits_guid_rows() {
    let (mut s, _) = spawn(&binary(), true, "admin", None, true);
    let stderr = {
        let out = cmd(&s.sock, "dump stats-file");
        let sections = sections(&out);
        let fe = sections.iter().find(|(h, _)| h.starts_with("#fe guid,")).expect("#fe header missing");
        assert!(fe.1.iter().any(|r| r.starts_with("fe-1,")), "no fe-1 row: {out:?}");
        let fe_row = fe.1.iter().find(|r| r.starts_with("fe-1,")).unwrap();
        let stot: u64 = row_value(fe_row, &fe.0, "stot").unwrap().parse().unwrap();
        let hrsp_2xx: u64 = row_value(fe_row, &fe.0, "hrsp_2xx").unwrap().parse().unwrap();
        assert!(stot >= 2, "stot {stot} < 2: {out:?}");
        assert!(hrsp_2xx >= 2, "hrsp_2xx {hrsp_2xx} < 2: {out:?}");
        let be = sections.iter().find(|(h, _)| h.starts_with("#be guid,")).expect("#be header missing");
        assert!(be.1.iter().any(|r| r.starts_with("be-1,")), "no be-1 row: {out:?}");
        stop(&mut s)
    };
    let _ = stderr;
}

#[test]
fn v2_dump_stats_file_omits_guidless_proxies() {
    let (mut s, _) = spawn(&binary(), false, "admin", None, false);
    let out = cmd(&s.sock, "dump stats-file");
    let sections = sections(&out);
    let fe = sections.iter().find(|(h, _)| h.starts_with("#fe guid,")).expect("#fe header missing");
    assert!(fe.1.is_empty(), "expected no fe rows: {out:?}");
    let be = sections.iter().find(|(h, _)| h.starts_with("#be guid,")).expect("#be header missing");
    assert!(be.1.is_empty(), "expected no be rows: {out:?}");
    let _ = stop(&mut s);
}

#[test]
fn v3_dump_stats_file_round_trip() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let dump_path = dir.path().join("dump.txt");
    let (mut s, _) = spawn(&binary(), true, "admin", None, true);
    let out = cmd(&s.sock, "dump stats-file");
    std::fs::write(&dump_path, &out).expect("write dump");
    let _ = stop(&mut s);

    let (mut s2, _) = spawn(&binary(), true, "admin", Some(&dump_path), false);
    let show = cmd(&s2.sock, "show stat");
    let stot = fe_stot(&show).expect("no FRONTEND row in show stat");
    assert!(stot >= 2, "stot {stot} < 2: {show:?}");
    let hrsp_2xx = {
        let lines: Vec<&str> = show.lines().collect();
        let header = lines.iter().find(|l| l.starts_with("# pxname,")).unwrap();
        let cols: Vec<&str> = header.trim_start_matches('#').split(',').collect();
        let i = cols.iter().position(|c| *c == "hrsp_2xx").unwrap();
        let line = lines.iter().find(|l| !l.is_empty() && !l.starts_with('#') && l.split(',').nth(1) == Some("FRONTEND")).unwrap();
        line.split(',').nth(i).unwrap().parse::<u64>().unwrap()
    };
    assert!(hrsp_2xx >= 2, "hrsp_2xx {hrsp_2xx} < 2: {show:?}");
    let _ = stop(&mut s2);
}

#[test]
fn v4_dump_stats_file_at_level_user() {
    let (mut s, _) = spawn(&binary(), true, "user", None, false);
    let out = cmd(&s.sock, "dump stats-file");
    assert!(out.contains("#fe guid,"), "expected #fe header, got: {out:?}");
    assert!(!out.contains("Permission denied"), "expected success, got: {out:?}");
    let _ = stop(&mut s);
}

#[test]
fn v5_server_guid_row_in_be_section() {
    let (mut s, _) = spawn_with(&binary(), true, "admin", None, true, true);
    let out = cmd(&s.sock, "dump stats-file");
    let sections = sections(&out);
    let be = sections.iter().find(|(h, _)| h.starts_with("#be guid,")).expect("#be header missing");
    let srv_row = be.1.iter().find(|r| r.starts_with("s1-1,")).expect("no s1-1 row: {out:?}");
    let stot: u64 = row_value(srv_row, &be.0, "stot").unwrap().parse().unwrap();
    assert!(stot >= 2, "server stot {stot} < 2: {out:?}");
    let _ = stop(&mut s);
}
