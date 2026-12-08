// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show stat`: `check_rise`, `check_fall`, `check_health`; `show info`: `FipsMode`.
//!
//! Measured on HAProxy 3.5-dev11 (2026-11-04):
//!
//! ```text
//! row up: check_rise 2, check_fall 3, check_health 4
//! row dn: check_rise 2, check_fall 3, check_health 0
//! row ag (agent-check): check_rise 2, check_fall 3, check_health 4; agent_rise 1, agent_fall 1, agent_health 1
//! row nc (no check) and the BACKEND/FRONTEND rows: all three empty
//! typed: S.2.1.67.check_rise.1:CGSV:u32:2, S.2.1.68.check_fall.1:CGSV:u32:3, S.2.1.69.check_health.1:CGSV:u32:4
//!         (dn is S.2.2.*, ag is S.2.4.*; none for nc)
//! json: "field":{"pos":67,"name":"check_rise"}, tags origin Config, nature Gauge, scope Service
//! show info: last line "FipsMode: 0" after Worker_id
//! show info typed: 84.FipsMode.1:SGPV:u32:0
//! show info json: {"field":{"pos":84,"name":"FipsMode"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":0}}
//! UP->DOWN sequence (rise 2 fall 3): 4 UP -> 3 "UP 2/3" -> 2 "UP 1/3" -> 0 DOWN
//! ```
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn query(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn wait_ready(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if UnixStream::connect(sock).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("stats socket {} never became ready", sock.display());
}

fn wait_until(desc: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for: {desc}");
}

/// A bound listener: the health check's TCP handshake succeeds via the listen backlog.
fn serve(addr: SocketAddr) -> TcpListener {
    TcpListener::bind(addr).expect("bind")
}

/// Split one CSV line into fields, honoring double-quoted fields.
fn csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// `show stat` rows: (svname, {header -> value}).
fn stat_rows(sock: &Path) -> Vec<(String, std::collections::HashMap<String, String>)> {
    let out = query(sock, "show stat");
    let mut lines = out.lines();
    let header: Vec<String> = csv_line(lines.next().expect("header").trim_start_matches("# "));
    let mut rows = Vec::new();
    for line in lines {
        let fields = csv_line(line);
        if fields.len() < 2 {
            continue;
        }
        let px = &fields[0];
        let sv = &fields[1];
        if px != "b" && px != "l" {
            continue;
        }
        let mut map = std::collections::HashMap::new();
        for (i, h) in header.iter().enumerate() {
            if let Some(v) = fields.get(i) {
                map.insert(h.clone(), v.clone());
            }
        }
        rows.push((sv.clone(), map));
    }
    rows
}

fn field<'a>(row: &'a std::collections::HashMap<String, String>, name: &str) -> &'a str {
    row.get(name).map(|s| s.as_str()).unwrap_or("")
}

/// `show stat typed`: value of one (server id, field name), e.g. ("1", "check_rise").
fn typed_value(sock: &Path, id: &str, name: &str) -> Option<String> {
    let out = query(sock, "show stat typed");
    for line in out.lines() {
        let mut parts = line.splitn(4, ':');
        let Some(lhs) = parts.next() else { continue };
        let Some(_nature) = parts.next() else { continue };
        let Some(_ty) = parts.next() else { continue };
        let Some(val) = parts.next() else { continue };
        let segs: Vec<&str> = lhs.split('.').collect();
        // S.2.<id>.<pos>.<name>.<x>
        if segs.len() >= 5 && segs[0] == "S" && segs[1] == "2" && segs[2] == id && segs[4] == name {
            return Some(val.to_string());
        }
    }
    None
}

/// `show stat json` rows: (svname, {field name -> value}).
fn json_rows(sock: &Path) -> Vec<(String, Vec<(String, serde_json::Value)>)> {
    let out = query(sock, "show stat json");
    let data: serde_json::Value = serde_json::from_str(&out).expect("json");
    let mut rows = Vec::new();
    for row in data.as_array().expect("array") {
        let mut svname = None;
        let mut fields = Vec::new();
        for f in row.as_array().expect("row array") {
            let name = f["field"]["name"].as_str().unwrap_or("").to_string();
            if name == "svname" {
                svname = Some(f["value"]["value"].as_str().unwrap_or("").to_string());
            }
            fields.push((name, f["value"]["value"].clone()));
        }
        if let Some(sv) = svname {
            rows.push((sv, fields));
        }
    }
    rows
}

fn json_field<'a>(row: &'a (String, Vec<(String, serde_json::Value)>), name: &str) -> Option<&'a serde_json::Value> {
    row.1.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

struct TestProxy {
    _dir: tempfile::TempDir,
    sock: std::path::PathBuf,
    _proc: Proc,
}

fn spawn(cfg: &str) -> TestProxy {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("stats.sock");
    let cfg_path = dir.path().join("haproxy.cfg");
    let full = cfg.replace("@SOCK@", sock.to_str().unwrap());
    std::fs::write(&cfg_path, &full).expect("write cfg");
    let child = Command::new(bin())
        .args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let proc = Proc(child);
    wait_ready(&sock);
    TestProxy { _dir: dir, sock, _proc: proc }
}

fn spawn_h1_h8() -> TestProxy {
    let up_port = common::reserve_port();
    let dead_port = common::reserve_port();
    let nc_port = common::reserve_port();
    let ag_port = common::reserve_port();
    let ag_dead = common::reserve_port();
    let up = SocketAddr::from(([127, 0, 0, 1], up_port));
    let nc = SocketAddr::from(([127, 0, 0, 1], nc_port));
    let ag = SocketAddr::from(([127, 0, 0, 1], ag_port));
    let _up_listener = serve(up);
    let _nc_listener = serve(nc);
    let _ag_listener = serve(ag);
    let cfg = format!(
        "global\n  stats socket @SOCK@ level admin\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nbackend b\n  server up 127.0.0.1:{up} check inter 200ms rise 2 fall 3\n  server dn 127.0.0.1:{dead} check inter 200ms rise 2 fall 3\n  server nc 127.0.0.1:{nc}\n  server ag 127.0.0.1:{ag} check inter 200ms agent-check agent-port {ag_dead} agent-inter 200ms\nlisten l\n  bind 127.0.0.1:{listen}\n  http-request return status 200\n",
        up = up.port(),
        dead = dead_port,
        nc = nc.port(),
        ag = ag.port(),
        ag_dead = ag_dead,
        listen = common::reserve_port(),
    );
    let proxy = spawn(&cfg);
    wait_until("up UP and dn DOWN", Duration::from_secs(10), || {
        let rows = stat_rows(&proxy.sock);
        let up = rows.iter().find(|(n, _)| n == "up");
        let dn = rows.iter().find(|(n, _)| n == "dn");
        up.is_some_and(|(_, r)| field(r, "status") == "UP")
            && dn.is_some_and(|(_, r)| field(r, "status") == "DOWN")
    });
    // `ag` runs the same regular check as `up`; wait for its counter to reach full health
    // (the oracle shows `check_health` 4 for it) before any row is read. A best-effort wait:
    // on a binary that does not fill check_health (the base) this times out and the row
    // assertions fail for the right reason instead of the wait.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let rows = stat_rows(&proxy.sock);
        if rows.iter().find(|(n, _)| n == "ag").is_some_and(|(_, r)| field(r, "check_health") == "4") {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    proxy
}

#[test]
fn h1_up_row_check_rise_fall_health() {
    let proxy = spawn_h1_h8();
    let rows = stat_rows(&proxy.sock);
    let up = rows.iter().find(|(n, _)| n == "up").expect("up row");
    assert_eq!(field(&up.1, "check_rise"), "2", "check_rise");
    assert_eq!(field(&up.1, "check_fall"), "3", "check_fall");
    assert_eq!(field(&up.1, "check_health"), "4", "check_health");
}

#[test]
fn h2_dn_row_check_rise_fall_health() {
    let proxy = spawn_h1_h8();
    let rows = stat_rows(&proxy.sock);
    let dn = rows.iter().find(|(n, _)| n == "dn").expect("dn row");
    assert_eq!(field(&dn.1, "check_rise"), "2", "check_rise");
    assert_eq!(field(&dn.1, "check_fall"), "3", "check_fall");
    assert_eq!(field(&dn.1, "check_health"), "0", "check_health");
}

#[test]
fn h3_ag_row_check_and_agent_fields() {
    let proxy = spawn_h1_h8();
    let rows = stat_rows(&proxy.sock);
    let ag = rows.iter().find(|(n, _)| n == "ag").expect("ag row");
    assert_eq!(field(&ag.1, "check_rise"), "2", "check_rise");
    assert_eq!(field(&ag.1, "check_fall"), "3", "check_fall");
    assert_eq!(field(&ag.1, "check_health"), "4", "check_health");
    assert_eq!(field(&ag.1, "agent_rise"), "1", "agent_rise");
    assert_eq!(field(&ag.1, "agent_fall"), "1", "agent_fall");
    assert_eq!(field(&ag.1, "agent_health"), "1", "agent_health");
}

#[test]
fn h4_nc_and_backend_frontend_rows_empty() {
    let proxy = spawn_h1_h8();
    let rows = stat_rows(&proxy.sock);
    let nc = rows.iter().find(|(n, _)| n == "nc").expect("nc row");
    assert_eq!(field(&nc.1, "check_rise"), "", "check_rise");
    assert_eq!(field(&nc.1, "check_fall"), "", "check_fall");
    assert_eq!(field(&nc.1, "check_health"), "", "check_health");
    for (sv, map) in rows.iter() {
        if sv != "BACKEND" && sv != "FRONTEND" {
            continue;
        }
        assert_eq!(field(map, "check_rise"), "", "{sv} check_rise");
        assert_eq!(field(map, "check_fall"), "", "{sv} check_fall");
        assert_eq!(field(map, "check_health"), "", "{sv} check_health");
    }
}

#[test]
fn h5_typed_lines() {
    let proxy = spawn_h1_h8();
    assert_eq!(typed_value(&proxy.sock, "1", "check_rise").as_deref(), Some("2"));
    assert_eq!(typed_value(&proxy.sock, "1", "check_fall").as_deref(), Some("3"));
    assert_eq!(typed_value(&proxy.sock, "1", "check_health").as_deref(), Some("4"));
    assert_eq!(typed_value(&proxy.sock, "2", "check_rise").as_deref(), Some("2"));
    assert_eq!(typed_value(&proxy.sock, "2", "check_fall").as_deref(), Some("3"));
    assert_eq!(typed_value(&proxy.sock, "2", "check_health").as_deref(), Some("0"));
    assert_eq!(typed_value(&proxy.sock, "4", "check_rise").as_deref(), Some("2"));
    assert_eq!(typed_value(&proxy.sock, "4", "check_fall").as_deref(), Some("3"));
    assert_eq!(typed_value(&proxy.sock, "4", "check_health").as_deref(), Some("4"));
    assert_eq!(typed_value(&proxy.sock, "3", "check_rise"), None);
    assert_eq!(typed_value(&proxy.sock, "3", "check_fall"), None);
    assert_eq!(typed_value(&proxy.sock, "3", "check_health"), None);
}

#[test]
fn h6_json_fields() {
    let proxy = spawn_h1_h8();
    let rows = json_rows(&proxy.sock);
    let up = rows.iter().find(|(n, _)| n == "up").expect("up row");
    assert_eq!(json_field(up, "check_rise").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(json_field(up, "check_fall").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(json_field(up, "check_health").and_then(|v| v.as_u64()), Some(4));
    let dn = rows.iter().find(|(n, _)| n == "dn").expect("dn row");
    assert_eq!(json_field(dn, "check_rise").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(json_field(dn, "check_fall").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(json_field(dn, "check_health").and_then(|v| v.as_u64()), Some(0));
    let ag = rows.iter().find(|(n, _)| n == "ag").expect("ag row");
    assert_eq!(json_field(ag, "check_rise").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(json_field(ag, "check_fall").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(json_field(ag, "check_health").and_then(|v| v.as_u64()), Some(4));
    let nc = rows.iter().find(|(n, _)| n == "nc").expect("nc row");
    assert!(json_field(nc, "check_rise").is_none());
    assert!(json_field(nc, "check_fall").is_none());
    assert!(json_field(nc, "check_health").is_none());
}

#[test]
fn h7_show_info_fips_mode() {
    let proxy = spawn_h1_h8();
    let out = query(&proxy.sock, "show info");
    let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
    let last = lines.last().expect("info lines");
    assert_eq!(*last, "FipsMode: 0", "last line of show info");
}

#[test]
fn h8_show_info_typed_and_json() {
    let proxy = spawn_h1_h8();
    let typed = query(&proxy.sock, "show info typed");
    assert!(typed.lines().any(|l| l == "84.FipsMode.1:SGPV:u32:0"), "typed: {typed}");
    let json = query(&proxy.sock, "show info json");
    let data: serde_json::Value = serde_json::from_str(&json).expect("json");
    let fips = data.as_array().expect("array").iter().find(|f| f["field"]["name"] == "FipsMode").expect("FipsMode");
    assert_eq!(fips["field"]["pos"].as_u64(), Some(84));
    assert_eq!(fips["value"]["type"].as_str(), Some("u32"));
    assert_eq!(fips["value"]["value"].as_u64(), Some(0));
}

#[test]
fn h9_up_to_down_sequence() {
    let port = common::reserve_port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = serve(addr);
    let cfg = format!(
        "global\n  stats socket @SOCK@ level admin\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nbackend b\n  server up 127.0.0.1:{port} check inter 500ms rise 2 fall 3\n",
        port = port,
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("stats.sock");
    let cfg_path = dir.path().join("haproxy.cfg");
    let full = cfg.replace("@SOCK@", sock.to_str().unwrap());
    std::fs::write(&cfg_path, &full).expect("write cfg");
    let child = Command::new(bin())
        .args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let _proc = Proc(child);
    wait_ready(&sock);
    // Each health value lasts one `inter` (500 ms) while the rows are polled every 50 ms:
    // with 200 ms a slow `show stat` under load could miss a step.

    let health_status = |sock: &Path| -> (String, String) {
        let rows = stat_rows(sock);
        let up = rows.iter().find(|(n, _)| n == "up").expect("up row");
        (field(&up.1, "check_health").to_string(), field(&up.1, "status").to_string())
    };

    wait_until("up is UP with health 4", Duration::from_secs(10), || {
        let (h, st) = health_status(&sock);
        h == "4" && st == "UP"
    });

    // stop the listener: the check then fails
    drop(listener);

    let mut seq: Vec<(String, String)> = Vec::new();
    let mut last: Option<(String, String)> = None;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let (h, st) = health_status(&sock);
        if Some((h.clone(), st.clone())) != last {
            seq.push((h.clone(), st.clone()));
            last = Some((h.clone(), st.clone()));
        }
        if h == "0" && st == "DOWN" {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        seq,
        vec![
            ("4".to_string(), "UP".to_string()),
            ("3".to_string(), "UP 2/3".to_string()),
            ("2".to_string(), "UP 1/3".to_string()),
            ("0".to_string(), "DOWN".to_string()),
        ],
        "sequence of check_health/status"
    );
}
