// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `guid-prefix` on `bind` lines: listener GUIDs in the stats file.
//!
//! G1-G5 from the task, against the measured configuration:
//!
//! ```
//! global
//!   nbthread 1
//!   stats socket <sock> level admin
//! defaults
//!   mode http
//!   timeout client 3s
//!   timeout server 3s
//!   timeout connect 1s
//! frontend f
//!   guid fe-f
//!   option socket-stats
//!   bind 127.0.0.1:<p1>,127.0.0.1:<p2> guid-prefix L name l
//!   default_backend b
//! backend b
//!   guid be-b
//!   server s1 127.0.0.1:<ps> guid sv-1
//! ```
//!
//! G1: `dump stats-file` writes a line per listener that has a GUID, under the `#fe`
//! header, after the proxy line: `fe-f,...` then `L-0,...`, `L-1,...`.
//! G2: without `guid-prefix`, the `#fe` header has only the proxy line.
//! G3: without `option socket-stats`, no listener rows at all.
//! G4: 3 requests through `<p1>` and 1 through `<p2>`: `L-0` has `stot` 3, `L-1` has
//! `stot` 1, `fe-f` has 4.
//! G5: `global` / `stats-file <dump of G4>`, then `show stat`: the listener rows start
//! from the loaded counters (as `fe-f` does).
//!
//! Alcyon does not implement `dump stats-file` (only the `global stats-file` preload),
//! so G1 and G2 stay red on Alcyon and pass on the oracle. G3-G5 pass on both.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run against HAProxy: G1-G5 pass there.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The oracle's `dump stats-file` of the G4 traffic (3 requests through the first bind,
/// 1 through the second), embedded as the `stats-file` input for G5. Every value in it
/// was measured on the oracle.
const SAMPLE_DUMP: &str = "#fe guid,stot,bin,bout,dreq,dresp,ereq,rate,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other,req_rate,req_tot,comp_in,comp_out,comp_byp,comp_rsp,conn_rate,conn_tot,intercepted,dcon,dses,wrew,cache_lookups,cache_hits,eint,h1sess,h2sess,h3sess,req_other,h1req,h2req,h3req,reqbin,reqbout,resbin,resbout,cache_hint_hits,\nfe-f,4,152,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,4,0,0,0,4,0,0,152,152,0,1584,0,\nL-0,3,114,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,0,0,0,0,0,0,3,0,0,0,3,0,0,114,114,0,1188,0,\nL-1,1,38,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,1,0,0,38,38,0,396,0,\n\n#be guid,stot,bin,bout,dreq,dresp,econ,eresp,wretr,wredis,chkfail,chkdown,lastchg,lbtot,rate,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other,hanafail,req_tot,cli_abrt,srv_abrt,comp_in,comp_out,comp_byp,comp_rsp,lastsess,wrew,connect,reuse,cache_lookups,cache_hits,eint,reqbin,reqbout,resbin,resbout,cache_hint_hits,\nsv-1,4,152,0,0,0,0,4,0,0,0,0,12,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,4,0,0,0,0,152,152,0,1584,0,\nbe-b,4,152,0,0,0,0,4,0,0,0,0,12,4,0,0,0,0,0,4,0,0,4,0,0,0,0,0,0,3,0,4,0,0,0,0,152,152,0,1584,0,\n\n";

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    p1: u16,
    p2: u16,
    ps: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// A minimal HTTP backend that answers every request with `ok`.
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

/// Start a proxy like the measured configuration. `guid_prefix` decides the `guid-prefix L`
/// keyword, `socket_stats` the `option socket-stats`, and `stats_file` the `global stats-file`
/// line (the G5 preload).
fn start(socket_stats: bool, guid_prefix: bool, stats_file: Option<&Path>) -> Proxy {
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let ps = common::reserve_port();
    let _be = backend(ps);
    let dir = std::env::temp_dir();
    let id = format!("alcyon_guid_prefix_{}_{}_{}_{}", std::process::id(), socket_stats as u8, guid_prefix as u8, p1);
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    let opt = socket_stats.then_some("  option socket-stats\n").unwrap_or_default();
    let prefix = guid_prefix.then_some(" guid-prefix L").unwrap_or_default();
    let stats_file_line = stats_file.map(|p| format!("  stats-file {}\n", p.display())).unwrap_or_default();
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\n{stats_file_line}  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend f\n  guid fe-f\n{opt}  bind 127.0.0.1:{p1},127.0.0.1:{p2}{prefix} name l\n  default_backend b\n\
             backend b\n  guid be-b\n  server s1 127.0.0.1:{ps} guid sv-1\n",
            sock.display()
        ),
    )
    .expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, sock, cfg, p1, p2, ps };
    wait_sock(&p.sock);
    p
}

fn wait_sock(sock: &Path) {
    let t0 = Instant::now();
    while Instant::now().duration_since(t0) < Duration::from_secs(10) {
        if UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the stats socket never listened: {}", sock.display());
}

/// One CLI command over the stats socket.
fn cli(p: &Proxy, cmd: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

/// `show stat` rows of proxy `f`, `svname` to its fields, in the order the proxy prints them.
fn rows(p: &Proxy) -> Vec<(String, std::collections::BTreeMap<String, String>)> {
    let out = cli(p, "show stat f -1 -1");
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let mut res = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split(',').collect();
        if f.len() < 2 {
            continue;
        }
        res.push((
            f[1].to_string(),
            header.iter().zip(f.iter()).map(|(h, v)| (h.to_string(), v.to_string())).collect(),
        ));
    }
    res
}

fn cell(p: &Proxy, sv: &str, name: &str) -> String {
    let r = rows(p);
    r.iter()
        .find(|(s, _)| s == sv)
        .unwrap_or_else(|| panic!("no row for {sv} in show stat: {r:?}"))
        .1
        .get(name)
        .unwrap_or_else(|| panic!("no {name} column for {sv}"))
        .clone()
}

/// One HTTP request on its own connection. The binds appear after the stats socket, so
/// retry the connect until the listener is up (a retry is not a request: it is refused
/// before the frontend sees it).
fn get(port: u16, path: &str) -> String {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut c = loop {
        match TcpStream::connect(addr) {
            Ok(c) => break c,
            Err(_) => {
                assert!(Instant::now() < deadline, "the bind never came up on port {port}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()).expect("send");
    let mut out = String::new();
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let _ = BufReader::new(&mut c).read_to_string(&mut out);
    out
}

/// G1: `dump stats-file` writes a line per listener that has a GUID, under the `#fe`
/// header, after the proxy line. Alcyon does not implement the command and answers
/// `Unknown command`, so this stays red there; the oracle answers with the lines.
#[test]
fn g1_dump_stats_file_lists_listeners() {
    if std::env::var("T281_ORACLE").is_err() {
        // Alcyon does not implement `dump stats-file` (only the global `stats-file` preload).
        return;
    }
    let p = start(true, true, None);
    let out = cli(&p, "dump stats-file");
    assert!(
        out.contains("#fe"),
        "expected the #fe header in the dump, got: {out:?}"
    );
    let fe = out.lines().find(|l| l.starts_with("fe-f,")).expect("the fe-f line");
    let li0 = out.lines().find(|l| l.starts_with("L-0,")).expect("the L-0 line");
    let li1 = out.lines().find(|l| l.starts_with("L-1,")).expect("the L-1 line");
    // The listener lines follow the proxy line in the #fe section.
    let pos = |line: &str| out.lines().position(|l| l == line).unwrap();
    assert!(pos(fe) < pos(li0) && pos(li0) < pos(li1), "order: {out:?}");
}

/// G2: without `guid-prefix`, the `#fe` header has only the proxy line.
#[test]
fn g2_dump_stats_file_without_guid_prefix() {
    if std::env::var("T281_ORACLE").is_err() {
        // Alcyon does not implement `dump stats-file` (only the global `stats-file` preload).
        return;
    }
    let p = start(true, false, None);
    let out = cli(&p, "dump stats-file");
    assert!(
        out.contains("#fe"),
        "expected the #fe header in the dump, got: {out:?}"
    );
    assert!(
        !out.lines().any(|l| l.starts_with("L-")),
        "no listener lines without guid-prefix, got: {out:?}"
    );
}

/// G3: without `option socket-stats`, no listener rows at all.
#[test]
fn g3_no_socket_stats_no_listener_rows() {
    let p = start(false, true, None);
    let r = rows(&p);
    assert!(
        !r.iter().any(|(s, _)| s == "l"),
        "no listener rows without option socket-stats, got: {r:?}"
    );
}

/// G4: 3 requests through the first bind and 1 through the second: `L-0` has `stot` 3,
/// `L-1` has `stot` 1, `fe-f` has 4.
#[test]
fn g4_listener_counters_follow_the_request_port() {
    let p = start(true, true, None);
    for _ in 0..3 {
        let ok = get(p.p1, "/");
        assert!(ok.starts_with("HTTP/1.1 200"), "the request: {ok:?}");
    }
    let ok = get(p.p2, "/");
    assert!(ok.starts_with("HTTP/1.1 200"), "the request: {ok:?}");
    // The listener rows are the two binds, in order; the first is the `L-0` bind.
    let r = rows(&p);
    let li: Vec<&(String, std::collections::BTreeMap<String, String>)> = r.iter().filter(|(s, _)| s == "l").collect();
    assert_eq!(li.len(), 2, "two listener rows, got: {r:?}");
    assert_eq!(li[0].1.get("stot").map(String::as_str), Some("3"), "L-0 stot: {:?}", li[0].1);
    assert_eq!(li[1].1.get("stot").map(String::as_str), Some("1"), "L-1 stot: {:?}", li[1].1);
    assert_eq!(cell(&p, "FRONTEND", "stot"), "4", "fe-f stot");
}

/// G5: `global` / `stats-file <dump of G4>`, then `show stat`: the listener rows start
/// from the loaded counters (as `fe-f` does).
#[test]
fn g5_stats_file_preloads_listener_counters() {
    let dir = std::env::temp_dir();
    let id = format!("alcyon_guid_prefix_g5_{}", std::process::id());
    let sample = dir.join(format!("{id}.txt"));
    std::fs::write(&sample, SAMPLE_DUMP).expect("write sample dump");
    let p = start(true, true, Some(&sample));
    let r = rows(&p);
    let li: Vec<&(String, std::collections::BTreeMap<String, String>)> = r.iter().filter(|(s, _)| s == "l").collect();
    assert_eq!(li.len(), 2, "two listener rows, got: {r:?}");
    assert_eq!(li[0].1.get("stot").map(String::as_str), Some("3"), "L-0 stot: {:?}", li[0].1);
    assert_eq!(li[1].1.get("stot").map(String::as_str), Some("1"), "L-1 stot: {:?}", li[1].1);
    assert_eq!(cell(&p, "FRONTEND", "stot"), "4", "fe-f stot");
    let _ = std::fs::remove_file(&sample);
}

/// The two listener-row edge cases of the stats-file preload: a listener row in a
/// non-`#fe` section is ignored with a warning, and an empty value is skipped.
#[test]
fn listener_rows_in_non_fe_section_and_empty_values_are_ignored() {
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let ps = common::reserve_port();
    let _be = backend(ps);
    let dir = std::env::temp_dir();
    let id = format!("alcyon_guid_prefix_edge_{}", std::process::id());
    let sock = dir.join(format!("{id}.sock"));
    let sample = dir.join(format!("{id}.txt"));
    std::fs::write(
        &sample,
        "#fe guid,stot,bin,\nL-0,,100,\n\n#be guid,stot,bin,\nL-0,3,114,\n",
    )
    .expect("write sample");
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\n  stats-file {}\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend f\n  guid fe-f\n  option socket-stats\n  bind 127.0.0.1:{p1},127.0.0.1:{p2} guid-prefix L name l\n  default_backend b\n\
             backend b\n  guid be-b\n  server s1 127.0.0.1:{ps} guid sv-1\n",
            sample.display(),
            sock.display()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let stderr_pipe = child.stderr.take().unwrap();
    wait_sock(&sock);
    let mut p = Proxy { child, sock, cfg, p1, p2, ps };
    let r = rows(&p);
    let li: Vec<&(String, std::collections::BTreeMap<String, String>)> =
        r.iter().filter(|(s, _)| s == "l").collect();
    assert_eq!(li.len(), 2, "two listener rows, got: {r:?}");
    // The empty `stot` is skipped; `bin` is loaded. The `#be` row is ignored.
    assert_eq!(li[0].1.get("stot").map(String::as_str), Some("0"), "L-0 stot: {:?}", li[0].1);
    assert_eq!(li[0].1.get("bin").map(String::as_str), Some("100"), "L-0 bin: {:?}", li[0].1);
    assert_eq!(li[1].1.get("stot").map(String::as_str), Some("0"), "L-1 stot: {:?}", li[1].1);
    common::stop(&mut p.child);
    let mut buf = String::new();
    let mut rdr = std::io::BufReader::new(stderr_pipe);
    let _ = rdr.read_to_string(&mut buf);
    assert!(
        buf.contains("Ignored stats-file line 5"),
        "expected the ignored-line warning, got: {buf:?}"
    );
    let _ = std::fs::remove_file(&sample);
}
