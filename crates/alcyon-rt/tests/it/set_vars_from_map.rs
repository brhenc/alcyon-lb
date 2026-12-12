// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `set-vars-from-map(<scope>,<file>[,<type>])` on `http-request`, `tcp-request session`
//! and `tcp-request content` (and `http-response`/`tcp-response content`): the action of
//! HAProxy 3.5-dev11 (`src/vars.c`, `parse_set_vars_from_map` / `action_set_vars_from_map`).
//! It loads the map file as a two-column pattern reference, walks the current generation
//! up to `tune.vars.from-map.max` (default 100) entries, and sets `<scope>.<key>` to the
//! value converted as `str` (default), `int` or `bool`; entries with invalid variable
//! names or unparsable values are silently skipped, and the action always returns
//! `ACT_RET_CONT`.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (the reg-test
//! `reg-tests/http-rules/set_vars_from_map.vtc`). Set `T281_ORACLE=/path/to/haproxy` to
//! run these tests against `HAProxy`: it passes them all.

use crate::common;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct P {
    child: std::process::Child,
    fe: std::net::SocketAddr,
    dir: tempfile::TempDir,
    stderr: String,
}

impl Drop for P {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start() -> P {
    let dir = tempfile::tempdir().expect("dir");
    let str_map = dir.path().join("str.map");
    let int_map = dir.path().join("int.map");
    let bool_map = dir.path().join("bool.map");
    std::fs::write(&str_map, "str1 this is a string\nstr2 another one\nbad-name ignored\n").expect("str.map");
    std::fs::write(&int_map, "int1 12\nint2 30\nnotanint hello\nextra_var1 1\nextra_var2 1\n").expect("int.map");
    std::fs::write(&bool_map, "bool1 true\nbool2 0\n").expect("bool.map");
    let fe = common::reserve_addr();
    let tag = format!("alcyon_svfm_{}_{}", std::process::id(), fe.port());
    let cfg = std::env::temp_dir().join(format!("{tag}.cfg"));
    let text = format!(
        "global\n  maxconn 100\n  tune.vars.from-map.max 4\n\
         defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n\
         tcp-request session set-vars-from-map(sess,{str_map})\n\
         http-request set-vars-from-map(txn,{int_map},int)\n\
         http-request set-vars-from-map(req,{bool_map},bool)\n\
         http-request return status 200 hdr x-sess \"%[dump_all_vars(sess)]\" hdr x-txn \"%[dump_all_vars(txn)]\" hdr x-req \"%[dump_all_vars(req)]\" hdr x-sum \"%[var(txn.int1),add(txn.int2)]\"\n",
        fe = fe,
        str_map = str_map.display(),
        int_map = int_map.display(),
        bool_map = bool_map.display(),
    );
    std::fs::write(&cfg, &text).expect("cfg");
    let errf = std::env::temp_dir().join(format!("{tag}.err"));
    let err = std::fs::File::create(&errf).expect("err file");
    let child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn proxy");
    let mut p = P { child, fe, dir, stderr: String::new() };
    assert!(
        common::wait_listening(p.fe),
        "proxy never listened (config:\n{text}\nstderr:\n{})",
        std::fs::read_to_string(&errf).unwrap_or_default()
    );
    p.stderr = std::fs::read_to_string(&errf).unwrap_or_default();
    let _ = std::fs::remove_file(&errf);
    p
}

/// One request; the headers it answers with.
fn hit(p: &P) -> Vec<(String, String)> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let mut got = Vec::new();
    c.read_to_end(&mut got).expect("read");
    let text = String::from_utf8_lossy(&got).into_owned();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

fn header(p: &P, name: &str) -> Option<String> {
    hit(p).into_iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

#[test]
fn v1_a_str_map_sets_sess_variables_with_spaces() {
    let p = start();
    let x = header(&p, "x-sess").unwrap_or_default();
    assert!(x.contains("sess.str1=\"this is a string\""), "V1: x-sess missing str1: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("sess.str2=\"another one\""), "V1: x-sess missing str2: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v2_an_invalid_variable_name_is_silently_skipped() {
    let p = start();
    let x = header(&p, "x-sess").unwrap_or_default();
    assert!(!x.contains("bad-name"), "V2: x-sess must not contain bad-name: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v3_an_int_map_sets_real_integers_usable_by_arithmetic() {
    let p = start();
    let x = header(&p, "x-txn").unwrap_or_default();
    assert!(x.contains("txn.int1=12"), "V3: x-txn missing int1: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.int2=30"), "V3: x-txn missing int2: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.extra_var1=1"), "V3: x-txn missing extra_var1: {x}\nstderr: {}", p.stderr);
    let sum = header(&p, "x-sum").unwrap_or_default();
    assert_eq!(sum, "42", "V3: x-sum\nstderr: {}", p.stderr);
}

#[test]
fn v4_an_unparsable_integer_is_silently_skipped() {
    let p = start();
    let x = header(&p, "x-txn").unwrap_or_default();
    assert!(!x.contains("notanint"), "V4: x-txn must not contain notanint: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v5_tune_vars_from_map_max_stops_after_four_entries() {
    let p = start();
    let x = header(&p, "x-txn").unwrap_or_default();
    assert!(!x.contains("extra_var2"), "V5: x-txn must not contain extra_var2: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v6_a_bool_map_accepts_true_false_and_1_0() {
    let p = start();
    let x = header(&p, "x-req").unwrap_or_default();
    assert!(x.contains("req.bool1=true"), "V6: x-req missing bool1: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("req.bool2=false"), "V6: x-req missing bool2: {x}\nstderr: {}", p.stderr);
}

/// `<bin> -c -f` on a frontend holding `rule` alone: the exit code and stderr.
fn load_check(rule: &str) -> (i32, String) {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("svfm-lc-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let str_map = dir.join("str.map");
    std::fs::write(&str_map, "str1 this is a string\n").unwrap();
    let cfg = dir.join("cfg.txt");
    std::fs::write(&cfg, format!("defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:{port}\n  {rule}\n")).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).to_string())
}

fn assert_refused(row: &str, rule: &str, msg: &str) {
    let (code, stderr) = load_check(rule);
    assert_ne!(code, 0, "{row}: {rule:?} should be refused\nstderr: {stderr}");
    assert!(stderr.contains(msg), "{row}: {rule:?} stderr missing {msg:?}\nstderr: {stderr}");
}

#[test]
fn l1_an_invalid_type_is_refused() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("svfm-l1-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let str_map = dir.join("str.map");
    std::fs::write(&str_map, "str1 this is a string\n").unwrap();
    let rule = format!("http-request set-vars-from-map(txn,{},bogus)", str_map.display());
    let (code, stderr) = load_check(&rule);
    assert_ne!(code, 0, "L1: {rule:?} should be refused\nstderr: {stderr}");
    assert!(stderr.contains("invalid type 'bogus' in action 'set-vars-from-map("), "L1: {rule:?} stderr missing invalid type\nstderr: {stderr}");
}

#[test]
fn l2_an_invalid_scope_is_refused() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("svfm-l2-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let str_map = dir.join("str.map");
    std::fs::write(&str_map, "str1 this is a string\n").unwrap();
    let rule = format!("http-request set-vars-from-map(nope,{})", str_map.display());
    let (code, stderr) = load_check(&rule);
    assert_ne!(code, 0, "L2: {rule:?} should be refused\nstderr: {stderr}");
    assert!(stderr.contains("invalid scope 'nope' in action 'set-vars-from-map("), "L2: {rule:?} stderr missing invalid scope\nstderr: {stderr}");
}

#[test]
fn l3_a_missing_map_file_is_refused() {
    let rule = "http-request set-vars-from-map(txn,/nonexistent_c0304.map)";
    let (code, stderr) = load_check(rule);
    assert_ne!(code, 0, "L3: {rule:?} should be refused\nstderr: {stderr}");
    assert!(stderr.contains("failed to open pattern file </nonexistent_c0304.map>"), "L3: {rule:?} stderr missing failed to open\nstderr: {stderr}");
}


// -----------------------------------------------------------------------------------------------------
// The remaining rule sets and the parse/conversion edge cases.

fn start_with(cfg_body: &str) -> P {
    let dir = tempfile::tempdir().expect("dir");
    let fe = common::reserve_addr();
    let tag = format!("alcyon_svfm_x_{}_{}", std::process::id(), fe.port());
    let cfg = std::env::temp_dir().join(format!("{tag}.cfg"));
    let text = format!(
        "global\n  maxconn 100\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nfrontend fe\n  bind {fe}\n{cfg_body}\n"
    );
    std::fs::write(&cfg, &text).expect("cfg");
    let errf = std::env::temp_dir().join(format!("{tag}.err"));
    let err = std::fs::File::create(&errf).expect("err file");
    let child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn proxy");
    let mut p = P { child, fe, dir, stderr: String::new() };
    assert!(
        common::wait_listening(p.fe),
        "proxy never listened (config:\n{text}\nstderr:\n{})",
        std::fs::read_to_string(&errf).unwrap_or_default()
    );
    p.stderr = std::fs::read_to_string(&errf).unwrap_or_default();
    let _ = std::fs::remove_file(&errf);
    p
}

#[test]
fn v7_http_response_sets_variables() {
    let be = std::net::TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let be_addr = be.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut s in be.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "r1 hello\nr2 world\n").expect("map");
    let p = start_with(&format!(
        "  default_backend be\n  http-response set-vars-from-map(txn,{map})\n  http-response set-header x-res \"%[dump_all_vars(txn)]\"\n  backend be\n  server s {be}\n",
        map = map.display(),
        be = be_addr
    ));
    let x = header(&p, "x-res").unwrap_or_default();
    assert!(x.contains("txn.r1=\"hello\""), "V7: x-res missing r1: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.r2=\"world\""), "V7: x-res missing r2: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v8_tcp_request_content_sets_variables() {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "c1 content\nc2 data\n").expect("map");
    let p = start_with(&format!(
        "  tcp-request content set-vars-from-map(txn,{map})\n  http-request return status 200 hdr x-c \"%[dump_all_vars(txn)]\"\n",
        map = map.display()
    ));
    let x = header(&p, "x-c").unwrap_or_default();
    assert!(x.contains("txn.c1=\"content\""), "V8: x-c missing c1: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.c2=\"data\""), "V8: x-c missing c2: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v9_tcp_response_content_sets_variables() {
    let be = std::net::TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let be_addr = be.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut s in be.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "t1 tcp\n").expect("map");
    let p = start_with(&format!(
        "  default_backend be\n  http-response set-header x-t \"%[var(txn.t1)]\"\n  backend be\n  tcp-response inspect-delay 1s\n  tcp-response content set-vars-from-map(txn,{map})\n  server s {be}\n",
        map = map.display(),
        be = be_addr
    ));
    let x = header(&p, "x-t").unwrap_or_default();
    assert!(x == "tcp", "V9: x-t missing t1: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v10_int_edge_cases() {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "neg -5\nhuge 99999999999999999999999\ntrailing 12x\n").expect("map");
    let p = start_with(&format!(
        "  http-request set-vars-from-map(txn,{map},int)\n  http-request return status 200 hdr x-i \"%[dump_all_vars(txn)]\"\n",
        map = map.display()
    ));
    let x = header(&p, "x-i").unwrap_or_default();
    assert!(x.contains("txn.neg=-5"), "V10: x-i missing neg: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.huge="), "V10: x-i missing huge: {x}\nstderr: {}", p.stderr);
    assert!(!x.contains("trailing"), "V10: x-i must not contain trailing: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v11_bool_edge_cases() {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "b1 true\nb2 1\nb3 maybe\nb4 0\n").expect("map");
    let p = start_with(&format!(
        "  http-request set-vars-from-map(txn,{map},bool)\n  http-request return status 200 hdr x-b \"%[dump_all_vars(txn)]\"\n",
        map = map.display()
    ));
    let x = header(&p, "x-b").unwrap_or_default();
    assert!(x.contains("txn.b1=true"), "V11: x-b missing b1: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.b2=true"), "V11: x-b missing b2: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.b4=false"), "V11: x-b missing b4: {x}\nstderr: {}", p.stderr);
    assert!(!x.contains("b3"), "V11: x-b must not contain b3: {x}\nstderr: {}", p.stderr);
}

#[test]
fn l4_tcp_request_connection_is_refused() {
    let rule = "tcp-request connection set-vars-from-map(txn,/tmp/x.map)";
    let (code, stderr) = load_check(rule);
    assert_ne!(code, 0, "L4: {rule:?} should be refused\nstderr: {stderr}");
}

#[test]
fn l5_a_missing_closing_paren_is_refused() {
    let rule = "http-request set-vars-from-map(txn,/tmp/x.map";
    let (code, stderr) = load_check(rule);
    assert_ne!(code, 0, "L5: {rule:?} should be refused\nstderr: {stderr}");
    assert!(!stderr.is_empty(), "L5: {rule:?} stderr missing\nstderr: {stderr}");
}

#[test]
fn l6_a_missing_comma_is_refused() {
    let rule = "http-request set-vars-from-map(txn)";
    let (code, stderr) = load_check(rule);
    assert_ne!(code, 0, "L6: {rule:?} should be refused\nstderr: {stderr}");
    assert!(!stderr.is_empty(), "L6: {rule:?} stderr missing\nstderr: {stderr}");
}

#[test]
fn l7_an_empty_file_name_is_refused() {
    let rule = "http-request set-vars-from-map(txn,,int)";
    let (code, stderr) = load_check(rule);
    assert_ne!(code, 0, "L7: {rule:?} should be refused\nstderr: {stderr}");
    assert!(!stderr.is_empty(), "L7: {rule:?} stderr missing\nstderr: {stderr}");
}


// -----------------------------------------------------------------------------------------------------
// The live map generation: a CLI `add map` takes effect on the next request.

/// A proxy with a stats socket and a `set-vars-from-map` rule, plus the socket to talk to it.
struct LiveP {
    child: std::process::Child,
    fe: std::net::SocketAddr,
    sock: std::path::PathBuf,
    map: std::path::PathBuf,
    dir: tempfile::TempDir,
}

impl Drop for LiveP {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start_live() -> LiveP {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "k1 v1\n").expect("map");
    let fe = common::reserve_addr();
    let tag = format!("alcyon_svfm_live_{}_{}", std::process::id(), fe.port());
    let sock = std::env::temp_dir().join(format!("{tag}.sock"));
    let cfg = std::env::temp_dir().join(format!("{tag}.cfg"));
    let text = format!(
        "global\n  maxconn 100\n  stats socket {sock} mode 600 level admin\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nfrontend fe\n  bind {fe}\n  http-request set-vars-from-map(txn,{map})\n  http-request return status 200 hdr x-v \"%[dump_all_vars(txn)]\"\n",
        sock = sock.display(),
        fe = fe,
        map = map.display(),
    );
    std::fs::write(&cfg, &text).expect("cfg");
    let errf = std::env::temp_dir().join(format!("{tag}.err"));
    let err = std::fs::File::create(&errf).expect("err file");
    let child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn proxy");
    let mut p = LiveP { child, fe, sock: sock.clone(), map: map.clone(), dir };
    assert!(
        common::wait_listening(p.fe),
        "proxy never listened (config:\n{text}\nstderr:\n{})",
        std::fs::read_to_string(&errf).unwrap_or_default()
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !p.sock.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = std::fs::remove_file(&errf);
    p
}

fn cli(p: &LiveP, cmd: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(&p.sock).expect("stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn hit_live(p: &LiveP) -> Vec<(String, String)> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let mut got = Vec::new();
    c.read_to_end(&mut got).expect("read");
    let text = String::from_utf8_lossy(&got).into_owned();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

#[test]
fn v12_a_cli_add_map_takes_effect_on_the_next_request() {
    let p = start_live();
    let before = hit_live(&p).into_iter().find(|(k, _)| k == "x-v").map(|(_, v)| v).unwrap_or_default();
    assert!(before.contains("txn.k1=\"v1\""), "V12: initial x-v missing k1: {before}");
    let out = cli(&p, &format!("add map {} k2 v2", p.map.display()));
    assert!(!out.contains("Unknown map"), "V12: add map refused: {out}");
    let after = hit_live(&p).into_iter().find(|(k, _)| k == "x-v").map(|(_, v)| v).unwrap_or_default();
    assert!(after.contains("txn.k2=\"v2\""), "V12: after add map, x-v missing k2: {after}");
}


// -----------------------------------------------------------------------------------------------------
// TCP-mode `tcp-response content` and the remaining sections' load-time checks.

#[test]
fn v13_tcp_mode_tcp_response_content_sets_variables() {
    let be = std::net::TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let be_addr = be.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut s in be.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"payload");
        }
    });
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "t1 tcp\n").expect("map");
    let fe = common::reserve_addr();
    let tag = format!("alcyon_svfm_v13_{}_{}", std::process::id(), fe.port());
    let cfg = std::env::temp_dir().join(format!("{tag}.cfg"));
    let text = format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\nlisten l\n  bind {fe}\n  tcp-response content set-vars-from-map(txn,{map})\n  tcp-response content reject if {{ var(txn.t1) -m str tcp }}\n  server s {be}\n",
        fe = fe,
        map = map.display(),
        be = be_addr
    );
    std::fs::write(&cfg, &text).expect("cfg");
    let errf = std::env::temp_dir().join(format!("{tag}.err"));
    let err = std::fs::File::create(&errf).expect("err file");
    let child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn proxy");
    let mut p = P { child, fe, dir, stderr: String::new() };
    assert!(
        common::wait_listening(p.fe),
        "proxy never listened (config:\n{text}\nstderr:\n{})",
        std::fs::read_to_string(&errf).unwrap_or_default()
    );
    p.stderr = std::fs::read_to_string(&errf).unwrap_or_default();
    let _ = std::fs::remove_file(&errf);
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let _ = c.write_all(b"x");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    // The map set txn.t1="tcp", so the reject rule fired and nothing was forwarded.
    assert!(got.is_empty(), "V13: expected the reject (nothing forwarded), got {:?}", String::from_utf8_lossy(&got));
}

#[test]
fn v14_backend_and_listen_sections_load_set_vars_from_map() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("svfm-v14-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let map = dir.join("m.map");
    std::fs::write(&map, "k v\n").unwrap();
    let cfg = dir.join("cfg.txt");
    std::fs::write(&cfg, format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nfrontend fe\n  bind 127.0.0.1:{port}\nbackend be\n  http-request set-vars-from-map(txn,{map})\n  http-response set-vars-from-map(txn,{map})\n  tcp-request content set-vars-from-map(txn,{map})\n  server s 127.0.0.1:{port}\nlisten li\n  bind 127.0.0.1:{port}\n  http-request set-vars-from-map(txn,{map})\n  tcp-request session set-vars-from-map(sess,{map})\n  tcp-request content set-vars-from-map(txn,{map})\n  server s 127.0.0.1:{port}\n",
        map = map.display(),
        port = port
    )).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(0), "V14: config should load\nstderr: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn v15_int_edge_cases() {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    let long_key = "k".repeat(300);
    std::fs::write(&map, format!(
        "plus +12\nmin -9223372036854775808\nhuge -99999999999999999999\nliteral false\ntwo abc\nlong {long_key} 1\nnonascii héllo\n"
    )).expect("map");
    let p = start_with(&format!(
        "  http-request set-vars-from-map(txn,{map},int)\n  http-request return status 200 hdr x-i \"%[dump_all_vars(txn)]\"\n",
        map = map.display()
    ));
    let x = header(&p, "x-i").unwrap_or_default();
    assert!(x.contains("txn.plus=12"), "V15: x-i missing plus: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.min=-9223372036854775808"), "V15: x-i missing min: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.huge=-9223372036854775808"), "V15: x-i missing huge: {x}\nstderr: {}", p.stderr);
    assert!(!x.contains("txn.literal"), "V15: x-i must not contain literal: {x}\nstderr: {}", p.stderr);
    assert!(!x.contains("txn.two"), "V15: x-i must not contain two: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v16_bool_edge_cases() {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "b1 false\nb2 true\nb3 2\nb4 0\n").expect("map");
    let p = start_with(&format!(
        "  http-request set-vars-from-map(txn,{map},bool)\n  http-request return status 200 hdr x-b \"%[dump_all_vars(txn)]\"\n",
        map = map.display()
    ));
    let x = header(&p, "x-b").unwrap_or_default();
    assert!(x.contains("txn.b1=false"), "V16: x-b missing b1: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.b2=true"), "V16: x-b missing b2: {x}\nstderr: {}", p.stderr);
    assert!(!x.contains("txn.b3"), "V16: x-b must not contain b3: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("txn.b4=false"), "V16: x-b missing b4: {x}\nstderr: {}", p.stderr);
}

#[test]
fn v17_a_long_key_and_a_non_ascii_value() {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    let long_key = "k".repeat(300);
    std::fs::write(&map, format!("{long_key} longval\nnonascii héllo\n")).expect("map");
    let p = start_with(&format!(
        "  http-request set-vars-from-map(txn,{map})\n  http-request return status 200 hdr x-s \"%[dump_all_vars(txn)]\"\n",
        map = map.display()
    ));
    let x = header(&p, "x-s").unwrap_or_default();
    assert!(x.contains("longval"), "V17: x-s missing longval: {x}\nstderr: {}", p.stderr);
    assert!(x.contains("héllo"), "V17: x-s missing nonascii: {x}\nstderr: {}", p.stderr);
}


#[test]
fn v18_an_empty_value_is_silently_skipped() {
    let dir = tempfile::tempdir().expect("dir");
    let map = dir.path().join("m.map");
    std::fs::write(&map, "empty\ngood 7\n").expect("map");
    let p = start_with(&format!(
        "  http-request set-vars-from-map(txn,{map},int)\n  http-request return status 200 hdr x-i \"%[dump_all_vars(txn)]\"\n",
        map = map.display()
    ));
    let x = header(&p, "x-i").unwrap_or_default();
    assert!(x.contains("txn.good=7"), "V18: x-i missing good: {x}\nstderr: {}", p.stderr);
    assert!(!x.contains("txn.empty"), "V18: x-i must not contain empty: {x}\nstderr: {}", p.stderr);
}
