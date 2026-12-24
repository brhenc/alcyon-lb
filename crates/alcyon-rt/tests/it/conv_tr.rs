// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `tr` converter (`sample_conv_tr`, `src/sample.c`): sets, ranges, classes, escapes, the
//! flags `c` and `d`, and what it refuses.
//!
//! Every value was measured on HAProxy 3.6-dev1; `T700_ORACLE=/path/to/haproxy` runs the tests
//! on it.

use crate::common;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use tempfile::NamedTempFile;

fn binary() -> Command {
    Command::new(std::env::var("T700_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string()))
}

const HEAD: &str = "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n";

#[test]
fn tr_translates_and_deletes() {
    let cases: &[(&str, &str)] = &[
        ("str('Hello World 123'),tr(a-z,A-Z)", "HELLO WORLD 123"),
        ("str('Hello World 123'),tr('[:lower:]','[:upper:]')", "HELLO WORLD 123"),
        ("str('Hello World 123'),tr(-dc,a-z)", "elloorld"),
        ("str('Hello World 123'),tr(-c,a-zA-Z,_)", "Hello_World____"),
        // The last character of a short set is repeated; of a character met twice, the last wins.
        ("str(aabbcc),tr(abc,xy)", "xxyyyy"),
        ("str(aab),tr(aba,xyz)", "zzy"),
        ("str(abc),tr(ab,xyz)", "xyc"),
        // The complement in ascending order: `b` is the 98th character that is not `a`.
        ("str(ab),tr(-c,a,'\\0-\\377'),hex", "6161"),
        ("str(a-1-b),tr(-d,0-9-)", "ab"),
        ("str(a-b-c),tr(-,_)", "a_b_c"),
        ("str(a-b-c),tr('\\-a',+A)", "A+b+c"),
        ("str(a-b-c),tr(-d,'\\-a')", "bc"),
        ("str(a-b-c),tr(-d,'')", "a-b-c"),
        ("str(abc),tr(-d,a-)", "bc"),
        ("str(abcd),tr(a-c-d,1-9)", "1235"),
        ("str(abc),tr(a-c,'\\101-C')", "ABC"),
        ("str(a4b8c),tr(-d,'\\648')", "abc"),
        ("str(a b),tr(' ','\\t'),hex", "610962"),
        ("str(a),tr(a,'\\q')", "q"),
        ("str(a),tr(a,'\\400'),hex", "20"),
        ("str(a[:b),tr('[:',xy)", "axyb"),
        ("str('a[z]'),tr('[a-z]',_)", "____"),
        ("bin(78310032ff33e979),tr(-cd,'\\0-\\177'),hex", "783100323379"),
        ("bin(78310032ff33e979),tr(-c,'\\1-\\177',.),hex", "78312E322E332E79"),
        ("bin(e9ff),tr('\\377','\\351'),hex", "E9E9"),
        ("int(1234),tr(-d,'\\0'),hex", "04D2"),
        ("str(a1 b2!),tr(-dc,'[:alpha:][:blank:]')", "a b"),
        ("str(a1Fg!),tr('[:xdigit:]',x)", "xxxg!"),
        ("str(a1_!),tr(-d,'[:punct:]')", "a1"),
        ("str(a1),tr(-d,'[:graph:]'),length", "0"),
        // The other classes and escapes.
        ("bin(0708090a0b0c0d1b41),tr(-d,'\\a\\b\\f\\n\\r\\v'),hex", "091B41"),
        ("bin(08090a0b0c0d1f2041),tr(-d,'[:space:]'),hex", "081F41"),
        ("bin(1f207e7f),tr(-d,'[:print:]'),hex", "1F7F"),
        ("bin(1f207e7f80),tr(-d,'[:cntrl:]'),hex", "207E80"),
        ("str(aB1_),tr(-d,'[:alnum:]')", "_"),
        ("str(aB1_),tr(-d,'[:upper:]')", "a1_"),
        ("str(aB1_),tr(-d,'[:digit:]')", "aB_"),
    ];
    let addr = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(cfg, "{HEAD}frontend f\n  bind {addr}\n  http-request return status 200\n").expect("write");
    for (i, (expr, _)) in cases.iter().enumerate() {
        writeln!(cfg, "  http-after-response set-header x-{i} %[{}]", expr.replace('\\', "\\\\").replace(' ', "\\ ").replace('\'', "\\'")).expect("write");
    }
    let mut child = binary().args(["-db", "-f"]).arg(cfg.path()).stderr(Stdio::inherit()).spawn().expect("spawn");
    common::wait_listening(addr);
    let mut c = std::net::TcpStream::connect(addr).expect("connect");
    c.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").expect("send");
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("read");
    common::stop(&mut child);
    let out: String = out.iter().map(|&b| char::from(b)).collect();
    let mut wrong = Vec::new();
    for (i, (expr, want)) in cases.iter().enumerate() {
        let got = out.split("\r\n").find_map(|l| l.strip_prefix(&format!("x-{i}: ")));
        if got != Some(*want) {
            wrong.push(format!("{expr}: {got:?}, not {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}\n{out:?}", wrong.len(), wrong.join("\n"));
}

#[test]
fn tr_refuses_what_it_cannot_read() {
    let mut wrong = Vec::new();
    for (args, want) in [
        ("(d,a-z,A-Z)", "too many sets, flags must start with '-' (e.g. '-d')"),
        ("(-a,b)", "invalid flag 'a' in '-a', only 'c' and 'd' are supported (a set starting with '-' must be written '\\-...')"),
        ("(-d,a,b)", "a replacement set is not supported with flag 'd'"),
        ("(a,'')", "a non-empty replacement set is required without flag 'd'"),
        ("(-c,a)", "a non-empty replacement set is required without flag 'd'"),
        ("(z-a,b)", "range 'z-a' is in reverse order"),
        ("(a,z-b)", "range 'z-b' is in reverse order"),
        ("(a,bz-c)", "range 'z-c' is in reverse order"),
        ("('[:foo:]',b)", "unknown character class '[:foo:]'"),
        ("(a)", "missing arguments"),
        ("", "missing arguments"),
    ] {
        let mut cfg = NamedTempFile::new().expect("tmp");
        write!(cfg, "{HEAD}frontend f\n  bind 127.0.0.1:1\n  http-request set-var(txn.x) \"str(abc),tr{}\"\n", args.replace('\\', "\\\\")).expect("write");
        let out = binary().args(["-c", "-f"]).arg(cfg.path()).output().expect("run");
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.success() || !err.contains(want) {
            wrong.push(format!("{args}: {}", err.lines().find(|l| l.contains("ALERT")).unwrap_or("loaded")));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}
