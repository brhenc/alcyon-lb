// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The answers of `http-request return`, `deny` and `tarpit`, byte for byte, with the log line
//! of each and the counters after them (T769). An answer whose `string` and `hdr` are only text
//! is made once, when the configuration is loaded, and takes a shorter way to the client than
//! one with a format, a page from a file, an `http-after-response` rule or an `h1-case-adjust`
//! table: each kind is asked for by every kind of client here.
//!
//! `data/fixed_replies.txt` is what `HAProxy` 3.6-dev1-c28e778eb gives. The second test runs the
//! same exchanges on the reference binary, so the file cannot drift from it. To write the file
//! again: `FIXED_REPLIES_OUT=<file>` with the second test.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const EXPECTED: &str = include_str!("../data/fixed_replies.txt");

/// A client's bytes; the exchange ends when the proxy closes or has nothing more to say.
const CLIENTS: &[(&str, &str)] = &[
    ("get", "GET /p HTTP/1.1\r\nHost: h\r\n\r\n"),
    ("get-close", "GET /p HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"),
    ("get-1.0", "GET /p HTTP/1.0\r\nHost: h\r\n\r\n"),
    ("get-1.0-keep", "GET /p HTTP/1.0\r\nHost: h\r\nConnection: keep-alive\r\n\r\n"),
    ("head", "HEAD /p HTTP/1.1\r\nHost: h\r\n\r\n"),
    ("head-1.0-keep", "HEAD /p HTTP/1.0\r\nHost: h\r\nConnection: keep-alive\r\n\r\n"),
    ("post", "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"),
    ("two", "GET /p HTTP/1.1\r\nHost: h\r\n\r\nGET /q HTTP/1.1\r\nHost: i\r\n\r\n"),
];

/// (frontend, its lines). `@D@` is the directory of the files.
const FRONTENDS: &[(&str, &str)] = &[
    ("string", "http-request return status 200 content-type text/plain string ok"),
    ("nothing", "http-request return status 200"),
    ("no-content", "http-request return status 204"),
    ("hdrs", "http-request return status 404 content-type text/plain string no hdr X-Mixed Case hdr X-Mixed Again"),
    ("percent", "http-request return status 200 content-type text/plain string \"a%%b%[path]\""),
    ("latin1", "http-request return status 200 content-type text/plain string \"caf\\xe9\" hdr x-l \"\\xe9t\\xe9\""),
    ("conn-close", "http-request return status 200 content-type text/plain string ok hdr Connection close"),
    ("format", "http-request return status 200 content-type text/plain lf-string \"%[path]\" hdr x-m %[method]"),
    ("lf-text", "http-request return status 200 content-type text/plain lf-string text"),
    ("file", "http-request return status 200 content-type text/plain file @D@/body"),
    ("lf-file", "http-request return status 200 content-type text/plain lf-file @D@/lfbody"),
    ("errorfile", "http-request return status 200 errorfile @D@/page.http"),
    ("latin1-page", "http-request return status 200 errorfile @D@/latin1.http"),
    ("empty-page", "http-request return status 200 errorfile /dev/null"),
    ("default-pages", "errorfile 503 @D@/page.http\n  http-request return status 503 default-errorfiles"),
    ("http-error", "http-error status 503 content-type text/plain string gone hdr X-A b\n  http-request return status 503 default-errorfiles"),
    ("too-big", "http-request return status 200 content-type text/plain string @16230@"),
    ("just-fits", "http-request return status 200 content-type text/plain string @16229@"),
    ("httpclose", "option httpclose\n  http-request return status 200 content-type text/plain string ok"),
    ("case-adjust", "option h1-case-adjust-bogus-client\n  http-request return status 200 content-type text/plain string ok hdr x-mixed a"),
    ("after-response", "http-after-response set-header X-After %[status]\n  http-request return status 200 content-type text/plain string ok"),
    ("after-status", "http-after-response set-status 201\n  http-request return status 200 content-type text/plain string ok"),
    ("deny", "http-request deny"),
    ("deny-string", "http-request deny deny_status 429 content-type text/plain string slow hdr Retry-After 5"),
    ("deny-format", "http-request deny deny_status 429 content-type text/plain lf-string \"%[path]\""),
    ("deny-page", "http-request deny deny_status 400 errorfile @D@/page.http"),
    ("deny-after", "http-after-response set-header x-after yes\n  http-request deny content-type text/plain string no"),
    ("deny-case", "option h1-case-adjust-bogus-client\n  http-request deny content-type text/plain string no"),
    ("deny-too-big", "http-request deny content-type text/plain string @16230@"),
    ("deny-400", "http-request deny deny_status 400"),
    ("tarpit", "timeout tarpit 20ms\n  http-request tarpit content-type text/plain string wait"),
    ("tarpit-plain", "timeout tarpit 20ms\n  http-request tarpit deny_status 429"),
    ("tarpit-format", "timeout tarpit 20ms\n  http-request tarpit content-type text/plain lf-string \"%[path]\""),
    ("in-backend", "default_backend b"),
    ("in-backend-after", "http-after-response set-header x-fe yes\n  default_backend b"),
    ("in-backend-own-after", "default_backend b2"),
    ("in-backend-page", "errorfile 403 @D@/page.http\n  default_backend b3"),
    ("in-backend-own-page", "default_backend b4"),
];

const BACKENDS: &str = "backend b\n  http-request return status 200 content-type text/plain string be\n\
    backend b2\n  http-after-response set-header x-be yes\n  http-request deny content-type text/plain string be\n\
    backend b3\n  http-request deny\n\
    backend b4\n  http-error status 403 content-type text/plain string mine\n  http-request deny\n";

fn config(dir: &Path, logs: &[UdpSocket], stats: SocketAddr, fes: &[SocketAddr]) -> String {
    let mut cfg = format!(
        "global\n  nbthread 1\n  h1-case-adjust x-mixed X-MiXeD\n  h1-case-adjust content-length Content-LENGTH\n  stats socket ipv4@{stats} level admin\n\
         defaults\n  mode http\n  option dontlognull\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n  \
         log-format \"<%ST %B %U %tsc %hr %hs %HM %[last_rule_line]>\"\n"
    );
    for (((name, rules), addr), log) in FRONTENDS.iter().zip(fes).zip(logs) {
        let log = log.local_addr().expect("addr");
        let _ = write!(cfg, "frontend {name}\n  bind {addr}\n  log {log} local0\n  capture request header Host len 8\n  capture response header content-type len 16\n  {rules}\n");
    }
    cfg += BACKENDS;
    for n in [16229, 16230] {
        cfg = cfg.replace(&format!("@{n}@"), &"a".repeat(n));
    }
    cfg.replace("@D@", &dir.display().to_string())
}

/// What came on the wire, one line of text: CR LF written out, a long run of `a` as its length.
fn shown(b: &[u8]) -> String {
    let mut t = b.escape_ascii().to_string();
    while let Some(at) = t.find(&"a".repeat(1000)) {
        let n = t[at..].bytes().take_while(|&c| c == b'a').count();
        t.replace_range(at..at + n, &format!("<a*{n}>"));
    }
    t
}

fn exchange(fe: SocketAddr, req: &str) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.write_all(req.as_bytes()).expect("send");
    // The reply is one write; what follows it is the close, or nothing.
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let (mut got, mut buf) = (Vec::new(), vec![0u8; 65536]);
    let end = loop {
        match c.read(&mut buf) {
            Ok(0) => break "closed",
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                c.set_read_timeout(Some(Duration::from_millis(150))).expect("timeout");
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break "open",
            Err(_) => break "reset",
        }
    };
    format!("{} [{end}]", shown(&got))
}

/// What each client gets of the frontend `name`, and the log line of each of its requests.
fn exchanges(name: &str, fe: SocketAddr, log: &UdpSocket) -> String {
    log.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut out = String::new();
    for (client, req) in CLIENTS {
        let got = exchange(fe, req);
        let _ = writeln!(out, "{name} {client}: {got}");
        // A second request after a reply that closes is not read: one line a reply, and one for
        // the empty page.
        for _ in 0..got.matches("HTTP/1.1 ").count().max(1) {
            let mut b = [0u8; 2048];
            let n = log.recv(&mut b).expect("a log line");
            let line = String::from_utf8_lossy(&b[..n]).into_owned();
            let _ = writeln!(out, "{name} log: {}", line.find(": <").map_or("", |at| line[at + 2..].trim_end()));
        }
    }
    out
}

/// Every exchange on `bin`, as the text of the data file.
fn run(bin: &Path) -> String {
    let dir = tempfile::tempdir().expect("dir");
    let put = |n: &str, b: &[u8]| std::fs::write(dir.path().join(n), b).expect("file");
    put("body", b"file %[path]\n");
    put("lfbody", b"path %[path]\n");
    put("page.http", b"HTTP/1.1 418 Teapot\r\nContent-Length: 6\r\nX-Page: 1\r\n\r\nteapot");
    put("latin1.http", b"HTTP/1.1 418 Teapot\r\nContent-Length: 2\r\nX-Page: \xe9\r\n\r\nte");
    let logs: Vec<UdpSocket> = FRONTENDS.iter().map(|_| UdpSocket::bind("127.0.0.1:0").expect("log")).collect();
    let stats = common::reserve_addr();
    let fes: Vec<SocketAddr> = FRONTENDS.iter().map(|_| common::reserve_addr()).collect();
    let cfg = dir.path().join("run.cfg");
    std::fs::write(&cfg, config(dir.path(), &logs, stats, &fes)).expect("cfg");
    let mut child = Command::new(bin).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::inherit()).spawn().map(common::Alcyon).expect("spawn");
    assert!(fes.iter().all(|&a| common::wait_listening(a)), "never listened");
    let mut out = String::new();
    std::thread::scope(|sc| {
        let jobs: Vec<_> = FRONTENDS.iter().zip(&fes).zip(&logs).map(|(((name, _), &fe), log)| sc.spawn(move || exchanges(name, fe, log))).collect();
        out.extend(jobs.into_iter().map(|j| j.join().expect("a client")));
    });
    let mut c = TcpStream::connect(stats).expect("stats");
    c.write_all(b"show stat\n").expect("ask");
    let mut csv = String::new();
    c.read_to_string(&mut csv).expect("csv");
    let mut lines = csv.lines();
    let names: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    for l in lines.filter(|l| !l.is_empty()) {
        let f: Vec<&str> = l.split(',').collect();
        let _ = write!(out, "stat {} {}:", f[0], f[1]);
        for want in ["bout", "dreq", "ereq", "eresp", "req_tot", "hrsp_2xx", "hrsp_4xx", "hrsp_5xx", "intercepted"] {
            let at = names.iter().position(|n| *n == want).expect("a known field");
            let _ = write!(out, " {want}={}", f[at]);
        }
        out.push('\n');
    }
    common::stop(&mut child);
    out
}

/// Where Alcyon answered otherwise before T769 too, by the start of the line. A line here that no
/// longer differs fails the test: take it off the list.
const KNOWN: &[(&str, &str)] = &[
    ("conn-close ", "`hdr Connection close` stands where the rule has it, not last in the head"),
    ("deny-page log", "a `deny` with an `errorfile` logs the file's status, not the rule's"),
    ("in-backend-page log", "the same, the frontend's `errorfile` for a backend's `deny`"),
    ("tarpit-format ", "`HAProxy` has dropped the request by then: its `lf-string` finds no path"),
    ("stat too-big ", "a `return` too big for the buffer, a 500, is not an intercepted request"),
    ("stat tarpit", "a `tarpit` counts in `dreq`"),
];

/// The lines of `got` that are not the expected ones, but those that start as one of `known`.
fn compare(who: &str, got: &str, known: &[(&str, &str)]) {
    assert_eq!(got.lines().count(), EXPECTED.lines().count(), "{who}: lines in all");
    let differ: Vec<(&str, &str)> = got.lines().zip(EXPECTED.lines()).filter(|(g, w)| g != w).collect();
    let bad: Vec<String> = differ.iter().filter(|(_, w)| !known.iter().any(|(k, _)| w.starts_with(k))).map(|(g, w)| format!("  got  {g}\n  want {w}")).collect();
    assert!(bad.is_empty(), "{who}: {} lines differ:\n{}", bad.len(), bad.join("\n"));
    for (k, why) in known {
        assert!(differ.iter().any(|(_, w)| w.starts_with(k)), "{who}: {k:?} no longer differs ({why})");
    }
}

#[test]
fn alcyon_answers_as_haproxy_does() {
    compare("alcyon", &run(Path::new(env!("CARGO_BIN_EXE_alcyon"))), KNOWN);
}

#[test]
fn the_expected_answers_are_the_reference_binarys() {
    let Some(bin) = common::reference("haproxy/haproxy") else { return };
    let got = run(&bin);
    if let Ok(path) = std::env::var("FIXED_REPLIES_OUT") {
        std::fs::write(path, &got).expect("write the data file");
        return;
    }
    compare("haproxy", &got, &[]);
}

/// An answer that fits the buffer, but not behind the `103` waiting there for an HTTP/2 client:
/// what is left of it follows as the client reads. (`HAProxy` answers 500: the hint has taken
/// the room in its message. Alcyon sent the whole answer before T769 too.)
#[test]
fn an_answer_as_long_as_the_buffer_follows_an_early_hint_whole() {
    let dir = tempfile::tempdir().expect("dir");
    let fe = common::reserve_addr();
    let cfg = dir.path().join("run.cfg");
    let body = "a".repeat(16229);
    let text = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind {fe} proto h2\n  \
         http-request early-hint link \"</{}>\"\n  http-request return status 200 content-type text/plain string {body}\n",
        "s".repeat(200)
    );
    std::fs::write(&cfg, text).expect("cfg");
    let mut child = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::inherit()).spawn().map(common::Alcyon).expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    let got = Command::new("curl").args(["-s", "-m", "10", "--http2-prior-knowledge", "-w", "<%{http_code}>", &format!("http://{fe}/")]).output().expect("curl");
    common::stop(&mut child);
    assert_eq!(shown(&got.stdout), "<a*16229><200>");
}
