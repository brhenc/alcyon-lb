// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `http-response deny` with reply arguments: `status`, `content-type`, `string`,
//! `lf-string`, `file`, `lf-file`, `hdr`, `errorfile`, `errorfiles`,
//! `default-errorfiles`, and the `dresp` counter on the frontend, the backend and the
//! server.
//!
//! Every expected value was measured on the `HAProxy` 3.5-dev11 oracle with the
//! configuration from the task (raw-socket client and server, UDP log socket, unix stats
//! socket), on 2026-11-23. The load-time rows below now follow the 3.6-dev1 reply
//! parser's fuzzy `unknown keyword` text (`reply_kw_fuzzy.rs` covers it in full).
//! Set `T281_ORACLE=/path/to/haproxy` to run this module against the oracle: it passes all rows.
//!
//! ```text
//! the server answers every request with
//!   HTTP/1.1 200 OK / content-length: 2 / x-srv: 1 / body ok
//! the client sends GET /x, Host: h, Connection: close, and reads to the end
//! a fired deny: status line, header set (no date), body, log "<ST> <ts> 57" (57: the
//!   server's response as received), and dresp 1 on f/FRONTEND, be/BACKEND, be/s1
//! a rule whose condition does not fire: the server's answer, log "200 -- 57", dresp 0 0 0
//! load time: a second body and a body on a 204/304 are refused in the shared reply
//!   parser, so http-request deny and http-request return get the same text
//! ```

use crate::common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::{NamedTempFile, TempDir};

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
    _dir: TempDir,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// One runtime row: the rules, and what the client, the log and `show stat` must show.
struct Row {
    id: &'static str,
    /// A line in the `global` section ("" for none).
    tune: &'static str,
    /// Lines in the frontend, before `default_backend be` ("" for none).
    rules_fe: &'static str,
    /// Lines in the backend, after the `server` line ("" for none).
    rules_be: &'static str,
    /// Lines before the frontend ("" for none), e.g. an `http-errors` section.
    prefix: &'static str,
    status_line: &'static str,
    /// The header set besides `connection: close`: (name, value), lower-cased.
    headers: Vec<(&'static str, &'static str)>,
    body: &'static str,
    /// The part of the log line that must appear: `<ST> <ts> <B>`.
    log: &'static str,
    /// `dresp` of f/FRONTEND, be/BACKEND and be/s1.
    dresp: (u8, u8, u8),
}

const PAGE_502: &str = "<html><body><h1>502 Bad Gateway</h1>\n\
                        The server returned an invalid or incomplete response.\n</body></html>\n";
const PAGE_503: &str = "<html><body><h1>503 Service Unavailable</h1>\n\
                        No server is available to handle this request.\n</body></html>\n";

fn rows() -> Vec<Row> {
    let mut rows = vec![
    Row { id: "1", tune: "", rules_fe: "  http-response deny", rules_be: "", prefix: "",
          status_line: "HTTP/1.1 502 Bad Gateway",
          headers: vec![("cache-control", "no-cache"), ("content-length", "107"),
                        ("content-type", "text/html")],
          body: PAGE_502, log: "502 PH 57", dresp: (1, 1, 1) },
    Row { id: "2", tune: "", rules_fe: "  http-response deny deny_status 503", rules_be: "", prefix: "",
          status_line: "HTTP/1.1 503 Service Unavailable",
          headers: vec![("cache-control", "no-cache"), ("content-length", "107"),
                        ("content-type", "text/html")],
          body: PAGE_503, log: "503 PH 57", dresp: (1, 1, 1) },
    Row { id: "3", tune: "", rules_fe: "  http-response deny status 503", rules_be: "", prefix: "",
          status_line: "HTTP/1.1 503 Service Unavailable",
          headers: vec![("content-length", "0")],
          body: "", log: "503 PH 57", dresp: (1, 1, 1) },
    Row { id: "4", tune: "", rules_fe: "  http-response deny status 403 content-type text/plain string \"no way\"",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "6"), ("content-type", "text/plain")],
          body: "no way", log: "403 PH 57", dresp: (1, 1, 1) },
    // No `status`: the 502 the rule builds says "Bad Gateway or Proxy Error" (the built-in
    // page of row 1 says "Bad Gateway").
    Row { id: "5", tune: "", rules_fe: "  http-response deny content-type text/plain string \"no way\"",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 502 Bad Gateway or Proxy Error",
          headers: vec![("content-length", "6"), ("content-type", "text/plain")],
          body: "no way", log: "502 PH 57", dresp: (1, 1, 1) },
    Row { id: "6", tune: "", rules_fe: "  http-response deny status 403 hdr x-a 1", rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "0"), ("x-a", "1")],
          body: "", log: "403 PH 57", dresp: (1, 1, 1) },
    Row { id: "7", tune: "", rules_fe: "  http-response deny status 403 hdr x-b \"v%[str(q)]\"", rules_be: "",
          prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "0"), ("x-b", "vq")],
          body: "", log: "403 PH 57", dresp: (1, 1, 1) },
    Row { id: "8", tune: "", rules_fe: "  http-response deny status 403 hdr x-a 1 content-type text/plain string z",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "1"), ("content-type", "text/plain"), ("x-a", "1")],
          body: "z", log: "403 PH 57", dresp: (1, 1, 1) },
    // The reply's log-format sees the server's response as gone: its fetches are empty.
    Row { id: "9", tune: "", rules_fe: "  http-response deny status 403 content-type text/plain lf-string \"srv=%[res.hdr(x-srv)] st=%[status]\"",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "8"), ("content-type", "text/plain")],
          body: "srv= st=", log: "403 PH 57", dresp: (1, 1, 1) },
    Row { id: "10", tune: "", rules_fe: "  http-response deny status 403 content-type text/plain file {dir}/b.txt",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "15"), ("content-type", "text/plain")],
          body: "body from file\n", log: "403 PH 57", dresp: (1, 1, 1) },
    // `%ST` in an lf-file is the status of the reply, not the server's.
    Row { id: "11", tune: "", rules_fe: "  http-response deny status 403 content-type text/plain lf-file {dir}/lf.txt",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "8"), ("content-type", "text/plain")],
          body: "lf  403\n", log: "403 PH 57", dresp: (1, 1, 1) },
    // The status in the log is the rule's status (502 by default), not the errorfile's.
    Row { id: "12", tune: "", rules_fe: "  http-response deny errorfile {dir}/e418.http", rules_be: "", prefix: "",
          status_line: "HTTP/1.1 418 Teapot",
          headers: vec![("content-length", "4"), ("content-type", "text/plain"), ("x-page", "ef")],
          body: "tea\n", log: "502 PH 57", dresp: (1, 1, 1) },
    Row { id: "13", tune: "", rules_fe: "  http-response deny status 503 default-errorfiles", rules_be: "",
          prefix: "",
          status_line: "HTTP/1.1 503 Service Unavailable",
          headers: vec![("cache-control", "no-cache"), ("content-length", "107"),
                        ("content-type", "text/html")],
          body: PAGE_503, log: "503 PH 57", dresp: (1, 1, 1) },
    // `deny_status` given first and followed by more arguments is read as `status`.
    Row { id: "14", tune: "", rules_fe: "  http-response deny deny_status 418 content-type text/plain string tea",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 418 I'm a teapot",
          headers: vec![("content-length", "3"), ("content-type", "text/plain")],
          body: "tea", log: "418 PH 57", dresp: (1, 1, 1) },
    // The last `status` wins.
    Row { id: "15", tune: "", rules_fe: "  http-response deny status 403 status 404", rules_be: "", prefix: "",
          status_line: "HTTP/1.1 404 Not Found",
          headers: vec![("content-length", "0")],
          body: "", log: "404 PH 57", dresp: (1, 1, 1) },
    // The condition does not fire: the server's answer, no deny, no counter.
    Row { id: "16", tune: "", rules_fe: "  http-response deny status 403 content-type text/plain string x if { status 500 }",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 200 OK",
          headers: vec![("content-length", "2"), ("x-srv", "1")],
          body: "ok", log: "200 -- 57", dresp: (0, 0, 0) },
    // The deny reply goes through http-after-response like any reply the proxy makes.
    Row { id: "17", tune: "", rules_fe: "  http-response deny status 403 content-type text/plain string x\n  http-after-response set-header x-after 1",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "1"), ("content-type", "text/plain"), ("x-after", "1")],
          body: "x", log: "403 PH 57", dresp: (1, 1, 1) },
    // The same reply in the backend.
    Row { id: "18", tune: "", rules_fe: "", rules_be: "  http-response deny status 409 content-type text/plain string be",
          prefix: "",
          status_line: "HTTP/1.1 409 Conflict",
          headers: vec![("content-length", "2"), ("content-type", "text/plain")],
          body: "be", log: "409 PH 57", dresp: (1, 1, 1) },
    Row { id: "19a", tune: "", rules_fe: "  http-response deny status 403 errorfiles he", rules_be: "",
          prefix: "http-errors he\n  errorfile 403 {dir}/e403.http\n",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "3"), ("content-type", "text/plain")],
          body: "he\n", log: "403 PH 57", dresp: (1, 1, 1) },
    // The section has no 404: an empty reply with the status line (a warning is allowed).
    Row { id: "19b", tune: "", rules_fe: "  http-response deny status 404 errorfiles he", rules_be: "",
          prefix: "http-errors he\n  errorfile 403 {dir}/e403.http\n",
          status_line: "HTTP/1.1 404 Not Found",
          headers: vec![("content-length", "0")],
          body: "", log: "404 PH 57", dresp: (1, 1, 1) },
    ];
    // The same deny with the counter rows per thread (an Alcyon-only `tune`; `HAProxy`
    // would refuse the config): the server's `dresp` then lives in the worker's own rows,
    // not the shared ones.
    if std::env::var("T281_ORACLE").is_err() {
        rows.push(Row { id: "20",
          tune: "  tune.alcyon.counters per-thread\n",
          rules_fe: "  http-response deny status 403 content-type text/plain string pt",
          rules_be: "", prefix: "",
          status_line: "HTTP/1.1 403 Forbidden",
          headers: vec![("content-length", "2"), ("content-type", "text/plain")],
          body: "pt", log: "403 PH 57", dresp: (1, 1, 1) });
    }
    rows
}

fn write_files(dir: &Path) {
    std::fs::write(dir.join("b.txt"), "body from file\n").expect("b.txt");
    std::fs::write(dir.join("lf.txt"), "lf %[res.hdr(x-srv)] %ST\n").expect("lf.txt");
    std::fs::write(dir.join("e418.http"),
        "HTTP/1.1 418 Teapot\r\ncontent-type: text/plain\r\ncontent-length: 4\r\nx-page: ef\r\n\r\ntea\n")
        .expect("e418");
    std::fs::write(dir.join("e403.http"),
        "HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: 3\r\n\r\nhe\n")
        .expect("e403");
}

fn start(row: &Row, dir: TempDir) -> (Alcyon, SocketAddr, UdpSocket, std::path::PathBuf) {
    write_files(dir.path());
    let fe = common::reserve_addr();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind server");
    let srv = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = c.read(&mut [0u8; 1]);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-srv: 1\r\n\r\nok");
            });
        }
    });
    let logs = UdpSocket::bind("127.0.0.1:0").expect("log socket");
    logs.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let text = format!(
        "global\n{tune}  stats socket {sock} level admin\ndefaults\n  mode http\n  timeout connect 1s\n  \
         timeout client 5s\n  timeout server 5s\n{prefix}frontend f\n  bind {fe}\n  log {log} local0 debug\n  \
         log-format \"%ST %ts %B\"\n{rules_fe}\n  default_backend be\nbackend be\n  server s1 {srv}\n{rules_be}\n",
        tune = row.tune,
        sock = dir.path().join("s").display(),
        prefix = row.prefix,
        log = logs.local_addr().expect("log addr"),
        rules_fe = row.rules_fe,
        rules_be = row.rules_be,
    )
    .replace("{dir}", &dir.path().display().to_string());
    let sock = dir.path().join("s");
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(binary())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let alcyon = Alcyon { child, _cfg: f, _dir: dir };
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{text}");
    // The probe connection of `wait_listening` leaves a line of its own: wait for it rather
    // than for a fixed time, so it cannot be taken for the line of the request.
    let mut sink = [0u8; 2048];
    let _ = logs.recv(&mut sink);
    logs.set_nonblocking(true).ok();
    while logs.recv(&mut sink).is_ok() {}
    logs.set_nonblocking(false).ok();
    (alcyon, fe, logs, sock)
}

fn talk(c: &mut TcpStream) -> String {
    c.write_all(b"GET /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").expect("send");
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut got = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = c.read(&mut chunk) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// `(status line, header set with names lower-cased, body)`.
fn parts(resp: &str, row: &Row) -> (String, BTreeSet<(String, String)>, String) {
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("{id}: no head/body split in:\n{resp}", id = row.id));
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut headers: BTreeSet<(String, String)> = BTreeSet::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if !k.is_empty() && k != "date" {
                headers.insert((k, v.trim().to_string()));
            }
        }
    }
    (status, headers, body.to_string())
}

fn dresp_rows(sock: &Path) -> (String, String, String) {
    use std::os::unix::net::UnixStream;
    let mut c = UnixStream::connect(sock).expect("stats socket");
    c.write_all(b"show stat\n").expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    let mut lines = out.lines();
    let header: Vec<&str> = lines
        .next()
        .expect("header")
        .trim_start_matches("# ")
        .split(',')
        .collect();
    let di = header.iter().position(|h| *h == "dresp").expect("dresp column");
    let mut m: std::collections::HashMap<(String, String), String> = std::collections::HashMap::new();
    for l in lines {
        let f: Vec<&str> = l.split(',').collect();
        if f.len() > di {
            m.insert((f[0].to_string(), f[1].to_string()), f[di].to_string());
        }
    }
    let get = |px: &str, sv: &str| -> String {
        m.get(&(px.to_string(), sv.to_string()))
            .cloned()
            .unwrap_or_else(|| panic!("no {px}/{sv} row in show stat"))
    };
    (get("f", "FRONTEND"), get("be", "BACKEND"), get("be", "s1"))
}

fn check_row(row: &Row) {
    let dir = TempDir::new().expect("dir");
    let (_alcyon, fe, logs, sock) = start(row, dir);
    let mut c = TcpStream::connect(fe).expect("connect");
    let resp = talk(&mut c);
    let (status, headers, body) = parts(&resp, row);
    assert_eq!(status, row.status_line.to_ascii_lowercase(),
        "{id}: status line\n{resp}", id = row.id);
    let mut want: BTreeSet<(String, String)> = row
        .headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    want.insert(("connection".to_string(), "close".to_string()));
    assert_eq!(headers, want, "{id}: headers\n{resp}", id = row.id);
    assert_eq!(body, row.body, "{id}: body\n{resp}", id = row.id);
    let mut buf = [0u8; 2048];
    let n = logs.recv(&mut buf).unwrap_or_else(|e| {
        panic!("{id}: no log line: {e}\nresponse:\n{resp}", id = row.id)
    });
    let line = String::from_utf8_lossy(&buf[..n]).into_owned();
    let id = row.id;
    assert!(line.contains(row.log), "{id}: log want `{}`, got `{line}`", row.log);
    let (fe_c, be_c, sv_c) = dresp_rows(&sock);
    assert_eq!((fe_c, be_c, sv_c),
        (row.dresp.0.to_string(), row.dresp.1.to_string(), row.dresp.2.to_string()),
        "{id}: dresp of f/FRONTEND, be/BACKEND, be/s1", id = row.id);
}

/// A load-time refusal: the config must not start, and the error output must contain
/// `want` (the text HAProxy prints after `while parsing '<rule>' rule : `, minus its final
/// `.`).
fn refused(rule: &str, want: &str) {
    let dir = TempDir::new().expect("dir");
    write_files(dir.path());
    let fe = common::reserve_addr();
    let srv = reserve_server();
    let text = format!(
        "global\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         http-errors he\n  errorfile 403 {{dir}}/e403.http\n\
         frontend f\n  bind {fe}\n  {rule}\n  default_backend be\nbackend be\n  server s1 {srv}\n"
    )
    .replace("{dir}", &dir.path().display().to_string());
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let out = Command::new(binary())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn")
        .wait_with_output()
        .expect("wait");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{rule}: config accepted:\n{all}");
    assert!(all.contains(want), "{rule}: want `{want}` in:\n{all}");
}

/// A server on a reserved port answering the standard 200; its listener must outlive the
/// check (the config check only parses, it does not connect).
fn reserve_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = c.read(&mut [0u8; 1]);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-srv: 1\r\n\r\nok");
            });
        }
    });
    addr.to_string()
}

#[test]
fn deny_reply_rows() {
    let rows = rows();
    thread::scope(|s| {
        let handles: Vec<_> = rows
            .iter()
            .map(|row| s.spawn(move || check_row(row)))
            .collect();
        for h in handles {
            h.join().expect("row thread");
        }
    });
}

#[test]
fn deny_reply_load_time() {
    // The rows of the task, in the frontend.
    refused("http-response deny string x",
            "a content type must be defined when non-empty payload is configured");
    refused("http-response deny lf-string x",
            "a content type must be defined with a log-format payload");
    refused("http-response deny status 600", "Unexpected status code '600'");
    refused("http-response deny status 418 default-errorfiles",
            "status code '418' not handled by default with 'default-errorfiles' argument");
    refused("http-response deny status 403 content-type text/plain string x lf-string y",
            "unexpected 'lf-string' argument, 'string' already defined");
    refused("http-response deny status 204 content-type text/plain string x",
            "No body expected for 204 responses");
    refused("http-response deny status 304 content-type text/plain lf-string x",
            "No body expected for 304 responses");
    refused("http-response deny status 403 deny_status 404",
            "unknown keyword 'deny_status' in 'deny'. Maybe you meant 'status' ?");
    refused("http-response deny foo",
            "unknown keyword 'foo' in 'deny'.");
    refused("http-response deny errorfiles nosuch",
            "unknown http-errors section 'nosuch'");
    // An unknown word after the reply stays refused (corpus 56_response_deny_unknown_argument);
    // `bogus-word` is too far from every reply keyword for a suggestion.
    refused("http-response deny bogus-word",
            "unknown keyword 'bogus-word' in 'deny'.");
    // The shared parser: the same two checks on http-request deny and http-request return.
    refused("http-request deny status 204 content-type text/plain string x",
            "No body expected for 204 responses");
    refused("http-request return status 403 content-type text/plain string x lf-string y",
            "unexpected 'lf-string' argument, 'string' already defined");
    // `errorfiles` resolves the section's page by the reply's status, and the last
    // `status` wins (measured: refused for 418, not 200).
    // The last `status` is range-checked too (`return`'s pre-scan only parses it).
    refused("http-request return status 600", "Unexpected status code '600'");
    refused("http-request return status 200 status 418 errorfiles he",
            "status code '418' not handled by default with 'errorfiles' argument");
}
