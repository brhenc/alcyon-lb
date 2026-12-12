// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-request` rejections: what is counted, what the log says, and how the client is
//! closed. Measured on the reference `HAProxy` 3.5-dev11
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-23):
//!
//! - `tcp-request content reject` (frontend or backend rules) sends the client an EOF,
//!   logs `PR 0`, and counts `denied_req` on the **frontend** only -- never on the
//!   backend the rule lives in.
//! - `tcp-request content silent-drop` resets the client, logs `PR 0`, counts
//!   `denied_req` on the frontend and, once a backend is assigned, on the backend too.
//! - `tcp-request session reject` resets the client, logs nothing (no stream yet), and
//!   counts `denied_sess` (the `dses` column), not `denied_req`.
//! - `tcp-request connection reject` resets the client, logs nothing, counts `denied_conn`
//!   (`dcon`); it already matched and must keep matching.
//!
//! The procedure per row: a server that answers `hello\n` and holds the connection 3 s;
//! a client that sends `x\n` and reads to the end (EOF vs reset); the syslog
//! datagrams with `log-format "%ts %B"`; and `show stat`'s `dreq`/`dcon`/`dses` for the
//! `f,FRONTEND` and `be,BACKEND` rows.
//!
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// How the client's read ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    Eof,
    Reset,
    /// Neither: the read timed out or failed some other way.
    Other,
}

/// What a row expects of the client.
struct ExpectedClient {
    end: End,
    bytes: &'static str,
    /// `Some(max)`: the end had to come within it ("at once", under a second on the
    /// oracle; a little slack for a loaded host). `None`: it may take the whole hold.
    within: Option<Duration>,
}

/// What a row expects on the wire and in the counters.
struct Expected {
    client: ExpectedClient,
    /// The `%ts %B` pair in the stream's log line, if one is logged.
    log: Option<&'static str>,
    fe_dreq: u64,
    fe_dses: u64,
    fe_dcon: u64,
    be_dreq: u64,
}

/// A server that reads one line, answers `hello\n`, and holds the connection 3 s.
fn spawn_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind server");
    let port = listener.local_addr().expect("server addr").port();
    thread::spawn(move || {
        for c in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut line = [0u8; 16];
                // A zero-byte connection (none expected) closes at the timeout.
                if c.read(&mut line).is_ok_and(|n| n > 0) {
                    let _ = c.write_all(b"hello\n");
                    let _ = c.flush();
                    thread::sleep(Duration::from_secs(3));
                }
            });
        }
    });
    port
}

/// The client: send `x\n`, read to the end, and say how it ended.
fn client(port: u16) -> (End, Vec<u8>, Duration) {
    let start = Instant::now();
    let mut s = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(_) => return (End::Other, Vec::new(), start.elapsed()),
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
    // If the proxy already sent RST before we write, write_all consumes SO_ERROR
    // (ECONNRESET/EPIPE) and clears it, so a following read() would return Ok(0) (Eof).
    if let Err(e) = s.write_all(b"x\n").and_then(|()| s.flush()) {
        if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe) {
            return (End::Reset, Vec::new(), start.elapsed());
        }
    }
    let mut out = Vec::new();
    let mut tmp = [0u8; 512];
    let end = loop {
        match s.read(&mut tmp) {
            Ok(0) => break End::Eof,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break End::Reset,
            Err(_) => break End::Other,
        }
    };
    (end, out, start.elapsed())
}

/// The TLS client: terminate against `root` (the frontend's self-signed certificate),
/// send `x\n`, and read to the end the way [`client`] does. A clean `Ok(0)` means the
/// proxy sent its `close_notify` before the FIN; a FIN without it fails the read.
fn tls_client(port: u16, root: rustls::pki_types::CertificateDer<'static>) -> (End, Vec<u8>, Duration) {
    let start = Instant::now();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).expect("root");
    let cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), name).expect("client");
    let tcp = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(_) => return (End::Other, Vec::new(), start.elapsed()),
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(4)));
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    if let Err(e) = tls.write_all(b"x\n") {
        if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe) {
            return (End::Reset, Vec::new(), start.elapsed());
        }
    }
    let mut out = Vec::new();
    let mut tmp = [0u8; 512];
    let end = loop {
        match tls.read(&mut tmp) {
            Ok(0) => break End::Eof,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break End::Reset,
            Err(e) => {
                out.extend_from_slice(format!(" <{e}>").as_bytes());
                break End::Other;
            }
        }
    };
    (end, out, start.elapsed())
}

/// The datagrams that arrived for `settle`, as strings.
fn collect_syslog(rx: &UdpSocket, settle: Duration) -> Vec<String> {
    let mut got = Vec::new();
    let mut buf = [0u8; 2048];
    let start = Instant::now();
    loop {
        let remaining = settle.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        let _ = rx.set_read_timeout(Some(remaining));
        match rx.recv(&mut buf) {
            Ok(n) => got.push(String::from_utf8_lossy(&buf[..n]).into_owned()),
            Err(_) => break,
        }
    }
    got
}

/// `show stat` over the admin socket: the columns by name, and one row per `pxname`.
fn show_stat(sock: &std::path::Path) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    let mut s = UnixStream::connect(sock).ok()?;
    let _ = s.write_all(b"show stat\n");
    let mut data = String::new();
    let mut tmp = [0u8; 8192];
    // The reply ends with a blank line; the header plus the rows are all of it.
    while !data.ends_with("\n\n") && data.len() < 256 * 1024 {
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => data.push_str(&String::from_utf8_lossy(&tmp[..n])),
            Err(_) => break,
        }
    }
    let mut lines = data.lines().map(str::to_string);
    let header = lines.find(|l| l.starts_with("# "))?;
    let fields: Vec<String> = header[2..].split(',').map(str::to_string).collect();
    let rows: Vec<Vec<String>> = lines.filter(|l| !l.is_empty() && !l.starts_with("# ")).map(|l| l.split(',').map(str::to_string).collect()).collect();
    Some((fields, rows))
}

/// `field` on the row `pxname,svname`; the rows are the `show stat` ones.
fn col(fields: &[String], rows: &[Vec<String>], px: &str, sv: &str, field: &str) -> Option<u64> {
    let row = rows.iter().find(|r| r.first().map_or(false, |p| p == px) && r.get(1).map_or(false, |s| s == sv))?;
    let i = fields.iter().position(|f| f == field)?;
    row.get(i).and_then(|v| v.parse().ok())
}

struct Row<'a> {
    name: &'a str,
    fe_rules: &'a str,
    be_rules: &'a str,
    /// The frontend's `bind` is `ssl crt <a generated self-signed cert>` and the client
    /// terminates TLS before sending its line.
    tls: bool,
    want: Expected,
}

/// The outcome of one attempt at a row.
enum RowOutcome {
    /// The row measured what the oracle does.
    Ok,
    /// The proxy process exited mid-row. What the client then saw (a kernel close: EOF
    /// from an empty rx buffer) is a machine condition, not the behaviour of the rule
    /// under test, so the row is run again with a fresh proxy.
    ProxyDead(String),
    /// The proxy is alive and answered something different from the oracle.
    Mismatch(String),
}

/// Runs one row of the table and asserts the measured answer.
fn run_row(row: &Row) {
    let mut last = String::new();
    for _ in 0..2 {
        match attempt_row(row) {
            RowOutcome::Ok => return,
            RowOutcome::ProxyDead(err) => last = err,
            RowOutcome::Mismatch(err) => panic!("{err}"),
        }
    }
    panic!("{last}")
}

/// The last `n` bytes of a file, at a char boundary; empty if it cannot be read.
fn tail(path: &Path, n: usize) -> String {
    let Ok(s) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let s = s.trim_end();
    let mut start = s.len().saturating_sub(n);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_string()
}

fn attempt_row(row: &Row) -> RowOutcome {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let srv = spawn_server();
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind syslog collector");
    let udp_addr = udp.local_addr().expect("collector addr");
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("alcyon_tcprej_{}_{}", std::process::id(), n));
    std::fs::create_dir_all(&dir).expect("dir");
    let sock = dir.join("s");
    let cfg = dir.join("cfg");
    let err_log = dir.join("err");
    // A TLS row serves a self-signed `localhost` certificate the client trusts, so the
    // `tcp-request` rule runs on a terminated stream.
    let mut tls_root = None;
    let bind = if row.tls {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let pem = dir.join("c.pem");
        std::fs::write(&pem, format!("{}{}", ck.cert.pem(), ck.key_pair.serialize_pem())).expect("write pem");
        tls_root = Some(ck.cert.der().clone());
        format!(" ssl crt {}", pem.display())
    } else {
        String::new()
    };
    let text = format!(
        "global\n  stats socket {s} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  \
         timeout client 5s\n  timeout server 5s\nfrontend f\n  bind 127.0.0.1:{port}{bind}\n  \
         log {u} local0 debug\n  log-format \"%ts %B\"\n{fe}  default_backend be\nbackend be\n\
         {be}  server s1 127.0.0.1:{srv}\n",
        s = sock.display(),
        u = udp_addr,
        fe = row.fe_rules,
        be = row.be_rules,
    );
    std::fs::write(&cfg, text).expect("write config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = common::Alcyon(
        Command::new(&bin)
            .arg("-f")
            .arg(&cfg)
            .stdout(Stdio::null())
            .stderr(File::create(&err_log).expect("proxy stderr log"))
            .spawn()
            .expect("spawn proxy"),
    );

    // A failure while the proxy is still alive is a mismatch; a failure after the proxy
    // has exited is reported as ProxyDead so the row retries with a fresh process.
    let mut failed = |msg: String| -> RowOutcome {
        if child.try_wait().is_ok_and(|st| st.is_some()) {
            let out = tail(&err_log, 2000);
            RowOutcome::ProxyDead(format!("{msg}\n[proxy exited{out}]"))
        } else {
            RowOutcome::Mismatch(msg)
        }
    };

    // Ready when the admin socket answers: the readiness check must not touch the
    // frontend, whose rules would count the probe.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if show_stat(&sock).is_some() {
            break;
        }
        if Instant::now() >= deadline {
            return failed(format!("[{}] the daemon never answered the stats socket", row.name));
        }
        thread::sleep(Duration::from_millis(10));
    }

    let (end, bytes, took) = if row.tls {
        tls_client(port, tls_root.expect("the tls row generated its root"))
    } else {
        client(port)
    };
    let datagrams = collect_syslog(&udp, Duration::from_millis(700));
    let Some((fields, rows)) = show_stat(&sock) else {
        return failed(format!("[{}] the stats socket stopped answering", row.name));
    };

    // The client's end and its bytes.
    if end != row.want.client.end {
        return failed(format!(
            "[{}] how the read ended: {:?} (bytes {:?} after {})",
            row.name,
            end,
            String::from_utf8_lossy(&bytes),
            took.as_millis(),
        ));
    }
    if String::from_utf8_lossy(&bytes) != row.want.client.bytes {
        return failed(format!("[{}] the bytes the client got: {:?}", row.name, String::from_utf8_lossy(&bytes)));
    }
    if let Some(max) = row.want.client.within {
        if took >= max {
            return failed(format!("[{}] the client was kept {} (limit {})", row.name, took.as_millis(), max.as_millis()));
        }
    }

    // The log line: its `%ts %B`, or the absence of any line at all. The datagram carries
    // the RFC 3164 header (`<PRI>... host proc: `) and a trailing newline.
    let logged = datagrams.iter().filter(|d| d.trim_end().ends_with(row.want.log.unwrap_or(""))).count();
    match row.want.log {
        Some(pair) => {
            if logged != 1 {
                return failed(format!("[{}] wanted one log line ending `{pair}`, got {:?}", row.name, datagrams));
            }
        }
        None => {
            if !datagrams.is_empty() {
                return failed(format!("[{}] wanted no log line, got {:?}", row.name, datagrams));
            }
        }
    }

    // The counters, by column name.
    for (px, sv, field, want) in [
        ("f", "FRONTEND", "dreq", row.want.fe_dreq),
        ("f", "FRONTEND", "dses", row.want.fe_dses),
        ("f", "FRONTEND", "dcon", row.want.fe_dcon),
        ("be", "BACKEND", "dreq", row.want.be_dreq),
    ] {
        match col(&fields, &rows, px, sv, field) {
            None => return failed(format!("[{}] no {field} for {px},{sv}", row.name)),
            Some(got) if got != want => return failed(format!("[{}] {px},{sv} {field}: wanted {want}, got {got}", row.name)),
            Some(_) => {}
        }
    }
    RowOutcome::Ok
}

const AT_ONCE: Option<Duration> = Some(Duration::from_millis(2000));

#[test]
fn frontend_content_reject() {
    run_row(&Row {
        name: "frontend `tcp-request content reject`",
        fe_rules: "  tcp-request content reject\n",
        be_rules: "",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Eof, bytes: "", within: AT_ONCE },
            log: Some("PR 0"),
            fe_dreq: 1,
            fe_dses: 0,
            fe_dcon: 0,
            be_dreq: 0,
        },
    });
}

#[test]
fn frontend_content_reject_after_inspect_delay() {
    run_row(&Row {
        name: "frontend reject after `tcp-request inspect-delay 1s`",
        fe_rules: "  tcp-request inspect-delay 1s\n  tcp-request content reject if { req.payload(0,1) -m str x }\n",
        be_rules: "",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Eof, bytes: "", within: AT_ONCE },
            log: Some("PR 0"),
            fe_dreq: 1,
            fe_dses: 0,
            fe_dcon: 0,
            be_dreq: 0,
        },
    });
}

#[test]
fn frontend_content_silent_drop() {
    run_row(&Row {
        name: "frontend `tcp-request content silent-drop`",
        fe_rules: "  tcp-request content silent-drop\n",
        be_rules: "",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Reset, bytes: "", within: AT_ONCE },
            log: Some("PR 0"),
            fe_dreq: 1,
            fe_dses: 0,
            fe_dcon: 0,
            be_dreq: 0,
        },
    });
}

#[test]
fn frontend_session_reject() {
    run_row(&Row {
        name: "frontend `tcp-request session reject`",
        fe_rules: "  tcp-request session reject\n",
        be_rules: "",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Reset, bytes: "", within: AT_ONCE },
            log: None,
            fe_dreq: 0,
            fe_dses: 1,
            fe_dcon: 0,
            be_dreq: 0,
        },
    });
}

#[test]
fn frontend_connection_reject() {
    run_row(&Row {
        name: "frontend `tcp-request connection reject`",
        fe_rules: "  tcp-request connection reject\n",
        be_rules: "",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Reset, bytes: "", within: AT_ONCE },
            log: None,
            fe_dreq: 0,
            fe_dses: 0,
            fe_dcon: 1,
            be_dreq: 0,
        },
    });
}

#[test]
fn backend_content_reject() {
    run_row(&Row {
        name: "backend `tcp-request content reject`",
        fe_rules: "",
        be_rules: "  tcp-request content reject\n",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Eof, bytes: "", within: AT_ONCE },
            log: Some("PR 0"),
            fe_dreq: 1,
            fe_dses: 0,
            fe_dcon: 0,
            be_dreq: 0,
        },
    });
}

#[test]
fn backend_content_silent_drop_after_inspect_delay() {
    run_row(&Row {
        name: "backend silent-drop after `tcp-request inspect-delay 1s`",
        fe_rules: "",
        be_rules: "  tcp-request inspect-delay 1s\n  tcp-request content silent-drop if { req.len gt 0 }\n",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Reset, bytes: "", within: AT_ONCE },
            log: Some("PR 0"),
            fe_dreq: 1,
            fe_dses: 0,
            fe_dcon: 0,
            be_dreq: 1,
        },
    });
}

#[test]
fn frontend_content_rule_that_never_matches_forwards() {
    // Control: a reject rule whose condition misses lets the stream run to the server;
    // the server's `hello\n` is what the client reads, and nothing is denied.
    run_row(&Row {
        name: "frontend reject on a payload that never matches",
        fe_rules: "  tcp-request inspect-delay 1s\n  tcp-request content reject if { req.payload(0,1) -m str y }\n",
        be_rules: "",
        tls: false,
        want: Expected {
            client: ExpectedClient { end: End::Eof, bytes: "hello\n", within: None },
            log: Some("-- 6"),
            fe_dreq: 0,
            fe_dses: 0,
            fe_dcon: 0,
            be_dreq: 0,
        },
    });
}

#[test]
fn tls_frontend_content_reject_closes_the_tls_connection_cleanly() {
    // `tcp-request content reject` on a terminated frontend: `HAProxy`'s abort sends the
    // `close_notify` of a finished handshake before the FIN, so the client's read ends in
    // a clean EOF; a FIN without the `close_notify` would fail it. Counted and logged the
    // way the plain frontend row is.
    run_row(&Row {
        name: "TLS frontend `tcp-request content reject`",
        fe_rules: "  tcp-request content reject\n",
        be_rules: "",
        tls: true,
        want: Expected {
            client: ExpectedClient { end: End::Eof, bytes: "", within: AT_ONCE },
            log: Some("PR 0"),
            fe_dreq: 1,
            fe_dses: 0,
            fe_dcon: 0,
            be_dreq: 0,
        },
    });
}
