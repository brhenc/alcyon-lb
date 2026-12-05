// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The server's `minconn`/`maxconn` dynamic connection limit, driven by the backend's
//! `fullconn` (T281). A server with both `minconn` and `maxconn` accepts
//! `max(minconn, beconn * maxconn / fullconn)` connections at once, `beconn` the backend's
//! current connections (queued ones included), up to `maxconn` once `beconn` reaches the
//! backend's `fullconn`. Without a `fullconn` line, the backend uses 10% of the sum of the
//! `maxconn` of the frontends that send traffic to it.
//!
//! Measured on HAProxy 3.5-dev11 (see the table in the task): a server holds each request
//! for 1s then answers 200; 6 clients connect 50ms apart and read `show stat` 0.3s after the
//! 6th. The cells asserted are the server's `scur`, the BACKEND's `qcur` and the BACKEND's
//! `slim`. Set `T281_ORACLE=/path/to/haproxy` to run the same tests on HAProxy: they pass.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

struct Proc {
    child: Child,
    sock: PathBuf,
}

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// The binary under test: the oracle when `T281_ORACLE` is set, otherwise the alcyon binary.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Start the backend: a server that reads each request, holds the connection for 1s, then
/// answers 200. The listener lives in a thread that runs until the process exits.
fn start_backend(addr: SocketAddr) {
    let listener = std::net::TcpListener::bind(addr).expect("bind backend");
    thread::spawn(move || {
        loop {
            let Ok((mut stream, _)) = listener.accept() else { break };
            thread::spawn(move || {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                thread::sleep(Duration::from_secs(1));
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(100));
            });
        }
    });
}

/// The full configuration for one row, with the per-row `<frontend line>`, `<backend line>`,
/// `<defaults line>` and `<server options>` slots. The trailing newline is required by the
/// oracle (a config without it is "truncated at position N").
fn make_config(
    fe: SocketAddr,
    be: SocketAddr,
    fe_line: &str,
    be_line: &str,
    defaults_line: &str,
    server_opts: &str,
    sock: &PathBuf,
) -> String {
    let defaults_extra = if defaults_line.is_empty() {
        String::new()
    } else {
        format!("  {}\n", defaults_line)
    };
    let fe_extra = if fe_line.is_empty() {
        String::new()
    } else {
        format!("  {}\n", fe_line)
    };
    let be_extra = if be_line.is_empty() {
        String::new()
    } else {
        format!("  {}\n", be_line)
    };
    format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n\
         defaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 1s\n  timeout queue 10s\n\
         {}\
         frontend f\n  bind {fe}\n\
         {}\
         default_backend b\n\
         backend b\n\
         {}\
         server s {be} {server_opts}\n",
        sock.display(), defaults_extra, fe_extra, be_extra,
    )
}

/// Start alcyon (or the oracle) with the given frontend/backend lines and server options.
fn start(
    fe: SocketAddr,
    be: SocketAddr,
    fe_line: &str,
    be_line: &str,
    defaults_line: &str,
    server_opts: &str,
) -> Proc {
    let sock = PathBuf::from(format!("/tmp/alcyon-fullconn-{}.sock", fe.port()));
    let cfg = make_config(fe, be, fe_line, be_line, defaults_line, server_opts, &sock);
    let path = std::env::temp_dir().join(format!("alcyon-fullconn-{}.cfg", fe.port()));
    std::fs::write(&path, cfg).expect("cfg");
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    let _ = std::fs::remove_file(&path);
    Proc { child, sock }
}

/// Run `bin -c -f <path>` on the row's configuration; `(exit code, combined stdout+stderr)`.
fn check_load(
    fe_line: &str,
    be_line: &str,
    defaults_line: &str,
    server_opts: &str,
) -> (Option<i32>, String) {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let sock = PathBuf::from(format!("/tmp/alcyon-fullconn-{}.sock", fe.port()));
    let cfg = make_config(fe, be, fe_line, be_line, defaults_line, server_opts, &sock);
    let path = std::env::temp_dir().join(format!("alcyon-fullconn-c-{}.cfg", fe.port()));
    std::fs::write(&path, cfg).expect("cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("run -c");
    let _ = std::fs::remove_file(&path);
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

/// The cells of one `show stat`: `(scur, qcur, slim)` of each row.
fn cells(sock: &PathBuf) -> Vec<(String, u64, u64, u64)> {
    let mut c = UnixStream::connect(sock).expect("cli");
    c.write_all(b"show stat\n").unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    let mut lines = out.lines();
    let head: Vec<&str> = lines.next().unwrap().trim_start_matches("# ").split(',').collect();
    let (sc, qc, sl) = (
        head.iter().position(|h| *h == "scur").unwrap(),
        head.iter().position(|h| *h == "qcur").unwrap(),
        head.iter().position(|h| *h == "slim").unwrap(),
    );
    lines
        .filter_map(|l| {
            let v: Vec<&str> = l.split(',').collect();
            (v.len() > sl).then(|| {
                (v[1].to_string(), v[sc].parse().unwrap_or(0), v[qc].parse().unwrap_or(0), v[sl].parse().unwrap_or(0))
            })
        })
        .collect()
}

fn get(cells: &[(String, u64, u64, u64)], name: &str) -> (u64, u64, u64) {
    // The last row of that name: a `listen` with a `default_backend` has a BACKEND row of its own
    // before the backend's.
    cells.iter().rev().find(|r| r.0 == name).map(|r| (r.1, r.2, r.3)).unwrap_or_else(|| panic!("no row {name}"))
}

/// Wait until all 6 requests are in the backend (server `scur` + backend `qcur` == 6), then
/// return the rows. The backend holds each request for 1s, so the window to read while all 6
/// are in progress is short; a short timeout keeps the read well inside it.
fn settle(sock: &PathBuf) -> Vec<(String, u64, u64, u64)> {
    let mut r = cells(sock);
    for _ in 0..20 {
        if get(&r, "s").0 + get(&r, "BACKEND").1 == 6 {
            return r;
        }
        thread::sleep(Duration::from_millis(50));
        r = cells(sock);
    }
    r
}

/// Send 6 requests 50ms apart, read the cells once all 6 are in the backend, assert them, and
/// then wait for all 6 to answer 200.
fn run_row(fe_line: &str, be_line: &str, defaults_line: &str, server_opts: &str, want: (u64, u64, u64)) {
    run_row_cli(fe_line, be_line, defaults_line, server_opts, &[], want);
}

/// One CLI command on the stats socket; the reply.
fn cli(sock: &PathBuf, cmd: &str) -> String {
    let mut c = UnixStream::connect(sock).expect("cli");
    c.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    out
}

/// [`run_row`] with CLI commands sent before the first request.
fn run_row_cli(fe_line: &str, be_line: &str, defaults_line: &str, server_opts: &str, pre: &[&str], want: (u64, u64, u64)) {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    start_backend(be);
    let p = start(fe, be, fe_line, be_line, defaults_line, server_opts);
    run_clients(fe, p, pre, want);
}

/// The 6 requests and the assertions of a row, on a started process.
fn run_clients(fe: SocketAddr, p: Proc, pre: &[&str], want: (u64, u64, u64)) {
    for cmd in pre {
        let r = cli(&p.sock, cmd);
        assert!(r.trim().is_empty(), "{cmd}: {r}");
    }

    let mut clients = Vec::new();
    for i in 0..6 {
        let mut c = TcpStream::connect(fe).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        clients.push(c);
        if i < 5 {
            thread::sleep(Duration::from_millis(50));
        }
    }
    // 0.3s after the 6th; all 6 are in progress. Wait until they are all in the backend.
    thread::sleep(Duration::from_millis(300));
    let r = settle(&p.sock);
    assert_eq!(get(&r, "s").0, want.0, "server scur");
    assert_eq!(get(&r, "BACKEND").1, want.1, "backend qcur");
    assert_eq!(get(&r, "BACKEND").2, want.2, "backend slim");

    // All 6 must answer 200 in the end.
    for c in &mut clients {
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut got = String::new();
        let mut b = [0u8; 256];
        loop {
            let n = c.read(&mut b).unwrap();
            assert!(n > 0);
            got.push_str(std::str::from_utf8(&b[..n]).unwrap());
            if got.contains("200") && got.contains("ok") {
                break;
            }
        }
    }
    drop(clients);
    drop(p);
}

#[test]
fn f1() {
    run_row("", "fullconn 8", "", "minconn 1 maxconn 4", (3, 3, 8));
}
#[test]
fn f2() {
    run_row("", "fullconn 12", "", "minconn 2 maxconn 4", (2, 4, 12));
}
#[test]
fn f3() {
    run_row("", "fullconn 4", "", "minconn 1 maxconn 4", (4, 2, 4));
}
#[test]
fn f4() {
    run_row("", "fullconn 8", "", "maxconn 4", (4, 2, 8));
}
#[test]
fn f5() {
    run_row("", "fullconn 8", "", "minconn 4 maxconn 4", (4, 2, 8));
}
#[test]
fn f6() {
    run_row("maxconn 100", "", "", "minconn 1 maxconn 4", (2, 4, 10));
}
#[test]
fn f7() {
    run_row("maxconn 40", "", "", "minconn 1 maxconn 4", (4, 2, 4));
}
#[test]
fn f8() {
    run_row("maxconn 100", "fullconn 0", "", "minconn 1 maxconn 4", (2, 4, 10));
}
#[test]
fn f9() {
    run_row("", "", "fullconn 8", "minconn 1 maxconn 4", (3, 3, 8));
}

// `haproxy -c` on the `fullconn` keyword: the exit code and the text (measured on the oracle).

#[test]
fn l1_fullconn_without_argument_is_fatal() {
    let (code, text) = check_load("", "fullconn", "", "minconn 1 maxconn 4");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("'fullconn' expects an integer argument."), "{text}");
}

#[test]
fn l2_fullconn_with_extra_argument_is_fatal() {
    let (code, text) = check_load("", "fullconn 10 x", "", "minconn 1 maxconn 4");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("'fullconn' cannot handle unexpected argument 'x'."), "{text}");
}

#[test]
fn l3_fullconn_non_numeric_is_read_as_zero() {
    // Loads (read as 0: the default applies).
    let (code, text) = check_load("", "fullconn abc", "", "minconn 1 maxconn 4");
    assert_eq!(code, Some(0), "{text}");
}

#[test]
fn l4_fullconn_in_frontend_is_a_warning() {
    // A warning; loads.
    let (code, text) = check_load("fullconn 10", "", "", "minconn 1 maxconn 4");
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains(
            "'fullconn' ignored because frontend 'f' has no backend capability. Maybe you want 'maxconn' instead ?"
        ),
        "{text}"
    );
}

/// Start a process on `body` (what follows the common `global`/`defaults`, with `@FE@` and
/// `@BE@` for the two ports; `global_extra` is added to `global`), then run the row.
fn run_body(global_extra: &str, body: &str, pre: &[&str], want: (u64, u64, u64)) {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    start_backend(be);
    let sock = PathBuf::from(format!("/tmp/alcyon-fullconn-{}.sock", fe.port()));
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n{global_extra}\
         defaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 1s\n  timeout queue 10s\n{}",
        sock.display(),
        body.replace("@FE@", &fe.to_string()).replace("@BE@", &be.to_string()),
    );
    let path = std::env::temp_dir().join(format!("alcyon-fullconn-{}.cfg", fe.port()));
    std::fs::write(&path, cfg).expect("cfg");
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    let _ = std::fs::remove_file(&path);
    run_clients(fe, Proc { child, sock }, pre, want);
}

/// A `listen` section is a backend too: without `fullconn` it derives it from its own
/// `maxconn` (`proxy_adjust_all_maxconn`), as the F6 backend does.
#[test]
fn listen_derives_fullconn_from_its_maxconn() {
    run_body("", "listen l\n  bind @FE@\n  maxconn 100\n  server s @BE@ minconn 1 maxconn 4\n", &[], (2, 4, 10));
}

/// A `listen` takes its own `fullconn`.
#[test]
fn listen_fullconn_keyword() {
    run_body("", "listen l\n  bind @FE@\n  fullconn 8\n  server s @BE@ minconn 1 maxconn 4\n", &[], (3, 3, 8));
}

/// A `listen` with a `default_backend` counts its `maxconn` into that backend, not itself;
/// without a `maxconn` the global one counts.
#[test]
fn listen_default_backend_counts_into_the_backend() {
    run_body(
        "  maxconn 100\n",
        "listen l\n  bind @FE@\n  default_backend b\nbackend b\n  server s @BE@ minconn 1 maxconn 4\n",
        &[],
        (2, 4, 10),
    );
}

/// A static `use_backend` target counts the frontend's `maxconn` too (once, and not again when
/// it is the `default_backend`).
#[test]
fn use_backend_target_counts_the_frontend_maxconn() {
    run_body(
        "",
        "frontend f\n  bind @FE@\n  maxconn 100\n  default_backend b\n  use_backend b if { path /x }\n  use_backend c if { path /y }\n  use_backend c if { path /z }\n\
         backend c\n  server s2 127.0.0.1:1 disabled\nbackend b\n  server s @BE@ minconn 1 maxconn 4\n",
        &[],
        (2, 4, 10),
    );
}

/// `maxconn 0` is no limit, `fullconn` or not.
#[test]
fn server_maxconn_zero_is_unlimited() {
    run_row("", "fullconn 8", "", "maxconn 0", (6, 0, 8));
}

/// `default-server minconn ...` reaches the server.
#[test]
fn default_server_minconn() {
    run_row("", "fullconn 8\n  default-server minconn 1 maxconn 4", "", "", (3, 3, 8));
}

/// `set maxconn server` on a static server (no `minconn`) keeps it static: the new value is
/// both its `minconn` and its `maxconn` (`server_parse_maxconn_change_request`).
#[test]
fn set_maxconn_server_keeps_a_static_limit_static() {
    run_row_cli("", "fullconn 8", "", "maxconn 4", &["set maxconn server b/s 2"], (2, 4, 8));
}

/// On a dynamic server only its `maxconn` changes: it stays dynamic.
#[test]
fn set_maxconn_server_keeps_a_dynamic_limit_dynamic() {
    run_row_cli("", "fullconn 8", "", "minconn 1 maxconn 4", &["set maxconn server b/s 2"], (1, 5, 8));
}

/// A server added at run time with `minconn` is refused (`add server` takes no dynamic limit
/// here); HAProxy accepts it, so this runs on Alcyon only.
#[test]
fn add_server_with_minconn_is_refused() {
    if std::env::var("T281_ORACLE").is_ok() {
        return;
    }
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let p = start(fe, be, "", "", "", "maxconn 4");
    let r = cli(&p.sock, "add server b/s2 127.0.0.1:1 minconn 2 maxconn 4");
    assert!(r.contains("'minconn' is not supported for dynamic server"), "{r}");
}

/// `set maxconn server` on a server added at run time (it has no `minconn` slot) works.
#[test]
fn set_maxconn_server_on_an_added_server() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let p = start(fe, be, "", "", "", "maxconn 4");
    assert_eq!(cli(&p.sock, "add server b/s2 127.0.0.1:1").trim(), "New server registered.");
    assert_eq!(cli(&p.sock, "set maxconn server b/s2 5").trim(), "");
    assert_eq!(cli(&p.sock, "set maxconn server b/s 2").trim(), "");
    // `slim` of the server row is its `maxconn`.
    let r = cells(&p.sock);
    assert_eq!(get(&r, "s2").2, 5, "{r:?}");
}

/// `server ... from srv:<other>` takes the other server's `minconn`.
#[test]
fn from_srv_takes_the_minconn() {
    run_row("", "fullconn 8\n  default-server name tpl minconn 1 maxconn 4\n  default-server from none", "", "from srv:tpl", (3, 3, 8));
}

/// `from srv:<server>` copies that server's `minconn` and `maxconn` (`srv_settings_cpy`).
#[test]
fn from_a_real_server_takes_the_minconn() {
    run_row("", "fullconn 8\n  server t 127.0.0.1:1 weight 0 minconn 1 maxconn 4", "", "from srv:t weight 1", (3, 3, 8));
}

/// A `listen` without `default_backend` counts its `maxconn` into itself and into the static
/// `use_backend` targets.
#[test]
fn listen_use_backend_counts_too() {
    run_body(
        "",
        "backend c\n  server s2 127.0.0.1:1 disabled\nlisten l\n  bind @FE@\n  maxconn 100\n  use_backend c if { path /x }\n  server s @BE@ minconn 1 maxconn 4\n",
        &[],
        (2, 4, 10),
    );
}
