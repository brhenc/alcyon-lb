// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The connection gauges of a server (T667): `srv_icur`, `idle_conn_cur`, `safe_conn_cur`,
//! `used_conn_cur`, `need_conn_est` and `priv_idle_cur` of `show stat`, the same of
//! `show servers conn`, and the Prometheus metrics made of them. Each goes up with what the
//! server's connections do and back to 0 however they end.
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`. The proxy under test is its own
//! origin: `/slow` is held for 900 ms (a tarpit), everything else is answered at once.
//! Where the two differ by design (`docs/differences.md`), the test takes what both satisfy.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const COLS: [&str; 6] = ["srv_icur", "idle_conn_cur", "safe_conn_cur", "used_conn_cur", "need_conn_est", "priv_idle_cur"];

/// `srv_icur idle safe used need priv` of a server.
type Row = [i64; 6];
const ICUR: usize = 0;
const SAFE: usize = 2;
const USED: usize = 3;
const NEED: usize = 4;
const OWN: usize = 5;

struct Proxy {
    child: Child,
    dir: std::path::PathBuf,
    fronts: Vec<(String, SocketAddr)>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn oracle() -> Option<String> {
    std::env::var("T281_ORACLE").ok()
}

/// Starts a proxy with a frontend for each backend `(name, lines)`; `{h1}`, `{h2}`, `{tls}`,
/// `{tlsh2}` and `{ka}` in the lines are servers that reach the origin, `{ka}` one that
/// closes an idle connection after 400 ms; `{mux}` is a server that reaches the backend
/// `mux` over HTTP/2.
fn start(threads: u32, backends: &[(&str, &str)]) -> Proxy {
    let [h1, h2, tls, ka, mux] = std::array::from_fn(|_| common::reserve_addr());
    let dir = std::env::temp_dir().join(format!("idle-gauges-{}-{}", std::process::id(), h1.port()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = dir.join("srv.pem");
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(&pem, format!("{}{}", key.cert.pem(), key.key_pair.serialize_pem())).unwrap();
    let mut cfg = format!(
        "global\n  nbthread {threads}\n  stats socket {}/cli.sock level admin\n  stats timeout 20s\n\
         defaults origin\n  mode http\n  timeout client 20s\n  timeout connect 1s\n  timeout server 5s\n  timeout tarpit 900ms\n\
         frontend o1\n  bind {h1}\n  use_backend o\nfrontend o2\n  bind {h2} proto h2\n  use_backend o\n\
         frontend o3\n  bind {tls} ssl crt {} alpn h2,http/1.1\n  use_backend o\n\
         frontend o4\n  bind {ka}\n  timeout http-keep-alive 400ms\n  use_backend o\n\
         backend o\n  http-request tarpit deny_status 200 if {{ path /slow }}\n  http-request return status 200 content-type t string ok\n\
         defaults\n  mode http\n  timeout client 20s\n  timeout connect 1s\n  timeout server 5s\n  retries 1\n",
        dir.display(),
        pem.display()
    );
    let mut fronts = Vec::new();
    for (name, lines) in backends {
        let at = common::reserve_addr();
        let lines = lines
            .replace("{h1}", &h1.to_string())
            .replace("{h2}", &format!("{h2} proto h2"))
            .replace("{tls}", &format!("{tls} ssl verify none alpn http/1.1"))
            .replace("{tlsh2}", &format!("{tls} ssl verify none alpn h2"))
            .replace("{mux}", &format!("{mux} proto h2"))
            .replace("{ka}", &ka.to_string());
        let bind = if *name == "mux" { format!("{mux} proto h2\n  bind {at}") } else { at.to_string() };
        write!(cfg, "frontend f-{name}\n  bind {bind}\n  default_backend {name}\nbackend {name}\n{lines}\n").unwrap();
        fronts.push(((*name).to_string(), at));
    }
    let path = dir.join("cfg");
    std::fs::write(&path, &cfg).unwrap();
    let bin = oracle().unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let p = Proxy { child, dir, fronts };
    assert!(common::wait_config(&cfg), "the proxy never listened:\n{cfg}");
    p
}

impl Proxy {
    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(self.dir.join("cli.sock")).expect("cli connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    /// The gauges of `be`/s in `show stat`, after checking that `show servers conn` prints
    /// the same (both read in one command line, so nothing moves in between but by chance).
    fn row(&self, be: &str) -> Row {
        let read = || self.cli(&format!("show stat {be} 4 -1; show servers conn {be}"));
        let mut out = read();
        // The threads move their own counters while the line is printed: a sum taken in the
        // middle of a purge is read again, one that stays wrong is a failure.
        for _ in 0..20 {
            if per_thread_adds_up(&out, be) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            out = read();
        }
        let (stat, conn) = (stat_row(&out, be), conn_row(&out, be));
        let again = self.cli(&format!("show stat {be} 4 -1"));
        if stat == stat_row(&again, be) {
            assert_eq!(stat, conn, "show stat and show servers conn differ:\n{out}");
        }
        stat
    }

    /// Waits until the gauges of `be`/s satisfy `ok`, and stay so for a moment.
    fn until(&self, be: &str, what: &str, ok: impl Fn(&Row) -> bool) -> Row {
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let r = self.row(be);
            if ok(&r) {
                return r;
            }
            assert!(Instant::now() < deadline, "{be}: {what}: {COLS:?} = {r:?}");
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    fn client(&self, be: &str) -> Client {
        let at = self.fronts.iter().find(|f| f.0 == be).unwrap().1;
        let s = TcpStream::connect(at).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        Client(s)
    }
}

/// `show stat` lines of `out`: the gauges of `be`/s.
fn stat_row(out: &str, be: &str) -> Row {
    let head: Vec<&str> = out.lines().find_map(|l| l.strip_prefix("# pxname,")).expect("a header").split(',').collect();
    let line = out.lines().find_map(|l| l.strip_prefix(&format!("{be},s,"))).unwrap_or_else(|| panic!("no {be}/s in {out}"));
    let f: Vec<&str> = line.split(',').collect();
    COLS.map(|c| f[head.iter().position(|h| *h == c).unwrap() - 1].parse().unwrap_or(-1))
}

/// The numbers of the `show servers conn` line of `be`/s, from `served` on, and the line.
fn conn_fields<'a>(out: &'a str, be: &str) -> (Vec<i64>, &'a str) {
    let line = out.lines().find(|l| l.starts_with(&format!("{be}/s "))).unwrap_or_else(|| panic!("no {be}/s in {out}"));
    // name id addr port - purge served used used_max need sess unsafe safe lim idle thr...
    (line.split_whitespace().skip(6).map(|v| v.parse().unwrap()).collect(), line)
}

/// Whether `idle_per_thr` adds up to `idle_cur` in `out`.
fn per_thread_adds_up(out: &str, be: &str) -> bool {
    let (f, _) = conn_fields(out, be);
    f[9..].iter().sum::<i64>() == f[8]
}

/// `show servers conn` lines of `out`: the same gauges, once `idle_per_thr` is checked.
fn conn_row(out: &str, be: &str) -> Row {
    let (f, line) = conn_fields(out, be);
    let [_served, used, _used_max, need, own, idle, safe, _lim, icur] = f[..9].try_into().unwrap();
    assert_eq!(f[9..].iter().sum::<i64>(), icur, "idle_per_thr adds up to idle_cur: {line}");
    [icur, idle, safe, used, need, own]
}

struct Client(TcpStream);

impl Client {
    fn send(&mut self, path: &str) {
        self.0.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
    }

    /// Reads one whole response.
    fn recv(&mut self) {
        let (mut got, mut buf) = (Vec::new(), [0; 4096]);
        loop {
            let n = self.0.read(&mut buf).expect("a response");
            assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                assert!(head.starts_with("http/1.1 200"), "{text}");
                let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).map_or(0, |v| v.trim().parse().unwrap());
                if body.len() >= len {
                    return;
                }
            }
        }
    }

    fn get(&mut self, path: &str) {
        self.send(path);
        self.recv();
    }
}

/// One server through its life: a request, a second one, three at once, one of them aborted,
/// the others done, the clients gone. `h2`: the server speaks HTTP/2.
fn life(p: &Proxy, be: &str, h2: bool) {
    let never = be.starts_with("never");
    // An HTTP/2 connection under `safe` is the session's own in Alcyon, the lists' in HAProxy.
    let own = never || (h2 && be.starts_with("safe") && oracle().is_none());
    assert_eq!(p.row(be), [0; 6], "{be}: before any request");

    let mut a = p.client(be);
    a.get("/");
    let safe = i64::from(h2);
    let r = p.until(be, "one idle connection", |r| if own { r[OWN] == 1 } else { r[ICUR] == 1 });
    assert_eq!(r[..4], if own { [0, 0, 0, 0] } else { [1, 1 - safe, safe, 0] }, "{be}: after a request");
    assert_eq!(r[OWN], i64::from(own), "{be}: private after a request");
    assert!(never || own || r[NEED] == 1, "{be}: need after a request: {r:?}");
    a.get("/");
    let r = p.until(be, "still one", |r| if own { r[OWN] == 1 } else { r[SAFE] == 1 });
    assert_eq!(r[..4], if own { [0, 0, 0, 0] } else { [1, 0, 1, 0] }, "{be}: after two requests");

    let mut held: Vec<Client> = (0..3).map(|_| p.client(be)).collect();
    held.iter_mut().for_each(|c| c.send("/slow"));
    if never {
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(p.row(be)[..4], [0; 4], "{be}: what no other stream may take is not counted");
    } else if h2 {
        // HAProxy's streams share a connection, Alcyon's have one each.
        p.until(be, "connections in use", |r| (1..=3).contains(&r[USED]));
    } else {
        let r = p.until(be, "three in use", |r| r[USED] == 3);
        assert_eq!(r[NEED], 3, "{be}: need with three in use");
    }
    // A client that aborts takes its connection along.
    drop(held.pop());
    if !never && !h2 {
        p.until(be, "two in use after an abort", |r| r[USED] == 2);
    }
    held.iter_mut().for_each(Client::recv);
    let r = p.until(be, "none in use", |r| r[USED] == 0 && if own { r[OWN] == 3 } else { r[ICUR] >= 1 });
    assert!(r[ICUR] <= 3 && r[SAFE] <= r[ICUR], "{be}: {r:?}");
    drop((a, held));
    let r = p.until(be, "the clients' own connections gone with them", |r| r[OWN] == 0);
    assert_eq!(r[USED], 0, "{be}: {r:?}");
    assert_eq!(r[ICUR] == 0, own, "{be}: the lists keep theirs: {r:?}");
}

/// Every reuse mode over the server `{srv}`.
fn modes(threads: u32, srv: &str, h2: bool) {
    let names = ["never", "safe", "aggressive", "always"];
    let lines = names.map(|m| format!("  http-reuse {m}\n  server s {srv}"));
    let backends: Vec<(&str, &str)> = names.iter().zip(&lines).map(|(n, l)| (*n, l.as_str())).collect();
    let p = start(threads, &backends);
    names.iter().for_each(|n| life(&p, n, h2));
}

#[test]
fn http1_server() {
    modes(1, "{h1}", false);
}

#[test]
fn http1_server_four_threads() {
    modes(4, "{h1}", false);
}

#[test]
fn http2_server() {
    modes(1, "{h2}", true);
}

#[test]
fn tls_server_four_threads() {
    modes(4, "{tls}", false);
}

#[test]
fn tls_http2_server() {
    modes(1, "{tlsh2}", true);
}

/// The streams of an HTTP/2 client: the connection a stream kept goes to its client
/// connection, then to the next stream, and is counted once throughout.
#[test]
fn http2_client() {
    for mode in ["never", "always"] {
        let mux = format!("  http-reuse {mode}\n  server s {{h1}}");
        let p = start(1, &[("mux", mux.as_str()), ("via", "  http-reuse always\n  server s {mux}")]);
        let mut c = p.client("via");
        for _ in 0..3 {
            c.get("/");
            let r = p.until("mux", "one idle", |r| r[ICUR] + r[OWN] == 1 && r[USED] == 0);
            assert_eq!(r[OWN], i64::from(mode == "never"), "{mode}: {r:?}");
        }
    }
}

#[test]
fn no_connection_left_counted_when_the_server_closes_or_the_purge_does() {
    let p = start(
        2,
        &[
            ("never-ka", "  http-reuse never\n  server s {ka}"),
            ("always-ka", "  http-reuse always\n  server s {ka}"),
            ("always-purge", "  http-reuse always\n  server s {h1} pool-purge-delay 300ms"),
            ("always-none", "  http-reuse always\n  server s {h1} pool-max-conn 0"),
            ("dead", "  server s 127.0.0.1:1"),
        ],
    );
    let mut on = Vec::new();
    for be in ["never-ka", "always-ka", "always-purge"] {
        let mut c = [p.client(be), p.client(be)];
        c.iter_mut().for_each(|c| c.send("/slow"));
        c.iter_mut().for_each(Client::recv);
        // The clients stay: only the server or the purge closes.
        p.until(be, "two idle", |r| r[ICUR] + r[OWN] == 2);
        on.push(c);
        p.until(be, "all closed", |r| r[ICUR] + r[OWN] == 0);
    }
    p.until("always-purge", "no need either", |r| *r == [0; 6]);
    // A server that keeps none.
    let mut c = p.client("always-none");
    c.get("/");
    let r = p.until("always-none", "none in use", |r| r[USED] == 0);
    assert_eq!((r[ICUR], r[OWN]), (0, 0), "{r:?}");
    // A connection that is refused.
    let mut c = p.client("dead");
    c.send("/");
    let mut buf = [0; 12];
    c.0.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"HTTP/1.1 503");
    let r = p.until("dead", "none in use", |r| r[USED] == 0);
    assert_eq!((r[ICUR], r[OWN]), (0, 0), "{r:?}");
}

/// A request the proxy answers itself leaves the parked connection, and what it counts as.
#[test]
fn a_local_answer_leaves_the_idle_connection_as_it_was() {
    let p = start(1, &[("always", "  http-request deny deny_status 200 if { path /deny }\n  server s {h1}")]);
    let mut c = p.client("always");
    c.get("/");
    c.get("/deny");
    let r = p.row("always");
    assert_eq!((r[ICUR], r[USED], r[OWN]), (1, 0, 0), "{r:?}");
    std::thread::sleep(Duration::from_millis(250));
    let r = p.row("always");
    assert_eq!(r[..4], [1, 1, 0, 0], "one request carried, so not a safe one: {r:?}");
    c.get("/");
    p.until("always", "safe after its second request", |r| r[..4] == [1, 0, 1, 0]);
}

#[test]
fn a_server_added_and_deleted() {
    let p = start(2, &[("always", "  http-reuse always\n  server x {h1} disabled"), ("never", "  http-reuse never\n  server x {h1} disabled")]);
    let origin = p.cli("show servers conn always").lines().find(|l| l.starts_with("always/x ")).map(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        format!("{}:{}", f[2], f[3])
    });
    let origin = origin.expect("the origin's address");
    for be in ["always", "never", "always", "never"] {
        let out = p.cli(&format!("add server {be}/s {origin}; enable server {be}/s"));
        assert!(out.contains("New server registered."), "{out}");
        assert_eq!(p.row(be), [0; 6], "{be}: a new server starts at 0, whatever its place held before");
        let mut c = [p.client(be), p.client(be)];
        c.iter_mut().for_each(|c| c.send("/slow"));
        c.iter_mut().for_each(Client::recv);
        p.until(be, "two idle", |r| r[ICUR] + r[OWN] == 2 && r[USED] == 0);
        drop(c);
        p.until(be, "the clients gone", |r| r[OWN] == 0);
        // (Refused while a connection is still attached: HAProxy's idle ones go one by one.)
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let out = p.cli(&format!("disable server {be}/s; del server {be}/s"));
            if out.contains("Server deleted.") {
                break;
            }
            assert!(Instant::now() < deadline, "{out}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// During a soft stop, seen by a CLI connection that was there before.
#[test]
fn a_soft_stop_leaves_none_in_use() {
    let mut p = start(2, &[("always", "  http-reuse always\n  server s {h1}"), ("never", "  http-reuse never\n  server s {h1}")]);
    let mut cli = UnixStream::connect(p.dir.join("cli.sock")).unwrap();
    cli.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut ask = |cmd: &str| {
        cli.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let (mut out, mut buf) = (String::new(), [0; 8192]);
        while !out.ends_with("\n> ") && out != "> " {
            let n = cli.read(&mut buf).unwrap();
            assert!(n > 0, "the CLI closed: {out}");
            out.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        out
    };
    ask("prompt");
    let mut idle = p.client("never");
    idle.get("/");
    let mut held = p.client("always");
    held.send("/slow");
    p.until("always", "one in use", |r| r[USED] == 1);
    p.until("never", "one private", |r| r[OWN] == 1);
    assert!(ask("show info").contains("\nStopping: 0\n"));
    let pid = rustix::process::Pid::from_raw(i32::try_from(p.child.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::Usr1).unwrap();
    held.recv();
    drop((held, idle));
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let out = ask("show stat");
        let (a, n) = (stat_row(&out, "always"), stat_row(&out, "never"));
        if a[USED] == 0 && n[USED] == 0 && n[OWN] == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "{a:?} {n:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ask("show info").contains("\nStopping: 1\n"), "`show info` says that the process stops");
    drop(cli);
    p.child.wait().unwrap();
}

/// The requests that wait for a server are in its `qcur`.
#[test]
fn requests_queued_on_a_server() {
    let p = start(1, &[("always", "  timeout queue 5s\n  cookie K\n  server s {h1} cookie s maxconn 1")]);
    let ask = |c: &mut Client| c.0.write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\nCookie: K=s\r\n\r\n").unwrap();
    let qcur = || p.cli("show stat always 4 -1").lines().find_map(|l| l.strip_prefix("always,s,").map(|l| l.split(',').next().unwrap().to_string())).unwrap();
    let mut c: Vec<Client> = (0..3).map(|_| p.client("always")).collect();
    c.iter_mut().for_each(ask);
    let deadline = Instant::now() + Duration::from_millis(700);
    while qcur() != "2" {
        assert!(Instant::now() < deadline, "qcur {}", qcur());
        std::thread::sleep(Duration::from_millis(10));
    }
    c.iter_mut().for_each(Client::recv);
    assert_eq!(qcur(), "0");
}

/// The other ways to read the same: `show stat typed`, `json`, and the Prometheus exporter.
#[test]
fn typed_json_and_prometheus_say_the_same() {
    // (The reference binary is built without the exporter.)
    let exporter = if oracle().is_none() { "  http-request use-service prometheus-exporter" } else { "" };
    let p = start(1, &[("always", "  http-reuse always\n  server s {h1}"), ("prom", exporter)]);
    let mut c = p.client("always");
    c.get("/");
    c.get("/");
    p.until("always", "one safe", |r| r[..4] == [1, 0, 1, 0]);
    let typed = p.cli("show stat always 4 -1 typed");
    let json = p.cli("show stat always 4 -1 json");
    let mut s = p.client("prom");
    s.0.write_all(b"GET /metrics?scope=server HTTP/1.0\r\n\r\n").unwrap();
    let mut prom = String::new();
    s.0.read_to_string(&mut prom).unwrap();
    for (col, metric, v) in [
        ("srv_icur", "idle_connections_current", 1),
        ("idle_conn_cur", "unsafe_idle_connections_current", 0),
        ("safe_conn_cur", "safe_idle_connections_current", 1),
        ("used_conn_cur", "used_connections_current", 0),
        ("need_conn_est", "need_connections_current", 1),
        ("priv_idle_cur", "private_idle_connections_current", 0),
    ] {
        assert!(typed.lines().any(|l| l.contains(&format!(".{col}.")) && l.ends_with(&format!(":{v}"))), "{col} {v} in {typed}");
        let at = json.find(&format!("\"name\":\"{col}\"")).unwrap_or_else(|| panic!("{col} in {json}"));
        let value = json[at..].split("\"value\":").nth(2).or_else(|| json[at..].split("\"value\":").nth(1)).unwrap();
        assert!(value.trim_start_matches(|c: char| !c.is_ascii_digit()).starts_with(&v.to_string()), "{col} {v}: {value}");
        let line = format!("haproxy_server_{metric}{{proxy=\"always\",server=\"s\"}} {v}\n");
        assert!(prom.contains(&line) || oracle().is_some(), "{line} in {prom}");
    }
}
