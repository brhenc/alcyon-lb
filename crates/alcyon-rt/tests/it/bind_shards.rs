// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! `bind ... thread <set> shards <n>|by-thread|by-group` in a running process (T736): which
//! threads answer on each address, and on how many sockets. What the words mean is
//! `alcyon-config`'s `bind_threads`.
//!
//! `T281_ORACLE=/path/to/haproxy` runs them against HAProxy (3.6-dev1: all pass; without QUIC
//! support the QUIC row is skipped).

use crate::common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const DEFAULTS: &str = "defaults\n mode http\n timeout connect 5s\n timeout client 5s\n timeout server 5s\n";
/// Answers with the number of the thread, from 0.
const THREAD: &str = " http-request return status 200 content-type text/plain lf-string %[thread]\n";

fn oracle() -> bool {
    std::env::var_os("T281_ORACLE").is_some()
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn check(dir: &Path, cfg: &str) -> Output {
    let file = dir.join("check.cfg");
    std::fs::write(&file, cfg).expect("config");
    Command::new(bin()).arg("-c").arg("-f").arg(&file).stdin(Stdio::null()).output().expect("run")
}

struct Proxy {
    child: common::Alcyon,
    sock: std::path::PathBuf,
    log: std::path::PathBuf,
}

/// Starts 8 threads in 2 groups with `sections`; `args` for a reload.
fn start(dir: &Path, name: &str, global: &str, sections: &str, args: &[&str]) -> Proxy {
    let (file, sock, log) = (dir.join(format!("{name}.cfg")), dir.join(format!("{name}.sock")), dir.join(format!("{name}.log")));
    let cfg = format!("global\n nbthread 8\n thread-groups 2\n stats socket {} level admin expose-fd listeners\n{global}{DEFAULTS}{sections}", sock.display());
    std::fs::write(&file, &cfg).expect("config");
    let out = std::fs::File::create(&log).expect("log");
    let child = Command::new(bin())
        .arg("-db")
        .arg("-f")
        .arg(&file)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(out)
        .spawn()
        .expect("start");
    let p = Proxy { child: common::Alcyon(child), sock, log };
    assert!(common::wait_config(&cfg), "{}", std::fs::read_to_string(&p.log).unwrap_or_default());
    p
}

impl Proxy {
    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(&self.sock).expect("cli");
        s.write_all(format!("{cmd}\n").as_bytes()).expect("cli");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("cli");
        out
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).expect("log")
    }

    fn signal(&self, sig: rustix::process::Signal) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).expect("pid")).expect("pid");
        rustix::process::kill_process(pid, sig).expect("signal");
    }
}

/// The thread, from 1, that answers a request on `s`.
fn ask(mut s: impl Read + Write) -> Option<usize> {
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let (_, body) = out.split_once("\r\n\r\n")?;
    body.trim().parse::<usize>().ok().map(|n| n + 1)
}

fn dial(addr: SocketAddr) -> Option<TcpStream> {
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    Some(s)
}

/// The threads that answer `n` connections made at once to `addr`; every one is answered.
fn threads(addr: SocketAddr, n: usize) -> BTreeSet<usize> {
    let open: Vec<TcpStream> = (0..n).map(|_| dial(addr).expect("connect")).collect();
    open.into_iter().map(|s| ask(s).expect("an answer")).collect()
}

/// Whether the system spreads the connections of a port over the sockets bound to it. Where it
/// does not, a line has one socket, which all its threads poll.
const SPREADS: bool = cfg!(any(target_os = "linux", target_os = "freebsd"));

/// The sockets of a line that asks for `n`.
fn sockets_of(n: usize) -> usize {
    if SPREADS { n } else { 1 }
}

/// The listening sockets on `addr`: a line each in `/proc/net/tcp`, however many threads poll it.
#[cfg(target_os = "linux")]
fn sockets(addr: SocketAddr) -> usize {
    let want = format!(":{:04X}", addr.port());
    let table = std::fs::read_to_string("/proc/net/tcp").expect("/proc/net/tcp");
    table.lines().filter(|l| l.split_whitespace().nth(1).is_some_and(|a| a.ends_with(&want)) && l.split_whitespace().nth(3) == Some("0A")).count()
}
#[cfg(not(target_os = "linux"))]
fn sockets(addr: SocketAddr) -> usize {
    let out = Command::new("netstat").args(["-an", "-f", "inet"]).output().expect("netstat");
    let want = format!("{}.{}", addr.ip(), addr.port());
    let table = String::from_utf8_lossy(&out.stdout);
    table.lines().filter(|l| l.trim_end().ends_with("LISTEN") && l.split_whitespace().nth(3) == Some(&want)).count()
}

fn until(mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// Waits until `addr` has the sockets of a line that asks for `n`: the start opens them one after
/// the other, and the proxy answers from the first on.
fn has_sockets_of(addr: SocketAddr, n: usize) {
    assert!(until(|| sockets(addr) == sockets_of(n)), "{addr}: {} sockets, not {}", sockets(addr), sockets_of(n));
}

fn set(of: &[usize]) -> BTreeSet<usize> {
    of.iter().copied().collect()
}

#[test]
fn only_the_threads_of_a_line_answer_on_its_sockets() {
    let dir = tempfile::tempdir().expect("dir");
    // The words, how many sockets, and who answers.
    let rows: [(&str, usize, &[usize]); 7] = [
        ("thread 3 shards 1", 1, &[3]),
        ("thread 2/all shards by-thread", 4, &[5, 6, 7, 8]),
        ("thread odd shards by-group", 2, &[1, 3, 5, 7]),
        ("thread 2/1-3 shards 1", 1, &[5, 6, 7]),
        ("shards 3", 3, &[1, 2, 3, 4, 5, 6, 7, 8]),
        ("shards by-thread", 8, &[1, 2, 3, 4, 5, 6, 7, 8]),
        ("thread 1-2 shards 8", 2, &[1, 2]),
    ];
    let addrs: Vec<SocketAddr> = rows.iter().map(|_| common::reserve_addr()).collect();
    let sections: String = rows.iter().zip(&addrs).enumerate().map(|(i, ((w, ..), a))| format!("frontend f{i}\n bind {a} {w}\n{THREAD}")).collect();
    let _p = start(dir.path(), "a", "", &sections, &[]);
    for ((words, count, on), addr) in rows.iter().zip(&addrs) {
        has_sockets_of(*addr, *count);
        let got = threads(*addr, 100);
        assert!(got.is_subset(&set(on)), "{words}: {got:?}");
        if SPREADS && *count == on.len() {
            // The kernel spreads connections over sockets.
            assert_eq!(got, set(on), "{words}");
        }
    }
}

#[test]
#[cfg_attr(not(any(target_os = "linux", target_os = "freebsd")), ignore = "one socket takes every connection of the address there")]
fn two_lines_of_one_address_have_their_own_threads() {
    let dir = tempfile::tempdir().expect("dir");
    let a = common::reserve_addr();
    let sections = format!("frontend f\n bind {a} thread 2 shards 1 name two\n bind {a} thread 7 shards 1 name seven\n http-request return status 200 content-type text/plain lf-string %[thread] if {{ so_name two }} {{ thread 1 }} or {{ so_name seven }} {{ thread 6 }}\n http-request deny\n");
    let _p = start(dir.path(), "a", "", &sections, &[]);
    has_sockets_of(a, 2);
    assert_eq!(threads(a, 60), set(&[2, 7]));
}

#[test]
fn the_default_of_every_line_can_be_set() {
    let dir = tempfile::tempdir().expect("dir");
    for (how, count) in [("by-process", 1), ("by-group", 2), ("by-thread", 8)] {
        let (a, b) = (common::reserve_addr(), common::reserve_addr());
        let sections = format!("frontend f\n bind {a}\n bind {b} shards 5\n{THREAD}");
        let p = start(dir.path(), how, &format!(" tune.listener.default-shards {how}\n"), &sections, &[]);
        has_sockets_of(a, count);
        has_sockets_of(b, 5);
        threads(a, 20);
        drop(p);
    }
}

#[test]
fn a_unix_socket_is_polled_by_the_threads_of_its_line() {
    let dir = tempfile::tempdir().expect("dir");
    let (path, abns, tcp) = (dir.path().join("f.sock"), format!("alcyon-t736-{}", std::process::id()), common::reserve_addr());
    // Abstract names are Linux's.
    let x = if cfg!(target_os = "linux") { format!("frontend x\n bind abns@{abns} thread 4 shards 2\n{THREAD}") } else { String::new() };
    let sections = format!("frontend u\n bind unix@{} thread 2/2-3\n{THREAD}{x}frontend f\n bind {tcp}\n{THREAD}", path.display());
    let _p = start(dir.path(), "a", "", &sections, &[]);
    let by_path = |_| ask(UnixStream::connect(&path).expect("connect")).expect("an answer");
    let got: BTreeSet<usize> = (0..60).map(by_path).collect();
    assert!(got.is_subset(&set(&[6, 7])), "{got:?}");
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        // `abns@` names fill the whole address.
        let name = std::os::unix::net::SocketAddr::from_abstract_name(format!("{abns:\0<107}").as_bytes()).expect("name");
        let got: BTreeSet<usize> = (0..20).map(|_| ask(UnixStream::connect_addr(&name).expect("connect")).expect("an answer")).collect();
        assert_eq!(got, set(&[4]));
    }
}

#[test]
fn a_reload_keeps_every_socket_whoever_listens_now() {
    let dir = tempfile::tempdir().expect("dir");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let sections = |wa: &str, wb: &str| format!("frontend f\n bind {a} {wa}\n{THREAD}frontend g\n bind {b} {wb}\n{THREAD}");
    let old = start(dir.path(), "old", "", &sections("shards by-thread", "thread 1-4 shards 2"), &[]);
    has_sockets_of(a, 8);
    has_sockets_of(b, 2);
    // Connections the old process has not taken yet are in the sockets' queues.
    old.signal(rustix::process::Signal::Stop);
    let waiting: Vec<TcpStream> = (0..80).map(|_| dial(a).expect("connect")).collect();
    let waiting_b: Vec<TcpStream> = (0..20).map(|_| dial(b).expect("connect")).collect();
    old.signal(rustix::process::Signal::Cont);
    let sock = old.sock.display().to_string();
    let new = start(dir.path(), "new", "", &sections("thread 5-6 shards 1", "thread 8"), &["-x", &sock, "-sf", &old.child.id().to_string()]);
    for s in waiting.into_iter().chain(waiting_b) {
        assert!(ask(s).is_some(), "a connection was lost: {}", new.log());
    }
    let mut old = old;
    assert!(until(|| old.child.try_wait().expect("wait").is_some()), "the old process left");
    if !oracle() {
        // HAProxy takes one for each shard and closes the others.
        assert_eq!((sockets(a), sockets(b)), (sockets_of(8), sockets_of(2)));
    }
    let got = threads(a, 100);
    assert!(got.is_subset(&set(&[5, 6])), "{got:?}");
    assert_eq!(threads(b, 40), set(&[8]));
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "only Linux stops a socket from listening and starts it again")]
fn a_shared_socket_pauses_and_resumes_for_all_its_threads() {
    let dir = tempfile::tempdir().expect("dir");
    let a = common::reserve_addr();
    let p = start(dir.path(), "a", "", &format!("frontend f\n bind {a} thread 3-6 shards 1\n{THREAD}"), &[]);
    for _ in 0..5 {
        assert_eq!(p.cli("disable frontend f").trim(), "");
        assert!(until(|| sockets(a) == 0));
        assert!(TcpStream::connect(a).is_err());
        assert_eq!(p.cli("enable frontend f").trim(), "");
        assert!(until(|| sockets(a) == 1));
        assert!(until(|| dial(a).and_then(ask).is_some()));
    }
    assert!(until(|| threads(a, 40).len() > 1), "more than one thread polls it again");
    // Thread 1 has no listener, and says it all the same.
    p.signal(rustix::process::Signal::Ttou);
    assert!(until(|| p.log().contains("Paused frontend f.")), "{}", p.log());
    p.signal(rustix::process::Signal::Ttin);
    assert!(until(|| p.log().contains("Resumed frontend f.")), "{}", p.log());
    assert!(until(|| dial(a).and_then(ask).is_some()));
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "only Linux stops a socket from listening and starts it again")]
fn a_disabled_frontend_does_not_slow_the_others_after_a_limit() {
    let dir = tempfile::tempdir().expect("dir");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let sections = format!("frontend off\n bind {a} thread 1\n{THREAD}frontend on\n bind {b} thread 1\n{THREAD}");
    let p = start(dir.path(), "a", " maxconn 1\n", &sections, &[]);
    p.cli("disable frontend off");
    assert!(until(|| sockets(a) == 0));
    // `global maxconn` reached, a second client waiting, and room again.
    for _ in 0..3 {
        let held = dial(b).expect("connect");
        let next = dial(b).expect("connect");
        std::thread::sleep(Duration::from_millis(20));
        assert!(ask(held).is_some());
        assert!(ask(next).is_some());
    }
    let begin = Instant::now();
    for _ in 0..20 {
        assert!(dial(b).and_then(ask).is_some());
    }
    assert!(begin.elapsed() < Duration::from_millis(900), "20 requests took {:?}", begin.elapsed());
    let before = common::cpu_ticks(p.child.id());
    std::thread::sleep(Duration::from_millis(500));
    assert!(common::cpu_ticks(p.child.id()) - before < 20, "a socket that does not listen is polled");
}

/// The threads that answer over HTTP/3, one connection each.
#[test]
fn a_quic_bind_is_served_by_its_threads() {
    if oracle() {
        return;
    }
    let dir = tempfile::tempdir().expect("dir");
    let (quic, tcp) = (common::reserve_addr(), common::reserve_addr());
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("certificate");
    let pem = dir.path().join("c.pem");
    std::fs::write(&pem, format!("{}{}", key.cert.pem(), key.key_pair.serialize_pem())).expect("pem");
    let sections = format!("frontend q\n bind quic4@{quic} ssl crt {} alpn h3 thread 2/1-2 shards 1\n{THREAD}frontend f\n bind {tcp}\n{THREAD}", pem.display());
    let p = start(dir.path(), "a", "", &sections, &[]);
    assert!(p.log().contains("'shards' is ignored on a QUIC 'bind'"), "{}", p.log());
    let clients: Vec<_> = (0..24)
        .map(|_| {
            Command::new("curl")
                .args(["-sS", "--http3-only", "-k", "--max-time", "10", &format!("https://{quic}/")])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("curl")
        })
        .collect();
    let mut got = BTreeSet::new();
    for c in clients {
        let out = c.wait_with_output().expect("curl");
        let body = String::from_utf8_lossy(&out.stdout).trim().parse::<usize>();
        got.insert(body.unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr))) + 1);
    }
    assert_eq!(got, set(&[5, 6]));
}

#[test]
fn the_messages_are_haproxys() {
    let dir = tempfile::tempdir().expect("dir");
    let cfg = |binds: &str| format!("global\n nbthread 8\n thread-groups 2\n{DEFAULTS}frontend f\n{binds}{THREAD}");
    let lines = |out: &Output, what: &str| -> Vec<String> {
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        let file = dir.path().join("check.cfg").display().to_string();
        text.lines().filter(|l| l.starts_with(what)).map(|l| l.split_once(") : ").expect("line").1.replace(&file, "F")).collect()
    };
    // Every line is reported, and nothing after them.
    let out = check(dir.path(), &cfg(" bind 127.0.0.1:1 thread 9\n bind 127.0.0.1:2\n bind 127.0.0.1:3 thread 3/1\n"));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        lines(&out, "[ALERT]"),
        [
            "frontend 'f': 'thread' directive only references non-existing threads in 'bind 127.0.0.1:1' at [F:10].",
            "frontend 'f': 'thread' directive references non-existing thread group 3 in 'bind 127.0.0.1:3' at [F:12].",
        ]
    );
    let out = check(dir.path(), &cfg(" bind unix@/tmp/alcyon-t736.sock shards 2\n"));
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(lines(&out, "[WARNING]"), ["[F:10]: Disabling sharding for listener in frontend 'f' because SO_REUSEPORT is disabled for unix_stream protocol."]);
    // Not a word of a `server` line.
    let out = check(dir.path(), &format!("{DEFAULTS}backend b\n server s 127.0.0.1:1 shards 2\n"));
    assert_eq!(out.status.code(), Some(1));
}
