// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T681: a `peers` section at work. Tables kept the same between two processes, `HAProxy` or
//! not, from the start, live and after a restart; and what a peer played by the test is
//! answered. The session rules are those of `$ALCYON_REFERENCE/haproxy/haproxy` (3.6-dev1).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

const HEARTBEAT: [u8; 2] = [0, 4];
pub(super) const RESYNC_REQUEST: [u8; 2] = [0, 0];
pub(super) const RESYNC_FINISHED: [u8; 2] = [0, 1];
pub(super) const RESYNC_CONFIRM: [u8; 2] = [0, 3];

/// A process with a table `t` that `http-request` counts in by the header `x-key`.
pub(super) struct Node {
    pub(super) process: Option<common::Alcyon>,
    binary: PathBuf,
    dir: tempfile::TempDir,
    http: SocketAddr,
    table: &'static str,
}

impl Node {
    /// The peer `me` of a section of `peers`, not started.
    pub(super) fn new(binary: &Path, me: &str, peers: &[(&str, SocketAddr)]) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let http = common::reserve_addr();
        let peers: String = peers.iter().map(|(name, addr)| format!("  peer {name} {addr}\n")).collect();
        let cfg = format!(
            "global\n  stats socket {}/cli level operator\n  stats socket {}/user level user\n  localpeer {me}\n\
             defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n\
             peers mesh\n{peers}\
             frontend fe\n  bind {http}\n  http-request track-sc0 hdr(x-key) table t\n  http-request return status 200\n\
             backend t\n  stick-table type string len 32 size 10k expire 5m peers mesh store http_req_cnt,http_req_rate(1m)\n",
            dir.path().display(),
            dir.path().display()
        );
        std::fs::write(dir.path().join("cfg"), cfg).expect("cfg");
        Self { process: None, binary: binary.to_owned(), dir, http, table: "t" }
    }

    pub(super) fn edit(&self, changes: &[(&str, &str)]) {
        let cfg = self.dir.path().join("cfg");
        let mut text = std::fs::read_to_string(&cfg).expect("cfg");
        for (from, to) in changes {
            assert!(text.contains(from), "no {from:?} in {text}");
            text = text.replace(from, to);
        }
        std::fs::write(&cfg, text).expect("cfg");
    }

    /// The lines of its configuration that begin with `with`.
    pub(super) fn lines_with(&self, with: &str) -> String {
        let text = std::fs::read_to_string(self.dir.path().join("cfg")).expect("cfg");
        text.split_inclusive('\n').filter(|l| l.starts_with(with)).collect()
    }

    /// Its table is a line of the section.
    fn with_table_line(&mut self) {
        self.table = "mesh/t";
        self.edit(&[
            ("peers mesh\n", "peers mesh\n  table t type string len 32 size 10k expire 5m store gpc0,http_req_cnt,http_req_rate(1m)\n"),
            ("backend t\n  stick-table type string len 32 size 10k expire 5m peers mesh store http_req_cnt,http_req_rate(1m)\n", ""),
            (" table t\n", " table mesh/t\n"),
        ]);
    }

    pub(super) fn start(&mut self, args: &[&str]) {
        let mut command = common::alcyon_command(&self.binary);
        // It turns the master off.
        if !args.contains(&"-S") {
            command.arg("-db");
        }
        command.arg("-f").arg(self.dir.path().join("cfg")).args(args);
        let errors = std::fs::File::create(self.dir.path().join("err")).expect("err");
        self.process = Some(command.stdout(Stdio::null()).stderr(errors).spawn().map(common::Alcyon).expect("spawn"));
        assert!(common::wait_listening(self.http), "not started");
        // HAProxy listens here after its frontends; until then the file of the process before
        // refuses.
        for socket in ["cli", "user"] {
            let path = self.dir.path().join(socket);
            assert!(until(|| UnixStream::connect(&path).is_ok()), "no {socket}");
        }
    }

    fn started(binary: &Path, me: &str, peers: &[(&str, SocketAddr)]) -> Self {
        let mut node = Self::new(binary, me, peers);
        node.start(&[]);
        node
    }

    /// What the process started last wrote to its standard error.
    pub(super) fn errors(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("err")).expect("err")
    }

    /// Has it end at once. After a soft stop HAProxy waits for the peers it never reached.
    fn terminate(&self) {
        let pid = rustix::process::Pid::from_child(&self.process.as_ref().expect("started").0);
        rustix::process::kill_process(pid, rustix::process::Signal::Term).expect("kill");
    }

    pub(super) fn count(&self, key: &str) {
        let mut s = TcpStream::connect(self.http).expect("connect");
        write!(s, "GET / HTTP/1.1\r\nhost: h\r\nx-key: {key}\r\nconnection: close\r\n\r\n").expect("request");
        let mut answer = String::new();
        s.read_to_string(&mut answer).expect("answer");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }

    pub(super) fn try_cli(&self, command: &str) -> Option<String> {
        // Any level may see the peers, not the entries of a table.
        let socket = if command.starts_with("show peers") { "user" } else { "cli" };
        let mut s = UnixStream::connect(self.dir.path().join(socket)).ok()?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        writeln!(s, "{command}").ok()?;
        let mut answer = String::new();
        s.read_to_string(&mut answer).ok()?;
        Some(answer)
    }

    pub(super) fn cli(&self, command: &str) -> String {
        // Any level may see the peers, not the entries of a table.
        let socket = if command.starts_with("show peers") { "user" } else { "cli" };
        let mut s = UnixStream::connect(self.dir.path().join(socket)).expect("cli");
        writeln!(s, "{command}").expect("command");
        let mut answer = String::new();
        s.read_to_string(&mut answer).expect("answer");
        answer
    }

    /// The requests counted for `key` and their rate.
    pub(super) fn counted(&self, key: &str) -> Option<(u32, u32)> {
        let table = self.cli(&format!("show table {}", self.table));
        let line = table.lines().find(|l| l.contains(&format!("key={key} ")))?;
        let value = |name: &str| line.split_whitespace().find_map(|w| w.strip_prefix(name)?.parse().ok());
        Some((value("http_req_cnt=")?, value("http_req_rate(60000)=")?))
    }

    pub(super) fn has(&self, key: &str, count: u32) {
        let shown = until(|| self.counted(key) == Some((count, count)));
        assert!(shown, "{key}: {:?}, not {count}\n{}", self.counted(key), self.cli("show peers"));
    }

    /// Waits for `show peers` to say each of `words`.
    pub(super) fn shows(&self, words: &[&str]) {
        let shown = until(|| {
            let peers = self.cli("show peers");
            words.iter().all(|w| peers.contains(w))
        });
        assert!(shown, "not {words:?}:\n{}", self.cli("show peers"));
    }
}

pub(super) fn until(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    done()
}

pub(super) fn alcyon() -> PathBuf {
    env!("CARGO_BIN_EXE_alcyon").into()
}

fn both_ways(a: &Path, b: &Path) {
    both_ways_with(a, b, |_| {});
}

/// The same with a configuration that `prepare` changed.
pub(super) fn both_ways_with(a: &Path, b: &Path, prepare: impl Fn(&Node)) {
    let peers = [("a", common::reserve_addr()), ("b", common::reserve_addr())];
    let mut a = Node::new(a, "a", &peers);
    prepare(&a);
    a.start(&[]);
    a.count("before");
    let mut b = Node::new(b, "b", &peers);
    prepare(&b);
    b.start(&[]);
    b.has("before", 1);
    b.count("before");
    a.has("before", 2);
    a.count("before");
    a.count("other");
    b.has("before", 3);
    b.has("other", 1);
    // Whoever restarts learns all from the other, also what changed meanwhile.
    b.process = None;
    a.count("meanwhile");
    b.start(&[]);
    b.has("meanwhile", 1);
    b.has("before", 3);
    a.process = None;
    b.count("meanwhile");
    a.start(&[]);
    a.has("meanwhile", 2);
    a.has("other", 1);
    b.count("other");
    a.has("other", 2);
}

#[test]
fn two_processes_keep_a_table_the_same() {
    both_ways(&alcyon(), &alcyon());
}

#[test]
fn a_table_is_the_same_as_haproxys_that_started_last() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        both_ways(&alcyon(), &haproxy);
    }
}

#[test]
fn a_table_is_the_same_as_haproxys_that_started_first() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        both_ways(&haproxy, &alcyon());
    }
}

/// The table has a line in the section; on the wire its name is `/t`, on either side.
#[test]
fn a_table_of_the_section_is_kept_the_same() {
    for (first, second) in [(Some(alcyon()), common::reference("haproxy/haproxy")), (common::reference("haproxy/haproxy"), Some(alcyon()))] {
        let (Some(first), Some(second)) = (first, second) else { continue };
        let peers = [("a", common::reserve_addr()), ("b", common::reserve_addr())];
        let [a, b] = [(first, "a"), (second, "b")].map(|(binary, me)| {
            let mut node = Node::new(&binary, me, &peers);
            node.with_table_line();
            node.start(&[]);
            node.count(me);
            node
        });
        b.has("a", 1);
        a.has("b", 1);
        b.count("a");
        a.has("a", 2);
    }
}

/// Everything that names a table finds it by `<section>/<name>`, and nothing takes it for a proxy.
#[test]
fn a_table_of_the_section_is_used_as_any_other() {
    let run = |binary: &Path| {
        let mut a = Node::new(binary, "a", &[("a", common::reserve_addr())]);
        a.with_table_line();
        a.edit(&[("level operator", "level admin")]);
        a.edit(&[(
            "http-request return status 200",
            "http-request sc-inc-gpc0(0)\n  http-request return status 200 content-type text/plain lf-string \
             \"%[hdr(x-key),table_http_req_cnt(mesh/t)] %[sc_http_req_cnt(0,mesh/t)] %[sc0_get_gpc0(mesh/t)] %[hdr(x-key),in_table(mesh/t)]\" unless { path /to }\n  \
             use_backend %[hdr(x-key)]\n  default_backend be\nbackend be\n  stick on hdr(x-key) table mesh/t\n  \
             http-request return status 200 content-type text/plain string default",
        )]);
        a.start(&[]);
        let get = |path: &str, key: &str| {
            let mut s = TcpStream::connect(a.http).expect("connect");
            write!(s, "GET {path} HTTP/1.1\r\nhost: h\r\nx-key: {key}\r\nconnection: close\r\n\r\n").expect("request");
            let mut answer = String::new();
            s.read_to_string(&mut answer).expect("answer");
            answer.split_once("\r\n\r\n").expect("head").1.to_owned()
        };
        let mut seen = vec![get("/", "k"), get("/", "k")];
        // The table is no backend, whatever a client says.
        seen.push(get("/to", "mesh/t"));
        for command in [
            "set table mesh/t key other data.gpc0 7",
            "show table mesh/t key other",
            "clear table mesh/t key k",
            "show table mesh/t data.gpc0 gt 1",
            "clear table mesh/t",
            "show table mesh/t",
            "show table t",
        ] {
            let answer = a.cli(command);
            // Neither where an entry is nor when it ends.
            let words = answer.split_whitespace().filter(|w| !["0x", "exp="].iter().any(|p| w.starts_with(p)));
            seen.push(format!("{command}: {}", words.collect::<Vec<_>>().join(" ")));
        }
        for command in ["show stat", "show servers state", "show backend", "show servers conn"] {
            assert!(!a.cli(command).contains("mesh"), "{command}");
        }
        assert!(a.cli("show table").contains("# table: mesh/t, type: string, size:10240, used:0"));
        a.terminate();
        seen
    };
    let ours = run(&alcyon());
    assert!(ours[1].starts_with("2 2 2 1"), "{ours:?}");
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        assert_eq!(ours, run(&haproxy));
    }
}

/// What `show table` says of the keys: which there are, and the shard of each.
fn shards(node: &Node, table: &str) -> std::collections::BTreeMap<String, u32> {
    let shown = node.cli(&format!("show table {table}"));
    let word = |l: &str, name: &str| l.split_whitespace().find_map(|w| w.strip_prefix(name).map(str::to_owned));
    // HAProxy prints a binary key in capitals and with its padding, Alcyon without.
    let key = |k: String| if table.ends_with("binary") { k.to_uppercase().trim_end_matches("00").to_owned() } else { k };
    shown.lines().filter_map(|l| Some((key(word(l, "key=")?), word(l, "shard=")?.parse().ok()?))).collect()
}

/// The peer that owns a key is the one HAProxy sends it to.
#[test]
fn a_key_is_in_the_shard_haproxy_puts_it_in() {
    let run = |binary: &Path| {
        let mut a = Node::new(binary, "a", &[("a", common::reserve_addr()), ("b", common::reserve_addr())]);
        let types = ["integer", "ip", "ipv6", "string len 20", "binary len 40"];
        let kind = |i: usize| types[i].split(' ').next().expect("type");
        let tables: String = types.iter().enumerate().map(|(i, t)| format!("  table {} type {t} size 1k store gpc0\n", kind(i))).collect();
        let rules: String =
            (0..types.len()).map(|i| format!("  http-request track-sc0 hdr(x-key) table mesh/{0} if {{ hdr(x-type) {0} }}\n", kind(i))).collect();
        a.edit(&[("peers mesh\n", &format!("peers mesh\n  shards 7\n{tables}")), ("  http-request track-sc0 hdr(x-key) table t\n", &rules)]);
        a.start(&[]);
        let mut s = TcpStream::connect(a.http).expect("connect");
        for n in 0..60u32 {
            for i in 0..types.len() {
                let key = match i {
                    0 => n.wrapping_mul(98_765_431).to_string(),
                    1 => std::net::Ipv4Addr::from(n.wrapping_mul(98_765_431)).to_string(),
                    2 => format!("2001:db8::{n:x}"),
                    // Some are cut, some are padded.
                    _ => format!("{n}-{}", "k".repeat(n as usize % 30)),
                };
                write!(s, "GET / HTTP/1.1\r\nhost: h\r\nx-type: {}\r\nx-key: {key}\r\n\r\n", kind(i)).expect("request");
                let mut answer = Vec::new();
                while !answer.ends_with(b"\r\n\r\n") {
                    let mut buf = [0; 512];
                    let n = s.read(&mut buf).expect("answer");
                    assert!(n > 0, "closed");
                    answer.extend(&buf[..n]);
                }
            }
        }
        drop(s);
        let all = (0..types.len()).map(|i| shards(&a, &format!("mesh/{}", kind(i)))).collect::<Vec<_>>();
        a.terminate();
        all
    };
    let ours = run(&alcyon());
    for keys in &ours {
        assert!(keys.len() > 50 && (1..=7).all(|s| keys.values().any(|v| *v == s)), "{keys:?}");
    }
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        assert_eq!(ours, run(&haproxy));
    }
}

/// `a` shares its table out to `b` and `c`; and learns it from both, as neither has all of it.
fn shared_out(a: &Path, others: &Path) {
    let [at_a, at_b, at_c] = [(); 3].map(|()| common::reserve_addr());
    let mut a = Node::new(a, "a", &[("a", at_a), ("b", at_b), ("c", at_c)]);
    a.edit(&[
        ("peers mesh\n", "peers mesh\n  shards 2\n"),
        (&format!("peer b {at_b}"), &format!("peer b {at_b} shard 1")),
        (&format!("peer c {at_c}"), &format!("peer c {at_c} shard 2")),
    ]);
    a.start(&[]);
    let mut b = Node::started(others, "b", &[("a", at_a), ("b", at_b)]);
    let c = Node::started(others, "c", &[("a", at_a), ("c", at_c)]);
    (0..20).for_each(|n| a.count(&format!("k{n}")));
    let all = shards(&a, "t");
    let of = |shard: u32| all.iter().filter(|(_, s)| **s == shard).map(|(k, _)| k.clone()).collect::<Vec<_>>();
    assert!(all.len() == 20 && of(1).len() > 3 && of(2).len() > 3, "{all:?}");
    let keys = |n: &Node| shards(n, "t").into_keys().collect::<Vec<_>>();
    let check = |b: &Node| {
        assert!(until(|| keys(b) == of(1) && keys(&c) == of(2)), "{:?} {:?} of {all:?}", keys(b), keys(&c));
    };
    check(&b);
    // A lesson is only the peer's part too.
    b.process = None;
    b.start(&[]);
    check(&b);
    a.process = None;
    a.start(&[]);
    assert!(until(|| shards(&a, "t") == all), "{:?} of {all:?}\n{}", shards(&a, "t"), a.cli("show peers"));
    check(&b);
}

#[test]
fn a_peer_gets_the_keys_of_its_shard() {
    shared_out(&alcyon(), &alcyon());
}

#[test]
fn a_peer_gets_the_keys_of_its_shard_to_and_from_haproxy() {
    let Some(haproxy) = common::reference("haproxy/haproxy") else { return };
    shared_out(&alcyon(), &haproxy);
    shared_out(&haproxy, &alcyon());
}

/// Without `len` a string key has 31 characters, the 32nd byte is its end. With one more on
/// either side the two take the table for another one, and exchange nothing.
#[test]
fn keys_are_as_long_as_haproxys_when_nothing_says_how_long() {
    let Some(haproxy) = common::reference("haproxy/haproxy") else { return };
    let peers = [("a", common::reserve_addr()), ("b", common::reserve_addr())];
    let [a, b] = [(alcyon(), "a"), (haproxy, "b")].map(|(binary, me)| {
        let mut node = Node::new(&binary, me, &peers);
        let cfg = node.dir.path().join("cfg");
        let text = std::fs::read_to_string(&cfg).expect("cfg").replace(" len 32", "").replace(" expire 5m", "");
        std::fs::write(&cfg, text).expect("cfg");
        node.start(&[]);
        node
    });
    let long = "0123456789".repeat(4);
    a.count(&long);
    for node in [&a, &b] {
        node.has(&long[..31], 1);
    }
    b.count(&long);
    b.count("short");
    a.has(&long[..31], 2);
    a.has("short", 1);
}

fn is_update(m: &[u8]) -> bool {
    m[0] == 10 && matches!(m[1], 128 | 129 | 133 | 134)
}

/// The test's end of a session.
pub(super) struct Played {
    pub(super) sock: TcpStream,
    got: Vec<u8>,
}

impl Played {
    fn new(sock: TcpStream) -> Self {
        sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
        Self { sock, got: Vec::new() }
    }

    pub(super) fn connect(to: SocketAddr, hello: &str) -> Self {
        assert!(common::wait_listening(to));
        let mut p = Self::new(TcpStream::connect(to).expect("connect"));
        p.sock.write_all(hello.as_bytes()).expect("hello");
        p
    }

    /// Waits for the process to connect and to say hello.
    pub(super) fn accept(listener: &TcpListener) -> (Self, String) {
        listener.set_nonblocking(true).expect("nonblocking");
        let mut came = None;
        until(|| {
            came = listener.accept().ok();
            came.is_some()
        });
        let sock = came.expect("nobody connected").0;
        sock.set_nonblocking(false).expect("blocking");
        let mut p = Self::new(sock);
        let hello = [p.line(), p.line(), p.line()].join("|");
        (p, hello)
    }

    fn more(&mut self) -> bool {
        let mut buf = [0; 4096];
        let n = self.sock.read(&mut buf).unwrap_or(0);
        self.got.extend(&buf[..n]);
        n > 0
    }

    pub(super) fn line(&mut self) -> String {
        loop {
            if let Some(end) = self.got.iter().position(|&b| b == b'\n') {
                let line = String::from_utf8(self.got.drain(..=end).collect()).expect("text");
                return line.trim_end().to_owned();
            }
            if !self.more() {
                return "<closed>".to_owned();
            }
        }
    }

    /// The next message: class and type of a control message, all of another.
    pub(super) fn message(&mut self) -> Option<Vec<u8>> {
        loop {
            match *self.got {
                [class, _, ..] if class < 10 => return Some(self.got.drain(..2).collect()),
                // The lengths here are all below 240: one byte.
                [_, _, n, ..] if self.got.len() >= 3 + usize::from(n) => return Some(self.got.drain(..3 + usize::from(n)).collect()),
                _ => {}
            }
            if !self.more() {
                return None;
            }
        }
    }

    pub(super) fn wait_for(&mut self, wanted: &[u8]) {
        while let Some(m) = self.message() {
            if m == wanted {
                return;
            }
        }
        panic!("closed before {wanted:?}");
    }

    pub(super) fn is_closed(&mut self) -> bool {
        while self.more() {}
        true
    }
}

/// A process that is `a`, and where its peer `b` is.
pub(super) fn against_the_test() -> (Node, SocketAddr, TcpListener) {
    let (at, b) = (common::reserve_addr(), common::reserve_addr());
    let listener = TcpListener::bind(b).expect("bind");
    (Node::started(&alcyon(), "a", &[("a", at), ("b", b)]), at, listener)
}

#[test]
fn a_hello_is_answered_as_haproxy_does() {
    let (_a, at, _b) = against_the_test();
    for (hello, status) in [
        ("GET / HTTP/1.1\n", "501"),
        ("HAProxyS 3.0\n", "502"),
        ("HAProxyS 2.1\nc\n", "503"),
        ("HAProxyS 2.1\na\nc 1 1\n", "504"),
        ("HAProxyS 2.1\na\na 1 1\n", "200"),
        ("HAProxyS 2.1\na\nb 1 1\n", "200"),
    ] {
        assert_eq!(Played::connect(at, hello).line(), status, "{hello:?}");
    }
    // In pieces, with a first message right behind it.
    let mut p = Played::connect(at, "HAProxyS 2");
    for piece in [&b".1\na"[..], b"\nb 1", b" 1\n\0\0"] {
        std::thread::sleep(Duration::from_millis(30));
        p.sock.write_all(piece).expect("piece");
    }
    assert_eq!(p.line(), "200");
    // `resync partial`: this process was not taught either.
    p.wait_for(&[0, 2]);
    // One that never ends, and one that ends before it is whole.
    assert_eq!(Played::connect(at, &"x".repeat(4096)).line(), "<closed>");
    let p = Played::connect(at, "HAProxyS 2.1\n");
    p.sock.shutdown(std::net::Shutdown::Write).expect("shutdown");
    assert_eq!({ p }.line(), "<closed>");
}

#[test]
fn the_process_connects_learns_and_teaches() {
    let (a, _, b) = against_the_test();
    let (mut p, hello) = Played::accept(&b);
    let pid = a.process.as_ref().expect("started").0.id();
    assert_eq!(hello, format!("HAProxyS 2.1|b|a {pid} 1"));
    p.sock.write_all(b"200\n").expect("status");
    p.wait_for(&RESYNC_REQUEST);
    a.shows(&["id=b(remote,active)", "learn_state=PROCESSING", "last_status=ESTA", "resync=FROMREMOTE"]);
    p.sock.write_all(&RESYNC_FINISHED).expect("lesson");
    p.wait_for(&RESYNC_CONFIRM);
    a.shows(&["resync=FINISHED resync_timeout=<NEVER>", "learn_state=NOTASSIGNED"]);
    a.count("k");
    // The definition of the table, then the entry.
    while p.message().expect("open")[..2] != [10, 128] {}
    // The table's number, as its sender gave it, and the update's.
    p.sock.write_all(&[10, 132, 5, 1, 0, 0, 0, 1]).expect("ack");
    a.shows(&["last_acked=1 last_pushed="]);
    p.sock.write_all(&RESYNC_REQUEST).expect("request");
    p.wait_for(&RESYNC_FINISHED);
    a.shows(&["teach_state=PROCESSING"]);
    p.sock.write_all(&RESYNC_CONFIRM).expect("confirm");
    a.shows(&["teach_state=NONE"]);
    p.sock.write_all(&HEARTBEAT).expect("heartbeat");
    p.wait_for(&HEARTBEAT);
    a.shows(&["tx_hbt=1 rx_hbt=1"]);
    // Nonsense ends the session, and the process says so.
    p.sock.write_all(&[255, 0]).expect("nonsense");
    p.wait_for(&[1, 0]);
    assert!(p.is_closed());
    a.shows(&["proto_err=1"]);
}

#[test]
fn a_peer_that_is_not_there_or_refuses_is_tried_again() {
    let (a, _, b) = against_the_test();
    let (mut p, _) = Played::accept(&b);
    p.sock.write_all(b"502\n").expect("status");
    assert!(p.is_closed());
    a.shows(&["last_status=VERS"]);
    let (p, hello) = Played::accept(&b);
    assert!(hello.starts_with("HAProxyS 2.0|"), "{hello}");
    drop(b);
    // Closed without an answer, then nobody listens.
    p.sock.shutdown(std::net::Shutdown::Both).expect("shutdown");
    a.shows(&["new_conn=3", "last_status=CONN", "id=b(remote,inactive)"]);
}

#[test]
fn the_last_session_counts_and_a_silent_one_ends() {
    let (a, at, b) = against_the_test();
    let (mut first, _) = Played::accept(&b);
    first.sock.write_all(b"200\n").expect("status");
    first.wait_for(&RESYNC_REQUEST);
    let mut second = Played::connect(at, "HAProxyS 2.1\na\nb 1 1\n");
    assert_eq!(second.line(), "200");
    assert!(first.is_closed());
    second.wait_for(&RESYNC_REQUEST);
    a.shows(&["coll=1", "id=b(remote,active)"]);
    // Nothing is said for more than 5 seconds.
    let since = Instant::now();
    assert!(second.is_closed());
    assert!(since.elapsed() > Duration::from_secs(5), "{:?}", since.elapsed());
    a.shows(&["no_hbt=1"]);
}

#[test]
fn a_process_that_takes_over_learns_before_it_sends() {
    let (at, addr) = (common::reserve_addr(), common::reserve_addr());
    let b = TcpListener::bind(addr).expect("bind");
    let mut a = Node::new(&alcyon(), "a", &[("a", at), ("b", addr)]);
    // The process it replaces is already gone.
    let mut gone = std::process::Command::new("true").spawn().expect("true");
    gone.wait().expect("true");
    let since = Instant::now();
    a.start(&["-sf", &gone.id().to_string()]);
    a.shows(&["resync=FROMLOCAL"]);
    a.count("k");
    let (mut p, _) = Played::accept(&b);
    p.sock.write_all(b"200\n").expect("status");
    loop {
        let m = p.message().expect("open");
        assert!(m[0] < 10, "sent before it learned: {m:?}");
        if m == RESYNC_REQUEST {
            break;
        }
        // Not to be taken for dead meanwhile.
        p.sock.write_all(&HEARTBEAT).expect("heartbeat");
    }
    assert!(since.elapsed() > Duration::from_secs(4), "the one before was not waited for");
    p.sock.write_all(&RESYNC_FINISHED).expect("lesson");
    while p.message().expect("open")[..2] != [10, 128] {}
}

#[test]
fn show_peers_shows_one_section_or_all() {
    let (a, _, _b) = against_the_test();
    let all = a.cli("show peers");
    assert!(all.starts_with("id=mesh disabled=0 resync="), "{all}");
    for args in ["mesh", "dict", "dict mesh", "- mesh"] {
        assert_eq!(a.cli(&format!("show peers {args}")).lines().count(), all.lines().count(), "{args}");
    }
    for args in ["none", "- dict", "dict none"] {
        assert_eq!(a.cli(&format!("show peers {args}")).trim_end(), "No such peers", "{args}");
    }
}

#[test]
fn the_command_line_says_which_peer_the_process_is() {
    let (at, addr) = (common::reserve_addr(), common::reserve_addr());
    let b = TcpListener::bind(addr).expect("bind");
    // `-L` wins over `localpeer`, which is another one here.
    let mut a = Node::new(&alcyon(), "z", &[("a", at), ("b", addr)]);
    a.start(&["-L", "a"]);
    let (_p, hello) = Played::accept(&b);
    assert!(hello.starts_with("HAProxyS 2.1|b|a "), "{hello}");
    let run = |args: &[&str]| common::alcyon_command(&alcyon()).arg("-f").arg(a.dir.path().join("cfg")).args(args).output().expect("run");
    let checked = run(&["-c", "-L", "a"]);
    let text = String::from_utf8_lossy(&checked.stderr).into_owned();
    assert!(checked.status.success() && text.contains("'localpeer' ignored since it is already set by using the '-L'"), "{text}");
    let bare = run(&["-L"]);
    assert_eq!(bare.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bare.stderr).contains("-L requires a peer name"));
    // The address of `b` is taken by the test: `b` does not start without its peers.
    let taken = run(&["-db", "-L", "b"]);
    let text = String::from_utf8_lossy(&taken.stderr).into_owned();
    assert!(!taken.status.success() && text.contains("peers 'mesh': cannot bind"), "{text}");
}

#[test]
fn what_a_peer_answers_is_shown() {
    for (answer, shown) in [("300", "RETR"), ("501", "PROT"), ("503", "NAME"), ("504", "UNKN")] {
        let (a, _, b) = against_the_test();
        let (mut p, _) = Played::accept(&b);
        p.sock.write_all(format!("{answer}\n").as_bytes()).expect("status");
        a.shows(&[&format!("last_status={shown}")]);
    }
    // An answer without an end is none.
    let (a, _, b) = against_the_test();
    let (mut p, _) = Played::accept(&b);
    let _ = p.sock.write_all(&[b'2'; 40_000]);
    assert!(p.is_closed());
    a.shows(&["id=b(remote,inactive)"]);
}

#[test]
fn sections_are_apart_and_one_cannot_reach_its_peer() {
    let mut a = Node::new(&alcyon(), "a", &[("a", common::reserve_addr()), ("b", common::reserve_addr())]);
    let path = a.dir.path().join("cfg");
    let more = format!(
        "peers other\n  peer a {}\n  peer c 255.255.255.255:9\nbackend u\n  stick-table type ip size 10 peers other store gpc0\n",
        common::reserve_addr()
    );
    let text = std::fs::read_to_string(&path).expect("cfg") + &more;
    std::fs::write(&path, text).expect("cfg");
    a.start(&[]);
    // Refused by the system at once, and tried again later.
    a.shows(&["id=mesh ", "\n\nid=other ", "id=c(remote,inactive)", "new_conn=1"]);
    assert!(!a.cli("show peers other").contains("mesh"));
}

/// A rule tracks an entry, then the request is counted in it. The peer gets both at once: a
/// second update with the same count would undo what the peer counted after the first.
#[test]
fn a_request_after_a_quiet_time_is_one_update() {
    let (a, _, b) = against_the_test();
    let (mut p, _) = Played::accept(&b);
    p.sock.write_all(b"200\n").expect("status");
    p.wait_for(&RESYNC_REQUEST);
    p.sock.write_all(&RESYNC_FINISHED).expect("finished");
    p.wait_for(&RESYNC_CONFIRM);
    for _ in 0..40 {
        a.count("key");
        std::thread::sleep(Duration::from_millis(10));
    }
    a.count("last");
    let mut updates = 0;
    loop {
        let m = p.message().expect("open");
        updates += usize::from(is_update(&m));
        if m.windows(4).any(|w| w == b"last") {
            break;
        }
    }
    // Some room for a thread that had to wait between the two.
    assert!((41..=44).contains(&updates), "{updates} updates for 41 requests");
}

/// A table far larger than the buffers of the connection, for a peer that reads late.
#[test]
fn a_slow_peer_gets_all_and_one_that_goes_is_left() {
    use alcyon_peers::data::Value;
    use alcyon_peers::table::{write_update, Key, KeyType};
    use alcyon_peers::wire::Writer;
    let (a, _, b) = against_the_test();
    rustix::net::sockopt::set_socket_recv_buffer_size(&b, 4096).expect("buffer");
    let (mut p, _) = Played::accept(&b);
    p.sock.write_all(b"200\n").expect("status");
    p.wait_for(&RESYNC_REQUEST);
    // It sends nothing of its own before it has learned.
    p.sock.write_all(&RESYNC_FINISHED).expect("finished");
    p.wait_for(&RESYNC_CONFIRM);
    // The definition the process gives of its table serves for the lesson too.
    a.count("own");
    let define = loop {
        let m = p.message().expect("open");
        if m[..2] == [10, 130] {
            break m;
        }
    };
    let mut lesson = define;
    for n in 0..9000 {
        let mut buf = [0; 100];
        let mut w = Writer::new(&mut buf);
        let rate = Value::Rate(alcyon_peers::data::Rate { age_ms: 1, current: 1, previous: 0 });
        assert!(write_update(&mut w, Some(n + 1), None, KeyType::String, Key::Bytes(format!("{n:030}").as_bytes()), [Value::Unsigned(1), rate]));
        lesson.extend(w.written());
    }
    p.sock.write_all(&lesson).expect("lesson");
    a.has(&format!("{:030}", 8999), 1);
    for _ in 0..3 {
        p.sock.write_all(&RESYNC_REQUEST).expect("request");
    }
    std::thread::sleep(Duration::from_millis(500));
    p.sock.write_all(&HEARTBEAT).expect("heartbeat");
    let mut taught = 0;
    loop {
        let m = p.message().expect("open");
        if m == RESYNC_FINISHED {
            break;
        }
        taught += usize::from(is_update(&m));
    }
    assert!(taught >= 9001, "{taught}");
    // Gone in the middle of another.
    p.sock.write_all(&RESYNC_REQUEST).expect("request");
    std::thread::sleep(Duration::from_millis(300));
    drop(p);
    a.shows(&["id=b(remote,"]);
    let (_again, hello) = Played::accept(&b);
    assert!(hello.contains("|b|a "), "{hello}");
}

#[cfg(target_os = "linux")]
#[test]
fn the_address_of_a_section_withstands_strangers() {
    let (a, at, _b) = against_the_test();
    // Reset before it said anything.
    let s = TcpStream::connect(at).expect("connect");
    rustix::net::sockopt::set_socket_linger(&s, Some(Duration::ZERO)).expect("linger");
    drop(s);
    // Many that say nothing: the first makes room.
    let mut silent: Vec<Played> = (0..65).map(|_| Played::connect(at, "")).collect();
    assert!(silent[0].is_closed());
    drop(silent);
    // Out of descriptors for a while, once all threads have theirs: one that starts without
    // ends the process.
    let pid = rustix::process::Pid::from_child(&a.process.as_ref().expect("started").0);
    let open = || common::open_fds(pid.as_raw_nonzero().get().unsigned_abs());
    let mut before = 0;
    assert!(until(|| {
        std::thread::sleep(Duration::from_millis(200));
        std::mem::replace(&mut before, open()) == before
    }));
    let hard = rustix::process::getrlimit(rustix::process::Resource::Nofile).maximum;
    let limit = |soft| {
        let new = rustix::process::Rlimit { current: Some(soft), maximum: hard };
        rustix::process::prlimit(Some(pid), rustix::process::Resource::Nofile, new)
    };
    limit(3).expect("limit");
    let mut p = Played::connect(at, "HAProxyS 2.1\na\nb 1 1\n");
    std::thread::sleep(Duration::from_millis(100));
    limit(1000).expect("limit");
    assert_eq!(p.line(), "200");
}

/// What the lines say of the connections: a PROXY header before the hello, the largest segment,
/// and where the calls to the others come from.
#[test]
fn the_connections_are_made_as_the_lines_say() {
    let run = |binary: &Path| {
        let (at_a, at_b) = (common::reserve_addr(), common::reserve_addr());
        let mut a = Node::new(binary, "a", &[("a", at_a), ("b", at_b)]);
        a.edit(&[
            (&format!("  peer a {at_a}\n"), &format!("  default-bind accept-proxy\n  default-server source 127.0.0.3\n  bind {at_a} mss 1000\n  server a\n")),
            ("  peer b", "  server b"),
        ]);
        let b = std::net::TcpListener::bind(at_b).expect("bind");
        a.start(&[]);
        let (mut called, from) = b.accept().expect("called");
        let mut hello = [0; 12];
        called.read_exact(&mut hello).expect("hello");
        assert_eq!(&hello, b"HAProxyS 2.1");
        let said = |parts: &[&[u8]]| {
            let mut s = TcpStream::connect(at_a).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
            let segment = nix::sys::socket::getsockopt(&s, nix::sys::socket::sockopt::TcpMaxSeg).expect("mss");
            // The BSDs tell a client the interface's size, whatever the listener was given.
            assert!(segment <= 1000 || cfg!(not(target_os = "linux")), "{segment}");
            for part in parts {
                s.write_all(part).expect("hello");
                std::thread::sleep(Duration::from_millis(50));
            }
            let mut answer = [0; 4];
            match s.read(&mut answer) {
                Ok(n) => String::from_utf8_lossy(&answer[..n]).into_owned(),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => String::new(),
                Err(e) => panic!("{e}"),
            }
        };
        let hello = b"HAProxyS 2.1\na\nb 1 1\n";
        let v1: &[u8] = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n";
        let v2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0";
        let answers = [
            said(&[&[v1, hello].concat()]),
            said(&[&[v2, hello].concat()]),
            said(&[&[v1, b"what?\n\n"].concat()]),
            said(&[hello]),
        ];
        if binary == alcyon() {
            // HAProxy wants the header in one piece.
            assert_eq!(said(&[&v1[..9], &v1[9..], hello]), "200\n");
        }
        a.terminate();
        (from.ip().to_string(), answers)
    };
    let ours = run(&alcyon());
    assert_eq!(ours, ("127.0.0.3".to_owned(), ["200\n", "200\n", "501\n", ""].map(str::to_owned)));
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        assert_eq!(ours, run(&haproxy));
    }
}

impl Node {
    /// The process that takes over from this one, which is told to stop.
    fn reload(&mut self, binary: &Path) -> common::Alcyon {
        let old = self.process.take().expect("started");
        self.binary = binary.to_owned();
        self.start(&["-sf", &old.0.id().to_string()]);
        // `wait_listening` and `UnixStream::connect` inside `start` can succeed against `old`
        // before the new process binds its sockets; wait until the CLI answers from the new PID.
        let pid = format!("Pid: {}\n", self.process.as_ref().expect("started").0.id());
        assert!(until(|| self.try_cli("show info").is_some_and(|s| s.contains(&pid))), "cli still owned by old process");
        old
    }

    fn signal(&self, signal: rustix::process::Signal) {
        let pid = self.process.as_ref().expect("started").0.id();
        let pid = rustix::process::Pid::from_raw(i32::try_from(pid).expect("pid")).expect("pid");
        rustix::process::kill_process(pid, signal).expect("signal");
    }

    fn has_exited(&mut self) -> bool {
        self.process.as_mut().is_none_or(|p| p.0.try_wait().expect("wait").is_some())
    }
}

/// Nobody but the process before knows what it counted.
fn over_a_reload(old: &Path, new: &Path) {
    over_a_reload_with(old, new, |_| {});
}

pub(super) fn over_a_reload_with(old: &Path, new: &Path, prepare: impl Fn(&Node)) {
    let gone = [("a", common::reserve_addr()), ("b", common::reserve_addr())];
    let mut a = Node::new(old, "a", &gone);
    prepare(&a);
    a.start(&[]);
    for i in 0..500 {
        a.count(&format!("k{i}"));
    }
    a.count("k7");
    // `HAProxy` hands over only what it takes for complete: once it has waited for the others.
    if old != alcyon() {
        std::thread::sleep(Duration::from_secs(11));
    }
    let mut before = a.reload(new);
    a.has("k7", 2);
    a.has("k499", 1);
    assert!(until(|| before.0.try_wait().expect("wait").is_some()), "the process before is still there");
    assert_eq!(a.cli("show table t").matches("key=").count(), 500);
    a.count("k7");
    a.has("k7", 3);
}

#[test]
fn a_reload_keeps_the_tables() {
    over_a_reload(&alcyon(), &alcyon());
}

#[test]
fn haproxy_takes_the_tables_over() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        over_a_reload(&alcyon(), &haproxy);
    }
}

#[test]
fn the_tables_are_taken_over_from_haproxy() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        over_a_reload(&haproxy, &alcyon());
    }
}

/// `a` alone in its section, and a listener of the test where it listens.
fn beside_the_test() -> (Node, SocketAddr, TcpListener) {
    use rustix::net::{sockopt, AddressFamily, SocketType};
    let at = common::reserve_addr();
    let a = Node::started(&alcyon(), "a", &[("a", at)]);
    a.count("k");
    let sock = rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("socket");
    sockopt::set_socket_reuseaddr(&sock, true).expect("reuseaddr");
    sockopt::set_socket_reuseport(&sock, true).expect("reuseport");
    rustix::net::bind(&sock, &at).expect("bind");
    rustix::net::listen(&sock, 16).expect("listen");
    (a, at, sock.into())
}

#[test]
fn a_process_that_stops_teaches_until_it_is_confirmed() {
    let (mut a, _, next) = beside_the_test();
    a.signal(rustix::process::Signal::Usr1);
    let (mut p, hello) = Played::accept(&next);
    assert!(hello.starts_with("HAProxyS 2.1|a|a "), "{hello}");
    // Not now; no answer; then an end in the middle of the lesson.
    p.sock.write_all(b"300\n").expect("status");
    drop(p);
    drop(Played::accept(&next));
    let (mut p, _) = Played::accept(&next);
    p.sock.write_all(b"200\n").expect("status");
    while !matches!(p.message().expect("open")[..2], [10, 128 | 133]) {}
    drop(p);
    let (mut p, _) = Played::accept(&next);
    p.sock.write_all(b"200\n").expect("status");
    // All of it again, unasked.
    while !matches!(p.message().expect("open")[..2], [10, 128 | 133]) {}
    p.wait_for(&RESYNC_FINISHED);
    assert!(!a.has_exited(), "it did not wait for the answer");
    p.sock.write_all(&RESYNC_CONFIRM).expect("confirm");
    let since = Instant::now();
    assert!(p.is_closed());
    assert!(until(|| a.has_exited()));
    assert!(since.elapsed() < Duration::from_secs(2), "{:?}", since.elapsed());
}

#[test]
fn a_process_nobody_takes_over_from_stops_at_once() {
    for answer in [None, Some("503\n")] {
        let (mut a, _, next) = beside_the_test();
        let next = answer.map(|_| next);
        a.signal(rustix::process::Signal::Usr1);
        if let (Some(answer), Some(next)) = (answer, &next) {
            Played::accept(next).0.sock.write_all(answer.as_bytes()).expect("status");
        }
        let since = Instant::now();
        assert!(until(|| a.has_exited()));
        assert!(since.elapsed() < Duration::from_secs(3), "{:?}", since.elapsed());
    }
}

#[test]
fn what_the_process_before_knows_in_part_is_asked_of_the_others_too() {
    let (at, addr) = (common::reserve_addr(), common::reserve_addr());
    let b = TcpListener::bind(addr).expect("bind");
    let mut a = Node::new(&alcyon(), "a", &[("a", at), ("b", addr)]);
    let mut gone = std::process::Command::new("true").spawn().expect("true");
    gone.wait().expect("true");
    a.start(&["-sf", &gone.id().to_string()]);
    let mut old = Played::connect(at, "HAProxyS 2.1\na\na 1 1\n");
    assert_eq!(old.line(), "200");
    a.shows(&["id=a(local,active)", "learn_state=PROCESSING", "resync=FROMLOCAL"]);
    // One at a time.
    assert_eq!(Played::connect(at, "HAProxyS 2.1\na\na 2 1\n").line(), "300");
    // It goes and comes back: it is still the one to learn from.
    drop(old);
    a.shows(&["id=a(local,inactive)", "resync=FROMLOCAL"]);
    let mut old = Played::connect(at, "HAProxyS 2.1\na\na 1 1\n");
    assert_eq!(old.line(), "200");
    a.shows(&["learn_state=PROCESSING"]);
    old.sock.write_all(&[0, 2]).expect("partial");
    old.wait_for(&RESYNC_CONFIRM);
    let (mut p, _) = Played::accept(&b);
    p.sock.write_all(b"200\n").expect("status");
    p.wait_for(&RESYNC_REQUEST);
}

#[test]
fn a_reload_through_the_master_keeps_the_tables() {
    let mut a = Node::new(&alcyon(), "a", &[("a", common::reserve_addr())]);
    let master = a.dir.path().join("master").display().to_string();
    a.start(&["-W", "-S", &master]);
    let pid = |a: &Node| a.cli("show info").lines().find_map(|l| l.strip_prefix("Pid: ").map(str::to_owned));
    let first = pid(&a);
    a.count("k");
    a.count("k");
    a.signal(rustix::process::Signal::Usr2);
    assert!(until(|| UnixStream::connect(a.dir.path().join("user")).is_ok() && pid(&a) != first), "no new worker");
    a.has("k", 2);
    let old: u32 = first.expect("pid").parse().expect("a number");
    assert!(until(|| !common::alive(old)), "the worker before is still there");
    common::stop(&mut a.process.take().expect("started").0);
}

/// Two authorities, and a certificate of each for `peer.test`: `<n>.pem`, signed by `ca<n>.pem`.
pub(super) fn certificates() -> tempfile::TempDir {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let dir = tempfile::tempdir().expect("tempdir");
    for n in 1..3 {
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("params");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name.push(DnType::CommonName, format!("ca{n}"));
        let ca_key = KeyPair::generate().expect("key");
        let ca = ca.self_signed(&ca_key).expect("ca");
        let key = KeyPair::generate().expect("key");
        let peer = CertificateParams::new(vec!["peer.test".to_owned()]).expect("params").signed_by(&key, &ca, &ca_key).expect("sign");
        std::fs::write(dir.path().join(format!("ca{n}.pem")), ca.pem()).expect("ca");
        std::fs::write(dir.path().join(format!("{n}.pem")), format!("{}{}", peer.pem(), key.serialize_pem())).expect("pem");
    }
    dir
}

impl Node {
    /// Every session of the section is in TLS, with a certificate on both sides that the other
    /// one checks.
    pub(super) fn with_tls(&self, certificates: &tempfile::TempDir) {
        let at = certificates.path().display();
        let lines = format!(
            "peers mesh\n  default-bind ssl crt {at}/1.pem ca-file {at}/ca1.pem verify required\n  \
             default-server ssl crt {at}/1.pem ca-file {at}/ca1.pem sni str(peer.test)\n"
        );
        self.edit(&[("peers mesh\n", &lines)]);
    }
}

#[test]
fn sessions_in_tls_keep_a_table_the_same() {
    let tls = certificates();
    both_ways_with(&alcyon(), &alcyon(), |n| n.with_tls(&tls));
}

#[test]
fn sessions_in_tls_keep_a_table_the_same_as_haproxys() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        let tls = certificates();
        both_ways_with(&alcyon(), &haproxy, |n| n.with_tls(&tls));
        both_ways_with(&haproxy, &alcyon(), |n| n.with_tls(&tls));
    }
}

#[test]
fn a_reload_in_tls_keeps_the_tables() {
    let tls = certificates();
    over_a_reload_with(&alcyon(), &alcyon(), |n| n.with_tls(&tls));
}

#[test]
fn haproxy_takes_the_tables_over_in_tls() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        let tls = certificates();
        over_a_reload_with(&alcyon(), &haproxy, |n| n.with_tls(&tls));
    }
}

#[test]
fn the_tables_are_taken_over_from_haproxy_in_tls() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        let tls = certificates();
        over_a_reload_with(&haproxy, &alcyon(), |n| n.with_tls(&tls));
    }
}

/// The process that stops connects to an address where a PROXY header is to come first.
#[test]
fn a_reload_behind_a_proxy_header_keeps_the_tables() {
    let header = |n: &Node| n.edit(&[("peers mesh\n", "peers mesh\n  default-bind accept-proxy\n")]);
    over_a_reload_with(&alcyon(), &alcyon(), header);
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        over_a_reload_with(&alcyon(), &haproxy, header);
    }
}

#[test]
fn a_reload_in_tls_behind_a_proxy_header_keeps_the_tables() {
    let tls = certificates();
    over_a_reload_with(&alcyon(), &alcyon(), |n| {
        n.with_tls(&tls);
        n.edit(&[("peers mesh\n", "peers mesh\n  default-bind accept-proxy\n")]);
    });
}

/// Large tables: more than a record, and than what the sockets hold.
#[test]
fn a_session_in_tls_carries_more_than_a_buffer() {
    let tls = certificates();
    let peers = [("a", common::reserve_addr()), ("b", common::reserve_addr())];
    let start = |name| {
        let mut n = Node::new(&alcyon(), name, &peers);
        n.with_tls(&tls);
        n.edit(&[("level operator", "level admin")]);
        n.start(&[]);
        n
    };
    let a = start("a");
    for batch in 0..40 {
        let sets: Vec<String> = (0..100).map(|i| format!("set table t key {:030} data.http_req_cnt 1", batch * 100 + i)).collect();
        a.cli(&sets.join("; "));
    }
    assert_eq!(a.cli("show table t").matches("key=").count(), 4000);
    let b = start("b");
    assert!(until(|| b.cli("show table t").matches("key=").count() == 4000), "{}", b.cli("show peers"));
}

#[test]
fn a_peer_that_cannot_prove_who_it_is_is_not_connected_to() {
    let tls = certificates();
    let at = tls.path().display();
    // The listener's certificate is of another authority, or has another name, or the peer
    // shows none where one is required.
    for (from, to) in [
        (format!("default-bind ssl crt {at}/1.pem"), format!("default-bind ssl crt {at}/2.pem")),
        ("str(peer.test)".to_owned(), "str(other.test)".to_owned()),
        (format!("default-server ssl crt {at}/1.pem"), "default-server ssl".to_owned()),
        (format!("default-server ssl crt {at}/1.pem"), format!("default-server ssl crt {at}/2.pem")),
        (format!("default-server ssl crt {at}/1.pem ca-file {at}/ca1.pem sni str(peer.test)"), String::new()),
    ] {
        let peers = [("a", common::reserve_addr()), ("b", common::reserve_addr())];
        let nodes = ["a", "b"].map(|name| {
            let mut n = Node::new(&alcyon(), name, &peers);
            n.with_tls(&tls);
            n.edit(&[(&from, &to)]);
            n.start(&[]);
            n
        });
        nodes[0].count("k");
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(nodes[1].counted("k"), None, "{to}");
        for n in &nodes {
            let peers = n.cli("show peers");
            assert!(!peers.contains("last_status=ESTA"), "{to}: {peers}");
        }
    }
}

/// Who connects and does not finish a handshake holds nobody up, and is not kept.
#[test]
fn a_handshake_that_does_not_end_is_given_up() {
    let tls = certificates();
    let (at_a, at_b) = (common::reserve_addr(), common::reserve_addr());
    let listener = TcpListener::bind(at_b).expect("bind");
    let mut a = Node::new(&alcyon(), "a", &[("a", at_a), ("b", at_b)]);
    a.with_tls(&tls);
    a.start(&[]);
    let started = Instant::now();
    // `b` takes the connection and says nothing: another try comes after the first ended.
    let (mut silent, _) = listener.accept().expect("called");
    silent.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let strangers = [&b""[..], b"\x16\x03\x01\x02\0", b"HAProxyS 2.1\na\nb 1 1\n"].map(|said| {
        let mut s = TcpStream::connect(at_a).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        s.write_all(said).expect("said");
        s
    });
    let gone = TcpStream::connect(at_a).expect("connect");
    (&gone).write_all(b"\x16\x03\x01\x02\0").expect("said");
    drop(gone);
    // Another one gets through meanwhile.
    a.count("k");
    drop(listener);
    let mut b = Node::new(&alcyon(), "b", &[("a", at_a), ("b", at_b)]);
    b.with_tls(&tls);
    b.start(&[]);
    b.has("k", 1);
    assert!(started.elapsed() < Duration::from_secs(5), "held up");
    for mut s in strangers {
        // An alert may come first.
        let end = s.read_to_end(&mut Vec::new());
        assert!(end.is_ok() || end.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset), "still there");
    }
    let mut hello = Vec::new();
    let _ = silent.read_to_end(&mut hello);
    assert_eq!(hello.first(), Some(&0x16), "not a handshake");
    assert!(started.elapsed() < Duration::from_secs(12), "{:?}", started.elapsed());
}

/// `accept-proxy` with `ssl`: the header is not encrypted.
#[test]
fn the_proxy_header_comes_before_the_handshake() {
    let run = |binary: &Path| {
        let tls = certificates();
        let (at_a, at_b) = (common::reserve_addr(), common::reserve_addr());
        let mut a = Node::new(binary, "a", &[("a", at_a), ("b", at_b)]);
        let pem = tls.path().join("1.pem");
        a.edit(&[("peers mesh\n", &format!("peers mesh\n  default-bind accept-proxy ssl crt {}\n", pem.display()))]);
        a.start(&[]);
        let mut roots = rustls::RootCertStore::empty();
        let ca = <rustls::pki_types::CertificateDer as rustls::pki_types::pem::PemObject>::from_pem_file(tls.path().join("ca1.pem"));
        roots.add(ca.expect("ca")).expect("root");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let mut client = rustls::ClientConnection::new(std::sync::Arc::new(config), "peer.test".try_into().expect("name")).expect("client");
        let mut s = TcpStream::connect(at_a).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        // The first of the handshake is in the same piece.
        let mut first = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n".to_vec();
        client.write_tls(&mut first).expect("hello");
        s.write_all(&first).expect("write");
        let mut stream = rustls::Stream::new(&mut client, &mut s);
        stream.write_all(b"HAProxyS 2.1\na\nb 1 1\n").expect("hello");
        let mut answer = [0; 4];
        stream.read_exact(&mut answer).expect("answer");
        a.terminate();
        answer
    };
    assert_eq!(&run(&alcyon()), b"200\n");
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        assert_eq!(&run(&haproxy), b"200\n");
    }
}

/// Nodes of one section behind a client that takes them in turn: each request says which
/// server answered (`stick on`) and what `sc_http_req_cnt` was where it went.
struct Cluster {
    nodes: Vec<Node>,
    /// What each key was last told: its server, and its count.
    told: std::collections::BTreeMap<String, (String, u32)>,
    turn: usize,
}

impl Cluster {
    const KEYS: usize = 6;

    fn started(binaries: &[&Path]) -> Self {
        let names = ["a", "b", "c", "d"];
        let peers: Vec<_> = binaries.iter().zip(names).map(|(_, name)| (name, common::reserve_addr())).collect();
        let servers = [1, 2, 3].map(|i| format!("  server s{i} {}\n", a_server_named(format!("s{i}")))).concat();
        let backend = format!(
            "  default_backend app\nbackend app\n  balance roundrobin\n  stick-table type string len 32 size 10k expire 5m peers mesh\n  \
             stick on hdr(x-key)\n{servers}backend t\n"
        );
        let mut nodes: Vec<_> = binaries.iter().zip(names).map(|(binary, me)| Node::new(binary, me, &peers)).collect();
        for node in &mut nodes {
            node.edit(&[("  http-request return status 200\nbackend t\n", &format!("  http-response set-header x-count %[sc_http_req_cnt(0)]\n{backend}"))]);
            node.start(&[]);
        }
        let cluster = Self { nodes, told: std::collections::BTreeMap::new(), turn: 0 };
        cluster.settled(&(0..binaries.len()).collect::<Vec<_>>());
        cluster
    }

    /// No node of `up` learns the table any more, and every pair of running nodes is
    /// connected with all pushed updates acknowledged. When `restarted` just came back after
    /// the other nodes ran a round, each other node must also have finished either teaching it
    /// (at most one teacher) or pushing and getting its backlog acknowledged, so no stale
    /// backlog can cross a new update in flight (T714).
    fn settled(&self, up: &[usize]) {
        self.settled_after(up, None);
    }

    fn settled_after(&self, up: &[usize], restarted: Option<usize>) {
        let names = ["a", "b", "c", "d"];
        let ready = || {
            let shows: Vec<(usize, String)> = up.iter().map(|&i| (i, self.nodes[i].cli("show peers"))).collect();
            let by_idx = |idx: usize| shows.iter().find(|(i, _)| *i == idx).map(|(_, s)| s.as_str()).unwrap();
            let mut teachers_of_restarted = 0usize;
            for &(i, ref all) in &shows {
                let flags = all.split_once(" flags=0x").and_then(|(_, l)| u32::from_str_radix(l.split_whitespace().next()?, 16).ok());
                if !(all.contains(" resync=FINISHED ") || flags.is_some_and(|f| f & 3 == 3)) {
                    return false;
                }
                for &j in up {
                    if i == j {
                        continue;
                    }
                    let Some(block) = peer_block(all, names[j]) else { return false };
                    if !block.contains("app_state=RUNNING")
                        || !block.contains("last_status=ESTA")
                        || !block.contains("learn_state=NOTASSIGNED")
                        || block.contains("teach_state=PROCESSING")
                    {
                        return false;
                    }
                    let tables = peer_tables(block);
                    if tables.is_empty() {
                        return false;
                    }
                    let mut is_teacher_for_j = false;
                    for t in &tables {
                        if let (Some(update), Some(localupdate)) = (t.update, t.localupdate) {
                            // HAProxy `show peers`: `st->last_pushed` is what HAProxy sent,
                            // `st->update` is what the peer acked, and `st->last_acked` mirrors
                            // `st->last_get` (what HAProxy acked back). If an ACK from `j`
                            // arrived while HAProxy was in `PEER_F_TEACH_PROCESS`, HAProxy
                            // ignored it and `st->update` stays at `teaching_origin`, while
                            // `j`'s `last_get` already equals `t.last_pushed`.
                            let j_got = peer_block(by_idx(j), names[i])
                                .and_then(|b| peer_tables(b).into_iter().find(|jt| jt.name == t.name))
                                .map(|jt| jt.last_get);
                            if t.last_pushed != localupdate || t.last_acked != t.last_get {
                                return false;
                            }
                            if update != localupdate && j_got != Some(t.last_pushed) {
                                return false;
                            }
                            if restarted == Some(j) && t.last_pushed > 0 && j_got == Some(0) {
                                is_teacher_for_j = true;
                            }
                        } else {
                            // Alcyon `show peers`: normal updates are acked (`last_acked == last_pushed`),
                            // while a completed lesson leaves `last_acked == 0 && last_pushed > 0`.
                            if t.last_acked != t.last_pushed {
                                if t.last_acked == 0 && t.last_pushed > 0 {
                                    is_teacher_for_j = true;
                                } else {
                                    return false;
                                }
                            }
                        }
                    }
                    if restarted == Some(j) && is_teacher_for_j {
                        teachers_of_restarted += 1;
                    }
                }
            }
            restarted.is_none() || teachers_of_restarted <= 1
        };
        // After a restart, require two consecutive ready snapshots separated by 50 ms so a
        // freshly-established session that has not run its first `Link::send` pass yet
        // (`last_pushed=0`) cannot slip through before pushing its backlog, while a session
        // whose backlog was already acked on an earlier colliding connection (`last_pushed=0`
        // permanently) still settles cleanly.
        let mut confirmed = false;
        let stable = || {
            if !ready() {
                confirmed = false;
                return false;
            }
            if restarted.is_none() || confirmed {
                return true;
            }
            confirmed = true;
            std::thread::sleep(Duration::from_millis(50));
            ready()
        };
        if !until(stable) {
            let dump: String = up.iter().map(|&i| format!("-- node {i} --\n{}", self.nodes[i].cli("show peers"))).collect();
            panic!("cluster {up:?} (restarted={restarted:?}) did not settle:\n{dump}");
        }
    }

    /// Each key asks each node of `up` once, and all of them agree before the next request:
    /// two nodes that count one key at the same time each send their own count.
    fn round(&mut self, up: &[usize]) {
        for k in 0..Self::KEYS {
            let key = format!("k{k}");
            for _ in up {
                self.turn += 1;
                let node = &self.nodes[up[self.turn % up.len()]];
                let (server, count) = node.ask(&key);
                if let Some((stuck, before)) = self.told.get(&key) {
                    assert_eq!((&server, count), (stuck, before + 1), "{key} at {}", node.binary.display());
                } else {
                    assert_eq!(count, 1, "{key}");
                }
                self.told.insert(key.clone(), (server, count));
                self.agree(&key, up);
            }
            // The next key starts at another node.
            self.turn += 1;
        }
    }

    /// The nodes of `up` have the server and the count `key` was told last.
    fn agree(&self, key: &str, up: &[usize]) {
        let (server, count) = &self.told[key];
        let (word, id) = (format!("key={key} "), format!(" server_id={} ", server.trim_start_matches('s')));
        for &i in up {
            let node = &self.nodes[i];
            let sticks = || node.cli("show table app").lines().any(|l| l.contains(&word) && format!("{l} ").contains(&id));
            if !until(|| node.counted(key) == Some((*count, *count)) && sticks()) {
                let all = ["show table t", "show table app", "show peers"].map(|c| up.iter().map(|&i| self.nodes[i].cli(c)).collect::<String>());
                panic!("{key} is not at {server} with {count} in node {i} of {up:?}:\n{}", all.concat());
            }
        }
    }

    /// The node leaves, with all it knows.
    fn stop(&mut self, i: usize) {
        if self.nodes[i].binary != alcyon() {
            self.nodes[i].terminate();
        }
        self.nodes[i].process = None;
    }

    fn all_agree(&self, up: &[usize]) {
        self.all_agree_after(up, None);
    }

    fn all_agree_after(&self, up: &[usize], restarted: Option<usize>) {
        self.settled_after(up, restarted);
        for key in self.told.keys() {
            self.agree(key, up);
        }
    }
}

#[derive(Debug, Default)]
struct PeerTableState {
    name: String,
    last_acked: u32,
    last_pushed: u32,
    last_get: u32,
    update: Option<u32>,
    localupdate: Option<u32>,
}

/// Extracts the `show peers` section belonging to remote peer `name`.
fn peer_block<'a>(show: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("id={name}(remote,");
    let mut start = None;
    let mut offset = 0usize;
    for line in show.split_inclusive('\n') {
        if start.is_none() {
            if line.contains(&needle) {
                start = Some(offset);
            }
        } else if line.starts_with("  ") && !line.starts_with("   ") {
            return Some(&show[start.unwrap()..offset]);
        }
        offset += line.len();
    }
    start.map(|s| &show[s..])
}

/// Parses the per-table cursor lines inside a `peer_block` for both Alcyon and HAProxy.
fn peer_tables(block: &str) -> Vec<PeerTableState> {
    let parse_u32 = |line: &str, key: &str| -> Option<u32> {
        line.split_whitespace().find_map(|tok| tok.strip_prefix(key)?.parse().ok())
    };
    let parse_str = |line: &str, key: &str| -> Option<String> {
        line.split_whitespace().find_map(|tok| tok.strip_prefix(key).map(str::to_owned))
    };
    let mut out = Vec::new();
    let mut pending_name = String::new();
    for line in block.lines() {
        if line.contains("local_id=") && line.contains(" id=") {
            if let Some(name) = parse_str(line, "id=") {
                pending_name = name;
            }
        } else if line.contains("last_acked=") && line.contains("last_pushed=") && line.contains("last_get=") {
            out.push(PeerTableState {
                name: std::mem::take(&mut pending_name),
                last_acked: parse_u32(line, "last_acked=").unwrap_or(0),
                last_pushed: parse_u32(line, "last_pushed=").unwrap_or(0),
                last_get: parse_u32(line, "last_get=").unwrap_or(0),
                update: parse_u32(line, "update="),
                localupdate: None,
            });
        } else if line.contains("localupdate=") {
            if let Some(last) = out.last_mut() {
                if let Some(name) = parse_str(line, "id=") {
                    last.name = name;
                }
                last.localupdate = parse_u32(line, "localupdate=");
            }
        }
    }
    out
}

impl Node {
    /// The server that answered for `key`, and the count the node had then.
    fn ask(&self, key: &str) -> (String, u32) {
        let mut s = TcpStream::connect(self.http).expect("connect");
        write!(s, "GET / HTTP/1.1\r\nhost: h\r\nx-key: {key}\r\nconnection: close\r\n\r\n").expect("request");
        let mut answer = String::new();
        s.read_to_string(&mut answer).expect("answer");
        let header = |name: &str| answer.lines().find_map(|l| l.strip_prefix(name)).unwrap_or_else(|| panic!("no {name}{answer}")).to_string();
        (header("x-server: "), header("x-count: ").parse().expect("count"))
    }
}

/// An HTTP server that says its name in `x-server`.
fn a_server_named(name: String) -> SocketAddr {
    a_server_at("127.0.0.1:0".parse().expect("address"), name)
}

pub(super) fn a_server_at(addr: SocketAddr, name: String) -> SocketAddr {
    let listener = TcpListener::bind(addr).expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut request = Vec::new();
            let mut piece = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                match s.read(&mut piece) {
                    Ok(n) if n > 0 => request.extend_from_slice(&piece[..n]),
                    _ => break,
                }
            }
            let _ = write!(s, "HTTP/1.1 200 OK\r\nx-server: {name}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
    });
    addr
}

/// The topology of milestone 3: two nodes and an `HAProxy` one, each restarted once or
/// reloaded, and the client never told another server or a count that went back.
fn three_nodes_agree(third: &Path) {
    let (a, b, c) = (0, 1, 2);
    let mut cluster = Cluster::started(&[&alcyon(), &alcyon(), third]);
    cluster.round(&[a, b, c]);
    let servers: std::collections::BTreeSet<_> = cluster.told.values().map(|(server, _)| server.clone()).collect();
    assert!(servers.len() > 1, "one server for all keys: {:?}", cluster.told);

    // The third restarts, and one of the others reloads while it is away.
    cluster.stop(c);
    cluster.round(&[a, b]);
    let mut before = cluster.nodes[a].reload(&alcyon());
    cluster.all_agree(&[a, b]);
    // Wait for `before` to exit after handing over before sending live traffic, so `b` cannot
    // push an update to the departing process or receive stale state from it.
    assert!(until(|| before.0.try_wait().expect("wait").is_some()), "the process before is still there");
    cluster.round(&[a, b]);
    cluster.nodes[c].start(&[]);
    cluster.all_agree_after(&[a, b, c], Some(c));
    cluster.round(&[a, b, c]);

    // One of the two restarts.
    cluster.stop(b);
    cluster.round(&[a, c]);
    cluster.nodes[b].start(&[]);
    cluster.all_agree_after(&[a, b, c], Some(b));
    cluster.round(&[a, b, c]);
    cluster.stop(c);
}

#[test]
fn three_nodes_agree_over_restarts_and_a_reload() {
    three_nodes_agree(&alcyon());
}

#[test]
fn two_nodes_and_haproxy_agree_over_restarts_and_a_reload() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        three_nodes_agree(&haproxy);
    }
}

/// T714: documents HAProxy 3.6-dev1's (and Alcyon's) current peers behaviour when a restarted
/// node `b` learns `k0 = 2` from `c`, handles `k0 = 3` locally, and then reconnects to `a`
/// while `a` still has its stale backlog (`k0 = 2`) from when `b` was down. Because the two
/// updates cross in flight and the protocol overwrites on arrival without re-pushing remote
/// updates, `a` and `c` end at 3 while `b` ends at 2. If Alcyon is later changed to avoid
/// losing the update, this test will flag the divergence from HAProxy.
fn t714_crossing_backlog(binary: &Path) {
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::Arc;

    const OPEN: u8 = 0;
    const BLOCK: u8 = 1;
    const CROSS: u8 = 2;

    let a_addr = common::reserve_addr();
    let b_addr = common::reserve_addr();
    let c_addr = common::reserve_addr();
    let dead_addr = common::reserve_addr();

    let relay_listener = TcpListener::bind("127.0.0.1:0").expect("relay bind");
    let ab_relay = relay_listener.local_addr().expect("relay addr");
    let mode = Arc::new(AtomicU8::new(OPEN));
    let done = Arc::new(AtomicBool::new(false));
    let crossed = Arc::new(AtomicBool::new(false));

    let mode_r = Arc::clone(&mode);
    let done_r = Arc::clone(&done);
    let crossed_r = Arc::clone(&crossed);
    let relay_thread = std::thread::spawn(move || {
        let _ = relay_listener.set_nonblocking(true);
        while !done_r.load(Ordering::Relaxed) {
            let Ok((from_b, _)) = relay_listener.accept() else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            // A BSD socket takes the listener's mode over.
            let _ = from_b.set_nonblocking(false);
            let m = mode_r.load(Ordering::Acquire);
            if m == BLOCK {
                drop(from_b);
                continue;
            }
            let Ok(to_a) = TcpStream::connect(a_addr) else {
                drop(from_b);
                continue;
            };
            let _ = from_b.set_nodelay(true);
            let _ = to_a.set_nodelay(true);
            if m == OPEN {
                let (mut b_r, mut a_w) = (from_b.try_clone().unwrap(), to_a.try_clone().unwrap());
                let (mut a_r, mut b_w) = (to_a, from_b);
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut b_r, &mut a_w);
                    let _ = a_w.shutdown(std::net::Shutdown::Write);
                });
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut a_r, &mut b_w);
                    let _ = b_w.shutdown(std::net::Shutdown::Write);
                });
                continue;
            }
            let b_sent_post_hs = Arc::new(AtomicBool::new(false));
            let b_sent_w = Arc::clone(&b_sent_post_hs);
            let done_c = Arc::clone(&done_r);
            let crossed_c = Arc::clone(&crossed_r);
            let (mut b_r, mut a_w) = (from_b.try_clone().unwrap(), to_a.try_clone().unwrap());
            let (mut a_r, mut b_w) = (to_a, from_b);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut lines = 0usize;
                let mut post = false;
                while let Ok(n) = b_r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if a_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    if !post {
                        let mut i = 0;
                        while i < n && lines < 3 {
                            if buf[i] == b'\n' {
                                lines += 1;
                            }
                            i += 1;
                        }
                        if lines >= 3 && i < n {
                            post = true;
                            b_sent_w.store(true, Ordering::Release);
                        }
                    } else {
                        b_sent_w.store(true, Ordering::Release);
                    }
                }
            });
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut hs_done = false;
                let mut held = Vec::new();
                let _ = a_r.set_read_timeout(Some(Duration::from_millis(50)));
                while !done_c.load(Ordering::Relaxed) {
                    match a_r.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if !hs_done {
                                if let Some(nl) = buf[..n].iter().position(|&c| c == b'\n') {
                                    let _ = b_w.write_all(&buf[..=nl]);
                                    hs_done = true;
                                    held.extend_from_slice(&buf[nl + 1..n]);
                                } else {
                                    let _ = b_w.write_all(&buf[..n]);
                                }
                            } else if !crossed_c.load(Ordering::Acquire) {
                                held.extend_from_slice(&buf[..n]);
                            } else if b_w.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                        Err(_) => break,
                    }
                    if hs_done && !held.is_empty() && b_sent_post_hs.load(Ordering::Acquire) && !crossed_c.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(150));
                        let _ = b_w.write_all(&held);
                        held.clear();
                        crossed_c.store(true, Ordering::Release);
                    }
                }
            });
        }
    });

    let a = Node::started(binary, "a", &[("a", a_addr), ("b", dead_addr), ("c", c_addr)]);
    let mut b = Node::started(binary, "b", &[("a", ab_relay), ("b", b_addr), ("c", c_addr)]);
    let c = Node::started(binary, "c", &[("a", a_addr), ("b", b_addr), ("c", c_addr)]);

    let finished = |n: &Node| {
        let all = n.cli("show peers");
        let flags = all.split_once(" flags=0x").and_then(|(_, l)| u32::from_str_radix(l.split_whitespace().next()?, 16).ok());
        all.contains(" resync=FINISHED ") || flags.is_some_and(|f| f & 3 == 3)
    };
    assert!(until(|| finished(&a) && finished(&b) && finished(&c)), "initial settle failed");

    a.count("k0");
    assert!(until(|| a.counted("k0") == Some((1, 1)) && b.counted("k0") == Some((1, 1)) && c.counted("k0") == Some((1, 1))), "k0=1 failed");

    if binary != alcyon() {
        b.terminate();
    }
    b.process = None;
    a.count("k0");
    assert!(until(|| a.counted("k0") == Some((2, 2)) && c.counted("k0") == Some((2, 2))), "k0=2 failed");

    mode.store(BLOCK, Ordering::Release);
    b.start(&[]);
    assert!(until(|| finished(&b) && b.counted("k0") == Some((2, 2))), "b resync from c failed");

    b.count("k0");
    assert!(until(|| b.counted("k0") == Some((3, 3)) && c.counted("k0") == Some((3, 3))), "k0=3 on b/c failed");

    mode.store(CROSS, Ordering::Release);
    assert!(until(|| crossed.load(Ordering::Acquire) && a.counted("k0") == Some((3, 3))), "cross did not complete");
    assert!(until(|| b.counted("k0") == Some((2, 2))), "b did not receive a's stale backlog");

    let got = (a.counted("k0"), b.counted("k0"), c.counted("k0"));
    done.store(true, Ordering::Release);
    if binary != alcyon() {
        a.terminate();
        b.terminate();
        c.terminate();
    }
    let _ = relay_thread.join();

    // HAProxy's behaviour: `a` and `c` keep 3 while `b` is overwritten back to 2.
    assert_eq!(got, (Some((3, 3)), Some((2, 2)), Some((3, 3))), "{}", binary.display());
}

#[test]
fn t714_restarted_peer_crossing_backlog_alcyon() {
    t714_crossing_backlog(&alcyon());
}

#[test]
fn t714_restarted_peer_crossing_backlog_haproxy() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        t714_crossing_backlog(&haproxy);
    }
}
