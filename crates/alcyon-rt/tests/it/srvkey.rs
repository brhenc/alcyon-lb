// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T684: `srvkey`, and the `server_key` of an entry: the name or the address of its server, which
//! finds the server before its id does, on this node and on its peers. What a test expects was
//! measured on `$ALCYON_REFERENCE/haproxy/haproxy` (3.6-dev1), which runs the same tests here.

use crate::common;
use crate::fake_dns::{FakeDns, Zone};
use crate::peers::{a_server_at, alcyon, until};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;

struct Node {
    binary: PathBuf,
    process: Option<common::Alcyon>,
    dir: tempfile::TempDir,
    http: SocketAddr,
}

impl Node {
    /// `global` and what follows the defaults: `frontend fe` goes to the backend its path names.
    fn new(binary: &Path, global: &str, sections: &str) -> Self {
        let (dir, http) = (tempfile::tempdir().expect("tempdir"), common::reserve_addr());
        let cfg = format!(
            "global\n  stats socket {}/cli level admin\n{global}\
             defaults\n  mode http\n  balance roundrobin\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n\
             frontend fe\n  bind {http}\n  use_backend %[path,field(2,/)]\n{sections}",
            dir.path().display()
        );
        std::fs::write(dir.path().join("cfg"), cfg).expect("cfg");
        let mut node = Self { binary: binary.to_owned(), process: None, dir, http };
        node.start();
        node
    }

    fn start(&mut self) {
        let mut command = common::alcyon_command(&self.binary);
        command.arg("-db").arg("-f").arg(self.dir.path().join("cfg")).stdout(Stdio::null()).stderr(Stdio::null());
        self.process = Some(common::Alcyon(command.spawn().expect("spawn")));
        assert!(common::wait_listening(self.http), "not started");
        assert!(until(|| UnixStream::connect(self.dir.path().join("cli")).is_ok()), "no cli");
    }

    /// `HAProxy` waits for its peers after a soft stop.
    fn terminate(&mut self) {
        let child = self.process.take().expect("started");
        rustix::process::kill_process(rustix::process::Pid::from_child(&child.0), rustix::process::Signal::Term).expect("kill");
    }

    /// The server of `backend` that `key` is sent to.
    fn ask(&self, backend: &str, key: &str) -> String {
        let mut s = TcpStream::connect(self.http).expect("connect");
        write!(s, "GET /{backend} HTTP/1.1\r\nhost: h\r\nx-key: {key}\r\nconnection: close\r\n\r\n").expect("request");
        let mut answer = String::new();
        s.read_to_string(&mut answer).expect("answer");
        answer.lines().find_map(|l| l.strip_prefix("x-server: ")).unwrap_or_else(|| panic!("no server in {answer}")).to_owned()
    }

    fn cli(&self, command: &str) -> String {
        let mut s = UnixStream::connect(self.dir.path().join("cli")).expect("cli");
        writeln!(s, "{command}").expect("command");
        let mut answer = String::new();
        s.read_to_string(&mut answer).expect("answer");
        answer.trim().to_owned()
    }

    /// Of each key of a table: what is shown of its server.
    fn servers(&self, table: &str) -> BTreeMap<String, String> {
        let shown = self.cli(&format!("show table {table}"));
        let entry = |l: &str| {
            let words = |name: &str| l.split_whitespace().filter(|w| w.starts_with(name)).collect::<Vec<_>>().join(" ");
            Some((words("key=").strip_prefix("key=")?.to_owned(), words("server_")))
        };
        shown.lines().filter(|l| !l.starts_with('#')).filter_map(entry).collect()
    }
}

/// `HAProxy` takes the servers in turn for each group of threads.
const ONE_THREAD: &str = "  nbthread 1\n";

/// The same of Alcyon and `HAProxy`, where that is there.
fn as_haproxy<R: PartialEq + std::fmt::Debug>(run: impl Fn(&Path) -> R) -> R {
    let ours = run(&alcyon());
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        assert_eq!(ours, run(&haproxy));
    }
    ours
}

/// Two servers that say their name, `1` and `2`.
fn servers() -> [SocketAddr; 2] {
    ["1", "2"].map(|n| a_server_at("127.0.0.1:0".parse().expect("address"), n.into()))
}

fn table(srvkey: &str) -> String {
    format!("  stick-table type string size 1k expire 5m {srvkey}\n  stick on hdr(x-key)\n")
}

#[test]
fn an_entry_keeps_the_name_or_the_address_of_its_server() {
    let [s1, s2] = servers();
    let shown = as_haproxy(|binary| {
        ["", "srvkey name", "srvkey addr", "srvkey addr store gpc0"].map(|srvkey| {
            let node = Node::new(binary, ONE_THREAD, &format!("backend b\n{}  server s1 {s1}\n  server s2 {s2}\n", table(srvkey)));
            assert_eq!([node.ask("b", "x"), node.ask("b", "y"), node.ask("b", "x")], ["1", "2", "1"]);
            node.servers("b").into_values().collect::<Vec<_>>()
        })
    });
    let named = ["server_id=1 server_key=s1".to_owned(), "server_id=2 server_key=s2".to_owned()];
    let addressed = [format!("server_id=1 server_key={s1}"), format!("server_id=2 server_key={s2}")];
    assert_eq!(shown, [named.clone(), named, addressed.clone(), addressed].map(|v| v.to_vec()));
}

/// Three backends share a table. In the second the servers have the ids of each other, in the
/// third they have other names and addresses too.
#[test]
fn the_key_finds_the_server_before_the_id() {
    let ([s1, s2], [o1, o2]) = (servers(), servers());
    let run = |binary: &Path, srvkey: &str| {
        let sticky = "  stick on hdr(x-key) table b\n";
        let sections = format!(
            "backend b\n{}  server s1 {s1}\n  server s2 {s2}\n\
             backend swapped\n{sticky}  server s2 {s2}\n  server s1 {s1}\n\
             backend renamed\n{sticky}  server t2 {s2}\n  server t1 {s1}\n\
             backend other\n{sticky}  server o1 {o1}\n  server o2 {o2}\n",
            table(srvkey)
        );
        let node = Node::new(binary, ONE_THREAD, &sections);
        let mut seen = Vec::new();
        for (key, server) in [("x", "1"), ("y", "2")] {
            assert_eq!(node.ask("b", key), server);
        }
        // Twice each, to see the answer does not come from whose turn it is.
        for backend in ["swapped", "swapped", "b", "b", "renamed", "renamed", "b", "other", "other"] {
            seen.push(format!("{backend} {} {}", node.ask(backend, "x"), node.ask(backend, "y")));
        }
        (seen, node.servers("b").into_values().map(|s| s.replace(&o1.to_string(), "o1").replace(&o2.to_string(), "o2")).collect::<Vec<_>>())
    };
    let (seen, kept) = as_haproxy(|binary| run(binary, "srvkey addr"));
    assert_eq!(seen, ["swapped 1 2", "swapped 1 2", "b 1 2", "b 1 2", "renamed 1 2", "renamed 1 2", "b 1 2", "other 1 2", "other 1 2"]);
    assert_eq!(kept, ["server_id=1 server_key=o1", "server_id=2 server_key=o2"]);
    // By name `renamed` has only the ids to go by, and they are the other way round there.
    let (seen, kept) = as_haproxy(|binary| run(binary, "srvkey name"));
    assert_eq!(seen, ["swapped 1 2", "swapped 1 2", "b 1 2", "b 1 2", "renamed 2 1", "renamed 2 1", "b 1 2", "other 1 2", "other 1 2"]);
    assert_eq!(kept, ["server_id=1 server_key=o1", "server_id=2 server_key=o2"]);
}

/// The key follows the server's address and name. One that is down is not used, though its key
/// matches, and then the id is not looked at.
#[test]
fn a_server_that_changes_has_another_key() {
    let ([s1, s2], [_, s3]) = (servers(), ["", "3"].map(|n| a_server_at("127.0.0.1:0".parse().expect("address"), n.into())));
    let run = |binary: &Path, srvkey: &str| {
        let node = Node::new(binary, ONE_THREAD, &format!("backend b\n{}  server s1 {s1}\n  server s2 {s2}\n", table(srvkey)));
        let ask = |key: &str| format!("{} {}", node.ask("b", key), node.servers("b")[key]).replace(&s1.to_string(), "A1").replace(&s3.to_string(), "A3");
        let mv = |server: &str, to: SocketAddr| node.cli(&format!("set server b/{server} addr {} port {}", to.ip(), to.port()));
        let mut seen = vec![ask("x")];
        // The first server goes elsewhere, and the second one takes its address.
        mv("s1", s3);
        mv("s2", s1);
        seen.push(ask("x"));
        node.cli("set server b/s2 state maint");
        seen.push(ask("x"));
        node.cli("set server b/s2 name new");
        node.cli("set server b/s2 state ready");
        node.cli("set server b/new state ready");
        // Whose turn it is after that is each one's own affair.
        let mut turns = [ask("y"), ask("z")];
        turns.sort();
        seen.extend(turns);
        seen
    };
    let by_addr = as_haproxy(|binary| run(binary, "srvkey addr"));
    let (first, second, moved) = ("1 server_id=1 server_key=A1", "1 server_id=2 server_key=A1", "3 server_id=1 server_key=A3");
    assert_eq!(by_addr[..3], [first, second, moved]);
    let by_name = as_haproxy(|binary| run(binary, "srvkey name"));
    let (first, moved) = ("1 server_id=1 server_key=s1", "3 server_id=1 server_key=s1");
    assert_eq!(by_name[..3], [first, moved, moved]);
    assert!(by_name.iter().any(|s| s == "1 server_id=2 server_key=new"), "{by_name:?}");
}

/// The first of two servers with one address is the one it finds.
#[test]
fn an_address_finds_the_first_server_that_has_it() {
    let [s1, _] = servers();
    let shown = as_haproxy(|binary| {
        let node = Node::new(binary, ONE_THREAD, &format!("backend b\n{}  server s1 {s1}\n  server s2 {s1}\n", table("srvkey addr")));
        ["x", "y", "x", "y"].map(|key| {
            node.ask("b", key);
            node.servers("b")[key].split(' ').next().map(str::to_owned)
        })
    });
    assert_eq!(shown, ["server_id=1", "server_id=2", "server_id=1", "server_id=1"].map(|s| Some(s.to_owned())));
}

/// A server that takes the place of another has its own key.
#[test]
fn a_server_added_at_run_time_has_a_key() {
    let [s1, s2] = servers();
    for srvkey in ["srvkey name", "srvkey addr"] {
        let shown = as_haproxy(|binary| {
            let node = Node::new(binary, ONE_THREAD, &format!("backend b\n{}  server s1 {s1}\n", table(srvkey)));
            let mut seen = Vec::new();
            let mut ask = |key: &str| seen.push(format!("{} {}", node.ask("b", key), node.servers("b")[key]));
            ask("x");
            node.cli("set server b/s1 state maint");
            node.cli("del server b/s1");
            for (name, addr) in [("n1", s2), ("n2", s1)] {
                node.cli(&format!("add server b/{name} {addr}"));
                node.cli(&format!("enable server b/{name}"));
            }
            // By address it is n2 now; by name nobody has the key, and the id is what is left.
            ask("x");
            node.cli("set server b/n1 state maint");
            node.cli("del server b/n1");
            node.cli(&format!("add server b/n3 {s2} id 9"));
            node.cli("enable server b/n3");
            node.cli("set server b/n2 state maint");
            ask("y");
            seen
        });
        assert_eq!(shown[2], format!("2 server_id=9 server_key={}", if srvkey.ends_with("addr") { s2.to_string() } else { "n3".into() }));
    }
}

#[test]
fn the_cli_shows_the_key_and_sets_only_the_id() {
    let [s1, s2] = servers();
    let answers = as_haproxy(|binary| {
        let node = Node::new(
            binary,
            ONE_THREAD,
            &format!(
                "backend b\n{}  server s1 {s1}\n  server s2 {s2}\n\
                 backend only\n  stick-table type string size 1k store server_name\n\
                 backend none\n  stick-table type string size 1k store gpc0 srvkey addr\n",
                table("")
            ),
        );
        assert_eq!(node.ask("b", "x"), "1");
        let mut seen = Vec::new();
        for command in [
            "set table b key x data.server_key s2",
            "set table b key x data.server_name s2",
            "set table b key x data.server_key 2",
            "set table b key x data.server_id 2",
            "set table b key new data.server_name 1 data.server_id 2",
            "set table b key alone data.server_key s1",
            "set table only key k data.server_key 1",
            "set table only key k data.server_id 1",
            "set table none key k data.server_key 1",
            "show table b data.server_key eq s1",
            "show table b data.server_key gt 0",
            "show table none data.server_key gt 0",
            "clear table b data.server_key eq 1",
            "clear table b data.server_key eq s1",
        ] {
            seen.push(node.cli(command));
        }
        let shown = ["b", "only", "none"].map(|t| node.servers(t).into_iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>());
        for alias in ["show table b data.server_name eq 0", "show table b data.server_key le 0"] {
            seen.push(node.cli(alias).lines().count().to_string());
        }
        // The entry `x` still has its key, `new` has only an id.
        seen.extend([node.ask("b", "x"), node.ask("b", "new")]);
        let header = |s: String| if s.starts_with("# table") { "header only".to_owned() } else { s };
        (seen.into_iter().map(header).collect::<Vec<_>>(), shown)
    });
    let shown = [vec!["alone server_id=0 server_key=-", "new server_id=2 server_key=-", "x server_id=2 server_key=s1"], vec!["k server_key=-"], vec!["k "]];
    assert_eq!(answers.1, shown);
    assert_eq!(answers.0[..5], ["Require a valid integer value to store", "Require a valid integer value to store", "", "", ""]);
    assert_eq!(answers.0.last_chunk(), Some(&["1".to_owned(), "2".to_owned()]));
}

/// Pods on their addresses, all on one port as in a cluster.
struct Pods {
    port: u16,
    addrs: [Ipv4Addr; 3],
}

impl Pods {
    /// `net` tells the tests apart, which run at the same time.
    fn started(net: u8) -> Self {
        let addrs = [1, 2, 3].map(|i| Ipv4Addr::new(127, 84, net, i));
        let port = common::reserve_port();
        for a in addrs {
            a_server_at((a, port).into(), a.to_string());
        }
        Self { port, addrs }
    }

    /// Two nodes that share a table. The second one saw a pod come before the others, and so each
    /// has them in other slots of its `server-template`.
    fn nodes(&self, binaries: [&Path; 2], global: &str, srvkey: &str) -> ([Node; 2], [FakeDns; 2]) {
        let at = ["a", "b"].map(|name| (name, common::reserve_addr()));
        let peers = at.map(|(name, addr)| format!("  peer {name} {addr}\n")).concat();
        let node = |i: usize, dns: &FakeDns| {
            let sections = format!(
                "resolvers r\n  nameserver ns {}\n  hold valid 200ms\n  hold obsolete 0\n\
                 peers mesh\n{peers}\
                 backend app\n  stick-table type string size 1k expire 5m peers mesh {srvkey}\n  stick on hdr(x-key)\n  \
                 server-template pod 3 app.test:{} resolvers r init-addr none\n",
                dns.addr, self.port
            );
            Node::new(binaries[i], &format!("  localpeer {}\n{global}", at[i].0), &sections)
        };
        let full = |n: &Node| assert!(until(|| resolved(n).len() == 3), "{:?}", slots(n));
        let dns = [FakeDns::start(), FakeDns::start()];
        dns[0].set("app.test", Zone::A(self.addrs.to_vec()));
        let a = node(0, &dns[0]);
        full(&a);
        let last = slots(&a)[2];
        dns[1].set("app.test", Zone::A(vec![last]));
        let b = node(1, &dns[1]);
        assert!(until(|| resolved(&b) == [last]), "{:?}", slots(&b));
        dns[1].set("app.test", Zone::A(self.addrs.to_vec()));
        full(&b);
        assert_ne!(slots(&a), slots(&b), "the same slots would show nothing");
        ([a, b], dns)
    }
}

fn resolved(node: &Node) -> Vec<Ipv4Addr> {
    slots(node).into_iter().filter(|a| !a.is_unspecified()).collect()
}

/// The address of each server of `app`.
fn slots(node: &Node) -> Vec<Ipv4Addr> {
    let state = node.cli("show servers state app");
    state.lines().filter_map(|l| l.split_whitespace().nth(4)?.parse().ok()).collect()
}

/// `node` knows the server of each key.
fn knows(node: &Node, keys: &BTreeMap<String, String>) {
    let has = || {
        let servers = node.servers("app");
        keys.iter().all(|(k, pod)| servers.get(k).is_some_and(|s| s.contains(&format!("server_key={pod}:"))))
    };
    assert!(until(has), "not {keys:?} but\n{}\n{}", node.cli("show table app"), node.cli("show peers"));
}

/// What T684 is about: a client that comes to the other node stays with its pod.
fn a_client_keeps_its_pod(binaries: [&Path; 2], global: &str, net: u8) {
    let pods = Pods::started(net);
    let ([mut a, mut b], _dns) = pods.nodes(binaries, global, "srvkey addr");
    let mut told: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..12 {
        let (key, node) = (format!("k{i}"), [&a, &b][i % 2]);
        let pod = node.ask("app", &key);
        told.insert(key, pod);
    }
    assert_eq!(told.values().collect::<BTreeSet<_>>().len(), 3, "each pod has a client");
    for node in [&a, &b, &a] {
        knows(node, &told);
        for (key, pod) in &told {
            assert_eq!(&node.ask("app", key), pod, "{key} at {}", node.binary.display());
        }
    }
    // Whoever restarts is taught all of them, and what it is asked next the other follows.
    for round in 0..2 {
        let (node, other) = if round == 0 { (&mut b, &a) } else { (&mut a, &b) };
        node.terminate();
        node.start();
        assert!(until(|| resolved(node).len() == 3), "{:?}", slots(node));
        knows(node, &told);
        for i in 0..3 {
            let key = format!("r{round}-{i}");
            told.insert(key.clone(), node.ask("app", &key));
        }
        knows(other, &told);
        for (key, pod) in &told {
            assert_eq!(&node.ask("app", key), pod, "{key} at {}", node.binary.display());
            assert_eq!(&other.ask("app", key), pod, "{key} at {}", other.binary.display());
        }
    }
    [a, b].iter_mut().for_each(Node::terminate);
}

#[test]
fn a_client_keeps_its_pod_on_the_other_node() {
    a_client_keeps_its_pod([&alcyon(), &alcyon()], "", 1);
}

#[test]
fn a_client_keeps_its_pod_with_several_lanes() {
    a_client_keeps_its_pod([&alcyon(), &alcyon()], "  tune.alcyon.peers-lanes 4\n", 2);
}

#[test]
fn a_client_keeps_its_pod_between_alcyon_and_haproxy() {
    if let Some(haproxy) = common::reference("haproxy/haproxy") {
        a_client_keeps_its_pod([&alcyon(), &haproxy], "", 3);
        a_client_keeps_its_pod([&haproxy, &alcyon()], "", 4);
    }
}

/// Without `srvkey addr` the entry says `pod1`, which is another pod on the other node: what the
/// tests above are to catch.
#[test]
fn by_name_the_other_node_has_another_pod() {
    let pods = Pods::started(5);
    let (alcyon, haproxy) = (alcyon(), common::reference("haproxy/haproxy"));
    let ([mut a, mut b], _dns) = pods.nodes([&alcyon, haproxy.as_deref().unwrap_or(&alcyon)], "", "");
    let pod = a.ask("app", "k");
    assert!(until(|| b.servers("app").get("k").is_some_and(|s| s.contains("server_key=pod"))), "{}", b.cli("show table app"));
    assert_eq!(a.servers("app"), b.servers("app"));
    assert_ne!(b.ask("app", "k"), pod);
    a.terminate();
    b.terminate();
}

/// A server whose name has no address yet has no key: its id is stored alone.
#[test]
fn an_unresolved_server_is_found_by_nobody() {
    let [s1, _] = servers();
    let shown = as_haproxy(|binary| {
        let sections = format!(
            "backend b\n{}  server s0 none.test:80 init-addr none\n  server s1 {s1}\n\
             backend c\n  stick on hdr(x-key) table b\n  server s0 none.test:80 init-addr none\n  server s1 none.test:80 init-addr none\n  server s2 {s1}\n",
            table("srvkey addr")
        );
        let node = Node::new(binary, ONE_THREAD, &sections);
        [node.ask("b", "x"), node.ask("c", "x"), node.servers("b")["x"].clone()]
    });
    assert_eq!(shown, ["1".to_owned(), "1".to_owned(), format!("server_id=3 server_key={s1}")]);
}
