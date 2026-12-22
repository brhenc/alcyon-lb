// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The implicit `resolvers default` section at run time: servers may name
//! `resolvers default` with no `resolvers` section, the resolver task queries
//! it, and `show resolvers` lists it (`resolvers_create_default`,
//! `src/resolvers.c`). Case C0241, rows R2-R8 (the load rows R1 and D are in
//! `alcyon-config`'s `default_resolvers.rs`). Runs against the oracle with
//! `T281_ORACLE=<haproxy>`.
//!
//! Rows that need a nameserver read `/etc/resolv.conf` here and skip, with a
//! printed reason, when it has no usable `nameserver` line.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

use crate::common;

/// The `nameserver` addresses of the host's `/etc/resolv.conf`, in order.
/// `None` when the file cannot be read or has no usable `nameserver` line.
fn host_nameservers() -> Option<Vec<String>> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let mut names = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("nameserver") else { continue };
        if rest.starts_with(|c: char| !matches!(c, ' ' | '\t' | '\r')) {
            continue;
        }
        if let Some(addr) = rest.split(|c: char| matches!(c, ' ' | '\t' | '\r')).find(|t| !t.is_empty()) {
            names.push(addr.to_string());
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(names)
    }
}

fn skip_if_no_nameserver() -> Option<Vec<String>> {
    match host_nameservers() {
        Some(names) => Some(names),
        None => {
            eprintln!("skip: /etc/resolv.conf has no usable nameserver line");
            None
        }
    }
}

struct Proxy {
    child: Child,
    _cfg: NamedTempFile,
    sock: PathBuf,
    err: Arc<Mutex<Vec<String>>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

fn binary() -> PathBuf {
    std::env::var_os("T281_ORACLE")
        .map(PathBuf::from)
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into())
}

fn collect(r: impl Read + Send + 'static) -> Arc<Mutex<Vec<String>>> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&lines);
    thread::spawn(move || {
        for line in BufReader::new(r).lines().map_while(Result::ok) {
            l.lock().expect("lines").push(line);
        }
    });
    lines
}

/// Starts the proxy on `text`, with a `global` + `stats socket` header on top,
/// and waits for it to listen on `fe`.
fn start(text: &str, fe: SocketAddr) -> Proxy {
    let sock = std::env::temp_dir().join(format!("alcyon_c0241_{}_{}.sock", std::process::id(), fe.port()));
    let full = format!(
        "global\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n{text}",
        sock.display()
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(full.as_bytes()).expect("write cfg");
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let _out = collect(child.stdout.take().expect("stdout"));
    let err = collect(child.stderr.take().expect("stderr"));
    let proxy = Proxy { child, _cfg: f, sock, err };
    assert!(common::wait_listening(fe), "proxy never listened on {fe} with:\n{full}\nstderr: {:?}", proxy.err.lock());
    proxy
}

impl Proxy {
    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(&self.sock).expect("connect to the stats socket");
        s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    /// `show servers state <px>` row for server `sv`:
    /// `(srv_addr, srv_op_state, srv_admin_state, srv_fqdn)`.
    fn server_row(&self, px: &str, sv: &str) -> Option<(String, String, String, String)> {
        let out = self.cli(&format!("show servers state {px}"));
        out.lines()
            .map(|l| l.split(' ').collect::<Vec<_>>())
            .find(|f| f.get(3) == Some(&sv))
            .filter(|f| f.len() > 17)
            .map(|f| (f[4].to_string(), f[5].to_string(), f[6].to_string(), f[17].to_string()))
    }

    /// Waits up to `secs` for server `sv` of `px` to show `want_addr`.
    fn wait_addr(&self, px: &str, sv: &str, want_addr: &str, secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some((addr, _, _, _)) = self.server_row(px, sv) {
                if addr == want_addr {
                    return;
                }
            }
            assert!(Instant::now() < deadline, "server {px}/{sv} never reached addr {want_addr}; stderr: {:?}", self.err.lock());
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn get(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The 16 counters of nameserver `ns` of section `sec`, from `show resolvers
/// [<sec>]` (`None` when the nameserver is not listed).
fn counters(proxy: &Proxy, sec: Option<&str>, ns: &str) -> Option<HashMap<String, u64>> {
    let out = match sec {
        Some(sec) => proxy.cli(&format!("show resolvers {sec}")),
        None => proxy.cli("show resolvers"),
    };
    let mut lines = out.lines();
    let _ = lines.find(|l| **l == format!(" nameserver {ns}:"))?;
    let mut m = HashMap::new();
    for l in lines.by_ref().take_while(|l| l.starts_with("  ")) {
        let (k, v) = l.trim().split_once(':')?;
        m.insert(k.to_string(), v.trim().parse().ok()?);
    }
    if m.len() == 16 {
        Some(m)
    } else {
        None
    }
}

/// Configuration A of the case: a server naming `resolvers default` with no
/// section, behind a frontend, with a `return 200` target on the server port.
fn config_a(fe: SocketAddr, target: SocketAddr) -> String {
    format!(
        "backend b\n  server s1 localhost:{} resolvers default init-addr none\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         frontend t\n  bind {target}\n  http-request return status 200 content-type text/plain string ok\n",
        target.port()
    )
}

#[test]
fn r2_a_server_resolves_through_the_implicit_default() {
    if skip_if_no_nameserver().is_none() {
        return;
    }
    let fe = common::reserve_addr();
    let target = common::reserve_addr();
    let proxy = start(&config_a(fe, target), fe);
    proxy.wait_addr("b", "s1", "127.0.0.1", 10);
    let resp = get(fe);
    assert!(resp.starts_with("HTTP/1.1 200"), "expected 200, got: {resp:?}");
    assert!(resp.contains("\r\nok"), "expected `ok` body, got: {resp:?}");
    let (addr, op_state, _admin, fqdn) = proxy.server_row("b", "s1").expect("s1 row");
    assert_eq!(addr, "127.0.0.1");
    assert_eq!(op_state, "2", "s1 UP/READY once resolved");
    assert_eq!(fqdn, "localhost");
}

#[test]
fn r3_show_resolvers_lists_default_with_live_counters() {
    let Some(names) = skip_if_no_nameserver() else { return };
    let fe = common::reserve_addr();
    let target = common::reserve_addr();
    let proxy = start(&config_a(fe, target), fe);
    // The resolution that R2 waits for bumps `sent`, `valid` and `update`.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = None;
    while Instant::now() < deadline {
        if let Some(m) = counters(&proxy, None, &names[0]) {
            if m.get("valid").copied().unwrap_or(0) >= 1 {
                seen = Some(m);
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    let m = seen.expect("the implicit nameserver never counted a valid answer");
    assert!(m["sent"] >= 1, "sent: {m:?}");
    assert!(m["valid"] >= 1, "valid: {m:?}");
    assert_eq!(m["update"], 1, "one address change from '(none)': {m:?}");
    assert!(proxy.cli("show resolvers").starts_with("Resolvers section default\n"));
}

#[test]
fn r4_a_config_with_no_resolvers_keyword_lists_default_at_zero() {
    let Some(names) = skip_if_no_nameserver() else { return };
    let fe = common::reserve_addr();
    let target = common::reserve_addr();
    let proxy = start(
        &format!(
            "backend b\n  server s1 {target}\nfrontend f\n  bind {fe}\n  default_backend b\n",
            target = target
        ),
        fe,
    );
    let out = proxy.cli("show resolvers");
    assert!(out.starts_with("Resolvers section default\n"), "{out}");
    for name in &names {
        let m = counters(&proxy, None, name).unwrap_or_else(|| panic!("{name} not listed in {out}"));
        assert!(m.values().all(|v| *v == 0), "{name} counters at zero: {m:?}");
    }
}

#[test]
fn r5_declared_sections_come_before_the_implicit_default() {
    let Some(names) = skip_if_no_nameserver() else { return };
    let fe = common::reserve_addr();
    let target = common::reserve_addr();
    let proxy = start(
        &format!(
            "resolvers r1\n  parse-resolv-conf\n\
             backend b\n  server s1 localhost:{} resolvers default init-addr none\n\
             backend b2\n  server s1 localhost:{} resolvers r1 init-addr none\n\
             frontend f\n  bind {fe}\n  default_backend b\n\
             frontend t\n  bind {target}\n  http-request return status 200 content-type text/plain string ok\n",
            target.port(),
            target.port()
        ),
        fe,
    );
    let out = proxy.cli("show resolvers");
    let r1 = out.find("Resolvers section r1\n").expect("r1 listed");
    let default = out.find("Resolvers section default\n").expect("default listed");
    assert!(r1 < default, "declared first, implicit after: {out}");
    for name in &names {
        assert!(out.contains(&format!(" nameserver {name}:\n")), "{name} in {out}");
    }
}

#[test]
fn r6_show_resolvers_default_by_name() {
    let Some(names) = skip_if_no_nameserver() else { return };
    let fe = common::reserve_addr();
    let target = common::reserve_addr();
    let proxy = start(
        &format!("backend b\n  server s1 {target}\nfrontend f\n  bind {fe}\n  default_backend b\n"),
        fe,
    );
    let out = proxy.cli("show resolvers default");
    assert!(out.starts_with("Resolvers section default\n"), "{out}");
    assert!(out.contains(&format!(" nameserver {}:\n", names[0])), "{out}");
}

#[test]
fn r7_a_declared_default_is_the_only_one() {
    let fe = common::reserve_addr();
    let target = common::reserve_addr();
    let proxy = start(
        &format!(
            "resolvers default\n  nameserver ns1 127.0.0.1:{}\n\
             backend b\n  server s1 127.0.0.1:{}\nfrontend f\n  bind {fe}\n  default_backend b\n",
            target.port(),
            target.port()
        ),
        fe,
    );
    let out = proxy.cli("show resolvers");
    assert_eq!(out.matches("Resolvers section default\n").count(), 1, "{out}");
    assert!(out.contains(" nameserver ns1:\n"), "{out}");
}

#[test]
fn r8_an_unknown_resolvers_section_is_an_error() {
    let fe = common::reserve_addr();
    let target = common::reserve_addr();
    let proxy = start(
        &format!("backend b\n  server s1 {target}\nfrontend f\n  bind {fe}\n  default_backend b\n"),
        fe,
    );
    assert_eq!(proxy.cli("show resolvers nope"), "Can't find that resolvers section\n\n");
}
