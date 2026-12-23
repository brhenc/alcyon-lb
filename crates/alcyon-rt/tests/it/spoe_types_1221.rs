// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! SPOE typed values both ways (C0411): every sample type a `spoe-message`
//! arg can carry goes to the agent with the SPOP type HAProxy gives it, and
//! every type an AGENT-ACK `set-var` carries comes back as a variable, plus
//! `unset-var` and a `set-var` with NULL.
//!
//! The SPOA (Python, run with `python3 -I`) writes each NOTIFY arg to a marker
//! file as `<name>=<type>:<raw hex>`, then answers with a `set-var(txn,<name>)`
//! holding the same typed bytes; an arg named `u` gets an `unset-var(txn,u)`
//! and one named `n` a `set-var(txn,n)` with NULL. The proxy answers with
//! `http-request return` and prints the variables, so the response body shows
//! what came back.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .or_else(|_| std::env::var("ALCYON_BIN"))
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const SPOA_PY: &str = r#"
import io, socket, struct, sys

def read_varint(f):
    v = f.read(1)[0]
    if v < 240:
        return v
    shift = 4
    while True:
        b = f.read(1)[0]
        v += b << shift
        shift += 7
        if b < 128:
            return v

def write_varint(out, v):
    if v < 240:
        out.append(v)
        return
    out.append((v & 0xFF) | 0xF0)
    i = (v - 240) >> 4
    while i >= 128:
        out.append((i & 0xFF) | 0x80)
        i = (i - 128) >> 7
    out.append(i & 0xFF)

def buf(out, data):
    write_varint(out, len(data))
    out.extend(data)

def read_typed(f):
    """The type byte and the raw value bytes that follow it."""
    t = f.read(1)[0]
    kind = t & 0x0F
    raw = bytearray()
    if kind in (2, 3, 4, 5):
        write_varint(raw, read_varint(f))
    elif kind == 6:
        raw += f.read(4)
    elif kind == 7:
        raw += f.read(16)
    elif kind in (8, 9):
        ln = read_varint(f)
        write_varint(raw, ln)
        raw += f.read(ln)
    return t, bytes(raw)

def frame(conn, typ, sid, fid, payload):
    head = bytearray()
    head.append(typ)
    head += struct.pack(">I", 1)
    write_varint(head, sid)
    write_varint(head, fid)
    body = bytes(head) + payload
    conn.sendall(struct.pack(">I", len(body)) + body)

def handle(conn):
    f = conn.makefile("rb")
    try:
        while True:
            (ln,) = struct.unpack(">I", f.read(4))
            body = f.read(ln)
            typ = body[0]
            b = io.BytesIO(body[5:])
            sid = read_varint(b)
            fid = read_varint(b)
            payload = b.read()
            if typ == 1:
                out = bytearray()
                buf(out, b"version"); out.append(8); buf(out, b"2.0")
                buf(out, b"max-frame-size"); out.append(3); write_varint(out, 16380)
                buf(out, b"capabilities"); out.append(8); buf(out, b"")
                frame(conn, 101, 0, 0, bytes(out))
            elif typ == 3:
                p = io.BytesIO(payload)
                out = bytearray()
                lines = []
                while p.tell() < len(payload):
                    p.read(read_varint(p))  # message name
                    for _ in range(p.read(1)[0]):
                        name = p.read(read_varint(p))
                        t, raw = read_typed(p)
                        lines.append(f"{name.decode()}={t & 0x0F}:{raw.hex()}")
                        if name == b"u":
                            out += bytes([2, 2, 2]); buf(out, name)
                        elif name == b"n":
                            out += bytes([1, 3, 2]); buf(out, name); out.append(0)
                        else:
                            out += bytes([1, 3, 2]); buf(out, name); out.append(t); out += raw
                with open(sys.argv[2], "a") as m:
                    m.write(" ".join(lines) + "\n")
                if len(sys.argv) > 3 and sys.argv[3] == "close":
                    return
                frame(conn, 103, sid, fid, bytes(out))
            elif typ == 2:
                return
    except (IndexError, OSError, struct.error):
        return
    finally:
        conn.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1])))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    handle(conn)
"#;

struct Fixture {
    dir: PathBuf,
    fe_port: u16,
    marker: PathBuf,
    procs: Vec<Child>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for child in &mut self.procs {
            common::stop(child);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wait_ready(port: u16, ip: &str, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect((ip, port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("{what} not listening on {ip}:{port}");
}

/// How the agent backend looks to the proxy.
#[derive(Clone, Copy, PartialEq)]
enum Agent {
    /// The SPOA answers every NOTIFY.
    Answers,
    /// The SPOA reads the NOTIFY, records it and closes the connection.
    Closes,
    /// The server's port has no listener.
    Down,
    /// The agent backend has no server.
    NoServer,
}

/// The SPOA, then the proxy: `args` is the message's arg list, `pre` lines
/// run before the SPOE event, `show` is the `lf-string` the proxy answers.
fn start(name: &str, bind_ip: &str, args: &str, pre: &str, show: &str) -> Fixture {
    let spoe = format!(
        "spoe-agent a\n  messages m\n  option var-prefix spoe\n  timeout processing 1s\n  \
         use-backend agents\nspoe-message m\n  args {args}\n  event on-frontend-http-request\n"
    );
    start_with(name, bind_ip, &spoe, pre, show, Agent::Answers)
}

/// `start` with `send-spoe-group a g` as the first `http-request` rule, for
/// a message `m` in group `g`.
fn start_group(name: &str, args: &str, pre: &str, show: &str, agent: Agent) -> Fixture {
    let spoe = format!(
        "spoe-agent a\n  groups g\n  option var-prefix spoe\n  timeout processing 1s\n  \
         use-backend agents\nspoe-message m\n  args {args}\nspoe-group g\n  messages m\n"
    );
    let pre = format!("{pre}  http-request send-spoe-group a g\n");
    start_with(name, "127.0.0.1", &spoe, &pre, show, agent)
}

fn start_with(
    name: &str,
    bind_ip: &str,
    spoe: &str,
    pre: &str,
    show: &str,
    agent: Agent,
) -> Fixture {
    let dir = std::env::temp_dir().join(format!("spoe-types-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    let fe_port = common::reserve_port();
    let agent_port = common::reserve_port();
    let marker = dir.join("marker.txt");
    let mut procs = Vec::new();
    if matches!(agent, Agent::Answers | Agent::Closes) {
        let spoa = dir.join("spoa.py");
        std::fs::write(&spoa, SPOA_PY).expect("spoa script");
        let mode = if agent == Agent::Closes {
            "close"
        } else {
            "answer"
        };
        procs.push(spawn_python(
            &spoa,
            &[
                agent_port.to_string(),
                marker.display().to_string(),
                mode.into(),
            ],
        ));
        wait_ready(agent_port, "127.0.0.1", "spoa");
    }
    let server = if agent == Agent::NoServer {
        String::new()
    } else {
        format!("  server a1 127.0.0.1:{agent_port}\n")
    };

    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(&spoe_cfg, format!("[a]\n{spoe}")).expect("spoe cfg");
    let bind = if bind_ip.contains(':') {
        format!("[{bind_ip}]")
    } else {
        bind_ip.to_string()
    };
    let cfg = dir.join("a.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 3s\n  \
             timeout server 1s\nfrontend fe\n  bind {bind}:{fe_port}\n  filter spoe engine a config {}\n{pre}  \
             http-request return status 200 content-type text/plain lf-string \"{show}\"\n\
             backend agents\n  mode spop\n{server}",
            spoe_cfg.display()
        ),
    )
    .expect("cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    procs.push(child);
    let fx = Fixture {
        dir,
        fe_port,
        marker,
        procs,
    };
    wait_ready(fe_port, bind_ip, "frontend");
    fx
}

fn spawn_python(script: &Path, args: &[String]) -> Child {
    Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn python3")
}

/// One request; the response body and the marker line the agent wrote.
fn exchange(fx: &Fixture, ip: &str) -> (String, String) {
    exchange_with(fx, ip, "GET /p HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
}

fn exchange_with(fx: &Fixture, ip: &str, req: &str) -> (String, String) {
    let mut s = TcpStream::connect((ip, fx.fe_port)).expect("connect frontend");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    s.write_all(req.as_bytes())
        .expect("write");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read response");
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    let marker = std::fs::read_to_string(&fx.marker).unwrap_or_default();
    (body, marker.trim_end().to_string())
}

/// Bool, IPv4, binary and method args reach the agent as BOOL, IPV4, BINARY
/// and STRING, and each comes back as a variable of the same value.
#[test]
fn a_bool_ipv4_bin_and_method_args_go_out_typed_and_come_back() {
    let fx = start(
        "a",
        "127.0.0.1",
        "b=bool(1) i=src x=bin(68656c6c6f) m=method",
        "",
        "b=%[var(txn.spoe.b)] i=%[var(txn.spoe.i)] x=%[var(txn.spoe.x)] m=%[var(txn.spoe.m)]",
    );
    let (body, marker) = exchange(&fx, "127.0.0.1");
    assert_eq!(
        marker, "b=1: i=6:7f000001 x=9:0568656c6c6f m=8:03474554",
        "NOTIFY args"
    );
    assert_eq!(
        body, "b=1 i=127.0.0.1 x=hello m=GET",
        "variables the ACK set"
    );
}

/// `req.body` in a message is the body that came with the head, not the head (C0414), by the
/// request event and by `send-spoe-group`, and `req.len` is what the buffer holds.
#[test]
fn b_req_body_goes_out_without_the_head() {
    let args = "x=req.body l=req.body_len s=req.body_size m=req.len";
    let show = "x=%[var(txn.spoe.x)] l=%[var(txn.spoe.l)]";
    let post = "POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    for fx in [start("body", "127.0.0.1", args, "", show), start_group("bodygrp", args, "", show, Agent::Answers)] {
        let (body, marker) = exchange_with(&fx, "127.0.0.1", post);
        let (args, len) = marker.split_once(" m=4:").unwrap_or_else(|| panic!("NOTIFY args: {marker:?}"));
        assert_eq!(args, "x=9:0568656c6c6f l=4:05 s=4:05", "NOTIFY args");
        assert!(len != "00" && len != "05", "req.len: {len}");
        assert_eq!(body, "x=hello l=5", "variables the ACK set");
    }
}

/// An IPv6 source goes out as IPV6 and comes back as an address.
#[test]
fn a_ipv6_source_goes_out_as_ipv6_and_comes_back() {
    let fx = start("v6", "::1", "i=src", "", "i=%[var(txn.spoe.i)]");
    let (body, marker) = exchange(&fx, "::1");
    assert_eq!(
        marker, "i=7:00000000000000000000000000000001",
        "NOTIFY args"
    );
    assert_eq!(body, "i=::1", "variable the ACK set");
}

/// `unset-var` removes a variable a rule set before the SPOE event, and a
/// `set-var` with NULL unsets it too, as 3.6-dev1 does; a variable the agent
/// does not name keeps its value.
#[test]
fn u_unset_var_and_a_null_set_var() {
    let fx = start(
        "u",
        "127.0.0.1",
        "u=int(1) n=int(2)",
        "  tcp-request content set-var(txn.spoe.u) str(preset)\n  \
         tcp-request content set-var(txn.spoe.n) str(preset)\n  \
         tcp-request content set-var(txn.spoe.k) str(kept)\n",
        "u=[%[var(txn.spoe.u)]] n=[%[var(txn.spoe.n)]] k=[%[var(txn.spoe.k)]]",
    );
    let (body, marker) = exchange(&fx, "127.0.0.1");
    assert_eq!(marker, "u=4:01 n=4:02", "NOTIFY args");
    assert_eq!(body, "u=[] n=[] k=[kept]", "variables after the ACK");
}

/// A fetch with no value goes out as NULL, and the NULL the agent echoes
/// back leaves the variable unset.
#[test]
fn n_a_fetch_with_no_value_goes_out_as_null() {
    let fx = start(
        "null",
        "127.0.0.1",
        "x=req.hdr(x-none) b=bool(0)",
        "",
        "x=[%[var(txn.spoe.x)]] b=%[var(txn.spoe.b)]",
    );
    let (body, marker) = exchange(&fx, "127.0.0.1");
    assert_eq!(marker, "x=0: b=1:", "NOTIFY args");
    assert_eq!(body, "x=[] b=0", "variables the ACK set");
}

/// An agent that cannot be reached, closes on the NOTIFY, or has no server:
/// the request goes on to the next rule with no variable set, every time.
#[test]
fn e_an_agent_that_fails_leaves_the_request_running() {
    for agent in [Agent::Down, Agent::Closes, Agent::NoServer] {
        let fx = start_with(
            "fail",
            "127.0.0.1",
            "spoe-agent a\n  messages m\n  option var-prefix spoe\n  timeout processing 1s\n  \
             use-backend agents\nspoe-message m\n  args b=bool(1)\n  event on-frontend-http-request\n",
            "",
            "b=[%[var(txn.spoe.b)]]",
            agent,
        );
        for round in 0..2 {
            let (body, _) = exchange(&fx, "127.0.0.1");
            assert_eq!(body, "b=[]", "round {round}");
        }
    }
}

/// `send-spoe-group`: typed args out, `set-var`, `unset-var`, a NULL
/// `set-var` and a fetch with no value, as on the request event.
#[test]
fn g_send_spoe_group_types_and_unset() {
    let fx = start_group(
        "grp",
        "u=int(1) n=int(2) b=bool(1) x=req.hdr(x-none)",
        "  http-request set-var(txn.spoe.u) str(preset)\n  http-request set-var(txn.spoe.n) str(preset)\n",
        "u=[%[var(txn.spoe.u)]] n=[%[var(txn.spoe.n)]] b=%[var(txn.spoe.b)] x=[%[var(txn.spoe.x)]]",
        Agent::Answers,
    );
    let (body, marker) = exchange(&fx, "127.0.0.1");
    assert_eq!(marker, "u=4:01 n=4:02 b=1: x=0:", "NOTIFY args");
    assert_eq!(body, "u=[] n=[] b=1 x=[]", "variables after the ACK");
}

/// `send-spoe-group` to an agent that fails: the next rule still runs.
#[test]
fn g_send_spoe_group_to_an_agent_that_fails() {
    for agent in [Agent::Down, Agent::Closes, Agent::NoServer] {
        let fx = start_group("grpfail", "b=bool(1)", "", "b=[%[var(txn.spoe.b)]]", agent);
        for round in 0..2 {
            let (body, _) = exchange(&fx, "127.0.0.1");
            assert_eq!(body, "b=[]", "round {round}");
        }
    }
}
