// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `filter spoe` with an `on-frontend-http-request` message (C0388): the
//! frontend notifies a SPOA agent over SPOP, and the agent's AGENT-ACK
//! `set-var` is applied as `<scope>.<var-prefix>.<name>` before any
//! `http-request` rule or routing decision.
//!
//! The SPOA and the HTTP backends are Python processes written into a
//! temp dir by the test (run with `python3 -I`, so nothing in the test
//! tree is imported). The SPOA records each NOTIFY to a marker file and
//! answers with a `set-var(sess.<prefix>.backend_name, "be_spoe")` ACK;
//! the frontend routes to `be_spoe` when that variable is set, else to
//! the default backend. A control without the filter answers from the
//! default backend and never touches the agent.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the
//! HAProxy oracle (all rows pass there).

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

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spoe-core-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    dir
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

fn get(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect frontend");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("write request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

fn wait_ready(port: u16, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("{what} not listening on {port}");
}

const SPOA_PY: &str = r#"
import socket, struct, sys

def read_varint(f):
    b = f.read(1)
    if not b:
        raise EOFError
    v = b[0]
    if v < 240:
        return v
    shift = 4
    while True:
        b = f.read(1)
        if not b:
            raise EOFError
        v += b[0] << shift
        shift += 7
        if b[0] < 128:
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

def encode_buffer(out, data):
    write_varint(out, len(data))
    out.extend(data)

def read_frame(f):
    hdr = f.read(4)
    if len(hdr) < 4:
        raise EOFError
    (length,) = struct.unpack(">I", hdr)
    body = b""
    while len(body) < length:
        chunk = f.read(length - len(body))
        if not chunk:
            raise EOFError
        body += chunk
    typ = body[0]
    pos = 5
    stream_id = read_varint_from(body, pos)
    pos += varint_len(body, pos)
    frame_id = read_varint_from(body, pos)
    pos += varint_len(body, pos)
    return typ, stream_id, frame_id, body[pos:]

def varint_len(buf, pos):
    if buf[pos] < 240:
        return 1
    n = 1
    while buf[pos + n] >= 128:
        n += 1
    return n + 1

def read_varint_from(buf, pos):
    v = buf[pos]
    if v < 240:
        return v
    shift = 4
    pos += 1
    while True:
        v += buf[pos] << shift
        shift += 7
        pos += 1
        if buf[pos - 1] < 128:
            return v

def write_frame(conn, typ, stream_id, frame_id, payload):
    out = bytearray()
    out += struct.pack(">I", 5 + len(encode_varint_bytes(stream_id)) + len(encode_varint_bytes(frame_id)) + len(payload))
    out.append(typ)
    out += struct.pack(">I", 1)
    out += encode_varint_bytes(stream_id)
    out += encode_varint_bytes(frame_id)
    out += payload
    conn.sendall(bytes(out))

def encode_varint_bytes(v):
    out = bytearray()
    write_varint(out, v)
    return bytes(out)

def read_typed(f):
    t = f.read(1)[0]
    kind = t & 0x0F
    if kind == 0:
        return "NULL"
    if kind == 1:
        return "true" if t & 0x10 else "false"
    if kind in (2, 3, 4, 5):
        # spoe_encode_data: every integer is a varint (HAProxy sends INT64).
        return f"int:{read_varint(f)}"
    if kind == 6:
        return ".".join(str(b) for b in f.read(4))
    if kind == 7:
        return ":".join(f"{b:02x}" for b in f.read(16))
    if kind == 8:
        ln = read_varint(f)
        return f.read(ln).decode("utf-8", "replace")
    if kind == 9:
        ln = read_varint(f)
        return f.read(ln).hex()
    return f"<type {kind}>"

def handle(conn):
    f = conn.makefile("rb")
    try:
        while True:
            typ, stream_id, frame_id, payload = read_frame(f)
            if typ == 1:  # HAPROXY_HELLO
                out = bytearray()
                encode_buffer(out, b"version")
                out.append(8)
                encode_buffer(out, b"2.0")
                encode_buffer(out, b"max-frame-size")
                out.append(3)
                write_varint(out, 16380)
                encode_buffer(out, b"capabilities")
                out.append(8)
                encode_buffer(out, b"")
                write_frame(conn, 101, 0, 0, bytes(out))
            elif typ == 3:  # HAPROXY_NOTIFY
                import io
                pf = io.BytesIO(payload)
                name = pf.read(read_varint(pf)).decode()
                count = pf.read(1)[0]
                args = []
                for _ in range(count):
                    aname = pf.read(read_varint(pf)).decode()
                    args.append(f"{aname}={read_typed(pf)}")
                with open(sys.argv[2], "a") as marker:
                    marker.write(f"NOTIFY {name} {' '.join(args)}\n")
                    marker.flush()
                out = bytearray()
                out.append(1)  # SET-VAR
                out.append(3)  # 3 args
                out.append(1)  # SCOPE_SESS
                encode_buffer(out, b"backend_name")
                out.append(8)
                encode_buffer(out, b"be_spoe")
                out.append(1)  # SET-VAR
                out.append(3)
                out.append(2)  # SCOPE_TXN
                encode_buffer(out, b"score")
                out.append(3)  # UINT32, a varint like every integer
                write_varint(out, 300)
                write_frame(conn, 103, stream_id, frame_id, bytes(out))
            elif typ == 2:  # HAPROXY_DISCON
                return
    except (EOFError, OSError):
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

const BACKEND_PY: &str = r#"
import socket, sys

port = int(sys.argv[1])
body = sys.argv[2].encode()
resp = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        conn.sendall(resp)
    finally:
        conn.close()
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

/// Starts the two backends and the SPOA, then the proxy with `filter spoe`
/// (or without it, when `with_filter` is false). Returns the fixture and
/// the frontend port.
fn start(name: &str, with_filter: bool) -> Fixture {
    start_with(name, with_filter, "path=path", "var(sess.spoe.backend_name) -m str be_spoe")
}

/// `start` with the message's `args` and the `use_backend be_spoe` condition.
fn start_with(name: &str, with_filter: bool, args: &str, cond: &str) -> Fixture {
    let dir = test_dir(name);
    let fe_port = common::reserve_port();
    let def_port = common::reserve_port();
    let spoe_port = common::reserve_port();
    let agent_port = common::reserve_port();
    let spoa_py = dir.join("spoa.py");
    let backend_py = dir.join("backend.py");
    std::fs::write(&spoa_py, SPOA_PY).expect("spoa.py");
    std::fs::write(&backend_py, BACKEND_PY).expect("backend.py");
    let marker = dir.join("marker.txt");

    let mut procs = vec![
        spawn_python(&backend_py, &[def_port.to_string(), "ok".to_string()]),
        spawn_python(&backend_py, &[spoe_port.to_string(), "spoe".to_string()]),
        spawn_python(&spoa_py, &[agent_port.to_string(), marker.to_string_lossy().into_owned()]),
    ];

    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        format!(
            "spoe-agent sample\n  messages check\n  option var-prefix spoe\n  timeout processing 2000\n  use-backend spoe-be\n\
         spoe-message check\n  args {args}\n  event on-frontend-http-request\n"
        ),
    )
    .expect("spoe.cfg");

    let filter_line = if with_filter {
        format!("  filter spoe config {}\n", spoe_cfg.display())
    } else {
        String::new()
    };
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 2s\n  timeout server 2s\n\
         frontend fe\n  bind 127.0.0.1:{fe_port}\n{filter_line}  use_backend be_spoe if {{ {cond} }}\n  default_backend be_default\n\
         backend be_default\n  server s1 127.0.0.1:{def_port}\n\
         backend be_spoe\n  server s1 127.0.0.1:{spoe_port}\n\
         backend spoe-be\n  mode spop\n  server agent 127.0.0.1:{agent_port}\n"
    );
    let cfg_path = dir.join("cfg");
    std::fs::write(&cfg_path, cfg).expect("cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    procs.push(child);
    wait_ready(fe_port, "frontend");
    Fixture {
        dir,
        fe_port,
        marker,
        procs,
    }
}

#[test]
fn spoe_notify_sets_var_and_routes() {
    let fx = start("route", true);
    // First request: the agent notifies and sets sess.spoe.backend_name.
    assert_eq!(get(fx.fe_port, "/spoe-test"), "spoe");
    // Second request: the persistent SPOP connection is reused.
    assert_eq!(get(fx.fe_port, "/again"), "spoe");
    let marker = std::fs::read_to_string(&fx.marker).expect("marker");
    assert!(marker.contains("NOTIFY check path=/spoe-test"), "marker: {marker}");
    assert!(marker.contains("NOTIFY check path=/again"), "marker: {marker}");
}

#[test]
fn spoe_without_filter_uses_default_backend() {
    let fx = start("control", false);
    assert_eq!(get(fx.fe_port, "/plain"), "ok");
    assert!(!fx.marker.exists(), "agent must not be contacted without the filter");
}

#[test]
fn spoe_bad_fetch_is_refused_at_load() {
    let dir = test_dir("badfetch");
    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        "spoe-agent sample\n  messages check\n  use-backend spoe-be\n\
         spoe-message check\n  args x=no.such.fetch\n  event on-frontend-http-request\n",
    )
    .expect("spoe.cfg");
    let cfg_path = dir.join("cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
             frontend fe\n  bind 127.0.0.1:{}\n  filter spoe config {}\n  default_backend be\n\
             backend be\n  server s1 127.0.0.1:1\n\
             backend spoe-be\n  mode spop\n  server agent 127.0.0.1:1\n",
            common::reserve_port(),
            spoe_cfg.display()
        ),
    )
    .expect("cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .expect("proxy -c");
    assert!(!out.status.success(), "bad fetch must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown fetch method 'no.such.fetch'"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spoe_integers_are_varints_both_ways() {
    // dst_port goes to the agent as an INT64 varint; the agent's UINT32
    // set-var of 300 comes back as the integer 300 (spoe_encode_data /
    // spoe_decode_data, include/haproxy/spoe.h).
    let fx = start_with("ints", true, "port=dst_port", "var(txn.spoe.score) -m int 300");
    assert_eq!(get(fx.fe_port, "/n"), "spoe");
    let marker = std::fs::read_to_string(&fx.marker).expect("marker");
    assert!(marker.contains(&format!("NOTIFY check port=int:{}", fx.fe_port)), "marker: {marker}");
}
