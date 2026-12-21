// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `send-spoe-group <engine> <group>` in `tcp-request content` (G1),
//! `http-request` (G2) and `http-response` (G3) (C0389-SENDSPOEGRP), on top
//! of `filter spoe` (C0388). Each row sends three requests and counts the
//! NOTIFY lines the SPOA recorded: one per request, one message per group.
//!
//! Measured on the oracle (3.6-dev1, 2026-12-21): all three shapes parse
//! and notify once per request. Set `T281_ORACLE=/path/to/haproxy` to run
//! every row against the HAProxy oracle.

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
    let dir = std::env::temp_dir().join(format!("send-spoe-group-{name}-{}", std::process::id()));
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
    stream.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("write request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

/// Waits for the frontend with one real GET (a bare connect would itself
/// run the `tcp-request content` rules on the empty connection).
fn wait_ready(port: u16) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(body) = std::panic::catch_unwind(|| get(port, "/ready")) {
            return body;
        }
        if Instant::now() >= deadline {
            panic!("frontend not listening on {port}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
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
    if kind in (2, 3):
        return str(int.from_bytes(f.read(4), "big", signed=(kind == 2)))
    if kind in (4, 5):
        return str(int.from_bytes(f.read(8), "big", signed=(kind == 4)))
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
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts a backend and the SPOA, then the proxy with a `filter spoe` and
/// the given rule lines in the frontend.
fn start(name: &str, rules: &str) -> Fixture {
    start_with_args(name, "arg1=src", rules)
}

/// [`start`] with the given `args` line for the group's message.
fn start_with_args(name: &str, msg_args: &str, rules: &str) -> Fixture {
    let dir = test_dir(name);
    let fe_port = common::reserve_port();
    let def_port = common::reserve_port();
    let agent_port = common::reserve_port();
    let spoa_py = dir.join("spoa.py");
    let backend_py = dir.join("backend.py");
    std::fs::write(&spoa_py, SPOA_PY).expect("spoa.py");
    std::fs::write(&backend_py, BACKEND_PY).expect("backend.py");
    let marker = dir.join("marker.txt");

    let mut procs = vec![
        spawn_python(&backend_py, &[def_port.to_string(), "ok".to_string()]),
        spawn_python(&spoa_py, &[agent_port.to_string(), marker.to_string_lossy().into_owned()]),
    ];

    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        format!(
            "[sample]\n\
            spoe-agent sample\n  \
            messages grp-msg\n  \
            groups sample-grp\n  \
            timeout processing 2000\n  \
            use-backend spoe-be\n\n\
            spoe-message grp-msg\n  \
            args {msg_args}\n\n\
            spoe-group sample-grp\n  \
            messages grp-msg\n"
        ),
    )
    .expect("spoe.cfg");

    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 2s\n\
         frontend fe\n  bind 127.0.0.1:{fe_port}\n  filter spoe engine sample config {}\n{rules}  default_backend be_default\n\
         backend be_default\n  server s1 127.0.0.1:{def_port}\n\
         backend spoe-be\n  mode spop\n  server agent 127.0.0.1:{agent_port}\n",
        spoe_cfg.display()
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
    // The readiness GET counts as the first request, so every test makes
    // exactly three requests in all and expects three NOTIFY lines.
    assert_eq!(wait_ready(fe_port), "ok");
    Fixture { dir, fe_port, marker, procs }
}

fn notify_count(fx: &Fixture) -> usize {
    let marker = std::fs::read_to_string(&fx.marker).unwrap_or_default();
    marker.lines().filter(|l| l.starts_with("NOTIFY grp-msg")).count()
}

#[test]
fn g2_http_request_send_spoe_group_notifies_per_request() {
    // `start` already made one request (the readiness GET).
    let fx = start("http-req", "  http-request send-spoe-group sample sample-grp\n");
    for path in ["/one", "/two"] {
        assert_eq!(get(fx.fe_port, path), "ok");
    }
    assert_eq!(notify_count(&fx), 3);
}

/// A message argument reading a variable a rule set earlier sends its value
/// (the args are fetched with the stream's variables in place).
#[test]
fn g2_message_arg_reads_a_variable_set_before() {
    let fx = start_with_args(
        "http-req-var",
        "arg1=var(txn.x)",
        "  http-request set-var(txn.x) str(hello)\n  http-request send-spoe-group sample sample-grp\n",
    );
    assert_eq!(get(fx.fe_port, "/one"), "ok");
    let marker = std::fs::read_to_string(&fx.marker).unwrap_or_default();
    let lines: Vec<&str> = marker.lines().filter(|l| l.starts_with("NOTIFY grp-msg")).collect();
    assert_eq!(lines.len(), 2, "{marker}");
    assert!(lines.iter().all(|l| *l == "NOTIFY grp-msg arg1=hello"), "{marker}");
}

#[test]
fn g3_http_response_send_spoe_group_notifies_per_request() {
    let fx = start("http-res", "  http-response send-spoe-group sample sample-grp\n");
    for path in ["/one", "/two"] {
        assert_eq!(get(fx.fe_port, path), "ok");
    }
    assert_eq!(notify_count(&fx), 3);
}

#[test]
fn g1_tcp_request_content_send_spoe_group_notifies_per_request() {
    let fx = start(
        "tcp-content",
        "  tcp-request inspect-delay 200ms\n  tcp-request content send-spoe-group sample sample-grp\n",
    );
    for path in ["/one", "/two"] {
        assert_eq!(get(fx.fe_port, path), "ok");
    }
    assert_eq!(notify_count(&fx), 3);
}

fn check_cfg(name: &str, spoe_contents: &str, rules: &str) -> std::process::Output {
    let dir = test_dir(name);
    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(&spoe_cfg, spoe_contents).expect("spoe.cfg");
    let cfg_path = dir.join("cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
             frontend fe\n  bind 127.0.0.1:{}\n  filter spoe engine sample config {}\n{rules}  default_backend be\n\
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
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn send_spoe_group_unknown_group_is_refused_at_load() {
    let out = check_cfg(
        "unknown-group",
        "[sample]\nspoe-agent sample\n  messages grp-msg\n  groups sample-grp\n  timeout processing 2s\n  use-backend spoe-be\n\
         spoe-message grp-msg\n  args arg1=src\n\nspoe-group sample-grp\n  messages grp-msg\n",
        "  http-request send-spoe-group sample nosuch\n",
    );
    assert!(!out.status.success(), "unknown group must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unable to find SPOE group 'nosuch'"), "stderr: {stderr}");
}

#[test]
fn http_response_group_with_request_arg_is_refused_at_load() {
    // `req.len` is not available in `http-response` (check_send_spoe_group).
    let out = check_cfg(
        "res-req-arg",
        "[sample]\nspoe-agent sample\n  messages grp-msg\n  groups sample-grp\n  timeout processing 2s\n  use-backend spoe-be\n\
         spoe-message grp-msg\n  args reqlen=req.len\n\nspoe-group sample-grp\n  messages grp-msg\n",
        "  http-response send-spoe-group sample sample-grp\n",
    );
    assert!(!out.status.success(), "request arg in http-response must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Alcyon names the fetch; the oracle names the checkpoints instead.
    assert!(stderr.contains("Invalid SPOE message 'grp-msg'") && stderr.contains("none of which is available here"), "stderr: {stderr}");
}
