// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `filter spoe` `spoe-message` `args` with sample converters (C0388):
//! `args len=req.len,bool` and `args host=req.hdr(Host),lower` are accepted
//! at config load and the converted value goes to the agent as a SPOP BOOL /
//! lowercased STRING; a converter chain with arguments (`args v=int(5),add(3)`)
//! is accepted and evaluated at runtime; an unknown converter or fetch is
//! refused at load; and plain args and the `send-spoe-group` phase-availability
//! check keep working.
//!
//! The SPOA (Python, run with `python3 -I`) records each NOTIFY arg to a marker
//! file as `<name>=<type>:<raw hex>` and answers with a `set-var(txn,<name>)`
//! ACK holding the same typed bytes. The proxy answers with `http-request return`
//! and prints the variables, so the response body shows what came back.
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
                        out += bytes([1, 3, 2]); buf(out, name)
                        out.append(t); out += raw
                with open(sys.argv[2], "a") as m:
                    m.write(" ".join(lines) + "\n")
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

fn wait_ready(port: u16, what: &str) {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert!(common::wait_listening(addr), "{what} not listening on {port}");
}

/// The proxy answers with `http-request return` and prints the ACK's variables.
fn start(name: &str, args: &str, show: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!("spoe-conv-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    let fe_port = common::reserve_port();
    let agent_port = common::reserve_port();
    let marker = dir.join("marker.txt");

    let spoa = dir.join("spoa.py");
    std::fs::write(&spoa, SPOA_PY).expect("spoa script");
    let mut procs = vec![spawn_python(
        &spoa,
        &[agent_port.to_string(), marker.display().to_string()],
    )];
    wait_ready(agent_port, "spoa");

    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        format!(
            "[a]\nspoe-agent a\n  messages m\n  option var-prefix spoe\n  timeout processing 1s\n  use-backend agents\nspoe-message m\n  args {args}\n  event on-frontend-http-request\n"
        ),
    )
    .expect("spoe cfg");

    let cfg = dir.join("a.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 3s\n  timeout server 1s\nfrontend fe\n  bind 127.0.0.1:{fe_port}\n  filter spoe engine a config {}\n  http-request return status 200 content-type text/plain lf-string \"{show}\"\nbackend agents\n  mode spop\n  server a1 127.0.0.1:{agent_port}\n",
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
    let fx = Fixture { dir, fe_port, marker, procs };
    wait_ready(fe_port, "frontend");
    fx
}

/// One request; the response body and the marker line the agent wrote.
fn exchange(fx: &Fixture) -> (String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", fx.fe_port)).expect("connect frontend");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    s.write_all("GET /p HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".as_bytes())
        .expect("write");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read response");
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    let marker = std::fs::read_to_string(&fx.marker).unwrap_or_default();
    (body, marker.trim_end().to_string())
}

/// `args len=req.len,bool`: the converted BOOL goes out as a SPOP BOOL.
#[test]
fn c1_req_len_bool_goes_out_as_bool() {
    let fx = start("len", "len=req.len,bool", "len=%[var(txn.spoe.len)]");
    let (body, marker) = exchange(&fx);
    assert_eq!(marker, "len=1:", "NOTIFY args");
    assert_eq!(body, "len=1", "variable the ACK set");
}

/// `args host=req.hdr(Host),lower`: the lowercased string goes out as a SPOP STRING.
#[test]
fn c1_req_hdr_lower_goes_out_lowercased() {
    let fx = start("host", "host=req.hdr(Host),lower", "host=%[var(txn.spoe.host)]");
    let (body, marker) = exchange(&fx);
    assert_eq!(marker, "host=8:0178", "NOTIFY args");
    assert_eq!(body, "host=x", "variable the ACK set");
}

/// `args v=int(5),add(3)`: the converter chain with arguments is accepted
/// and evaluated at runtime (8).
#[test]
fn c2_converter_chain_with_args_is_evaluated() {
    let fx = start("v", "v=int(5),add(3)", "v=%[var(txn.spoe.v)]");
    let (body, marker) = exchange(&fx);
    assert_eq!(marker, "v=4:08", "NOTIFY args");
    assert_eq!(body, "v=8", "variable the ACK set");
}

/// `args len=req.len,no_such_conv`: the oracle refuses it at load with
/// "unknown converter 'no_such_conv'"; Alcyon must refuse it too.
#[test]
fn c3_unknown_converter_is_refused_at_load() {
    let dir = std::env::temp_dir().join(format!("spoe-conv-conv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        "[a]\nspoe-agent a\n  messages m\n  use-backend agents\nspoe-message m\n  args len=req.len,no_such_conv\n  event on-frontend-http-request\n",
    )
    .expect("spoe cfg");
    let cfg = dir.join("a.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend fe\n  bind 127.0.0.1:{}\n  filter spoe engine a config {}\n  default_backend agents\nbackend agents\n  mode spop\n  server a1 127.0.0.1:1\n",
            common::reserve_port(),
            spoe_cfg.display()
        ),
    )
    .expect("cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg)
        .output()
        .expect("proxy -c");
    assert!(!out.status.success(), "unknown converter must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown converter 'no_such_conv'"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `args x=no_such_fetch,bool`: the oracle refuses it at load with
/// "unknown fetch method 'no_such_fetch'"; Alcyon must refuse it too.
#[test]
fn c3_unknown_fetch_is_refused_at_load() {
    let dir = std::env::temp_dir().join(format!("spoe-conv-fetch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        "[a]\nspoe-agent a\n  messages m\n  use-backend agents\nspoe-message m\n  args x=no_such_fetch,bool\n  event on-frontend-http-request\n",
    )
    .expect("spoe cfg");
    let cfg = dir.join("a.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend fe\n  bind 127.0.0.1:{}\n  filter spoe engine a config {}\n  default_backend agents\nbackend agents\n  mode spop\n  server a1 127.0.0.1:1\n",
            common::reserve_port(),
            spoe_cfg.display()
        ),
    )
    .expect("cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg)
        .output()
        .expect("proxy -c");
    assert!(!out.status.success(), "unknown fetch must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown fetch method 'no_such_fetch'"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Control: plain args without converters keep working.
#[test]
fn c4_plain_args_keep_working() {
    let fx = start("path", "path=path", "path=%[var(txn.spoe.path)]");
    let (body, marker) = exchange(&fx);
    assert_eq!(marker, "path=8:022f70", "NOTIFY args");
    assert_eq!(body, "path=/p", "variable the ACK set");
}

/// Control: `send-spoe-group` in `http-response` with `req.len,bool` is
/// refused at load (the arg is not available there).
#[test]
fn c4_send_spoe_group_phase_check_keeps_working() {
    let dir = std::env::temp_dir().join(format!("spoe-conv-group-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    let spoe_cfg = dir.join("spoe.cfg");
    std::fs::write(
        &spoe_cfg,
        "[a]\nspoe-agent a\n  groups g\n  messages m\n  use-backend agents\nspoe-group g\n  messages m\nspoe-message m\n  args len=req.len,bool\n  event on-frontend-http-request\n",
    )
    .expect("spoe cfg");
    let cfg = dir.join("a.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend fe\n  bind 127.0.0.1:{}\n  filter spoe engine a config {}\n  http-response send-spoe-group a g\n  default_backend agents\nbackend agents\n  mode spop\n  server a1 127.0.0.1:1\n",
            common::reserve_port(),
            spoe_cfg.display()
        ),
    )
    .expect("cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg)
        .output()
        .expect("proxy -c");
    assert!(!out.status.success(), "send-spoe-group in http-response with req.len,bool must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Invalid SPOE message"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
