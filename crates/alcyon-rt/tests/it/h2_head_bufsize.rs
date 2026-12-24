// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What an HTTP/2 head may weigh follows `tune.bufsize` and `tune.maxrewrite`, from a client and
//! from a server (T626, VV-34). It was 15,360 bytes and 64 KiB whatever the configuration said.
//!
//! Measured on HAProxy: the last head answered is `bufsize - maxrewrite` less about a hundred
//! bytes and a few more per field; then a request is `RST_STREAM` PROTOCOL_ERROR and a response
//! a 502. (Between `bufsize - maxrewrite` and `bufsize`, 3.5-dev8 crashes on a response: no row.)
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Proc(Child, #[allow(dead_code)] tempfile::NamedTempFile);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(payload.len()).expect("length").to_be_bytes()[1..].to_vec();
    f.extend([kind, flags]);
    f.extend(sid.to_be_bytes());
    f.extend(payload);
    f
}

/// `start` and literal fields of up to 4000 bytes, `n` bytes in all, as HEADERS and CONTINUATION.
fn head(start: &[u8], n: usize, flags: u8, sid: u32) -> Vec<u8> {
    let mut b = start.to_vec();
    let mut i = 0;
    while b.len() < n {
        let v = (n - b.len()).saturating_sub(12).clamp(1, 4000);
        b.extend(b"\x00\x06");
        b.extend(format!("x-h{i:03}").as_bytes());
        // The length on a 7-bit prefix.
        if v < 127 {
            b.push(u8::try_from(v).expect("short"));
        } else {
            let mut rest = v - 127;
            b.push(127);
            while rest >= 128 {
                b.push(u8::try_from(rest & 127).expect("7 bits") | 128);
                rest >>= 7;
            }
            b.push(u8::try_from(rest).expect("7 bits"));
        }
        b.extend(vec![b'v'; v]);
        i += 1;
    }
    let last = b.chunks(16384).count() - 1;
    let mut out = Vec::new();
    for (k, c) in b.chunks(16384).enumerate() {
        out.extend(frame(if k == 0 { 1 } else { 9 }, if k == 0 { flags } else { 0 } | if k == last { 4 } else { 0 }, sid, c));
    }
    out
}

/// Reads one frame: its type, flags, stream and payload.
fn read_frame(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut h = [0u8; 9];
    s.read_exact(&mut h).ok()?;
    let mut p = vec![0; usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2])];
    s.read_exact(&mut p).ok()?;
    Some((h[3], h[4], u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff, p))
}

/// A cleartext HTTP/2 server that answers every request with a head of `n` bytes.
fn server(n: usize) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut c in l.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let _ = c.read_exact(&mut [0u8; 24]);
                let _ = c.write_all(&frame(4, 0, 0, b""));
                while let Some((kind, flags, sid, _)) = read_frame(&mut c) {
                    let _ = match (kind, flags) {
                        (4, 0) => c.write_all(&frame(4, 1, 0, b"")),
                        (1 | 9, f) if f & 4 != 0 => c.write_all(&[head(b"\x88", n, 0, sid), frame(0, 1, sid, b"ok")].concat()),
                        _ => Ok(()),
                    };
                }
            });
        }
    });
    addr
}

fn start(tune: &str, server: SocketAddr) -> (Proc, SocketAddr) {
    let fe = common::reserve_addr();
    let cfg = tempfile::NamedTempFile::new().expect("cfg");
    let text = format!(
        "global\n  {tune}\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\nbackend b\n  server s {server} proto h2\n"
    );
    std::fs::write(cfg.path(), text).expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    common::wait_listening(fe);
    (Proc(child, cfg), fe)
}

/// The outcome of an HTTP/2 request whose head is `n` bytes: a status, or `rst <code>`.
fn request(fe: SocketAddr, n: usize) -> String {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    // GET http / with `:authority: x`.
    let req = [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), frame(4, 0, 0, b""), head(b"\x82\x86\x84\x41\x01x", n, 1, 1)].concat();
    s.write_all(&req).expect("write");
    while let Some((kind, _, _, p)) = read_frame(&mut s) {
        match kind {
            1 if p[0] == 0x88 => return "200".into(),
            1 => return format!("status {:02x?}", &p[..p.len().min(8)]),
            3 => return format!("rst {}", p[3]),
            7 => return format!("goaway {}", p[7]),
            _ => {}
        }
    }
    "closed".into()
}

#[test]
fn a_request_head_may_fill_the_buffer_less_the_rewrite_room() {
    let srv = server(40);
    std::thread::scope(|t| {
        for (tune, passes, refused) in [
            ("tune.bufsize 262144", [66_000, 100_000, 260_000], 262_000),
            ("tune.bufsize 65536", [17_000, 40_000, 64_000], 65_000),
            ("tune.bufsize 16384", [1_000, 15_000, 15_200], 15_500),
            ("tune.bufsize 16384\n  tune.maxrewrite 8192", [1_000, 4_000, 8_000], 8_500),
            ("tune.bufsize 8192", [1_000, 4_000, 7_000], 7_500),
        ] {
            t.spawn(move || {
                let (_p, fe) = start(tune, srv);
                for n in passes {
                    assert_eq!(request(fe, n), "200", "{tune}: {n} bytes");
                }
                assert_eq!(request(fe, refused), "rst 1", "{tune}: {refused} bytes");
            });
        }
    });
}

#[test]
fn a_response_head_may_fill_the_buffer_less_the_rewrite_room() {
    std::thread::scope(|t| {
        for (tune, n, want) in [
            ("tune.bufsize 262144", 66_000, "200"),
            ("tune.bufsize 262144", 100_000, "200"),
            ("tune.bufsize 262144", 260_000, "200"),
            ("tune.bufsize 262144", 300_000, "502"),
            ("tune.bufsize 65536", 40_000, "200"),
            ("tune.bufsize 65536", 70_000, "502"),
            ("tune.bufsize 16384", 15_000, "200"),
            ("tune.bufsize 16384", 17_000, "502"),
            ("tune.bufsize 8192", 7_000, "200"),
            ("tune.bufsize 8192", 9_000, "502"),
        ] {
            t.spawn(move || {
                let (_p, fe) = start(tune, server(n));
                let mut s = TcpStream::connect(fe).expect("connect");
                s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
                s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").expect("write");
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got);
                let got = String::from_utf8_lossy(&got);
                assert_eq!(got.get(9..12), Some(want), "{tune}: {n} bytes");
                if want == "200" {
                    assert!(got.len() > n - 100 && got.contains("ok"), "{tune}: {n} bytes, {} came", got.len());
                    // To an HTTP/2 client too.
                    assert_eq!(request(fe, 40), "200", "{tune}: {n} bytes over h2");
                }
            });
        }
    });
}

/// Over HTTP/3 (an oracle needs QUIC). The HEADERS frame has to fit a buffer first.
#[test]
fn an_h3_request_head_may_fill_the_buffer_less_the_rewrite_room() {
    let srv = server(40);
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    std::thread::scope(|t| {
        for (tune, n, passes) in [
            ("tune.bufsize 262144", 66_000, true),
            ("tune.bufsize 262144", 200_000, true),
            ("tune.bufsize 262144", 270_000, false),
            ("tune.bufsize 16384", 14_000, true),
            ("tune.bufsize 16384", 17_000, false),
        ] {
            let crt = &crt;
            t.spawn(move || {
                let quic = common::reserve_addr();
                let (_p, _) = start(&format!("{tune}\nlisten h3\n  mode http\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n  bind quic4@{quic} ssl crt {crt} alpn h3\n  server s {srv} proto h2"), srv);
                let fields = tempfile::NamedTempFile::new().expect("fields");
                let lines: Vec<String> = (0..n / 4000).map(|i| format!("x-h{i:03}: {}", "v".repeat(3994))).chain([format!("x-last: {}", "v".repeat(n % 4000 + 1))]).collect();
                std::fs::write(fields.path(), lines.join("\n")).expect("write");
                let out = Command::new("curl")
                    .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", "--http3-only", "-k", "--max-time", "4", "-H"])
                    .arg(format!("@{}", fields.path().display()))
                    .arg(format!("https://127.0.0.1:{}/", quic.port()))
                    .output()
                    .expect("curl");
                assert_eq!(String::from_utf8_lossy(&out.stdout) == "200", passes, "{tune}: {n} bytes: {out:?}");
            });
        }
    });
}
