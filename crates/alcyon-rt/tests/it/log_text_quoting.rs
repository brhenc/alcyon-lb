// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The quoted and encoded forms of the text log fields, measured on the reference `HAProxy`
//! 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-25).
//!
//! A plain text field goes through `lf_text_len` (`src/log.c`): under `+Q` or JSON the value
//! is always quoted, so an empty one is `""`; the `-` appears only on an unquoted plain line
//! with `+M`; in CBOR an empty text writes no item, so the key takes the null primitive.
//! `%hr`/`%hs` are one variable text (`LOG_VARTEXT_START`/`END`): the quotes wrap the whole
//! `{h|}` braces, and in CBOR the field is an indefinite-length text (`7F` ... `FF`) built
//! one one-byte text chunk at a time. `%hrl`/`%hsl` are string arrays: in JSON an array of
//! strings (a missing capture is `"-"`), in CBOR an indefinite-length array of
//! indefinite-length texts, plain a space-separated list.
//!
//! A captured value is escaped with the `hdr_encode_map` (`_lf_encode_bytes`): a byte the map
//! selects is written `#XX` and, in CBOR inside the variable text, every run of unescaped
//! bytes and every `#XX` is its own short text chunk. The braces and the `|` separators are
//! not map values: in CBOR they are single raw chunks. In JSON the header map applies first,
//! then the JSON escapes, so `"` is `#22` and a backslash stays `\`-doubled.
//!
//! Three groups of frontends share the same three captures (`Host`/`X-B` request, `X-C`
//! response) and two backends: the plain group answers `200` with no `X-C`, the escape group
//! with `X-C: a"b\c` so the response captures hold `"` and `\` bytes that the maps must
//! escape. One row of the frontend has a `unique-id-format` so `%ID` is non-empty in every
//! wrapping at once. Each row asserts its own field on its own line.
//!
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Row 1: one field per row of the task's table, the `[` `]` being the format's.
const TEXT_LINE_EXPECT: &str = r#"A[-][-][-][""][""][""][""][""][""][][""][{h|}][{}]["{h|}"]["{}"]["{h|}"]["{}"][{h|}][h -]["h" ""][""]"#;
/// Row 2: same fields, JSON-encoded.
const JSON_EXPECT: &str =
    r#"{"id": "", "sslc": "", "sslv": "", "hr": "{h|}", "hs": "{}", "hrl": ["h", "-"], "hsl": ["-"]}"#;
/// Row 3: same fields, CBOR-encoded (hex on the line).
const CBOR_EXPECT: &str =
    "BF626964F66473736C63F66473736C76F66268727F617B6168617C617DFF6268737F617B617DFF6368726C9F7F6168FF7F612DFFFF6368736C9F7F612DFFFFFF";

/// Row 4: the `unique-id-format id-1234` frontend, same fields: the id is non-empty in every
/// wrapping (quoted, `+E`, `-M`, plain, and the JSON/CBOR rows below).
const TEXT_A2_EXPECT: &str =
    r#"A2[id-1234][-][-]["id-1234"][""][""]["id-1234"][""][""][id-1234]["id-1234"][{h|}][{}]["{h|}"]["{}"]["{h|}"]["{}"][{h|}][h -]["h" ""][""]"#;
const JSON_A2_EXPECT: &str =
    r#"{"id": "id-1234", "sslc": "", "sslv": "", "hr": "{h|}", "hs": "{}", "hrl": ["h", "-"], "hsl": ["-"]}"#;
const CBOR_A2_EXPECT: &str =
    "BF6269646769642D313233346473736C63F66473736C76F66268727F617B6168617C617DFF6268737F617B617DFF6368726C9F7F6168FF7F612DFFFF6368736C9F7F612DFFFFFF";

/// Rows 7 to 9: `Host: a"b` request to the backend answering `X-C: a"b\c`. `"` is `#22` in
/// every encoding (the `hdr_encode_map`); `\` is doubled in JSON (the JSON escapes apply after
/// the header map) and raw elsewhere.
const TEXT_ESC_EXPECT: &str =
    r#"B[{a#22b|}]["{a#22b|}"][{a#22b|}][a#22b -]["a#22b" ""][{a#22b\c}]["{a#22b\c}"]"#;
const JSON_ESC_EXPECT: &str = r#"{"hr": "{a#22b|}", "hrl": ["a#22b", "-"], "hs": "{a#22b\\c}"}"#;
const CBOR_ESC_EXPECT: &str =
    "BF6268727F617B6161632332326162617C617DFF6368726C9F7F6161632332326162FF7F612DFFFF6268737F617B61616323323263625C63617DFFFF";

/// One backend answering `200`; when `xc` is set the response carries `X-C: {xc}` so the
/// response capture holds it (the `"` and `\` bytes are legal header value bytes).
fn server(xc: Option<&'static str>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = l.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let mut all = Vec::new();
            while !all.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut buf) {
                    Ok(n) if n > 0 => all.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let mut resp = String::from("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n");
            if let Some(v) = xc {
                resp.push_str(&format!("X-C: {v}\r\n"));
            }
            resp.push_str("Content-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = c.write_all(resp.as_bytes());
        }
    });
    addr
}

/// One GET with the given `Host` value; the response is drained and the connection closed, so
/// the transaction logs exactly one line (`option dontlognull`).
fn get(addr: SocketAddr, host: &str) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let _ = write!(s, "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut out = [0u8; 4096];
    let _ = s.read(&mut out);
}

#[test]
fn quoted_and_encoded_text_fields_match_haproxy() {
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector");
    collector.set_nonblocking(true).expect("nonblocking");
    let sys = collector.local_addr().expect("addr");
    let srv = server(None);
    let srv_esc = server(Some(r#"a"b\c"#));
    let (p_text, p_json, p_cbor) = (
        common::reserve_addr(),
        common::reserve_addr(),
        common::reserve_addr(),
    );
    let (p_text2, p_json2, p_cbor2) = (
        common::reserve_addr(),
        common::reserve_addr(),
        common::reserve_addr(),
    );
    let (p_esc, p_escjson, p_escjson2) = (
        common::reserve_addr(),
        common::reserve_addr(),
        common::reserve_addr(),
    );
    let caps = "  capture request header Host len 10\n  capture request header X-B len 10\n  capture response header X-C len 10\n";
    let text_fmt = "A[%ID][%sslc][%sslv][%{+Q}ID][%{+Q}sslc][%{+Q}sslv][%{+Q,+E}ID][%{+Q,+E}sslc][%{+Q,+E}sslv][%{-M}ID][%{+Q,-M}ID][%hr][%hs][%{+Q}hr][%{+Q}hs][%{+Q,+E}hr][%{+Q,-M}hs][%{+E}hr][%hrl][%{+Q}hrl][%{+Q}hsl]";
    let text2_fmt = text_fmt.replace("A[", "A2[");
    let esc_fmt = "B[%hr][%{+Q}hr][%{+E}hr][%hrl][%{+Q}hrl][%hs][%{+Q}hs]";
    let enc_fmt = "%{+json}o %(id)ID %(sslc)sslc %(sslv)sslv %(hr)hr %(hs)hs %(hrl)hrl %(hsl)hsl";
    let cbor_fmt = "%{+cbor}o %(id)ID %(sslc)sslc %(sslv)sslv %(hr)hr %(hs)hs %(hrl)hrl %(hsl)hsl";
    let esc_enc = "%{+json}o %(hr)hr %(hrl)hrl %(hs)hs";
    let esc_cbor = "%{+cbor}o %(hr)hr %(hrl)hrl %(hs)hs";
    let cfg = format!(
        "defaults\n  mode http\n  option dontlognull\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend ft\n  bind {p_text}\n  log {sys} local0\n{caps}  log-format \"{text_fmt}\"\n  default_backend be\n\
         frontend fj\n  bind {p_json}\n  log {sys} local0\n{caps}  log-format \"{enc_fmt}\"\n  default_backend be\n\
         frontend fc\n  bind {p_cbor}\n  log {sys} local0\n{caps}  log-format \"{cbor_fmt}\"\n  default_backend be\n\
         frontend ft2\n  bind {p_text2}\n  unique-id-format id-1234\n  log {sys} local0\n{caps}  log-format \"{text2_fmt}\"\n  default_backend be\n\
         frontend fj2\n  bind {p_json2}\n  unique-id-format id-1234\n  log {sys} local0\n{caps}  log-format \"{enc_fmt}\"\n  default_backend be\n\
         frontend fc2\n  bind {p_cbor2}\n  unique-id-format id-1234\n  log {sys} local0\n{caps}  log-format \"{cbor_fmt}\"\n  default_backend be\n\
         frontend fe\n  bind {p_esc}\n  log {sys} local0\n{caps}  log-format \"{esc_fmt}\"\n  default_backend be_esc\n\
         frontend fe2\n  bind {p_escjson}\n  log {sys} local0\n{caps}  log-format \"{esc_enc}\"\n  default_backend be_esc\n\
         frontend fe3\n  bind {p_escjson2}\n  log {sys} local0\n{caps}  log-format \"{esc_cbor}\"\n  default_backend be_esc\n\
         backend be\n  server s1 {srv}\n\
         backend be_esc\n  server s1 {srv_esc}\n"
    );
    let path = std::env::temp_dir().join(format!("alcyon_logtext_{}.cfg", std::process::id()));
    std::fs::write(&path, cfg).expect("write config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(&bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    for p in [p_text, p_json, p_cbor, p_text2, p_json2, p_cbor2, p_esc, p_escjson, p_escjson2] {
        assert!(common::wait_listening(p), "never listened on {p:?}");
    }

    get(p_text, "h");
    get(p_json, "h");
    get(p_cbor, "h");
    get(p_text2, "h");
    get(p_json2, "h");
    get(p_cbor2, "h");
    get(p_esc, "a\"b");
    get(p_escjson, "a\"b");
    get(p_escjson2, "a\"b");

    let mut lines: Vec<String> = Vec::new();
    let mut buf = [0u8; 8192];
    let deadline = Instant::now() + Duration::from_secs(15);
    while lines.len() < 9 && Instant::now() < deadline {
        match collector.recv(&mut buf) {
            Ok(n) => lines.push(String::from_utf8_lossy(&buf[..n]).into_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("collector: {e}"),
        }
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&path);

    assert_eq!(lines.len(), 9, "log lines: {lines:?}");
    fn body(l: &str) -> &str {
        l.split_once("]: ").map_or(l, |(_, b)| b).trim_end()
    }
    let row = |prefix: &str| -> &str {
        lines
            .iter()
            .map(|l| body(l))
            .find(|b| b.starts_with(prefix))
            .unwrap_or_else(|| panic!("no line starting {prefix:?} in {lines:?}"))
    };
    assert_eq!(row("A["), TEXT_LINE_EXPECT, "text row");
    assert_eq!(row(r#"{"id": ""#), JSON_EXPECT, "json row");
    assert_eq!(row("BF626964F6"), CBOR_EXPECT, "cbor row");
    assert_eq!(row("A2["), TEXT_A2_EXPECT, "text uid row");
    assert_eq!(row(r#"{"id": "id"#), JSON_A2_EXPECT, "json uid row");
    assert_eq!(row("BF62696467"), CBOR_A2_EXPECT, "cbor uid row");
    assert_eq!(row("B["), TEXT_ESC_EXPECT, "escape text row");
    assert_eq!(row("{\"hr\""), JSON_ESC_EXPECT, "escape json row");
    assert_eq!(row("BF626872"), CBOR_ESC_EXPECT, "escape cbor row");
}

/// `_lf_encode_bytes` flushes the pending run of unescaped bytes before every escaped byte,
/// even when that run is empty, so two escaped bytes in a row have an empty text chunk (`60`)
/// between them and a leading escaped byte is preceded by one. Measured on the oracle
/// (3.5-dev11, 2026-11-28) with `X-B: a#b\x01"\q`:
/// `%{+cbor}o %(x)hr` -> `BF61787F617B 61 61 63 233233 61 62 63 233031 60 63 233232 62 5C71 61 7D FF FF` (one capture)
#[test]
fn consecutive_escaped_bytes_have_an_empty_cbor_chunk_between_them() {
    use alcyon_rt::{LogData, LogFormat};
    use alcyon_sample::{sample_registry, SampleContext};
    let caps: Vec<Option<Vec<u8>>> = vec![Some(b"a#b\x01\"\\q".to_vec())];
    let d = LogData { req_captures: Some(&caps), ..LogData::default() };
    let reg = sample_registry();
    let ctx = SampleContext { phase: &alcyon_sample::PhaseCtx::default(), live: None };
    let line = LogFormat::compile("%{+cbor}o %(x)hr", reg).expect("compiles").render(&d, reg, &ctx);
    assert_eq!(line, "BF61787F617B6161632332336162632330316063233232625C71617DFFFF");
}
