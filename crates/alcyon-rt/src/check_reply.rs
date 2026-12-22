// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The health-check reply parsers, as pure functions of the bytes a server sent (T242).
//!
//! `check.rs` drives the socket and calls these with what it has read so far and whether
//! the server has closed (`eof`). `None` means "not decided yet, read more"; a
//! [`Verdict`] is the check's result. They take no state, so the fuzz target
//! `check_reply` (fuzz/libfuzzer) feeds them arbitrary server bytes.

/// A check result decided from a reply: passed or failed, with HAProxy's status word,
/// its description, an optional code and the `info:` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub ok: bool,
    pub status: &'static str,
    pub desc: &'static str,
    pub code: Option<u16>,
    pub info: Option<String>,
}

impl Verdict {
    fn pass(status: &'static str, desc: &'static str, info: Option<String>) -> Self {
        Self { ok: true, status, desc, code: None, info }
    }

    fn fail(status: &'static str, desc: &'static str, code: Option<u16>, info: Option<String>) -> Self {
        Self { ok: false, status, desc, code, info }
    }
}

/// The reply up to its first CR or LF (`cut_crlf`).
pub fn cut_crlf(b: &[u8]) -> &[u8] {
    let end = b.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(b.len());
    &b[..end]
}

/// `chunk_asciiencode` (src/chunk.c): printable ASCII as is, every other byte as `<XX>`.
pub fn ascii_encode(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(b.len());
    for &c in b {
        if (0x20..0x7f).contains(&c) {
            out.push(char::from(c));
        } else {
            let _ = write!(out, "<{c:02X}>");
        }
    }
    out
}

/// `option redis-check`. HAProxy's rule: `expect string +PONG error-status L7STS on-error
/// %[res.payload(0,0),cut_crlf]` (src/tcpcheck.c): anything but a PONG is "Layer7 wrong
/// status", with the reply up to its first CR/LF, non-printables as `<XX>`. Measured: an
/// LDAP answer gives `info: "0<0C><02><01><01>a<07>"`.
pub fn redis(b: &[u8], eof: bool) -> Option<Verdict> {
    // `expect string +PONG\r\n`: a mismatch is not final while more data may come, so a
    // `-ERR\r\n` reply waits for the close (or a full buffer) like HAProxy.
    if b.starts_with(b"+PONG\r\n") {
        return Some(Verdict::pass("L7OK", "Layer7 check passed", Some("Redis server is ok".to_string())));
    }
    if !eof {
        return None;
    }
    // L7OK and L7STS always print a code in HAProxy's log line (src/check.c); the rule
    // sets none, so it is 0.
    Some(Verdict::fail("L7STS", "Layer7 wrong status", Some(0), Some(ascii_encode(cut_crlf(b)))))
}

/// The info of a failed SMTP `EHLO` or `QUIT` reply that has no status code: `HAProxy`'s rules
/// end on `error-status L7STS on-error "%[res.payload(4,0),ltrim(' '),cut_crlf]"
/// status-code "res.payload(0,3)"` (src/tcpcheck.c), so the status is "wrong status", the
/// code is 0, and the info is what follows the first four bytes, up to the line end.
#[must_use]
pub fn smtp_codeless_info(b: &[u8]) -> Option<String> {
    let rest = b.get(4..).unwrap_or(&[]);
    let start = rest.iter().position(|&c| c != b' ').unwrap_or(rest.len());
    let info = cut_crlf(&rest[start..]);
    (!info.is_empty()).then(|| String::from_utf8_lossy(info).into_owned())
}

/// The first three bytes as a number, 0 if they are not three digits (`res.payload(0,3)`).
fn smtp_code(b: &[u8]) -> u16 {
    b.get(0..3)
        .filter(|d| d.iter().all(u8::is_ascii_digit))
        .map_or(0, |d| d.iter().fold(0u16, |n, &c| n * 10 + u16::from(c - b'0')))
}

/// The verdict on the SMTP greeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpGreeting {
    /// A 2xx greeting: send the HELO/EHLO.
    Accepted,
    /// Not `NNN` followed by a space or CR (L7RSP), with the reply up to its line end.
    Invalid(Option<String>),
    /// Another status (L7STS): code and info.
    Failed(u16, Option<String>),
}

/// The SMTP greeting: `expect rstring ^[0-9]{3}[ \r] min-recv 4` (L7RSP, info = the reply
/// up to the line end), then `^2[0-9]{2}[ \r] min-recv 4` (L7STS). Four bytes decide, a CRLF
/// is not needed, and a multi-line greeting (`220-x`) is "invalid response". Under four bytes
/// nothing is judged while more may come; once the server has closed (`eof`) the short reply
/// is "invalid response" (measured on the reference binary for a close with no data and for
/// `22` then close: `L7RSP`), so the check ends instead of polling the closed socket.
pub fn smtp_greeting(b: &[u8], eof: bool) -> Option<SmtpGreeting> {
    if b.len() < 4 {
        if !eof {
            return None;
        }
        let line = cut_crlf(b);
        return Some(SmtpGreeting::Invalid((!line.is_empty()).then(|| ascii_encode(line))));
    }
    if !(b[..3].iter().all(u8::is_ascii_digit) && matches!(b[3], b' ' | b'\r')) {
        let line = cut_crlf(b);
        return Some(SmtpGreeting::Invalid((!line.is_empty()).then(|| ascii_encode(line))));
    }
    Some(if b[0] == b'2' {
        SmtpGreeting::Accepted
    } else {
        SmtpGreeting::Failed(smtp_code(b), smtp_codeless_info(b))
    })
}

/// The answer to QUIT: `expect rstring ^2[0-9]{2}[- \r] min-recv 4`. `Ok((code, info))` passes,
/// `Err((code, info))` is "wrong status" (also a reply cut short by the close, measured as
/// code 0); `None` waits for four bytes.
pub fn smtp_quit(b: &[u8], eof: bool) -> Option<Result<(u16, Option<String>), (u16, Option<String>)>> {
    if b.len() < 4 && !eof {
        return None;
    }
    let r = (smtp_code(b), smtp_codeless_info(b));
    let ok = b.len() >= 4 && b[0] == b'2' && b[1].is_ascii_digit() && b[2].is_ascii_digit() && matches!(b[3], b'-' | b' ' | b'\r');
    Some(if ok { Ok(r) } else { Err(r) })
}

/// The verdict on the answer to HELO/EHLO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpEhlo {
    /// The reply matches the rule: go on to QUIT.
    Accepted,
    /// The rule failed: its status code (0 if the first three bytes are not a number) and info.
    Failed(u16, Option<String>),
}

/// The SMTP answer to HELO/EHLO, possibly multi-line (`250-...` lines then `250 ...`).
///
/// `HAProxy`'s rule is the regex `^(2[0-9]{2}-[^\r]*\r\n)*2[0-9]{2}[ \r]` with no `min-recv`
/// (src/tcpcheck.c). A reply that does not match yet is not judged while more data may come,
/// and one that never matches (`450\r\n`, `XYZ\r\n`, a lone `250`) is judged only when the server
/// closes or a buffer fills: measured on HAProxy 3.5-dev8, `450\r\n` with the connection
/// held open is "Layer7 timeout". Then the code is the first three bytes if they are a
/// number, the info what follows the first four, up to the line end.
///
/// T117: this also keeps `2`, `4`, `8`, `\r\n` arriving separately from being taken for a
/// final `248` before the line ends.
pub fn smtp_reply(b: &[u8], eof: bool) -> Option<SmtpEhlo> {
    let is_2xx = |l: &[u8]| l.len() >= 3 && l[0] == b'2' && l[1].is_ascii_digit() && l[2].is_ascii_digit();
    let mut at = 0;
    let matched = loop {
        let l = &b[at..];
        if !is_2xx(l) {
            break false;
        }
        match l.get(3) {
            Some(b' ' | b'\r') => break true,
            Some(b'-') => {
                // `[^\r]*\r\n`: the line must end in CRLF.
                match l.iter().position(|&c| c == b'\r').and_then(|i| l.get(i + 1).map(|&n| (i, n))) {
                    Some((i, b'\n')) => at += i + 2,
                    _ => break false,
                }
            }
            _ => break false,
        }
    };
    if matched {
        return Some(SmtpEhlo::Accepted);
    }
    if !eof {
        return None;
    }
    Some(SmtpEhlo::Failed(smtp_code(b), smtp_codeless_info(b)))
}

/// `option ldap-check`: the reply to an anonymous bind must be an LDAPv3 BindResponse;
/// its resultCode 0 passes. The judgement is `check::ldap_bind_reply` (T238).
pub fn ldap(b: &[u8], eof: bool) -> Option<Verdict> {
    crate::check::ldap_bind_reply(b, eof).map(Verdict::from)
}

/// `option mysql-check`: the server's handshake packet, then (with `user`) the answer to
/// the client's authentication packet. The judgement is `check::mysql_reply` (T238).
pub fn mysql(b: &[u8], eof: bool, with_user: bool) -> Option<Verdict> {
    crate::check::mysql_reply(b, eof, with_user).map(Verdict::from)
}

impl From<crate::check::ProtoReply> for Verdict {
    fn from(r: crate::check::ProtoReply) -> Self {
        use crate::check::ProtoReply;
        match r {
            ProtoReply::Passed(info) => Self::pass("L7OK", "Layer7 check passed", info),
            ProtoReply::Invalid(info) => Self::fail("L7RSP", "Layer7 invalid response", None, info),
            ProtoReply::WrongStatus(code, info) => Self::fail("L7STS", "Layer7 wrong status", Some(code), info),
        }
    }
}

/// `option pgsql-check` (src/tcpcheck.c): `expect !rstring ^E min-recv 5` fails with the
/// reply from offset 6 as info, then `expect rbinary ^52000000XX000000(00|02|03|04|05|06|07|09|0A)
/// min-recv 9` passes only an authentication request (`R`, length, then one of those types).
/// Anything else is "wrong status ... unknown error"; under 9 bytes nothing is decided until
/// the server closes.
pub fn pgsql(b: &[u8], eof: bool) -> Option<Verdict> {
    if b.first() == Some(&b'E') && (b.len() >= 5 || eof) {
        let rest = b.get(6..).unwrap_or(&[]);
        let rest = &rest[..rest.iter().position(|&c| c == 0).unwrap_or(rest.len())];
        let info = (!rest.is_empty()).then(|| ascii_encode(rest));
        return Some(Verdict::fail("L7RSP", "Layer7 invalid response", None, info));
    }
    if b.len() < 9 && !eof {
        return None;
    }
    let auth_request = b.len() >= 9
        && b[0] == b'R'
        && b[1..4] == [0, 0, 0]
        && b[5..8] == [0, 0, 0]
        && matches!(b[8], 0 | 2..=7 | 9 | 10);
    Some(if auth_request {
        Verdict::pass("L7OK", "Layer7 check passed", Some("PostgreSQL server is ok".to_string()))
    } else {
        Verdict::fail("L7STS", "Layer7 wrong status", Some(0), Some("PostgreSQL unknown error".to_string()))
    })
}

/// `option ssl-hello-chk`: a TLS alert or handshake record type passes.
pub fn ssl_hello(b: &[u8], eof: bool) -> Option<Verdict> {
    let Some(&first_byte) = b.first() else {
        return eof.then(|| {
            Verdict::fail(
                "L6RSP",
                "Layer6 invalid response",
                None,
                Some("TCPCHK got an empty response at step 2".to_string()),
            )
        });
    };
    Some(if first_byte == 0x15 || first_byte == 0x16 {
        Verdict { ok: true, status: "L6OK", desc: "Layer6 check passed", code: None, info: None }
    } else {
        Verdict::fail("L6RSP", "Layer6 invalid response", None, None)
    })
}

/// `option spop-check`: the agent's reply to the HAPROXY-HELLO the check sends.
/// Mirrors `tcpcheck_spop_expect_hello` (`src/tcpcheck.c`): the frame header is a
/// 4-byte length, a type (101 AGENT-HELLO, 102 AGENT-DISCONNECT), 4-byte flags
/// that must be exactly FIN (1), and the stream/frame ids as single zero bytes.
/// An AGENT-HELLO carrying a supported `version`, a `max-frame-size` in range
/// and a `capabilities` item passes; anything else fails with L7RSP and the
/// SPOP error text as `info:`. `None` waits for the rest of the frame.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn spop(b: &[u8], eof: bool) -> Option<Verdict> {
    let invalid = || {
        Verdict::fail("L7RSP", "Layer7 invalid response", None, Some("invalid frame received".to_string()))
    };
    let fail_with = |msg: &'static str| Verdict::fail("L7RSP", "Layer7 invalid response", None, Some(msg.to_string()));
    if b.len() < 11 {
        return eof.then(invalid);
    }
    let flen = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    // The 7 header bytes after the length are part of the frame: a shorter frame
    // is invalid (and would otherwise slice `b[11..4 + flen]` backwards).
    if flen < 7 {
        return Some(invalid());
    }
    if b.len() < 4 + flen {
        return eof.then(invalid);
    }
    let body = &b[11..4 + flen];
    match b[4] {
        101 | 102 => {}
        _ => return Some(invalid()),
    }
    if b[5..9] != [0, 0, 0, 1] || b[9] != 0 || b[10] != 0 {
        return Some(invalid());
    }

    let mut seen_version = false;
    let mut seen_frame_size = false;
    let mut seen_caps = false;
    let mut disc_code: u64 = 0;
    let mut disc_msg: Option<String> = None;
    let mut off = 0usize;
    while off < body.len() {
        let Some((key_len, next)) = decode_varint(body, off) else { return Some(invalid()) };
        let Ok(key_len) = usize::try_from(key_len) else { return Some(invalid()) };
        off = next;
        if key_len == 0 || off + key_len > body.len() {
            return Some(invalid());
        }
        let key = &body[off..off + key_len];
        off += key_len;
        let Some(&type_byte) = body.get(off) else {
            return Some(invalid());
        };
        off += 1;
        match key {
            b"version" if b[4] == 101 => {
                let Some((value, next)) = read_typed_str(body, off, type_byte) else { return Some(invalid()) };
                let Some(value) = value else { return Some(invalid()) };
                off = next;
                match spop_version(value) {
                    Some(2000) => seen_version = true,
                    Some(_) => return Some(fail_with("unsupported version")),
                    None => return Some(invalid()),
                }
            }
            b"max-frame-size" if b[4] == 101 => {
                let Some((value, next)) = read_typed_int(body, off, type_byte) else { return Some(invalid()) };
                let Some(value) = value else { return Some(invalid()) };
                off = next;
                if !(256..=16_380).contains(&value) {
                    return Some(fail_with("max-frame-size too big or too small"));
                }
                seen_frame_size = true;
            }
            b"capabilities" if b[4] == 101 => {
                let Some((value, next)) = read_typed_str(body, off, type_byte) else { return Some(invalid()) };
                let Some(_) = value else { return Some(invalid()) };
                off = next;
                seen_caps = true;
            }
            b"status-code" if b[4] == 102 => {
                let Some((value, next)) = read_typed_int(body, off, type_byte) else { return Some(invalid()) };
                let Some(value) = value else { return Some(invalid()) };
                off = next;
                disc_code = value.min(0x63);
            }
            b"message" if b[4] == 102 => {
                let Some((value, next)) = read_typed_str(body, off, type_byte) else { return Some(invalid()) };
                let Some(value) = value else { return Some(invalid()) };
                off = next;
                if value.len() > 255 {
                    return Some(invalid());
                }
                disc_msg = Some(String::from_utf8_lossy(value).into_owned());
            }
            _ => {
                // Unknown item (or a recognised key in the wrong frame):
                // skip its typed value, as `spoe_skip_data` does.
                let Some(next) = skip_typed_value(body, off, type_byte) else {
                    return Some(invalid());
                };
                off = next;
            }
        }
    }

    if b[4] == 102 {
        return Some(Verdict::fail(
            "L7RSP",
            "Layer7 invalid response",
            None,
            Some(
                disc_msg.unwrap_or_else(|| spop_err_reason(disc_code).to_string()),
            ),
        ));
    }
    if !seen_version {
        return Some(fail_with("version value not found"));
    }
    if !seen_frame_size {
        return Some(fail_with("max-frame-size value not found"));
    }
    if !seen_caps {
        return Some(fail_with("capabilities value not found"));
    }
    Some(Verdict::pass("L7OK", "Layer7 check passed", Some("SPOA server is ok".to_string())))
}

/// The SPOP error text for a code (`spop_err_reasons`, `include/haproxy/mux_spop.c`).
fn spop_err_reason(code: u64) -> &'static str {
    match code {
        0 => "normal",
        1 => "I/O error",
        2 => "a timeout occurred",
        3 => "frame is too big",
        4 => "invalid frame received",
        5 => "version value not found",
        6 => "max-frame-size value not found",
        7 => "capabilities value not found",
        8 => "unsupported version",
        9 => "max-frame-size too big or too small",
        0x0a => "fragmentation not supported",
        0x0b => "invalid interlaced frames",
        0x0c => "frame-id not found",
        0x0d => "resource allocation error",
        _ => "an unknown error occurred",
    }
}

/// Decodes a SPOP varint (`decode_varint` in include/haproxy/intops.h): values
/// below 240 ride on one byte, otherwise the low 4 bits on the first byte and
/// the rest in 7-bit groups, most-significant first. `None` on truncation.
fn decode_varint(buf: &[u8], mut off: usize) -> Option<(u64, usize)> {
    let mut b = *buf.get(off)?;
    off += 1;
    if b < 240 {
        return Some((u64::from(b), off));
    }
    let mut val = u64::from(b);
    let mut shift = 4u32;
    loop {
        b = *buf.get(off)?;
        off += 1;
        // At most 10 bytes fit a u64 (4 + 7 * 9 bits): more is undecodable, and a
        // shift past 63 would overflow.
        if shift > 60 {
            return None;
        }
        val = val.checked_add(u64::from(b) << shift)?;
        shift += 7;
        if b < 128 {
            return Some((val, off));
        }
    }
}

/// Reads a string-typed SPOP value (types 8/9) at `off`. `Some((None, _))` means
/// the type byte is not a string type; `None` means undecodable.
fn read_typed_str(buf: &[u8], off: usize, type_byte: u8) -> Option<(Option<&[u8]>, usize)> {
    if type_byte & 0x0F != 8 && type_byte & 0x0F != 9 {
        return Some((None, off));
    }
    let (len, next) = decode_varint(buf, off)?;
    let len = usize::try_from(len).ok()?;
    if next + len > buf.len() {
        return None;
    }
    Some((Some(&buf[next..next + len]), next + len))
}

/// Reads an integer-typed SPOP value (types 2..=5) at `off`. `Some((None, _))`
/// means the type byte is not an integer type; `None` means undecodable.
fn read_typed_int(buf: &[u8], off: usize, type_byte: u8) -> Option<(Option<u64>, usize)> {
    if !(2..=5).contains(&(type_byte & 0x0F)) {
        return Some((None, off));
    }
    let (val, next) = decode_varint(buf, off)?;
    Some((Some(val), next))
}

/// Skips a typed SPOP value at `off` (types 0..=9); `None` for an unknown type
/// or truncation.
fn skip_typed_value(buf: &[u8], off: usize, type_byte: u8) -> Option<usize> {
    match type_byte & 0x0F {
        8 | 9 => {
            let (len, next) = decode_varint(buf, off)?;
            let len = usize::try_from(len).ok()?;
            (next + len <= buf.len()).then_some(next + len)
        }
        2..=5 => Some(decode_varint(buf, off)?.1),
        6 => (off + 4 <= buf.len()).then_some(off + 4),
        7 => (off + 16 <= buf.len()).then_some(off + 16),
        0 | 1 => Some(off),
        _ => None,
    }
}

/// `spoe_str_to_vsn` (include/haproxy/spoe.h): `MAJOR.MINOR`, major nonzero,
/// minor at most 999, whitespace allowed only around it; returns
/// `major * 1000 + minor`, `None` when unparsable. Only 2000 ("2.0") is
/// supported (`spop_supported_versions`).
fn spop_version(value: &[u8]) -> Option<u32> {
    let mut off = 0usize;
    while off < value.len() && value[off].is_ascii_whitespace() {
        off += 1;
    }
    let mut major: u32 = 0;
    let mut digits = 0;
    while off < value.len() && value[off].is_ascii_digit() {
        major = major.checked_mul(10)?.checked_add(u32::from(value[off] - b'0'))?;
        off += 1;
        digits += 1;
    }
    if digits == 0 || major == 0 || value.get(off) != Some(&b'.') {
        return None;
    }
    off += 1;
    let mut minor: u32 = 0;
    digits = 0;
    while off < value.len() && value[off].is_ascii_digit() {
        minor = minor.checked_mul(10)?.checked_add(u32::from(value[off] - b'0'))?;
        off += 1;
        digits += 1;
    }
    if digits == 0 || minor > 999 {
        return None;
    }
    while off < value.len() && value[off].is_ascii_whitespace() {
        off += 1;
    }
    (off == value.len()).then_some(major * 1000 + minor)
}

/// `tcp-check expect` on what has been read (`tcpcheck_eval_recv` /
/// `tcpcheck_eval_expect`): `None` waits for more, `Some(matched)` decides. Nothing is
/// evaluated on an empty buffer until the response ends (`last_read`: EOF or a full
/// buffer); a string or binary pattern waits for at least its length and `min-recv`; an
/// inconclusive rule without `min-recv` waits unless no more data is coming.
pub fn tcp_expect(
    pattern: &alcyon_config::ast::ResolvedTcpExpectPattern,
    min_recv: i64,
    buf: &[u8],
    last_read: bool,
) -> Option<bool> {
    use alcyon_config::ast::ResolvedTcpExpectPattern as P;
    let needed = match pattern {
        P::String(t) => t.len(),
        P::Binary(b) => b.len(),
        P::RString(_) => 0,
        // The regex is matched against the hex dump, whose length is not known up front.
        P::RBinary(_) => 0,
        // The check renders the format and calls [`tcp_expect_lf`] with the result;
        // matching the raw format text would be wrong.
        P::StringLf(_) | P::BinaryLf(_) => unreachable!("string-lf/binary-lf patterns are rendered before matching"),
    };
    tcp_expect_core(needed, min_recv, buf, last_read, || pattern.matches(buf))
}

/// The wait/decide shape of `tcp-check expect`, shared by the fixed patterns and the
/// `[!]string-lf` / `[!]binary-lf` needles: `None` waits for more, `Some(matched)` decides.
fn tcp_expect_core(
    needed: usize,
    min_recv: i64,
    buf: &[u8],
    last_read: bool,
    matched: impl FnOnce() -> bool,
) -> Option<bool> {
    let mut wait = buf.is_empty() && !last_read;
    if !wait && !last_read {
        wait = buf.len() < needed || (min_recv > 0 && (buf.len() as i64) < min_recv);
    }
    let hit = !wait && matched();
    if !wait && !hit && !last_read && min_recv == -1 {
        wait = true;
    }
    (!wait).then_some(hit)
}

/// `tcp-check expect [!]string-lf` / `[!]binary-lf` on what has been read: the check has
/// already rendered the log-format (`sess_build_logline`) and, for `binary-lf`, parsed
/// the result as hex digits, and passes the resulting needle here. The waiting is the
/// [`tcp_expect`] waiting with the needle's length in place of the pattern's.
pub fn tcp_expect_lf(needle: &[u8], min_recv: i64, buf: &[u8], last_read: bool) -> Option<bool> {
    tcp_expect_core(
        needle.len(),
        min_recv,
        buf,
        last_read,
        || needle.is_empty() || buf.windows(needle.len()).any(|w| w == needle),
    )
}

/// `parse_binary` (`src/tools.c`) on what a `binary-lf` format rendered: pairs of hex
/// digits, in either case; anything else, and an odd length, fail. The decoded bytes go
/// in `out`, cleared first (a check's reusable buffer, not a fresh allocation).
pub fn parse_binary_hex(text: &str, out: &mut Vec<u8>) -> Result<(), ()> {
    fn hex_of(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let b = text.as_bytes();
    if b.len() % 2 != 0 {
        return Err(());
    }
    out.clear();
    let mut i = 0;
    while i < b.len() {
        let hi = hex_of(b[i]).ok_or(())?;
        let lo = hex_of(b[i + 1]).ok_or(())?;
        out.push(hi * 16 + lo);
        i += 2;
    }
    Ok(())
}

/// An `http-check` reply: parsed as the check parses it, then every header value split
/// as `http-check expect hdr` splits it. Returns whether a complete response head was
/// found. For the fuzz target; the check calls the parts directly.
pub fn http_response(buf: &[u8]) -> bool {
    match crate::check::parse_http_response(buf) {
        Ok(Some(resp)) => {
            for (_, v) in &resp.headers {
                let _ = crate::check::header_values(v, false);
                let _ = crate::check::header_values(v, true);
            }
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::ProtoReply;

    #[test]
    fn smtp_multiline_reply_must_end_each_line_in_crlf() {
        // `250-` followed by a bare LF: not a reply line, the EHLO is refused at EOF.
        assert!(matches!(smtp_reply(b"250-a\nb", true), Some(SmtpEhlo::Failed(..))));
        assert!(matches!(smtp_reply(b"250-a\r\n250 b\r\n", false), Some(SmtpEhlo::Accepted)));
    }

    #[test]
    fn ldap_and_mysql_replies_become_verdicts() {
        let v = ldap(b"X", true).expect("decided");
        assert!(!v.ok);
        assert_eq!(v.status, "L7RSP");
        assert_eq!(ldap(b"", false), None);
        let v = mysql(b"", true, false).expect("decided");
        assert_eq!(v.status, "L7RSP");
        assert_eq!(v.info.as_deref(), Some("TCPCHK got an empty response at step 2"));
        assert_eq!(mysql(b"", false, false), None);
    }

    #[test]
    fn protocol_reply_conversion_keeps_status_code_and_info() {
        let v = Verdict::from(ProtoReply::Passed(Some("ok".into())));
        assert!(v.ok);
        assert_eq!((v.status, v.desc, v.code), ("L7OK", "Layer7 check passed", None));
        assert_eq!(v.info.as_deref(), Some("ok"));
        let v = Verdict::from(ProtoReply::Invalid(None));
        assert!(!v.ok);
        assert_eq!((v.status, v.desc, v.code, v.info), ("L7RSP", "Layer7 invalid response", None, None));
        let v = Verdict::from(ProtoReply::WrongStatus(3, Some("x".into())));
        assert!(!v.ok);
        assert_eq!((v.status, v.desc, v.code), ("L7STS", "Layer7 wrong status", Some(3)));
        assert_eq!(v.info.as_deref(), Some("x"));
    }

    #[test]
    fn pgsql_replies() {
        let ok = pgsql(b"R\0\0\0\x08\0\0\0\0", false).expect("decided");
        assert!(ok.ok);
        assert_eq!(ok.info.as_deref(), Some("PostgreSQL server is ok"));
        assert_eq!(pgsql(b"R\0\0", false), None);
        let bad = pgsql(b"Rxxxxxxxxx", false).expect("decided");
        assert_eq!((bad.status, bad.code), ("L7STS", Some(0)));
        assert_eq!(bad.info.as_deref(), Some("PostgreSQL unknown error"));
    }

    #[test]
    fn ssl_hello_replies() {
        let empty = ssl_hello(b"", true).expect("decided");
        assert_eq!(empty.status, "L6RSP");
        assert_eq!(empty.info.as_deref(), Some("TCPCHK got an empty response at step 2"));
        assert_eq!(ssl_hello(b"", false), None);
        for first in [0x15u8, 0x16] {
            let v = ssl_hello(&[first, 3, 3], false).expect("decided");
            assert!(v.ok);
            assert_eq!((v.status, v.desc), ("L6OK", "Layer6 check passed"));
        }
        let v = ssl_hello(b"H", false).expect("decided");
        assert!(!v.ok);
        assert_eq!(v.status, "L6RSP");
    }

    /// Builds a SPOP frame: type, flags, zero ids, then `key`/`type`/value items.
    /// String values are length-prefixed here; int values are passed pre-encoded
    /// as a varint.
    fn spop_frame(ty: u8, items: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut payload = vec![ty];
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[0, 0]);
        for (key, ty_byte, value) in items {
            payload.push(u8::try_from(key.len()).expect("short key"));
            payload.extend_from_slice(key.as_bytes());
            payload.push(*ty_byte);
            if matches!(ty_byte & 0x0F, 8 | 9) {
                payload.push(u8::try_from(value.len()).expect("short value"));
            }
            payload.extend_from_slice(value);
        }
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        frame
    }

    #[test]
    fn spop_hostile_frames_fail_without_panicking() {
        // The reply comes from the server: a frame length under the 7-byte header, a
        // varint with too many continuation bytes, or an item truncated inside a
        // complete frame is an invalid frame, decided now, never a panic or a wait.
        for flen in 1u8..=6 {
            let f = [0, 0, 0, flen, 101, 0, 0, 0, 1, 0, 0];
            let v = spop(&f, false).expect("decided");
            assert_eq!((v.ok, v.status), (false, "L7RSP"), "flen {flen}");
        }
        let mut long = vec![0xf0u8];
        long.extend([0xffu8; 16]);
        long.push(0x01);
        let mut f = vec![0, 0, 0, 0, 101, 0, 0, 0, 1, 0, 0];
        f.extend(&long);
        let n = u32::try_from(f.len() - 4).unwrap().to_be_bytes();
        f[..4].copy_from_slice(&n);
        let v = spop(&f, false).expect("decided");
        assert_eq!((v.ok, v.status), (false, "L7RSP"));
        // Key length 7 ("version") with only 3 bytes of it in the frame.
        let mut f = vec![0, 0, 0, 0, 101, 0, 0, 0, 1, 0, 0, 0xf5];
        let n = u32::try_from(f.len() - 4).unwrap().to_be_bytes();
        f[..4].copy_from_slice(&n);
        let v = spop(&f, false).expect("decided");
        assert_eq!((v.ok, v.status), (false, "L7RSP"));
    }

    /// `encode_varint` (include/haproxy/intops.h), for building replies.
    fn varint(mut i: u64) -> Vec<u8> {
        if i < 240 {
            return vec![u8::try_from(i).unwrap()];
        }
        let mut out = vec![u8::try_from(i & 0xff).unwrap() | 240];
        i = (i - 240) >> 4;
        while i >= 128 {
            out.push(u8::try_from(i & 0xff).unwrap() | 128);
            i = (i - 128) >> 7;
        }
        out.push(u8::try_from(i).unwrap());
        out
    }

    /// The test encoder and `decode_varint` agree on one, two and three bytes.
    #[test]
    fn varint_encoder_round_trips_through_the_decoder() {
        assert_eq!(varint(300), [0xfc, 0x03]);
        assert_eq!(varint(70_000), [0xf0, 0x88, 0x21]);
        for v in [0, 239, 240, 300, 2_287, 2_288, 70_000, 1 << 40] {
            assert_eq!(decode_varint(&varint(v), 0), Some((v, varint(v).len())), "{v}");
        }
    }

    /// A frame of type `ty` and `flags` around a raw item body.
    fn spop_raw(ty: u8, flags: u32, body: &[u8]) -> Vec<u8> {
        let mut payload = vec![ty];
        payload.extend_from_slice(&flags.to_be_bytes());
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(body);
        let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        frame
    }

    fn info(frame: &[u8]) -> String {
        let v = spop(frame, false).expect("decided");
        assert!(!v.ok, "{frame:?} must fail");
        assert_eq!((v.status, v.desc), ("L7RSP", "Layer7 invalid response"));
        v.info.expect("info")
    }

    #[test]
    fn spop_reply_decoding_follows_tcpcheck_spop_expect_hello() {
        const VSN: (&str, u8, &[u8]) = ("version", 8, b"2.0");
        const MFS: (&str, u8, &[u8]) = ("max-frame-size", 3, &[0xfc, 0xf0, 0x06]);
        const CAPS: (&str, u8, &[u8]) = ("capabilities", 8, b"");
        let inv = "invalid frame received";
        let hello_ok = spop_frame(101, &[VSN, MFS, CAPS]);
        let body_ok = &hello_ok[11..];

        // Header: a frame type other than AGENT-HELLO/DISCONNECT, flags other than FIN.
        assert_eq!(info(&spop_raw(103, 1, body_ok)), inv);
        assert_eq!(info(&spop_raw(101, 3, body_ok)), inv);
        // Items: a truncated key length, an empty key, a key with no type byte.
        assert_eq!(info(&spop_raw(101, 1, &[0xf0])), inv);
        assert_eq!(info(&spop_raw(101, 1, &[0])), inv);
        assert_eq!(info(&spop_raw(101, 1, b"\x01x")), inv);
        // A varint with more than ten bytes is undecodable, not a shift overflow.
        let mut long = vec![1, b'x', 3, 0xf0];
        long.extend([0x80u8; 10]);
        assert_eq!(info(&spop_raw(101, 1, &long)), inv);

        // version: not "MAJOR.MINOR" is invalid, a non-string or overlong value is
        // invalid, another version is unsupported.
        assert_eq!(info(&spop_frame(101, &[("version", 8, b"x.y"), MFS, CAPS])), inv);
        assert_eq!(info(&spop_frame(101, &[("version", 3, &[2]), MFS, CAPS])), inv);
        assert_eq!(info(&spop_raw(101, 1, b"\x07version\x08\x32ab")), inv);
        assert_eq!(info(&spop_frame(101, &[("version", 8, b"2.1"), MFS, CAPS])), "unsupported version");
        // max-frame-size: an integer in 256..=16380; a string is invalid.
        assert_eq!(
            info(&spop_frame(101, &[VSN, ("max-frame-size", 3, &[100]), CAPS])),
            "max-frame-size too big or too small"
        );
        assert_eq!(info(&spop_frame(101, &[VSN, ("max-frame-size", 8, b"4096"), CAPS])), inv);
        assert_eq!(info(&spop_frame(101, &[VSN, MFS, ("capabilities", 3, &[0])])), inv);
        // Each mandatory item, missing.
        assert_eq!(info(&spop_frame(101, &[MFS, CAPS])), "version value not found");
        assert_eq!(info(&spop_frame(101, &[VSN, CAPS])), "max-frame-size value not found");

        // Unknown items of every type are skipped (a recognised key in the wrong
        // frame too); an unknown type is invalid.
        let ok = spop_frame(
            101,
            &[
                ("n", 0, b""),
                ("t", 0x11, b""),
                ("i", 2, &[0xf5, 0x01]),
                ("u", 5, &[7]),
                ("v4", 6, &[127, 0, 0, 1]),
                ("v6", 7, &[0; 16]),
                ("s", 8, b"str"),
                ("b", 9, b"\x00\x01"),
                ("status-code", 3, &[1]),
                VSN,
                MFS,
                CAPS,
            ],
        );
        assert!(spop(&ok, false).expect("decided").ok);
        assert_eq!(info(&spop_frame(101, &[("x", 10, b""), VSN, MFS, CAPS])), inv);
        assert_eq!(info(&spop_frame(101, &[("x", 6, &[1, 2]), VSN, MFS, CAPS])), inv);

        // AGENT-DISCONNECT: the status code names the SPOP error, 14 and above are
        // "unknown"; the agent's message, when there is one, wins; a non-integer
        // code, a non-string or a message over 255 bytes is invalid.
        let texts = [
            "normal",
            "I/O error",
            "a timeout occurred",
            "frame is too big",
            "invalid frame received",
            "version value not found",
            "max-frame-size value not found",
            "capabilities value not found",
            "unsupported version",
            "max-frame-size too big or too small",
            "fragmentation not supported",
            "invalid interlaced frames",
            "frame-id not found",
            "resource allocation error",
            "an unknown error occurred",
        ];
        for (code, text) in texts.iter().enumerate() {
            let code = u64::try_from(code).unwrap();
            assert_eq!(info(&spop_frame(102, &[("status-code", 3, &varint(code))])), *text);
        }
        assert_eq!(info(&spop_frame(102, &[("status-code", 3, &varint(300))])), "an unknown error occurred");
        assert_eq!(
            info(&spop_frame(102, &[("status-code", 3, &[2]), ("message", 8, b"bye")])),
            "bye"
        );
        assert_eq!(info(&spop_frame(102, &[("status-code", 8, b"2")])), inv);
        assert_eq!(info(&spop_frame(102, &[("message", 3, &[2])])), inv);
        let mut big = vec![7];
        big.extend_from_slice(b"message");
        big.push(8);
        big.extend(varint(256));
        big.extend([b'm'; 256]);
        assert_eq!(info(&spop_raw(102, 1, &big)), inv);
    }

    #[test]
    fn spop_version_strings() {
        assert_eq!(spop_version(b" 2.0 "), Some(2000));
        assert_eq!(spop_version(b"10.999"), Some(10_999));
        for bad in [&b"0.5"[..], b"2", b".5", b"2.", b"2.1000", b"2.0x", b""] {
            assert_eq!(spop_version(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn spop_agent_hello_replies() {
        // A valid AGENT-HELLO (the frame `spoa_mock.py` sends) passes.
        let ok = spop_frame(
            101,
            &[
                ("version", 8, b"2.0"),
                ("max-frame-size", 3, &[0xfc, 0xf0, 0x06]),
                ("capabilities", 8, b""),
            ],
        );
        let v = spop(&ok, false).expect("decided");
        assert!(v.ok);
        assert_eq!((v.status, v.desc), ("L7OK", "Layer7 check passed"));
        assert_eq!(v.info.as_deref(), Some("SPOA server is ok"));

        // A truncated frame waits; an HTTP answer is an invalid frame at EOF.
        assert_eq!(spop(&ok[..10], false), None);
        let bad = spop(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).expect("decided");
        assert!(!bad.ok);
        assert_eq!((bad.status, bad.desc), ("L7RSP", "Layer7 invalid response"));
        assert_eq!(bad.info.as_deref(), Some("invalid frame received"));

        // Missing capabilities / unsupported version fail with the SPOP error text.
        let no_caps = spop_frame(101, &[("version", 8, b"2.0"), ("max-frame-size", 3, &[0xfc, 0xf0, 0x06])]);
        assert_eq!(
            spop(&no_caps, false).expect("decided").info.as_deref(),
            Some("capabilities value not found")
        );
        let old_vsn = spop_frame(
            101,
            &[
                ("version", 8, b"1.0"),
                ("max-frame-size", 3, &[0xfc, 0xf0, 0x06]),
                ("capabilities", 8, b""),
            ],
        );
        assert_eq!(
            spop(&old_vsn, false).expect("decided").info.as_deref(),
            Some("unsupported version")
        );

        // AGENT-DISCONNECT carries the agent's own message.
        let disc = spop_frame(102, &[("message", 8, b"going away")]);
        let v = spop(&disc, false).expect("decided");
        assert!(!v.ok);
        assert_eq!(v.info.as_deref(), Some("going away"));
    }

    #[test]
    fn tcp_expect_waits_and_decides() {
        use alcyon_config::ast::ResolvedTcpExpectPattern as P;
        let s = P::String("OK".into());
        assert_eq!(tcp_expect(&s, 0, b"", false), None);
        assert_eq!(tcp_expect(&s, 0, b"O", false), None);
        assert_eq!(tcp_expect(&s, 0, b"OK", false), Some(true));
        assert_eq!(tcp_expect(&s, 0, b"NO", false), Some(false));
        assert_eq!(tcp_expect(&s, 0, b"", true), Some(false));
        assert_eq!(tcp_expect(&s, 5, b"OK", false), None);
        assert_eq!(tcp_expect(&s, -1, b"NO", false), None);
        assert_eq!(tcp_expect(&s, -1, b"NO", true), Some(false));
    }

    #[test]
    #[should_panic(expected = "rendered before matching")]
    fn tcp_expect_refuses_an_unrendered_lf_pattern() {
        // A `string-lf` / `binary-lf` pattern reaches `tcp_expect` only if the check
        // evaluated it without rendering the format; matching the format text would be
        // wrong, so the arm is a bug, not a fallback.
        let s = alcyon_config::ast::ResolvedTcpExpectPattern::StringLf("a".into());
        let _ = tcp_expect(&s, 0, b"a", true);
    }

    #[test]
    fn tcp_expect_lf_waits_and_decides_on_the_rendered_needle() {
        // `tcpcheck_eval_expect`: the needle is what the log-format rendered (or the hex
        // parsed from it); the waiting uses the needle's length, the match is a substring.
        assert_eq!(tcp_expect_lf(b"OK", 0, b"", false), None); // nothing read yet: wait
        assert_eq!(tcp_expect_lf(b"OK", -1, b"O", false), None); // shorter than the needle: wait
        assert_eq!(tcp_expect_lf(b"OK", -1, b"xOKy", false), Some(true));
        assert_eq!(tcp_expect_lf(b"OK", 0, b"NO", false), Some(false)); // min-recv 0: conclusive
        assert_eq!(tcp_expect_lf(b"OK", -1, b"NO", false), None); // no min-recv: wait for more
        assert_eq!(tcp_expect_lf(b"OK", -1, b"NO", true), Some(false)); // the end: decide
        assert_eq!(tcp_expect_lf(b"OK", 5, b"xOK", false), None); // below min-recv: wait
        assert_eq!(tcp_expect_lf(b"OK", 2, b"xOK", true), Some(true));
        assert_eq!(tcp_expect_lf(b"", -1, b"anything", false), Some(true)); // empty needle matches
        assert_eq!(tcp_expect_lf(b"", 0, b"", true), Some(true));
        assert_eq!(tcp_expect_lf(b"", 5, b"", false), None); // but min-recv still waits
        assert_eq!(tcp_expect_lf(b"OK", -1, b"O", true), Some(false)); // last read, too short
    }

    #[test]
    fn parse_binary_hex_reads_pairs_and_refuses_the_rest() {
        let mut out = Vec::new();
        assert!(parse_binary_hex("4f4b", &mut out).is_ok());
        assert_eq!(out, [0x4f, 0x4b]);
        assert!(parse_binary_hex("4F4B0a", &mut out).is_ok());
        assert_eq!(out, [0x4f, 0x4b, 0x0a]);
        assert!(parse_binary_hex("", &mut out).is_ok());
        assert!(out.is_empty());
        // A stale longer buffer is truncated to the new needle.
        out.resize(8, 0);
        assert!(parse_binary_hex("4f", &mut out).is_ok());
        assert_eq!(out, [0x4f]);
        assert!(parse_binary_hex("4z", &mut out).is_err()); // not a hex digit
        assert!(parse_binary_hex("4", &mut out).is_err()); // odd length
        assert!(parse_binary_hex("4f g", &mut out).is_err()); // space is not a hex digit
    }

    #[test]
    fn http_response_reports_a_complete_head_only() {
        assert!(http_response(b"HTTP/1.1 200 OK\r\nX: a, b\r\n\r\n"));
        assert!(!http_response(b"HTTP/1.1 200 OK\r\nX: a"));
        assert!(!http_response(b"garbage\r\n\r\n"));
    }
}
