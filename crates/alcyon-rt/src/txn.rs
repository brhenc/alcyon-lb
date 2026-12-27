// SPDX-License-Identifier: GPL-2.0-or-later
// The message states follow HAProxy's `enum h1_state` / `http_msg` (include/haproxy/
// http_ana-t.h) and RFC 9112 section 6.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! One HTTP transaction: where its request and its response are (design 010).
//!
//! The byte movers in [`crate::proxy`] forward only the bytes a [`MsgState`] says belong
//! to the message in flight. Bytes after the end of a request -- the next pipelined
//! request -- stay in the buffer until this transaction ends; a response is held until
//! the engine has processed its head. "Where is this transaction" is answered here, by
//! state, instead of being inferred from buffer occupancy and socket states.

use alcyon_proto::h1::FieldBytes;
use crate::proxy::find_eoh;

/// How a message body is delimited (RFC 9112 section 6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// No body: a request without `Content-Length` or `Transfer-Encoding`, a response to
    /// HEAD, a 1xx, 204 or 304.
    None,
    Length(u64),
    Chunked,
    /// A response with no length: it ends when the server closes.
    UntilClose,
    /// `101 Switching Protocols`, or a 2xx to CONNECT: no longer HTTP.
    Tunnel,
}

/// Where forwarding is within one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgState {
    /// A response whose head has not arrived or not been processed yet: none of it may be
    /// forwarded. (A request is never in this state; its head is parsed before the
    /// transaction exists.)
    Waiting,
    /// The head is in the buffer, processed, and not yet forwarded in full. `left` is what
    /// remains of it, 0 until it is first measured; then the body, framed by `body`.
    Head { left: usize, body: Framing },
    Body(Body),
    Done,
    Tunnel,
    /// The body violated its own framing (a malformed chunk). Nothing more is forwarded,
    /// and the connection cannot be reused.
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    Length(u64),
    Chunked(Chunk),
    UntilClose,
}

/// Position inside a chunked body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chunk {
    /// In the chunk size, `digits` hex digits of it read so far.
    Size { size: u64, digits: u8 },
    /// After the size and before the CR, at `at` of the extensions, `len` bytes of them so
    /// far.
    Ext { size: u64, len: u16, at: Ext },
    SizeLf { size: u64 },
    Data(u64),
    DataCr,
    DataLf,
    /// At the start of a line of the trailer section, `fields` complete fields and `len`
    /// bytes of it so far.
    Trailer { len: u16, fields: u8 },
    /// In a trailer field's name, `pos` bytes of it; `forbidden` the names of
    /// [`FORBIDDEN_TRAILERS`] it may still be.
    TrailerName { len: u16, fields: u8, pos: u8, forbidden: u8 },
    TrailerValue { len: u16, fields: u8 },
    /// A CR ended a trailer field's value.
    TrailerValueLf { len: u16, fields: u8 },
    /// A CR began the blank line that ends the trailer section.
    TrailerEndLf,
}

/// Position inside the extensions of a chunk (RFC 9112 section 7.1.1):
/// `*( BWS ";" BWS name [ BWS "=" BWS ( token / quoted-string ) ] )`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ext {
    /// Blanks that only a `;` may follow: after the size or a value.
    Blank,
    /// After a `;`, before the name.
    BeforeName,
    Name,
    /// Blanks after a name.
    AfterName,
    /// After the `=`, before the value.
    BeforeValue,
    Token,
    Quoted,
    /// Just after a backslash in a quoted string.
    Escaped,
    /// Just after the closing quote.
    Closed,
}

impl Ext {
    /// The position after `b`, which is not the CR that ends the line; `None` when the
    /// grammar has no such byte here.
    fn next(self, b: u8) -> Option<Ext> {
        Some(match (self, b) {
            (Ext::Escaped, b'\t' | b' '..=b'~' | 0x80..) => Ext::Quoted,
            (Ext::Quoted, b'"') => Ext::Closed,
            (Ext::Quoted, b'\\') => Ext::Escaped,
            (Ext::Quoted, b'\t' | b' '..=b'~' | 0x80..) => Ext::Quoted,
            (Ext::Quoted | Ext::Escaped, _) => return None,
            (Ext::Blank | Ext::Name | Ext::AfterName | Ext::Token | Ext::Closed, b';') => Ext::BeforeName,
            (Ext::Name | Ext::AfterName, b'=') => Ext::BeforeValue,
            (Ext::BeforeValue, b'"') => Ext::Quoted,
            (Ext::Name, b' ' | b'\t') => Ext::AfterName,
            (Ext::Token | Ext::Closed, b' ' | b'\t') => Ext::Blank,
            (_, b' ' | b'\t') => self,
            (Ext::BeforeName | Ext::Name, _) if is_tchar(b) => Ext::Name,
            (Ext::BeforeValue | Ext::Token, _) if is_tchar(b) => Ext::Token,
            _ => return None,
        })
    }

    /// Whether the line may end here: after a name or a value, no blank between.
    fn may_end(self) -> bool {
        matches!(self, Ext::Name | Ext::Token | Ext::Closed)
    }
}

const CHUNK_START: Chunk = Chunk::Size { size: 0, digits: 0 };

impl Chunk {
    /// The position at the start of a chunked body.
    pub const START: Chunk = CHUNK_START;
}

/// Takes the chunk framing off `data` in place, from position `c` of a chunked body: the
/// chunk sizes, extensions and line ends, the last chunk and the trailer section go, the
/// chunk data moves to the front (`HAProxy` writes a body it does not frame by
/// `H1_MF_CHNK` as its HTX DATA blocks, T442). Returns how many bytes of data are now at
/// the front, and `Some(n)` when the body ended after `n` bytes of `data` (the rest is not
/// this message's). `Err` at a framing violation, with the data before it at the front.
/// Every byte is read once, so a body cut anywhere, a size line too, comes out the same.
pub fn dechunk(c: &mut Chunk, data: &mut [u8]) -> (usize, Result<Option<usize>, ()>) {
    let (mut i, mut w) = (0, 0);
    while i < data.len() {
        if let Chunk::Data(n) = *c {
            let take = usize::try_from(n).unwrap_or(usize::MAX).min(data.len() - i);
            data.copy_within(i..i + take, w);
            i += take;
            w += take;
            *c = if take as u64 == n { Chunk::DataCr } else { Chunk::Data(n - take as u64) };
            continue;
        }
        match c.scan(&data[i..=i], &mut 0, false).1 {
            Ok(Some(next)) => *c = next,
            Ok(None) => return (w, Ok(Some(i + 1))),
            Err(()) => return (w, Err(())),
        }
        i += 1;
    }
    (w, Ok(None))
}

/// The longest chunk extension accepted (the trailer section has its own cap,
/// [`MAX_TRAILER_SECTION`]). `HAProxy` parses a chunk-size line only once it is all in the
/// buffer: with the default `tune.bufsize` (16384), a 16300-byte extension passes and a
/// 16330-byte one does not (3.5-dev8). Past that it relays nothing more of the message.
/// Without a cap, a server that sends an extension or trailers for ever had them relayed
/// for ever (893 MB in 6 s, T248).
const MAX_CHUNK_LINE: u16 = 16 * 1024;

/// The largest trailer section accepted, its fields with their line ends. `HAProxy` holds
/// the section in HTX with the blocks around it, whole: with the default `tune.bufsize`, a
/// field of 16315 bytes of value passes and one of 16320 does not, with the rest of the
/// message in the buffer or not (3.5-dev8, T281). The section of the first is 16322 bytes.
const MAX_TRAILER_SECTION: u16 = 16323;

/// The most trailer fields accepted: `tune.http.maxhdr` (101) less one, as for a head.
/// `HAProxy` 3.5-dev8 relays 100 and answers 502 to 101.
const MAX_TRAILER_FIELDS: u8 = 100;

/// The fields that frame or route a message, which `HAProxy` refuses in a trailer section
/// (`http_trailers_to_htx`, src/http_htx.c). At most 8, one bit each.
const FORBIDDEN_TRAILERS: [&[u8]; 8] =
    [b"host", b"content-length", b"connection", b"proxy-connection", b"keep-alive", b"upgrade", b"te", b"transfer-encoding"];

/// A chunk size of 2^52 or more: `HAProxy`'s `h1_parse_chunk_size` refuses it, so that a
/// peer reading sizes as floating-point numbers is never fed one it rounds.
const CHUNK_SIZE_LIMIT: u64 = 1 << 52;

/// A token character (RFC 9110 section 5.6.2), as a field name is made of.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl Chunk {
    /// Whether forwarding may stop here: the start of a chunk-size line, or inside chunk
    /// data. A chunk-size line is forwarded only once it is complete, and the last-chunk
    /// line only with the whole trailer section after it, as `HAProxy` parses each only once
    /// it is all in its buffer: a trailer section it refuses, or that does not fit, relays
    /// none of it (T281, review r2#9: Alcyon relayed the last-chunk line and up to 100 fields).
    fn at_boundary(self) -> bool {
        matches!(self, Chunk::Size { digits: 0, .. } | Chunk::Data(_) | Chunk::DataCr)
    }

    /// A chunk extension, or a trailer section, as long as it may be: one more byte of it
    /// is refused.
    fn over_cap(self) -> bool {
        match self {
            Chunk::Ext { len, .. } => len >= MAX_CHUNK_LINE,
            Chunk::Trailer { len, .. }
            | Chunk::TrailerName { len, .. }
            | Chunk::TrailerValue { len, .. }
            | Chunk::TrailerValueLf { len, .. } => len >= MAX_TRAILER_SECTION,
            _ => false,
        }
    }

    /// In the trailer section, after the last-chunk line.
    fn in_trailer(self) -> bool {
        matches!(
            self,
            Chunk::Trailer { .. } | Chunk::TrailerName { .. } | Chunk::TrailerValue { .. } | Chunk::TrailerValueLf { .. } | Chunk::TrailerEndLf
        )
    }

    /// Scans `data`; returns how many bytes belong to the body and the state after them:
    /// `Ok(Some(_))` wants more, `Ok(None)` is the end of the message, `Err` is a framing
    /// violation (the bytes counted are the valid ones before it).
    ///
    /// With `whole_lines`, the bytes counted stop at the last line boundary
    /// ([`Self::at_boundary`]) and the state is the one there: the rest is scanned again
    /// when more has arrived. A violation counts only up to the boundary before it.
    ///
    /// The syntax is `HAProxy`'s (`h1_parse_chunk_size`, and the header parser for the
    /// trailer section): the size 1 or more hex digits, below 2^52, then extensions
    /// ([`Ext`]), ended by CRLF with no blank before it; data then
    /// CRLF; trailer fields with a token name, a colon and no NUL or lone CR in the value,
    /// none of [`FORBIDDEN_TRAILERS`], each line ended by CRLF or LF (tasks/T276, V&V VV-2).
    ///
    /// `pay` gains what `HAProxy` counts of the body in its HTX message: the data bytes, and
    /// one more for the end of the message (`HTX_BLK_EOT`).
    #[allow(clippy::too_many_lines)]
    fn scan(mut self, data: &[u8], pay: &mut u64, whole_lines: bool) -> (usize, Result<Option<Chunk>, ()>) {
        let mut i = 0;
        let mut commit = (0, self, *pay);
        while i < data.len() {
            if let Chunk::Data(n) = self {
                let take = usize::try_from(n).unwrap_or(usize::MAX).min(data.len() - i);
                *pay += take as u64;
                i += take;
                let left = n - take as u64;
                self = if left == 0 { Chunk::DataCr } else { Chunk::Data(left) };
                commit = (i, self, *pay);
                continue;
            }
            let b = data[i];
            i += 1;
            let end_of_size = |size: u64| if size == 0 { Chunk::Trailer { len: 0, fields: 0 } } else { Chunk::Data(size) };
            let next = match self {
                Chunk::Size { size, digits } => match b {
                    b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                        let size = (size << 4) | u64::from(char::from(b).to_digit(16).unwrap_or(0));
                        if size >= CHUNK_SIZE_LIMIT {
                            Err(())
                        } else {
                            Ok(Chunk::Size { size, digits: digits.saturating_add(1) })
                        }
                    }
                    _ if digits == 0 => Err(()),
                    b' ' | b'\t' => Ok(Chunk::Ext { size, len: 1, at: Ext::Blank }),
                    b';' => Ok(Chunk::Ext { size, len: 1, at: Ext::BeforeName }),
                    b'\r' => Ok(Chunk::SizeLf { size }),
                    _ => Err(()),
                },
                Chunk::Ext { len, .. } if len >= MAX_CHUNK_LINE => Err(()),
                Chunk::Ext { size, at, .. } if b == b'\r' && at.may_end() => Ok(Chunk::SizeLf { size }),
                Chunk::Ext { size, len, at } => at.next(b).map(|at| Chunk::Ext { size, len: len + 1, at }).ok_or(()),
                Chunk::SizeLf { size } => match b {
                    b'\n' => Ok(end_of_size(size)),
                    _ => Err(()),
                },
                Chunk::DataCr => match b {
                    b'\r' => Ok(Chunk::DataLf),
                    _ => Err(()),
                },
                Chunk::DataLf => match b {
                    b'\n' => Ok(CHUNK_START),
                    _ => Err(()),
                },
                Chunk::Trailer { len, .. }
                | Chunk::TrailerName { len, .. }
                | Chunk::TrailerValue { len, .. }
                | Chunk::TrailerValueLf { len, .. }
                    if len >= MAX_TRAILER_SECTION =>
                {
                    Err(())
                }
                Chunk::Trailer { len, fields } => match b {
                    b'\r' => Ok(Chunk::TrailerEndLf),
                    b'\n' => {
                        *pay += 1;
                        return (i, Ok(None));
                    }
                    // An obs-fold continues the field before it.
                    b' ' | b'\t' if fields > 0 => Ok(Chunk::TrailerValue { len: len + 1, fields: fields - 1 }),
                    _ if fields >= MAX_TRAILER_FIELDS => Err(()),
                    _ if is_tchar(b) => Ok(Chunk::TrailerName { len: len + 1, fields, pos: 0, forbidden: 0xff }.name_byte(b)),
                    _ => Err(()),
                },
                Chunk::TrailerName { len, fields, pos, forbidden } => match b {
                    b':' => {
                        let exact = FORBIDDEN_TRAILERS.iter().enumerate().any(|(k, n)| forbidden & (1 << k) != 0 && n.len() == usize::from(pos));
                        if exact {
                            Err(())
                        } else {
                            Ok(Chunk::TrailerValue { len: len + 1, fields })
                        }
                    }
                    _ if is_tchar(b) => Ok(Chunk::TrailerName { len: len + 1, fields, pos, forbidden }.name_byte(b)),
                    _ => Err(()),
                },
                Chunk::TrailerValue { len, fields } => match b {
                    b'\r' => Ok(Chunk::TrailerValueLf { len: len + 1, fields }),
                    b'\n' => Ok(Chunk::Trailer { len: len + 1, fields: fields + 1 }),
                    0 => Err(()),
                    _ => Ok(Chunk::TrailerValue { len: len + 1, fields }),
                },
                Chunk::TrailerValueLf { len, fields } => match b {
                    b'\n' => Ok(Chunk::Trailer { len: len + 1, fields: fields + 1 }),
                    _ => Err(()),
                },
                Chunk::TrailerEndLf => match b {
                    b'\n' => {
                        *pay += 1;
                        return (i, Ok(None));
                    }
                    _ => Err(()),
                },
                Chunk::Data(_) => unreachable!("handled above"),
            };
            match next {
                Ok(c) => {
                    self = c;
                    if c.at_boundary() {
                        commit = (i, c, *pay);
                    }
                }
                Err(()) if whole_lines => {
                    *pay = commit.2;
                    return (commit.0, Err(()));
                }
                Err(()) => return (i - 1, Err(())),
            }
        }
        if whole_lines {
            *pay = commit.2;
            return (commit.0, Ok(Some(commit.1)));
        }
        (i, Ok(Some(self)))
    }

    /// A trailer name that has just gained `b`: the forbidden names it may still be.
    fn name_byte(self, b: u8) -> Chunk {
        let Chunk::TrailerName { len, fields, pos, mut forbidden } = self else { return self };
        let lower = b.to_ascii_lowercase();
        for (k, n) in FORBIDDEN_TRAILERS.iter().enumerate() {
            if n.get(usize::from(pos)) != Some(&lower) {
                forbidden &= !(1 << k);
            }
        }
        Chunk::TrailerName { len, fields, pos: pos.saturating_add(1), forbidden }
    }
}

impl MsgState {
    /// The state a message starts in once its head is processed.
    #[must_use]
    pub fn head(body: Framing) -> Self {
        MsgState::Head { left: 0, body }
    }

    /// The state a message framed by `body` is in once its head is consumed.
    fn after_head(body: Framing) -> Self {
        match body {
            Framing::None | Framing::Length(0) => MsgState::Done,
            Framing::Length(n) => MsgState::Body(Body::Length(n)),
            Framing::Chunked => MsgState::Body(Body::Chunked(CHUNK_START)),
            Framing::UntilClose => MsgState::Body(Body::UntilClose),
            Framing::Tunnel => MsgState::Tunnel,
        }
    }

    /// This state as read over a buffer that holds none of the head (an HTTP/2 or HTTP/3
    /// request head still in its HTX, X4): a head not yet consumed is skipped, its body read
    /// from the first byte.
    #[must_use]
    pub fn past_head(self) -> Self {
        match self {
            MsgState::Head { body, .. } => Self::after_head(body),
            s => s,
        }
    }

    /// Consumes the bytes of `data` that belong to this message, from its current
    /// position, and returns how many there were. The rest of `data` is not this
    /// message's.
    pub fn advance(&mut self, data: &[u8]) -> usize {
        self.advance_counted(data, &mut 0)
    }

    /// [`Self::advance`], adding to `pay` the bytes of body `HAProxy` counts in the HTX
    /// message (see [`htx_head_size`]): the payload without its framing.
    pub fn advance_counted(&mut self, data: &[u8], pay: &mut u64) -> usize {
        let mut used = 0;
        loop {
            match *self {
                MsgState::Waiting | MsgState::Done | MsgState::Error => return used,
                // A tunnel's bytes are counted as a body's (`HAProxy`'s channel totals; T514).
                MsgState::Tunnel | MsgState::Body(Body::UntilClose) => {
                    *pay += (data.len() - used) as u64;
                    return data.len();
                }
                MsgState::Head { left, body } => {
                    let left = if left == 0 {
                        match find_eoh(&data[used..]) {
                            Some((h, e)) => h + e,
                            None => return used,
                        }
                    } else {
                        left
                    };
                    let n = left.min(data.len() - used);
                    used += n;
                    if n < left {
                        *self = MsgState::Head { left: left - n, body };
                        return used;
                    }
                    *self = Self::after_head(body);
                }
                MsgState::Body(Body::Length(n)) => {
                    let avail = (data.len() - used) as u64;
                    if avail < n {
                        *self = MsgState::Body(Body::Length(n - avail));
                        *pay += avail;
                        return data.len();
                    }
                    *pay += n;
                    used += usize::try_from(n).unwrap_or(usize::MAX);
                    *self = MsgState::Done;
                }
                MsgState::Body(Body::Chunked(c)) => {
                    let (n, next) = c.scan(&data[used..], pay, true);
                    used += n;
                    *self = match next {
                        Ok(Some(c)) => MsgState::Body(Body::Chunked(c)),
                        Ok(None) => MsgState::Done,
                        Err(()) => MsgState::Error,
                    };
                    return used;
                }
            }
        }
    }

    /// For a body being re-framed (an HTTP/1 response sent as HTTP/2 DATA): moves this
    /// state through `data`, which starts at the body's current position, appending the
    /// payload bytes (chunk framing removed) to `out` until `out` holds `limit` of them,
    /// and returns how many bytes of `data` were consumed. Framing bytes with no payload
    /// after them, such as the last-chunk and trailer, are consumed even at the limit, so
    /// a body whose payload has all been taken reaches [`MsgState::Done`] without more
    /// room being made. Only a body state moves; any other consumes nothing.
    pub fn take_body(&mut self, data: &[u8], limit: usize, out: &mut Vec<u8>) -> usize {
        self.take_body_in(data, limit, out, false)
    }

    /// [`Self::take_body`] that stops where a chunked body's trailer section begins (T520):
    /// the section is left in `data` for [`Self::trailer_section`], to go out as the
    /// protocol's trailers rather than be skipped.
    pub fn take_body_to_trailers(&mut self, data: &[u8], limit: usize, out: &mut Vec<u8>) -> usize {
        self.take_body_in(data, limit, out, true)
    }

    /// Whether a chunked body is at the first byte of its trailer section (the last-chunk
    /// line is behind it).
    #[must_use]
    pub fn at_trailer_section(&self) -> bool {
        matches!(self, MsgState::Body(Body::Chunked(Chunk::Trailer { len: 0, fields: 0 })))
    }

    /// The length of the trailer section at the start of `data`, with the blank line that ends
    /// the message, when the body [`Self::at_trailer_section`] and all of it is here. `None`
    /// while the rest is to come; a section that is not valid is `None` too (the read side
    /// refuses those before they reach a client, T281).
    #[must_use]
    pub fn trailer_section(&self, data: &[u8]) -> Option<usize> {
        match *self {
            MsgState::Body(Body::Chunked(c)) => match c.scan(data, &mut 0, false) {
                (n, Ok(None)) => Some(n),
                _ => None,
            },
            _ => None,
        }
    }

    /// How many bytes at the front of `data` (which starts at this message's current position)
    /// carry at most `max` bytes of payload, and that payload: what a bandwidth limit lets go
    /// (T701). A head, the chunk lines and the trailers are none, and the framing after the last
    /// payload byte goes with it.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // each cast is at most `data.len()`
    pub fn payload_upto(&self, data: &[u8], max: u64) -> (usize, u64) {
        let mut i = self.head_window(data);
        let mut c = match *self {
            MsgState::Head { .. } if i == 0 => return (0, 0),
            MsgState::Head { body: Framing::Chunked, .. } => CHUNK_START,
            MsgState::Body(Body::Chunked(c)) => c,
            MsgState::Head { body: Framing::None, .. } | MsgState::Waiting | MsgState::Done | MsgState::Error => return (data.len(), 0),
            MsgState::Head { body: Framing::Length(n), .. } | MsgState::Body(Body::Length(n)) => {
                let pay = max.min(n).min((data.len() - i) as u64);
                return (if pay == n { data.len() } else { i + pay as usize }, pay);
            }
            MsgState::Head { .. } | MsgState::Body(Body::UntilClose) | MsgState::Tunnel => {
                let pay = max.min((data.len() - i) as u64);
                return (i + pay as usize, pay);
            }
        };
        let mut pay = 0;
        while i < data.len() {
            if let Chunk::Data(left) = c {
                let n = left.min((data.len() - i) as u64).min(max - pay);
                if n == 0 {
                    return (i, pay);
                }
                i += n as usize;
                pay += n;
                c = if n == left { Chunk::DataCr } else { Chunk::Data(left - n) };
                continue;
            }
            // Past the end of the message, or no chunk: nothing here to count.
            let (n, Ok(Some(next))) = c.scan(&data[i..=i], &mut 0, false) else { break };
            c = next;
            i += n;
            if matches!(c, Chunk::Trailer { .. }) {
                break;
            }
        }
        (data.len(), pay)
    }

    fn take_body_in(&mut self, data: &[u8], limit: usize, out: &mut Vec<u8>, to_trailers: bool) -> usize {
        let start = out.len();
        let room = |out: &Vec<u8>| limit.saturating_sub(out.len() - start);
        match *self {
            MsgState::Body(Body::UntilClose) => {
                let n = data.len().min(room(out));
                out.extend_from_slice(&data[..n]);
                n
            }
            MsgState::Body(Body::Length(left)) => {
                let n = usize::try_from(left).unwrap_or(usize::MAX).min(data.len()).min(room(out));
                out.extend_from_slice(&data[..n]);
                *self = if n as u64 == left { MsgState::Done } else { MsgState::Body(Body::Length(left - n as u64)) };
                n
            }
            MsgState::Body(Body::Chunked(mut c)) => {
                let mut i = 0;
                while i < data.len() {
                    if let Chunk::Data(left) = c {
                        let n = usize::try_from(left).unwrap_or(usize::MAX).min(data.len() - i).min(room(out));
                        if n == 0 {
                            break;
                        }
                        out.extend_from_slice(&data[i..i + n]);
                        i += n;
                        let left = left - n as u64;
                        c = if left == 0 { Chunk::DataCr } else { Chunk::Data(left) };
                        continue;
                    }
                    let (n, next) = c.scan(&data[i..=i], &mut 0, false);
                    i += n;
                    match next {
                        Ok(Some(next)) => {
                            c = next;
                            if to_trailers && matches!(c, Chunk::Trailer { len: 0, fields: 0 }) {
                                *self = MsgState::Body(Body::Chunked(c));
                                return i;
                            }
                        }
                        Ok(None) => {
                            *self = MsgState::Done;
                            return i;
                        }
                        Err(()) => {
                            *self = MsgState::Error;
                            return i;
                        }
                    }
                }
                *self = MsgState::Body(Body::Chunked(c));
                i
            }
            _ => 0,
        }
    }

    /// Measures a head whose length is not known yet, once it is final, so the window is
    /// a subtraction from then on rather than a scan for the blank line on every query.
    pub fn measure_head(&mut self, data: &[u8]) {
        self.measure_head_by(|| find_eoh(data));
    }

    /// [`Self::measure_head`] of a head whose end `eoh` finds: a buffer that knows it
    /// (`Buf::eoh`) does not look for it again.
    pub fn measure_head_by(&mut self, eoh: impl FnOnce() -> Option<(usize, usize)>) {
        if let MsgState::Head { left: 0, body } = *self {
            if let Some((h, e)) = eoh() {
                *self = MsgState::Head { left: h + e, body };
            }
        }
    }

    /// Records that the first `n` bytes of `data` -- which starts at this message's
    /// current position and is what [`Self::window`] measured -- were forwarded. A head
    /// is measured on all of `data` first: a partial send may stop inside it.
    pub fn consume(&mut self, data: &[u8], n: usize) {
        self.consume_counted(data, n, &mut 0);
    }

    /// [`Self::consume`], adding to `pay` what [`Self::advance_counted`] counts.
    pub fn consume_counted(&mut self, data: &[u8], n: usize, pay: &mut u64) {
        self.measure_head(data);
        let used = self.advance_counted(&data[..n], pay);
        debug_assert_eq!(used, n, "forwarded past the end of the message");
    }

    /// What the body bytes of `data` (from this message's current position) hold, without
    /// moving: a framing violation, a line or trailer section past its cap, or a line held
    /// back until the rest of it is here. Only a chunked body holds anything back.
    #[must_use]
    pub fn check_body(&self, data: &[u8]) -> BodyCheck {
        let mut s = *self;
        let used = s.advance(data);
        let broken = s == MsgState::Error;
        if broken {
            // The state at the last line boundary before the violation.
            s = *self;
            s.advance(&data[..used]);
        }
        let MsgState::Body(Body::Chunked(mut c)) = s else {
            return if broken { BodyCheck::Broken } else { BodyCheck::Fine };
        };
        // What is past the last line boundary is one partial line (a chunk-size line, or the
        // last-chunk line and its trailer section): no chunk data, no end of the message.
        for i in used..data.len() {
            let Ok(next) = c.scan(&data[i..=i], &mut 0, false).1 else {
                return if c.over_cap() { BodyCheck::TooLarge { trailer: c.in_trailer() } } else { BodyCheck::Broken };
            };
            let Some(next) = next else { return BodyCheck::Fine };
            c = next;
        }
        if used == data.len() {
            BodyCheck::Fine
        } else {
            BodyCheck::Held { at: used, trailer: c.in_trailer() }
        }
    }

    /// Whether this message is held whole, its head included, until more of it arrives: its
    /// head is not sent yet, and `data` (`cap` bytes or more) ends in its trailer section.
    /// `HAProxy` moves the head out of its input buffer into HTX and reads on, so it knows
    /// whether the section fits before the head goes anywhere: a 16320-byte trailer field
    /// behind a head is refused whole (a 502, or no request at all), a 15000-byte one behind
    /// 2000 bytes of data passes (T281). The buffer holding `data` is made larger meanwhile
    /// ([`Self::check_body`] refuses the section past its cap before that is full).
    #[must_use]
    pub fn holds_trailer(&self, data: &[u8], cap: usize) -> bool {
        data.len() >= cap
            && matches!(self, MsgState::Head { body: Framing::Chunked, .. })
            && matches!(self.check_body(data), BodyCheck::Held { trailer: true, .. })
    }

    /// How many bytes at the front of `data` belong to this message, without moving.
    #[must_use]
    ///
    /// None of `data` when the body breaks its framing in it: `HAProxy` parses what it read
    /// before it forwards any, and forwards nothing of a read in which the parse fails
    /// (a chunk `5\r\nhelloXX` after the head relays no `hello`; T281).
    pub fn window(&self, data: &[u8]) -> usize {
        let mut s = *self;
        let n = s.advance(data);
        if s == MsgState::Error {
            0
        } else {
            n
        }
    }

    #[must_use]
    pub fn is_done(&self) -> bool {
        *self == MsgState::Done
    }

    /// How many bytes at the front of `data` are this message's head, still to forward:
    /// none once the head has gone.
    #[must_use]
    pub fn head_window(&self, data: &[u8]) -> usize {
        let mut s = *self;
        s.measure_head(data);
        match s {
            MsgState::Head { left, .. } => left.min(data.len()),
            _ => 0,
        }
    }

    /// Where in `data` -- which starts at this message's current position -- the first
    /// trailer line ended by a lone LF is, if any. `HAProxy` accepts such a line and
    /// forwards it ended by CRLF; the proxy rewrites it before forwarding, so the next hop
    /// is never handed line ends it may read otherwise (tasks/T276).
    #[must_use]
    pub fn trailer_bare_lf(&self, data: &[u8]) -> Option<usize> {
        let mut i = 0;
        let mut c = match *self {
            MsgState::Head { left, body: Framing::Chunked } => {
                i = if left == 0 { find_eoh(data).map(|(h, e)| h + e)? } else { left };
                CHUNK_START
            }
            MsgState::Body(Body::Chunked(c)) => c,
            _ => return None,
        };
        while i < data.len() {
            if let Chunk::Data(n) = c {
                let take = usize::try_from(n).unwrap_or(usize::MAX).min(data.len() - i);
                i += take;
                c = if take as u64 == n { Chunk::DataCr } else { Chunk::Data(n - take as u64) };
                continue;
            }
            if data[i] == b'\n' && matches!(c, Chunk::Trailer { .. } | Chunk::TrailerValue { .. }) {
                return Some(i);
            }
            match c.scan(&data[i..=i], &mut 0, false) {
                (1, Ok(Some(next))) => c = next,
                _ => return None,
            }
            i += 1;
        }
        None
    }

    /// The `http-hardening` rows that refuse a trailer (4, 10 and 11 of `hardening`), on a
    /// trailer section that is whole in `data`, which starts at this message's current
    /// position: a refused section is made one [`Self::check_body`] and [`Self::window`]
    /// refuse, by a NUL where its first name was, so nothing of it is ever forwarded and the
    /// message ends as one whose trailers do not parse does.
    #[inline]
    pub fn refuse_trailers(&self, data: &mut [u8], hardening: u32) {
        use alcyon_proto::http_hardening::{HTTP_HRD_REJ_CTL_IN_HDR, HTTP_HRD_REJ_HDR_FOLD, HTTP_HRD_REJ_USCORE_TLR_NAM};
        if hardening & (HTTP_HRD_REJ_CTL_IN_HDR | HTTP_HRD_REJ_HDR_FOLD | HTTP_HRD_REJ_USCORE_TLR_NAM) != 0 && self.is_chunked() {
            self.refuse_chunked_trailers(data, hardening);
        }
    }

    /// Whether what is left of this message is a chunked body, or a head and one.
    #[must_use]
    #[inline]
    pub const fn is_chunked(&self) -> bool {
        matches!(self, MsgState::Head { body: Framing::Chunked, .. } | MsgState::Body(Body::Chunked(_)))
    }

    /// [`Self::refuse_trailers`] of a chunked message, with a row that refuses.
    #[inline(never)]
    fn refuse_chunked_trailers(&self, data: &mut [u8], hardening: u32) {
        use alcyon_proto::http_hardening::{HTTP_HRD_REJ_CTL_IN_HDR, HTTP_HRD_REJ_HDR_FOLD, HTTP_HRD_REJ_USCORE_TLR_NAM};
        let (mut i, mut c) = match *self {
            MsgState::Head { left, body: Framing::Chunked } => {
                let head = if left == 0 { find_eoh(data).map(|(h, e)| h + e) } else { Some(left) };
                let Some(head) = head else { return };
                (head, CHUNK_START)
            }
            MsgState::Body(Body::Chunked(c)) => (0, c),
            _ => return,
        };
        while i < data.len() && !matches!(c, Chunk::Trailer { len: 0, fields: 0 }) {
            if let Chunk::Data(n) = c {
                let take = usize::try_from(n).unwrap_or(usize::MAX).min(data.len() - i);
                i += take;
                c = if take as u64 == n { Chunk::DataCr } else { Chunk::Data(n - take as u64) };
                continue;
            }
            let (1, Ok(Some(next))) = c.scan(&data[i..=i], &mut 0, false) else { return };
            c = next;
            i += 1;
        }
        let Some((n, Ok(None))) = data.get(i..).map(|d| c.scan(d, &mut 0, false)) else { return };
        let refused = data[i..i + n].split(|&b| b == b'\n').any(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if matches!(line.first(), Some(b' ' | b'\t')) && hardening & HTTP_HRD_REJ_HDR_FOLD != 0 {
                return true;
            }
            // (A fold is all value; a name holds no control byte.)
            let name = if matches!(line.first(), Some(b' ' | b'\t')) { 0 } else { line.iter().position(|&b| b == b':').unwrap_or(0) };
            hardening & HTTP_HRD_REJ_USCORE_TLR_NAM != 0 && line[..name].contains(&b'_')
                || hardening & HTTP_HRD_REJ_CTL_IN_HDR != 0 && line.iter().any(|&b| b != b'\t' && b.is_ascii_control())
        });
        if refused {
            data[i] = 0;
        }
    }

    /// Rewrites in place each whole chunk-size line of `data` -- which starts at this
    /// message's current position -- the way `HAProxy` writes it out of HTX: the size in
    /// upper-case hex without leading zeros, no blanks, no extension (`0005;a=b` is `5`,
    /// `a` is `A`). Returns the new length of `data`; the bytes past it are stale.
    ///
    /// A size line is never forwarded until it is whole ([`Chunk::at_boundary`]), so no
    /// line is rewritten after any of it has gone. A partial line, the bytes from a framing
    /// violation on, and what follows the end of the message (a pipelined request) are
    /// kept as they are; the violation is [`Self::check_body`]'s to judge. Nothing moves
    /// until a line has shrunk: per chunk, the cost is a scan of its size line.
    ///
    /// With `drop_trailers` (`option http-drop-request-trailers`, `-response-`), a trailer
    /// section that is whole in `data` is cut to the blank line that ends the message, as
    /// `HAProxy` skips the trailer blocks when it writes the message out; one that is not
    /// whole yet is left as it is, to be cut when the rest of it has come (the section is
    /// never forwarded in parts, see [`Chunk::at_boundary`]).
    pub fn canonical_chunk_lines(&self, data: &mut [u8], drop_trailers: bool, hardening: u32) -> usize {
        let mut i = 0;
        let mut c = match *self {
            MsgState::Head { left, body: Framing::Chunked } => {
                i = if left == 0 {
                    match find_eoh(data) {
                        Some((h, e)) => h + e,
                        None => return data.len(),
                    }
                } else {
                    left
                };
                CHUNK_START
            }
            MsgState::Body(Body::Chunked(c)) => c,
            _ => return data.len(),
        };
        // `w` trails `i` by what the lines rewritten so far have shed.
        let mut w = i;
        let keep_rest = |data: &mut [u8], i: usize, w: usize| {
            if w != i {
                data.copy_within(i.., w);
            }
            w + data.len() - i
        };
        while i < data.len() {
            if let Chunk::Data(n) = c {
                let take = usize::try_from(n).unwrap_or(usize::MAX).min(data.len() - i);
                if w != i {
                    data.copy_within(i..i + take, w);
                }
                i += take;
                w += take;
                c = if take as u64 == n { Chunk::DataCr } else { Chunk::Data(n - take as u64) };
                continue;
            }
            if matches!(c, Chunk::Trailer { len: 0, fields: 0 }) {
                if drop_trailers {
                    // The last-chunk line is behind us: all of the section, or none of it.
                    let mut pay = 0;
                    return match c.scan(&data[i..], &mut pay, false) {
                        // Only a blank line (`\r\n`, or a lone `\n` that cannot be widened in place).
                        (n, Ok(None)) if n <= 2 => keep_rest(data, i, w),
                        (n, Ok(None)) => {
                            data[w..w + 2].copy_from_slice(b"\r\n");
                            i += n;
                            w += 2;
                            keep_rest(data, i, w)
                        }
                        _ => keep_rest(data, i, w),
                    };
                }
                // A trailer section held whole is written out as HAProxy writes its HTX
                // trailers (T363f); a partial one is left for when it is whole.
                if let (n, Ok(None)) = c.scan(&data[i..], &mut 0, false) {
                    w += normalize_trailer_section(data, i, n, w, hardening);
                    return keep_rest(data, i + n, w);
                }
            }
            if c != CHUNK_START {
                // The CRLF after a chunk's data, or the trailer section.
                let b = data[i];
                match c.scan(&[b], &mut 0, false) {
                    (1, Ok(next)) => {
                        // T302: HAProxy writes trailer names lowercased.
                        data[w] = if matches!(next, Some(Chunk::TrailerName { .. })) { b.to_ascii_lowercase() } else { b };
                        i += 1;
                        w += 1;
                        match next {
                            Some(next) => c = next,
                            None => return keep_rest(data, i, w),
                        }
                    }
                    _ => return keep_rest(data, i, w),
                }
                continue;
            }
            // A size line: scanned whole, then written as HAProxy would.
            let mut j = i;
            let mut s = c;
            let size = loop {
                let Some(&b) = data.get(j) else { return keep_rest(data, i, w) };
                j += 1;
                match s.scan(&[b], &mut 0, false) {
                    (1, Ok(Some(next))) => {
                        if let Chunk::SizeLf { size } = s {
                            c = next;
                            break size;
                        }
                        s = next;
                    }
                    _ => return keep_rest(data, i, w),
                }
            };
            let mut line = [0u8; 18];
            let len = chunk_size_line(size, &mut line);
            let line = &line[..len];
            if w != i || &data[i..j] != line {
                data[w..w + line.len()].copy_from_slice(line);
            }
            w += line.len();
            i = j;
        }
        w
    }
}

/// Rewrites the trailer section `data[from..from + len]` (whole, and valid per [`Chunk::scan`])
/// to `data[to..]`, `to <= from`, the way `HAProxy` writes trailers out of HTX
/// (`h1_headers_to_hdr_list` then `h1_format_htx_trailers`): the name in lower case, a fold
/// (`CRLF` or `LF` then a blank) made of blanks, the value without the blanks around it
/// and `: ` between them, `CRLF` at the end of the line. Returns the bytes written.
///
/// The output never outgrows the input, so it is written in place: where `HAProxy` adds a
/// byte the input has not got (`x:v`, `x:`, a line ended by a lone LF) it is left out, the
/// field meaning the same. Nothing is allocated.
fn normalize_trailer_section(data: &mut [u8], from: usize, len: usize, to: usize, hardening: u32) -> usize {
    let is_blank = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let end = from + len;
    let (mut r, mut w) = (from, to);
    loop {
        // The blank line ends the section.
        if data[r] == b'\n' || data[r..end] == *b"\r\n" {
            let n = end - r;
            data.copy_within(r..end, w);
            return w + n - to;
        }
        let name_len = data[r..end].iter().position(|&b| b == b':').unwrap_or(0);
        // A trailer the hardening mask deletes (rows 6, 8, 9) is cut whole; the rows that
        // refuse one are `MsgState::refuse_trailers`'s.
        if hardening != 0
            && (hardening & alcyon_proto::http_hardening::HTTP_HRD_DEL_ALL_TLR != 0
                || hardening & alcyon_proto::http_hardening::HTTP_HRD_DEL_USCORE_TLR_NAM != 0
                    && data[r..r + name_len].contains(&b'_')
                || hardening & alcyon_proto::http_hardening::HTTP_HRD_DEL_UNREG_TLR != 0
                    && name_len > 1 && data[r + 1] == b'-' && matches!(data[r], b'x' | b'X'))
        {
            // The value runs to a line end that no blank follows, as below.
            let mut le = r + name_len + 1;
            while data[le] != b'\n' || matches!(data[le + 1], b' ' | b'\t') {
                le += 1;
            }
            r = le + 1;
            continue;
        }
        // The value runs to a line end that no blank follows.
        let vs = r + name_len + 1;
        let mut le = vs;
        while data[le] != b'\n' || matches!(data[le + 1], b' ' | b'\t') {
            le += 1;
        }
        let line_end = le + 1;
        let mut ve = if le > vs && data[le - 1] == b'\r' { le - 1 } else { le };
        let mut vb = vs;
        while vb < ve && is_blank(data[vb]) {
            vb += 1;
        }
        while ve > vb && is_blank(data[ve - 1]) {
            ve -= 1;
        }
        let value_len = ve - vb;
        let room = line_end - r;
        // `name: value\r\n`, else without the space, else ended by a lone LF.
        let (space, crlf) = if name_len + 2 + value_len + 2 <= room {
            (true, true)
        } else if name_len + 1 + value_len + 2 <= room {
            (false, true)
        } else {
            (false, false)
        };
        data[r..r + name_len].make_ascii_lowercase();
        data.copy_within(r..r + name_len, w);
        // The value moves before the colon and the space are written: with room to spare
        // they may stand where its first byte was.
        let vo = w + name_len + 1 + usize::from(space);
        data.copy_within(vb..ve, vo);
        for b in &mut data[vo..vo + value_len] {
            if *b == b'\r' || *b == b'\n' {
                *b = b' ';
            }
        }
        data[w + name_len] = b':';
        if space {
            data[w + name_len + 1] = b' ';
        }
        let mut o = vo + value_len;
        if crlf {
            data[o] = b'\r';
            o += 1;
        }
        data[o] = b'\n';
        o += 1;
        r = line_end;
        w = o;
    }
}

/// Writes the size line of a chunk of `size` bytes at the front of `out` as `HAProxy`
/// does (`h1_append_chunk_size`): upper-case hex without leading zeros, then CRLF.
/// Returns its length, at most 18 (16 digits and the CRLF).
pub fn chunk_size_line(size: u64, out: &mut [u8]) -> usize {
    let digits = (64 - size.leading_zeros()).div_ceil(4).max(1) as usize;
    for (k, d) in out[..digits].iter_mut().enumerate() {
        *d = b"0123456789ABCDEF"[((size >> (4 * (digits - 1 - k))) & 0xf) as usize];
    }
    out[digits..digits + 2].copy_from_slice(b"\r\n");
    digits + 2
}

/// What [`MsgState::check_body`] finds in the bytes of a body that are here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyCheck {
    /// Nothing wrong, and nothing held back.
    Fine,
    /// The body violates its framing.
    Broken,
    /// A chunk extension, or a trailer section (`trailer`), is longer than it may be.
    TooLarge { trailer: bool },
    /// A chunk-size line, or the last-chunk line and the trailer section after it
    /// (`trailer`), from offset `at`, is held back until its end arrives.
    Held { at: usize, trailer: bool },
}

impl BodyCheck {
    /// Whether the body cannot go on in a buffer of `cap` bytes holding `len`: it is broken,
    /// or a trailer section held back fills the buffer, so the end it waits for has no room
    /// to arrive (`tune.bufsize` below the cap). A chunk-size line that fills the buffer is
    /// waited on, as `HAProxy` 3.5-dev8 does, until a time-out: a 20000-byte extension
    /// behind a request head that went out draws the server's answer, not a close (T281).
    #[must_use]
    pub fn stuck(self, len: usize, cap: usize) -> bool {
        match self {
            BodyCheck::Broken | BodyCheck::TooLarge { .. } => true,
            BodyCheck::Held { at, trailer } => trailer && at == 0 && len >= cap,
            BodyCheck::Fine => false,
        }
    }
}

/// The request body a `wait-for-body` saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReqBody {
    /// This many bytes of a `Content-Length` body, read in the request buffer behind the head.
    InPlace(usize),
    /// A body that had to be un-framed (chunked): the decoded bytes.
    Owned(Vec<u8>),
}

/// Where `http-request` rules are held for a body: the rule list (the frontend's or the
/// backend's), the rule to run next, and when the wait ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyWait {
    pub backend: bool,
    pub rule: usize,
    pub deadline: alcyon_sched::Tick,
    /// A `tarpit`, not a `wait-for-body`: the request is held until `deadline` whatever the
    /// client does, and `timeout client` does not apply meanwhile.
    pub tarpit: bool,
    /// The backend's `tcp-request content` rules wait for their `inspect-delay` (`backend`
    /// is set, `rule` is unused): the frontend's rules and the routing are not run again.
    pub inspect: bool,
    /// An `http-request do-resolve` waits (T489): the cache mark it asked worker 0 at is in
    /// `TcpSession::dr_wait` (a `u32` mark here would grow every session by 8, `struct_sizes`).
    pub resolve: bool,
}

/// Where `http-response` rules are held for a body: the rule list (the backend's, then
/// the frontend's), the rule to run next, and when the wait ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RspWait {
    pub list: usize,
    pub rule: usize,
    pub deadline: alcyon_sched::Tick,
    /// The backend's `tcp-response content` rules wait for the end of their
    /// `inspect-delay` (`WAIT_END`); `list` and `rule` are unused.
    pub inspect: bool,
}

/// How much of a message body `data` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyProgress {
    /// The body goes on beyond `data`.
    Partial,
    /// `data` holds the whole body (and perhaps what follows it).
    Complete,
    /// The body violates its framing.
    Error,
}

/// Reads the body of a message framed `framing` from `data`, the bytes after its head:
/// the body's own bytes, chunk framing removed, are appended to `out`.
pub fn read_body(framing: Framing, data: &[u8], out: &mut Vec<u8>) -> BodyProgress {
    let mut state = match framing {
        Framing::None | Framing::Length(0) | Framing::Tunnel => return BodyProgress::Complete,
        Framing::Length(n) => MsgState::Body(Body::Length(n)),
        Framing::Chunked => MsgState::Body(Body::Chunked(CHUNK_START)),
        Framing::UntilClose => MsgState::Body(Body::UntilClose),
    };
    state.take_body(data, usize::MAX, out);
    match state {
        MsgState::Done => BodyProgress::Complete,
        MsgState::Error => BodyProgress::Error,
        _ => BodyProgress::Partial,
    }
}

/// The length announced for the body of a request framed `framing`, `data` being the bytes
/// after its head: its `Content-Length`, or what has come of a chunked body and the rest of
/// the chunk that is arriving.
pub fn announced_size(framing: Framing, data: &[u8]) -> u64 {
    if let Framing::Length(n) = framing {
        return n;
    }
    if framing != Framing::Chunked {
        return 0;
    }
    let mut state = MsgState::Body(Body::Chunked(CHUNK_START));
    let mut body = Vec::new();
    state.take_body(data, usize::MAX, &mut body);
    let rest = if let MsgState::Body(Body::Chunked(Chunk::Data(n))) = state { n } else { 0 };
    body.len() as u64 + rest
}

/// The header fields of a raw head, in order, an obs-fold continuation line joined to the
/// field it continues. A line that is neither a field nor a continuation is skipped, and a
/// continuation still joins the last field before it. Borrowed from the head: only a folded
/// field is copied.
#[derive(Clone)]
struct Fields<'a> {
    lines: std::iter::Peekable<std::str::Split<'a, char>>,
}

fn fields(head: &str) -> Fields<'_> {
    let mut lines = head.split('\n').peekable();
    lines.next();
    Fields { lines }
}

impl<'a> Iterator for Fields<'a> {
    type Item = (&'a str, std::borrow::Cow<'a, str>);

    fn next(&mut self) -> Option<Self::Item> {
        let line = |l: &'a str| l.strip_suffix('\r').unwrap_or(l);
        let is_fold = |l: &str| l.starts_with([' ', '\t']);
        // The next field line; continuations before the first field have nothing to join.
        let (k, v) = loop {
            let l = line(self.lines.next()?);
            if is_fold(l) {
                continue;
            }
            if let Some((k, v)) = l.split_once(':') {
                break (k.trim(), v.trim());
            }
        };
        let mut value = std::borrow::Cow::Borrowed(v);
        // Up to the next field line: continuations join this one, other lines are skipped.
        while let Some(&next) = self.lines.peek() {
            let l = line(next);
            if is_fold(l) {
                let o = value.to_mut();
                o.push(' ');
                o.push_str(l.trim());
            } else if l.contains(':') {
                break;
            }
            self.lines.next();
        }
        Some((k, value))
    }
}

/// The body length every `Content-Length` line of a head gives, read as `HAProxy`'s
/// `http_parse_cont_len_header` reads it: each line a comma-separated list of decimal
/// values, all equal. `None` without one, or when they do not agree on one value (a head
/// the parser refuses).
fn content_length<K: FieldBytes, V: FieldBytes>(fields: impl Iterator<Item = (K, V)>) -> Option<u64> {
    let mut len = None;
    for (_, v) in fields.filter(|(k, _)| k.field_bytes().eq_ignore_ascii_case(b"content-length")) {
        let v = v.field_bytes();
        if v.ends_with(b",") {
            return None;
        }
        for word in v.split(|&b| b == b',').map(trim_sp_ht) {
            if word.is_empty() || !word.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let n = word.iter().try_fold(0u64, |n, &d| n.checked_mul(10)?.checked_add(u64::from(d - b'0')))?;
            if len.is_some_and(|l| l != n) {
                return None;
            }
            len = Some(n);
        }
    }
    len
}

/// The `Transfer-Encoding` lines of a head, all of them, as one list.
fn codings<K: FieldBytes, V: FieldBytes>(fields: impl Iterator<Item = (K, V)>, is_response: bool) -> alcyon_proto::h1::TransferCodings {
    alcyon_proto::h1::TransferCodings::of(fields, is_response)
}

/// How a request body is framed, from its head. A request without a length has no body
/// (RFC 9112 section 6.3, rule 7). `Transfer-Encoding` wins over `Content-Length`; the
/// proxy removes the `Content-Length` of such a request before this is asked.
///
/// Every `Transfer-Encoding` and `Content-Length` line counts, as for the next hop: the
/// first one alone framed `gzip` and `chunked` on two lines as a request without a body,
/// and its body as the client's next request (tasks/T276, V&V VV-1). A head whose lines
/// disagree is refused by the parser before this is asked.
#[must_use]
pub fn request_framing(head: &[u8]) -> Framing {
    match framing_fields(head) {
        Some(f) => request_framing_of(f.te(), f.cl()),
        None => request_framing_general(head),
    }
}

/// [`request_framing`] from the `Transfer-Encoding` and `Content-Length` fields of a head.
fn request_framing_of<K: FieldBytes, V: FieldBytes>(te: impl Iterator<Item = (K, V)>, cl: impl Iterator<Item = (K, V)>) -> Framing {
    if codings(te, false).present {
        // Without a final `chunked` the request has no length and is refused (400);
        // were it to get here, chunked is the reading that forwards nothing unframed.
        return Framing::Chunked;
    }
    match content_length(cl) {
        Some(0) | None => Framing::None,
        Some(n) => Framing::Length(n),
    }
}

/// [`request_framing`] read through [`fields`], for any head.
#[cold]
#[inline(never)]
fn request_framing_general(head: &[u8]) -> Framing {
    let head = String::from_utf8_lossy(head);
    request_framing_of(fields(&head), fields(&head))
}

/// How a response body is framed, from its head and the request it answers.
#[must_use]
pub fn response_framing(head: &str, req_method: Option<&str>, status: u16) -> Framing {
    if let Some(f) = response_framing_before_fields(req_method, status) {
        return f;
    }
    match framing_fields(head.as_bytes()) {
        Some(f) => response_body_framing(f.te(), f.cl()),
        None => response_framing_general(head),
    }
}

/// The framing of a response its status or its request's method settles, whatever its
/// headers say.
fn response_framing_before_fields(req_method: Option<&str>, status: u16) -> Option<Framing> {
    let is = |m: &str| req_method.is_some_and(|r| r.eq_ignore_ascii_case(m));
    if status == 101 || (is("CONNECT") && (200..300).contains(&status)) {
        return Some(Framing::Tunnel);
    }
    if is("HEAD") || (100..200).contains(&status) || status == 204 || status == 304 {
        return Some(Framing::None);
    }
    None
}

/// [`response_body_framing`] read through [`fields`], for any head.
#[cold]
#[inline(never)]
fn response_framing_general(head: &str) -> Framing {
    response_body_framing(fields(head), fields(head))
}

/// How a response with a body is framed, from its `Transfer-Encoding` and `Content-Length`
/// fields.
fn response_body_framing<K: FieldBytes, V: FieldBytes>(te: impl Iterator<Item = (K, V)>, cl: impl Iterator<Item = (K, V)>) -> Framing {
    let te = codings(te, true);
    if te.present {
        return if te.chunked_last { Framing::Chunked } else { Framing::UntilClose };
    }
    match content_length(cl) {
        Some(n) => Framing::Length(n),
        None => Framing::UntilClose,
    }
}

/// Whether `str::trim` trims this byte of an ASCII string (`char::is_whitespace`: unlike
/// `u8::is_ascii_whitespace`, with the vertical tab).
const fn ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ')
}

/// `str::trim_start` of ASCII bytes.
fn ascii_trim_start(s: &[u8]) -> &[u8] {
    &s[s.iter().position(|&b| !ws(b)).unwrap_or(s.len())..]
}

/// `str::trim_end` of ASCII bytes.
fn ascii_trim_end(s: &[u8]) -> &[u8] {
    &s[..s.iter().rposition(|&b| !ws(b)).map_or(0, |z| z + 1)]
}

/// `s.split(|&b| b == b'\n')`, the line ends found with `memchr` (T433).
fn split_lf(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(s);
    std::iter::from_fn(move || {
        let r = rest?;
        if let Some(i) = memchr::memchr(b'\n', r) {
            rest = Some(&r[i + 1..]);
            Some(&r[..i])
        } else {
            rest = None;
            Some(r)
        }
    })
}

/// `s` without the spaces and tabs at either end (`trim_matches([' ', '\t'])`).
fn trim_sp_ht(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(s.len());
    let end = s.iter().rposition(|&c| c != b' ' && c != b'\t').map_or(start, |e| e + 1);
    &s[start..end]
}

/// `str::trim` of ASCII bytes.
fn ascii_trim(s: &[u8]) -> &[u8] {
    ascii_trim_end(ascii_trim_start(s))
}

/// The `Transfer-Encoding` and `Content-Length` fields of a head, as [`fields`] reads them.
struct FramingFields<'a> {
    te: [&'a [u8]; 4],
    n_te: usize,
    cl: [&'a [u8]; 4],
    n_cl: usize,
}

impl<'a> FramingFields<'a> {
    const EMPTY: Self = Self { te: [b""; 4], n_te: 0, cl: [b""; 4], n_cl: 0 };

    fn te(&self) -> impl Iterator<Item = (&'static [u8], &'a [u8])> + '_ {
        self.te[..self.n_te].iter().map(|v| (&b"transfer-encoding"[..], *v))
    }

    fn cl(&self) -> impl Iterator<Item = (&'static [u8], &'a [u8])> + '_ {
        self.cl[..self.n_cl].iter().map(|v| (&b"content-length"[..], *v))
    }
}

/// The values of the `Transfer-Encoding` and `Content-Length` fields of a head in one pass
/// over its bytes, without the general reading of [`fields`] for every line: a line whose
/// name cannot be either (its first byte is not a `c` or a `t`) is not read further. The
/// values are the ones [`fields`] gives (the same lines, trimmed the same way), on the heads
/// this answers for; `None` for the others, which go through [`fields`]: a folded line
/// (joined to the field before it), a line of either kind with a byte outside ASCII (which
/// `str::trim` might trim, and which the lossy reading of a request head replaces), or more
/// than four lines of one kind.
fn framing_fields(head: &[u8]) -> Option<FramingFields<'_>> {
    let trim = ascii_trim;
    let mut out = FramingFields::EMPTY;
    let mut at = memchr::memchr(b'\n', head)? + 1;
    while at <= head.len() {
        let end = memchr::memchr(b'\n', &head[at..]).map_or(head.len(), |n| at + n);
        let raw = &head[at..end];
        at = end + 1;
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return None; // a fold
        }
        let Some(first) = line.iter().position(|&b| !ws(b)) else { continue };
        if line[first] >= 0x80 {
            return None; // might be trimmed
        }
        if !matches!(line[first] | 0x20, b'c' | b't') {
            continue;
        }
        if !line.is_ascii() {
            return None;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let (name, value) = (trim(&line[..colon]), &line[colon + 1..]);
        let (slot, n) = if name.eq_ignore_ascii_case(b"transfer-encoding") {
            (&mut out.te, &mut out.n_te)
        } else if name.eq_ignore_ascii_case(b"content-length") {
            (&mut out.cl, &mut out.n_cl)
        } else {
            continue;
        };
        *slot.get_mut(*n)? = trim(value);
        *n += 1;
    }
    Some(out)
}

/// Whether a head asks for the connection to close after this message: `Connection:
/// close`, or HTTP/1.0 without `Connection: keep-alive`.
#[must_use]
pub fn head_wants_close(head: &str) -> bool {
    if head.is_ascii() {
        head_wants_close_ascii(head.as_bytes())
    } else {
        head_wants_close_general(head)
    }
}

/// [`head_wants_close_general`] of an ASCII head, on its bytes, in one pass for both tokens.
fn head_wants_close_ascii(head: &[u8]) -> bool {
    let (mut close, mut keep_alive) = (false, false);
    let mut lines = split_lf(head);
    let first = lines.next().unwrap_or_default();
    for l in lines {
        let Some(colon) = l.iter().position(|&b| b == b':') else { continue };
        if !ascii_trim(&l[..colon]).eq_ignore_ascii_case(b"connection") {
            continue;
        }
        for t in l[colon + 1..].split(|&b| b == b',').map(ascii_trim) {
            close |= t.eq_ignore_ascii_case(b"close");
            keep_alive |= t.eq_ignore_ascii_case(b"keep-alive");
        }
    }
    close || (first.windows(8).any(|w| w == b"HTTP/1.0") && !keep_alive)
}

/// [`head_wants_close`] of any head.
#[cold]
#[inline(never)]
fn head_wants_close_general(head: &str) -> bool {
    let has = |token: &str| {
        head.split('\n').skip(1).any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("connection")
                    && v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token))
            })
        })
    };
    let first = head.split('\n').next().unwrap_or("");
    has("close") || (first.contains("HTTP/1.0") && !has("keep-alive"))
}

/// Whether a `Connection` value lists `token`.
#[must_use]
pub fn connection_has(value: &str, token: &str) -> bool {
    value.split(',').any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// The tokens of the `Connection` headers of a message that `HAProxy` acts on.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConnTokens {
    pub keep_alive: bool,
    pub close: bool,
    pub upgrade: bool,
}

/// What `HAProxy` leaves of one `Connection` value (`h1_parse_connection_header`, with
/// `H1_MF_CLEAN_CONN_HDR`): the `keep-alive` and `close` tokens are taken out, the others
/// stay, joined by `,`. `None` when nothing is left and the header goes; a value without
/// either token is returned as it was. With `drop_upgrade`, an `upgrade` token goes too (a
/// request without an `Upgrade` header). `tokens` collects what was seen.
#[must_use]
pub fn clean_connection_value(value: &str, drop_upgrade: bool, tokens: &mut ConnTokens) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    let mut changed = false;
    for t in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        if t.eq_ignore_ascii_case("keep-alive") {
            tokens.keep_alive = true;
            changed = true;
        } else if t.eq_ignore_ascii_case("close") {
            tokens.close = true;
            changed = true;
        } else if t.eq_ignore_ascii_case("upgrade") && drop_upgrade {
            changed = true;
        } else {
            tokens.upgrade |= t.eq_ignore_ascii_case("upgrade");
            kept.push(t);
        }
    }
    if !changed {
        return Some(value.trim().to_string());
    }
    (!kept.is_empty()).then(|| kept.join(","))
}

/// The `Connection` token `HAProxy` adds to a request it forwards to a server
/// (`h1_update_req_conn_value`): `close` for an HTTP/1.1 request whose server connection is
/// to close, `keep-alive` for an HTTP/1.0 one whose connection is not. Nothing for a
/// request that upgrades.
#[must_use]
pub fn request_connection_token(close: bool, http11: bool, upgrade: bool) -> Option<&'static str> {
    match (upgrade, close, http11) {
        (true, ..) | (false, true, false) | (false, false, true) => None,
        (false, true, true) => Some("close"),
        (false, false, false) => Some("keep-alive"),
    }
}

/// The `Connection` token added to a response sent to the client
/// (`h1_update_res_conn_value`): `keep-alive` when the connection stays open and either the
/// server's response or the client's request is not HTTP/1.1, `close` when it is to close
/// and the response is HTTP/1.1. Nothing for a tunnel or a response that upgrades.
#[must_use]
pub fn response_connection_token(close: bool, rsp_http11: bool, req_http11: bool, upgrade: bool) -> Option<&'static str> {
    if upgrade {
        return None;
    }
    if close {
        rsp_http11.then_some("close")
    } else {
        (!(rsp_http11 && req_http11)).then_some("keep-alive")
    }
}

/// Whether a `Connection` value holds nothing but `keep-alive` and `close` tokens, which
/// all go: the header is removed whole.
#[must_use]
pub fn connection_is_plain(value: &str) -> bool {
    connection_is_plain_bytes(value.as_bytes())
}

/// [`connection_is_plain`] of a value's bytes: an ASCII one read as bytes (T581), any other as
/// the text it is (its blanks are `str::trim`'s).
#[must_use]
pub fn connection_is_plain_bytes(value: &[u8]) -> bool {
    if !value.is_ascii() {
        return std::str::from_utf8(value).is_ok_and(connection_is_plain_text);
    }
    value.split(|&b| b == b',').map(ascii_trim).all(|t| t.is_empty() || t.eq_ignore_ascii_case(b"keep-alive") || t.eq_ignore_ascii_case(b"close"))
}

fn connection_is_plain_text(value: &str) -> bool {
    if value.is_ascii() {
        return value.as_bytes().split(|&b| b == b',').map(ascii_trim).all(|t| t.is_empty() || t.eq_ignore_ascii_case(b"keep-alive") || t.eq_ignore_ascii_case(b"close"));
    }
    value.split(',').map(str::trim).all(|t| t.is_empty() || t.eq_ignore_ascii_case("keep-alive") || t.eq_ignore_ascii_case("close"))
}

/// The `Connection` headers of a head, found without copying it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConnScan {
    /// How many there are.
    pub count: usize,
    /// Every one of them is plain ([`connection_is_plain`]).
    pub plain: bool,
    /// Where the first one is: from the start of its line to the start of the next.
    pub first: (usize, usize),
    /// A value of one of them holds a comma (a list): a plain header without one is a single
    /// `keep-alive` or `close`, which goes whole with nothing left to look at.
    pub commas: bool,
}

/// Looks for the `Connection` headers of a head (one pass over the bytes, no allocation).
#[must_use]
pub fn scan_connection(head: &[u8]) -> ConnScan {
    const NAME: &[u8] = b"connection";
    let mut out = ConnScan { plain: true, ..ConnScan::default() };
    let Some(first_eol) = memchr::memchr(b'\n', head) else { return out };
    let mut at = first_eol + 1;
    while at < head.len() {
        let end = memchr::memchr(b'\n', &head[at..]).map_or(head.len(), |n| at + n + 1);
        let line = &head[at..end];
        if line.len() > NAME.len() && (line[0] | 0x20) == b'c' && line[..NAME.len()].eq_ignore_ascii_case(NAME) {
            let rest = line[NAME.len()..].trim_ascii_start();
            if rest.first() == Some(&b':') {
                if out.count == 0 {
                    out.first = (at, end);
                }
                out.count += 1;
                out.plain &= connection_is_plain_bytes(&rest[1..]);
                out.commas |= rest.contains(&b',');
            }
        }
        if matches!(line[0], b'\r' | b'\n') {
            break; // the blank line that ends the head
        }
        at = end;
    }
    out
}

/// X3b: the header block `i` of `h`: its name, its value, and whether the value is Latin-1
/// text; `None` for a block that is not a header.
#[must_use]
pub fn htx_header_at<'h>(h: &'h alcyon_proto::htx::HtxSlice<'_>, i: usize) -> Option<(&'h [u8], &'h [u8], bool)> {
    let r = h.as_ref();
    let d = r.read_desc(i);
    let buf = r.buf();
    (d.blk_type == alcyon_proto::htx::HtxBlockType::Header).then(|| (&buf[d.name_range()], &buf[d.value_range()], d.flags & alcyon_proto::htx::HTX_BLK_FL_LATIN1 != 0))
}

/// The `Connection` blocks of `h` as `HAProxy` leaves them ([`clean_connection_value`]):
/// each edited in place (what is left is shorter) or removed. The tokens seen.
fn clean_connection_blocks(h: &mut alcyon_proto::htx::HtxSlice<'_>) -> ConnTokens {
    let mut tokens = ConnTokens::default();
    for i in 0..h.num_blocks() {
        // `None`: left as it is; `Some(None)`: removed; `Some(Some(c))`: `c` in its place.
        let cleaned = match htx_header_at(h, i) {
            // The usual value, one token taken out whole: the header goes, no text of it made.
            Some((k, v, _)) if k.eq_ignore_ascii_case(b"connection") && (v.eq_ignore_ascii_case(b"keep-alive") || v.eq_ignore_ascii_case(b"close")) => {
                tokens.keep_alive |= v.len() == 10;
                tokens.close |= v.len() == 5;
                Some(None)
            }
            Some((k, v, latin1)) if k.eq_ignore_ascii_case(b"connection") => match clean_connection_value(&alcyon_sample::registry::htx_value_text(v, latin1), false, &mut tokens) {
                Some(c) if c.as_bytes() == v => None,
                c => Some(c),
            },
            _ => None,
        };
        match cleaned {
            None => {}
            Some(Some(c)) => {
                // Shorter than the value it replaces: written in place, no room needed.
                let r = h.replace_block_value(i, c.as_bytes());
                debug_assert!(r.is_ok(), "a shorter value fits");
            }
            Some(None) => h.remove_block(i),
        }
    }
    tokens
}

/// [`rewrite_response_connection`] on the header blocks of a response head (X3b): each
/// `Connection` cleaned, and the token the connection's state calls for added last.
///
/// # Errors
/// [`alcyon_proto::htx::HtxError::OutOfMemory`] when the added header has no room.
pub fn apply_response_connection(h: &mut alcyon_proto::htx::HtxSlice<'_>, rsp_http11: bool, close: bool, req_http11: bool, tunnel: bool) -> Result<(), alcyon_proto::htx::HtxError> {
    let tokens = clean_connection_blocks(h);
    if !tunnel {
        if let Some(tok) = response_connection_token(close, rsp_http11, req_http11, tokens.upgrade) {
            return h.retry_after_defrag(|h| h.add_header("Connection", tok));
        }
    }
    Ok(())
}

/// What framed a message when `HAProxy` parsed it (T439): `H1_MF_CLEN`, a `Content-Length`
/// and no `Transfer-Encoding`, and `H1_MF_CHNK`, a final `chunked`. It writes a framing
/// header after the rules only if the message was framed by it (`h1_process_emit_headers`,
/// `src/mux_h1.c`), and a message that has lost the one it was framed by is read again
/// (`h1_make_eoh`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LenHdrs {
    pub clen: bool,
    pub chnk: bool,
}

impl LenHdrs {
    /// What framed a response with header blocks `h`, before its rules.
    #[must_use]
    pub fn of_response(h: alcyon_proto::htx::HtxSliceRef<'_>) -> Self {
        let fields = || h.header_bytes().map(|(k, v, _)| (k, v));
        match response_body_framing(fields(), fields()) {
            Framing::Length(_) => LenHdrs { clen: true, chnk: false },
            Framing::Chunked => LenHdrs { clen: false, chnk: true },
            _ => LenHdrs::default(),
        }
    }
}

/// The `Connection` headers of a parsed message as `HAProxy` holds them for its rules: the
/// `close` and `keep-alive` tokens taken out (`h1_parse_connection_header`), and a header
/// left with nothing gone. A `close` in a `Connection` header after the rules is then one a
/// rule wrote. On the head's blocks, in place (X3b).
pub fn strip_connection_tokens(h: &mut alcyon_proto::htx::HtxSlice<'_>) {
    clean_connection_blocks(h);
}

/// The response headers the rules left, read again as `HAProxy` writes them out
/// (`h1_process_emit_headers`, `h1_make_eoh`, `h1_set_cli_conn_mode` in `src/mux_h1.c`): a
/// `Transfer-Encoding` or `Content-Length` the response was not framed by (`was`) is not
/// written, except a `Content-Length: 0` on a 1xx or a 204. True when the client connection
/// is to close after it: the rules left it no length it had (`H1_MF_XFER_LEN` gone), or wrote
/// a `close` (`H1_MF_CONN_CLO`).
/// The second: a `keep-alive` a rule wrote (`H1_MF_CONN_KAL`).
pub fn reread_response_after_rules(h: &mut alcyon_proto::htx::HtxSlice<'_>, was: LenHdrs, status: u16) -> (bool, bool) {
    let bodyless = status < 200 || status == 204;
    let (mut cl, mut te, mut close, mut kal) = (false, false, false, false);
    for i in 0..h.num_blocks() {
        let Some((k, v, latin1)) = htx_header_at(h, i) else { continue };
        let keep = if k.eq_ignore_ascii_case(b"transfer-encoding") {
            te |= was.chnk && !bodyless;
            was.chnk && !bodyless
        } else if k.eq_ignore_ascii_case(b"content-length") {
            // The first only: a second one a rule added is not written (T442).
            let keep = (was.clen || (bodyless && v.trim_ascii() == b"0")) && !cl;
            cl |= keep;
            keep
        } else {
            if k.eq_ignore_ascii_case(b"connection") {
                let v = alcyon_sample::registry::htx_value_text(v, latin1);
                close |= connection_has(&v, "close");
                kal |= connection_has(&v, "keep-alive");
            }
            true
        };
        if !keep {
            h.remove_block(i);
        }
    }
    let lost = (was.clen && !cl) || (was.chnk && !te && !cl);
    (close || lost, kal)
}

/// The head of a response with its `Connection` headers as `HAProxy` forwards them:
/// `keep-alive` and `close` taken out of each, and the token the connection's state calls
/// for ([`response_connection_token`]) added as a last header. `None` if the head stays as
/// it is.
#[must_use]
pub fn rewrite_response_connection(head: &str, close: bool, req_http11: bool, tunnel: bool) -> Option<String> {
    let rsp_http11 = head.starts_with("HTTP/1.1");
    let mut out = String::with_capacity(head.len() + 24);
    let mut tokens = ConnTokens::default();
    let mut changed = false;
    let mut end = usize::MAX;
    for (i, line) in head.split_inclusive('\n').enumerate() {
        let bare = line.trim_end_matches(['\r', '\n']);
        if i > 0 && bare.is_empty() {
            end = out.len();
            out.push_str(line);
            break;
        }
        match bare.split_once(':') {
            Some((name, value)) if i > 0 && name.trim().eq_ignore_ascii_case("connection") => {
                let eol = &line[bare.len()..];
                match clean_connection_value(value, false, &mut tokens) {
                    Some(v) if v == value.trim() => out.push_str(line),
                    Some(v) => {
                        out.push_str(name);
                        out.push_str(": ");
                        out.push_str(&v);
                        out.push_str(eol);
                        changed = true;
                    }
                    None => changed = true,
                }
            }
            _ => out.push_str(line),
        }
    }
    if end == usize::MAX {
        return None; // no end of head
    }
    if !tunnel {
        if let Some(tok) = response_connection_token(close, rsp_http11, req_http11, tokens.upgrade) {
            let nl = if head.contains("\r\n") { "\r\n" } else { "\n" };
            out.insert_str(end, &format!("Connection: {tok}{nl}"));
            changed = true;
        }
    }
    changed.then_some(out)
}

/// [`status_of`] of a status line (without its line feed), on its bytes (T436).
#[must_use]
pub fn status_of_line(line: &[u8]) -> u16 {
    let mut words = line.split(|&b| b == b' ');
    let Some(c) = words.nth(1) else { return 0 };
    if !c.is_ascii() {
        return std::str::from_utf8(c).ok().and_then(|c| c.trim().parse().ok()).unwrap_or(0);
    }
    // `str::parse::<u16>` of the word trimmed, on its bytes (T581).
    let c = ascii_trim(c);
    let digits = c.strip_prefix(b"+").unwrap_or(c);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    digits.iter().try_fold(0u16, |n, &d| n.checked_mul(10)?.checked_add(u16::from(d - b'0'))).unwrap_or(0)
}

/// The status of a response head, 0 if the status line does not parse.
#[must_use]
pub fn status_of(head: &str) -> u16 {
    head.split('\n')
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.trim().parse().ok())
        .unwrap_or(0)
}


/// Whether the request line in `buf` is one `HAProxy` answers with a 400 (T286, T291): a byte
/// its parser refuses, or a version that is not `HTTP/<digit>.<digit>`, missing, or followed
/// by anything, however long the line is. Its parser refuses the first byte that cannot
/// belong where it is, so this holds before the line feed is in, and before the head is
/// known to be too big for a 414 or a 431. Without `accept-unsafe-violations-in-http-request`
/// (the proxy passes its own setting to [`alcyon_proto::h1::scan_request_line`]).
#[must_use]
pub fn request_version_invalid(buf: &[u8]) -> bool {
    alcyon_proto::h1::scan_request_line(buf, false, 0) == alcyon_proto::h1::ReqLineScan::Invalid
}

/// Whether the request line in `buf` is one `HAProxy` answers with a 414 (T282): once its
/// line feed is in, the start-line block (the 40 bytes of an HTX, the 20 of the block and the
/// method, target and version) does not fit `bufsize`; with no line feed yet, the buffer
/// holds `bufsize - 56` bytes or more (the point at which it draws a 431 once the request
/// line is complete). Measured on 3.5-dev8, `bufsize` 4096 and 16384 (`tasks/T282`).
#[must_use]
pub fn request_line_too_long(buf: &[u8], bufsize: usize) -> bool {
    let Some(lf) = buf.iter().position(|&b| b == b'\n') else {
        return buf.len() + 56 >= bufsize;
    };
    let line = buf[..lf].strip_suffix(b"\r").unwrap_or(&buf[..lf]);
    let strings = match line.iter().position(|&b| b == b' ') {
        Some(m) => {
            let rest = &line[m + 1..];
            let (target, version) = rest.iter().rposition(|&b| b == b' ').map_or((rest, &rest[rest.len()..]), |v| (&rest[..v], &rest[v + 1..]));
            m + target.trim_ascii().len() + version.trim_ascii().len()
        }
        None => return false,
    };
    60 + strings > bufsize
}

/// `htx_head_cost_and_size` of a response head (T265): the same accounting, with the start line read
/// as a status line.
#[must_use]
pub fn htx_response_head_cost(head: &[u8]) -> usize {
    head_cost(head, false)
}

fn head_cost(head: &[u8], request: bool) -> usize {
    htx_head_cost_and_size_of(head, request).0
}

/// What the proxy needs to know of a message head, read in one walk over its lines (T436),
/// the way `HAProxy`'s `h1_headers_to_hdr_list` records `h1m->flags` as it parses: every
/// reading below gave its own pass over the head before (`htx_head_size`, `head_wants_close`,
/// `request_framing` / `response_framing`, `scan_connection`), five in all with `find_eoh`.
///
/// Read only from an ASCII head whose lines are all plain `name: value` lines up to the blank
/// line that ends it: no fold, no line without a colon, no blank around a name, nothing after
/// the blank line. On such a head every one of those readings splits the lines the same way,
/// so each fact here is what its own reading gives ([`HeadFacts::scan`] checks that in debug
/// builds); any other head is `None`, and the caller reads it the old way.
///
/// The facts are of the head as scanned: a caller that edits the head (a rule, a rewrite)
/// before it reads one of them reads the head again instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadFacts {
    /// [`htx_head_size`].
    pub size: u64,
    /// The header blocks the head keeps in HTX (for [`htx_head_cost_and_size`]).
    pub headers: usize,
    /// A `Connection` header lists `close`.
    pub conn_close: bool,
    /// A `Connection` header lists `keep-alive`.
    pub conn_keep_alive: bool,
    /// The start line holds `HTTP/1.0` (what [`head_wants_close`] looks for).
    pub http10: bool,
    /// [`scan_connection`].
    pub conn: ConnScan,
    /// The body framing `Transfer-Encoding` and `Content-Length` give ([`request_framing`],
    /// or [`response_framing`] past its status and method cases); `None` with more than four
    /// lines of either, which the general reading takes.
    pub framing: Option<Framing>,
}

/// What [`crate::proxy::TcpSession::write_reply_with`] reads of a reply the proxy made: found
/// once when the configuration is loaded for a reply that never changes
/// ([`crate::rule_compiled::FixedReply`]), in one walk over the head for any other (T769).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyFacts {
    /// The head's length, its blank line included; the whole reply's when no head ends in it.
    pub head_len: usize,
    /// Where a header added last in the head goes; 0 when no head ends in the reply.
    pub last_at: usize,
    /// [`status_of`].
    pub status: u16,
    /// [`head_wants_close`].
    pub wants_close: bool,
    /// The head has a `Connection` header.
    pub has_connection: bool,
    /// [`HeadFacts::size`], when the head has facts.
    pub size: Option<u64>,
}

impl ReplyFacts {
    /// The facts of `raw`, a whole reply.
    #[must_use]
    pub fn scan(raw: &[u8]) -> Self {
        let (head_len, last_at) = crate::proxy::find_eoh(raw).map_or((raw.len(), 0), |(h, e)| (h + e, h + e / 2));
        let head = &raw[..head_len];
        if let Some(f) = HeadFacts::scan(head, false) {
            let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
            return Self { head_len, last_at, status: status_of_line(line), wants_close: f.wants_close(), has_connection: f.conn.count > 0, size: Some(f.size) };
        }
        // An `errorfile` with bytes that are not ASCII in its head, or the empty one.
        let text = String::from_utf8_lossy(head);
        let has_connection = text.split('\n').skip(1).any(|l| l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("connection")));
        Self { head_len, last_at, status: status_of(&text), wants_close: head_wants_close(&text), has_connection, size: None }
    }
}

/// [`HeadFacts`] as they are read, a field line at a time.
struct FactsScan<'h> {
    f: HeadFacts,
    ff: FramingFields<'h>,
    many: bool,
    request: bool,
    // A request's `Connection: upgrade` without an `Upgrade` header goes (`conn_htx_lens`).
    upg_hdr: bool,
    upg_fix: (i64, i64),
}

impl<'h> FactsScan<'h> {
    /// From the start line, `head[..nl]` (`nl` its line feed).
    fn start(head: &'h [u8], nl: usize, request: bool) -> Option<Self> {
        let mut scan = Self::empty(request);
        scan.start_line(head, nl)?;
        Some(scan)
    }

    /// Before any line is read: the fields may come first and the start line last
    /// ([`ResponseFacts`]).
    fn empty(request: bool) -> Self {
        Self {
            f: HeadFacts {
                size: 0,
                headers: 0,
                conn_close: false,
                conn_keep_alive: false,
                http10: false,
                conn: ConnScan { plain: true, ..ConnScan::default() },
                framing: None,
            },
            ff: FramingFields::EMPTY,
            many: false,
            request,
            upg_hdr: false,
            upg_fix: (0, 0),
        }
    }

    /// What the start line, `head[..nl]` (`nl` its line feed), adds to the facts.
    fn start_line(&mut self, head: &[u8], nl: usize) -> Option<()> {
        let request = self.request;
        let first_raw = &head[..nl];
        let first = first_raw.strip_suffix(b"\r").unwrap_or(first_raw);
        let strings = if request {
            let sp = first.iter().position(|&b| b == b' ')?;
            let (method, rest) = (&first[..sp], &first[sp + 1..]);
            let (target, version) = rest.iter().rposition(|&b| b == b' ').map_or((rest, &b""[..]), |v| (&rest[..v], &rest[v + 1..]));
            method.len() + ascii_trim(target).len() + ascii_trim(version).len()
        } else {
            let (version, rest) = first.iter().position(|&b| b == b' ').map_or((first, &b""[..]), |sp| (&first[..sp], &first[sp + 1..]));
            let rest = ascii_trim_start(rest);
            let (status, reason) = rest.split_at(rest.len().min(3));
            version.len() + status.len() + ascii_trim(reason).len()
        };
        self.f.size += 20 + strings as u64 + 1;
        self.f.http10 = first_raw.windows(8).any(|w| w == b"HTTP/1.0");
        Some(())
    }

    /// The field line `at..next`: `name`, and `value` trimmed.
    fn field(&mut self, at: usize, next: usize, name: &[u8], value: &'h [u8]) {
        let (f, ff, request) = (&mut self.f, &mut self.ff, self.request);
        f.headers += 1;
        let mut len = value.len();
        if name.len() == 10 && name.eq_ignore_ascii_case(b"connection") {
            if f.conn.count == 0 {
                f.conn.first = (at, next);
            }
            f.conn.count += 1;
            f.conn.commas |= value.contains(&b',');
            let (mut kept, mut chars, mut dropped, mut upg, mut upg_chars) = (0, 0, false, 0, 0);
            for t in value.split(|&b| b == b',').map(ascii_trim).filter(|t| !t.is_empty()) {
                let close = t.eq_ignore_ascii_case(b"close");
                let keep_alive = t.eq_ignore_ascii_case(b"keep-alive");
                f.conn_close |= close;
                f.conn_keep_alive |= keep_alive;
                f.conn.plain &= close || keep_alive;
                if close || keep_alive {
                    dropped = true;
                } else if t.eq_ignore_ascii_case(b"upgrade") {
                    upg += 1;
                    upg_chars += t.len();
                } else {
                    kept += 1;
                    chars += t.len();
                }
            }
            let (keep, drop) = conn_htx_lens(value.len(), dropped, kept, chars, upg, upg_chars);
            if request && upg > 0 {
                let (s, h) = conn_upgrade_fix(name.len(), keep, drop);
                self.upg_fix = (self.upg_fix.0 + s, self.upg_fix.1 + h);
            }
            let Some(l) = keep else {
                // Gone from the HTX message: no block, no data.
                f.headers -= 1;
                return;
            };
            len = l;
        } else if request && name.len() == 7 && name.eq_ignore_ascii_case(b"upgrade") {
            self.upg_hdr |= upgrade_value_kept(value);
        } else if name.len() == 14 && name.eq_ignore_ascii_case(b"content-length") {
            match ff.cl.get_mut(ff.n_cl) {
                Some(slot) => *slot = value,
                None => self.many = true,
            }
            ff.n_cl += 1;
        } else if name.len() == 17 && name.eq_ignore_ascii_case(b"transfer-encoding") {
            match ff.te.get_mut(ff.n_te) {
                Some(slot) => *slot = value,
                None => self.many = true,
            }
            ff.n_te += 1;
        }
        f.size += (name.len() + len) as u64;
    }

    fn finish(self) -> HeadFacts {
        let Self { mut f, ff, many, request, upg_hdr, upg_fix } = self;
        if !many {
            f.framing = Some(if request { request_framing_of(ff.te(), ff.cl()) } else { response_body_framing(ff.te(), ff.cl()) });
        }
        if !upg_hdr && upg_fix != (0, 0) {
            f.size = f.size.saturating_add_signed(upg_fix.0);
            f.headers = f.headers.saturating_add_signed(isize::try_from(upg_fix.1).unwrap_or(0));
        }
        f
    }
}

impl HeadFacts {
    /// The facts of `head` (start line through the blank line), a request head or a response
    /// head; `None` for a head they are not read from (see [`HeadFacts`]).
    #[must_use]
    pub fn scan(head: &[u8], request: bool) -> Option<Self> {
        if !request {
            alcyon_proto::response_head::count_head_scan();
        }
        let facts = Self::scan_plain(head, request);
        #[cfg(debug_assertions)]
        if let Some(f) = facts {
            f.check(head, request);
        }
        facts
    }

    fn scan_plain(head: &[u8], request: bool) -> Option<Self> {
        if !head.is_ascii() {
            return None;
        }
        let nl = memchr::memchr(b'\n', head)?;
        let mut scan = FactsScan::start(head, nl, request)?;
        let mut at = nl + 1;
        loop {
            let end = at + memchr::memchr(b'\n', &head[at..])?;
            let raw = &head[at..end];
            let line = raw.strip_suffix(b"\r").unwrap_or(raw);
            let next = end + 1;
            if line.is_empty() {
                if next != head.len() {
                    return None; // more after the blank line
                }
                break;
            }
            let colon = memchr::memchr(b':', line)?;
            let name = &line[..colon];
            if name.first().is_none_or(|&b| ws(b)) || name.last().is_some_and(|&b| ws(b)) {
                return None; // a fold, or blanks around the name
            }
            scan.field(at, next, name, ascii_trim(&line[colon + 1..]));
            at = next;
        }
        Some(scan.finish())
    }

    /// The facts against the readings they stand for, each of which reads the head again.
    #[cfg(debug_assertions)]
    fn check(&self, head: &[u8], request: bool) {
        let text = String::from_utf8_lossy(head);
        debug_assert_eq!(Some(self.size), htx_head_size_general(head, request), "size of {text:?}");
        debug_assert_eq!(self.cost(), head_cost_of(head, Some(self.size), request), "cost of {text:?}");
        debug_assert_eq!(self.wants_close(), head_wants_close_general(&text), "close of {text:?}");
        debug_assert_eq!(self.conn, scan_connection(head), "Connection of {text:?}");
        if let Some(framing) = self.framing {
            let general = if request { request_framing_general(head) } else { response_framing_general(&text) };
            debug_assert_eq!(framing, general, "framing of {text:?}");
        }
    }

    /// What the head takes of the buffer once in HTX ([`htx_head_cost_and_size`]).
    #[must_use]
    pub fn cost(&self) -> usize {
        cost_of(usize::try_from(self.size).unwrap_or(usize::MAX), self.headers)
    }

    /// [`head_wants_close`].
    #[must_use]
    pub fn wants_close(&self) -> bool {
        self.conn_close || (self.http10 && !self.conn_keep_alive)
    }

    /// [`response_framing`] of the response head these are the facts of, `None` when the
    /// general reading has to say.
    #[must_use]
    pub fn response_framing(&self, req_method: Option<&str>, status: u16) -> Option<Framing> {
        response_framing_before_fields(req_method, status).or(self.framing)
    }
}

/// A response head's [`HeadFacts`] read in the pass of
/// [`alcyon_proto::response_head::check_response_head_with`] over it (X3: no second walk over
/// its fields): [`Self::field`] for each field line the check indexes, [`Self::finish`]
/// once the check has said the head is indexed.
pub struct ResponseFacts<'h> {
    scan: FactsScan<'h>,
}

impl Default for ResponseFacts<'_> {
    fn default() -> Self {
        Self { scan: FactsScan::empty(false) }
    }
}

impl<'h> ResponseFacts<'h> {
    /// The field line `head[at..end]`, its colon at `colon`, as the check indexes it
    /// (`name: value CRLF`).
    #[inline]
    pub fn field(&mut self, head: &'h [u8], at: usize, colon: usize, end: usize) {
        self.scan.field(at, end, &head[at..colon], ascii_trim(&head[colon + 2..end - 2]));
    }

    /// The facts of `head`, whose start line (its CRLF included) is `start` bytes, once every
    /// field line went to [`Self::field`].
    #[must_use]
    pub fn finish(mut self, head: &'h [u8], start: usize) -> Option<HeadFacts> {
        self.scan.start_line(head, start.checked_sub(1)?)?;
        let facts = self.scan.finish();
        #[cfg(debug_assertions)]
        {
            debug_assert_eq!(Some(facts), HeadFacts::scan_plain(head, false), "facts of {:?}", String::from_utf8_lossy(head));
            facts.check(head, false);
        }
        Some(facts)
    }
}

/// [`head_cost`] and [`htx_head_size`] of a head: an ASCII head in one walk over its lines
/// (T433: the block count re-split every line the size had split), any other on its own.
fn htx_head_cost_and_size_of(head: &[u8], request: bool) -> (usize, Option<u64>) {
    if let Some(f) = HeadFacts::scan(head, request) {
        return (f.cost(), Some(f.size));
    }
    if head.is_ascii() {
        if let Some((size, headers)) = htx_head_size_and_headers_ascii(head, request) {
            return (cost_of(usize::try_from(size).unwrap_or(usize::MAX), headers), Some(size));
        }
    }
    let size = htx_head_size(head, request);
    (head_cost_of(head, size, request), size)
}

/// The HTX cost of `data` bytes in `headers` header blocks, with the start line and the end
/// of headers.
fn cost_of(data: usize, headers: usize) -> usize {
    data.saturating_add(40 + 8 * (2 + headers))
}

/// [`head_cost`] of a head whose [`htx_head_size`] is `size`.
#[cold]
#[inline(never)]
fn head_cost_of(head: &[u8], size: Option<u64>, request: bool) -> usize {
    // A `Connection` header left with no token is not in the HTX message at all, so it has
    // no block either (as `htx_head_size` leaves it out of the data).
    let lines = || head.split(|&b| b == b'\n').skip(1).take_while(|l| !l.is_empty() && *l != b"\r");
    let upgrade = |l: &[u8]| {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        l.iter().position(|&b| b == b':').is_some_and(|c| ascii_trim_end(&l[..c]).eq_ignore_ascii_case(b"upgrade") && upgrade_value_kept(&l[c + 1..]))
    };
    let drop_upgrade = request && !lines().any(upgrade);
    let headers = lines().filter(|l| !connection_emptied(l, drop_upgrade)).count();
    cost_of(size.map_or(head.len(), |n| usize::try_from(n).unwrap_or(usize::MAX)), headers)
}

/// The length of a `Connection` value in HTX, of `len` bytes as written: `dropped` whether a
/// token went, `kept` and `chars` the tokens left and their bytes, joined by `,`
/// (`h1_parse_connection_header`). `None`: no token left, the header is gone.
fn conn_htx_len(len: usize, dropped: bool, kept: usize, chars: usize) -> Option<usize> {
    if !dropped {
        Some(len)
    } else if kept == 0 {
        None
    } else {
        Some(chars + kept - 1)
    }
}

/// A `Connection` value of `len` bytes, with `upg` `upgrade` tokens of `upg_chars` bytes
/// beside the counts of [`conn_htx_len`] (which leave them out): its HTX length with them
/// kept, then with them dropped. `close` and `keep-alive` always go; `upgrade` stays but in
/// a request without an `Upgrade` header (`h1_postparse_req_hdrs`; a `101` response keeps
/// its `Connection: Upgrade`, measured on `HAProxy` 3.5-dev8, T514).
fn conn_htx_lens(len: usize, dropped: bool, kept: usize, chars: usize, upg: usize, upg_chars: usize) -> (Option<usize>, Option<usize>) {
    (conn_htx_len(len, dropped, kept + upg, chars + upg_chars), conn_htx_len(len, dropped || upg > 0, kept, chars))
}

/// [`conn_htx_lens`] of a `Connection` value.
fn conn_lens_of(value: &[u8]) -> (Option<usize>, Option<usize>) {
    let (mut kept, mut chars, mut dropped, mut upg, mut upg_chars) = (0, 0, false, 0, 0);
    for t in value.split(|&b| b == b',').map(ascii_trim).filter(|t| !t.is_empty()) {
        if t.eq_ignore_ascii_case(b"close") || t.eq_ignore_ascii_case(b"keep-alive") {
            dropped = true;
        } else if t.eq_ignore_ascii_case(b"upgrade") {
            upg += 1;
            upg_chars += t.len();
        } else {
            kept += 1;
            chars += t.len();
        }
    }
    conn_htx_lens(value.len(), dropped, kept, chars, upg, upg_chars)
}

/// Whether a request head asks for an upgrade (`H1_MF_CONN_UPG`): an `upgrade` token in
/// `Connection` and an `Upgrade` header that names a protocol.
#[must_use]
pub fn asks_upgrade(head: &[u8]) -> bool {
    let (mut token, mut proto) = (false, false);
    for l in head.split(|&b| b == b'\n').skip(1) {
        let Some(c) = memchr::memchr(b':', l) else { continue };
        let (name, value) = (&l[..c], &l[c + 1..]);
        token |= name.eq_ignore_ascii_case(b"connection") && value.split(|&b| b == b',').any(|t| ascii_trim(t).eq_ignore_ascii_case(b"upgrade"));
        proto |= name.eq_ignore_ascii_case(b"upgrade") && upgrade_value_kept(value);
    }
    token && proto
}

/// Whether an `Upgrade` value names a protocol `HAProxy`'s H1 parser keeps (`h2c` and `h2`
/// are skipped, `h1_parse_upgrade_header`): with one, a request's `Connection: upgrade` stays.
fn upgrade_value_kept(value: &[u8]) -> bool {
    value.split(|&b| b == b',').map(ascii_trim).any(|t| !t.is_empty() && !t.eq_ignore_ascii_case(b"h2c") && !t.eq_ignore_ascii_case(b"h2"))
}

/// The size and header-count change of a `Connection` line of name `name_len` whose value
/// comes to `keep` with its `upgrade` tokens and `drop` without (see [`conn_htx_lens`]), when
/// the request has no `Upgrade` header.
fn conn_upgrade_fix(name_len: usize, keep: Option<usize>, drop: Option<usize>) -> (i64, i64) {
    let line = |l: Option<usize>| l.map_or((0, 0), |l| (i64::try_from(name_len + l).unwrap_or(0), 1));
    let (k, d) = (line(keep), line(drop));
    (d.0 - k.0, d.1 - k.1)
}

/// Whether a header line is a `Connection` whose tokens are all ones HTX drops (`close`,
/// `keep-alive`, `upgrade`), with at least one: the header is then gone from the message.
/// `upgrade` is dropped only with `drop_upgrade` (see [`conn_htx_lens`]).
fn connection_emptied(line: &[u8], drop_upgrade: bool) -> bool {
    // Every header line of every head comes here: only a name starting with `c` can be
    // `connection` (the name is trimmed at its end only), so the rest go without a colon
    // search (T433: the search cost ~860 instructions per proxied request).
    if line.len() < 11 || line[0] | 0x20 != b'c' {
        return false;
    }
    let Some(colon) = line.iter().position(|&b| b == b':') else { return false };
    if !ascii_trim_end(&line[..colon]).eq_ignore_ascii_case(b"connection") {
        return false;
    }
    let mut any = false;
    for t in line[colon + 1..].split(|&b| b == b',').map(ascii_trim).filter(|t| !t.is_empty()) {
        if !(t.eq_ignore_ascii_case(b"close") || t.eq_ignore_ascii_case(b"keep-alive") || (drop_upgrade && t.eq_ignore_ascii_case(b"upgrade"))) {
            return false;
        }
        any = true;
    }
    any
}

/// What a request head takes of `HAProxy`'s buffer once parsed into HTX, which is what
/// `tune.bufsize - tune.maxrewrite` is held against: the data (`htx_head_size`), the 40
/// bytes of `struct htx`, and an 8-byte `struct htx_blk` for each of the start line, the
/// headers and the end of headers (`HTX_BUF_OVERHEAD` and `struct htx_blk`,
/// `include/haproxy/htx-t.h`). Measured by bisecting the size of the head on 3.5-dev8
/// (`tasks/T87`): with `bufsize 4096` and `maxrewrite 1024`, `GET / HTTP/1.1` and one
/// 2953-byte header is the largest accepted. A head that is not UTF-8 is counted on the
/// wire, plus the 40 bytes.
///
/// Returned with [`htx_head_size`] of the same head, read once.
#[must_use]
pub fn htx_head_cost_and_size(head: &[u8]) -> (usize, Option<u64>) {
    htx_head_cost_and_size_of(head, true)
}

/// [`htx_response_head_cost`] and [`htx_head_size`] of a response head, read once.
#[must_use]
pub fn htx_response_head_cost_and_size(head: &[u8]) -> (usize, Option<u64>) {
    htx_head_cost_and_size_of(head, false)
}

/// The size `HAProxy` gives a message head in its HTX representation, which is what `%U`
/// (request) and `%B` (response) count with the body that follows it: the 20 bytes of the
/// start-line block, the three strings of the start line (method, target, version; or
/// version, status, reason -- the reason as written, none if none), the name and value of
/// each header (the value without its blanks: no colon, no CRLF), and one byte for the end
/// of the headers. A `Connection` header loses its `close`, `keep-alive` and `upgrade`
/// tokens, the others stay joined by `,`, and it is gone when none is left.
///
/// `None` if the head is not UTF-8, which the caller counts on the wire.
#[must_use]
pub fn htx_head_size(head: &[u8], request: bool) -> Option<u64> {
    if head.is_ascii() {
        htx_head_size_ascii(head, request)
    } else {
        htx_head_size_general(head, request)
    }
}

/// [`htx_head_size_general`] of an ASCII head, on its bytes.
fn htx_head_size_ascii(head: &[u8], request: bool) -> Option<u64> {
    htx_head_size_and_headers_ascii(head, request).map(|(size, _)| size)
}

/// [`htx_head_size_ascii`], with the number of header lines that keep a block in the HTX
/// message: every line up to the blank one, but a `Connection` header left with no token
/// (`connection_emptied`), which is gone from the message and from the data.
fn htx_head_size_and_headers_ascii(head: &[u8], request: bool) -> Option<(u64, usize)> {
    let mut lines = split_lf(head).map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines.next()?;
    let strings = if request {
        let sp = first.iter().position(|&b| b == b' ')?;
        let (method, rest) = (&first[..sp], &first[sp + 1..]);
        let (target, version) = rest.iter().rposition(|&b| b == b' ').map_or((rest, &b""[..]), |v| (&rest[..v], &rest[v + 1..]));
        method.len() + ascii_trim(target).len() + ascii_trim(version).len()
    } else {
        let (version, rest) = first.iter().position(|&b| b == b' ').map_or((first, &b""[..]), |sp| (&first[..sp], &first[sp + 1..]));
        let rest = ascii_trim_start(rest);
        let (status, reason) = rest.split_at(rest.len().min(3));
        version.len() + status.len() + ascii_trim(reason).len()
    };
    let mut size = 20 + strings as u64 + 1;
    let mut headers = 0usize;
    let (mut upg_hdr, mut upg_fix) = (false, (0i64, 0i64));
    for line in lines {
        if line.is_empty() {
            break;
        }
        headers += 1;
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let (name, value) = (ascii_trim_end(&line[..colon]), ascii_trim(&line[colon + 1..]));
        let len = if name.eq_ignore_ascii_case(b"connection") {
            let (keep, drop) = conn_lens_of(value);
            if request {
                let (s, h) = conn_upgrade_fix(name.len(), keep, drop);
                upg_fix = (upg_fix.0 + s, upg_fix.1 + h);
            }
            let Some(l) = keep else {
                headers -= 1;
                continue;
            };
            l
        } else {
            upg_hdr |= request && name.eq_ignore_ascii_case(b"upgrade") && upgrade_value_kept(value);
            value.len()
        };
        size += (name.len() + len) as u64;
    }
    if !upg_hdr {
        size = size.saturating_add_signed(upg_fix.0);
        headers = headers.saturating_add_signed(isize::try_from(upg_fix.1).unwrap_or(0));
    }
    Some((size, headers))
}

/// [`htx_head_size`] of any head.
#[cold]
#[inline(never)]
fn htx_head_size_general(head: &[u8], request: bool) -> Option<u64> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let first = lines.next()?;
    let strings = if request {
        let (method, rest) = first.split_once(' ')?;
        let (target, version) = rest.rsplit_once(' ').unwrap_or((rest, ""));
        method.len() + target.trim().len() + version.trim().len()
    } else {
        let (version, rest) = first.split_once(' ').unwrap_or((first, ""));
        let rest = rest.trim_start();
        let (status, reason) = rest.split_at(rest.len().min(3));
        version.len() + status.len() + reason.trim().len()
    };
    let mut size = 20 + strings as u64 + 1;
    let (mut upg_hdr, mut upg_fix) = (false, 0i64);
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        let (name, value) = (name.trim_end(), value.trim());
        let len = if name.eq_ignore_ascii_case("connection") {
            let (keep, drop) = conn_lens_of(value.as_bytes());
            if request {
                upg_fix += conn_upgrade_fix(name.len(), keep, drop).0;
            }
            let Some(l) = keep else { continue };
            l
        } else {
            upg_hdr |= request && name.eq_ignore_ascii_case("upgrade") && upgrade_value_kept(value.as_bytes());
            value.len()
        };
        size += (name.len() + len) as u64;
    }
    if !upg_hdr {
        size = size.saturating_add_signed(upg_fix);
    }
    Some(size)
}

/// The methods the stats page knows; any other request to its URI is an ordinary one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientMethod {
    /// `GET` or `HEAD`.
    Read,
    Post,
    Other,
}

impl ClientMethod {
    #[must_use]
    pub fn of(method: Option<&str>) -> Self {
        match method {
            Some("GET" | "HEAD") => Self::Read,
            Some("POST") => Self::Post,
            _ => Self::Other,
        }
    }
}

/// Whether a request's rules gave it a longer `Content-Length` than its body
/// ([`HttpTxn::req_len_long`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongLen {
    No,
    /// They did, and there is no body: the server may answer all the same.
    Long,
    /// They did, and the end of the body is still to be treated as an error
    /// (`EngineDispatcher::short_request`).
    Short,
}

/// What the end of a transaction needs beyond its status. One byte: a request that is
/// `Quiet` never had a response to count.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Mark {
    Plain,
    /// The reply owed ([`HttpTxn::error`]) is not written: the client connection closes with
    /// nothing sent, and the status is only logged (`HAProxy` on a request trailer section
    /// past its cap, T281).
    Quiet,
    /// The rules refused the response: no failed response (`eresp`) of the server's.
    RspRefused,
    /// The response broke after its head had gone to the client: one.
    RspBroken,
    /// The response's head never came whole: a failed response and a failed connection, two.
    RspCut,
}

/// One request and its response.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct HttpTxn {
    pub req: MsgState,
    pub rsp: MsgState,
    /// The `http-hardening` mask of the server the response in `rsp` comes from, for the
    /// trailers that arrive after its head; 0 until the head is processed.
    pub rsp_hardening: u32,
    /// The response in flight is interim (1xx other than 101); a final one follows it.
    pub rsp_interim: bool,
    /// The final response's status, 0 before there is one.
    pub status: u16,
    /// `http-request` rules have run and the request is routed (or answered).
    pub req_rules_done: bool,
    /// A `wait-for-body` the request rules are held at: where they resume, and until when.
    pub body_wait: Option<BodyWait>,
    /// The request body as it was when the wait ended (decoded: chunk framing removed),
    /// what `req.body` reads in the rules after the wait.
    pub req_body: Option<ReqBody>,
    /// A `wait-for-body` the response rules are held at.
    pub rsp_wait: Option<RspWait>,
    /// The proxy is answering this request itself; nothing is read from a server.
    pub local: bool,
    /// The local reply replaced a server response that was complete (`http-response return`):
    /// the server connection goes back to the pool all the same.
    pub keeps_srv: bool,
    /// The one decision to close the client connection once this transaction ends.
    pub close_after: bool,
    /// The client's request is HTTP/1.1 (the response's `Connection` header depends on it).
    /// The version on the request line as major * 10 + minor (`HTTP/1.1` is 11), 255 until it
    /// is read; `req.ver` reads it after the head's HTX is released (T371).
    pub req_version: u8,
    pub req_http11: bool,
    /// The server may keep its connection once this response is done.
    pub srv_reusable: bool,
    /// The client asked for a HEAD. The response is framed by the method the server
    /// answered (a rule may have rewritten it), and the client gets its head alone.
    pub client_head: bool,
    /// An h2 stream's: a body its `HEAD` client does not get is read by the mux bridge,
    /// which drops it, so it is in the window.
    pub mux_drains: bool,
    /// The method the client sent, once `set-method` has written another over it (`HAProxy`'s
    /// `txn->meth`, set as the head is parsed and by nothing after): who gets the stats page.
    pub client_method: Option<ClientMethod>,
    /// The request went out on a server connection that had already carried one
    /// (`HAProxy`'s `SF_SRV_REUSED`). If it closes before any response, the client
    /// connection is closed with nothing sent, so the client retries.
    pub srv_reused: bool,
    /// That happened: the request was lost on a reused server connection and the client is
    /// closed unanswered (`abort_keep_alive`). `HAProxy` sets its status to 0 there, which
    /// drops its log line and its response counters (T229).
    pub keepalive_lost: bool,
    /// A reply owed to the client that the byte layer could not produce itself (it has no
    /// access to the error pages): a request that failed to parse.
    pub error: Option<u16>,
    pub mark: Mark,
    /// The response was cut short (the server went away mid-body, or a tunnel side
    /// closed): what arrived is delivered and the connection closes.
    pub aborted: bool,
    /// What the request's cookies told the backend's `cookie` persistence, which the
    /// response needs (`SF_DIRECT`, `cookie_first_date`, `cookie_last_date`).
    pub ck: crate::cookie::CookieTxn,
    /// What `%U` and `%B` count: the HTX message `HAProxy` parsed of the request and of
    /// the server's response, as received (see [`htx_head_size`]). [`HTX_NONE`] until the
    /// head has been measured, or where it is not (an HTTP/2 client's request).
    pub req_htx: u64,
    pub rsp_htx: u64,
    /// `req.bytes_out`: the request's HTX size, head plus its body, as the rules rewrote
    /// it -- what goes to the server. Runs as the head is parsed, the rules edit it and
    /// the body is read; the log shows it only when the request went out (a request the
    /// proxy answered itself sent nothing, `0`).
    pub req_adj: i64,
    /// `res.bytes_out`: the response's HTX size as the rules rewrote it -- what goes to
    /// the client -- the relayed message's head plus its body, or twice the HTX size of a
    /// reply the proxy made in place of the server's (`write_reply`).
    pub res_adj: i64,
    /// What framed the request and the response when they were parsed, read again after
    /// their rules (T439); `None` for a request that did not come in HTTP/1.
    pub req_len_hdrs: Option<LenHdrs>,
    pub rsp_len_hdrs: LenHdrs,
    /// The request's rules removed the header its body was framed by, and left none: it
    /// went to the server with `content-length: 0`, and its body is read from the client
    /// and dropped (`H1S_F_BODYLESS_REQ` in `h1_make_eoh`, T442). Forwarded, the server
    /// would read the body as the next request.
    pub req_body_dropped: bool,
    /// The client connection closes after this response only for `option httpclose` (not
    /// for the request's `close`, HTTP/1.0, a soft stop or the response's framing): a
    /// `keep-alive` a response rule writes keeps it (`h1_set_cli_conn_mode`, T442).
    pub close_opt: bool,
    /// A request rule wrote `keep-alive`: the server connection `option http-server-close`
    /// would close is kept (`h1_set_srv_conn_mode`, T442).
    pub srv_kal_rule: bool,
    /// The rules gave the request a `Content-Length` longer than its body: the server
    /// connection is not used again, or the server reads the next request as the rest of the
    /// body (`HAProxy` closes it, T442).
    pub req_len_long: LongLen,
    /// A client's `CONNECT` or upgrade request, as it was sent: what follows it before
    /// the answer is tunnel data ([`Self::refuse_early_data`]).
    pub tunnel_attempt: bool,
    /// The chunked response body is forwarded without its framing, at this point of it: a
    /// rule removed its `Transfer-Encoding` (`h1_process_emit_headers` writes no
    /// `H1_MF_CHNK`, T442). Boxed: few responses have it, and a transaction is held per
    /// connection.
    pub rsp_dechunk: Option<Box<Chunk>>,
    /// The request's body wait ended with the client gone (`http_wait_for_msg_body` left the
    /// wait on `SC_FL_EOS`/`SC_FL_ERROR`): the rules went on and named the backend, and the
    /// stream is ended before a server is picked.
    pub wait_client_gone: bool,
    /// A retry on the server's answer (`retry-on <status>`): the request as it was sent.
    pub l7: L7Retry,
    /// `option http-use-proxy-header` (`TX_USE_PX_CONN`): the request's target is not
    /// origin-form (an absolute URI, or `CONNECT x:443`), so it is treated as a
    /// forward-proxy request. Set once per request, from the start line.
    pub use_px_conn: bool,
}

/// `HttpTxn::req_htx`/`rsp_htx` until their head has been measured (an HTTP/2 client's
/// request stays so until its stream is adopted). `u64::MAX`: a message is never that
/// large, and the counters that add to it never see it (they are gated on it first).
pub const HTX_NONE: u64 = u64::MAX;

/// Where a request stands for a retry on what the server answers (`TX_L7_RETRY` and the
/// `l7_buffer`).
#[derive(Debug, Default)]
pub enum L7Retry {
    /// Not a candidate: the backend does not retry on a response, or nothing armed it.
    #[default]
    Off,
    /// `http-request disable-l7-retry` ran for this request (`TX_D_L7_RETRY`): it is no
    /// candidate, and it never becomes one again, for the rest of the request.
    Disabled,
    /// A candidate; the request is copied when it is first sent.
    Armed,
    /// The request did not fit, or was not whole when it was first sent: no retry.
    Dead,
    /// The request as it was sent, and where its message state stood before.
    Saved(L7Box),
}

/// What a retry on a response replays.
#[derive(Debug)]
pub struct L7Snapshot {
    /// The request, in a buffer of the pool (`l7_buffer`, `b_alloc`): given back with the
    /// transaction, or when the retry is spent.
    pub bytes: crate::buf::Buf,
    pub req_state: MsgState,
}

alcyon_alloc::declare_pool!(
    /// `show pools` `l7_snapshot`: the boxes that hold a request's copy for `retry-on`, for
    /// the next ones (the copy itself is a standard buffer of the buffer pool).
    static L7_SNAPSHOT: Pool<Box<L7Snapshot>> = alcyon_alloc::PoolSpec::new("l7_snapshot").max_count(1024);
);

impl alcyon_alloc::Poolable for Box<L7Snapshot> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<L7Snapshot>()
    }

    /// The copy goes back to the buffer pool; the box keeps no memory of its own.
    fn reset(&mut self, _wipe: bool) {
        self.bytes.clear();
        self.bytes.release();
    }

    fn try_new() -> Option<Self> {
        Some(L7Snapshot::empty())
    }
}

impl L7Snapshot {
    /// A snapshot holding nothing (the box is small and unpooled memory; the copy's buffer is the
    /// one that can be refused).
    fn empty() -> Box<Self> {
        Box::new(L7Snapshot { bytes: crate::buf::Buf::unallocated(crate::buf::BufClass::Standard), req_state: MsgState::Waiting })
    }
}

impl L7Retry {
    /// Keeps `data`, the request as it was sent, in a buffer of the pool; `Dead` when the pool
    /// has none (`tune.buffers.limit`: `b_alloc(&l7_buffer, DB_UNLIKELY)` fails, `TX_L7_RETRY`
    /// is cleared and the request goes without a retry).
    #[must_use]
    #[cold]
    #[inline(never)]
    pub fn save(data: &[u8], req_state: MsgState) -> L7Retry {
        // `take_raw` of an unlimited pool whose `try_new` always succeeds gives a box.
        let mut snap = L7_SNAPSHOT.take_raw(<Box<L7Snapshot> as alcyon_alloc::Poolable>::try_new).unwrap_or_else(L7Snapshot::empty);
        if snap.bytes.alloc_if_needed() && snap.bytes.put(data) {
            snap.req_state = req_state;
            L7Retry::Saved(L7Box(Some(snap)))
        } else {
            L7_SNAPSHOT.give(snap);
            L7Retry::Dead
        }
    }

    /// Lists the pool in `show pools` from the start.
    pub fn register_pools() {
        L7_SNAPSHOT.register();
    }
}

/// A pooled [`L7Snapshot`] box, given back to its pool when dropped.
#[derive(Debug)]
pub struct L7Box(Option<Box<L7Snapshot>>);

impl std::ops::Deref for L7Box {
    type Target = L7Snapshot;
    #[expect(clippy::expect_used, reason = "set until dropped")]
    fn deref(&self) -> &L7Snapshot {
        self.0.as_deref().expect("L7Box holds its snapshot until dropped")
    }
}

impl Drop for L7Box {
    fn drop(&mut self) {
        if let Some(snap) = self.0.take() {
            L7_SNAPSHOT.give(snap);
        }
    }
}

impl HttpTxn {
    /// A transaction for a request whose head has just been parsed.
    #[must_use]
    pub fn new(req_body: Framing, close_after: bool) -> Self {
        HttpTxn {
            req: MsgState::head(req_body),
            rsp: MsgState::Waiting,
            rsp_hardening: 0,
            rsp_interim: false,
            status: 0,
            req_rules_done: false,
            body_wait: None,
            req_body: None,
            rsp_wait: None,
            local: false,
            keeps_srv: false,
            close_after,
            req_http11: true,
            req_version: 255,
            srv_reusable: true,
            srv_reused: false,
            keepalive_lost: false,
            client_head: false,
            mux_drains: false,
            client_method: None,
            error: None,
            mark: Mark::Plain,
            aborted: false,
            ck: crate::cookie::CookieTxn::default(),
            req_htx: HTX_NONE,
            rsp_htx: HTX_NONE,
            req_adj: 0,
            res_adj: 0,
            req_len_hdrs: None,
            rsp_len_hdrs: LenHdrs::default(),
            req_body_dropped: false,
            close_opt: false,
            srv_kal_rule: false,
            req_len_long: LongLen::No,
            tunnel_attempt: false,
            rsp_dechunk: None,
            wait_client_gone: false,
            l7: L7Retry::Off,
            use_px_conn: false,
        }
    }

    /// `req.bytes_out`: the request's HTX size as received plus what the rules' edits
    /// changed (`0` for a request that never parsed).
    #[inline(always)]
    #[must_use]
    pub fn req_out(&self) -> u64 {
        if self.req_htx == HTX_NONE { 0 } else { self.req_htx.saturating_add_signed(self.req_adj) }
    }

    /// `res.bytes_out`: the response's HTX size plus the rules' edits (a reply the proxy
    /// made counts once, through `res_adj`).
    #[inline(always)]
    #[must_use]
    pub fn res_out(&self) -> u64 {
        if self.rsp_htx == HTX_NONE { 0 } else { self.rsp_htx.saturating_add_signed(self.res_adj) }
    }

    /// Before an answer that opens no tunnel: with `more` bytes behind a request that asked for
    /// one, the client connection closes after the answer, as those bytes are tunnel data and
    /// never a request (`h1s_is_tunnel_attempt`, `H1S_F_WANT_CLO`, T690).
    pub fn refuse_early_data(&mut self, more: bool) {
        if self.tunnel_attempt && more && self.req.is_done() {
            self.close_after = true;
            self.close_opt = false;
        }
    }

    /// `n` bytes for a tunnel the server refused go nowhere, and count in `%U` as they do in
    /// `HAProxy` (T548). `false` when there is none.
    pub fn drop_refused(&mut self, n: usize) -> bool {
        let refused = self.tunnel_attempt && self.req.is_done() && n > 0;
        if refused && self.req_htx != HTX_NONE {
            self.req_htx += n as u64;
        }
        refused
    }

    /// Records that the first `n` bytes of `data` -- the request, from its current position --
    /// were consumed, and what `%U` counts of them.
    pub fn request_consumed(&mut self, data: &[u8], n: usize) {
        let mut pay = 0;
        self.req.consume_counted(data, n, &mut pay);
        if self.req_htx != HTX_NONE {
            self.req_htx += pay;
        }
    }

    /// A transaction for a request that could not be parsed: it is answered with
    /// `status` and the connection closes.
    #[must_use]
    pub fn failed(status: u16) -> Self {
        HttpTxn {
            req: MsgState::Done,
            req_rules_done: true,
            close_after: true,
            srv_reusable: false,
            error: Some(status),
            ..HttpTxn::new(Framing::None, true)
        }
    }

    /// Whether the server side may be read: a response is expected and not complete.
    #[must_use]
    pub fn reads_server(&self) -> bool {
        !self.local && self.error.is_none() && !matches!(self.rsp, MsgState::Done | MsgState::Error)
    }

    /// Records the first `n` bytes of `rep` as delivered to the client. An interim
    /// response, once delivered, makes room for the next head.
    pub fn response_sent(&mut self, rep: &[u8], n: usize) {
        let mut pay = 0;
        self.rsp.consume_counted(rep, n, &mut pay);
        // A reply the proxy made in place of the server's response is not counted: `%B`
        // is the message the server sent, and its `res.bytes_out` is the reply's own, set
        // where it is written (`write_reply`).
        if self.rsp_htx != HTX_NONE && !self.local {
            self.rsp_htx += pay;
        }
        if self.rsp.is_done() && self.rsp_interim {
            self.rsp = MsgState::Waiting;
            self.rsp_interim = false;
        }
    }

    /// How much of `rep` may go to the client now: the current response and nothing
    /// after it, and of a response to a HEAD, the head alone.
    #[must_use]
    pub fn client_window(&self, rep: &[u8]) -> usize {
        match self.rsp {
            MsgState::Head { left, .. } if self.client_head => {
                MsgState::Head { left, body: Framing::None }.window(rep)
            }
            MsgState::Body(_) if self.client_head && !self.mux_drains => 0,
            rsp => rsp.window(rep),
        }
    }

    /// The body of a response to a HEAD, which the client does not get: how much of
    /// `rep` it covers, recorded as delivered. The caller drops those bytes.
    pub fn skip_head_body(&mut self, rep: &[u8]) -> usize {
        if !self.client_head || !matches!(self.rsp, MsgState::Body(_)) {
            return 0;
        }
        let n = self.rsp.window(rep);
        self.rsp.consume(rep, n);
        n
    }

    /// Both messages are complete: the transaction can end once output has drained.
    ///
    /// A not-complete request keeps the stream alive whatever `close_after` says:
    /// `HAProxy` lets the server's `Connection: close` close the server connection, but the
    /// transaction lives until the client's body ends, or `timeout client` ends it
    /// (`cL--`, measured on 3.5-dev8). A tunnel ends at the response's end whatever the
    /// upload: either side's close ends it once the other has (T505). So does a reply without a
    /// byte (an empty `errorfile`), which is a close. Behind any other reply of the proxy's own
    /// the rest of the upload is read and dropped first, also when the connection then closes
    /// (`H1_CS_DRAINING`, T704).
    #[must_use]
    pub fn finished(&self) -> bool {
        self.rsp.is_done() && (self.req.is_done() || (self.close_after && (self.req == MsgState::Tunnel || (self.local && self.status == 0))))
    }
}

/// `HTTP/<digit>.<digit>`, the version of the request line the parser accepts, by major * 10 + minor.
static VERSION_TEXT: [[u8; 8]; 100] = {
    let mut t = [[0u8; 8]; 100];
    let mut i = 0;
    while i < 100 {
        #[allow(clippy::cast_possible_truncation)]
        let (major, minor) = (b'0' + (i / 10) as u8, b'0' + (i % 10) as u8);
        t[i] = [b'H', b'T', b'T', b'P', b'/', major, b'.', minor];
        i += 1;
    }
    t
};

/// The text of a version kept as `HttpTxn::req_version`.
#[must_use]
pub fn version_text(v: u8) -> Option<&'static str> {
    VERSION_TEXT.get(usize::from(v)).and_then(|t| std::str::from_utf8(t).ok())
}

/// The version a request line ends in (`1.1` is 11), `None` when its last three bytes are not
/// `<digit>.<digit>`: `HttpTxn::req_version` then stays unknown.
#[must_use]
pub fn version_digits(ver: &[u8]) -> Option<u8> {
    let [.., major @ b'0'..=b'9', b'.', minor @ b'0'..=b'9'] = ver else { return None };
    Some((major - b'0') * 10 + (minor - b'0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// X4: a request state read over a buffer without its head skips the head; any other
    /// state is as it is.
    #[test]
    fn past_head_skips_only_a_head() {
        assert_eq!(MsgState::head(Framing::Length(3)).past_head(), MsgState::Body(Body::Length(3)));
        assert_eq!(MsgState::head(Framing::None).past_head(), MsgState::Done);
        let body = MsgState::Body(Body::Length(7));
        assert_eq!(body.past_head(), body);
        assert_eq!(MsgState::Tunnel.past_head(), MsgState::Tunnel);
    }

    /// What a bandwidth limit lets go: payload up to `max`, and the framing around it freely.
    #[test]
    fn payload_upto_counts_payload_alone() {
        let head = b"HTTP/1.1 200 OK\r\n\r\n";
        let h = head.len();
        let with = |body: &[u8]| [&head[..], body].concat();
        let all = u64::MAX;
        // A length: the head is free, the end of the body lets what is after it go.
        let len = MsgState::head(Framing::Length(5));
        assert_eq!(len.payload_upto(&with(b"abcde"), 3), (h + 3, 3));
        assert_eq!(len.payload_upto(&with(b"abcdeHTTP"), all), (h + 9, 5));
        assert_eq!(len.payload_upto(b"HTTP/1.1 200", all), (0, 0), "no whole head");
        assert_eq!(MsgState::Body(Body::Length(5)).payload_upto(b"abc", all), (3, 3));
        // No body, or none left; all is payload.
        assert_eq!(MsgState::head(Framing::None).payload_upto(&with(b""), 0), (h, 0));
        assert_eq!(MsgState::Done.payload_upto(b"abc", 0), (3, 0));
        assert_eq!(MsgState::Tunnel.payload_upto(b"abc", 2), (2, 2));
        // Chunks: lines and trailers are free, the data stops at `max`, within or between chunks.
        let c = b"3\r\nabc\r\n2\r\nde\r\n0\r\nx-a: 1\r\n\r\n";
        let chunked = MsgState::head(Framing::Chunked);
        assert_eq!(chunked.payload_upto(&with(c), all), (h + c.len(), 5));
        assert_eq!(chunked.payload_upto(&with(c), 2), (h + 5, 2));
        assert_eq!(chunked.payload_upto(&with(c), 3), (h + 11, 3), "up to the next chunk's data");
        assert_eq!(MsgState::Body(Body::Chunked(CHUNK_START)).payload_upto(c, 5), (c.len(), 5));
        assert_eq!(MsgState::Body(Body::Chunked(CHUNK_START)).payload_upto(b"zz\r\n", 5), (4, 0), "no chunk: the state machine's to refuse");
    }

    #[test]
    fn a_chunked_body_stops_at_its_trailer_section_to_hand_it_over() {
        let body = b"3\r\nabc\r\n0\r\nx-sum: 42\r\n\r\n";
        let mut s = MsgState::Body(Body::Chunked(CHUNK_START));
        let mut out = Vec::new();
        let used = s.take_body_to_trailers(body, usize::MAX, &mut out);
        assert_eq!((out.as_slice(), used), (&b"abc"[..], 11), "the data, and the framing up to the last-chunk line");
        assert!(s.at_trailer_section());
        assert_eq!(s.trailer_section(&body[used..]), Some(body.len() - used));
        assert_eq!(s.trailer_section(&body[used..body.len() - 2]), None, "all of it, or none");
        assert_eq!(s.trailer_section(b"x-a: 1\r\ncontent-length: 5\r\n\r\n"), None, "a forbidden field is no section");
        // `take_body` goes through it.
        let mut s = MsgState::Body(Body::Chunked(CHUNK_START));
        assert_eq!(s.take_body(body, usize::MAX, &mut Vec::new()), body.len());
        assert!(s.is_done() && !s.at_trailer_section());
        assert_eq!(s.trailer_section(b"\r\n"), None, "not in a chunked body's trailer");
    }

    #[test]
    fn split_lf_splits_as_split_does() {
        for s in [&b""[..], b"\n", b"\n\n", b"a", b"a\n", b"\na", b"ab\ncd\n\nef", b"GET / HTTP/1.1\r\nHost: a-long-enough-host-name.example\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n"] {
            assert_eq!(split_lf(s).collect::<Vec<_>>(), s.split(|&b| b == b'\n').collect::<Vec<_>>(), "{s:?}");
        }
    }

    #[test]
    fn only_a_connection_header_of_dropped_tokens_is_emptied() {
        for (line, emptied) in [
            (&b"Connection: close\r"[..], true),
            (b"connection:keep-alive, Upgrade", true),
            (b"CONNECTION : close", true),
            (b"Connection: close, x-foo", false),
            (b"Connection:", false),
            (b"Connection: , ", false),
            (b"Connectio: close", false),
            (b"Xconnection: close", false),
            (b"Content-Length: 5\r", false),
            (b"c", false),
            (b"", false),
            (b"Host: connection: close", false),
        ] {
            assert_eq!(connection_emptied(line, true), emptied, "{:?}", String::from_utf8_lossy(line));
        }
    }

    #[test]
    fn the_version_is_the_two_digits_around_the_dot() {
        assert_eq!(version_digits(b"HTTP/1.1"), Some(11));
        assert_eq!(version_digits(b"HTTP/2.0"), Some(20));
        assert_eq!(version_digits(b"HTTP/1.x"), None);
        assert_eq!(version_digits(b"/ HTTP11"), None);
        assert_eq!(version_digits(b"1."), None);
    }

    fn fwd(state: MsgState, data: &[u8]) -> (usize, MsgState) {
        let mut s = state;
        let n = s.advance(data);
        (n, s)
    }

    #[test]
    fn a_body_is_read_as_far_as_it_is_here() {
        let mut out = Vec::new();
        assert_eq!(read_body(Framing::Length(10), b"abcde", &mut out), BodyProgress::Partial);
        assert_eq!(out, b"abcde");
        out.clear();
        assert_eq!(read_body(Framing::Length(4), b"abcdNEXT", &mut out), BodyProgress::Complete);
        assert_eq!(out, b"abcd");
        out.clear();
        assert_eq!(read_body(Framing::None, b"NEXT", &mut out), BodyProgress::Complete);
        assert!(out.is_empty());
        out.clear();
        assert_eq!(read_body(Framing::UntilClose, b"abc", &mut out), BodyProgress::Partial);
        assert_eq!(out, b"abc");
    }

    #[test]
    fn dechunk_takes_the_framing_off_wherever_the_body_is_cut() {
        let body: &[u8] = b"2\r\nok\r\n1\r\nx\r\n3;e=1\r\nabc\r\n0\r\nt: 1\r\n\r\nGET";
        for cut in 0..=body.len() - 3 {
            let mut c = Chunk::START;
            let mut out = Vec::new();
            let mut end = None;
            for (from, part) in [(0, &body[..cut]), (cut, &body[cut..])] {
                let mut d = part.to_vec();
                let (n, r) = dechunk(&mut c, &mut d);
                out.extend_from_slice(&d[..n]);
                if let Ok(Some(at)) = r {
                    end = Some(&body[from + at..]);
                    break;
                }
                assert_eq!(r, Ok(None));
            }
            assert_eq!(out, b"okxabc", "cut at {cut}");
            assert_eq!(end, Some(&b"GET"[..]), "cut at {cut}");
        }
        let mut d = b"2\r\nokX".to_vec();
        let mut c = Chunk::START;
        assert_eq!(dechunk(&mut c, &mut d), (2, Err(())));
    }

    #[test]
    fn a_chunked_body_is_read_without_its_framing() {
        let mut out = Vec::new();
        assert_eq!(read_body(Framing::Chunked, b"5\r\nhello\r\n3\r\nab", &mut out), BodyProgress::Partial);
        assert_eq!(out, b"helloab");
        out.clear();
        assert_eq!(
            read_body(Framing::Chunked, b"5;x=1\r\nhello\r\n0\r\nT: 1\r\n\r\nNEXT", &mut out),
            BodyProgress::Complete
        );
        assert_eq!(out, b"hello");
        out.clear();
        assert_eq!(read_body(Framing::Chunked, b"zz\r\n", &mut out), BodyProgress::Error);
    }

    /// Chunk trailers are bounded as a whole (`MAX_TRAILER_SECTION`): a name, a value, a line end
    /// or a field boundary past it is an error, wherever it falls. HAProxy 3.5-dev8 refuses a
    /// 17000-byte trailer name or value (the connection is closed with no response) and forwards a
    /// 15000-byte one; `X-T: ` with a 16315-byte value passes and with 16320 does not (T281), so
    /// with `T: ` the limit falls between 16317 and 16322.
    #[test]
    fn a_chunk_trailer_past_the_line_limit_is_an_error() {
        let trailers = |t: &[u8]| {
            let mut body = b"0\r\n".to_vec();
            body.extend_from_slice(t);
            body.extend_from_slice(b"\r\n\r\nNEXT");
            read_body(Framing::Chunked, &body, &mut Vec::new())
        };
        let value = |n: usize| [b"T: ".as_slice(), &vec![b'v'; n]].concat();
        assert_eq!(trailers(&value(15000)), BodyProgress::Complete);
        assert_eq!(trailers(&[vec![b'T'; 17000], b": 1".to_vec()].concat()), BodyProgress::Error);
        assert_eq!(trailers(&value(17000)), BodyProgress::Error);
        // The limit falls at the value, its CR, its LF or the blank line's CR.
        let first_error = (16300..16400).find(|&n| trailers(&value(n)) == BodyProgress::Error).expect("an error");
        assert!((16317..=16322).contains(&first_error), "{first_error}");
        for n in first_error..16400 {
            assert_eq!(trailers(&value(n)), BodyProgress::Error, "value of {n} bytes");
        }
        // Many small fields add up, and the next byte after the one that crossed is refused.
        let fields = (0..20).map(|k| format!("T{k}: {}\r\n", "v".repeat(1000))).collect::<String>();
        assert_eq!(trailers(fields.trim_end().as_bytes()), BodyProgress::Error);
    }

    /// `http_parse_cont_len_header`: measured on HAProxy 3.5-dev8 (the Content-Length checks of
    /// tests/it/http_check_reply_framing.rs): a list of one repeated number is a length, a trailing
    /// comma, a sign or two numbers are not.
    #[test]
    fn content_length_lines_must_agree_on_one_digits_only_value() {
        let cl = |lines: &str| content_length(fields(&format!("HTTP/1.1 200 OK\r\n{lines}\r\n")));
        assert_eq!(cl("Content-Length: 5"), Some(5));
        assert_eq!(cl("Content-Length: 5, 5\r\nCONTENT-LENGTH: 5"), Some(5));
        assert_eq!(cl("Host: x"), None);
        assert_eq!(cl("Content-Length: 5,"), None);
        assert_eq!(cl("Content-Length: +5"), None);
        assert_eq!(cl("Content-Length: 5,,5"), None);
        assert_eq!(cl("Content-Length: 5, 3"), None);
        assert_eq!(cl("Content-Length: 5\r\nContent-Length: 3"), None);
    }

    #[test]
    fn a_length_body_ends_at_its_length_and_leaves_the_next_request() {
        let req = b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloGET /next HTTP/1.1\r\n\r\n";
        let (n, s) = fwd(MsgState::head(Framing::Length(5)), req);
        assert_eq!(&req[..n], b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
        assert_eq!(s, MsgState::Done);
    }

    #[test]
    fn a_body_split_across_calls() {
        let mut s = MsgState::head(Framing::Length(10));
        assert_eq!(s.advance(b"H\r\n\r\n12345"), 10);
        assert_eq!(s, MsgState::Body(Body::Length(5)));
        assert_eq!(s.advance(b"678"), 3);
        assert_eq!(s.advance(b"90extra"), 2);
        assert!(s.is_done());
    }

    #[test]
    fn a_head_split_across_sends() {
        let buf = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /next";
        let head_len = buf.len() - 9;
        let mut s = MsgState::head(Framing::None);
        assert_eq!(s.window(buf), head_len);
        s.consume(buf, 5);
        assert_eq!(s, MsgState::Head { left: head_len - 5, body: Framing::None });
        assert_eq!(s.window(&buf[5..]), head_len - 5);
        s.consume(&buf[5..], head_len - 5);
        assert!(s.is_done());
    }

    #[test]
    fn a_chunked_body_with_extensions_and_trailers() {
        let body = b"H\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        let (n, s) = fwd(MsgState::head(Framing::Chunked), body);
        assert_eq!(&body[n..], b"NEXT");
        assert_eq!(s, MsgState::Done);
    }

    #[test]
    fn a_chunked_body_one_byte_at_a_time() {
        // As the proxy feeds it: what has arrived and not been forwarded, one byte more
        // each time. A chunk-size line moves only once it is complete (T276).
        let body = b"H\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let mut s = MsgState::head(Framing::Chunked);
        let mut at = 0;
        for end in 1..=body.len() {
            assert!(!s.is_done(), "done early at byte {end}");
            at += s.advance(&body[at..end]);
        }
        assert!(s.is_done());
        assert_eq!(at, body.len());
    }

    #[test]
    fn a_chunk_size_line_moves_only_once_complete() {
        let mut s = MsgState::head(Framing::Chunked);
        assert_eq!(s.advance(b"H\r\n\r\n5;ext"), 5);
        assert_eq!(s.advance(b"5;ext\r"), 0);
        assert_eq!(s.advance(b"5;ext\r\nhel"), 10);
        assert_eq!(s, MsgState::Body(Body::Chunked(Chunk::Data(2))));
    }

    /// The last-chunk line and the trailer section move together, once the section is
    /// all here (T281, review r2#9).
    #[test]
    fn a_trailer_section_moves_only_once_complete() {
        let body = b"H\r\n\r\n5\r\nhello\r\n0\r\nX-A: 1\r\nX-B: 2\r\n";
        let s = MsgState::head(Framing::Chunked);
        assert_eq!(s.window(body), 15, "up to the last-chunk line");
        let whole = [&body[..], b"\r\n"].concat();
        assert_eq!(s.window(&whole), whole.len());
        assert_eq!(s.check_body(body), BodyCheck::Held { at: 15, trailer: true });
        assert_eq!(s.check_body(b"H\r\n\r\n5;ext"), BodyCheck::Held { at: 5, trailer: false });
        assert_eq!(s.check_body(&whole), BodyCheck::Fine);
    }

    /// Nothing of a read in which the body breaks its framing moves; why it broke is told
    /// apart, and a section held from the front of a full buffer is stuck.
    #[test]
    fn a_broken_body_moves_nothing_and_says_why() {
        let s = MsgState::head(Framing::Chunked);
        assert_eq!(s.window(b"H\r\n\r\n5\r\nhelloXX\r\n"), 0);
        assert_eq!(s.check_body(b"H\r\n\r\n5\r\nhelloXX\r\n"), BodyCheck::Broken);
        let big = [&b"H\r\n\r\n0\r\nX-T: "[..], &[b'a'; 16400]].concat();
        assert_eq!(s.window(&big), 0);
        assert_eq!(s.check_body(&big), BodyCheck::TooLarge { trailer: true });
        let fits = [&b"H\r\n\r\n0\r\nX-T: "[..], &[b'a'; 16300], b"\r\n\r\n"].concat();
        assert_eq!(s.check_body(&fits), BodyCheck::Fine);
        let ext = [&b"H\r\n\r\n1;"[..], &[b'e'; 16400]].concat();
        assert_eq!(s.check_body(&ext), BodyCheck::TooLarge { trailer: false });
        assert!(BodyCheck::Held { at: 0, trailer: true }.stuck(16384, 16384));
        assert!(!BodyCheck::Held { at: 10, trailer: true }.stuck(16384, 16384));
        assert!(!BodyCheck::Held { at: 0, trailer: false }.stuck(100, 16384));
        assert!(!BodyCheck::Held { at: 0, trailer: false }.stuck(16384, 16384), "an extension is waited on");
        assert!(s.holds_trailer(&[&b"H\r\n\r\n0\r\nX-T: "[..], &[b'a'; 16300]].concat(), 16300));
        assert!(!s.holds_trailer(&fits, 16300));
    }

    #[test]
    fn a_malformed_chunk_size_is_an_error() {
        for bad in [&b"H\r\n\r\nzz\r\n"[..], b"H\r\n\r\n\r\n", b"H\r\n\r\n11111111111111111\r\n", b"H\r\n\r\n2\r\nabX"] {
            let (_, s) = fwd(MsgState::head(Framing::Chunked), bad);
            assert_eq!(s, MsgState::Error, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn bare_lf_is_refused_but_in_the_trailer_section() {
        // HAProxy 3.5-dev8 answers 400 to a size line, an extension or a chunk's data ended
        // by LF alone, and accepts a trailer line and the blank line after the trailers
        // ended so (T276, V&V VV-2).
        for bad in [&b"H\r\n\r\n5\nhello\r\n0\r\n\r\n"[..], b"H\r\n\r\n5;x\nhello\r\n0\r\n\r\n", b"H\r\n\r\n5\r\nhello\n0\r\n\r\n", b"H\r\n\r\n0\n\n"] {
            let (_, s) = fwd(MsgState::head(Framing::Chunked), bad);
            assert_eq!(s, MsgState::Error, "{:?}", String::from_utf8_lossy(bad));
        }
        for body in [&b"H\r\n\r\n0\r\nX: y\n\nNEXT"[..], b"H\r\n\r\n0\r\n\nNEXT"] {
            let (n, s) = fwd(MsgState::head(Framing::Chunked), body);
            assert_eq!((&body[n..], s), (&b"NEXT"[..], MsgState::Done), "{:?}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn chunk_syntax_is_haproxys() {
        let ok: [&[u8]; 6] = [b"0005\r\nhello\r\n0\r\n\r\n", b"5 \t;a=\"b \\\" c\";d\r\nhello\r\n0\r\n\r\n", b"fffffffffffff\r\n", b"0\r\nX-T: 1\r\n  more\r\n\r\n", b"0\r\nHosts: y\r\n\r\n", b"0\r\nTE-x: y\r\n\r\n"];
        for body in ok {
            let data = [&b"H\r\n\r\n"[..], body].concat();
            let (_, s) = fwd(MsgState::head(Framing::Chunked), &data);
            assert_ne!(s, MsgState::Error, "{:?}", String::from_utf8_lossy(body));
        }
        let bad: [&[u8]; 14] = [
            b"10000000000000\r\n", b"+5\r\n", b"0x5\r\n", b"5 x\r\n", b"5;a\x01\r\n", b"5;\"a\r\n", b"5;a\\b\r\n",
            b"5\r\nhelloX", b"0\r\nbogus\r\n\r\n", b"0\r\n: v\r\n\r\n", b"0\r\nX T: 1\r\n\r\n",
            b"0\r\ncontent-LENGTH: 1\r\n\r\n", b"0\r\nTE: x\r\n\r\n", b"0\r\nX: a\rb\r\n\r\n",
        ];
        for body in bad {
            let data = [&b"H\r\n\r\n"[..], body].concat();
            let (_, s) = fwd(MsgState::head(Framing::Chunked), &data);
            assert_eq!(s, MsgState::Error, "{:?}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_trailer_line_ended_by_lf_is_found() {
        let s = MsgState::head(Framing::Chunked);
        assert_eq!(s.trailer_bare_lf(b"H\r\n\r\n1\r\n\n\r\n0\r\nX: 1\n\r\n"), Some(18));
        assert_eq!(s.trailer_bare_lf(b"H\r\n\r\n0\r\n\n"), Some(8));
        assert_eq!(s.trailer_bare_lf(b"H\r\n\r\n0\r\nX: 1\r\n\r\n"), None);
    }

    #[test]
    fn framing_reads_every_line() {
        let req = |h: &str| request_framing(format!("POST / HTTP/1.1\r\n{h}\r\n").as_bytes());
        assert_eq!(req("Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n"), Framing::Chunked);
        assert_eq!(req("Content-Length: 3, 3\r\n"), Framing::Length(3));
        assert_eq!(req("Content-Length: 3\r\nContent-Length: 3\r\n"), Framing::Length(3));
        assert_eq!(req("Transfer-Encoding:\r\n chunked\r\n"), Framing::Chunked);
        let rsp = |h: &str| response_framing(&format!("HTTP/1.1 200 OK\r\n{h}\r\n"), Some("GET"), 200);
        assert_eq!(rsp("Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n"), Framing::Chunked);
        assert_eq!(rsp("Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n"), Framing::UntilClose);
        assert_eq!(rsp("Content-Length: 5, 5\r\n"), Framing::Length(5));
        assert_eq!(rsp("Content-Length: 5\r\nContent-Length: 2\r\n"), Framing::UntilClose);
        assert_eq!(rsp("Transfer-Encoding:\r\n chunked\r\n"), Framing::Chunked);
    }

    #[test]
    fn every_malformed_line_end_is_an_error() {
        for bad in [
            &b"H\r\n\r\n\n"[..],         // a size line with no digits
            b"H\r\n\r\n5\rX",            // CR not followed by LF after a size
            b"H\r\n\r\n5\r\nhello\rX", // after the data
            b"H\r\n\r\n0\r\nX: y\rZ",  // after a trailer line
        ] {
            let (_, s) = fwd(MsgState::head(Framing::Chunked), bad);
            assert_eq!(s, MsgState::Error, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_head_without_its_end_moves_nothing() {
        let mut s = MsgState::head(Framing::None);
        assert_eq!(s.advance(b"GET / HTTP/1.1\r\nHost"), 0);
        assert_eq!(s, MsgState::head(Framing::None));
    }

    #[test]
    fn a_head_can_open_a_tunnel() {
        let (n, s) = fwd(MsgState::head(Framing::Tunnel), b"HTTP/1.1 101 Switching\r\n\r\nraw bytes");
        assert_eq!((n, s), (35, MsgState::Tunnel));
    }

    #[test]
    fn waiting_forwards_nothing_and_tunnel_everything() {
        assert_eq!(MsgState::Waiting.window(b"HTTP/1.1 200 OK\r\n\r\n"), 0);
        assert_eq!(MsgState::Tunnel.window(b"anything"), 8);
        assert_eq!(MsgState::head(Framing::UntilClose).window(b"H\r\n\r\nbody"), 9);
    }

    #[test]
    fn response_framing_follows_rfc_9112() {
        let h = |s: &str| format!("HTTP/1.1 200 OK\r\n{s}\r\n");
        assert_eq!(response_framing(&h("Content-Length: 3\r\n"), Some("GET"), 200), Framing::Length(3));
        assert_eq!(response_framing(&h("Content-Length: 3\r\n"), Some("HEAD"), 200), Framing::None);
        assert_eq!(response_framing(&h(""), Some("GET"), 204), Framing::None);
        assert_eq!(response_framing(&h(""), Some("GET"), 304), Framing::None);
        assert_eq!(response_framing(&h(""), Some("GET"), 103), Framing::None);
        assert_eq!(response_framing(&h(""), Some("GET"), 101), Framing::Tunnel);
        assert_eq!(response_framing(&h(""), Some("CONNECT"), 200), Framing::Tunnel);
        assert_eq!(response_framing(&h("Transfer-Encoding: gzip, chunked\r\n"), Some("GET"), 200), Framing::Chunked);
        assert_eq!(response_framing(&h("Transfer-Encoding: gzip\r\n"), Some("GET"), 200), Framing::UntilClose);
        assert_eq!(response_framing(&h(""), Some("GET"), 200), Framing::UntilClose);
    }

    /// The HTX cost of a head, as the separate size and block passes counted it before T433
    /// fused them: the reference the one-pass accounting must keep giving.
    fn reference_head_cost(head: &[u8], request: bool) -> usize {
        head_cost_of(head, htx_head_size_general(head, request), request)
    }

    /// T433: the HTX cost and size of request and response heads, read in one pass, are the
    /// ones the separate passes gave, on ASCII, UTF-8 and non-UTF-8 heads.
    #[test]
    fn one_pass_head_cost_matches_the_separate_passes() {
        let starts = [
            "GET / HTTP/1.1", "GET /a%20b HTTP/1.0", "GET  /x  HTTP/1.1 ", "GET", "GET /", "\u{b}GET /\u{c} HTTP/1.0\u{b}",
            "HTTP/1.1 200 OK", "HTTP/1.0 204", "HTTP/1.1  301 \u{b}Moved \t", "HTTP/1.1", "HTTP/1.1 2", "", "GET /\u{e9} HTTP/1.1",
        ];
        let lines = [
            "", "Host: x\r\n", "Connection: close\r\n", "connection: Keep-Alive\r\n", "Connection :  te, close ,\r\n",
            "Connection: upgrade, foo,, bar\r\n", "Connection: keep-alive, close\r\n", "\u{b}Connection\u{b}: close\u{c}\r\n",
            "Connection: \r\n", "X-Connection: close\r\n", "Connection close\r\n", "Content-Length: 5\n", " folded: close\r\n",
            "Connection: close\r\r\n", "Upgrade:websocket\r\n", "\r\nConnection: close\r\n", "\nX: 1\r\n", "\r\r\nX: 2\r\n",
            "Connection:keep-alive\u{a0}\r\n", "Connection: \u{85}close\r\n", "X-\u{e9}: v\r\n", "CONNECTION:UPGRADE\r\n",
            "Connection: ,\r\n", "c\r\n", "connection\r\n", "Connectionx: close\r\n", "nocolon\r\n", ":\r\n",
        ];
        let mut heads: Vec<Vec<u8>> = Vec::new();
        for st in starts {
            for a in lines {
                for b in lines {
                    heads.push(format!("{st}\r\n{a}{b}\r\n").into_bytes());
                    heads.push(format!("{st}\n{a}{b}").into_bytes());
                }
            }
        }
        for h in [&b"GET / HTTP/1.1\r\nX: \xff\r\nConnection: close\r\n\r\n"[..], b"HTTP/1.1 200 OK\r\nConnection: close\xff\r\n\r\n", b"\xff\r\n\r\n"] {
            heads.push(h.to_vec());
        }
        for h in &heads {
            assert_eq!(htx_head_cost_and_size(h), (reference_head_cost(h, true), htx_head_size_general(h, true)), "{:?}", String::from_utf8_lossy(h));
            assert_eq!(htx_response_head_cost(h), reference_head_cost(h, false), "{:?}", String::from_utf8_lossy(h));
        }
    }

    /// The status read from the bytes of a status line is the one read from the head.
    #[test]
    fn status_of_line_reads_as_status_of() {
        for l in ["HTTP/1.1 200 OK", "HTTP/1.1  200", "HTTP/1.1 +404 x", "HTTP/1.1 2000", "HTTP/1.1", "", "HTTP/1.1 \u{b}301\r", "HTTP/1.1 99 \u{e9}", "HTTP/1.1 \u{a0}200"] {
            assert_eq!(status_of_line(l.as_bytes()), status_of(&format!("{l}\nX: 1\n")), "{l:?}");
        }
    }

    /// The readings of an ASCII head on its bytes give what the readings of any head give.
    #[test]
    fn ascii_head_readings_match_the_general_ones() {
        let starts = [
            "GET / HTTP/1.1", "GET /a%20b HTTP/1.0", "GET  /x  HTTP/1.1 ", "GET", "GET /", "\u{b}GET /\u{c} HTTP/1.0\u{b}",
            "HTTP/1.1 200 OK", "HTTP/1.0 204", "HTTP/1.1  301 \u{b}Moved \t", "HTTP/1.1", "HTTP/1.1 2", "",
        ];
        let lines = [
            "", "Host: x\r\n", "Connection: close\r\n", "connection: Keep-Alive\r\n", "Connection :  te, close ,\r\n",
            "Connection: upgrade, foo,, bar\r\n", "Connection: keep-alive, close\r\n", "\u{b}Connection\u{b}: close\u{c}\r\n",
            "Connection: \r\n", "X-Connection: close\r\n", "Connection close\r\n", "Content-Length: 5\n", " folded: close\r\n",
            "Connection: close\r\r\n", "Upgrade:websocket\r\n", "\r\nConnection: close\r\n", "\nX: 1\r\n",
            "Connection:keep-alive\u{a0}\r\n", "Connection: \u{85}close\r\n", "X-\u{e9}: v\r\n",
        ];
        let mut scanned = 0;
        for st in starts {
            for a in lines {
                for b in lines {
                    let head = format!("{st}\r\n{a}{b}\r\n");
                    let h = head.as_bytes();
                    for request in [true, false] {
                        assert_eq!(htx_head_size(h, request), htx_head_size_general(h, request), "{head:?} {request}");
                    }
                    assert_eq!(head_wants_close(&head), head_wants_close_general(&head), "{head:?}");
                    // T436: the one-pass facts check themselves against these readings.
                    for request in [true, false] {
                        if let Some(f) = HeadFacts::scan(h, request) {
                            assert_eq!(f.wants_close(), head_wants_close_general(&head), "{head:?}");
                            scanned += 1;
                        }
                    }
                    for v in [a, b] {
                        let v = v.split_once(':').map_or(v, |(_, v)| v);
                        let general = v.split(',').map(str::trim).all(|t| t.is_empty() || t.eq_ignore_ascii_case("keep-alive") || t.eq_ignore_ascii_case("close"));
                        assert_eq!(connection_is_plain(v), general, "{v:?}");
                    }
                }
            }
        }
        assert!(scanned > 1000, "the facts were read from {scanned} heads only");
    }

    /// The one-pass reading of the framing fields gives what the general one gives, on the
    /// heads it answers for, and leaves the others to it.
    #[test]
    fn framing_fast_path_reads_as_fields() {
        let lines = [
            "", "Host: x\r\n", "Content-Length: 5\r\n", "content-length:5 \r\n", "Content-Length: 5, 5\r\n",
            "Content-Length: 5\r\nContent-Length: 6\r\n", "Content-Length: 0\r\n", "Content-Length: +5\r\n",
            "Content-Length:\r\n", "Transfer-Encoding: chunked\r\n", "transfer-encoding: gzip\r\n",
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n", "Transfer-Encoding:\r\n chunked\r\n",
            "Transfer-Encoding: gzip,\r\n\tchunked\r\n", "\u{a0}Content-Length: 7\r\n", "\u{b}Content-Length: 7\r\n",
            "\u{c}transfer-encoding: chunked\r\n", "Content-Length\u{85}: 7\r\n", "Content-Length: 7\u{a0}\r\n",
            "Cookie: \u{e9}\r\n", "Content-Length 7\r\n", "X: 1\r\nContent-Length: 4\r\n", "Content-Length : 3 \r\r\n",
            "TE: x\r\n", "Content-Length: 1\r\nContent-Length: 1\r\nContent-Length: 1\r\nContent-Length: 1\r\nContent-Length: 1\r\n",
            "Content-Length: 4\n", "junk\r\n Content-Length: 9\r\n",
        ];
        for a in lines {
            for b in lines {
                let req = format!("POST / HTTP/1.1\r\n{a}{b}\r\n");
                assert_eq!(request_framing(req.as_bytes()), request_framing_general(req.as_bytes()), "{req:?}");
                let rsp = format!("HTTP/1.1 200 OK\r\n{a}{b}\r\n");
                assert_eq!(response_framing(&rsp, Some("GET"), 200), response_body_framing(fields(&rsp), fields(&rsp)), "{rsp:?}");
                if let Some(f) = HeadFacts::scan(req.as_bytes(), true) {
                    assert_eq!(f.framing.unwrap_or_else(|| request_framing_general(req.as_bytes())), request_framing(req.as_bytes()), "{req:?}");
                }
                if let Some(f) = HeadFacts::scan(rsp.as_bytes(), false) {
                    assert_eq!(f.response_framing(Some("GET"), 200).unwrap_or_else(|| response_framing_general(&rsp)), response_framing(&rsp, Some("GET"), 200), "{rsp:?}");
                    assert_eq!(f.response_framing(Some("HEAD"), 200), Some(Framing::None));
                }
            }
        }
        // Not UTF-8: read lossily, as before.
        for head in [&b"POST / HTTP/1.1\r\nContent-Length: 5\xff\r\n\r\n"[..], b"POST / HTTP/1.1\r\nX: \xff\r\nContent-Length: 5\r\n\r\n"] {
            assert_eq!(request_framing(head), request_framing_general(head));
        }
        assert_eq!(request_framing(b"POST / HTTP/1.1\r\nX: \xff\r\nContent-Length: 5\r\n\r\n"), Framing::Length(5));
    }

    #[test]
    fn fields_join_folds_without_copying_the_rest() {
        let got: Vec<(&str, std::borrow::Cow<'_, str>)> =
            fields("GET / HTTP/1.1\r\n \tlost\r\nA:  1 \r\n b \r\njunk\r\n\tc\r\nB:2\r\n\r\n").collect();
        assert_eq!(got, [("A", "1 b c".into()), ("B", "2".into())]);
        assert!(matches!(got[1].1, std::borrow::Cow::Borrowed(_)));
        assert_eq!(
            request_framing(b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip,\r\n chunked\r\n\r\n"),
            Framing::Chunked
        );
        assert_eq!(response_framing("HTTP/1.1 200 OK\r\nContent-Length: 5,\r\n 5\r\n\r\n", None, 200), Framing::Length(5));
    }

    #[test]
    fn request_framing_and_close() {
        assert_eq!(request_framing(b"POST / HTTP/1.1\r\ncontent-length: 7\r\n\r\n"), Framing::Length(7));
        assert_eq!(request_framing(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), Framing::Chunked);
        assert_eq!(request_framing(b"GET / HTTP/1.1\r\n\r\n"), Framing::None);
        assert!(head_wants_close("GET / HTTP/1.1\r\nConnection: Close\r\n\r\n"));
        assert!(head_wants_close("GET / HTTP/1.0\r\n\r\n"));
        assert!(!head_wants_close("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"));
        assert!(!head_wants_close("GET / HTTP/1.1\r\n\r\n"));
    }

    #[test]
    fn an_interim_response_makes_room_for_the_final_one() {
        let mut t = HttpTxn::new(Framing::None, false);
        t.rsp = MsgState::head(Framing::None);
        t.rsp_interim = true;
        let rep = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200";
        t.response_sent(rep, 25);
        assert_eq!(t.rsp, MsgState::Waiting);
        assert!(!t.rsp_interim);
    }

    #[test]
    fn take_body_unframes_a_chunked_body_and_stops_at_the_limit() {
        let mut s = MsgState::Body(Body::Chunked(CHUNK_START));
        let wire = b"5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n";
        let mut out = Vec::new();
        let n = s.take_body(wire, 6, &mut out);
        assert_eq!(out, b"helloa");
        assert!(matches!(s, MsgState::Body(Body::Chunked(Chunk::Data(2)))));
        let n2 = s.take_body(&wire[n..], 100, &mut out);
        assert_eq!(out, b"helloabc");
        assert_eq!(n + n2, wire.len());
        assert_eq!(s, MsgState::Done);
    }

    #[test]
    fn take_body_with_no_room_still_consumes_the_closing_framing() {
        let mut s = MsgState::Body(Body::Chunked(Chunk::DataCr));
        let mut out = Vec::new();
        assert_eq!(s.take_body(b"\r\n0\r\n\r\n", 0, &mut out), 7);
        assert!(out.is_empty());
        assert_eq!(s, MsgState::Done);
    }

    #[test]
    fn take_body_refuses_a_malformed_chunk_and_moves_nothing_else() {
        let mut s = MsgState::Body(Body::Chunked(CHUNK_START));
        let mut out = Vec::new();
        s.take_body(b"zz\r\n", 10, &mut out);
        assert_eq!(s, MsgState::Error);
        let mut w = MsgState::Waiting;
        assert_eq!(w.take_body(b"abc", 10, &mut out), 0);
    }

    #[test]
    fn take_body_length_and_until_close() {
        let mut s = MsgState::Body(Body::Length(4));
        let mut out = Vec::new();
        assert_eq!(s.take_body(b"abcdefg", 100, &mut out), 4);
        assert_eq!((out.as_slice(), s), (&b"abcd"[..], MsgState::Done));
        let mut u = MsgState::Body(Body::UntilClose);
        out.clear();
        assert_eq!(u.take_body(b"xyz", 2, &mut out), 2);
        assert_eq!(out, b"xy");
        assert_eq!(u, MsgState::Body(Body::UntilClose));
    }

    /// What `canonical_chunk_lines` leaves of `data` from state `s`.
    fn canonical(s: MsgState, data: &[u8]) -> Vec<u8> {
        let mut d = data.to_vec();
        let n = s.canonical_chunk_lines(&mut d, false, 0);
        d.truncate(n);
        d
    }

    /// T381: a whole trailer section is cut to the blank line; a partial one is left alone;
    /// what follows the message stays.
    #[test]
    fn a_trailer_section_is_cut_when_whole() {
        let drop = |data: &[u8]| {
            let mut d = data.to_vec();
            let n = MsgState::Body(Body::Chunked(CHUNK_START)).canonical_chunk_lines(&mut d, true, 0);
            d.truncate(n);
            d
        };
        assert_eq!(drop(b"5\r\nhello\r\n0\r\nx-a: 1\r\ny: 2\r\n\r\nGET /"), b"5\r\nhello\r\n0\r\n\r\nGET /");
        assert_eq!(drop(b"0\r\n\r\n"), b"0\r\n\r\n");
        assert_eq!(drop(b"0\r\nx-a: 1\n\n"), b"0\r\n\r\n");
        assert_eq!(drop(b"0\r\nx-a: 1\r\n"), b"0\r\nx-a: 1\r\n", "not whole yet");
        assert_eq!(drop(b"0\r\nhost: 1\r\n\r\n"), b"0\r\nhost: 1\r\n\r\n", "a refused section is the check's to judge");
    }

    /// Size lines as `HAProxy` writes them (T302): extensions and blanks dropped, upper-case
    /// hex without leading zeros; a partial line, a violation and what follows the message
    /// left as they are.
    #[test]
    fn chunk_lines_are_rewritten_as_haproxy_writes_them() {
        let chunked = MsgState::head(Framing::Chunked);
        let head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let msg = [&head[..], b"0005;a=b\r\nhello\r\na ; x=\"y;z\"\r\n0123456789\r\n00;e\r\nT: 1\r\n\r\nGET / HTTP/1.1\r\n\r\n"].concat();
        let want = [&head[..], b"5\r\nhello\r\nA\r\n0123456789\r\n0\r\nt: 1\r\n\r\nGET / HTTP/1.1\r\n\r\n"].concat();
        assert_eq!(canonical(chunked, &msg), want);
        // The head measured already.
        let mut measured = chunked;
        measured.measure_head(&msg);
        assert_eq!(canonical(measured, &msg), want);
        // A head not whole yet, and a body that is not chunked: untouched.
        assert_eq!(canonical(chunked, b"POST / HTTP/1.1\r\n5;x\r\n"), b"POST / HTTP/1.1\r\n5;x\r\n");
        assert_eq!(canonical(MsgState::Body(Body::Length(9)), b"5;x\r\nhello"), b"5;x\r\nhello");
        // From inside a chunk's data; a partial line after a rewritten one, kept as it is.
        assert_eq!(canonical(MsgState::Body(Body::Chunked(Chunk::Data(3))), b"abc\r\n4;x\r\nabcd\r\n0;y"), b"abc\r\n4\r\nabcd\r\n0;y");
        // A violation, and all after it, kept as it is.
        assert_eq!(canonical(MsgState::Body(Body::Chunked(CHUNK_START)), b"1;x\r\nZ\r\n1;\x01\r\n"), b"1\r\nZ\r\n1;\x01\r\n");
        assert_eq!(canonical(MsgState::Body(Body::Chunked(CHUNK_START)), b"1;x\r\nZX1\r\n"), b"1\r\nZX1\r\n");
        // A canonical body is not moved; a lower-case size is only upper-cased.
        assert_eq!(canonical(MsgState::Body(Body::Chunked(CHUNK_START)), b"1F\r\n"), b"1F\r\n");
        assert_eq!(canonical(MsgState::Body(Body::Chunked(CHUNK_START)), b"1f\r\n"), b"1F\r\n");
        let mut line = [0u8; 18];
        let n = chunk_size_line((1 << 52) - 1, &mut line);
        assert_eq!(&line[..n], b"FFFFFFFFFFFFF\r\n");
    }

    /// T302: trailer names are lowercased.
    #[test]
    fn trailer_names_are_lowercased_in_chunked_lines() {
        let chunked = MsgState::head(Framing::Chunked);
        let head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let msg = [&head[..], b"3\r\nabc\r\n0\r\nX-T: V\r\n\r\nNEXT"].concat();
        let want = [&head[..], b"3\r\nabc\r\n0\r\nx-t: V\r\n\r\nNEXT"].concat();
        assert_eq!(canonical(chunked, &msg), want);
    }

    #[test]
    fn a_close_is_added_as_the_last_header_with_the_line_ends_the_head_has() {
        // Exact bytes: `contains` passed while the header was glued onto the previous one
        // ("Content-Length: 2Connection: close") and a blank line was added.
        assert_eq!(
            rewrite_response_connection("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", true, true, false).as_deref(),
            Some("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
        );
        assert_eq!(
            rewrite_response_connection("HTTP/1.1 200 OK\nContent-Length: 2\n\n", true, true, false).as_deref(),
            Some("HTTP/1.1 200 OK\nContent-Length: 2\nConnection: close\n\n")
        );
    }

    #[test]
    fn keep_alive_is_taken_out_of_a_response_and_the_others_stay() {
        let head = "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n";
        assert_eq!(rewrite_response_connection(head, false, true, false).as_deref(), Some("HTTP/1.1 200 OK\r\nKeep-Alive: timeout=5\r\n\r\n"));
        let head = "HTTP/1.1 200 OK\r\nConnection: x-foo, Keep-Alive\r\n\r\n";
        assert_eq!(rewrite_response_connection(head, false, true, false).as_deref(), Some("HTTP/1.1 200 OK\r\nConnection: x-foo\r\n\r\n"));
        // Nothing to take out, nothing to add: the head is left alone.
        assert_eq!(rewrite_response_connection("HTTP/1.1 200 OK\r\nConnection: upgrade\r\n\r\n", false, true, false), None);
    }

    #[test]
    fn the_connection_token_added_follows_the_versions_and_the_state() {
        assert_eq!(response_connection_token(false, true, true, false), None);
        assert_eq!(response_connection_token(false, true, false, false), Some("keep-alive"));
        assert_eq!(response_connection_token(false, false, true, false), Some("keep-alive"));
        assert_eq!(response_connection_token(true, true, true, false), Some("close"));
        assert_eq!(response_connection_token(true, false, true, false), None);
        assert_eq!(request_connection_token(true, true, false), Some("close"));
        assert_eq!(request_connection_token(false, false, false), Some("keep-alive"));
        assert_eq!(request_connection_token(true, false, false), None);
        assert_eq!(request_connection_token(true, true, true), None);
    }

    #[test]
    fn a_connection_header_of_keep_alive_and_close_only_is_plain() {
        assert!(connection_is_plain(" Keep-Alive , close"));
        assert!(!connection_is_plain("keep-alive, upgrade"));
        let none = scan_connection(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!((none.count, none.plain), (0, true));
        let one = b"HTTP/1.1 200 OK\r\nA: b\r\nconnection : close\r\nC: d\r\n\r\n";
        let s = scan_connection(one);
        assert_eq!((s.count, s.plain), (1, true));
        assert_eq!(&one[s.first.0..s.first.1], b"connection : close\r\n");
        let two = scan_connection(b"HTTP/1.1 200 OK\r\nConnection: close\r\nConnection: te\r\n\r\n");
        assert_eq!((two.count, two.plain), (2, false));
        // Another header that starts with the name is not one.
        assert_eq!(scan_connection(b"HTTP/1.1 200 OK\r\nConnection-Id: close\r\n\r\n").count, 0);
        // A body that looks like a header is not one.
        assert_eq!(scan_connection(b"HTTP/1.1 200 OK\r\n\r\nConnection: close\r\n").count, 0);
    }

    /// X3b: the header blocks of `hdrs`, `apply_response_connection` on them, and what is left.
    fn applied(hdrs: &[(&str, &str)], close: bool, tunnel: bool) -> Vec<(String, String)> {
        let mut mem = vec![0u8; 1024];
        let mut h = alcyon_proto::htx::HtxSlice::new(&mut mem);
        for (k, v) in hdrs {
            h.push_header(k, v).unwrap();
        }
        apply_response_connection(&mut h, true, close, true, tunnel).unwrap();
        h.as_ref().headers().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn a_list_of_headers_is_cleaned_like_a_head() {
        let s = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_eq!(applied(&[("Connection", "x-foo, keep-alive"), ("Connection", "close")], false, false), vec![s("Connection", "x-foo")]);
        assert_eq!(applied(&[("Connection", "upgrade")], false, false), vec![s("Connection", "upgrade")], "an upgrade is left alone");
        assert_eq!(applied(&[], true, false), vec![s("Connection", "close")]);
        assert_eq!(applied(&[], false, true), vec![]);
    }

    #[test]
    fn a_head_without_an_end_is_left_alone() {
        assert_eq!(rewrite_response_connection("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n", false, true, false), None);
    }
    /// Writes `section` (after a last-chunk line) through [`MsgState::canonical_chunk_lines`].
    fn trailers_of(section: &[u8]) -> Vec<u8> {
        let mut body = [b"0\r\n".as_slice(), section].concat();
        let n = MsgState::Body(Body::Chunked(CHUNK_START)).canonical_chunk_lines(&mut body, false, 0);
        body.truncate(n);
        body
    }

    #[test]
    fn a_trailer_field_that_would_grow_is_written_in_place() {
        // HAProxy writes `x-a: v`; the byte it adds is not made room for.
        assert_eq!(trailers_of(b"X-A:v\r\n\r\n"), b"0\r\nx-a:v\r\n\r\n");
        assert_eq!(trailers_of(b"X-A:\r\n\r\n"), b"0\r\nx-a:\r\n\r\n");
        // Slack in the line is used for it.
        assert_eq!(trailers_of(b"X-A:v  \r\n\r\n"), b"0\r\nx-a: v\r\n\r\n");
    }

    #[test]
    fn a_trailer_section_not_whole_is_not_trimmed() {
        // `v  w` must not lose its blanks when `w` has not arrived yet.
        assert_eq!(trailers_of(b"x-a: v  "), b"0\r\nx-a: v  ");
        assert_eq!(trailers_of(b"x-a: v  \r\n"), b"0\r\nx-a: v  \r\n");
    }

    #[test]
    fn trailer_fields_are_trimmed_folded_and_lowercased() {
        assert_eq!(trailers_of(b"X-A: a\r\n b\r\nX-B:\t c \r\n\r\n"), b"0\r\nx-a: a   b\r\nx-b: c\r\n\r\n");
        // A pipelined request after the message is left as it is.
        assert_eq!(trailers_of(b"X-A:  v\r\n\r\nGET / HTTP/1.1\r\n\r\n"), b"0\r\nx-a: v\r\n\r\nGET / HTTP/1.1\r\n\r\n");
    }
    #[test]
    fn a_trailer_line_ended_by_a_lone_lf_has_no_room_for_the_space() {
        assert_eq!(trailers_of(b"X-A:v\n\r\n"), b"0\r\nx-a:v\n\r\n");
    }

    /// Trailer delete rows 6/8/9 in the forwarded section: an underscore name, an `X-`
    /// name, or every trailer is cut from the section the mask says so; without the
    /// mask the section is written as before.
    #[test]
    fn trailer_deletes_follow_the_hardening_mask() {
        use alcyon_proto::http_hardening::{HTTP_HRD_DEL_ALL_TLR, HTTP_HRD_DEL_UNREG_TLR, HTTP_HRD_DEL_USCORE_TLR_NAM};
        let section = b"X_Sum: 42\r\nX-Custom: 1\r\nSum: 2\r\n\r\n";
        let with = |mask: u32| {
            let mut body = [b"0\r\n".as_slice(), section].concat();
            let n = MsgState::Body(Body::Chunked(CHUNK_START)).canonical_chunk_lines(&mut body, false, mask);
            body.truncate(n);
            body
        };
        assert_eq!(with(HTTP_HRD_DEL_USCORE_TLR_NAM), b"0\r\nx-custom: 1\r\nsum: 2\r\n\r\n");
        assert_eq!(with(HTTP_HRD_DEL_UNREG_TLR), b"0\r\nx_sum: 42\r\nsum: 2\r\n\r\n");
        assert_eq!(with(HTTP_HRD_DEL_ALL_TLR), b"0\r\n\r\n");
        assert_eq!(
            with(HTTP_HRD_DEL_USCORE_TLR_NAM | HTTP_HRD_DEL_UNREG_TLR),
            b"0\r\nsum: 2\r\n\r\n"
        );
        assert_eq!(with(0), b"0\r\nx_sum: 42\r\nx-custom: 1\r\nsum: 2\r\n\r\n");
    }
}

#[cfg(kani)]
mod chunk_proofs {
    use super::{Chunk, Ext, CHUNK_SIZE_LIMIT, MAX_CHUNK_LINE, MAX_TRAILER_FIELDS, MAX_TRAILER_SECTION};

    /// The states `scan` can be left in, whatever came before.
    fn valid(c: Chunk) -> bool {
        match c {
            Chunk::Size { size, .. } | Chunk::SizeLf { size } => size < CHUNK_SIZE_LIMIT,
            Chunk::Ext { size, len, .. } => size < CHUNK_SIZE_LIMIT && len <= MAX_CHUNK_LINE,
            Chunk::Data(n) => n > 0 && n < CHUNK_SIZE_LIMIT,
            Chunk::Trailer { len, fields } => len <= MAX_TRAILER_SECTION && fields <= MAX_TRAILER_FIELDS,
            Chunk::TrailerName { len, fields, .. } | Chunk::TrailerValue { len, fields } | Chunk::TrailerValueLf { len, fields } => {
                len <= MAX_TRAILER_SECTION && fields < MAX_TRAILER_FIELDS
            }
            Chunk::DataCr | Chunk::DataLf | Chunk::TrailerEndLf => true,
        }
    }

    fn any_state() -> Chunk {
        let (size, len, fields) = (kani::any(), kani::any(), kani::any());
        let c = match kani::any_where(|k: &u8| *k < 11) {
            0 => Chunk::Size { size, digits: kani::any() },
            1 => Chunk::Ext { size, len, at: [Ext::Blank, Ext::BeforeName, Ext::Name][kani::any_where(|k: &usize| *k < 3)] },
            2 => Chunk::SizeLf { size },
            3 => Chunk::Data(size),
            4 => Chunk::DataCr,
            5 => Chunk::DataLf,
            6 => Chunk::Trailer { len, fields },
            7 => Chunk::TrailerName { len, fields, pos: kani::any(), forbidden: kani::any() },
            8 => Chunk::TrailerValue { len, fields },
            9 => Chunk::TrailerValueLf { len, fields },
            _ => Chunk::TrailerEndLf,
        };
        kani::assume(valid(c));
        c
    }

    /// From any valid state one byte leads to a valid state or a refusal, with no overflow and no
    /// panic; by induction so does a body of any length. A size is exact or refused.
    #[kani::proof]
    #[kani::unwind(3)]
    fn a_byte_keeps_the_state_valid_and_the_size_exact() {
        let (before, b): (Chunk, u8) = (any_state(), kani::any());
        let pay0: u64 = kani::any_where(|p| *p < 1 << 62);
        let mut pay = pay0;
        let (used, got) = before.scan(&[b], &mut pay, false);
        assert!(used <= 1);
        if let Ok(Some(after)) = got {
            assert!(used == 1 && valid(after));
            assert!(pay - pay0 == u64::from(matches!(before, Chunk::Data(_))));
        }
        if let (Chunk::Size { size, .. }, Some(d)) = (before, char::from(b).to_digit(16)) {
            let exact = u128::from(size) * 16 + u128::from(d);
            match got {
                Ok(Some(Chunk::Size { size: s, .. })) => assert!(u128::from(s) == exact),
                Err(()) => assert!(exact >= 1 << 52),
                _ => panic!("a digit goes on with the size"),
            }
        }
        kani::cover!(got.is_err());
        kani::cover!(matches!(got, Ok(None)));
    }

    /// Where the body is cut into reads changes nothing.
    #[kani::proof]
    #[kani::unwind(3)]
    fn a_cut_changes_nothing() {
        const N: usize = 3;
        let (before, data): (Chunk, [u8; N]) = (any_state(), kani::any());
        let cut: usize = kani::any_where(|c| *c <= N);
        let (mut p1, mut p2) = (0, 0);
        let (n1, r1) = before.scan(&data, &mut p1, false);
        let (n2, r2) = match before.scan(&data[..cut], &mut p2, false) {
            (n, Ok(Some(mid))) => {
                let (m, r) = mid.scan(&data[cut..], &mut p2, false);
                (n + m, r)
            }
            end => end,
        };
        assert!(n1 == n2 && r1 == r2 && p1 == p2);
    }
}
