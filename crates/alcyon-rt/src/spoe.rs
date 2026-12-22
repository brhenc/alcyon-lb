/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2000-2025 Willy Tarreau and HAProxy contributors
 *
 * This file is part of Alcyon, an independent reimplementation of the
 * HAProxy load balancer. It is not affiliated with or endorsed by the
 * HAProxy project.
 */

//! SPOP client: speaks the SPOE protocol to a SPOA agent over a raw TCP
//! connection. Only the `on-frontend-http-request` event is driven from
//! `filter spoe` (C0388); `send-spoe-group` / other events are refused at
//! parse time until C0389.
//!
//! Wire layout (measured against haproxy 3.6-dev1, `src/mux_spop.c`,
//! `src/spoe.c` and `reg-tests/spoe/spoa_mock.py`):
//!
//! * frame: 4-byte big-endian length (bytes after the length field), 1-byte
//!   type, 4-byte big-endian flags (FIN = 1), varint stream-id, varint
//!   frame-id, then payload.
//! * varint: values < 240 are one byte; otherwise the first byte is
//!   `v | 0xF0` and `(v - 240) >> 4` follows in 7-bit chunks with a 0x80
//!   continuation bit (decode: `first + Σ(chunk << (4 + 7k))`).
//! * typed data: 1-byte type (mask 0x0F) plus flag bits (0x10 = true for
//!   BOOL); string/binary values are varint length + bytes.
//! * HAPROXY-HELLO (1) carries K/V items: "supported-versions" (STR),
//!   "max-frame-size" (UINT32), "capabilities" (STR, "pipelining" when
//!   enabled).
//! * HAPROXY-NOTIFY (3) payload: varint-length message name, 1-byte arg
//!   count, then per arg varint-length name + typed data.
//! * AGENT-ACK (103) payload: per action, 1-byte action type
//!   (SET-VAR = 1, UNSET-VAR = 2), 1-byte arg count (3 for set, 2 for
//!   unset), 1-byte scope, varint-length variable name, and typed data for
//!   set-var. A NULL data value in a set-var action decodes to unset.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// `global.tune.bufsize - 4` (16380): the maximum SPOP frame size HAProxy
/// advertises in its HELLO.
pub const SPOP_MAX_FRAME_SIZE: u32 = 16384 - 4;

/// Processing timeout used when the spoe-agent sets none. HAProxy waits
/// indefinitely (TICK_ETERNITY) in that case; Alcyon bounds the wait so a
/// dead agent cannot stall a worker thread forever.
pub const DEFAULT_PROCESSING_TIMEOUT: Duration = Duration::from_secs(30);

const TYPE_HAPROXY_HELLO: u8 = 1;
const TYPE_HAPROXY_NOTIFY: u8 = 3;
const TYPE_AGENT_HELLO: u8 = 101;
const TYPE_AGENT_ACK: u8 = 103;

const FLAG_FIN: u32 = 1;

const DATA_NULL: u8 = 0;
const DATA_BOOL: u8 = 1;
const DATA_INT32: u8 = 2;
const DATA_UINT32: u8 = 3;
const DATA_INT64: u8 = 4;
const DATA_UINT64: u8 = 5;
const DATA_IPV4: u8 = 6;
const DATA_IPV6: u8 = 7;
const DATA_STR: u8 = 8;
const DATA_BIN: u8 = 9;

const ACTION_SET_VAR: u8 = 1;
const ACTION_UNSET_VAR: u8 = 2;

/// A typed SPOP value.
#[derive(Debug, Clone, PartialEq)]
pub enum SpoeData {
    Null,
    Bool(bool),
    /// Any of the four integer types: on the wire each is a varint of the
    /// 64-bit pattern, and HAProxy sends and reads them as one signed integer
    /// (`spoe_encode_data` / `spoe_decode_data`, include/haproxy/spoe.h).
    Int64(i64),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    Str(String),
    Bin(Vec<u8>),
}

impl SpoeData {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            SpoeData::Null => out.push(DATA_NULL),
            SpoeData::Bool(true) => out.push(DATA_BOOL | 0x10),
            SpoeData::Bool(false) => out.push(DATA_BOOL),
            SpoeData::Int64(v) => {
                out.push(DATA_INT64);
                encode_varint(*v as u64, out);
            }
            SpoeData::Ipv4(v) => {
                out.push(DATA_IPV4);
                out.extend_from_slice(v);
            }
            SpoeData::Ipv6(v) => {
                out.push(DATA_IPV6);
                out.extend_from_slice(v);
            }
            SpoeData::Str(s) => {
                out.push(DATA_STR);
                encode_buffer(s.as_bytes(), out);
            }
            SpoeData::Bin(b) => {
                out.push(DATA_BIN);
                encode_buffer(b, out);
            }
        }
    }
}

/// One action decoded from an AGENT-ACK frame.
#[derive(Debug, Clone, PartialEq)]
pub enum SpoeAction {
    /// `scope.<var_pfx>.<name>` is set to `data`. The caller applies the
    /// var-prefix; this only carries the scope byte, name and value.
    SetVar { scope: u8, name: String, data: SpoeData },
    UnsetVar { scope: u8, name: String },
}

fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value < 240 {
        out.push(value as u8);
        return;
    }
    // First byte carries the low 4 bits plus the 0xF0 marker; the
    // remaining (value - 240) >> 4 follows in 7-bit chunks, each step
    // subtracting 128 before shifting (intops.h encode_varint).
    out.push((value as u8) | 0xF0);
    let mut i = (value - 240) >> 4;
    while i >= 128 {
        out.push((i as u8) | 0x80);
        i = (i - 128) >> 7;
    }
    out.push(i as u8);
}

fn encode_buffer(data: &[u8], out: &mut Vec<u8>) {
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

/// Cursor over a frame payload for decoding.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn byte(&mut self) -> io::Result<u8> {
        let b = *self.buf.get(self.pos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "short SPOP frame")
        })?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "SPOP length overflow")
        })?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "short SPOP frame")
        })?;
        self.pos = end;
        Ok(slice)
    }

    /// `decode_varint` (include/haproxy/intops.h): below 240 on one byte,
    /// otherwise the first byte plus 7-bit groups from bit 4, each added with
    /// its 0x80 continuation bit. At most ten bytes fit 64 bits.
    fn varint(&mut self) -> io::Result<u64> {
        let first = self.byte()?;
        if first < 240 {
            return Ok(u64::from(first));
        }
        let mut value = u64::from(first);
        let mut shift = 4u32;
        loop {
            let b = self.byte()?;
            if shift > 60 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "SPOP varint too long"));
            }
            value = value.wrapping_add(u64::from(b) << shift);
            shift += 7;
            if b < 128 {
                return Ok(value);
            }
        }
    }

    /// A varint that must fit 32 bits (stream and frame ids).
    fn varint32(&mut self) -> io::Result<u32> {
        u32::try_from(self.varint()?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SPOP id over 32 bits"))
    }

    fn buffer(&mut self) -> io::Result<&'a [u8]> {
        let len = usize::try_from(self.varint()?).unwrap_or(usize::MAX);
        self.bytes(len)
    }

    fn data(&mut self) -> io::Result<SpoeData> {
        let ty = self.byte()?;
        match ty & 0x0F {
            DATA_NULL => Ok(SpoeData::Null),
            DATA_BOOL => Ok(SpoeData::Bool(ty & 0x10 != 0)),
            DATA_INT32 | DATA_INT64 | DATA_UINT32 | DATA_UINT64 => {
                Ok(SpoeData::Int64(self.varint()? as i64))
            }
            DATA_IPV4 => {
                let b = self.bytes(4)?;
                Ok(SpoeData::Ipv4(b.try_into().unwrap()))
            }
            DATA_IPV6 => {
                let b = self.bytes(16)?;
                Ok(SpoeData::Ipv6(b.try_into().unwrap()))
            }
            DATA_STR => {
                let b = self.buffer()?;
                Ok(SpoeData::Str(String::from_utf8_lossy(b).into_owned()))
            }
            DATA_BIN => Ok(SpoeData::Bin(self.buffer()?.to_vec())),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown SPOP data type {other}"),
            )),
        }
    }
}

/// A decoded frame: type, stream-id, frame-id and the payload after the
/// two varints.
struct Frame {
    #[allow(dead_code)]
    typ: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

/// One persistent SPOP connection to a SPOA agent. Notifications are sent
/// synchronously: one NOTIFY, then wait for its AGENT-ACK before returning.
pub struct SpoeConn {
    stream: TcpStream,
    next_stream_id: u32,
    next_frame_id: u32,
    #[allow(dead_code)]
    processing_timeout: Duration,
}

impl std::fmt::Debug for SpoeConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpoeConn")
            .field("peer", &self.stream.peer_addr())
            .field("next_stream_id", &self.next_stream_id)
            .field("next_frame_id", &self.next_frame_id)
            .finish()
    }
}

impl SpoeConn {
    /// Connects to a SPOA agent, sends HAPROXY-HELLO and waits for
    /// AGENT-HELLO. `processing_timeout` bounds every read (including the
    /// HELLO exchange) on this connection.
    pub fn connect(
        addr: SocketAddr,
        processing_timeout: Duration,
        pipelining: bool,
    ) -> io::Result<Self> {
        // Bounded like every read: an agent that never answers the SYN must
        // not hold a worker thread for the kernel's SYN retries.
        let mut stream = TcpStream::connect_timeout(&addr, processing_timeout)?;
        stream.set_read_timeout(Some(processing_timeout))?;
        stream.set_write_timeout(Some(processing_timeout))?;

        let mut hello = Vec::new();
        // "supported-versions" = STR "2.0"
        encode_buffer(b"supported-versions", &mut hello);
        hello.push(DATA_STR);
        encode_buffer(b"2.0", &mut hello);
        // "max-frame-size" = UINT32 varint
        encode_buffer(b"max-frame-size", &mut hello);
        hello.push(DATA_UINT32);
        encode_varint(u64::from(SPOP_MAX_FRAME_SIZE), &mut hello);
        // "capabilities" = STR "pipelining" or empty
        encode_buffer(b"capabilities", &mut hello);
        hello.push(DATA_STR);
        encode_buffer(if pipelining { b"pipelining" } else { b"" }, &mut hello);

        let mut conn = Self {
            stream,
            next_stream_id: 1,
            next_frame_id: 1,
            processing_timeout,
        };
        conn.write_frame(TYPE_HAPROXY_HELLO, 0, 0, &hello)?;
        let frame = conn.read_frame()?;
        if frame.typ != TYPE_AGENT_HELLO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected AGENT-HELLO, got frame type {}", frame.typ),
            ));
        }
        Ok(conn)
    }

    /// Sends a HAPROXY-NOTIFY for `message` with the given arguments and
    /// returns the actions decoded from the agent's AGENT-ACK. Reads until
    /// an ACK for this stream-id arrives; any other frame type (including
    /// AGENT-DISCON) is an error. A read timeout is an error.
    pub fn notify(
        &mut self,
        message: &str,
        args: &[(String, SpoeData)],
    ) -> io::Result<Vec<SpoeAction>> {
        let mut payload = Vec::new();
        encode_buffer(message.as_bytes(), &mut payload);
        if args.len() > u8::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many SPOE message arguments",
            ));
        }
        payload.push(args.len() as u8);
        for (name, data) in args {
            encode_buffer(name.as_bytes(), &mut payload);
            data.encode(&mut payload);
        }
        let stream_id = self.next_stream_id;
        let frame_id = self.next_frame_id;
        self.next_frame_id += 1;
        // HAProxy reuses one stream-id per connection batch; increment the
        // stream-id only when the agent replies (non-pipelined use), so a
        // retry of the same request reuses the same ids. Here each notify
        // is synchronous, so advancing per call is equivalent.
        self.next_stream_id += 1;
        self.write_frame(TYPE_HAPROXY_NOTIFY, stream_id, frame_id, &payload)?;
        loop {
            let frame = self.read_frame()?;
            if frame.stream_id != stream_id {
                // Out-of-order frame for another stream; keep waiting for
                // our ACK.
                continue;
            }
            match frame.typ {
                TYPE_AGENT_ACK => return decode_ack(&frame.payload),
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("expected AGENT-ACK, got frame type {other}"),
                    ));
                }
            }
        }
    }

    fn write_frame(
        &mut self,
        typ: u8,
        stream_id: u32,
        frame_id: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        let mut header = Vec::with_capacity(9);
        let mut sid = Vec::new();
        encode_varint(u64::from(stream_id), &mut sid);
        let mut fid = Vec::new();
        encode_varint(u64::from(frame_id), &mut fid);
        let len = (1 + 4 + sid.len() + fid.len() + payload.len()) as u32;
        header.extend_from_slice(&len.to_be_bytes());
        header.push(typ);
        header.extend_from_slice(&FLAG_FIN.to_be_bytes());
        header.extend_from_slice(&sid);
        header.extend_from_slice(&fid);
        self.stream.write_all(&header)?;
        if !payload.is_empty() {
            self.stream.write_all(payload)?;
        }
        self.stream.flush()
    }

    fn read_frame(&mut self) -> io::Result<Frame> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > SPOP_MAX_FRAME_SIZE as usize + 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SPOP frame length {len} too large"),
            ));
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body)?;
        let mut cur = Cursor::new(&body);
        let typ = cur.byte()?;
        let _flags = cur.bytes(4)?;
        let stream_id = cur.varint32()?;
        let _frame_id = cur.varint32()?;
        Ok(Frame {
            typ,
            stream_id,
            payload: cur.buf[cur.pos..].to_vec(),
        })
    }
}

fn decode_ack(payload: &[u8]) -> io::Result<Vec<SpoeAction>> {
    let mut cur = Cursor::new(payload);
    let mut actions = Vec::new();
    while cur.pos < cur.buf.len() {
        let action = cur.byte()?;
        let argc = cur.byte()?;
        let scope = cur.byte()?;
        let name = cur
            .buffer()?
            .iter()
            .map(|&b| b as char)
            .collect::<String>();
        match action {
            ACTION_SET_VAR => {
                if argc != 3 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("set-var action expects 3 args, got {argc}"),
                    ));
                }
                let data = cur.data()?;
                // NULL data in a set-var action decodes to unset.
                if data == SpoeData::Null {
                    actions.push(SpoeAction::UnsetVar { scope, name });
                } else {
                    actions.push(SpoeAction::SetVar { scope, name, data });
                }
            }
            ACTION_UNSET_VAR => {
                if argc != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unset-var action expects 2 args, got {argc}"),
                    ));
                }
                actions.push(SpoeAction::UnsetVar { scope, name });
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown SPOP ACK action {other}"),
                ));
            }
        }
    }
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for v in [0u64, 1, 239, 240, 241, 255, 256, 1500, 16380, 65535, 1_000_000, u64::MAX] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let mut cur = Cursor::new(&buf);
            assert_eq!(cur.varint().unwrap(), v, "value {v}");
            assert_eq!(cur.pos, buf.len());
        }
    }

    #[test]
    fn varint_240_encoding() {
        // 240 -> 0xF0 then 0x00
        let mut buf = Vec::new();
        encode_varint(240, &mut buf);
        assert_eq!(buf, vec![0xF0, 0x00]);
    }

    #[test]
    fn data_round_trip() {
        let values = vec![
            SpoeData::Null,
            SpoeData::Bool(true),
            SpoeData::Bool(false),
            SpoeData::Int64(-42),
            SpoeData::Int64(42),
            SpoeData::Int64(-9_000_000_000),
            SpoeData::Int64(i64::MAX),
            SpoeData::Ipv4([10, 0, 0, 1]),
            SpoeData::Ipv6([0; 16]),
            SpoeData::Str("hello".into()),
            SpoeData::Str("long".repeat(100)),
            SpoeData::Bin(vec![1, 2, 3]),
        ];
        for value in values {
            let mut buf = Vec::new();
            value.encode(&mut buf);
            let mut cur = Cursor::new(&buf);
            assert_eq!(cur.data().unwrap(), value);
        }
    }

    #[test]
    fn integers_are_varints_on_the_wire_as_spoe_h_codes_them() {
        // spoe_encode_data: an SMP_T_SINT goes out as INT64 and a varint.
        let mut buf = Vec::new();
        SpoeData::Int64(300).encode(&mut buf);
        assert_eq!(buf, vec![DATA_INT64, 0xFC, 0x03]);
        let mut buf = Vec::new();
        SpoeData::Int64(7).encode(&mut buf);
        assert_eq!(buf, vec![DATA_INT64, 7]);
        // spoe_decode_data: INT32, INT64, UINT32 and UINT64 are all a varint,
        // read as the 64-bit pattern of a signed integer.
        for ty in [DATA_INT32, DATA_INT64, DATA_UINT32, DATA_UINT64] {
            let mut payload = vec![ACTION_SET_VAR, 3, 2];
            encode_buffer(b"score", &mut payload);
            payload.extend_from_slice(&[ty, 0xFC, 0x03]);
            assert_eq!(
                decode_ack(&payload).unwrap(),
                vec![SpoeAction::SetVar { scope: 2, name: "score".into(), data: SpoeData::Int64(300) }],
                "type {ty}"
            );
        }
        // -1 is the varint of u64::MAX: ten bytes, and back to -1.
        let mut buf = Vec::new();
        SpoeData::Int64(-1).encode(&mut buf);
        assert_eq!(buf.len(), 1 + 10);
        assert_eq!(Cursor::new(&buf).data().unwrap(), SpoeData::Int64(-1));
    }

    #[test]
    fn ack_decode_set_and_unset() {
        // SET-VAR, 3 args, SCOPE_SESS(1), name "backend_name", STR "be_spoe"
        let mut payload = vec![ACTION_SET_VAR, 3, 1];
        encode_buffer(b"backend_name", &mut payload);
        SpoeData::Str("be_spoe".into()).encode(&mut payload);
        // UNSET-VAR, 2 args, SCOPE_TXN(2), name "old"
        payload.push(ACTION_UNSET_VAR);
        payload.push(2);
        payload.push(2);
        encode_buffer(b"old", &mut payload);
        assert_eq!(
            decode_ack(&payload).unwrap(),
            vec![
                SpoeAction::SetVar {
                    scope: 1,
                    name: "backend_name".into(),
                    data: SpoeData::Str("be_spoe".into()),
                },
                SpoeAction::UnsetVar { scope: 2, name: "old".into() },
            ]
        );
    }

    #[test]
    fn ack_set_var_null_decodes_to_unset() {
        let mut payload = vec![ACTION_SET_VAR, 3, 1];
        encode_buffer(b"x", &mut payload);
        SpoeData::Null.encode(&mut payload);
        assert_eq!(
            decode_ack(&payload).unwrap(),
            vec![SpoeAction::UnsetVar { scope: 1, name: "x".into() }]
        );
    }

    /// A SPOA whose accept queue is full drops our SYNs: the connect must
    /// give up within `processing_timeout`, not after the kernel's SYN
    /// retries (~2 minutes), because it runs on a worker thread that holds
    /// the frontend's SPOE connection lock.
    fn frame(typ: u8, stream_id: u64, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![typ];
        body.extend_from_slice(&FLAG_FIN.to_be_bytes());
        encode_varint(stream_id, &mut body);
        encode_varint(0, &mut body);
        body.extend_from_slice(payload);
        let mut out = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend(body);
        out
    }

    /// An agent that reads one frame, then writes `after_hello`; reads a
    /// second frame (the NOTIFY), then writes `after_notify`.
    fn scripted_agent(after_hello: Vec<u8>, after_notify: Vec<u8>) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut read_one = |c: &mut TcpStream| {
                let mut len = [0u8; 4];
                c.read_exact(&mut len).ok()?;
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                c.read_exact(&mut body).ok()
            };
            let _ = read_one(&mut c);
            let _ = c.write_all(&after_hello);
            let _ = read_one(&mut c);
            let _ = c.write_all(&after_notify);
            std::thread::sleep(Duration::from_millis(200));
        });
        addr
    }

    fn hello() -> Vec<u8> {
        frame(TYPE_AGENT_HELLO, 0, b"")
    }

    fn notify_err(after_notify: Vec<u8>) -> String {
        let addr = scripted_agent(hello(), after_notify);
        let mut conn = SpoeConn::connect(addr, Duration::from_secs(2), false).expect("hello");
        assert!(format!("{conn:?}").starts_with("SpoeConn"));
        conn.notify("m", &[("a".into(), SpoeData::Int64(1))]).unwrap_err().to_string()
    }

    #[test]
    fn an_agent_that_misbehaves_is_an_error_not_a_hang() {
        // Not an AGENT-HELLO in answer to the HELLO.
        let addr = scripted_agent(frame(TYPE_AGENT_ACK, 0, b""), Vec::new());
        let err = SpoeConn::connect(addr, Duration::from_secs(2), false).unwrap_err();
        assert!(err.to_string().contains("expected AGENT-HELLO"), "{err}");
        // A frame for another stream is skipped; the ACK for ours is decoded.
        let mut both = frame(TYPE_AGENT_ACK, 9, b"");
        let mut ack = vec![ACTION_UNSET_VAR, 2, 2];
        encode_buffer(b"v", &mut ack);
        both.extend(frame(TYPE_AGENT_ACK, 1, &ack));
        let addr = scripted_agent(hello(), both);
        let mut conn = SpoeConn::connect(addr, Duration::from_secs(2), false).expect("hello");
        assert_eq!(
            conn.notify("m", &[]).unwrap(),
            vec![SpoeAction::UnsetVar { scope: 2, name: "v".into() }]
        );
        // An AGENT-DISCONNECT (102) instead of the ACK; a length past the frame limit.
        assert!(notify_err(frame(102, 1, b"")).contains("expected AGENT-ACK"));
        assert!(notify_err(vec![0xff, 0xff, 0xff, 0xff]).contains("too large"));
        // More arguments than the one-byte count carries.
        let addr = scripted_agent(hello(), Vec::new());
        let mut conn = SpoeConn::connect(addr, Duration::from_secs(2), false).expect("hello");
        let many: Vec<(String, SpoeData)> = (0..256).map(|i| (format!("a{i}"), SpoeData::Null)).collect();
        assert!(conn.notify("m", &many).unwrap_err().to_string().contains("too many"));
    }

    #[test]
    fn malformed_acks_and_values_are_refused() {
        let named = |action: u8, argc: u8| {
            let mut p = vec![action, argc, 1];
            encode_buffer(b"n", &mut p);
            p
        };
        let err = |p: &[u8]| decode_ack(p).unwrap_err().to_string();
        assert!(err(&named(ACTION_SET_VAR, 2)).contains("expects 3 args"));
        assert!(err(&named(ACTION_UNSET_VAR, 3)).contains("expects 2 args"));
        assert!(err(&named(7, 2)).contains("unknown SPOP ACK action"));
        // set-var with a value of an unknown type, or cut short.
        let mut p = named(ACTION_SET_VAR, 3);
        p.push(0x0A);
        assert!(err(&p).contains("unknown SPOP data type"));
        let mut p = named(ACTION_SET_VAR, 3);
        p.extend_from_slice(&[DATA_IPV4, 1, 2]);
        assert!(err(&p).contains("short SPOP frame"));
        assert!(err(&[ACTION_SET_VAR]).contains("short SPOP frame"));
        // A varint over ten bytes; a buffer length past the end; an id over 32 bits.
        let mut long = vec![0xF0];
        long.extend([0x80u8; 10]);
        assert!(Cursor::new(&long).varint().unwrap_err().to_string().contains("too long"));
        let mut huge = Vec::new();
        encode_varint(u64::MAX, &mut huge);
        assert!(Cursor::new(&huge).buffer().is_err());
        let mut big = Vec::new();
        encode_varint(1 << 40, &mut big);
        assert!(Cursor::new(&big).varint32().unwrap_err().to_string().contains("32 bits"));
    }

    #[test]
    fn connect_to_unresponsive_agent_times_out() {
        use nix::sys::socket::{listen, Backlog};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // Re-listen on our own socket with a zero backlog.
        listen(&listener, Backlog::new(0).unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        // Fill the accept queue; nothing ever accepts.
        let mut fill = Vec::new();
        for _ in 0..8 {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                Ok(s) => fill.push(s),
                Err(_) => break,
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(SpoeConn::connect(addr, Duration::from_millis(300), false).is_err());
        });
        let failed = rx.recv_timeout(Duration::from_secs(5)).expect("connect still blocked after 5s");
        assert!(failed, "connect to a full-backlog agent succeeded");
        drop(fill);
    }
}
