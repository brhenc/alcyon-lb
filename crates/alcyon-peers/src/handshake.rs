// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The text that opens a session. The connecting side sends three lines, the accepting side
//! one status line:
//!
//! ```text
//! HAProxyS 2.1\n
//! <name of the peer being called>\n
//! <name of the caller> <pid> <relative pid>\n
//! ```
//!
//! An Alcyon that may use several connections at once ([`Lanes`]) says so after that, where
//! nobody else looks; one that agrees says it in its answer: `200 alcyon-lanes=<count>`.

use crate::wire::Writer;
use std::fmt::Write as _;

/// The protocol version this crate speaks.
pub const MAJOR: u32 = 2;
pub const MINOR: u32 = 1;
/// The minor version without heartbeats, spoken to a peer that announced it.
pub const DOWNGRADED_MINOR: u32 = 0;

/// The status line's code, which answers a hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// 200
    Success,
    /// 300: this session collides with another one, try again later.
    TryAgain,
    /// 501
    Protocol,
    /// 502
    Version,
    /// 503: the called name is not this peer's.
    Host,
    /// 504: the caller is not a peer of this section.
    Peer,
}

impl Status {
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Self::Success => 200,
            Self::TryAgain => 300,
            Self::Protocol => 501,
            Self::Version => 502,
            Self::Host => 503,
            Self::Peer => 504,
        }
    }
}

/// Takes one line off the front of `buf`, without its `\n` or `\r\n`: the line and how many
/// bytes it took. `None` until a whole line is there.
#[must_use]
pub fn line(buf: &[u8]) -> Option<(&[u8], usize)> {
    let end = buf.iter().position(|&b| b == b'\n')?;
    let text = &buf[..end];
    Some((text.strip_suffix(b"\r").unwrap_or(text), end + 1))
}

/// The first line: the minor version the caller speaks.
///
/// # Errors
/// [`Status::Protocol`] when this is not the peers protocol, [`Status::Version`] when it is a
/// version other than 2.0 or 2.1.
pub fn version_line(line: &[u8]) -> Result<u32, Status> {
    let version = line.strip_prefix(b"HAProxyS ").ok_or(Status::Protocol)?;
    let dot = version.iter().position(|&b| b == b'.').ok_or(Status::Version)?;
    let major = number(&version[..dot]).ok_or(Status::Version)?;
    let minor = number(&version[dot + 1..]).ok_or(Status::Version)?;
    if major != MAJOR || minor > MINOR {
        return Err(Status::Version);
    }
    Ok(minor)
}

/// The third line: the caller's name, up to the first space. What follows it (the process
/// ids, and anything a later version adds) is not looked at.
///
/// # Errors
/// [`Status::Protocol`] when nothing follows the name.
pub fn caller_line(line: &[u8]) -> Result<&[u8], Status> {
    let space = line.iter().position(|&b| b == b' ').ok_or(Status::Protocol)?;
    Ok(&line[..space])
}

/// The status code in the answer to a hello; 0 when the line does not start with a digit, as
/// `atoi` has it. Anything but 200 is a refusal.
#[must_use]
pub fn status_line(line: &[u8]) -> u32 {
    let digits = line.iter().take_while(|b| b.is_ascii_digit()).count();
    number(&line[..digits]).unwrap_or(0)
}

/// The connections that share the tables between two processes. Each is a session of its own for
/// some of the entries, which only the sender needs to tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lanes {
    /// How many the caller would have.
    pub count: usize,
    /// Which of them this one is.
    pub lane: usize,
    /// The same for all that belong together, and never 0.
    pub epoch: u64,
}

fn value<'a>(line: &'a [u8], name: &str) -> Option<&'a str> {
    line.split(|&b| b == b' ').find_map(|w| std::str::from_utf8(w.strip_prefix(name.as_bytes())?).ok())
}

/// The lanes the third line of a hello asks for; `None` for a session that has none.
#[must_use]
pub fn caller_lanes(line: &[u8]) -> Option<Lanes> {
    let number = |name| value(line, name)?.parse().ok();
    let lanes = Lanes { count: number("alcyon-lanes=")?, lane: number("lane=")?, epoch: u64::from_str_radix(value(line, "epoch=")?, 16).ok()? };
    (lanes.count > 1 && lanes.lane < lanes.count && lanes.epoch != 0).then_some(lanes)
}

/// How many lanes the answer to a hello agrees to, 1 when it says nothing of them.
#[must_use]
pub fn status_lanes(line: &[u8]) -> usize {
    value(line, "alcyon-lanes=").and_then(|n| n.parse().ok()).unwrap_or(1)
}

/// Appends the hello `local` sends to `remote`; `false` when it does not fit.
#[must_use]
pub fn write_hello(out: &mut Writer<'_>, minor: u32, remote: &str, local: &str, pid: u32, lanes: Option<Lanes>) -> bool {
    match lanes {
        None => text(out, format_args!("HAProxyS {MAJOR}.{minor}\n{remote}\n{local} {pid} 1\n")),
        Some(Lanes { count, lane, epoch }) => {
            text(out, format_args!("HAProxyS {MAJOR}.{minor}\n{remote}\n{local} {pid} 1 alcyon-lanes={count} epoch={epoch:x} lane={lane}\n"))
        }
    }
}

/// Appends a status line; `false` when it does not fit.
#[must_use]
pub fn write_status(out: &mut Writer<'_>, status: Status) -> bool {
    text(out, format_args!("{}\n", status.code()))
}

/// Appends the status line that agrees to `count` lanes; `false` when it does not fit.
#[must_use]
pub fn write_lanes(out: &mut Writer<'_>, count: usize) -> bool {
    text(out, format_args!("{} alcyon-lanes={count}\n", Status::Success.code()))
}

/// Appends formatted text whole or not at all.
fn text(out: &mut Writer<'_>, args: std::fmt::Arguments<'_>) -> bool {
    let mut line = Line { buf: [0; 1024], len: 0 };
    line.write_fmt(args).is_ok() && out.raw(&line.buf[..line.len])
}

/// Two peer names, which the configuration keeps far below this size, and three numbers.
struct Line {
    buf: [u8; 1024],
    len: usize,
}

impl std::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let room = self.buf[self.len..].get_mut(..s.len()).ok_or(std::fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

/// A decimal number and nothing else.
fn number(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}
