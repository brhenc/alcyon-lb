// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Message boundaries. A message is a class byte, a type byte and, when the type has its top
//! bit set, a length and that many bytes of data. That holds for every class, so a message
//! of a class or type unknown here can be stepped over, and is, as in `HAProxy`.

use crate::wire::{Malformed, Reader, Writer};

pub(crate) const CLASS_CONTROL: u8 = 0;
pub(crate) const CLASS_ERROR: u8 = 1;
pub(crate) const CLASS_TABLE: u8 = 10;
const CLASS_RESERVED: u8 = 255;

pub(crate) const UPDATE: u8 = 0x80;
pub(crate) const INC_UPDATE: u8 = 0x81;
pub(crate) const DEFINE: u8 = 0x82;
pub(crate) const SWITCH: u8 = 0x83;
pub(crate) const ACK: u8 = 0x84;
pub(crate) const UPDATE_TIMED: u8 = 0x85;
pub(crate) const INC_UPDATE_TIMED: u8 = 0x86;

/// The longest length prefix read before it is called malformed.
const LENGTH_MAX: usize = 5;

/// Messages about the session rather than a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Control {
    /// Teach me everything you have.
    ResyncRequest = 0,
    /// That was everything.
    ResyncFinished = 1,
    /// That was everything I have, but I was never fully taught myself.
    ResyncPartial = 2,
    /// I have received the end of the lesson.
    ResyncConfirm = 3,
    Heartbeat = 4,
}

/// Why the sender is about to close the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorMessage {
    Protocol = 0,
    SizeLimit = 1,
}

/// One message; the table messages carry their undecoded data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message<'a> {
    Control(Control),
    Define(&'a [u8]),
    Switch(&'a [u8]),
    Ack(&'a [u8]),
    Update(Update<'a>),
    /// Nothing to do. `HAProxy` reads an error message like this too: the sender closes.
    Ignored { class: u8, kind: u8 },
}

/// An undecoded update; [`crate::table::RemoteTable::update`] decodes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Update<'a> {
    /// It carries its identifier; otherwise that is the previous one plus one.
    pub has_id: bool,
    /// It carries the entry's remaining life.
    pub timed: bool,
    pub data: &'a [u8],
}

/// What ends a session at the framing level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Answered with [`ErrorMessage::Protocol`].
    Malformed,
    /// The data is longer than the limit; answered with [`ErrorMessage::SizeLimit`].
    TooLarge,
}

/// Reads the message at the front of `buf`: the message and how many bytes it took, or `None`
/// until all of it is there. `max` is the most data a message may carry (`tune.bufsize`); a
/// larger one is refused from its header, before its data has arrived.
///
/// # Errors
/// The session cannot go on; see [`FrameError`].
pub fn next(buf: &[u8], max: usize) -> Result<Option<(Message<'_>, usize)>, FrameError> {
    let &[class, kind, ref rest @ ..] = buf else {
        return Ok(None);
    };
    let mut data: &[u8] = &[];
    let mut used = 2;
    if kind & 0x80 != 0 {
        let prefix = &rest[..rest.len().min(LENGTH_MAX)];
        let mut r = Reader::new(prefix);
        let Ok(len) = r.varint() else {
            return if prefix.len() < LENGTH_MAX { Ok(None) } else { Err(FrameError::Malformed) };
        };
        let len = usize::try_from(len).ok().filter(|&l| l <= max).ok_or(FrameError::TooLarge)?;
        let prefix = prefix.len() - r.rest().len();
        let Some(d) = rest[prefix..].get(..len) else {
            return Ok(None);
        };
        data = d;
        used += prefix + len;
    }
    let message = match (class, kind) {
        (CLASS_RESERVED, _) => return Err(FrameError::Malformed),
        (CLASS_CONTROL, 0) => Message::Control(Control::ResyncRequest),
        (CLASS_CONTROL, 1) => Message::Control(Control::ResyncFinished),
        (CLASS_CONTROL, 2) => Message::Control(Control::ResyncPartial),
        (CLASS_CONTROL, 3) => Message::Control(Control::ResyncConfirm),
        (CLASS_CONTROL, 4) => Message::Control(Control::Heartbeat),
        (CLASS_TABLE, DEFINE) => Message::Define(data),
        (CLASS_TABLE, SWITCH) => Message::Switch(data),
        (CLASS_TABLE, ACK) => Message::Ack(data),
        (CLASS_TABLE, UPDATE) => Message::Update(Update { has_id: true, timed: false, data }),
        (CLASS_TABLE, INC_UPDATE) => Message::Update(Update { has_id: false, timed: false, data }),
        (CLASS_TABLE, UPDATE_TIMED) => Message::Update(Update { has_id: true, timed: true, data }),
        (CLASS_TABLE, INC_UPDATE_TIMED) => Message::Update(Update { has_id: false, timed: true, data }),
        _ => Message::Ignored { class, kind },
    };
    Ok(Some((message, used)))
}

/// Appends a control message; `false` when it does not fit.
#[must_use]
pub fn write_control(out: &mut Writer<'_>, control: Control) -> bool {
    out.raw(&[CLASS_CONTROL, control as u8])
}

/// Appends an error message, after which the session is closed; `false` when it does not fit.
#[must_use]
pub fn write_error(out: &mut Writer<'_>, error: ErrorMessage) -> bool {
    out.raw(&[CLASS_ERROR, error as u8])
}

/// An acknowledgement: the sender's table id and the last update received for it.
///
/// # Errors
/// The data is truncated.
pub fn read_ack(data: &[u8]) -> Result<(u32, u32), Malformed> {
    let mut r = Reader::new(data);
    let table = id(r.varint()?);
    Ok((table, r.u32be()?))
}

/// The table id a switch message selects.
///
/// # Errors
/// The data is truncated.
pub fn read_switch(data: &[u8]) -> Result<u32, Malformed> {
    Ok(id(Reader::new(data).varint()?))
}

/// Table ids are kept on 32 bits, whatever the wire carries, as in `HAProxy`.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn id(v: u64) -> u32 {
    v as u32
}

/// Appends an acknowledgement of `update` for the peer's table `table`; `false` when it does
/// not fit.
#[must_use]
pub fn write_ack(out: &mut Writer<'_>, table: u32, update: u32) -> bool {
    out.message(CLASS_TABLE, ACK, |b| {
        b.varint(u64::from(table))?;
        b.u32be(update)
    })
}

/// Appends a switch to the already defined table `table`; `false` when it does not fit.
#[must_use]
pub fn write_switch(out: &mut Writer<'_>, table: u32) -> bool {
    out.message(CLASS_TABLE, SWITCH, |b| b.varint(u64::from(table)))
}
