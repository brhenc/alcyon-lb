// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Table definitions and updates. An update's data means nothing without the definition the
//! same peer sent before it: that says which values follow the key and how long the key is.

use crate::data::{DataType, DictRef, Rate, Shape, Value, DICT_MAX, TYPES};
use crate::frame::{self, id, CLASS_TABLE};
use crate::wire::{varint_len, Body, Malformed, Reader, Writer};

/// A table's key type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyType {
    Integer = 2,
    Ipv4 = 4,
    Ipv6 = 5,
    String = 6,
    Binary = 7,
}

impl KeyType {
    fn from_wire(v: u64) -> Option<Self> {
        // Kept on 32 bits by `HAProxy` before it is compared.
        Some(match id(v) {
            2 => Self::Integer,
            4 => Self::Ipv4,
            5 => Self::Ipv6,
            6 => Self::String,
            7 => Self::Binary,
            _ => return None,
        })
    }
}

/// An entry's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key<'a> {
    Integer(u32),
    /// An address, a binary key at its full size, or a string without its terminator.
    Bytes(&'a [u8]),
}

/// The values a table stores: which types, and how many elements each array has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    set: u64,
    /// `gpt`, `gpc` and `gpc_rate`, the only arrays.
    elements: [u32; 3],
}

impl Stored {
    /// Nothing but the key.
    pub const NONE: Self = Self { set: 0, elements: [0; 3] };

    /// Adds a type with `elements` values (1 unless it is an array).
    #[must_use]
    pub fn with(mut self, data: DataType, elements: u32) -> Self {
        self.set |= data.bit();
        if let Some(slot) = Self::array(data) {
            self.elements[slot] = elements;
        }
        self
    }

    /// One bit per [`DataType`]; a peer may set bits unknown here.
    #[must_use]
    pub fn set(&self) -> u64 {
        self.set
    }

    #[must_use]
    pub fn has(&self, data: DataType) -> bool {
        self.set & data.bit() != 0
    }

    /// How many values of this type an update carries.
    #[must_use]
    pub fn elements(&self, data: DataType) -> u32 {
        if !self.has(data) {
            return 0;
        }
        Self::array(data).map_or(1, |slot| self.elements[slot])
    }

    fn array(data: DataType) -> Option<usize> {
        match data {
            DataType::Gpt => Some(0),
            DataType::Gpc => Some(1),
            DataType::GpcRate => Some(2),
            _ => None,
        }
    }
}

/// A table definition, to send.
#[derive(Debug, Clone, Copy)]
pub struct Define<'a> {
    /// The sender's number for the table, not 0.
    pub id: u32,
    /// The network name: `/name` for a table of a `peers` section, the proxy's name otherwise.
    pub name: &'a [u8],
    pub key_type: KeyType,
    /// The size of a key in the table: 4 or 16 for the numbers and addresses, one more than
    /// the longest string.
    pub key_size: u32,
    pub stored: Stored,
    pub expire_ms: u32,
    /// The period of each rate the table stores, by [`DataType`] number.
    pub periods: &'a [u32; TYPES],
}

/// The beginning of a received definition, enough to find the table it is about.
#[derive(Debug, Clone)]
pub struct DefineHead<'a> {
    pub id: u32,
    pub name: &'a [u8],
    rest: Reader<'a>,
}

/// Why a definition was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefineError {
    /// The session ends with a protocol error.
    Malformed,
    /// The session goes on; updates are dropped until the next definition or switch.
    Unusable,
}

impl From<Malformed> for DefineError {
    fn from(_: Malformed) -> Self {
        Self::Malformed
    }
}

/// Reads the number and the name of a definition. The caller looks the table up by name;
/// a name it does not share is not an error, and nothing after it is looked at.
///
/// # Errors
/// The data is truncated, or the name is empty or runs to the end of the message.
pub fn define_head(data: &[u8]) -> Result<DefineHead<'_>, Malformed> {
    let mut r = Reader::new(data);
    let id = id(r.varint()?);
    let len = usize::try_from(r.varint()?).map_err(|_| Malformed)?;
    if len == 0 || len >= r.rest().len() {
        return Err(Malformed);
    }
    Ok(DefineHead { id, name: r.bytes(len)?, rest: r })
}

impl DefineHead<'_> {
    /// Reads the rest, for a local table whose keys are of `key_type` and `key_size`.
    ///
    /// # Errors
    /// See [`DefineError`]. Keys of another type or size make the definition unusable, as does
    /// a missing or misplaced array size or rate period.
    pub fn finish(self, key_type: KeyType, key_size: u32) -> Result<RemoteTable, DefineError> {
        let mut r = self.rest;
        let remote_type = KeyType::from_wire(r.varint()?).ok_or(DefineError::Unusable)?;
        let remote_size = id(r.varint()?);
        let set = r.varint()?;
        if remote_type != key_type || remote_size != key_size {
            return Err(DefineError::Unusable);
        }
        let mut stored = Stored { set, elements: [0; 3] };
        // The expiry came with a later revision of the protocol, and the parameters with it: a
        // definition without it has none, which only a table with arrays cannot do without.
        let has_parameters = r.varint().is_ok();
        for data in DataType::in_set(set) {
            if !has_parameters {
                if data.is_array() {
                    return Err(DefineError::Unusable);
                }
                continue;
            }
            let mut parameter = || r.varint().map_err(|_| DefineError::Unusable);
            if data.is_array() || data.shape() == Shape::Rate {
                if parameter()? != data as u64 {
                    return Err(DefineError::Unusable);
                }
                if data.is_array() {
                    stored = stored.with(data, id(parameter()?));
                }
                if data.shape() == Shape::Rate {
                    parameter()?;
                }
            }
        }
        Ok(RemoteTable { id: self.id, key_type, key_size, stored })
    }
}

/// A table as a peer defined it: what decodes that peer's updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteTable {
    pub id: u32,
    key_type: KeyType,
    key_size: u32,
    stored: Stored,
}

/// A decoded update. Its values are decoded as they are iterated.
#[derive(Debug, Clone)]
pub struct Entry<'a> {
    /// The update's identifier; `None` means the previous one plus one.
    pub id: Option<u32>,
    /// Remaining life; `None` means the table's `expire`. The receiver caps it with its own.
    pub expire_ms: Option<u32>,
    pub key: Key<'a>,
    pub values: Values<'a>,
}

impl RemoteTable {
    #[must_use]
    pub fn stored(&self) -> Stored {
        self.stored
    }

    /// Decodes an update up to its values.
    ///
    /// # Errors
    /// The data is truncated: the session ends with a protocol error.
    pub fn update<'a>(&self, update: frame::Update<'a>) -> Result<Entry<'a>, Malformed> {
        let mut r = Reader::new(update.data);
        let id = update.has_id.then(|| r.u32be()).transpose()?;
        let expire_ms = update.timed.then(|| r.u32be()).transpose()?;
        let key = match self.key_type {
            KeyType::Integer => Key::Integer(r.u32be()?),
            KeyType::String => {
                // A string too long for the table is cut, and must be there only up to the cut.
                let sent = frame::id(r.varint()?) as usize;
                let kept = sent.min((self.key_size as usize).saturating_sub(1));
                let text = r.rest().get(..kept).ok_or(Malformed)?;
                r.skip(sent);
                // The table compares strings up to their terminator.
                Key::Bytes(text.split(|&b| b == 0).next().unwrap_or(text))
            }
            KeyType::Ipv4 | KeyType::Ipv6 | KeyType::Binary => Key::Bytes(r.bytes(self.key_size as usize)?),
        };
        Ok(Entry { id, expire_ms, key, values: Values { r, stored: self.stored, number: 0, element: 0 } })
    }
}

/// The values of an update, in wire order: the type, the element (0 unless it is an array)
/// and the value. Ends after the first error. What follows the last known type is ignored.
#[derive(Debug, Clone)]
pub struct Values<'a> {
    r: Reader<'a>,
    stored: Stored,
    number: usize,
    element: u32,
}

impl<'a> Iterator for Values<'a> {
    type Item = Result<(DataType, u32, Value<'a>), Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let &data = DataType::ALL.get(self.number)?;
            if self.element >= self.stored.elements(data) {
                self.number += 1;
                self.element = 0;
                continue;
            }
            let element = self.element;
            self.element += 1;
            let value = read_value(&mut self.r, data.shape());
            if value.is_err() {
                self.number = TYPES;
            }
            return Some(value.map(|v| (data, element, v)));
        }
    }
}

/// Integers are cut to the width the type is stored with, as in `HAProxy`.
#[allow(clippy::cast_possible_truncation)]
fn read_value<'a>(r: &mut Reader<'a>, shape: Shape) -> Result<Value<'a>, Malformed> {
    let first = r.varint()?;
    Ok(match shape {
        Shape::Signed => Value::Signed(first as i32),
        Shape::Unsigned => Value::Unsigned(first as u32),
        Shape::Wide => Value::Wide(first),
        Shape::Rate => {
            Value::Rate(Rate { age_ms: first as u32, current: r.varint()? as u32, previous: r.varint()? as u32 })
        }
        Shape::Dict if first == 0 => Value::Dict(None),
        Shape::Dict => {
            let len = usize::try_from(first).map_err(|_| Malformed)?;
            let mut inner = Reader::new(r.rest().get(..len).ok_or(Malformed)?);
            let id = id(inner.varint()?);
            if id == 0 || id > DICT_MAX {
                return Err(Malformed);
            }
            let text = if inner.is_empty() {
                None
            } else {
                let n = usize::try_from(inner.varint()?).map_err(|_| Malformed)?;
                Some(inner.bytes(n)?)
            };
            // Only what was used is stepped over: `HAProxy` reads the next value from there.
            r.skip(len - inner.rest().len());
            Value::Dict(Some(DictRef { id, text }))
        }
    })
}

/// Appends a table definition; `false` when it does not fit.
#[must_use]
pub fn write_define(out: &mut Writer<'_>, table: &Define<'_>) -> bool {
    out.message(CLASS_TABLE, frame::DEFINE, |b| {
        b.varint(u64::from(table.id))?;
        b.varint(table.name.len() as u64)?;
        b.bytes(table.name)?;
        b.varint(table.key_type as u64)?;
        b.varint(u64::from(table.key_size))?;
        b.varint(table.stored.set())?;
        b.varint(u64::from(table.expire_ms))?;
        for data in DataType::in_set(table.stored.set()) {
            let rate = data.shape() == Shape::Rate;
            if data.is_array() || rate {
                b.varint(data as u64)?;
            }
            if data.is_array() {
                b.varint(u64::from(table.stored.elements(data)))?;
            }
            if rate {
                b.varint(u64::from(table.periods[data as usize]))?;
            }
        }
        Some(())
    })
}

/// Appends an update; `false` when it does not fit. `values` must be those of the table's
/// definition, in its order. `id` is left out when it follows the previous update's, and
/// `expire_ms` is there only during a lesson.
#[must_use]
pub fn write_update<'v>(
    out: &mut Writer<'_>,
    id: Option<u32>,
    expire_ms: Option<u32>,
    key_type: KeyType,
    key: Key<'_>,
    values: impl IntoIterator<Item = Value<'v>>,
) -> bool {
    let kind = match (id.is_some(), expire_ms.is_some()) {
        (true, false) => frame::UPDATE,
        (false, false) => frame::INC_UPDATE,
        (true, true) => frame::UPDATE_TIMED,
        (false, true) => frame::INC_UPDATE_TIMED,
    };
    out.message(CLASS_TABLE, kind, |b| {
        for v in [id, expire_ms].into_iter().flatten() {
            b.u32be(v)?;
        }
        match key {
            Key::Integer(v) => b.u32be(v)?,
            Key::Bytes(bytes) => {
                if key_type == KeyType::String {
                    b.varint(bytes.len() as u64)?;
                }
                b.bytes(bytes)?;
            }
        }
        values.into_iter().try_for_each(|v| write_value(b, v))
    })
}

fn write_value(b: &mut Body<'_>, value: Value<'_>) -> Option<()> {
    match value {
        #[allow(clippy::cast_sign_loss)] // sign-extended to 64 bits, then taken as unsigned
        Value::Signed(v) => b.varint(i64::from(v) as u64),
        Value::Unsigned(v) => b.varint(u64::from(v)),
        Value::Wide(v) => b.varint(v),
        Value::Rate(rate) => {
            b.varint(u64::from(rate.age_ms))?;
            b.varint(u64::from(rate.current))?;
            b.varint(u64::from(rate.previous))
        }
        Value::Dict(None) => b.varint(0),
        Value::Dict(Some(DictRef { id, text })) => {
            let id = u64::from(id);
            let text_len = text.map_or(0, |t| varint_len(t.len() as u64) + t.len());
            b.varint((varint_len(id) + text_len) as u64)?;
            b.varint(id)?;
            if let Some(text) = text {
                b.varint(text.len() as u64)?;
                b.bytes(text)?;
            }
            Some(())
        }
    }
}
