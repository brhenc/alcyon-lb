// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The strings two peers have named to each other in a session (`dcache` in `HAProxy`): each side
//! numbers those it sends from 1 to [`DICT_MAX`], for all its tables, and sends the string itself
//! only when it gives it a number. In the tables here a string has another number, [`KeyId`].

use alcyon_peers::data::{DataType, DictRef, Value, DICT_MAX};
use alcyon_peers::wire::Malformed;
use alcyon_stick_table::{KeyId, ServerKey};
use std::cell::OnceCell;
use std::sync::Arc;

/// Both directions; a new session starts with none.
#[derive(Debug, Default)]
pub(super) struct Keys {
    /// By the number given to them, less 1. Empty until there is one.
    said: Vec<Option<ServerKey>>,
    /// Who loses its number next.
    next: usize,
    heard: Vec<Option<ServerKey>>,
}

fn set(slots: &mut Vec<Option<ServerKey>>, at: usize, key: Option<ServerKey>) {
    slots.resize_with(DICT_MAX as usize, || None);
    slots[at] = key;
}

type Element<'v> = Result<(DataType, u32, Value<'v>), Malformed>;

impl Keys {
    /// `value` of a table here as the peer is to have it. `text` keeps the string of one that gets
    /// its number now: when the message does not go out, [`Self::unsaid`] is to know.
    pub(super) fn say<'t>(&mut self, value: Value<'static>, text: &'t OnceCell<Arc<str>>) -> Value<'t> {
        let Value::Dict(Some(DictRef { id, .. })) = value else { return value };
        let known = |k: &Option<ServerKey>| k.as_ref().is_some_and(|k| k.id().get() == id);
        let wire = |at: usize| u32::try_from(at + 1).unwrap_or(DICT_MAX);
        if let Some(at) = self.said.iter().position(known) {
            return Value::Dict(Some(DictRef { id: wire(at), text: None }));
        }
        let key = KeyId::from_number(id).and_then(KeyId::retain);
        Value::Dict(key.map(|key| {
            let text = text.get_or_init(|| key.id().text().unwrap_or_default());
            let at = self.next;
            set(&mut self.said, at, Some(key));
            self.next = (at + 1) % DICT_MAX as usize;
            DictRef { id: wire(at), text: Some(text.as_bytes()) }
        }))
    }

    /// The last string to get a number was not sent.
    pub(super) fn unsaid(&mut self) {
        self.next = (self.next + DICT_MAX as usize - 1) % DICT_MAX as usize;
        self.said[self.next] = None;
    }

    /// `value` from the peer as a table here has it: `None` for a string that was never sent.
    pub(super) fn hear<'v>(&mut self, value: Element<'v>) -> Element<'v> {
        let (data, element, value) = value?;
        let Value::Dict(Some(DictRef { id, text })) = value else { return Ok((data, element, value)) };
        let at = id.saturating_sub(1) as usize;
        if let Some(text) = text {
            // It ends where a string of `HAProxy` does.
            let text = text.split(|b| *b == 0).next().unwrap_or_default();
            set(&mut self.heard, at, Some(ServerKey::intern(&String::from_utf8_lossy(text))));
        }
        let key = self.heard.get(at).and_then(Option::as_ref);
        Ok((data, element, Value::Dict(key.map(|key| DictRef { id: key.id().get(), text: None }))))
    }
}
