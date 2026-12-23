// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What one peer is sent and what is done with what it sends, once the session is open: no
//! socket and no clock, so that any thread can drive it.
//!
//! A [`Link`] belongs to the peer, not to the connection: how far the peer has followed each
//! table outlives a session, and [`Link::begin`] starts the next one from there.

use super::keys::Keys;
use alcyon_peers::data::Value;
use alcyon_peers::frame::{self, Control, ErrorMessage, FrameError, Message, Update};
use alcyon_peers::progress::Progress;
use alcyon_peers::table::{define_head, write_define, write_update, Define, DefineError, Key, RemoteTable};
use alcyon_peers::wire::Writer;
use alcyon_sample::hash::hash_xxh64;
use alcyon_stick_table::{Change, LearnError, SharedEntry, StickTable};
use std::cell::OnceCell;
use std::sync::Arc;

/// How far a peer has followed each shard of a table.
pub(crate) type Reached = [u64; SHARDS];

pub(crate) const SHARDS: usize = StickTable::SYNC_SHARDS;
/// Changes of one shard sent before the next shard has its turn.
const TURN: usize = 64;

/// A table of the section and its name on the network.
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) table: Arc<StickTable>,
    pub(crate) name: String,
    pub(crate) parts: Parts,
}

/// `shards <n>`: which part of a table a key is in (`stktable_get_key_shard`). `HAProxy` calls it
/// a shard; the shards of [`StickTable`] are something else.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Parts {
    seed: u64,
    /// How many; none with 0.
    count: u64,
}

impl Parts {
    /// `name` is the one the rules use for the table, not the one on the network.
    pub(crate) fn new(name: &str, count: i32) -> Self {
        Self { seed: hash_xxh64(name.as_bytes(), 0), count: u64::try_from(count).unwrap_or(0) }
    }

    /// From 1 on; 0 when the table is not shared out.
    pub(crate) fn of(&self, key: Key<'_>) -> i32 {
        let hash = |bytes: &[u8]| hash_xxh64(bytes, self.seed);
        let hash = match key {
            _ if self.count == 0 => return 0,
            // As it is in the memory of `HAProxy`.
            Key::Integer(v) => hash(&v.to_ne_bytes()),
            Key::Bytes(bytes) => hash(bytes),
        };
        i32::try_from(hash % self.count + 1).unwrap_or(0)
    }
}

/// One table as one peer follows it.
#[derive(Debug, Default)]
struct Follow {
    progress: Progress<SHARDS>,
    /// The next update carries its id: the peer cannot tell it from the one before.
    explicit: bool,
    /// Which of the shards of the lane has its turn.
    turn: usize,
    /// Where a lesson has come to in the table; `None` when it is over.
    lesson: Option<u32>,
    /// The table as the peer described it in this session.
    remote: Option<RemoteTable>,
    /// The last update received, and the last one acknowledged.
    got: u32,
    acknowledged: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Learning {
    No,
    /// The peer is to be asked for all it knows.
    ToAsk,
    /// What it sends is the lesson: not acknowledged, and nothing is sent meanwhile.
    Yes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Teaching {
    No,
    Yes,
    /// All was sent; the peer is to confirm.
    Told,
}

/// What a received message means to the section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    None,
    Heartbeat,
    /// The lesson is over; `complete` when the peer said it knew everything.
    Learned { complete: bool },
    /// The peer has all this process taught it.
    Confirmed,
}

/// The ids of a table and of its updates, 0 before the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Numbers {
    /// The peer's number for the table.
    pub(crate) remote: u32,
    pub(crate) acknowledged: u32,
    pub(crate) pushed: u32,
    pub(crate) got: u32,
}

/// What kept [`Link::send`] from going on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sent {
    /// Nothing: there is nothing left to send.
    All,
    /// The buffer is full.
    Full,
    /// `updates_at_once`: there may be more.
    Enough,
}

/// How an entry went.
enum Entry {
    Written,
    /// It expired, no buffer can hold it, or it is in a part of the table the peer has no part in.
    Dropped,
    Full,
}

#[derive(Debug)]
pub(crate) struct Link {
    tables: Vec<Follow>,
    learning: Learning,
    teaching: Teaching,
    /// The peer speaks 2.0, which has no remaining time in updates.
    downgraded: bool,
    /// Lessons whose end is to be confirmed.
    confirm: u32,
    heartbeat: bool,
    /// The table the peer's updates are for, and the one ours are for.
    receiving: Option<usize>,
    sending: Option<usize>,
    /// The table whose turn it is.
    next: usize,
    /// The part of the tables the peer is sent, 0 for all.
    part: i32,
    /// Which lane this is, and of how many: it sends the entries of every `lanes`th shard.
    lane: usize,
    lanes: usize,
    /// The servers the entries name.
    keys: Keys,
    /// The changes being sent; empty between two passes.
    changes: Vec<Change>,
}

impl Link {
    pub(crate) fn new(tables: usize, part: i32) -> Self {
        Self {
            tables: (0..tables).map(|_| Follow::default()).collect(),
            learning: Learning::No,
            teaching: Teaching::No,
            downgraded: false,
            confirm: 0,
            heartbeat: false,
            receiving: None,
            sending: None,
            next: 0,
            part,
            lane: 0,
            lanes: 1,
            keys: Keys::default(),
            changes: Vec::new(),
        }
    }

    /// A session is open.
    pub(crate) fn begin(&mut self, downgraded: bool) {
        for t in &mut self.tables {
            t.progress.restart();
            *t = Follow { progress: std::mem::take(&mut t.progress), explicit: true, turn: t.turn, ..Follow::default() };
        }
        *self = Self { tables: std::mem::take(&mut self.tables), downgraded, lane: self.lane, lanes: self.lanes, ..Self::new(0, self.part) };
    }

    pub(crate) fn lanes(&self) -> usize {
        self.lanes
    }

    /// The shards whose entries this lane sends.
    pub(crate) fn shards(&self) -> impl Iterator<Item = usize> + use<> {
        (self.lane..SHARDS).step_by(self.lanes)
    }

    /// The next session is lane `lane` of `lanes` and goes on from `reached`, what the peer has of
    /// each table.
    pub(crate) fn enter(&mut self, lane: usize, lanes: usize, reached: &[Reached]) {
        (self.lane, self.lanes) = (lane, lanes);
        for (t, r) in self.tables.iter_mut().zip(reached) {
            t.progress.resume(r);
            t.turn = 0;
        }
    }

    /// Leaves in `reached` what the peer has of the shards of this lane.
    pub(crate) fn leave(&self, reached: &mut [Reached]) {
        for (t, r) in self.tables.iter().zip(reached) {
            for shard in self.shards() {
                r[shard] = t.progress.reached()[shard];
            }
        }
    }

    /// Asks the peer for all it knows.
    pub(crate) fn learn(&mut self) {
        self.learning = Learning::ToAsk;
    }

    /// The peer teaches all it knows without being asked.
    pub(crate) fn listen(&mut self) {
        self.learning = Learning::Yes;
    }

    pub(crate) fn is_learning(&self) -> bool {
        self.learning != Learning::No
    }

    pub(crate) fn is_teaching(&self) -> bool {
        self.teaching != Teaching::No
    }

    pub(crate) fn numbers(&self) -> impl Iterator<Item = Numbers> + '_ {
        self.tables.iter().map(|t| {
            let (pushed, acknowledged) = t.progress.last_ids();
            Numbers { remote: t.remote.as_ref().map_or(0, |r| r.id), acknowledged, pushed, got: t.got }
        })
    }

    /// Has [`Self::send`] say that this process is alive.
    pub(crate) fn beat(&mut self) {
        self.heartbeat = true;
    }

    /// Takes the first message of `buf`: how long it is and what it means, or `None` until more
    /// of it is there. No message can be longer than `max`.
    pub(crate) fn receive(&mut self, shared: &[Shared], buf: &[u8], max: usize) -> Result<Option<(usize, Event)>, ErrorMessage> {
        let (message, used) = match frame::next(buf, max) {
            Ok(Some(m)) => m,
            Ok(None) => return Ok(None),
            Err(FrameError::Malformed) => return Err(ErrorMessage::Protocol),
            Err(FrameError::TooLarge) => return Err(ErrorMessage::SizeLimit),
        };
        let mut event = Event::None;
        match message {
            Message::Control(Control::ResyncRequest) => self.teach(shared),
            Message::Control(end @ (Control::ResyncFinished | Control::ResyncPartial)) => {
                self.confirm += 1;
                if self.learning == Learning::Yes {
                    self.learning = Learning::No;
                    event = Event::Learned { complete: end == Control::ResyncFinished };
                }
            }
            Message::Control(Control::ResyncConfirm) => {
                for t in &mut self.tables {
                    t.progress.lesson_confirmed();
                    (t.lesson, t.explicit) = (None, true);
                }
                self.teaching = Teaching::No;
                event = Event::Confirmed;
            }
            Message::Control(Control::Heartbeat) => event = Event::Heartbeat,
            Message::Define(data) => self.define(shared, data)?,
            Message::Switch(data) => {
                let id = frame::read_switch(data).map_err(|_| ErrorMessage::Protocol)?;
                self.receiving = self.tables.iter().position(|t| t.remote.is_some_and(|r| r.id == id));
            }
            Message::Ack(data) => {
                let (table, id) = frame::read_ack(data).map_err(|_| ErrorMessage::Protocol)?;
                let table = (table as usize).checked_sub(1).and_then(|t| self.tables.get_mut(t));
                if let (Some(t), Teaching::No) = (table, self.teaching) {
                    t.progress.acknowledged(id);
                }
            }
            Message::Update(update) => self.update(shared, update)?,
            Message::Ignored { .. } => {}
        }
        Ok(Some((used, event)))
    }

    /// Starts to send everything there is.
    pub(crate) fn teach(&mut self, shared: &[Shared]) {
        let (lane, lanes) = (self.lane, self.lanes);
        for (t, s) in self.tables.iter_mut().zip(shared) {
            // What changes from here on is sent after the lesson.
            t.progress.lesson_begins(std::array::from_fn(|shard| if shard % lanes == lane { s.table.collect(shard) } else { 0 }));
            (t.lesson, t.explicit) = (Some(0), true);
        }
        self.teaching = Teaching::Yes;
    }

    fn define(&mut self, shared: &[Shared], data: &[u8]) -> Result<(), ErrorMessage> {
        self.receiving = None;
        let head = define_head(data).map_err(|_| ErrorMessage::Protocol)?;
        let Some(at) = shared.iter().position(|s| s.name.as_bytes() == head.name) else { return Ok(()) };
        let (key_type, key_size) = shared[at].table.wire_key();
        let id = head.id;
        let remote = match head.finish(key_type, key_size) {
            Ok(r) => r,
            Err(DefineError::Unusable) => return Ok(()),
            Err(DefineError::Malformed) => return Err(ErrorMessage::Protocol),
        };
        for t in self.tables.iter_mut().filter(|t| t.remote.is_some_and(|r| r.id == id)) {
            t.remote = None;
        }
        self.tables[at].remote = Some(remote);
        self.receiving = Some(at);
        Ok(())
    }

    fn update(&mut self, shared: &[Shared], update: Update<'_>) -> Result<(), ErrorMessage> {
        let Some(at) = self.receiving else { return Ok(()) };
        let t = &mut self.tables[at];
        let Some(remote) = t.remote else { return Ok(()) };
        let entry = remote.update(update).map_err(|_| ErrorMessage::Protocol)?;
        if self.learning != Learning::Yes {
            t.got = entry.id.unwrap_or_else(|| t.got.wrapping_add(1));
        }
        let mut values = entry.values.map(|v| self.keys.hear(v));
        let learned = shared[at].table.learn(entry.key, entry.expire_ms, values.by_ref());
        // An entry that is not stored may still name a server that the next ones count on.
        values.for_each(drop);
        match learned {
            Err(LearnError::Malformed) => Err(ErrorMessage::Protocol),
            // No room, or no such key here: as good as evicted.
            Ok(()) | Err(LearnError::Key | LearnError::Table(_)) => Ok(()),
        }
    }

    /// Fills `out` with what the peer is to receive. `push` when the changes made here may go
    /// out, `complete` when a lesson given now leaves nothing out, and at most about
    /// `updates_at_once` updates of a table.
    pub(crate) fn send(&mut self, shared: &[Shared], out: &mut Writer<'_>, push: bool, complete: bool, updates_at_once: usize) -> Sent {
        if self.learning == Learning::ToAsk {
            if !frame::write_control(out, Control::ResyncRequest) {
                return Sent::Full;
            }
            self.learning = Learning::Yes;
        }
        if self.heartbeat {
            if !frame::write_control(out, Control::Heartbeat) {
                return Sent::Full;
            }
            self.heartbeat = false;
        }
        let mut result = Sent::All;
        for _ in 0..self.tables.len() {
            let at = self.next % self.tables.len();
            // Whatever stops this one, the next pass begins with another.
            self.next = at + 1;
            match self.send_table(at, &shared[at], out, push, updates_at_once) {
                Sent::All => {}
                Sent::Full => return Sent::Full,
                Sent::Enough => result = Sent::Enough,
            }
        }
        if self.teaching == Teaching::Yes && self.tables.iter().all(|t| t.lesson.is_none()) {
            let end = if complete { Control::ResyncFinished } else { Control::ResyncPartial };
            if !frame::write_control(out, end) {
                return Sent::Full;
            }
            self.teaching = Teaching::Told;
        }
        while self.confirm > 0 {
            if !frame::write_control(out, Control::ResyncConfirm) {
                return Sent::Full;
            }
            self.confirm -= 1;
        }
        result
    }

    fn send_table(&mut self, at: usize, shared: &Shared, out: &mut Writer<'_>, push: bool, updates_at_once: usize) -> Sent {
        let t = &mut self.tables[at];
        if let Some(remote) = t.remote.filter(|_| t.got != t.acknowledged) {
            if !frame::write_ack(out, remote.id, t.got) {
                return Sent::Full;
            }
            t.acknowledged = t.got;
        }
        let mut left = updates_at_once;
        while let Some(from) = self.tables[at].lesson {
            let Some((next, entry)) = shared.table.next_entry_of(from, self.lane, self.lanes) else {
                self.tables[at].lesson = None;
                break;
            };
            if left == 0 {
                return Sent::Enough;
            }
            left -= 1;
            match self.write_entry(at, shared, out, &entry, true) {
                Entry::Full => return Sent::Full,
                Entry::Written => self.tables[at].progress.taught(),
                Entry::Dropped => {}
            }
            self.tables[at].lesson = Some(next);
        }
        if !push || self.teaching != Teaching::No || self.learning != Learning::No {
            return Sent::All;
        }
        let mut changes = std::mem::take(&mut self.changes);
        let sent = self.send_changes(at, shared, out, left, &mut changes);
        self.changes = changes;
        sent
    }

    fn send_changes(&mut self, at: usize, shared: &Shared, out: &mut Writer<'_>, mut left: usize, changes: &mut Vec<Change>) -> Sent {
        let shards = (SHARDS - self.lane).div_ceil(self.lanes);
        // Until every shard in a row was read to its end.
        let mut done = 0;
        while done < shards {
            if left == 0 {
                return Sent::Enough;
            }
            let turn = self.tables[at].turn;
            let shard = self.lane + turn * self.lanes;
            let after = self.tables[at].progress.position(shard);
            let end = shared.table.changes(shard, after, TURN.min(left), changes);
            left -= changes.len();
            for change in &*changes {
                let entry = shared.table.changed(change);
                match entry.map_or(Entry::Dropped, |e| self.write_entry(at, shared, out, &e, false)) {
                    Entry::Full => return Sent::Full,
                    Entry::Written => self.tables[at].progress.sent(shard, change.position),
                    Entry::Dropped => self.tables[at].progress.skipped(shard, change.position),
                }
            }
            if let Some(end) = end {
                self.tables[at].progress.skipped(shard, end);
            }
            done = if end.is_some() { done + 1 } else { 0 };
            self.tables[at].turn = (turn + 1) % shards;
        }
        Sent::All
    }

    fn write_entry(&mut self, at: usize, shared: &Shared, out: &mut Writer<'_>, entry: &SharedEntry<'_>, timed: bool) -> Entry {
        let table = &shared.table;
        let (key_type, key_size) = table.wire_key();
        if self.sending != Some(at) {
            let define = Define {
                id: u32::try_from(at + 1).unwrap_or(u32::MAX),
                name: shared.name.as_bytes(),
                key_type,
                key_size,
                stored: table.stored(),
                expire_ms: table.expire_ms(),
                periods: &table.periods(),
            };
            if !write_define(out, &define) {
                return Entry::Full;
            }
            self.sending = Some(at);
            self.tables[at].explicit = true;
        }
        let t = &mut self.tables[at];
        let next = t.progress.next_id();
        let id = (t.explicit || next == 1).then_some(next);
        let empty = out.is_empty();
        let (keys, named) = (&mut self.keys, OnceCell::new());
        let write = |key: Key<'_>, left: u32, values: &mut dyn Iterator<Item = Value<'static>>| {
            (self.part == 0 || shared.parts.of(key) == self.part)
                .then(|| write_update(out, id, (timed && !self.downgraded).then_some(left), key_type, key, values.map(|v| keys.say(v, &named))))
        };
        let written = entry.read(write).flatten();
        if written != Some(true) && named.get().is_some() {
            self.keys.unsaid();
        }
        match written {
            Some(true) => {
                t.explicit = false;
                Entry::Written
            }
            None => Entry::Dropped,
            // Alone in the buffer and still too long.
            Some(false) if empty => Entry::Dropped,
            Some(false) => Entry::Full,
        }
    }
}

#[cfg(test)]
mod tests;
