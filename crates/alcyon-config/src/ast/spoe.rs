// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `filter spoe` (C0388-SPOECORE): the SPOE config file's `spoe-agent`, `spoe-message`
//! and `spoe-group` sections, as parsed from the file named by a frontend's `filter spoe`
//! line (`src/flt_spoe.c`).
//!
//! Only the `on-frontend-http-request` event is implemented; every other event and
//! every other `spoe-agent` option is refused by name at parse time. The
//! `send-spoe-group` rules (C0389) send a `spoe-group`'s messages. `timeout hello`
//! and `timeout idle` are accepted and ignored, as HAProxy does (TODOs in
//! `cfg_parse_spoe_agent`); only `timeout processing` is kept.

use std::time::Duration;

/// One `filter spoe [engine <id>] config <file>` line of a frontend, with the SPOE config
/// file it loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeFilter {
    /// `engine <id>`: the `[<id>]` section of the config file this filter reads; `None`
    /// when the line names no engine (the file then has no `[header]`).
    pub engine: Option<String>,
    /// The `config <file>` path, as written.
    pub config: String,
    /// The file's single `spoe-agent`.
    pub agent: SpoeAgent,
    /// The file's `spoe-message` sections, in declaration order.
    pub messages: Vec<SpoeMessage>,
    /// The file's `spoe-group` sections, in declaration order.
    pub groups: Vec<SpoeGroup>,
}

/// A `spoe-agent` section: how the frontend reaches its agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeAgent {
    /// The section's name.
    pub id: String,
    /// Its line in the SPOE file.
    pub line: usize,
    /// `messages <list>`: the message names this agent sends.
    pub messages: Vec<String>,
    /// `groups <list>`: the group names this agent sends (`send-spoe-group`, C0389).
    pub groups: Vec<String>,
    /// `option var-prefix`: the prefix the ACK's `set-var` names are filed under
    /// (`sess.<prefix>.<name>`); the agent id when the option is not set.
    pub var_prefix: String,
    /// `option pipelining` (`no option pipelining` clears it); on by default.
    pub pipelining: bool,
    /// `timeout processing`: how long a NOTIFY waits for its ACK.
    pub processing_timeout: Option<Duration>,
    /// `use-backend`: the `mode spop` backend the agent is reached through.
    pub use_backend: String,
}

/// A `spoe-message` section: one NOTIFY the agent can be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeMessage {
    /// The section's name.
    pub name: String,
    /// `args <name>=<fetch> ...`: the message's arguments, in order.
    pub args: Vec<SpoeMessageArg>,
    /// The message's `event` (one, as HAProxy keeps the last one written).
    pub events: Vec<SpoeEvent>,
}

/// One `args` entry: a name and the sample expression evaluated to fill it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeMessageArg {
    /// The argument's name, as the agent sees it.
    pub name: String,
    /// The fetch expression (`req.len`, ...), as written.
    pub fetch: String,
}

/// A `spoe-message` event. Only the frontend HTTP-request event is implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoeEvent {
    /// `on-frontend-http-request`: the request head is complete, before the rules.
    FrontendHttpRequest,
}

/// A `spoe-group` section: a named set of messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeGroup {
    /// The section's name.
    pub name: String,
    /// `messages <list>`: the message names in the group.
    pub messages: Vec<String>,
}
