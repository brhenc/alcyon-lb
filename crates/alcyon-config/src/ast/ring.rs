// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ring` and `log-forward` sections (`src/sink.c`, `src/log.c`).

use std::net::SocketAddr;
use std::time::Duration;

use super::{BindConfig, LogConfig, TlsVersion};

/// The header a ring puts in front of each message (`log_formats` in `src/log.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingFormat {
    /// The text only; the default of a ring.
    Raw,
    Iso,
    Local,
    Rfc3164,
    Rfc5424,
    Short,
    Priority,
    Timed,
}

impl RingFormat {
    /// `get_log_format`: the name a `format` line gives.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "raw" => Self::Raw,
            "iso" => Self::Iso,
            "local" => Self::Local,
            "rfc3164" => Self::Rfc3164,
            "rfc5424" => Self::Rfc5424,
            "short" => Self::Short,
            "priority" => Self::Priority,
            "timed" => Self::Timed,
            _ => return None,
        })
    }
}

/// Where a ring's `server` line sends the events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingServerAddr {
    Tcp(SocketAddr),
    /// A UNIX stream socket.
    Unix(String),
}

/// A `server` line of a `ring` section: a syslog collector the ring is forwarded to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingServer {
    pub name: String,
    /// The line the `server` line was read on.
    pub line: usize,
    pub addr: RingServerAddr,
    /// `ssl`: the connection is TLS.
    pub ssl: bool,
    /// `verify required`: the server's certificate is verified against `ca_file`; `verify none`:
    /// no verification. A line that names neither takes the global `ssl-server-verify`
    /// (`required` unless the global section says `none`), resolved once the whole file is read.
    pub verify_required: bool,
    /// The line named `verify` itself (otherwise `verify_required` is the global default).
    pub verify_explicit: bool,
    /// `ca-file <path>`: the PEM bundle the certificate is verified against.
    pub ca_file: Option<String>,
    /// `log-proto octet-count`: each event is sent as `<len> <event>` (RFC 6587) instead of
    /// being terminated by a line feed.
    pub octet_count: bool,
    /// `sni <expr>`: the name to send in the TLS handshake (`str(<name>)` is the static form).
    pub sni: Option<String>,
    /// `ssl-min-ver <v>`: the lowest TLS version the handshake may use.
    pub ssl_min_ver: Option<TlsVersion>,
    /// `ssl-max-ver <v>`: the highest TLS version the handshake may use.
    pub ssl_max_ver: Option<TlsVersion>,
}

/// A `ring` section: an in-memory buffer of log events, readable with `show events` and
/// forwarded to its `server` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingSection {
    pub name: String,
    pub description: Option<String>,
    pub format: RingFormat,
    /// `maxlen`: an event, header included, is cut to this length. `None`: not cut.
    pub maxlen: Option<usize>,
    /// `size`: the storage in bytes (`BUFSIZE`, 16384, by default).
    pub size: usize,
    /// `backing-file <path>`: the fixed-size file the ring's storage is backed by.
    pub backing_file: Option<String>,
    pub timeout_connect: Duration,
    pub timeout_server: Duration,
    pub servers: Vec<RingServer>,
}

/// A `bind` line of a `log-forward` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogForwardBind {
    /// A TCP listener, plain or `ssl crt ...`.
    Tcp(BindConfig),
    /// A UNIX stream listener, with its `mode` and ownership.
    Unix { path: String, mode: Option<u32>, uid: Option<u32>, gid: Option<u32> },
}

/// A `log-forward` section: it receives syslog messages and sends each to its `log` targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogForwardSection {
    pub name: String,
    pub binds: Vec<LogForwardBind>,
    /// `dgram-bind`: UDP listeners.
    pub dgram_binds: Vec<SocketAddr>,
    pub logs: Vec<LogConfig>,
    /// `maxconn`: concurrent stream connections (10 by default).
    pub maxconn: u32,
    /// `timeout client`.
    pub timeout_client: Option<Duration>,
    /// `log global`: the `global` section's `log` lines are targets too.
    pub log_global: bool,
    /// `option assume-rfc6587-ntf`: a stream is always newline-framed.
    pub assume_ntf: bool,
    /// `option dont-parse-log`: messages are relayed without being parsed.
    pub dont_parse: bool,
    /// `backlog <n>`: the listen backlog of the stream listeners (`listener_backlog`).
    pub backlog: Option<u32>,
    /// `option host`.
    pub host: LogForwardHost,
}

/// `option host` of a `log-forward` section: what the forwarded message's hostname field
/// becomes (`PR_O3_LOGF_HOST_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogForwardHost {
    Replace,
    /// The default.
    Fill,
    Keep,
    Append,
}
