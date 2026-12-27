// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/fd.c, src/ev_epoll.c, src/listener.c and src/haproxy.c
// (run_poll_loop). Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.
// See LICENSE in the repository root.

//! The runtime: one thread per core, each with its own poller, listener and scheduler.
//!
//! Connections are assigned to a thread at accept and never move, so everything
//! reachable from a connection is touched by exactly one thread and the data path needs
//! no locks. See `design/002-threading-and-affinity.md`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

/// What `alcyon -v` and `show info` call this build, from git at build time (`build.rs`).
pub mod version {
    /// The package version and `git describe` of the last `alcyon-*` tag: `0.1.0-rc1`,
    /// `0.1.0-rc1-3-gabcdef12`; the package version alone without git.
    pub const VERSION: &str = env!("ALCYON_VERSION");
    /// The short commit; empty without git.
    pub const COMMIT: &str = env!("ALCYON_COMMIT");
    /// The commit's date, `2026/10/18`; empty without git.
    pub const DATE: &str = env!("ALCYON_DATE");
    /// The `HAProxy` branch Alcyon follows (`PRODUCT_BRANCH` in HAProxy's version.h). A
    /// configuration reads it as `HAPROXY_BRANCH` to tell which `HAProxy` syntax it can use, so
    /// it names the `HAProxy` branch whose configuration language Alcyon implements, not Alcyon's own.
    pub const HAPROXY_BRANCH: &str = "3.5";
}

pub mod applet;
pub mod http_hardening;
pub mod cli_unknown;
pub mod buf;
pub mod bwlim;
pub mod buf_wait;
pub mod prealloc;
pub mod agent_check;
pub mod check;
pub mod cli_listener;
pub mod crash;
pub mod check_reply;
pub use alcyon_config::cond;
pub mod cookie;
pub mod cpu;
pub mod cpu_topo;
pub mod crypto_provider;
pub mod globalconn;
pub mod privileged_ports;
pub mod ratelimit;
pub mod dgram;
pub mod engine;
pub mod errors;
pub mod fdtab;
pub(crate) mod hdrs_bin;
pub mod lb;
mod abstract_unix;
pub mod mailbox;
mod waker;
pub mod listener;
pub use alcyon_sample::localtime;
pub mod logfmt;
pub mod loghdr;
pub mod logfwd;
pub mod ring;
pub mod syslog;
pub mod own_conns;
pub mod peers;
pub mod poller;
pub mod proxy;
pub mod proxy_state;
pub mod srvlog;
pub mod track;
pub mod tune;
pub mod server_state;
pub mod txn;
pub mod probe;
pub mod spoe;
pub mod txnlog;
pub mod stream;
pub mod websocket;
pub mod quic_listener;
pub mod quic_steer;
pub mod h2_bridge;
pub mod h3_relay;
pub mod raw;
pub mod rule_exprs;
pub mod rule_compiled;
pub mod reuse;
pub mod resolvers;
mod seq_addr;
mod sock;
pub mod srv_rt;
pub mod srv_set;
pub mod socks4;
pub mod table;
pub mod srv_h2;
pub mod srv_tls;
pub mod stats;
pub mod stats_file;
pub mod promex;
mod promex_tables;
pub mod statcnt;
pub mod xprt;
pub mod stats_html;
pub mod stats_post;
pub mod stats_stream;
pub mod stats_typed;
pub mod systemd;
pub mod lifecycle;
pub mod pool_gc;
pub use pool_gc::pool_gc;
pub mod handover;
pub mod watchdog;

pub use quic_listener::QuicListener;

pub use applet::{AppletArena, AppletContext, CliApplet};
pub use buf::Buf;
pub use check::{CheckEvent, CheckStep, ServerCheckConfig, ServerCheckState, ServerStatus};
pub use engine::{validate_tls, Engine, NoCertificate, Proxy, ProxyStats, SessionArena, SessionEntry};
pub use fdtab::{FdState, FdTab, Interest};
pub use alcyon_proto::{
    build_synthetic_response, default_body_for_status, format_log_format_string,
    inject_http_header, inject_http_header_with_len, remove_http_header,
    remove_http_header_with_len, status_reason_phrase,
};
pub use listener::Listener;
pub use logfmt::{format_string, LogData, LogFormat, CLF_HTTP_LOG_FORMAT, CLF_TCP_LOG_FORMAT, DEFAULT_HTTPS_LOG_FORMAT, DEFAULT_HTTP_LOG_FORMAT, DEFAULT_TCP_LOG_FORMAT};
pub use syslog::{format_rfc3164, priority, SyslogTarget};
pub use poller::{Event, Poller};
pub use proxy::{find_eoh, Ending, TcpSession, Timeouts, Want, Which};
pub use raw::Io;
pub use rule_exprs::validate_rule_exprs;
pub use rule_exprs::cond_warnings;
pub use xprt::{accept_tls, connect_tls, ClientXprt, ServerXprt, TlsConn};
pub use stats::{
    format_show_info, format_show_stat, format_show_stat_as, format_show_stat_filtered, stats_csv_header, StatRow,
    STAT_FIELDS, STAT_FIELD_COUNT,
};
pub use stats_html::{parse_admin_action, render_stats_html, render_stats_html_for, render_stats_json, AdminAction};

/// The ports the tests share: a unit test's engine binds none that another test holds (T766).
#[cfg(test)]
#[path = "../tests/common/ports.rs"]
mod test_ports;
