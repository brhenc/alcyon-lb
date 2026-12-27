// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// HAProxy 1.0 configuration parser, ported to Rust.
// Derived from HAProxy 1.0.2 (haproxy.c) by Willy Tarreau <willy@meta-x.org>.

//! `HAProxy` 1.0 configuration parser for Alcyon.
//!
//! Provides a typed abstract syntax tree (AST), lexical analyzer, and configuration
//! parser matching the syntax and semantics of `HAProxy` 1.0.2.

#![forbid(unsafe_code)]

pub mod ast;
pub mod cond;
pub mod curve;
pub mod tls_lists;
pub mod default_path;
pub mod env;
pub mod error;
pub mod lexer;
pub mod local_peer;
pub mod preproc;
pub mod parser;
pub mod server_state_file;
pub mod startup_logs;
pub mod threads;

use std::fs;
use std::path::Path;

/// Writes one diagnostic line to stderr and never panics.
///
/// `eprintln!` panics when stderr is a full non-blocking pipe (`log stderr` makes fd 2
/// `O_NONBLOCK`, and a reloaded process inherits it); `HAProxy` ignores such write errors
/// on its alerts and warnings. The message is dropped. `alcyon-rt` has its own
/// `stderr_line!` that also counts the drop in `DroppedLogs`.
pub fn eprint_line(args: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    let mut text = args.to_string();
    text.push('\n'); // exactly one, as eprintln! does
    // Keep the line in the startup log (for `show startup-logs`), independent of whether it
    // reaches stderr; the buffer is frozen once the process has started (see `startup_logs`).
    startup_logs::push(text.as_bytes());
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// `eprintln!` that drops the message instead of panicking; see [`eprint_line`].
#[macro_export]
macro_rules! stderr_line {
    ($($arg:tt)*) => { $crate::eprint_line(format_args!($($arg)*)) };
}

pub use ast::{
    Peer, PeerTemplate, PeersSection,
    AclCondition, AclOrigin, AclRule, AclTerm, BackendSection, BalanceAlgorithm, Config, CookieConfig, DefaultsSection,
    Located, PersistRule,
    ErrorPageSource, Forwarded, ForwardedValue, FrontendSection, GlobalSection, GlobalSetVar, SeverityOutput, StatsAddr, StatsSocket,
    HashFunction, HashMethod, HashPreserveAffinity, HashType, UriHash,
    HeaderExp, HeadersBinOp, HttpAfterResAction, HttpAfterResRule, HttpReqAction, HttpReqRule, HttpResAction, HttpRestrictReqHdrNames, RedirectCookie, RedirectKind, RedirectRule, redirects_at, DirectiveMessage,
    CookieCapture, HeaderCapture, RE_CONN_FAILED, RE_DISCONNECTED, RE_EARLY_ERROR, RE_JUNK_RESPONSE, RE_STATUSES, RE_STATUS_MASK, RE_TIMEOUT, LOG_OPT_ASAP, LOG_STEP_ACCEPT, LOG_STEP_REQUEST, LOG_STEP_CONNECT, LOG_STEP_RESPONSE, LOG_STEP_CLOSE, LOG_STEP_ALL, H1_ADJ_CLIENT, H1_ADJ_SERVER, H1_DROP_REQ_TRAILERS, H1_DROP_RES_TRAILERS, LOG_OPT_DONTLOG_NORMAL, LOG_OPT_SEPARATE_ERRORS, HttpResRule, HttpReuse, ListenSection, LogConfig, LogFormatSpec, LogFacility, LogLevel, LogSample, LogTarget, LogForwardBind, LogForwardHost, LogForwardSection, Mode, RingFormat, RingSection, RingServer, RingServerAddr, RetriesValue, BwlimValue,
    InitState, ObserveMode, OnErrorMode, QuicTransportMode, SampleRef, SectionKind, Server, ServerSsl, SslVerify, BindClientAuth, BindVerify, X509ErrMask, x509_v_err_code, X509_V_ERR_MAX, StatsConfig, StatusCodeSet, TlsCryptoProvider, TlsRange, TlsVersion, H2LogErrors,
    SrvKey, StickRule, StickRuleType, StickTableConfigAst, SslExtraFiles, BwlimDirection, BwlimFilter, TcpReqConnAction, TcpReqConnRule,
    TcpReqContentAction, TcpReqContentRule, TcpResAction, TcpResContentRule, TcpReqSessionAction, TcpReqSessionRule,
    TcpCheckAction, TcpCheckExpectPattern, ResolvedTcpExpectPattern, ResolvedTcpStep,
    TimeoutConfig, UseBackendRule, UseServerRule, Userlist, UserlistUser,
    SpoeAgent, SpoeEvent, SpoeFilter, SpoeGroup, SpoeMessage, SpoeMessageArg,
};
pub use error::ConfigError;
pub use default_path::{DefaultPath, DefaultPathMode, PathCtx, reset_path_ctx, resolve_path, set_path_ctx, take_named_files};
pub use parser::parse_str;
pub use parser::checks::resolve_check_for_server;
pub use parser::server::{parse_dynamic_server, DefaultServers, DYNAMIC_SERVER_HELP_KEYWORDS};
pub use parser::{backend_from_defaults, invalid_name_char, validate_guid_fmt};
pub use parser::server_keywords::atol;
pub use parser::set_resolve_dontfail;
pub use parser::set_master_process;
pub use parser::resolvers::{parse_resolv_conf, RESOLV_CONF};
pub use parser::parse_str as parse_config;


/// Parses an `HAProxy` 1.0 configuration file from disk.
///
/// # Errors
///
/// Returns a `ConfigError` if the file cannot be read or if parsing fails.
pub fn parse_file(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    let path_ref = path.as_ref();
    let content = fs::read_to_string(path_ref).map_err(|e| {
        ConfigError::new(
            1,
            1,
            format!(
                "Error reading configuration file '{}': {e}",
                path_ref.display()
            ),
        )
    })?;
    env::set_file(&path_ref.to_string_lossy());
    parse_str(&content)
}
