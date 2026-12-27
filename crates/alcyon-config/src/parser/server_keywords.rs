// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `server` / `default-server` keywords `HAProxy` knows and Alcyon does not implement,
//! and what Alcyon does with each.
//!
//! The keyword loops in `server.rs` implement what reaches Alcyon's data path. Everything
//! else lands here, and there are only two outcomes:
//!
//! * **refused**, when running without the keyword changes security, encryption,
//!   certificate checking, routing, health, or what is sent to the server. A server line
//!   with `ssl verify required ca-file ...` used to load and connect in plaintext;
//! * **ignored with a warning**, when the keyword only tunes something.
//!
//! A keyword missing from this table and from the loops is unknown, as `HAProxy` reports
//! it. `args` is the number of arguments the keyword takes (`skip` in `HAProxy`'s
//! `srv_kws`), so that an ignored keyword's argument is never read as the next keyword.
//!
//! The list is `srv_kws` in `src/server.c`, `src/check.c`, `src/cfgparse-ssl.c`,
//! `src/cfgparse-tcp.c` and `src/tcpcheck.c` of `HAProxy` 3.5-dev8.

use std::time::Duration;

use super::{parse_timer, ConfigError, Token, TIMER_LIMIT};

/// What Alcyon does with a keyword it does not implement.
#[derive(Clone, Copy)]
pub(crate) enum Unimplemented {
    /// Refused: the reason running without it would be wrong.
    Refuse(&'static str),
    /// Accepted, with a warning: what it would have tuned.
    Ignore(&'static str),
}
use Unimplemented::{Ignore, Refuse};

/// How an ignored keyword's argument is checked before it is skipped.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arg {
    None,
    /// Any word.
    Word,
    /// A delay, which `HAProxy` parses and refuses when malformed (`slowstart backup`).
    Delay,
}

pub(crate) struct ServerKeyword {
    pub name: &'static str,
    pub arg: Arg,
    /// `HAProxy` accepts it on a `default-server` line. When it does not, the keyword
    /// draws an alert and is skipped, and the configuration is still valid.
    pub default_ok: bool,
    pub outcome: Unimplemented,
}

macro_rules! kw {
    ($name:expr, $arg:expr, $outcome:expr $(,)?) => {
        ServerKeyword { name: $name, arg: $arg, default_ok: true, outcome: $outcome }
    };
}

macro_rules! not_for_default {
    ($name:expr, $arg:expr, $outcome:expr $(,)?) => {
        ServerKeyword { name: $name, arg: $arg, default_ok: false, outcome: $outcome }
    };
}

/// The TLS keywords with no rustls equivalent (`server.rs` implements the others, T113).
const TLS: Unimplemented = Refuse(
    "Alcyon's TLS engine (rustls) has no equivalent; the connection would be made with other settings than asked",
);
const CHECK: Unimplemented = Refuse(
    "Alcyon does not implement it; the health check would silently test something else",
);
const ROUTE: Unimplemented = Refuse("Alcyon does not implement it; requests would be routed differently");

/// Keywords `HAProxy` registers that the loops in `server.rs` do not handle.
pub(crate) const UNIMPLEMENTED_SERVER_KEYWORDS: &[ServerKeyword] = &[
    // src/server.c
    not_for_default!("guid", Arg::Word, Ignore("a global identifier for the CLI and stats")),
    not_for_default!("id", Arg::Word, Ignore("handled with the other server keywords in parse_server")),
    kw!("idle-ping", Arg::Delay, Ignore("idle connection pings")),
    kw!("max-reuse", Arg::Word, Ignore("handled with the other server keywords in parse_server (h2 only, T540)")),
    kw!("namespace", Arg::Word, ROUTE),
    // `HAProxy` takes it anywhere and reads it in a `peers` section only.
    kw!("shard", Arg::Word, Refuse("it only has an effect in a `peers` section; remove it")),
    // `slowstart` is implemented in `server.rs` (C0247).
    // `source` is implemented in `server.rs` (T281); `usesrc` and `interface` stay refused here.
    kw!("strict-maxconn", Arg::None, Ignore("whether idle connections count against maxconn")),
    kw!("usesrc", Arg::None, ROUTE),
    // `interface` is `SO_BINDTODEVICE`; it needs privileges and Alcyon has no equivalent.
    kw!("interface", Arg::Word, Refuse("Alcyon does not implement SO_BINDTODEVICE; connections would be made on the wrong interface")),
    // src/check.c
    // Refused, not ignored, until checks can reuse pooled connections (case C0254).
    kw!("check-pool-conn-name", Arg::Word, Refuse("health checks reusing idle pooled connections are not implemented yet")),
    kw!("check-reuse-pool", Arg::None, Ignore("health checks reusing idle connections")),
    // `check-send-proxy` / `no-check-send-proxy` are read in `server.rs` (T305).
    // `fastinter` and `downinter` are read in `server.rs` (T207) and paced in `check.rs`.
    // `socks4` and `check-via-socks4` are read in `server.rs` (T281) and driven in
    // `socks4.rs`, `engine.rs` and `check.rs`.
    // src/cfgparse-ssl.c: the rest is implemented in `server.rs` (`parse_server_ssl_keyword`).
    kw!("allow-0rtt", Arg::None, TLS),
    kw!("ciphers", Arg::Word, TLS),
    kw!("ciphersuites", Arg::Word, TLS),
    kw!("client-sigalgs", Arg::Word, TLS),
    kw!("ktls", Arg::Word, TLS),
    kw!("no-renegotiate", Arg::None, TLS),
    kw!("no-tls-tickets", Arg::None, TLS),
    kw!("npn", Arg::Word, TLS),
    kw!("renegotiate", Arg::None, TLS),
    kw!("sigalgs", Arg::Word, TLS),
    kw!("tls-tickets", Arg::None, TLS),
    // src/tcpcheck.c
    kw!("healthcheck", Arg::Word, CHECK),
];

fn find(word: &str) -> Option<&'static ServerKeyword> {
    UNIMPLEMENTED_SERVER_KEYWORDS.iter().find(|k| k.name == word)
}

/// `'<server>' : ` (`server b/s1`, `server-template b/s`) or, on a `default-server` line, nothing, as `HAProxy` prefixes it.
pub(crate) fn server_prefix(server: Option<&str>) -> String {
    server.map_or_else(String::new, |s| format!("'{s}' : "))
}

/// `log-proto <legacy|octet-count>` (`srv_parse_log_proto`): whether it is `octet-count`.
pub(crate) fn parse_log_proto(tokens: &[Token], i: usize, server: Option<&str>) -> Result<bool, ConfigError> {
    let who = server_prefix(server);
    let (kw, arg) = (&tokens[i], tokens.get(i + 1).map_or("", |t| t.text.as_str()));
    match arg {
        "legacy" => Ok(false),
        "octet-count" => Ok(true),
        _ => Err(ConfigError::new(kw.line, kw.col, format!("{who}'log-proto' expects one of 'legacy' or 'octet-count' but got '{arg}'."))),
    }
}

/// `log-bufsize <size>` (`srv_parse_log_bufsize`): `atoi` of the size, which must be positive.
/// Whether a buffer can be that small is seen when a log server gets one.
pub(crate) fn parse_log_bufsize(tokens: &[Token], i: usize, server: Option<&str>) -> Result<u32, ConfigError> {
    let who = server_prefix(server);
    let kw = &tokens[i];
    let Some(arg) = tokens.get(i + 1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, format!("{who}'log-bufsize' expects an integer argument.")));
    };
    u32::try_from(atol(&arg.text))
        .ok()
        .filter(|&n| n > 0 && i32::try_from(n).is_ok())
        .ok_or_else(|| ConfigError::new(kw.line, kw.col, format!("{who}log-bufsize has to be > 0..")))
}

/// The argument of `tokens[i]`, or `HAProxy`'s error for a missing one.
pub(crate) fn server_kw_arg<'t>(
    tokens: &'t [Token],
    i: usize,
    server: Option<&str>,
    expects: &str,
) -> Result<&'t Token, ConfigError> {
    let kw = &tokens[i];
    tokens.get(i + 1).filter(|t| !t.text.is_empty()).ok_or_else(|| {
        ConfigError::new(kw.line, kw.col, format!("{}'{}' {expects}", server_prefix(server), kw.text))
    })
}

/// Handles `tokens[i]`, a keyword the loops in `server.rs` do not implement, on the line
/// of `server` (`None` for `default-server`). Returns the index of its last argument.
pub(crate) fn unimplemented_server_keyword(tokens: &[Token], i: usize, server: Option<&str>) -> Result<usize, ConfigError> {
    let tok = &tokens[i];
    let prefix = server_prefix(server);
    let Some(k) = find(&tok.text) else {
        let hint = if server.is_none() { " Hint: no address was expected for this server." } else { "" };
        return Err(ConfigError::new(tok.line, tok.col, format!("{prefix}unknown keyword '{}'.{hint}", tok.text)));
    };
    let last = match k.arg {
        Arg::None => i,
        Arg::Word => server_kw_arg(tokens, i, server, "expects an argument.").map(|_| i + 1)?,
        Arg::Delay => {
            let arg = server_kw_arg(tokens, i, server, "expects a delay as argument..")?;
            parse_server_delay(arg, k.name, server)?;
            i + 1
        }
    };
    if server.is_none() && !k.default_ok {
        super::warn::push_alert(tok.line, crate::ast::global::WarnStyle::At, &format!("'{}' option is not accepted in default-server sections", k.name));
        return Ok(last);
    }
    match k.outcome {
        Refuse(why) => Err(ConfigError::new(tok.line, tok.col, format!("{prefix}'{}' is not supported: {why}.", k.name))),
        Ignore(what) => {
            crate::stderr_line!("[alcyon] warning: {prefix}'{}' is not implemented and is ignored ({what}).", k.name);
            Ok(last)
        }
    }
}

/// A server keyword's delay, refused over 2^31-1 ms with `HAProxy`'s text for it
/// (`srv_parse_*`, src/server.c, src/check.c; measured on 3.5-dev8).
pub(crate) fn parse_server_delay(arg: &Token, kw: &str, server: Option<&str>) -> Result<Duration, ConfigError> {
    let prefix = server_prefix(server);
    if let Some(c) = arg.text.chars().next().filter(|c| !c.is_ascii_digit()) {
        // `HAProxy` names `agent-inter` for all four.
        let named = if kw == "inter" { "agent-inter" } else { kw };
        let name = server.map_or("(null)", |s| s.rsplit('/').next().unwrap_or(s));
        if matches!(kw, "inter" | "agent-inter" | "fastinter" | "downinter") {
            return Err(ConfigError::new(arg.line, arg.col, format!("{prefix}unexpected character '{c}' in 'agent-inter' argument of server {name}..")));
        }
    }
    parse_timer(arg, kw, |a| {
        if kw == "tcp-ut" {
            return format!("{prefix}timer overflow in argument '{a}' to 'tcp-ut' {TIMER_LIMIT}.");
        }
        let what = if kw == "slowstart" { "overflow" } else { "timer overflow" };
        let name = server.map_or("(null)", |s| s.rsplit('/').next().unwrap_or(s));
        format!("{prefix}{what} in argument <{a}> to <{kw}> of server {name}, maximum value is 2147483647 ms (~24.8 days)..")
    })
}

/// `slowstart <time>` (`srv_parse_slowstart`, src/server.c): a time in ms as
/// `parse_time_err(.., TIME_UNIT_MS)` reads it (`us` rounded up), stored in
/// seconds rounded up (`(ms + 999) / 1000`); over 2147483647 ms an overflow, a
/// non-numeric word an "unexpected character". `server` is `None` on a
/// `default-server` line, whose name HAProxy words `(null)`.
pub(crate) fn parse_slowstart(arg: &Token, server: Option<&str>) -> Result<u32, ConfigError> {
    let prefix = server_prefix(server);
    let name = server.map_or("(null)", |s| s.rsplit('/').next().unwrap_or(s));
    let text = &arg.text;
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let bad_char = |c: char| {
        ConfigError::new(
            arg.line,
            arg.col,
            format!("{prefix}unexpected character '{c}' in 'slowstart' argument of server {name}.."),
        )
    };
    if digits == 0 {
        return Err(bad_char(text.chars().next().unwrap_or('\0')));
    }
    let value: u128 = text[..digits].parse().unwrap_or(u128::MAX);
    let (mul, div): (u128, u128) = match &text[digits..] {
        s if s.is_empty() || s.starts_with("ms") => (1, 1),
        s if s.starts_with("us") => (1, 1000),
        s if s.starts_with('s') => (1000, 1),
        s if s.starts_with('m') => (60_000, 1),
        s if s.starts_with('h') => (3_600_000, 1),
        s if s.starts_with('d') => (86_400_000, 1),
        s => return Err(bad_char(s.chars().next().unwrap_or('\0'))),
    };
    let ms = value.saturating_mul(mul).saturating_add(div - 1) / div;
    if ms >= 0x8000_0000 {
        return Err(ConfigError::new(
            arg.line,
            arg.col,
            format!("{prefix}overflow in argument <{text}> to <slowstart> of server {name}, maximum value is 2147483647 ms (~24.8 days).."),
        ));
    }
    Ok(u32::try_from((ms + 999) / 1000).unwrap_or(u32::MAX))
}

/// C's `atol`: leading blanks, a sign, then the digits there are; anything else is 0.
#[must_use]
pub fn atol(s: &str) -> i64 {
    let t = s.trim_start();
    let (neg, rest) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).fold(0i64, |n, d| n.saturating_mul(10).saturating_add(i64::from(d - b'0')));
    if neg { -digits } else { digits }
}
