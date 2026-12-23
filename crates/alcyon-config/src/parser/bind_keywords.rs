// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `bind` keywords `HAProxy` knows and Alcyon does not implement, and what Alcyon does
//! with each (T110).
//!
//! `parse_bind` in `proxy.rs` handles the keywords that reach Alcyon's data path (`ssl`,
//! `crt`, `alpn`, `proto`, `accept-proxy`, `accept-proxy-v2`, and since T207 `backlog`,
//! `v6only`, `v4v6`, `tcp-ut`, `cc`, `thread all`, and since T209 `mss`), plus since T281
//! `defer-accept`, `tfo`, `transparent` and `interface` (their socket options are applied
//! in `alcyon-rt`'s `Listener::bind_tuned`). Everything else lands here and is
//! **refused**: a keyword the parser accepts and the data path drops is worse than one
//! it never heard of (AGENTS.md section 5). `bind :443 ssl crt c.pem verify required
//! ca-file ca.pem` would otherwise load and accept any client, and `tfo` would leave the
//! operator believing Fast Open was on.
//!
//! A keyword that is not in the list is unknown, as `HAProxy` reports it. `args` is the
//! number of arguments the keyword takes.
//!
//! The list is what `haproxy -dKall` prints for `bind <addr>` in 3.5-dev8, plus the QUIC
//! keywords.

use super::{ConfigError, Token};

/// `word` says something of the TLS of a connection (0-RTT aside), and nothing without `ssl`.
pub(crate) fn is_tls_keyword(word: &str) -> bool {
    let tls = BIND_KEYWORD_NAMES.iter().position(|k| *k == "ssl").unwrap_or_default();
    word != "allow-0rtt" && BIND_KEYWORD_NAMES[tls..].iter().any(|k| *k == word && !k.starts_with("quic"))
}

pub(crate) struct BindKeyword {
    pub name: &'static str,
    pub args: usize,
}

macro_rules! refuse {
    ($name:expr, $args:expr) => {
        BindKeyword { name: $name, args: $args }
    };
}

/// Every keyword name `HAProxy` 3.5-dev11 accepts after `bind <address>` (what `haproxy
/// -dKall` lists for `bind` in this build), in three groups: the base keywords, the ones
/// following `ssl` (including `ssl` itself), and the two QUIC-only ones. This is the
/// single table for the "is this a known `bind` keyword" question; `stats socket` reads
/// its keywords with the `bind` table (`cli_parse_global`, `src/cli.c`) and uses it to
/// tell a keyword Alcyon does not implement from a misspelling (which is unknown).
pub(crate) const BIND_KEYWORD_NAMES: &[&str] = &[
    // The base `bind <address>` keywords.
    "accept-netscaler-cip",
    "accept-proxy",
    "backlog",
    "cc",
    "defer-accept",
    "expose-fd",
    "gid",
    "group",
    "guid-prefix",
    "http-hardening",
    "id",
    "idle-ping",
    "interface",
    "label",
    "level",
    "maxconn",
    "mode",
    "mss",
    "name",
    "namespace",
    "nbconn",
    "nice",
    "process",
    "proto",
    "severity-output",
    "shards",
    "tcp-md5sig",
    "tcp-ss",
    "tcp-ut",
    "tfo",
    "thread",
    "transparent",
    "uid",
    "user",
    "v4v6",
    "v6only",
    // The `ssl` group: `ssl` itself and the keywords that follow it.
    "ssl",
    "allow-0rtt",
    "alpn",
    "ca-file",
    "ca-ignore-err",
    "ca-sign-file",
    "ca-sign-pass",
    "ca-verify-file",
    "ciphers",
    "ciphersuites",
    "client-sigalgs",
    "crl-file",
    "crt",
    "crt-ignore-err",
    "crt-list",
    "curves",
    "default-crt",
    "ecdhe",
    "force-sslv3",
    "force-tlsv10",
    "force-tlsv11",
    "force-tlsv12",
    "force-tlsv13",
    "generate-certificates",
    "ktls",
    "no-alpn",
    "no-ca-names",
    "no-sslv3",
    "no-strict-sni",
    "no-tls-tickets",
    "no-tlsv10",
    "no-tlsv11",
    "no-tlsv12",
    "no-tlsv13",
    "npn",
    "prefer-client-ciphers",
    "sigalgs",
    "ssl-max-ver",
    "ssl-min-ver",
    "strict-sni",
    "tls-tickets",
    "verify",
    // QUIC build only.
    "quic-cc-algo",
    "quic-socket",
];

/// `word` is a keyword name `HAProxy` knows after `bind <address>`. Config-load only.
pub(crate) fn is_bind_keyword(word: &str) -> bool {
    BIND_KEYWORD_NAMES.contains(&word)
}

pub(crate) const UNIMPLEMENTED_BIND_KEYWORDS: &[BindKeyword] = &[
    refuse!("expose-fd", 1),
    refuse!("idle-ping", 1),
    refuse!("label", 1),
    refuse!("level", 1),
    refuse!("namespace", 1),
    refuse!("nbconn", 1),
    refuse!("process", 1),
    refuse!("severity-output", 1),
    refuse!("shards", 1),
    refuse!("allow-0rtt", 0),
    refuse!("ca-sign-file", 1),
    refuse!("ca-sign-pass", 1),
    refuse!("client-sigalgs", 1),
    refuse!("crt-list", 1),
    refuse!("curves", 1),
    refuse!("ecdhe", 1),
    refuse!("generate-certificates", 0),
    refuse!("ktls", 1),
    // `no-strict-sni` is accepted (it clears the flag); the last of `strict-sni` /
    // `no-strict-sni` on the line wins.
    // `default-crt` is accepted; the last `strict-sni`/`no-strict-sni` pair wins.
    refuse!("npn", 1),
    refuse!("sigalgs", 1),
    // `strict-sni` and `tls-ticket-keys` are accepted.
    refuse!("quic-cc-algo", 1),
    refuse!("quic-socket", 1),
];

/// Handles `tokens[i]`, a bind keyword Alcyon does not implement, on the `bind` line of
/// `section` (`listen` or `frontend`). Always an error: see the module comment.
pub(crate) fn unimplemented_bind_keyword(
    tokens: &[Token],
    i: usize,
    section: &str,
) -> ConfigError {
    let tok = &tokens[i];
    let prefix = format!("'bind {}' in section '{section}'", tokens[1].text);
    let Some(k) = UNIMPLEMENTED_BIND_KEYWORDS.iter().find(|k| k.name == tok.text) else {
        return ConfigError::new(tok.line, tok.col, format!("{prefix}: unknown keyword '{}'.", tok.text));
    };
    if i + k.args >= tokens.len() {
        return ConfigError::new(tok.line, tok.col, format!("{prefix} : '{}' expects an argument.", k.name));
    }
    // `shards` is refused with a message that says so explicitly: the three forms
    // (`<n>`, `by-thread`, `by-group`) are all refused at load, never served without it.
    if k.name == "shards" {
        return ConfigError::new(
            tok.line,
            tok.col,
            format!("{prefix} : 'shards' is not supported: shards are not implemented."),
        );
    }
    ConfigError::new(
        tok.line,
        tok.col,
        format!(
            "{prefix} : '{}' is not supported: Alcyon does not implement it, and would serve the bind without it.",
            k.name
        ),
    )
}
