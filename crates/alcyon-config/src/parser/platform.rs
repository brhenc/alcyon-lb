// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Keywords this system has nothing behind: refused at load, never parsed and dropped.

use crate::parser::Token;
use crate::ConfigError;

/// Neither has `TCP_CONGESTION` nor an accept filter.
const OPENBSD_OR_MACOS: bool = cfg!(any(target_os = "openbsd", target_os = "macos"));

/// A `bind` keyword. An IPv6 socket of OpenBSD never takes IPv4 connections (`v4v6`); macOS
/// binds to no foreign address (`transparent`).
pub(crate) fn bind_keyword(tok: &Token) -> Result<(), ConfigError> {
    refuse(tok, linux_only_bind(&tok.text) || (OPENBSD_OR_MACOS && matches!(tok.text.as_str(), "tfo" | "defer-accept" | "cc"))
        || (cfg!(target_os = "openbsd") && tok.text == "v4v6")
        || (cfg!(target_os = "macos") && tok.text == "transparent"))
}

/// A `server` or `default-server` keyword.
pub(crate) fn server_keyword(tok: &Token) -> Result<(), ConfigError> {
    refuse(tok, linux_only_server(&tok.text) || (OPENBSD_OR_MACOS && tok.text == "cc"))
}

/// A `global` keyword.
pub(crate) fn global_keyword(tok: &Token) -> Result<(), ConfigError> {
    refuse(tok, !cfg!(target_os = "linux") && tok.text.starts_with("tune.notsent-lowat."))
}

/// `clitcpka-*` / `srvtcpka-*` counts and times: OpenBSD has them for the whole system only.
pub(crate) fn keepalive_keyword(tok: &Token) -> Result<(), ConfigError> {
    refuse(tok, cfg!(target_os = "openbsd"))
}

/// An abstract socket name (`abns@`, `abnsz@`), written as `tok`.
pub(crate) fn abstract_name(tok: &Token) -> Result<(), ConfigError> {
    refuse(tok, !cfg!(target_os = "linux"))
}

/// `set-fc-mark`, `set-bc-mark` and `set-mark`: macOS has no mark to give a socket. The words are
/// `HAProxy`'s.
#[cfg(target_os = "macos")]
pub(crate) fn mark_action(tok: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(tok.line, tok.col, "not supported on this platform (SO_MARK|SO_USER_COOKIE|SO_RTABLE undefined)"))
}

#[cfg(not(target_os = "macos"))]
#[expect(clippy::unnecessary_wraps, reason = "refuses the action where there is no mark")]
pub(crate) fn mark_action(_: &Token) -> Result<(), ConfigError> {
    Ok(())
}

fn linux_only_bind(word: &str) -> bool {
    !cfg!(target_os = "linux") && matches!(word, "tcp-ut" | "tcp-md5sig" | "tcp-ss" | "interface")
}

fn linux_only_server(word: &str) -> bool {
    !cfg!(target_os = "linux") && matches!(word, "tcp-ut" | "tcp-md5sig" | "tfo")
}

fn refuse(tok: &Token, refused: bool) -> Result<(), ConfigError> {
    if refused {
        return Err(ConfigError::new(tok.line, tok.col, format!("'{}' is not supported on this system.", tok.text)));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn a_refused_word_is_named() {
    let tok = Token { text: "tcp-ut".to_string(), line: 3, col: 7 };
    assert!(refuse(&tok, false).is_ok());
    let e = refuse(&tok, true).expect_err("refused").to_string();
    assert!(e.contains("'tcp-ut' is not supported on this system."), "{e}");
}
