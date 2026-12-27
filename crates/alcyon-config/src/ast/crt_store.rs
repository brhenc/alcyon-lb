// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! `crt-store` sections (`cfg_parse_crtstore` and `crtstore_parse_load`, `src/ssl_ckch.c`).
//!
//! A named place to load certificates and their keys (from separate files if wanted) once,
//! under a name, and to use them from `bind ... ssl crt @<store>/<name>`. `crt-base` and
//! `key-base` set the directory the relative paths are joined against. A `load crt` line adds
//! one entry: the certificate file, an optional separate key file, and an optional alias.

/// One `load crt` line of a `crt-store` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrtStoreEntry {
    /// The certificate file, as written (relative paths are joined with `crt-base` at load
    /// time).
    pub crt: String,
    /// The key file, as written, when it is not the certificate's own key: joined with
    /// `key-base` at load time.
    pub key: Option<String>,
    /// The alias, when given; the store entry is then referenced as `@<store>/<alias>`.
    pub alias: Option<String>,
    /// `jwt on`: `jwt_decrypt_cert` may use the certificate's private key.
    pub jwt: bool,
    /// The line the `load` line is on.
    pub line: usize,
    /// The directory relative paths start from, when `default-path` moves it.
    pub dir: Option<String>,
    /// The store key this entry is registered under (`final_name` in `HAProxy`): the
    /// reference a `bind ... crt` uses. Computed at parse time, used to reject duplicate
    /// keys and to look the entry up at bind load.
    pub store_key: String,
}

/// A `crt-store [name]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrtStoreSection {
    /// The store name; empty for an anonymous `crt-store` section.
    pub name: String,
    /// The line of the `crt-store` line.
    pub line: usize,
    /// The directory the relative `crt` paths are joined against (`crt-base`).
    pub crt_base: Option<String>,
    /// The directory the relative `key` paths are joined against (`key-base`).
    pub key_base: Option<String>,
    /// The `load crt` lines, in the order written.
    pub entries: Vec<CrtStoreEntry>,
    /// Whether a `load` line was already seen, so that a later `crt-base`/`key-base` is
    /// refused (it "can't be used after a load line").
    pub loaded: bool,
}

impl CrtStoreSection {
    /// A section named `name` (possibly empty), on `line`, with nothing set yet.
    #[must_use]
    pub fn new(name: String, line: usize) -> Self {
        Self {
            name,
            line,
            crt_base: None,
            key_base: None,
            entries: Vec::new(),
            loaded: false,
        }
    }
}
