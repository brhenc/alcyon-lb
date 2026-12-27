// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What this process is called in the `peers` sections: `-L`, else the `localpeer` keyword of
//! the configuration, else the name of the host.

use std::cell::RefCell;
use std::sync::OnceLock;

static COMMAND_LINE: OnceLock<String> = OnceLock::new();

thread_local! {
    static KEYWORD: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The name `-L` gives. The first one stays.
pub fn set_from_command_line(name: &str) {
    let _ = COMMAND_LINE.set(name.to_owned());
}

/// Whether `-L` gave a name, which the keyword does not change.
#[must_use]
pub fn is_from_command_line() -> bool {
    COMMAND_LINE.get().is_some()
}

/// Forgets the keyword of a configuration read before.
pub(crate) fn begin() {
    KEYWORD.set(None);
}

pub(crate) fn set_from_keyword(name: &str) {
    KEYWORD.set(Some(name.to_owned()));
}

/// What the keyword says.
pub(crate) fn keyword() -> Option<String> {
    KEYWORD.with_borrow(Clone::clone)
}

/// The name, once the keyword was looked for.
#[must_use]
pub fn name() -> String {
    COMMAND_LINE
        .get()
        .cloned()
        .or_else(keyword)
        .or_else(hostname)
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn hostname() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|h| h.trim().to_owned())
}

#[cfg(not(target_os = "linux"))]
fn hostname() -> Option<String> {
    alcyon_mmsg::process::hostname()
}
