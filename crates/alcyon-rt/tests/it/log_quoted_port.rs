// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Quoted absent port fields: `%{+Q}bp` and `%{+Q}sp` print `""` in HAProxy, `-` in
//! Alcyon. HAProxy's `lf_text` omits the `-` placeholder whenever `+Q` quoting is active,
//! so an absent mandatory field prints as an empty quoted string `""`. The port aliases
//! `%bp` (backend port) and `%sp` (server port) are numeric, and when they have no value
//! Alcyon printed `-` before the quote handling ran.
//!
//! Measured on the oracle (`~/reference/haproxy/haproxy`, 3.5-dev11-ce79f339c) and on
//! Alcyon 64241fb8 (`target/debug/alcyon`), frontend `log stdout format raw local0 info`,
//! `http-request return status 200 content-type text/plain string ok` (no backend):
//!
//! ```text
//! %{+Q}bp                                          -> ""
//! %{+Q}sp                                          -> ""
//! %bp|%sp                                          -> -|-
//! %{+Q}bp|%{+Q}sp  (with a backend be, s1 answers) -> 44006|20390
//! ```
//!
//! Row 4 is the control: a present port keeps its number unquoted on both binaries. The two
//! ports differ by run (ephemeral client and listener ports), so the shape -- not the digits
//! -- is what is asserted.

use alcyon_rt::{LogData, LogFormat};
use alcyon_sample::{sample_registry, SampleContext};

fn render(fmt: &str, d: &LogData) -> String {
    let reg = sample_registry();
    let ctx = SampleContext { phase: &alcyon_sample::PhaseCtx { client_addr: d.client, ..Default::default() }, live: None };
    LogFormat::compile(fmt, reg).expect("compiles").render(d, reg, &ctx)
}

fn absent() -> LogData<'static> {
    LogData {
        server_addr: None,
        backend_addr: None,
        ..LogData::default()
    }
}

#[test]
fn an_absent_quoted_backend_port_is_an_empty_quoted_string() {
    let d = absent();
    assert_eq!(render(r"%{+Q}bp", &d), "\"\"");
}

#[test]
fn an_absent_quoted_server_port_is_an_empty_quoted_string() {
    let d = absent();
    assert_eq!(render(r"%{+Q}sp", &d), "\"\"");
}

#[test]
fn an_absent_unquoted_port_is_a_dash() {
    let d = absent();
    assert_eq!(render(r"%bp|%sp", &d), "-|-");
}

#[test]
fn a_present_port_is_unquoted_under_quote() {
    let d = LogData {
        server_addr: Some("127.0.0.1:20390".parse().unwrap()),
        backend_addr: Some("127.0.0.1:44006".parse().unwrap()),
        ..LogData::default()
    };
    assert_eq!(render(r"%{+Q}bp|%{+Q}sp", &d), "44006|20390");
}
