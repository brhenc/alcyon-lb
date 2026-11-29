// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Quoted log-format fields with an absent value. In `src/log.c`, `lf_text_len`
//! routes to `_lf_quotetext_len` whenever `LOG_OPT_QUOTE` or `LOG_OPT_ENCODE_JSON`
//! is set, so an absent (empty) mandatory text renders `""` under `+Q` and as an
//! empty JSON string under `+json` -- never the unquoted `-` placeholder, which
//! only `lf_text_len`'s unquoted branch emits for an empty `LOG_OPT_MANDATORY`
//! value. Measured on the oracle (3.5-dev11) 2026-11-26 with
//! `bind 127.0.0.1:<p>`, `log 127.0.0.1:<udp> local0`,
//! `http-request return status 200 content-type text/plain string ok`:
//!
//! ```text
//! %{+Q}ID|%ID                                        -> ""|-
//! %{Q}ID|%{+Q}CC|%CC|%{+Q}CS|%CS                     -> -|""|-|""|-
//! %{Q}sslc|%{+Q}sslc|%{+Q}sslv                        -> -|""|""
//! %{+E,+Q}ID|%ID                                     -> ""|-
//! %{-Q,+E}ID                                         -> -
//! %{+E}ID|%{-Q}ID|%ID                                -> -|-|-
//! %{+Q}ID|%ID|%{+Q}CC|%{+Q}sslc  (unique-id "uid-1")  -> "uid-1"|uid-1|""|""
//! %{+json}ID|%{+json}CC|%{+json}CS|%{+json}sslc|%{+json}sslv
//!                                                      -> ""|""|""|""|""
//! %{+cbor}ID|%{+cbor}CC|%{+cbor}CS|%{+cbor}sslc|%{+cbor}sslv
//!                                                      -> F6 7C F6 7C F6 7C F6 7C F6
//! %{+json}o %(id)ID %(cc)CC %(sc)sslc                 -> {"id": "", "cc": "", "sc": ""}
//! %{+Q}o %ID %CC %sslc %sslv                          -> "" "" "" ""
//! %{+E,+Q}o %ID %CC %sslc %sslv                       -> "" "" "" ""
//! %{+cbor}o %(id)ID %(cc)CC                           -> BF 62 69 64 F6 62 63 63 F6 FF
//! ```

use alcyon_rt::{LogData, LogFormat};
use alcyon_sample::{sample_registry, SampleContext};

fn absent() -> LogData<'static> {
    LogData {
        unique_id: None,
        ssl_cipher: None,
        ssl_version: None,
        ..LogData::default()
    }
}

fn render(fmt: &str, d: &LogData) -> String {
    let reg = sample_registry();
    let ctx = SampleContext { phase: &alcyon_sample::PhaseCtx { client_addr: d.client, ..Default::default() }, live: None };
    LogFormat::compile(fmt, reg).expect("compiles").render(d, reg, &ctx)
}



#[test]
fn an_absent_quoted_unique_id_is_an_empty_quoted_string() {
    let d = absent();
    // unquoted mandatory stays "-"; +Q and +E,+Q become "" (lf_text_len takes the
    // quotetext branch before the MANDATORY dash)
    assert_eq!(render(r"%{+Q}ID|%ID", &d), r#"""|-"#);
    assert_eq!(render(r"%{+E,+Q}ID|%ID", &d), r#"""|-"#);
    assert_eq!(render(r"%{-Q,+E}ID", &d), "-");
    assert_eq!(render(r"%{+E}ID|%{-Q}ID|%ID", &d), "-|-|-");
}

#[test]
fn an_absent_quoted_cookie_is_an_empty_quoted_string() {
    let d = absent();
    assert_eq!(render(r"%{Q}ID|%{+Q}CC|%CC|%{+Q}CS|%CS", &d), r#"-|""|-|""|-"#);
}

#[test]
fn an_absent_quoted_ssl_cipher_and_version_are_empty_quoted_strings() {
    let d = absent();
    assert_eq!(render(r"%{Q}sslc|%{+Q}sslc|%{+Q}sslv", &d), r#"-|""|"""#);
}

#[test]
fn a_present_unique_id_is_unaffected_by_quoting() {
    let d = LogData { unique_id: Some("uid-1"), ..LogData::default() };
    assert_eq!(render(r"%{Q}ID|%ID", &d), "uid-1|uid-1");
    assert_eq!(render(r"%{+Q}ID|%ID|%{+Q}CC|%{+Q}sslc", &d), r#""uid-1"|uid-1|""|"""#);
}

#[test]
fn an_absent_unique_id_is_an_empty_json_string_not_null() {
    let d = absent();
    assert_eq!(
        render(r"%{+json}ID|%{+json}CC|%{+json}CS|%{+json}sslc|%{+json}sslv", &d),
        r#"""|""|""|""|"""#
    );
    // global encode: named empty text samples are "" values, not null members
    assert_eq!(render(r"%{+json}o %(id)ID %(cc)CC %(sc)sslc", &d), r#"{"id": "", "cc": "", "sc": ""}"#);
}

#[test]
fn an_absent_unique_id_is_still_cbor_null() {
    // CBOR without `+bin` writes the item as hex text, as the oracle's line does.
    let d = absent();
    assert_eq!(render(r"%{+cbor}ID|%{+cbor}CC", &d), "F6|F6");
    assert_eq!(render(r"%{+cbor}o %(id)ID %(cc)CC", &d), "BF626964F6626363F6FF");
}

/// n copies of the two-character empty quoted string `""`, joined by spaces.
fn empty_quoted(n: usize) -> String {
    std::iter::repeat("\"\"").take(n).collect::<Vec<_>>().join(" ")
}

#[test]
fn a_global_quote_encodes_absent_fields_as_empty_quoted_strings() {
    let d = absent();
    assert_eq!(render(r"%{+Q}o %ID %CC %sslc %sslv", &d), empty_quoted(4));
    assert_eq!(render(r"%{+E,+Q}o %ID %CC %sslc %sslv", &d), empty_quoted(4));
}
