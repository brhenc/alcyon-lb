// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Edges of the keywords merged in batch-1221 that no other test reached (covercheck,
//! 2026-12-21). Each refusal and acceptance here was measured on `HAProxy` 3.6-dev1 with
//! `-c` the same day; the alert text is quoted where Alcyon words it the same way.

use alcyon_config::{parse_str, Config, ConfigError};

const HEAD: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

fn frontend(body: &str) -> Result<Config, ConfigError> {
    parse_str(&format!(
        "{HEAD}frontend fe\n  bind 127.0.0.1:18341\n{body}  default_backend be\nbackend be\n  server s 127.0.0.1:1\n"
    ))
}

fn refused(body: &str) -> String {
    frontend(body).expect_err(body).message
}

/// C0383: `filter` with no type, a bwlim filter with no name, a bad default-limit, a bad
/// default-period and an unknown option are each an alert in 3.6-dev1.
#[test]
fn a_malformed_bwlim_filter_is_refused() {
    refused("  filter\n");
    refused("  filter bwlim-in\n");
    refused("  filter bwlim-out l default-limit xyz default-period 1s\n");
    refused("  filter bwlim-out l default-limit 1k default-period bogus\n");
    let msg = refused("  filter bwlim-out l default-limit 1k default-period 1s bogus 1\n");
    assert!(msg.contains("'filter bwlim-out' : unknown keyword 'bogus'."), "{msg}");
}

/// `deny_status` outside 200..599: "Unexpected status code '700'".
#[test]
fn a_deny_status_out_of_range_is_refused() {
    let msg = refused("  http-request deny deny_status 700\n");
    assert!(msg.contains("Unexpected status code '700'"), "{msg}");
}

/// A `return` reply keyword with no value says what it expects.
#[test]
fn a_return_keyword_without_its_value_says_what_it_expects() {
    for (kw, what) in [("errorfiles", "<name>"), ("file", "<file>"), ("lf-file", "<file>")] {
        let msg = refused(&format!("  http-request return {kw}\n"));
        assert!(msg.contains(&format!("'{kw}' expects {what} as argument")), "{kw}: {msg}");
    }
}

/// `tcp-request content send-spoe-group` with one argument: "expects 2 arguments".
#[test]
fn a_tcp_send_spoe_group_with_one_argument_is_refused() {
    let msg = refused("  tcp-request content send-spoe-group eng\n");
    assert!(msg.contains("expects 2 arguments: <engine-id> <group-id>"), "{msg}");
}

/// `slowstart 5x`: "unexpected character 'x'".
#[test]
fn a_slowstart_with_an_unknown_unit_is_refused() {
    let err = parse_str(&format!(
        "{HEAD}backend be\n  server s 127.0.0.1:1 slowstart 5x\n"
    ))
    .expect_err("slowstart 5x");
    assert!(err.message.contains("unexpected character 'x'"), "{}", err.message);
}

/// `enabled` in a defaults section undoes an earlier `disabled` there.
#[test]
fn enabled_in_defaults_undoes_disabled() {
    let cfg = parse_str(
        "defaults\n  mode http\n  disabled\n  enabled\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend fe\n  bind 127.0.0.1:18341\n",
    )
    .expect("defaults enabled");
    assert!(!cfg.frontends[0].disabled);
}

/// A `udp@` server in a `mode spop` backend names the mode: "unsupported transport for
/// server address in 'spop' backend."
#[test]
fn a_udp_server_in_a_spop_backend_names_the_mode() {
    let err = parse_str(
        "defaults\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nbackend agents\n  mode spop\n  server a udp@127.0.0.1:12345\n",
    )
    .expect_err("udp@ in a spop backend");
    let text = format!("{err:?}");
    assert!(text.contains("unsupported transport for server address in 'spop' backend."), "{text}");
}

fn global(line: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("global\n  {line}\n{HEAD}frontend fe\n  bind 127.0.0.1:18341\n"))
}

/// HTTPVIO36, `http_parse_acceptable_http_violations`: a bare segment replaces the mask,
/// `+` adds and `-` removes, `all` fills it; a segment is committed when the next operator
/// comes. 3.6-dev1 accepts each list here.
#[test]
fn acceptable_violation_lists_replace_add_and_remove() {
    use alcyon_proto::vio::{VIO_TRACE_CONTENT, VIO_URL_FRAG, VIO_URL_NON_ASCII};
    let mask = |list: &str| global(&format!("acceptable-http-request-violations {list}")).expect(list).global.expect("global").acc_hreq_vio;
    assert_eq!(mask("fragment-in-url,non-ascii-in-url"), VIO_URL_FRAG | VIO_URL_NON_ASCII);
    assert_eq!(mask("all,-fragment-in-url"), !VIO_URL_FRAG);
    assert_eq!(mask("fragment-in-url,non-ascii-in-url,-fragment-in-url,+trace-with-content"), VIO_URL_NON_ASCII | VIO_TRACE_CONTENT);
}

/// The refusals, as 3.6-dev1 words them. The position counts from the start of the
/// keyword (`b - *args`), and a close name is suggested (`find_word_index_in_array`).
#[test]
fn a_bad_acceptable_violation_list_is_refused_as_haproxy_words_it() {
    let kw = "acceptable-http-request-violations";
    let msg = |rest: &str| global(&format!("{kw}{rest}")).expect_err(rest).message;
    assert!(msg("").contains(&format!("Missing violation names for '{kw}'.")));
    assert!(msg(" a b").contains(&format!("'{kw}' cannot handle unexpected argument 'b'.")));
    assert!(msg(" long-status-code").contains(&format!("http-violation 'long-status-code' is not compatible with '{kw}'.")));
    for (list, want) in [
        ("fragment-in-urls", format!("Invalid http-violation type 'fragment-in-urls' in '{kw}' at position 35. Maybe you meant 'fragment-in-url' ?")),
        ("none,+fragmnt-in-url", format!("Invalid http-violation type 'fragmnt-in-url' in '{kw}' at position 41. Maybe you meant 'fragment-in-url' ?")),
        ("http-1.1-status-1xy", format!("Invalid http-violation type 'http-1.1-status-1xy' in '{kw}' at position 35. Maybe you meant 'http-1.0-status-1xx' ?")),
    ] {
        let got = msg(&format!(" {list}"));
        assert!(got.ends_with(&want), "{list}:\n got {got}\nwant {want}");
    }
}
