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

/// UNIXOWNER: `stats socket` `uid`/`gid`/`user`/`group` without a value, or naming no user
/// or group, fail the load with 3.6-dev1's text; a group that exists sets the gid.
#[test]
fn stats_socket_owner_options_are_checked_at_parse_time() {
    let sock = |opts: &str| global(&format!("stats socket /tmp/alcyon-edges-1221.sock {opts}"));
    for (opts, want) in [
        ("uid", "'stats socket' : ''uid' : missing value'"),
        ("gid", "'stats socket' : ''gid' : missing value'"),
        ("user", "'stats socket' : ''user' : missing user name'"),
        ("user nosuchuser9", "'stats socket' : ''user' : unknown user name 'nosuchuser9''"),
        ("group", "'stats socket' : ''group' : missing group name'"),
        ("group nosuchgroup9", "'stats socket' : ''group' : unknown group name 'nosuchgroup9''"),
    ] {
        let msg = sock(opts).expect_err(opts).message;
        assert!(msg.contains(want), "{opts}: {msg}");
    }
    let gid = nix::unistd::getgid();
    let name = nix::unistd::Group::from_gid(gid).expect("getgrgid").expect("own group").name;
    let cfg = sock(&format!("group {name} level admin")).expect("own group");
    assert_eq!(cfg.global.expect("global").stats_socket_gid, Some(gid.as_raw() as i32));
}

/// Rule arities and keywords that 3.6-dev1 refuses (the wording differs; the refusal is
/// what is checked): `do-ocsp-request status-var` with no name, `set-bandwidth-limit`
/// with no filter, with `limit` and no value, or with an unknown word, and an
/// `http-request send-spoe-group` with one argument.
#[test]
fn malformed_ocsp_bandwidth_and_spoe_group_rules_are_refused() {
    const BW: &str = "  filter bwlim-out lim default-limit 1k default-period 1s\n";
    refused("  http-request do-ocsp-request status-var\n");
    refused(&format!("{BW}  http-request set-bandwidth-limit\n"));
    refused(&format!("{BW}  http-request set-bandwidth-limit lim limit\n"));
    refused(&format!("{BW}  http-request set-bandwidth-limit lim bogus 1\n"));
    let msg = refused("  http-request send-spoe-group eng\n");
    assert!(msg.contains("expects 2 arguments: <engine-id> <group-id>"), "{msg}");
}

/// A `listen` section takes a bwlim filter as a frontend does (3.6-dev1 accepts it).
#[test]
fn a_listen_section_takes_a_bwlim_filter() {
    let cfg = parse_str(&format!(
        "{HEAD}listen l\n  bind 127.0.0.1:18342\n  filter bwlim-in lim default-limit 1k default-period 1s\n  server s 127.0.0.1:1\n"
    ))
    .expect("listen with bwlim filter");
    let f = &cfg.listens[0].bwlim_filters;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].name, "lim");
    assert_eq!(f[0].direction, alcyon_config::BwlimDirection::In);
    assert_eq!(f[0].default_limit, 1024);
    assert_eq!(f[0].default_period_ms, 1000);
}

/// `http-response send-spoe-group` with one argument: 3.6-dev1 says "expects 2 arguments:
/// <engine-id> <group-id>"; a word after `do-ocsp-request`'s options that is not `if` or
/// `unless` is refused ("expects either 'if' or 'unless' ... but found 'foo'").
#[test]
fn a_response_send_spoe_group_with_one_argument_and_a_stray_ocsp_word_are_refused() {
    let msg = refused("  http-response send-spoe-group eng\n");
    assert!(msg.contains("expects 2 arguments: <engine-id> <group-id>"), "{msg}");
    let msg = refused("  http-request do-ocsp-request status-var txn.s foo\n");
    assert!(msg.contains("'foo'"), "{msg}");
}

fn spoe_agent(line: &str) -> Result<Config, ConfigError> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "alcyon-edges-spoe-{}-{}.conf",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(
        &path,
        format!("[a]\nspoe-agent ag\n  messages m\n{line}  use-backend spb\nspoe-message m\n  args x=src\n  event on-frontend-http-request\n"),
    )
    .expect("write spoe file");
    let cfg = parse_str(&format!(
        "{HEAD}frontend fe\n  bind 127.0.0.1:18342\n  filter spoe engine a config {}\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:1\nbackend spb\n  mode spop\n  server a 127.0.0.1:2\n",
        path.display()
    ));
    let _ = std::fs::remove_file(&path);
    cfg
}

/// `timeout processing 10ms` is 10 ms; `no foo` in a spoe-agent section is refused naming
/// `foo` ("unknown keyword 'foo' in spoe-agent section."), and a bare `no` with
/// `HAProxy`'s "negation/default currently supported only for options, ..." alert
/// (3.6-dev1, both).
#[test]
fn spoe_agent_timeout_in_ms_and_negated_unknown_words() {
    let cfg = spoe_agent("  timeout processing 10ms\n").expect("timeout processing 10ms");
    let f = &cfg.frontends[0].spoe_filters[0];
    assert_eq!(f.agent.processing_timeout, Some(std::time::Duration::from_millis(10)));
    let msg = spoe_agent("  no foo\n").expect_err("no foo").message;
    assert!(msg.contains("unknown keyword 'foo' in spoe-agent section."), "{msg}");
    let msg = spoe_agent("  no\n").expect_err("no").message;
    assert!(msg.contains("negation/default currently supported only for options"), "{msg}");
}
