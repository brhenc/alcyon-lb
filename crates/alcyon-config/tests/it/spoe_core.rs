// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `filter spoe` (C0388-SPOECORE): the filter line in a `frontend`, and the SPOE config
//! file's `spoe-agent` / `spoe-message` / `spoe-group` sections.
//!
//! Measured on the oracle (3.6-dev1-c28e778eb, 2026-12-21):
//!
//! * `[sample]` + `spoe-agent`/`spoe-message`/`spoe-group`, `filter spoe engine sample
//!   config <file>`: `-c` rc=0;
//! * `filter spoe config <file>` with a `[header]` in the file: `No SPOE agent found in
//!   file` (a header scopes the file to one engine); without a header it parses;
//! * `filter spoe engine other config <file>`: `No SPOE agent found in file`;
//! * `filter spoe` without `config`: `'spoe' : missing config file`;
//! * agent without `use-backend`: `No backend declared for SPOE agent ...`;
//! * unknown keyword in `spoe-agent`: `unknown keyword 'frobnicate' in spoe-agent section.`;
//! * unknown event: `unknown event 'on-magic'.`; `timeout processing xyz`: `unexpected
//!   character 'x' in 'timeout processing'`; bad `var-prefix`: `only supports
//!   [a-zA-Z0-9_.] chars`;
//! * a second `spoe-agent`: `another spoe-agent section previously defined.`;
//! * agent naming an undefined message: `SPOE agent '...' try to use undefined SPOE
//!   message '...'`.
//!
//! Only `event on-frontend-http-request` is implemented; every other event, every other
//! `spoe-agent` option and `filter spoe` on backends are refused by name. The
//! `send-spoe-group` rules are C0389 (see `send_spoe_group.rs`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

/// The P1 SPOE config file: engine `sample`, one message, one group, `spoe-be` agent backend.
const SPOE_CONF: &str = "[sample]\n\
    spoe-agent sample\n  \
    messages sample-message\n  \
    groups sample-grp\n  \
    option var-prefix spoe\n  \
    timeout hello 2s\n  \
    timeout idle 30s\n  \
    timeout processing 2s\n  \
    use-backend spoe-be\n\n\
    spoe-message sample-message\n  \
    args reqlen=req.len\n  \
    event on-frontend-http-request\n\n\
    spoe-group sample-grp\n  \
    messages sample-message\n";

/// The same file without the `[sample]` header, for a no-engine `filter spoe config`.
const SPOE_CONF_NO_HEADER: &str = "spoe-agent sample\n  \
    messages sample-message\n  \
    groups sample-grp\n  \
    option var-prefix spoe\n  \
    timeout hello 2s\n  \
    timeout idle 30s\n  \
    timeout processing 2s\n  \
    use-backend spoe-be\n\n\
    spoe-message sample-message\n  \
    args reqlen=req.len\n  \
    event on-frontend-http-request\n\n\
    spoe-group sample-grp\n  \
    messages sample-message\n";

static SPOE_TMP: AtomicUsize = AtomicUsize::new(0);

/// A SPOE config file in the temp dir, removed on drop.
struct Spf {
    path: PathBuf,
}

impl Spf {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Spf {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn spoe_file(contents: &str) -> Spf {
    let n = SPOE_TMP.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("alcyon-spoe-{}-{n}.conf", std::process::id()));
    std::fs::write(&path, contents).expect("write spoe");
    Spf { path }
}

fn parse_with_filter(conf: &Spf, filter: &str) -> Result<Config, ConfigError> {
    parse_str(&format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  {filter}\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n\
         backend spoe-be\n  mode spop\n  server agent 127.0.0.1:18083\n"
    ))
}

fn err_of(conf: &Spf, filter: &str) -> ConfigError {
    parse_with_filter(conf, filter).unwrap_err()
}

#[test]
fn p1_engine_filter_parses_the_spoe_file() {
    let conf = spoe_file(SPOE_CONF);
    let filter = format!("filter spoe engine sample config {}", conf.path().display());
    let cfg = parse_with_filter(&conf, &filter).unwrap();
    assert_eq!(cfg.frontends[0].spoe_filters.len(), 1);
    let f = &cfg.frontends[0].spoe_filters[0];
    assert_eq!(f.engine.as_deref(), Some("sample"));
    assert_eq!(f.agent.id, "sample");
    assert_eq!(f.agent.use_backend, "spoe-be");
    assert_eq!(f.agent.var_prefix, "spoe");
    assert_eq!(f.agent.processing_timeout, Some(Duration::from_secs(2)));
    assert!(f.agent.pipelining, "pipelining defaults on");
    assert_eq!(f.agent.messages, vec!["sample-message".to_string()]);
    assert_eq!(f.agent.groups, vec!["sample-grp".to_string()]);
    assert_eq!(f.messages.len(), 1);
    assert_eq!(f.messages[0].name, "sample-message");
    assert_eq!(f.messages[0].args.len(), 1);
    assert_eq!(f.messages[0].args[0].name, "reqlen");
    assert_eq!(f.messages[0].args[0].fetch, "req.len");
    assert_eq!(f.messages[0].events, vec![alcyon_config::SpoeEvent::FrontendHttpRequest]);
    assert_eq!(f.groups.len(), 1);
    assert_eq!(f.groups[0].name, "sample-grp");
    assert_eq!(f.groups[0].messages, vec!["sample-message".to_string()]);
}

#[test]
fn p2_without_the_filter_line_parses_plain() {
    let cfg = parse_str(&format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n"
    ))
    .unwrap();
    assert!(cfg.frontends[0].spoe_filters.is_empty());
}

#[test]
fn no_engine_filter_parses_a_headerless_file() {
    let conf = spoe_file(SPOE_CONF_NO_HEADER);
    let filter = format!("filter spoe config {}", conf.path().display());
    let cfg = parse_with_filter(&conf, &filter).unwrap();
    assert_eq!(cfg.frontends[0].spoe_filters.len(), 1);
    assert_eq!(cfg.frontends[0].spoe_filters[0].engine, None);
}

#[test]
fn no_engine_filter_with_a_header_finds_no_agent() {
    let conf = spoe_file(SPOE_CONF);
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("No SPOE agent found in file"), "{err:?}");
}

#[test]
fn engine_mismatch_finds_no_agent() {
    let conf = spoe_file(SPOE_CONF);
    let filter = format!("filter spoe engine other config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("No SPOE agent found in file"), "{err:?}");
}

#[test]
fn filter_spoe_without_config_is_missing_config_file() {
    let conf = spoe_file(SPOE_CONF);
    let err = err_of(&conf, "filter spoe");
    assert!(err.message.contains("missing config file"), "{err:?}");
}

/// `parse_spoe_flt` (flt_spoe.c) on a line it cannot read, measured on 3.6-dev1:
/// `engine` / `config` without a value say `'filter' : 'spoe' : '<opt>' option without
/// value`, and a word that is neither is `'filter' : unknown keyword '<word>'`.
#[test]
fn filter_spoe_option_without_value_and_unknown_word() {
    let conf = spoe_file(SPOE_CONF);
    for (filter, want) in [
        ("filter spoe engine", "'filter' : 'spoe' : 'engine' option without value"),
        ("filter spoe config", "'filter' : 'spoe' : 'config' option without value"),
        ("filter spoe foo", "'filter' : unknown keyword 'foo'"),
    ] {
        let err = err_of(&conf, filter);
        assert!(err.message.contains(want), "{filter}: want {want:?}, got {err:?}");
    }
}

#[test]
fn filter_spoe_missing_file_names_the_path() {
    let conf = spoe_file(SPOE_CONF);
    let filter = "filter spoe config /tmp/spoe-measure/nope.conf";
    let err = err_of(&conf, filter);
    assert!(err.message.contains("/tmp/spoe-measure/nope.conf"), "{err:?}");
}

#[test]
fn agent_without_use_backend_is_refused() {
    let conf = spoe_file("spoe-agent sample\n  timeout processing 1s\n");
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("No backend declared for SPOE agent 'sample'"), "{err:?}");
}

#[test]
fn file_without_an_agent_is_refused() {
    let conf = spoe_file("spoe-message m1\n  event on-frontend-http-request\n");
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("No SPOE agent found in file"), "{err:?}");
}

#[test]
fn unknown_agent_keyword_is_refused_by_name() {
    let conf = spoe_file("spoe-agent sample\n  use-backend spoe-be\n  timeout processing 1s\n  frobnicate 1\n");
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("unknown keyword 'frobnicate' in spoe-agent section"), "{err:?}");
}

#[test]
fn unknown_event_is_refused_by_name() {
    let conf = spoe_file(
        "spoe-agent sample\n  messages m1\n  use-backend spoe-be\n  timeout processing 1s\n\
         spoe-message m1\n  args reqlen=req.len\n  event on-magic\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("unknown event 'on-magic'"), "{err:?}");
}

#[test]
fn other_events_are_refused_by_name() {
    let conf = spoe_file(
        "spoe-agent sample\n  messages m1\n  use-backend spoe-be\n  timeout processing 1s\n\
         spoe-message m1\n  args reqlen=req.len\n  event on-switching-rules\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("on-switching-rules"), "{err:?}");
    assert!(err.message.contains("not supported"), "{err:?}");
}

#[test]
fn event_conditions_are_refused_by_name() {
    let conf = spoe_file(
        "spoe-agent sample\n  messages m1\n  use-backend spoe-be\n  timeout processing 1s\n\
         spoe-message m1\n  args reqlen=req.len\n  event on-frontend-http-request if { path -m beg / }\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("if"), "{err:?}");
    assert!(err.message.contains("not supported"), "{err:?}");
}

#[test]
fn bad_var_prefix_is_refused() {
    let conf = spoe_file(
        "spoe-agent sample\n  use-backend spoe-be\n  timeout processing 1s\n  option var-prefix \"bad-prefix!\"\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("only supports [a-zA-Z0-9_.] chars"), "{err:?}");
}

#[test]
fn second_spoe_agent_is_refused() {
    let conf = spoe_file(
        "spoe-agent sample\n  use-backend spoe-be\n  timeout processing 1s\n\
         spoe-agent other\n  use-backend spoe-be\n  timeout processing 1s\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("another spoe-agent section previously defined"), "{err:?}");
}

#[test]
fn bad_processing_timeout_is_refused() {
    let conf = spoe_file("spoe-agent sample\n  use-backend spoe-be\n  timeout processing xyz\n");
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("timeout processing"), "{err:?}");
}

#[test]
fn agent_naming_an_undefined_message_is_refused() {
    let conf = spoe_file("spoe-agent sample\n  messages ghost\n  use-backend spoe-be\n  timeout processing 1s\n");
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("try to use undefined SPOE message 'ghost'"), "{err:?}");
}

#[test]
fn group_naming_an_undefined_message_is_refused() {
    let conf = spoe_file(
        "spoe-agent sample\n  groups g1\n  use-backend spoe-be\n  timeout processing 1s\n\
         spoe-group g1\n  messages ghost\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("try to use undefined SPOE message 'ghost'"), "{err:?}");
}

#[test]
fn duplicate_message_in_agent_messages_is_refused() {
    let conf = spoe_file(
        "spoe-agent sample\n  messages m1 m1\n  use-backend spoe-be\n  timeout processing 1s\n\
         spoe-message m1\n  event on-frontend-http-request\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("spoe-message 'm1' already used"), "{err:?}");
}

#[test]
fn unknown_message_keyword_is_refused_by_name() {
    let conf = spoe_file(
        "spoe-agent sample\n  messages m1\n  use-backend spoe-be\n  timeout processing 1s\n\
         spoe-message m1\n  frobnicate 1\n  event on-frontend-http-request\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("unknown keyword 'frobnicate' in spoe-message section"), "{err:?}");
}

#[test]
fn other_agent_options_are_refused_by_name() {
    let conf = spoe_file(
        "spoe-agent sample\n  use-backend spoe-be\n  timeout processing 1s\n  option set-on-error failed\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let err = err_of(&conf, &filter);
    assert!(err.message.contains("set-on-error"), "{err:?}");
    assert!(err.message.contains("not supported"), "{err:?}");
}

#[test]
fn var_prefix_defaults_to_the_agent_id() {
    let conf = spoe_file("spoe-agent sample\n  use-backend spoe-be\n  timeout processing 1s\n");
    let filter = format!("filter spoe config {}", conf.path().display());
    let cfg = parse_with_filter(&conf, &filter).unwrap();
    assert_eq!(cfg.frontends[0].spoe_filters[0].agent.var_prefix, "sample");
}

#[test]
fn no_option_pipelining_is_recorded() {
    let conf = spoe_file(
        "spoe-agent sample\n  use-backend spoe-be\n  timeout processing 1s\n  no option pipelining\n",
    );
    let filter = format!("filter spoe config {}", conf.path().display());
    let cfg = parse_with_filter(&conf, &filter).unwrap();
    assert!(!cfg.frontends[0].spoe_filters[0].agent.pipelining);
}

#[test]
fn filter_spoe_in_a_backend_is_refused_by_name() {
    let conf = spoe_file(SPOE_CONF_NO_HEADER);
    let cfg = format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  default_backend be\n\
         backend be\n  filter spoe config {}\n  server s 127.0.0.1:18082\n",
        conf.path().display()
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("'filter spoe'"), "{err:?}");
    assert!(err.message.contains("frontend"), "{err:?}");
}

#[test]
fn filter_spoe_in_a_listen_is_refused_by_name() {
    let conf = spoe_file(SPOE_CONF_NO_HEADER);
    let cfg = format!(
        "{DEFAULTS}listen li\n  bind 127.0.0.1:18081\n  filter spoe config {}\n  server s 127.0.0.1:18082\n",
        conf.path().display()
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("'filter spoe'"), "{err:?}");
}

#[test]
fn unknown_filter_type_is_refused_by_name() {
    let cfg = format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  filter bwlim-in 100 1s\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n"
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("bwlim-in"), "{err:?}");
}

#[test]
fn http_request_send_spoe_group_without_filter_names_the_engine() {
    // C0389: the action parses, but with no `filter spoe` there is no engine
    // to send through (check_send_spoe_group).
    let cfg = format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  http-request send-spoe-group sample sample-grp\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n"
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("unable to find SPOE engine 'sample'"), "{err:?}");
}

#[test]
fn tcp_request_content_send_spoe_group_without_filter_names_the_engine() {
    let cfg = format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  tcp-request content send-spoe-group sample sample-grp\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n"
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("unable to find SPOE engine 'sample'"), "{err:?}");
}

#[test]
fn spop_mode_backend_parses() {
    let cfg = parse_str(&format!(
        "{DEFAULTS}backend spoe-be\n  mode spop\n  server agent 127.0.0.1:18083\n"
    ))
    .unwrap();
    assert_eq!(cfg.backends[0].mode, alcyon_config::Mode::Spop);
}

#[test]
fn agent_backend_must_use_spop_mode() {
    let conf = spoe_file(SPOE_CONF_NO_HEADER);
    let cfg = format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  filter spoe config {}\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n\
         backend spoe-be\n  server agent 127.0.0.1:18083\n",
        conf.path().display()
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("spoe-be"), "{err:?}");
    assert!(err.message.contains("SPOP"), "{err:?}");
}

#[test]
fn agent_backend_must_exist() {
    let conf = spoe_file(SPOE_CONF_NO_HEADER);
    let cfg = format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  filter spoe config {}\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n",
        conf.path().display()
    );
    let err = parse_str(&cfg).unwrap_err();
    assert!(err.message.contains("spoe-be"), "{err:?}");
    assert!(err.message.contains("unknown backend"), "{err:?}");
}

/// The SPOE file's refusals and the `timeout processing` units, each measured on 3.6-dev1
/// with `-c` (2026-12-21, batch-1221 covercheck). Alcyon's text is checked where it is
/// the oracle's; `acl` in a spoe-message, which 3.6-dev1 takes, is refused by name (C0388
/// runs the unconditional event only), and so is a filter type other than spoe/bwlim.
#[test]
fn spoe_file_edges_follow_haproxy() {
    const AG: &str = "spoe-agent sample\n  messages m\n  groups g\n  timeout processing 2s\n  use-backend spoe-be\n";
    const MSG: &str = "spoe-message m\n  args a=src\n  event on-frontend-http-request\n";
    const GRP: &str = "spoe-group g\n  messages m\n";
    let parse = |body: String| {
        let conf = spoe_file(&format!("[sample]\n{body}"));
        parse_with_filter(&conf, &format!("filter spoe engine sample config {}", conf.path().display()))
    };
    for (body, want) in [
        (format!("bogus x\n{AG}{MSG}{GRP}"), "unknown keyword 'bogus' out of section."),
        (format!("spoe-agent\n{MSG}{GRP}"), "missing name for spoe-agent section."),
        (format!("{AG}spoe-message\n{GRP}"), "missing name for spoe-message section."),
        (format!("{AG}{MSG}{MSG}{GRP}"), "spoe-message section 'm' has the same name as another one declared"),
        (format!("{AG}{MSG}spoe-group\n"), "missing name for spoe-group section."),
        (format!("{AG}{MSG}{GRP}{GRP}"), "spoe-group section 'g' has the same name as another one declared"),
        (format!("{AG}{MSG}{GRP}  bogus 1\n"), "unknown keyword 'bogus' in spoe-group section."),
        (format!("{}{MSG}{GRP}", AG.replace("groups g", "groups nogrp")), "SPOE agent 'sample' try to use undefined SPOE group 'nogrp'"),
        (format!("{}{MSG}{GRP}", AG.replace("use-backend spoe-be", "use-backend")), "'use-backend' expects a backend name."),
        (format!("{AG}  bogus 1\n{MSG}{GRP}"), "unknown keyword 'bogus' in spoe-agent section."),
        (format!("{AG}  timeout\n{MSG}{GRP}"), "'timeout' expects 'hello', 'idle' and 'processing'."),
        (format!("{AG}  timeout processing\n{MSG}{GRP}"), "'timeout processing' expects an integer value (in milliseconds)."),
        (format!("{AG}  timeout foo 1s\n{MSG}{GRP}"), "'timeout' supports 'processing' (got foo)."),
        (format!("{AG}  option\n{MSG}{GRP}"), "'option' expects an option name."),
        (format!("{AG}  no option var-prefix\n{MSG}{GRP}"), "negation is not supported for option 'var-prefix'."),
        (format!("{AG}  option var-prefix\n{MSG}{GRP}"), "'option var-prefix' expects a value."),
        (format!("{AG}  option bogus\n{MSG}{GRP}"), "bogus"),
        (format!("{AG}{MSG}  args foo\n{GRP}"), "'args'"),
        (format!("{AG}{MSG}  event\n{GRP}"), "missing event name."),
        (format!("{AG}{MSG}  acl a src 1.2.3.4\n{GRP}"), "'acl' in spoe-message is not supported by Alcyon"),
    ] {
        let err = parse(body.clone()).expect_err(&body);
        assert!(err.message.contains(want), "{body}\n{err:?}");
    }
    for (value, ms) in [("500", 500), ("1m", 60_000), ("1h", 3_600_000), ("1d", 86_400_000)] {
        let cfg = parse(format!("{}{MSG}{GRP}", AG.replace("processing 2s", &format!("processing {value}")))).expect(value);
        assert_eq!(cfg.frontends[0].spoe_filters[0].agent.processing_timeout, Some(Duration::from_millis(ms)), "{value}");
    }
}

/// `filter` with no type, or of a type Alcyon does not run, in a frontend or a backend:
/// refused by name (3.6-dev1 takes `filter trace`).
#[test]
fn other_filter_types_are_refused() {
    for filter in ["filter", "filter trace"] {
        let conf = spoe_file(SPOE_CONF);
        assert!(parse_with_filter(&conf, filter).is_err(), "{filter}");
    }
    let err = parse_str(&format!("{DEFAULTS}backend be\n  filter trace\n  server s 127.0.0.1:1\n")).expect_err("backend filter trace");
    assert!(err.message.contains("'filter trace' is not supported by Alcyon"), "{err:?}");
}
