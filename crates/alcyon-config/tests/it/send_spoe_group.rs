// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `send-spoe-group <engine> <group>` in `tcp-request content`, `http-request` and
//! `http-response` (C0389-SENDSPOEGRP), on top of `filter spoe` (C0388).
//!
//! Measured on the oracle (3.6-dev1, 2026-12-21): the three shapes below parse
//! (`-c` rc=0) with a `[sample]` SPOE file whose `spoe-agent` lists `groups
//! sample-grp`; an unknown engine gives `unable to find SPOE engine '<name>' used
//! by the send-spoe-group '<group>'` and an unknown group gives `unable to find
//! SPOE group '<group>' into SPOE engine '<engine>' configuration`. The engine
//! id is the `engine` of the `filter spoe` line, or the agent id when the line
//! names none (`flt_spoe.c`: `conf->id = strdup(engine ? engine : curagent->id)`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

/// SPOE file: engine `sample`, group `sample-grp` over one message with a
/// connection-data arg (available in every context), no event.
const SPOE_CONF: &str = "[sample]\n\
    spoe-agent sample\n  \
    messages sample-msg\n  \
    groups sample-grp\n  \
    timeout processing 2s\n  \
    use-backend spoe-be\n\n\
    spoe-message sample-msg\n  \
    args arg1=src\n\n\
    spoe-group sample-grp\n  \
    messages sample-msg\n";

/// The same file without the `[sample]` header, for a no-engine filter.
const SPOE_CONF_NO_HEADER: &str = "spoe-agent sample\n  \
    messages sample-msg\n  \
    groups sample-grp\n  \
    timeout processing 2s\n  \
    use-backend spoe-be\n\n\
    spoe-message sample-msg\n  \
    args arg1=src\n\n\
    spoe-group sample-grp\n  \
    messages sample-msg\n";

static TMP: AtomicUsize = AtomicUsize::new(0);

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
    let n = TMP.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("alcyon-send-spoe-{}-{n}.conf", std::process::id()));
    std::fs::write(&path, contents).expect("write spoe");
    Spf { path }
}

fn parse_with_rules(_conf: &Spf, filter: &str, rules: &str) -> Result<Config, ConfigError> {
    parse_str(&format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  {filter}\n{rules}  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n\
         backend spoe-be\n  mode spop\n  server agent 127.0.0.1:18083\n"
    ))
}

fn engine_filter(conf: &Spf) -> String {
    format!("filter spoe engine sample config {}", conf.path().display())
}

#[test]
fn g2_http_request_send_spoe_group_parses() {
    let conf = spoe_file(SPOE_CONF);
    let cfg = parse_with_rules(&conf, &engine_filter(&conf), "  http-request send-spoe-group sample sample-grp\n").unwrap();
    let rule = &cfg.frontends[0].http_req_rules[0];
    assert_eq!(
        rule.action,
        alcyon_config::HttpReqAction::SendSpoeGroup {
            engine: "sample".to_string(),
            group: "sample-grp".to_string(),
        }
    );
    assert!(rule.cond.is_none());
}

#[test]
fn g3_http_response_send_spoe_group_parses() {
    let conf = spoe_file(SPOE_CONF);
    let cfg = parse_with_rules(&conf, &engine_filter(&conf), "  http-response send-spoe-group sample sample-grp\n").unwrap();
    let rule = &cfg.frontends[0].http_res_rules[0];
    assert_eq!(
        rule.action,
        alcyon_config::HttpResAction::SendSpoeGroup {
            engine: "sample".to_string(),
            group: "sample-grp".to_string(),
        }
    );
}

#[test]
fn g1_tcp_request_content_send_spoe_group_parses() {
    let conf = spoe_file(SPOE_CONF);
    let cfg = parse_with_rules(
        &conf,
        &engine_filter(&conf),
        "  tcp-request inspect-delay 1s\n  tcp-request content send-spoe-group sample sample-grp\n",
    )
    .unwrap();
    let rule = &cfg.frontends[0].tcp_req_content_rules[0];
    assert_eq!(
        rule.action,
        alcyon_config::TcpReqContentAction::SendSpoeGroup {
            engine: "sample".to_string(),
            group: "sample-grp".to_string(),
        }
    );
}

#[test]
fn send_spoe_group_with_condition_parses() {
    let conf = spoe_file(SPOE_CONF);
    let cfg = parse_with_rules(
        &conf,
        &engine_filter(&conf),
        "  http-request send-spoe-group sample sample-grp if { src is 127.0.0.1 }\n",
    )
    .unwrap();
    let rule = &cfg.frontends[0].http_req_rules[0];
    assert!(matches!(
        rule.action,
        alcyon_config::HttpReqAction::SendSpoeGroup { .. }
    ));
    assert!(rule.cond.is_some(), "the `if` condition must be kept");
}

#[test]
fn send_spoe_group_without_engine_names_the_agent_id() {
    // No `engine` on the filter line: the engine id is the agent id (`sample`).
    let conf = spoe_file(SPOE_CONF_NO_HEADER);
    let filter = format!("filter spoe config {}", conf.path().display());
    let cfg = parse_with_rules(&conf, &filter, "  http-request send-spoe-group sample sample-grp\n").unwrap();
    assert_eq!(cfg.frontends[0].http_req_rules.len(), 1);
}

#[test]
fn send_spoe_group_missing_argument_is_refused() {
    let conf = spoe_file(SPOE_CONF);
    let err = parse_with_rules(&conf, &engine_filter(&conf), "  http-request send-spoe-group sample\n").unwrap_err();
    assert!(err.message.contains("expects 2 arguments"), "{err:?}");
}

#[test]
fn send_spoe_group_unknown_engine_is_refused() {
    let conf = spoe_file(SPOE_CONF);
    let err = parse_with_rules(&conf, &engine_filter(&conf), "  http-request send-spoe-group nosuch sample-grp\n").unwrap_err();
    assert!(err.message.contains("unable to find SPOE engine 'nosuch'"), "{err:?}");
}

#[test]
fn send_spoe_group_unknown_group_is_refused() {
    let conf = spoe_file(SPOE_CONF);
    let err = parse_with_rules(&conf, &engine_filter(&conf), "  http-request send-spoe-group sample nosuch\n").unwrap_err();
    assert!(err.message.contains("unable to find SPOE group 'nosuch'"), "{err:?}");
}

#[test]
fn send_spoe_group_without_any_filter_is_refused() {
    let err = parse_str(&format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  http-request send-spoe-group sample sample-grp\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n"
    ))
    .unwrap_err();
    assert!(err.message.contains("unable to find SPOE engine 'sample'"), "{err:?}");
}

/// `check_send_spoe_group` looks the engine up in the rule's own proxy
/// (`flt_find_conf(px, ...)`): an engine another frontend defines is not
/// found. Measured on 3.6-dev1 (2026-12-21): `Proxy 'b2': unable to find
/// SPOE engine 'e' used by the send-spoe-group 'g'.`
#[test]
fn engine_of_another_frontend_is_refused() {
    let conf = spoe_file(SPOE_CONF);
    let err = parse_str(&format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  {}\n  default_backend be\n\
         frontend fe2\n  bind 127.0.0.1:18084\n  http-request send-spoe-group sample sample-grp\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n\
         backend spoe-be\n  mode spop\n  server agent 127.0.0.1:18083\n",
        engine_filter(&conf)
    ))
    .unwrap_err();
    assert!(err.message.contains("unable to find SPOE engine 'sample'"), "{err:?}");
}

/// A backend cannot hold `filter spoe` in Alcyon, so a backend's
/// `send-spoe-group` has no engine of its own proxy to find (HAProxy refuses
/// it the same way when the backend has no such filter).
#[test]
fn backend_rule_has_no_engine() {
    let conf = spoe_file(SPOE_CONF);
    let err = parse_str(&format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  {}\n  default_backend be\n\
         backend be\n  http-request send-spoe-group sample sample-grp\n  server s 127.0.0.1:18082\n\
         backend spoe-be\n  mode spop\n  server agent 127.0.0.1:18083\n",
        engine_filter(&conf)
    ))
    .unwrap_err();
    assert!(err.message.contains("unable to find SPOE engine 'sample'"), "{err:?}");
}

/// Two frontends defining the same engine id: HAProxy keeps each rule on its
/// own frontend's agent. Alcyon resolves the engine by name across proxies at
/// run time, so it refuses the rule rather than risk sending one frontend's
/// messages to the other's agent (docs/differences.md).
#[test]
fn engine_defined_by_two_frontends_is_refused() {
    let conf = spoe_file(SPOE_CONF);
    let f = engine_filter(&conf);
    let err = parse_str(&format!(
        "{DEFAULTS}frontend fe\n  bind 127.0.0.1:18081\n  {f}\n  default_backend be\n\
         frontend fe2\n  bind 127.0.0.1:18084\n  {f}\n  http-request send-spoe-group sample sample-grp\n  default_backend be\n\
         backend be\n  server s 127.0.0.1:18082\n\
         backend spoe-be\n  mode spop\n  server agent 127.0.0.1:18083\n"
    ))
    .unwrap_err();
    assert!(err.message.contains("defined by more than one frontend"), "{err:?}");
}
