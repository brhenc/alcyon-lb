// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The alerts of the checks made once the whole configuration is read (C0421).
//!
//! `HAProxy` makes them from `proxy_finalize`, the post-parsing hooks and the SPOE filter's
//! check, where there is no current line: they have no `config : parsing [<file>:<line>] :` in
//! front, and no `Error(s) found` line after them. Alcyon printed them as parse errors of
//! line 1. A check that does run while the line is parsed keeps its place (`guid`, an unknown
//! keyword).
//!
//! Every text was measured on HAProxy 3.6-dev1. `T281_ORACLE=/path/to/haproxy` runs the same
//! tests against it.

use std::process::Command;
use tempfile::TempDir;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";
const FRONTEND: &str = "frontend f\n  bind 127.0.0.1:1\n";

/// `-c` on `DEFAULTS` (lines 1 to 5) and `rest`, in a directory that holds `files`: the exit
/// status and the alerts, less the PID. `{dir}` stands for the directory in `rest` and in the
/// alerts, `{cfg}` for the configuration in the alerts.
fn check(rest: &str, files: &[(&str, &str)]) -> (Option<i32>, Vec<String>) {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().to_str().expect("utf-8 path");
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).expect("write a file");
    }
    let cfg = dir.path().join("c.cfg");
    std::fs::write(&cfg, format!("{DEFAULTS}{}", rest.replace("{dir}", path))).expect("write the config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run -c");
    let err = String::from_utf8_lossy(&out.stderr);
    let alerts = err
        .lines()
        .filter(|l| l.starts_with("[ALERT]"))
        .map(|l| {
            let text = l.split_once(") : ").expect("a PID in the alert").1;
            text.replace(cfg.to_str().expect("utf-8 path"), "{cfg}").replace(path, "{dir}")
        })
        .collect();
    (out.status.code(), alerts)
}

fn refused(rest: &str, files: &[(&str, &str)], want: &[&str]) {
    let (status, got) = check(rest, files);
    assert_eq!(got, want, "the alerts of:\n{rest}");
    assert_eq!(status, Some(1), "the exit status of:\n{rest}");
}

fn accepted(rest: &str, files: &[(&str, &str)]) {
    let (status, got) = check(rest, files);
    assert_eq!((status, got), (Some(0), Vec::new()), "of:\n{rest}");
}

/// An SPOE file whose agent, on line 2, is reached through `be`.
fn spoe(be: &str) -> String {
    format!(
        "[e]\nspoe-agent a\n  use-backend {be}\n  timeout processing 1s\n  groups g1\n\
         spoe-group g1\n  messages m\nspoe-message m\n  args ip=src\n"
    )
}

const SPOE_BACKENDS: &str = "backend sp\n  mode spop\n  server a 127.0.0.1:1\nbackend hb\n  server a 127.0.0.1:1\n";

/// X1: every `send-spoe-group` of a proxy, the `tcp-request` rules first, then the requests',
/// then the responses'.
#[test]
fn x1_send_spoe_group_without_its_engine() {
    refused(
        &format!("{FRONTEND}  http-request send-spoe-group e g\n"),
        &[],
        &["Proxy 'f': unable to find SPOE engine 'e' used by the send-spoe-group 'g'."],
    );
    refused(
        &format!("{FRONTEND}  http-response send-spoe-group r g\n  http-request send-spoe-group e g\n  tcp-request content send-spoe-group t g\n"),
        &[],
        &[
            "Proxy 'f': unable to find SPOE engine 't' used by the send-spoe-group 'g'.",
            "Proxy 'f': unable to find SPOE engine 'e' used by the send-spoe-group 'g'.",
            "Proxy 'f': unable to find SPOE engine 'r' used by the send-spoe-group 'g'.",
        ],
    );
    // The first proxy of the file in error is the only one reported, whatever its kind.
    refused(
        &format!("backend b\n  http-request send-spoe-group b g\n{FRONTEND}  http-request send-spoe-group e g\n"),
        &[],
        &["Proxy 'b': unable to find SPOE engine 'b' used by the send-spoe-group 'g'."],
    );
}

/// X2: the engine is there, the group is not; and the group that is there loads.
#[test]
fn x2_send_spoe_group_without_its_group() {
    let cfg = |g: &str| format!("{SPOE_BACKENDS}{FRONTEND}  filter spoe engine e config {{dir}}/spoe\n  http-request send-spoe-group e {g}\n");
    let file = spoe("sp");
    refused(&cfg("nog"), &[("spoe", &file)], &["Proxy 'f': unable to find SPOE group 'nog' into SPOE engine 'e' configuration."]);
    accepted(&cfg("g1"), &[("spoe", &file)]);
}

/// X3: the backend an SPOE agent names; the place is the agent's, in the SPOE file.
#[test]
fn x3_the_backend_of_an_spoe_agent() {
    let cfg = format!("{SPOE_BACKENDS}{FRONTEND}  filter spoe engine e config {{dir}}/spoe\n");
    refused(&cfg, &[("spoe", &spoe("nob"))], &["Proxy f : unknown backend 'nob' used by SPOE agent 'a' declared at {dir}/spoe:2."]);
    refused(&cfg, &[("spoe", &spoe("hb"))], &["Proxy f : backend 'hb' used by SPOE agent 'a' declared at {dir}/spoe:2 must use SPOP mode."]);
}

/// X3: each `bind` left with no TLS version, at its own line.
#[test]
fn x3_no_tls_version_left_for_a_bind() {
    let pem = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");
    let head = "global\n  ssl-default-bind-options ssl-max-ver TLSv1.2\n";
    refused(
        &format!(
            "{head}frontend f\n  bind 127.0.0.1:1 ssl crt {pem} ssl-min-ver TLSv1.3\n  bind [::1]:2 ssl crt {pem} ssl-min-ver TLSv1.3\n\
             frontend g\n  bind 127.0.0.1:3 ssl crt {pem} ssl-min-ver TLSv1.3\n"
        ),
        &[],
        &[
            "Proxy 'f': all SSL/TLS versions are disabled for bind '127.0.0.1:1' at [{cfg}:9].",
            "Proxy 'f': all SSL/TLS versions are disabled for bind '[::1]:2' at [{cfg}:10].",
            "Proxy 'g': all SSL/TLS versions are disabled for bind '127.0.0.1:3' at [{cfg}:12].",
        ],
    );
}

const NO_CA_BY_DEFAULT: &str = "verify is enabled by default but no CA file specified. If you're running on a LAN where you're certain to trust the server's certificate, please set an explicit 'verify none' statement on the 'server' line, or use 'ssl-server-verify none' in the global section to disable server-side verifications by default.";

/// X3: the servers of a proxy or of a `ring` that verify without a CA file have their place in
/// front, but not as a parse error.
#[test]
fn x3_verify_without_a_ca_file() {
    refused(
        "listen b\n  bind 127.0.0.1:1\n  server s 127.0.0.1:1 ssl\n  server t 127.0.0.1:1 ssl verify required\n",
        &[],
        &[&format!("[{{cfg}}:8] : 'server b/s' : {NO_CA_BY_DEFAULT}"), &format!("[{{cfg}}:9] : 'server b/t' : {NO_CA_BY_DEFAULT}")],
    );
    refused(
        "global\n  ssl-server-verify none\nlisten b\n  bind 127.0.0.1:1\n  server s 127.0.0.1:1 ssl verify required\n  server t 127.0.0.1:1 ssl\n",
        &[],
        &["[{cfg}:10] : 'server b/s' : verify is enabled but no CA file specified."],
    );
    refused(
        &format!("ring r\n  size 1024\n  server s 127.0.0.1:1 ssl\n{FRONTEND}"),
        &[],
        &[&format!("[{{cfg}}:8] : 'server r/s' : {NO_CA_BY_DEFAULT}")],
    );
    refused(
        &format!("global\n  ssl-server-verify none\nring r\n  size 1024\n  server s 127.0.0.1:1 ssl verify required\n{FRONTEND}"),
        &[],
        &["[{cfg}:10] : 'server r/s' : verify is enabled but no CA file specified."],
    );
}

/// X3: `redir` in a proxy that is not `mode http`, once per server of the first proxy.
#[test]
fn x3_redir_outside_http() {
    refused(
        "listen b\n  bind 127.0.0.1:1\n  mode tcp\n  server s 127.0.0.1:1 redir http://x\n  server t 127.0.0.1:1 redir http://x\n\
         backend c\n  mode tcp\n  server s 127.0.0.1:1 redir http://x\n",
        &[],
        &["proxy 'b' : server cannot have cookie or redirect prefix in non-HTTP mode."; 2],
    );
    refused(
        "backend c\n  mode tcp\n  server s 127.0.0.1:1 redir http://x\n",
        &[],
        &["backend 'c' : server cannot have cookie or redirect prefix in non-HTTP mode."],
    );
}

/// X3: the references of a `userlist`: the last section is the first one looked at.
#[test]
fn x3_userlist_references() {
    refused(
        &format!("userlist u\n  group g users nob\nuserlist v\n  group g users q\n{FRONTEND}"),
        &[],
        &["userlist 'v': no such user 'q' specified in group 'g'"],
    );
    // HAProxy 3.6-dev1 prints this one and then aborts on an invalid `free()`, so the status is
    // Alcyon's own.
    let (status, got) = check(&format!("userlist u\n  user a insecure-password x groups nog\n{FRONTEND}"), &[]);
    assert_eq!(got, ["userlist 'u': no such group 'nog' specified in user 'a'"]);
    if std::env::var_os("T281_ORACLE").is_none() {
        assert_eq!(status, Some(1));
    }
}

/// X3: `stats auth` with `stats http-request`.
#[test]
fn x3_stats_auth_and_http_request() {
    refused(
        &format!("{FRONTEND}  stats enable\n  stats auth a:b\n  stats http-request allow\n"),
        &[],
        &["proxy 'f': stats 'auth'/'realm' and 'http-request' can't be used at the same time."],
    );
}

/// X3: a `guid` is entered while its line is parsed, so its alert has the place: the later of
/// the two, a server's in its own form.
#[test]
fn x3_guid_keeps_its_place() {
    const END: [&str; 2] =
        ["config : Error(s) found in configuration file : {cfg}", "config : Fatal errors found in configuration."];
    refused(
        "frontend f\n  guid X\n  bind 127.0.0.1:1\nbackend b\n  guid X\n",
        &[],
        &["config : parsing [{cfg}:10] : 'guid': duplicate entry with frontend f", END[0], END[1]],
    );
    // The file's order decides which one is the duplicate, not the kind of the section.
    refused(
        "backend b\n  guid X\nfrontend f\n  guid X\n  bind 127.0.0.1:1\n",
        &[],
        &["config : parsing [{cfg}:9] : 'guid': duplicate entry with backend b", END[0], END[1]],
    );
    refused(
        "listen l\n  bind 127.0.0.1:1\n  server s 127.0.0.1:1 guid X\n  server t 127.0.0.1:1 guid X\n",
        &[],
        &["config : [{cfg}:9] : 'server l/t' : 'guid': duplicate entry with server l/s.", END[0], END[1]],
    );
    refused(
        "backend b\n  server s 127.0.0.1:1 guid X\n  guid X\n",
        &[],
        &["config : parsing [{cfg}:8] : 'guid': duplicate entry with server b/s", END[0], END[1]],
    );
    accepted(&format!("{FRONTEND}  guid X\nbackend b\n  guid Y\n  server s 127.0.0.1:1 guid Z\n"), &[]);
}

/// X3: a `cookie` with no server is not an error: Alcyon refused it, as HAProxy 1.x did.
#[test]
fn x3_a_cookie_without_servers_loads() {
    accepted("listen l\n  bind 127.0.0.1:1\n  cookie C insert\n", &[]);
    accepted(&format!("{FRONTEND}backend b\n  cookie C insert\n"), &[]);
}

/// X4: an error of the parse itself keeps its place.
#[test]
fn x4_a_parse_error_keeps_its_place() {
    refused(
        &format!("{FRONTEND}  nosuch\n"),
        &[],
        &[
            "config : parsing [{cfg}:8] : unknown keyword 'nosuch' in 'frontend' section",
            "config : Error(s) found in configuration file : {cfg}",
            "config : Fatal errors found in configuration.",
        ],
    );
}

/// X5: what only Alcyon refuses, on the whole configuration, names no line either (`HAProxy`
/// loads these, so there is nothing to run on it).
#[test]
fn x5_alcyons_own_refusals_name_no_line() {
    if std::env::var_os("T281_ORACLE").is_some() {
        return;
    }
    let after = ["config : Fatal errors found in configuration."];
    let first = |rest: &str| {
        let (status, got) = check(rest, &[]);
        assert_eq!(status, Some(1), "the exit status of:\n{rest}");
        assert!(!got.iter().any(|l| l.contains("parsing [")), "{got:?}");
        assert!(got.len() == 1 || got[1..] == after, "{got:?}");
        got[0].clone()
    };
    let text = first("backend b\n  balance source\n  option allbackups\n  server a 127.0.0.1:1\n");
    assert!(text.contains("'option allbackups' on proxy 'b' is only implemented for"), "{text}");
    let text = first("global\n  tune.bufsize 8192\nfrontend f\n  bind 127.0.0.1:1 proto h2\n");
    assert!(text.contains("'tune.bufsize' must be at least 16384 bytes when HTTP/2 is configured (got 8192)"), "{text}");
}
