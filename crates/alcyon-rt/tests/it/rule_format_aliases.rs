// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T450: the address and name aliases (`%ci`, `%cp`, `%fi`, `%fp`, `%si`, `%sp`, `%f`, `%b`,
//! `%s`) in the formats of rules and replies (`lf-string`, `set-header`), where the format is
//! rendered without the access log's data. The client comes in through a `PROXY` line, so its
//! address is not the loopback the test connects from.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev8 with the same configurations and
//! the line `PROXY TCP4 192.0.2.7 198.51.100.9 40123 8443`: the aliases print the stream's
//! addresses and names; a server address the stream has no connection for yet prints nothing.

use crate::common;

use alcyon_config::parse_str;
use alcyon_rt::Engine;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const PROXY_LINE: &str = "PROXY TCP4 192.0.2.7 198.51.100.9 40123 8443\r\n";
const ALIASES: &str = "ci=%ci cp=%cp fi=%fi fp=%fp si=%si sp=%sp f=%f b=%b s=%s";

/// Runs `template` (`ADDR` is the proxy the client reaches, `SRV` a free address), sends
/// `request` after the `PROXY` line and returns the whole reply and the port of `SRV`.
fn exchange_srv(template: &str, request: &str) -> (String, u16) {
    let addr = common::reserve_addr();
    let srv = common::reserve_addr();
    let cfg = parse_str(&template.replace("ADDR", &addr.to_string()).replace("SRV", &srv.to_string())).expect("parse");
    let mut engine = Engine::new(&cfg, 64).expect("engine");
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_nonblocking(true).unwrap();
    c.write_all(format!("{PROXY_LINE}{request}").as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(3) {
        let _ = engine.run_once().expect("step");
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    (String::from_utf8_lossy(&out).into_owned(), srv.port())
}

fn exchange(template: &str, request: &str) -> String {
    exchange_srv(template, request).0
}

const DEFAULTS: &str = "defaults\n  mode http\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n";
const GET: &str = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

fn header<'a>(r: &'a str, name: &str) -> Option<&'a str> {
    r.split("\r\n\r\n").next()?.lines().find_map(|l| l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
}

#[test]
fn a_stats_deny_template_renders_the_stream_addresses() {
    // HAProxy also prints `s=<STATS>` there; the server alias is left out of this one.
    let r = exchange(
        &format!(
            "{DEFAULTS}listen st\n  bind ADDR accept-proxy\n  stats uri /\n  http-error status 403 content-type text/plain lf-string \"ci=%ci cp=%cp fi=%fi fp=%fp si=%si sp=%sp f=%f b=%b end\"\n  stats http-request deny\n"
        ),
        GET,
    );
    assert!(r.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r}");
    assert!(r.ends_with("\r\n\r\nci=192.0.2.7 cp=40123 fi=198.51.100.9 fp=8443 si= sp= f=st b=st end"), "{r}");
}

/// The request line as it came, also after a rule rewrote the path (`HAProxy` 3.6-dev1,
/// 2026-12-23). It was `<BADREQ>`.
#[test]
fn a_stats_deny_template_renders_the_request_line() {
    for rule in ["", "  http-request set-path /new\n"] {
        let r = exchange(
            &format!(
                "{DEFAULTS}listen st\n  bind ADDR accept-proxy\n{rule}  stats uri /\n  http-error status 403 content-type text/plain lf-string \"r=%r hm=%HM hu=%HU hv=%HV end\"\n  stats http-request deny\n"
            ),
            "GET /p?q=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        );
        assert!(r.ends_with("\r\n\r\nr=GET /p?q=1 HTTP/1.1 hm=GET hu=/p?q=1 hv=HTTP/1.1 end"), "{rule}{r}");
    }
}

#[test]
fn a_return_body_and_a_request_header_render_the_aliases() {
    let r = exchange(
        &format!(
            "{DEFAULTS}listen ret\n  bind ADDR accept-proxy\n  http-request set-header x-a \"{ALIASES}\"\n  http-request return status 200 content-type text/plain lf-string \"{ALIASES} hdr=%[req.hdr(x-a)]\"\n"
        ),
        GET,
    );
    let want = "ci=192.0.2.7 cp=40123 fi=198.51.100.9 fp=8443 si= sp= f=ret b=ret s=<NOSRV>";
    assert!(r.ends_with(&format!("\r\n\r\n{want} hdr={want}")), "{r}");
}

#[test]
fn an_after_response_header_of_a_denied_request_renders_the_aliases() {
    let r = exchange(&format!("{DEFAULTS}listen hdr\n  bind ADDR accept-proxy\n  http-after-response set-header x-b \"{ALIASES}\"\n  http-request deny\n"), GET);
    assert_eq!(header(&r, "x-b"), Some("ci=192.0.2.7 cp=40123 fi=198.51.100.9 fp=8443 si= sp= f=hdr b=hdr s=<NOSRV>"), "{r}");
}

#[test]
fn response_headers_render_the_server_address_and_names() {
    let (r, port) = exchange_srv(
        &format!(
            "{DEFAULTS}listen be\n  bind SRV\n  http-request return status 200 content-type text/plain string ok\n\
             listen fwd\n  bind ADDR accept-proxy\n  http-response set-header x-r \"{ALIASES}\"\n  http-after-response set-header x-b \"{ALIASES}\"\n  server srv1 SRV\n"
        ),
        GET,
    );
    assert!(r.starts_with("HTTP/1.1 200 OK\r\n") && r.ends_with("\r\n\r\nok"), "{r}");
    let want = format!("ci=192.0.2.7 cp=40123 fi=198.51.100.9 fp=8443 si=127.0.0.1 sp={port} f=fwd b=fwd s=srv1");
    assert_eq!(header(&r, "x-r"), Some(want.as_str()), "{r}");
    assert_eq!(header(&r, "x-b"), Some(want.as_str()), "{r}");
}

#[test]
fn the_frontend_alias_renders_and_an_unknown_one_is_refused_at_load() {
    // HAProxy 3.5-dev8 prints `%ft` as the frontend's name (`ret`) and refuses `%zz` at load
    // ("no such format alias", `rule_format_compile`); T455 compiles rule formats at load.
    let r = exchange(&format!("{DEFAULTS}listen ret\n  bind ADDR accept-proxy\n  http-request return status 200 content-type text/plain lf-string \"ft=%ft ci=%ci\"\n"), GET);
    assert!(r.ends_with("\r\n\r\nft=ret ci=192.0.2.7"), "{r}");
}

/// CP4a-2: a request rule reads the stream's priority, the frontend address and the last rule
/// from the live session at the fetch (`LiveReq`), as the earlier rules leave them. Measured on
/// `HAProxy` 3.5-dev8 (without the PROXY line, `fi`/`fp` the bind's):
/// `pc=3 po=-20 fi=127.0.0.1 fp=18431 lr= end`.
#[test]
fn a_request_rule_reads_what_the_earlier_rules_set() {
    let r = exchange(
        &format!(
            "{DEFAULTS}frontend fe\n  bind ADDR accept-proxy\n  http-request set-priority-class int(3)\n  \
             http-request set-priority-offset int(-20)\n  http-request set-var(txn.pc) prio_class\n  \
             http-request set-var(txn.po) prio_offset\n  \
             http-request set-var-fmt(txn.f) \"fi=%fi fp=%fp lr=%[last_rule_line]\"\n  \
             http-request return status 200 content-type text/plain lf-string \"pc=%[var(txn.pc)] po=%[var(txn.po)] %[var(txn.f)] end\"\n"
        ),
        GET,
    );
    assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
    assert!(r.ends_with("\r\n\r\npc=3 po=-20 fi=198.51.100.9 fp=8443 lr= end"), "{r}");
}

/// What a response rule reads beyond names and addresses: the host name, the process, the request
/// line and the connection counters. `%H` and `%pid` were empty and 0, the request line's parts
/// `<BADREQ>` and the counters 0. Expected values from `HAProxy` 3.6-dev1, 2026-12-23: the stream
/// itself is counted on its frontend, backend and server while its rules run.
#[test]
fn response_rules_render_the_request_line_the_process_and_the_counters() {
    let line = "h=%H pid=%pid hm=%HM hp=%HP hpo=%HPO hq=%HQ hu=%HU hv=%HV fc=%fc bc=%bc sc=%sc rc=%rc st=%ST";
    let full = "ac=%ac r=%r";
    let (r, _) = exchange_srv(
        &format!(
            "{DEFAULTS}frontend f\n  bind ADDR accept-proxy\n  http-response set-header x-res \"{line}\"\n  http-response set-header x-full \"{full}\"\n  \
             http-response set-var-fmt(txn.v) \"{line}\"\n  http-response set-header x-var %[var(txn.v)]\n  \
             http-after-response set-header x-after \"{line}\"\n  default_backend b\n\
             backend b\n  server s SRV\nfrontend o\n  bind SRV\n  http-request return status 201\n"
        ),
        "GET /p/a?x=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let want = format!("h={} pid={} hm=GET hp=/p/a hpo=/p/a hq=?x=1 hu=/p/a?x=1 hv=HTTP/1.1 fc=1 bc=1 sc=1 rc=0 st=201", host.trim(), std::process::id());
    for name in ["x-res", "x-var", "x-after"] {
        assert_eq!(header(&r, name), Some(want.as_str()), "{name}: {r}");
    }
    let full = header(&r, "x-full").expect("x-full");
    let (ac, req) = full.strip_prefix("ac=").and_then(|v| v.split_once(' ')).expect("ac and r");
    assert!(ac.parse::<u32>().is_ok_and(|n| n >= 2), "the client's connection and the one to `o`: {full}");
    assert_eq!(req, "r=GET /p/a?x=1 HTTP/1.1");
}

/// The rules that rewrite the path render `%H` too (they were given no stream data).
#[test]
fn a_path_rewrite_renders_the_host_name() {
    let r = exchange(
        &format!("{DEFAULTS}frontend f\n  bind ADDR accept-proxy\n  http-request replace-path (.*) /%H/%HM\n  http-request return status 200 hdr x-p %[path]\n"),
        GET,
    );
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    assert_eq!(header(&r, "x-p"), Some(format!("/{}/GET", host.trim()).as_str()), "{r}");
}

/// `%HM`, `%HU`, `%HP` and `%r` are the request as it came, whatever `set-method` and `set-path`
/// did before the format, on the request side, in a reply and on the response side
/// (`HAProxy` 3.6-dev1, 2026-12-23: `txn->uri`). They printed the rewritten request.
#[test]
fn the_request_line_aliases_print_the_request_before_the_rewrites() {
    let rules = "  http-request set-method PUT\n  http-request set-path /new\n  http-request set-header q-after \"%HM %HU %HP\"\n";
    let template = format!(
        "{DEFAULTS}frontend f\n  bind ADDR accept-proxy\n{rules}  http-request return status 200 hdr x-ret \"%HM %HU\" hdr x-now \"%[method] %[path]\" if {{ hdr(x-ret) 1 }}\n  \
         default_backend b\nbackend b\n  http-response set-header x-res \"%r\"\n  server s SRV\n\
         frontend o\n  bind SRV\n  http-request return status 200 hdr x-qa %[req.hdr(q-after)] hdr x-line \"%r\"\n"
    );
    let (r, _) = exchange_srv(&template, "GET /p?q=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert_eq!(header(&r, "x-qa"), Some("GET /p?q=1 /p"), "{r}");
    assert_eq!(header(&r, "x-res"), Some("GET /p?q=1 HTTP/1.1"), "{r}");
    assert_eq!(header(&r, "x-line"), Some("PUT /new?q=1 HTTP/1.1"), "{r}");
    let (r, _) = exchange_srv(&template, "GET /p?q=1 HTTP/1.1\r\nHost: x\r\nx-ret: 1\r\nConnection: close\r\n\r\n");
    assert_eq!(header(&r, "x-ret"), Some("GET /p?q=1"), "{r}");
    assert_eq!(header(&r, "x-now"), Some("PUT /new"), "{r}");
}
