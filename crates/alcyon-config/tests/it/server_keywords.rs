// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Every `server` and `default-server` keyword the reference `HAProxy` knows, and what Alcyon
//! does with it (T94).
//!
//! Until T94 both keyword loops ended in `_ => {}`: any keyword was accepted and dropped,
//! and a keyword's argument was then read as the next keyword. `server s1 10.0.0.1:443 ssl
//! verify required ca-file ca.pem` loaded and connected in plaintext; `server a ... cookie
//! backup` made `a` a backup server.
//!
//! The keyword list is `srv_kws` in `src/server.c`, `src/check.c`, `src/cfgparse-ssl.c`,
//! `src/cfgparse-tcp.c` and `src/tcpcheck.c` of `HAProxy` 3.5-dev8-885761-29. Its
//! behaviour was measured with `haproxy -c` on 2026-10-03, one keyword per run, on a
//! `server` line and on a `default-server` line of a `mode http` backend:
//!
//! * every keyword below is accepted, except: `namespace ns1` (no such namespace),
//!   `usesrc` (only after `source`), `agent-check` (no agent port), `ssl` and `check-ssl`
//!   ("verify is enabled by default but no CA file specified"), and `ktls` (experimental);
//! * `quic-cc-algo` is an unknown keyword in this build, and so are `check-port` ("did you
//!   mean 'check-proto'") and anything made up;
//! * on a `default-server` line, `id`, `guid`, `no-sslv3` and `no-tlsv10`..`no-tlsv13`
//!   draw "option is not accepted in default-server sections", and the configuration is
//!   still valid (exit status 0): the keyword and its argument are skipped.
//!
//! Alcyon refuses every keyword whose absence would change security, encryption, certificate
//! checking, routing, or what is sent to the server, and accepts the pure tuning keywords
//! with a warning. The warning is checked against the daemon in
//! `crates/alcyon-rt/tests/server_and_option_keywords.rs`.

use alcyon_config::{parse_str, Config, ConfigError};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nresolvers r1\n  nameserver ns 127.0.0.1:53\nhealthcheck hc1\n  type httpchk\n";

fn server_line(rest: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}backend b\n  server s1 127.0.0.1:8080 {rest}\n"))
}

fn default_server_line(rest: &str) -> Result<Config, ConfigError> {
    parse_str(&format!("{DEFAULTS}backend b\n  default-server {rest}\n  server s1 127.0.0.1:8080\n"))
}

/// What Alcyon does with a keyword.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alcyon {
    /// Accepted: implemented, or a tuning keyword ignored with a warning.
    Accepts,
    /// Refused with an error that names the keyword.
    Refuses,
}
use Alcyon::{Accepts, Refuses};

/// Every keyword `HAProxy` 3.5-dev8 registers for servers, with an argument it accepts.
const KEYWORDS: &[(&str, Alcyon)] = &[
    // src/server.c
    ("backup", Accepts),
    ("cookie c1", Accepts),
    ("disabled", Accepts),
    ("enabled", Accepts),
    ("error-limit 5", Accepts),
    ("guid g1", Accepts),
    ("ws auto", Accepts),
    // `hash-key` is implemented (T281): the consistent-hash ring key, supported on both
    // `server` and `default-server` lines (HAProxy's `def` flag is 1).
    ("hash-key id", Accepts),
    ("id 7", Accepts),
    ("idle-ping 5s", Accepts),
    ("init-addr none", Accepts),
    ("init-state up", Accepts),
    ("log-bufsize 1024", Accepts),
    ("log-proto legacy", Accepts),
    ("maxconn 10", Accepts),
    // The server's queue limit: a request the balancing assigned waits for the server
    // there, and 0, no limit, is the default.
    ("maxqueue 10", Accepts),
    ("maxqueue 0", Accepts),
    ("max-reuse 10", Accepts),
    ("minconn 5", Accepts),
    ("namespace ns1", Refuses),
    ("no-backup", Accepts),
    ("no-send-proxy", Accepts),
    ("no-send-proxy-v2", Accepts),
    ("no-tfo", Accepts),
    ("non-stick", Accepts),
    ("observe layer4", Accepts),
    ("observe none", Accepts),
    ("on-error fastinter", Accepts),
    ("on-marked-down shutdown-sessions", Accepts),
    ("on-marked-up shutdown-backup-sessions", Accepts),
    // `pool-conn-name` is implemented (T281): the expression is stored at config load and
    // validated as a sample expression (checked in `crates/alcyon-rt/src/rule_exprs.rs`);
    // an invalid expression is refused at load.
    ("pool-conn-name str(a)", Accepts),
    ("pool-low-conn 5", Accepts),
    ("pool-max-conn 5", Accepts),
    ("pool-purge-delay 5s", Accepts),
    ("proto h1", Accepts),
    ("proto h2", Accepts),
    ("proxy-v2-options ssl", Accepts),
    ("redir http://example.com", Accepts),
    ("resolve-net 10.0.0.0/8", Accepts),
    ("resolve-opts allow-dup-ip", Accepts),
    ("resolve-prefer ipv4", Accepts),
    ("resolvers r1", Accepts),
    ("send-proxy", Accepts),
    ("send-proxy-v2", Accepts),
    ("set-proxy-v2-tlv-fmt(0xE1) foo", Accepts),
    // `shard` splits the keys of a `peers` section over its peers; elsewhere it does nothing.
    ("shard 1", Refuses),
    ("slowstart 10s", Accepts),
    // `source` is implemented (T281): it binds the server connections to a local address.
    ("source 127.0.0.1", Accepts),
    ("source 127.0.0.1:10000-10002", Accepts),
    ("source 127.0.0.1:10000", Accepts),
    ("source 127.0.0.1:99999", Refuses),
    ("source 127.0.0.1:abc", Refuses),
    ("source 127.0.0.1:123abc", Refuses),
    ("source 127.0.0.1:+5", Refuses),
    ("source 127.0.0.1:9-5", Refuses),
    ("source 127.0.0.1:5a-5", Refuses),
    ("source 127.0.0.1:5-abc", Refuses),
    ("stick", Accepts),
    ("strict-maxconn", Accepts),
    ("tfo", Accepts),
    // `track` needs a checked server to point at, which these one-server lines lack: it is
    // implemented (T141) and tested in `crates/alcyon-rt/tests/server_track.rs`.
    ("socks4 127.0.0.1:1080", Accepts),
    ("usesrc client", Refuses),
    ("weight 10", Accepts),
    // src/check.c
    ("addr 127.0.0.2", Accepts),
    ("agent-addr 127.0.0.2", Accepts),
    // `agent-check` alone is refused: HAProxy reports "server s1 does not have agent port."
    // (it is accepted only together with `agent-port`, see the server_agent_check rows).
    ("agent-check", Refuses),
    ("agent-inter 5s", Accepts),
    ("agent-port 9000", Accepts),
    ("agent-send foo", Accepts),
    ("check", Accepts),
    // Refused: health checks reusing idle pooled connections need C0254, which is
    // not in place, so the keyword must not be silently ignored (C0368).
    ("check-pool-conn-name foo", Refuses),
    ("check-proto h1", Accepts),
    ("check-proto h2", Accepts),
    ("check-reuse-pool", Accepts),
    ("check-send-proxy", Accepts),
    ("check-via-socks4", Accepts),
    ("no-agent-check", Accepts),
    ("no-check", Accepts),
    ("no-check-reuse-pool", Accepts),
    ("no-check-send-proxy", Accepts),
    ("rise 2", Accepts),
    ("fall 3", Accepts),
    ("inter 2s", Accepts),
    ("fastinter 1s", Accepts),
    ("downinter 1s", Accepts),
    ("port 81", Accepts),
    // src/cfgparse-ssl.c: TLS to servers is implemented (T113, `tests/server_tls.rs`).
    // `ssl` and `check-ssl` alone are refused as HAProxy refuses them (no CA file); a
    // keyword rustls has no equivalent for stays refused; the paths of `ca-file`, `crt`
    // and `crl-file` are opened at load (`alcyon -c`), as a bind's `crt` is.
    ("allow-0rtt", Refuses),
    ("alpn h2", Accepts),
    ("ca-file /etc/ssl/ca.pem", Accepts),
    ("check-alpn h2", Accepts),
    ("check-sni foo", Accepts),
    ("check-sni-auto", Accepts),
    ("check-ssl", Refuses),
    ("ciphers ECDHE-RSA-AES128-GCM-SHA256", Accepts),
    ("ciphersuites TLS_AES_128_GCM_SHA256", Accepts),
    ("client-sigalgs RSA-PSS+SHA256", Refuses),
    ("crl-file /etc/ssl/crl.pem", Accepts),
    ("curves X25519", Accepts),
    ("crt /etc/ssl/client.pem", Accepts),
    ("force-sslv3", Refuses),
    ("force-tlsv10", Refuses),
    ("force-tlsv11", Refuses),
    ("force-tlsv12", Accepts),
    ("force-tlsv13", Accepts),
    ("ktls on", Refuses),
    ("no-check-sni-auto", Accepts),
    ("no-check-ssl", Accepts),
    ("no-renegotiate", Refuses),
    ("no-send-proxy-v2-ssl", Accepts),
    ("no-send-proxy-v2-ssl-cn", Accepts),
    ("no-sni-auto", Accepts),
    ("no-ssl", Accepts),
    ("no-ssl-reuse", Accepts),
    ("no-sslv3", Accepts),
    ("no-tlsv10", Accepts),
    ("no-tlsv11", Accepts),
    ("no-tlsv12", Accepts),
    ("no-tlsv13", Accepts),
    ("no-tls-tickets", Refuses),
    ("npn h2", Refuses),
    ("renegotiate", Refuses),
    ("send-proxy-v2-ssl", Accepts),
    ("send-proxy-v2-ssl-cn", Accepts),
    ("sigalgs RSA-PSS+SHA256", Refuses),
    ("sni str(foo)", Accepts),
    ("sni-auto", Accepts),
    ("ssl", Refuses),
    ("ssl-min-ver TLSv1.2", Accepts),
    ("ssl-max-ver TLSv1.3", Accepts),
    ("ssl-reuse", Accepts),
    ("tls-tickets", Refuses),
    ("verify none", Accepts),
    ("verifyhost foo", Accepts),
    // src/cfgparse-tcp.c
    ("cc cubic", Accepts),
    // `tcp-md5sig` is implemented: the RFC 2385 key is bound to the server's address
    // with `setsockopt(TCP_MD5SIG)` before `connect` (`alcyon-rt`); `HAProxy` stores no
    // key for a name-based or `default-server` address, and Alcyon matches.
    ("tcp-md5sig secret", Accepts),
    ("tcp-ut 5s", Accepts),
    // src/tcpcheck.c
    // `healthcheck` is implemented (T281): it names a `healthcheck` section, so the
    // test config defines one.
    ("healthcheck hc1", Accepts),
];

/// The keywords `HAProxy` warns about and skips on a `default-server` line.
const NOT_FOR_DEFAULT_SERVER: &[&str] = &["guid g1", "id 7", "no-sslv3", "no-tlsv10", "no-tlsv11", "no-tlsv12", "no-tlsv13"];

fn keyword(line: &str) -> &str {
    let first = line.split_whitespace().next().unwrap_or(line);
    first.split('(').next().unwrap_or(first)
}

fn check(line: &str, expect: Alcyon, outcome: &Result<Config, ConfigError>, place: &str) {
    match (expect, outcome) {
        (Accepts, Ok(_)) => {}
        (Accepts, Err(e)) => panic!("{place} `{line}` must load, as HAProxy loads it; Alcyon said: {}", e.message),
        (Refuses, Ok(_)) => panic!(
            "{place} `{line}` loaded, and Alcyon would run without what it asks for. It must be refused \
             with an error naming '{}'.",
            keyword(line)
        ),
        (Refuses, Err(e)) => {
            let named = e.message.contains(&format!("'{}", keyword(line)));
            // The `agent-check` refusal names the missing port, not the keyword (as the
            // reference binary does: "server s1 does not have agent port.").
            let agent_port = line == "agent-check" && e.message.contains("agent port");
            // Nor does the refusal of a server that verifies without a CA file, which is made
            // once everything is read ("[<file>:<line>] : 'server b/s1' : verify is ...").
            let no_ca = matches!(line, "ssl" | "check-ssl") && e.message.contains("'server b/s1' : verify is enabled by default but no CA file");
            assert!(
                named || agent_port || no_ca,
                "{place} `{line}` was refused, but the error does not name the keyword: {}",
                e.message
            );
        }
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn every_haproxy_server_keyword_is_implemented_refused_or_warned_about() {
    for &(line, expect) in KEYWORDS {
        check(line, expect, &server_line(line), "server");
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn every_haproxy_server_keyword_on_a_default_server_line() {
    for &(line, expect) in KEYWORDS {
        // HAProxy skips these on a default-server line with an alert, and the configuration
        // stays valid. Alcyon does the same, with a warning.
        let expect = if NOT_FOR_DEFAULT_SERVER.contains(&line) { Accepts } else { expect };
        check(line, expect, &default_server_line(line), "default-server");
    }
}

#[test]
fn keywords_haproxy_does_not_know_are_refused() {
    // check-port: "unknown keyword 'check-port'; did you mean 'check-proto' maybe ?". Alcyon
    // used to take it as `port`. quic-cc-algo is not built into the reference binary.
    for line in ["check-port 81", "quic-cc-algo cubic", "bogus-kw", "chek", "weigth 3"] {
        let err = server_line(line).expect_err(line);
        assert!(err.message.contains("unknown keyword"), "{line}: {}", err.message);
        assert!(err.message.contains(&format!("'{}'", keyword(line))), "{line}: {}", err.message);
        let err = default_server_line(line).expect_err(line);
        assert!(err.message.contains("unknown keyword"), "default-server {line}: {}", err.message);
    }
}

/// The configuration from T94. `HAProxy` connects with TLS and checks the server's
/// certificate against `ca.pem`; Alcyon used to load it and connect in plaintext, then (T94)
/// refused it, and since T113 does what it says (`tests/server_tls.rs`; the file is
/// opened at load). A server line that would verify against nothing is refused with
/// `HAProxy`'s alert, from a `default-server` too.
#[test]
fn a_tls_server_loads_and_one_without_trust_anchors_is_refused() {
    server_line("ssl verify required ca-file ca.pem alpn h2").expect("loads");
    let err = server_line("ssl").expect_err("must not load");
    assert!(err.message.contains("no CA file specified"), "{}", err.message);
    let err = default_server_line("ssl").expect_err("must not load");
    assert!(err.message.contains("no CA file specified"), "{}", err.message);
    default_server_line("ssl verify none").expect("loads");
}

/// An argument is consumed with its keyword. `HAProxy` reads `cookie backup` as the cookie
/// value "backup"; Alcyon dropped `cookie`, read `backup` as a keyword, and made the server
/// a backup. The same for a keyword that is only warned about.
#[test]
fn a_keyword_argument_is_not_read_as_the_next_keyword() {
    for line in ["cookie backup", "agent-send backup", "error-limit 3 maxconn 7", "slowstart backup"] {
        let Ok(cfg) = server_line(line) else {
            // `slowstart backup` is not a delay; HAProxy refuses it ("unexpected character").
            assert_eq!(line, "slowstart backup", "{line} must load");
            continue;
        };
        let s = &cfg.backends[0].servers[0];
        assert!(!s.backup, "`{line}` made the server a backup: its argument was read as a keyword");
        if line.contains("maxconn") {
            assert_eq!(s.maxconn, Some(7), "`{line}`: the keyword after the argument was lost");
        }
    }
    assert!(server_line("slowstart backup").is_err(), "HAProxy: 'server b/s1' : unexpected character");
}

/// A keyword whose argument is missing is an error, as in `HAProxy`:
/// "'inter' expects a delay as argument.", "'fall' expects an integer argument.",
/// "'port' expects a port number as argument.", "'check-proto' : missing value."
#[test]
fn a_missing_argument_is_an_error() {
    for kw in ["inter", "fall", "rise", "port", "proto", "check-proto", "cookie", "slowstart", "agent-send", "ssl-min-ver"] {
        let err = server_line(kw).expect_err(kw);
        assert!(err.message.contains(&format!("'{kw}'")), "{kw}: {}", err.message);
        assert!(default_server_line(kw).is_err(), "default-server {kw}");
    }
}

/// `on-marked-down` and `on-marked-up` each take exactly one word
/// (`srv_parse_on_marked_down` / `srv_parse_on_marked_up`, `src/server.c`): any other word
/// is refused, and a missing argument is reported as the empty word. Measured on the
/// reference, which ends the alert with a dot:
/// `'server be/s1' : 'on-marked-down' expects 'shutdown-sessions' but got 'bad'.`
#[test]
fn on_marked_arguments_follow_the_reference() {
    let rows = [
        ("on-marked-down bad", "expects 'shutdown-sessions' but got 'bad'"),
        ("on-marked-down", "expects 'shutdown-sessions' but got ''"),
        ("on-marked-up bad", "expects 'shutdown-backup-sessions' but got 'bad'"),
        ("on-marked-up", "expects 'shutdown-backup-sessions' but got ''"),
    ];
    for &(line, expect) in &rows {
        let err = server_line(line).expect_err(line);
        assert!(err.message.contains(expect), "server {line}: {}", err.message);
        let err = default_server_line(line).expect_err(line);
        assert!(err.message.contains(expect), "default-server {line}: {}", err.message);
    }
}

/// `weight` and `maxconn` with nothing after them: `HAProxy` 3.5-dev8 accepts both, on a
/// `server` and on a `default-server` line (exit status 0, measured 2026-10-03), as Alcyon
/// always has. Only the keywords above it refuses are errors.
#[test]
fn a_trailing_weight_or_maxconn_is_accepted_as_haproxy_accepts_it() {
    for kw in ["weight", "maxconn"] {
        assert!(server_line(kw).is_ok(), "server {kw}");
        assert!(default_server_line(kw).is_ok(), "default-server {kw}");
    }
}

/// `proto` and `check-proto` name the protocol spoken to the server, h2 since T540 (T113:
/// until then `h2` was a warning, and the reg-tests `checks/http-check.vtc` and
/// `http-messaging/http_bodyless_response.vtc` passed only because both ends ignored it).
/// `HAProxy` refuses a protocol it has no mux for: "'proto' :  unknown MUX protocol 'h3'."
#[test]
fn proto_values() {
    for line in ["proto h1", "proto h2", "check-proto h1", "check-proto h2"] {
        assert!(server_line(line).is_ok(), "{line}");
    }
    for line in ["proto h3", "proto fcgi", "proto spop", "check-proto bogus"] {
        let err = server_line(line).expect_err(line);
        assert!(err.message.contains(&format!("'{}'", keyword(line))), "{line}: {}", err.message);
    }
}

/// What a `default-server` line sets, a `server` line inherits, and a `no-` keyword clears.
#[test]
fn default_server_settings_are_inherited_and_no_keywords_clear_them() {
    let cfg = parse_str(&format!(
        "{DEFAULTS}backend b\n  default-server check send-proxy send-proxy-v2 check-send-proxy weight 7 backup\n  \
         server s1 127.0.0.1:8080\n  server s2 127.0.0.1:8081 no-check no-send-proxy no-send-proxy-v2 no-check-send-proxy no-backup\n"
    ))
    .expect("HAProxy loads this");
    let (s1, s2) = (&cfg.backends[0].servers[0], &cfg.backends[0].servers[1]);
    assert!(s1.check && s1.send_proxy && s1.send_proxy_v2 && s1.backup, "s1 inherits: {s1:?}");
    assert_eq!(s1.weight, Some(7), "default-server weight is inherited");
    assert!(!s2.check, "no-check");
    assert!(!s2.send_proxy, "no-send-proxy");
    assert!(!s2.send_proxy_v2, "no-send-proxy-v2");
    assert!(!s2.backup, "no-backup");
    assert_eq!(s2.weight, Some(7));
    assert!(s1.check_send_proxy, "check-send-proxy is inherited");
    assert!(!s2.check_send_proxy, "no-check-send-proxy clears the inherited setting");
}

#[test]
fn resolvers_naming_a_missing_section_is_refused_as_haproxy_refuses_it() {
    // Measured with HAProxy 3.5-dev8 (`haproxy -c`): on a `server` line the alert is
    // "backend 'b', server 's1': unable to find required resolvers 'r1'", status 1. On a
    // `default-server` line with a section present it loads.
    let defaults = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";
    let cases = [
        format!("{defaults}backend b\n  server s1 127.0.0.1:8080 resolvers r1\n"),
        format!("{defaults}backend b\n  default-server resolvers r1\n  server s1 127.0.0.1:8080\n"),
    ];
    for cfg in &cases {
        let e = parse_str(cfg).expect_err("a missing resolvers section must be refused");
        assert!(
            e.message.contains("unable to find required resolvers 'r1'"),
            "wrong message: {}",
            e.message
        );
    }
}

/// `max-reuse` reads its argument as `atoi` does (`srv_parse_max_reuse`): a sign first,
/// digits up to the first other byte, nothing (0) for text that is not a number; any negative
/// value is no limit (-1, the default).
#[test]
fn max_reuse_reads_its_argument_as_atoi() {
    let reuse = |arg: &str| {
        let cfg = server_line(&format!("max-reuse {arg}")).expect("parses");
        cfg.backends[0].servers[0].pool.as_ref().map_or(-1, |p| p.max_reuse)
    };
    assert_eq!(reuse("10"), 10);
    assert_eq!(reuse("+3"), 3);
    assert_eq!(reuse("7x"), 7);
    assert_eq!(reuse("abc"), 0);
    assert!(reuse("-1") < 0 && reuse("-5") < 0, "a negative value is no limit");
}

#[test]
fn socks4_default_server_and_literal_proxy_validation() {
    let cfg = parse_str(&format!(
        "{DEFAULTS}backend b\n  default-server socks4 127.0.0.1:1080 check-via-socks4\n  \
         server s1 127.0.0.1:8080\n  server s2 127.0.0.1:8081 socks4 127.0.0.1:1081\n"
    ))
    .expect("default-server socks4 inherits");
    let extras = &cfg.backends[0].server_extras;
    assert_eq!(extras.socks4, vec![
        (0, "127.0.0.1:1080".parse().unwrap()),
        (1, "127.0.0.1:1081".parse().unwrap()),
    ]);
    assert_eq!(extras.check_via_socks4, vec![0, 1]);

    // A name that cannot be resolved is refused (`PA_O_RESOLVE`); a datagram prefix is
    // refused (`PA_O_STREAM`). Both keep the `'socks4'` keyword in their message.
    let bad = format!("{DEFAULTS}backend b\n  server s1 127.0.0.1:8080 socks4 quic+127.0.0.1:1080\n");
    let err = parse_str(&bad).expect_err(&bad);
    assert!(err.message.contains("'socks4'"), "{bad}: {}", err.message);
    let bad = format!("{DEFAULTS}backend b\n  server s1 127.0.0.1:8080 socks4 udp@127.0.0.1:1080\n");
    let err = parse_str(&bad).expect_err(&bad);
    assert!(err.message.contains("stream-type"), "{bad}: {}", err.message);
    // An unresolvable name is refused (`PA_O_RESOLVE`).
    let bad = format!("{DEFAULTS}backend b\n  server s1 127.0.0.1:8080 socks4 nosuch.invalid:1080\n");
    let err = parse_str(&bad).expect_err(&bad);
    assert!(err.message.contains("invalid address: 'nosuch.invalid'"), "{bad}: {}", err.message);

    // A name that resolves is accepted, on the server line and on `default-server`.
    let cfg = parse_str(&format!(
        "{DEFAULTS}backend b\n  server s1 127.0.0.1:8080 socks4 ipv4@localhost:1080\n"
    ))
    .expect("an ipv4@localhost socks4 proxy loads");
    assert_eq!(cfg.backends[0].server_extras.socks4, vec![
        (0, "127.0.0.1:1080".parse().unwrap()),
    ]);
    let cfg = parse_str(&format!(
        "{DEFAULTS}backend b\n  default-server socks4 localhost:1080\n  server s1 127.0.0.1:8080\n"
    ))
    .expect("a localhost socks4 proxy loads");
    assert_eq!(cfg.backends[0].server_extras.socks4.len(), 1);
    assert_eq!(cfg.backends[0].server_extras.socks4[0].1.port(), 1080);
}

/// `socks4` takes `str2sa_range` with `PA_O_PORT_MAND` (`srv_parse_socks4`): the proxy's
/// port must be written and not 0. HAProxy 3.5-dev11, on `server s1 127.0.0.1:8080 <kw>` (it
/// names the server `b/s1`, Alcyon `s1`, as for every server keyword):
///
///     socks4 stream+     -> 'server b/s1' : 'socks4 stream+' : missing port specification in 'stream+'.
///     socks4 127.0.0.1:  -> 'server b/s1' : 'socks4 127.0.0.1:' : missing port specification in '127.0.0.1:'.
///     socks4 127.0.0.1:0 -> 'server b/s1' : 'socks4 127.0.0.1:0' : invalid port '0'.
///     socks4 :1080, socks4 stream+:1080 -> valid
#[test]
fn socks4_port_is_mandatory_and_not_zero() {
    for (arg, want) in [
        ("stream+", "'socks4 stream+' : missing port specification in 'stream+'."),
        ("127.0.0.1:", "'socks4 127.0.0.1:' : missing port specification in '127.0.0.1:'."),
        ("127.0.0.1:0", "'socks4 127.0.0.1:0' : invalid port '0'."),
    ] {
        let err = server_line(&format!("socks4 {arg}")).expect_err(arg);
        assert!(err.message.contains(want), "socks4 {arg}: {}", err.message);
        // `default-server` takes the same parse.
        assert!(default_server_line(&format!("socks4 {arg}")).is_err(), "default-server socks4 {arg}");
    }
    for arg in [":1080", "stream+:1080"] {
        server_line(&format!("socks4 {arg}")).unwrap_or_else(|e| panic!("socks4 {arg}: {}", e.message));
    }
}

/// `server ... http-hardening <name>` (new in 3.5.0, slice 3): the profile index is kept
/// sparsely in `server_extras`, inherited from `default-server`, and `auto` is refused on
/// a server (it only means something on a bind, from the client address).
#[test]
fn server_http_hardening() {
    let cfg = server_line("http-hardening untrusted").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), Some(0));
    let cfg = server_line("http-hardening basic-web").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), Some(2));
    let cfg = default_server_line("http-hardening trusted").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), Some(1));
    // The server's own keyword overrides the inherited one.
    let cfg = parse_str("defaults\n  mode http\nbackend b\n  default-server http-hardening untrusted\n  server s1 127.0.0.1:8080 http-hardening basic-web\n").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), Some(2));
    // No keyword anywhere: nothing stored.
    let cfg = server_line("").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), None);
    // `auto` is accepted and keeps the profile unset (backend connections
    // resolve to `trusted`), on a server and on `default-server` alike.
    let cfg = server_line("http-hardening auto").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), None);
    let cfg = default_server_line("http-hardening auto").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), None);
    // An explicit server `auto` overrides an inherited `default-server` profile.
    let cfg = parse_str("defaults\n  mode http\nbackend b\n  default-server http-hardening untrusted\n  server s1 127.0.0.1:8080 http-hardening auto\n").unwrap();
    assert_eq!(cfg.backends[0].server_extras.http_hardening(0), None);
    // Unknown names are refused.
    assert!(server_line("http-hardening nosuch").is_err());
}
