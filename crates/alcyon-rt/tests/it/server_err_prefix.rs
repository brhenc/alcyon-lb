// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The errors of `server`, `default-server` and `server-template` lines, word for word.
//!
//! Measured on `haproxy` 3.6-dev1 with `-c -f`.
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`.

use std::path::Path;
use std::process::Command;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `<bin> -c -f <cfg>`: the exit code and stderr.
fn check(dir: &Path, cfg: &str) -> (i32, String) {
    let path = dir.join("cfg.txt");
    std::fs::write(&path, cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("run");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// A line (or two, with `|`) from line 2 of a backend on, and the line and text of the first alert.
const ROWS: &[(&str, &str)] = &[
    ("server", "4 : 'server' expects <name> and <addr>[:<port>] as arguments."),
    ("server s", "4 : 'server' expects <name> and <addr>[:<port>] as arguments."),
    ("server s/x 127.0.0.1:1", "4 : character '/' is not permitted in server name 's/x'."),
    ("server s 127.0.0.1:abc", "4 : 'server b/s' : invalid character 'a' in port number 'abc' in '127.0.0.1:abc'"),
    ("server s 127.0.0.1:99999", "4 : 'server b/s' : invalid port '99999'"),
    ("server s 127.0.0.1:1 bogus", "4 : 'server b/s' : unknown keyword 'bogus'."),
    ("server s 127.0.0.1:1 weight 300", "4 : 'server b/s' : weight of server s is not within 0 and 256 (300).."),
    ("server s 127.0.0.1:1 id 0", "4 : 'server b/s' : 'id' : custom id has to be between 1 and 4294967295.."),
    ("server s 127.0.0.1:1 id", "4 : 'server b/s' : 'id' : expects an integer argument."),
    ("server s 127.0.0.1:1 observe bogus", "4 : 'server b/s' : 'observe' expects one of 'none', 'layer4', 'layer7' but got 'bogus'."),
    ("server s 127.0.0.1:1 observe", "4 : 'server b/s' : 'observe' expects <mode> as argument.."),
    ("server s 127.0.0.1:1 log-proto bogus", "4 : 'server b/s' : 'log-proto' expects one of 'legacy' or 'octet-count' but got 'bogus'."),
    ("server s 127.0.0.1:1 log-bufsize x", "4 : 'server b/s' : log-bufsize has to be > 0.."),
    ("server s 127.0.0.1:1 on-error bogus", "4 : 'server b/s' : 'on-error' expects one of 'fastinter', 'fail-check', 'sudden-death' or 'mark-down' but got 'bogus'."),
    ("server s 127.0.0.1:1 on-marked-down bogus", "4 : 'server b/s' : 'on-marked-down' expects 'shutdown-sessions' but got 'bogus'."),
    ("server s 127.0.0.1:1 inter", "4 : 'server b/s' : 'inter' expects a delay as argument.."),
    ("server s 127.0.0.1:1 inter abc", "4 : 'server b/s' : unexpected character 'a' in 'agent-inter' argument of server s.."),
    ("server s 127.0.0.1:1 rise 0", "4 : 'server b/s' : 'rise' has to be > 0.."),
    ("server s 127.0.0.1:1 fall 0", "4 : 'server b/s' : 'fall' has to be > 0.."),
    ("server s 127.0.0.1:1 source", "4 : 'server b/s' : 'source' expects <addr>[:<port>[-<port>]], and optionally 'usesrc' <addr>, and 'interface' <name> as argument.."),
    ("server s 127.0.0.1:1 cookie", "4 : 'server b/s' : 'cookie' expects <value> as argument.."),
    ("server s 127.0.0.1:1 slowstart abc", "4 : 'server b/s' : unexpected character 'a' in 'slowstart' argument of server s.."),
    ("server s 127.0.0.1:1 track", "4 : 'server b/s' : 'track' expects [<proxy>/]<server> as argument.."),
    ("server s 127.0.0.1:1 init-addr foo", "4 : 'server b/s' : 'init-addr' : unknown init-addr method 'foo', supported methods are 'libc', 'last', 'none'.."),
    ("server s 127.0.0.1:1 init-state foo", "4 : 'server b/s' : 'init-state' expects one of 'none', 'fully-up', 'up', 'down', or 'fully-down' but got 'foo'."),
    ("server s 127.0.0.1:1 resolve-prefer ipv5", "4 : 'server b/s' : 'resolve-prefer' expects either ipv4 or ipv6 as argument.."),
    ("server s 127.0.0.1:1 resolve-net foo", "4 : 'server b/s' : 'resolve-net' invalid network 'foo'.."),
    ("server s 127.0.0.1:1 resolve-opts bar", "4 : 'server b/s' : 'resolve-opts' : unknown resolve-opts option 'bar', supported methods are 'allow-dup-ip', 'ignore-weight', and 'prevent-dup-ip'.."),
    ("server s 127.0.0.1:1 ws h9", "4 : 'server b/s' : 'ws' has to be 'auto', 'h1' or 'h2'."),
    ("server s 127.0.0.1:1 proto bogus", "4 : 'server b/s' : 'proto' :  unknown MUX protocol 'bogus'."),
    ("server s 127.0.0.1:1 check-proto bogus", "4 : 'server b/s' : 'check-proto' :  unknown MUX protocol 'bogus'."),
    ("server s 127.0.0.1:1 ssl verify bogus", "4 : 'server b/s' : 'verify' : unknown verify method 'bogus', only 'none' and 'required' are supported."),
    ("server s 127.0.0.1:1 ssl ssl-min-ver bogus", "4 : 'server b/s' : 'bogus' : unknown ssl/tls version."),
    ("server s 127.0.0.1:1 ssl alpn", "4 : 'server b/s' : 'alpn' : missing the comma-delimited ALPN protocol suite."),
    ("server s 127.0.0.1:1 pool-purge-delay x", "4 : 'server b/s' : unexpected character 'x' in argument to <pool-purge-delay>.."),
    ("server s 127.0.0.1:1 max-reuse", "4 : 'server b/s' : 'max-reuse' expects <value> as argument.."),
    ("server s 127.0.0.1:1 error-limit 0", "4 : 'server b/s' : error-limit has to be > 0.."),
    ("server s 127.0.0.1:1 addr", "4 : 'server b/s' : 'addr' expects <ipv4|ipv6> as argument.."),
    ("server s 127.0.0.1:1 agent-send", "4 : 'server b/s' : 'agent-send' expects a string as argument.."),
    ("server s 127.0.0.1:1 tcp-ut x", "4 : 'server b/s' : 'tcp-ut' : expects a positive delay in milliseconds."),
    ("server s 127.0.0.1:1 cc", "4 : 'server b/s' : 'cc' : missing TCP congestion control algorithm."),
    ("server s 127.0.0.1:1 tfo x", "4 : 'server b/s' : unknown keyword 'x'."),
    ("server s 127.0.0.1:1 send-proxy-v2 proxy-v2-options foo", "4 : 'server b/s' : 'foo' : proxy v2 option not implemented."),
    ("server s 127.0.0.1:1 socks4 x", "4 : 'server b/s' : 'socks4 x' : missing port specification in 'x'."),
    ("server s 127.0.0.1:1 hash-key foo", "4 : 'server b/s' : 'hash-key' has to be 'id', 'id32', 'guid', 'addr', or 'addr-port'."),
    ("server s 127.0.0.1:1 guid", "4 : 'server b/s' : 'guid' : expects an argument."),
    ("server s 127.0.0.1:1 redir", "4 : 'server b/s' : 'redir' expects <prefix> as argument.."),
    ("default-server weight 300", "4 : weight of server (null) is not within 0 and 256 (300).."),
    ("default-server observe bogus", "4 : 'observe' expects one of 'none', 'layer4', 'layer7' but got 'bogus'."),
    ("default-server bogus", "4 : unknown keyword 'bogus'. Hint: no address was expected for this server."),
    ("default-server inter abc", "4 : unexpected character 'a' in 'agent-inter' argument of server (null).."),
    ("default-server ssl verify bogus", "4 : 'verify' : unknown verify method 'bogus', only 'none' and 'required' are supported."),
    ("server-template", "4 : 'server-template' expects <prefix> <nb | range> <addr>[:<port>] as arguments."),
    ("server-template s", "4 : 'server-template' expects <prefix> <nb | range> <addr>[:<port>] as arguments."),
    ("server-template s 0 127.0.0.1:1", "4 : Wrong server-template number or range arg '0'."),
    ("server-template s 2-1 127.0.0.1:1", "4 : Wrong server-template number or range arg '2-1'."),
    ("server-template s 1-2 127.0.0.1:1 bogus", "4 : 'server-template b/s' : unknown keyword 'bogus'."),
    ("server-template s 1-2 127.0.0.1:1 observe bogus", "4 : 'server-template b/s' : 'observe' expects one of 'none', 'layer4', 'layer7' but got 'bogus'."),
    ("server s 127.0.0.1:1|server s 127.0.0.1:2", "5 : 'server b/s' : another server named 's' was already defined at line 4, please use a distinct name."),
    ("server s 127.0.0.1:1 id 5|server t 127.0.0.1:1 id 5", "5 : 'server b/t' : 'id' : custom id 5 already used at F:4 ('server s')."),
    ("server s1 127.0.0.1:1|server-template s 1-2 127.0.0.1:1", "5 : 'server-template b/s' : another server named 's1' was already defined at line 4, please use a distinct name."),
];

/// Every refusal names the place without the word `parsing`, then `'server <proxy>/<name>'` (or
/// `'server-template <proxy>/<prefix>'`; nothing on a `default-server` line), then the text.
#[test]
fn a_server_line_is_refused_in_haproxys_words() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("cfg.txt").display().to_string();
    let mut wrong = String::new();
    // `tcp-ut`, `tfo` and `cc` are refused as words where the system has no such option.
    let rows = ROWS.iter().filter(|(lines, _)| cfg!(target_os = "linux") || ![":1 tcp-ut", ":1 tfo", ":1 cc"].iter().any(|w| lines.contains(w)));
    for (lines, want) in rows {
        let (code, err) = check(dir.path(), &format!("backend b\n timeout connect 1s\n timeout server 1s\n {}\n", lines.replace('|', "\n ")));
        let alerts: Vec<&str> = err.lines().filter(|l| l.contains("[ALERT]")).filter_map(|l| l.split_once(") : ").map(|(_, t)| t)).collect();
        let (line, text) = want.split_once(' ').unwrap();
        let first = format!("config : [{path}:{line}] {}", text.replace("F:", &format!("{path}:")));
        let last = [format!("config : Error(s) found in configuration file : {path}"), "config : Fatal errors found in configuration.".to_string()];
        if code != 1 || alerts != [first.as_str(), &last[0], &last[1]] {
            let _ = std::fmt::Write::write_fmt(&mut wrong, format_args!("{lines}\n  want {first}\n  got  {code} {alerts:?}\n"));
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// The proxy is named in a `listen` section too.
#[test]
fn a_listen_section_is_named() {
    let dir = tempfile::TempDir::new().unwrap();
    let (code, err) = check(dir.path(), "listen l\n  bind 127.0.0.1:12345\n  server s 127.0.0.1:1 bogus\n");
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("cfg.txt:3] : 'server l/s' : unknown keyword 'bogus'."), "{err}");
}
