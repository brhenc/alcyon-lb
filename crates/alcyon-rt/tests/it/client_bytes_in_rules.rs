// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T694: what a client writes stays data in the rules. A back-reference in a `replace-*`
//! replacement comes from the configuration only, a lone quote does not hide the header values
//! after it, a sample taken from raw bytes has no NUL, and `ungrpc` reads messages from their
//! own start.
//!
//! Every expected answer was measured on `HAProxy 3.6-dev1-c28e778eb` on 2026-12-24;
//! `T694_ORACLE=/path/to/haproxy` runs these tests on it.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Proxy(Child, std::path::PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_file(&self.1);
    }
}

fn start(tag: &str, cfg: &str, addrs: &[SocketAddr]) -> Proxy {
    let path = std::env::temp_dir().join(format!("t694-{tag}-{}.cfg", std::process::id()));
    let head = "defaults\n  mode http\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n";
    std::fs::write(&path, format!("{head}{cfg}")).unwrap();
    let bin = std::env::var("T694_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").into());
    let child = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let proxy = Proxy(child, path);
    for a in addrs {
        assert!(common::wait_listening(*a), "nothing listens on {a}");
    }
    proxy
}

/// Sends `req` on a new connection and reads to the end.
fn exchange(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    s.write_all(req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

/// The status of an answer and its `x-got` headers, joined by `|`.
fn answer(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or("");
    let mut out = head.split(' ').nth(1).unwrap_or("none").to_string();
    for l in head.lines() {
        if let Some(v) = l.strip_prefix("x-got: ") {
            let _ = write!(out, "|{v}");
        }
    }
    out
}

fn get(addr: SocketAddr, target: &str, headers: &str) -> String {
    answer(&exchange(addr, format!("GET {target} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n{headers}\r\n").as_bytes()))
}

/// Compares every row and reports all that differ.
fn check(rows: impl IntoIterator<Item = (String, String, String)>) {
    let bad: Vec<String> = rows.into_iter().filter(|(_, got, want)| got != want).map(|(what, got, want)| format!("{what}: got {got}, want {want}")).collect();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The rule, the request headers after `i: <sample>` and `h: <value>`, and the answer: the status
/// and what the rule left in `h`.
const HEADER_ROWS: &[(&str, &str, &str, &str)] = &[
    // The references of the configuration.
    (r"replace-header h (.*)-(.*) \2+%[req.hdr(i)]", "A", "a-b", "200|<b+A>"),
    (r"replace-value h (.*)-(.*) \2+%[req.hdr(i)]", "A", "a-b, c-d", "200|<b+A,d+A>"),
    // One a sample adds, whatever the header is.
    (r"replace-header h (.*)-(.*) \2+%[req.hdr(i)]", r"\1", "a-b", "500"),
    (r"replace-value h (.*)-(.*) \2+%[req.hdr(i)]", r"\1", "a-b, c-d", "500"),
    (r"replace-header h (.*)-(.*) \2+%[req.hdr(i)]", r"\1", "nomatch", "500"),
    (r"replace-header h (.*)-(.*) \2+%[req.hdr(i)]", r"\1", "", "500"),
    (r"replace-header h (.*)-(.*) \2+%[req.hdr(i)]", r"\\1", "a-b", "500"),
    // One made of a sample's backslash and the configuration's digit, and the reverse.
    (r"replace-header h (.*) %[req.hdr(i)]1", r"A\", "orig", "500"),
    (r"replace-header h (.*) \%[req.hdr(i)]", "1", "orig", "500"),
    // A backslash before anything else is only a backslash.
    (r"replace-header h (.*) %[req.hdr(i)]\1", r"A\", "orig", r"200|<A\orig>"),
    (r"replace-header h (.*) <%[req.hdr(i)]>", r"\x41\.\q\", "orig", r"200|<<\x41\.\q\>>"),
    (r"replace-header h (.*) '<\x41\.\q\x4>\'", "A", "orig", r"200|<<\x41\.\q\x4>\>"),
    // A group that took no part gives nothing; one that is not there either.
    (r"replace-header h (a)?(.*) [\1\2\9]", "A", "b", "200|<[b]>"),
    // The result never has a line break.
    ("replace-header h (.*) \"\\1\\n\"", "A", "orig", "500"),
    ("replace-value h (.*) \"\\1\\r\"", "A", "orig", "500"),
];

#[test]
fn a_back_reference_of_a_header_rule_comes_from_the_configuration() {
    for soft in [false, true] {
        let (fe, be) = (common::reserve_addr(), common::reserve_addr());
        let mut req = String::new();
        let mut res = String::new();
        let mut after = String::new();
        for (n, (rule, ..)) in HEADER_ROWS.iter().enumerate() {
            let _ = writeln!(req, "  http-request {rule} if {{ path /req{n} }}");
            let rule = rule.replace("req.hdr", "res.hdr");
            let _ = writeln!(res, "  http-response {rule} if {{ var(txn.p) -m str /res{n} }}");
            let _ = writeln!(after, "  http-after-response {rule} if {{ var(txn.p) -m str /aft{n} }}");
        }
        let mode = |list: &str| if soft { format!("  {list} strict-mode off\n") } else { String::new() };
        // The frontend rewrites the request, and the response that the second frontend makes of
        // the same two headers.
        let cfg = format!(
            "frontend f\n  bind {fe}\n  http-request set-var(txn.p) path\n{}{}{}{req}{res}{after}  http-request return status 200 hdr x-got \"<%[req.fhdr(h)]>\" if {{ path_beg /req }}\n\
             \x20 http-response set-header x-got \"<%[res.fhdr(h)]>\" if {{ var(txn.p) -m beg /res }}\n  http-after-response set-header x-got \"<%[res.fhdr(h)]>\" if {{ var(txn.p) -m beg /aft }} {{ status 200 }}\n  default_backend b\n\
             backend b\n  server s {be}\nfrontend g\n  bind {be}\n  http-request return status 200 hdr h \"%[req.fhdr(h)]\" hdr i \"%[req.fhdr(i)]\" if {{ req.fhdr(h) -m found }}\n  http-request return status 200 hdr i \"%[req.fhdr(i)]\"\n",
            mode("http-request"),
            mode("http-response"),
            mode("http-after-response"),
        );
        let _proxy = start(if soft { "hdrsoft" } else { "hdr" }, &cfg, &[fe, be]);
        let mut rows = Vec::new();
        for (n, (rule, i, h, want)) in HEADER_ROWS.iter().enumerate() {
            let mut headers = format!("i: {i}\r\n");
            if !h.is_empty() {
                let _ = write!(headers, "h: {h}\r\n");
            }
            for at in ["req", "res", "aft"] {
                // Without strict mode the value stays as it was.
                let want = if soft && *want == "500" { format!("200|<{h}>") } else { (*want).to_string() };
                let got = get(fe, &format!("/{at}{n}"), &headers);
                rows.push((format!("{at} {rule} with {i} on {h:?}, soft {soft}"), got, want));
            }
        }
        check(rows);
    }
}

#[test]
fn a_back_reference_of_a_target_rule_comes_from_the_configuration() {
    /// The rule, the target after `/<n>/`, the sample, the answer: the status and the target after it.
    const ROWS: &[(&str, &str, &str, &str)] = &[
        (r"replace-uri ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "a-b", "A", "200|/b+A"),
        (r"replace-path ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "a-b?q", "A", "200|/b+A?q"),
        (r"replace-pathq ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "a-b?q", "A", "200|/b?q+A"),
        (r"replace-uri ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "a-b", r"\1", "500"),
        (r"replace-path ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "a-b", r"\1", "500"),
        (r"replace-pathq ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "a-b", r"\1", "500"),
        // Refused before the regex is tried.
        (r"replace-uri ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "ab", r"\1", "500"),
        (r"replace-uri ^/(\d+)/(.*)-(.*) /\3+%[req.hdr(i)]", "ab", "A", "200|/7/ab"),
        (r"replace-path ^/(\d+)/(.*) /%[req.hdr(i)]\2", "ab", r"A\", r"200|/A\ab"),
        (r"replace-path ^/(\d+)/(.*) '/\x41\2'", "ab", "A", r"200|/\x41ab"),
        ("replace-path ^/(\\d+)/(.*) \"/\\2\\n\"", "ab", "A", "500"),
    ];
    for soft in [false, true] {
        let fe = common::reserve_addr();
        let mut rules = String::new();
        for (n, (rule, ..)) in ROWS.iter().enumerate() {
            let _ = writeln!(rules, "  http-request {rule} if {{ var(txn.p) -m beg /{n}/ }}");
        }
        let mode = if soft { "  http-request strict-mode off\n" } else { "" };
        let cfg = format!("frontend f\n  bind {fe}\n  http-request set-var(txn.p) path\n{mode}{rules}  http-request return status 200 hdr x-got \"%[url]\"\n");
        let _proxy = start(if soft { "urisoft" } else { "uri" }, &cfg, &[fe]);
        check(ROWS.iter().enumerate().map(|(n, (rule, target, i, want))| {
            let target = format!("/{n}/{target}");
            let want = if soft && *want == "500" { format!("200|{target}") } else { (*want).to_string() };
            (format!("{rule} with {i} on {target}, soft {soft}"), get(fe, &target, &format!("i: {i}\r\n")), want)
        }));
    }
}

/// The value of a header, and what the sample fetches give: the count, the first three values and
/// the last one.
#[test]
fn a_lone_quote_does_not_hide_the_values_after_it() {
    const ROWS: &[(&str, &str)] = &[
        (r#"1.2.3.4, ", 5.6.7.8"#, r#"3 <1.2.3.4> <"> <5.6.7.8> <5.6.7.8>"#),
        (r#"1.2.3.4", 5.6.7.8"#, r#"2 <1.2.3.4"> <5.6.7.8> <> <5.6.7.8>"#),
        (r#""a, b", c"#, r#"2 <"a, b"> <c> <> <c>"#),
        (r#"a", b", c", d"#, r#"3 <a", b"> <c"> <d> <d>"#),
        (r#""a\", b"#, r#"2 <"a\"> <b> <> <b>"#),
        (r"1.2.3.4\, 5.6.7.8", r"2 <1.2.3.4\> <5.6.7.8> <> <5.6.7.8>"),
        (r#"1.2.3.4\", 5.6.7.8"#, r#"2 <1.2.3.4\"> <5.6.7.8> <> <5.6.7.8>"#),
        (r#""1.2.3.4\, 5.6.7.8"#, r#"2 <"1.2.3.4\> <5.6.7.8> <> <5.6.7.8>"#),
        // The end is inside an escape: the quote is alone all the same.
        (r#""a, b\"#, r#"2 <"a> <b\> <> <b\>"#),
        // The search starts again after the quote, where the next one may be alone too.
        (r#"a"b\"c, d"#, r#"2 <a"b\"c> <d> <> <d>"#),
    ];
    let fe = common::reserve_addr();
    let cfg = format!(
        "frontend f\n  bind {fe}\n  http-request return status 200 hdr x-got \"%[req.hdr_cnt(h)] <%[req.hdr(h,1)]> <%[req.hdr(h,2)]> <%[req.hdr(h,3)]> <%[req.hdr(h)]>\" hdr x-got \"%[req.hdr_ip(h)]\" if {{ path / }}\n\
         \x20 http-request replace-value h ^(.)(.*)$ [\\1\\2] if {{ path /value }}\n  http-request return status 200 hdr x-got \"%[req.fhdr(h)]\"\n"
    );
    let _proxy = start("quote", &cfg, &[fe]);
    check(ROWS.iter().map(|(h, want)| {
        let ip = if want.ends_with("<5.6.7.8>") { "|5.6.7.8" } else { "" };
        (format!("fetches on {h}"), get(fe, "/", &format!("h: {h}\r\n")), format!("200|{want}{ip}"))
    }));
    check([
        (r#"1.2.3.4", 5.6.7.8"#, r#"200|[1.2.3.4"],[5.6.7.8]"#),
        (r#""a, b", c"#, r#"200|["a, b"],[c]"#),
        (r#""a\", b"#, r#"200|["a\"],[b]"#),
    ]
    .map(|(h, want)| (format!("replace-value on {h}"), get(fe, "/value", &format!("h: {h}\r\n")), want.to_string())));
}

/// `req.hdr_ip` and `res.hdr_ip` read one value of the list, the last one when none is asked for: the
/// address of `X-Forwarded-For` that the nearest proxy wrote, not one the client sent. An ACL tries
/// them all, and passes over what is no address.
#[test]
fn an_address_is_read_from_the_value_asked_for() {
    /// The header lines, then the last, the first, the second and the last but one, and whether an
    /// ACL finds 10.0.0.0/8.
    const ROWS: &[(&str, &str)] = &[
        ("h: 1.1.1.1\r\n", "<1.1.1.1> <1.1.1.1> <> <> no"),
        ("h: 1.1.1.1, 10.2.2.2 , 3.3.3.3\r\n", "<3.3.3.3> <1.1.1.1> <10.2.2.2> <10.2.2.2> yes"),
        ("h: 10.1.1.1\r\nh: 2.2.2.2\r\nh: 3.3.3.3\r\n", "<3.3.3.3> <10.1.1.1> <2.2.2.2> <2.2.2.2> yes"),
        ("h: 1.1.1.1, x\r\n", "<> <1.1.1.1> <> <1.1.1.1> no"),
        ("h: x, 10.1.1.1\r\n", "<10.1.1.1> <> <10.1.1.1> <> yes"),
        ("h: 1.1.1.1:80, 2.2.2.2:, 3.3.3.3:65536\r\n", "<> <1.1.1.1> <> <> no"),
        ("h: [::1], ::2, [::3\r\n", "<> <::1> <::2> <::2> no"),
        ("h: ::1:2]\r\n", "<> <> <> <> no"),
        ("h: 010.001.1.1, 1.1.1, 1.1.1.1.1, 256.1.1.1\r\n", "<> <10.1.1.1> <> <> yes"),
        ("h: 1.1.1., .1.1.1.1, 1..1.1, 1.1.1.1.\r\n", "<> <> <> <> no"),
        ("h: 1.1.1.1 x, 1.1.1.1x, ::ffff:1.2.3.4\r\n", "<::ffff:1.2.3.4> <> <> <> no"),
        ("h: 1.1.1.1, \"2.2.2.2\"\r\n", "<> <1.1.1.1> <> <1.1.1.1> no"),
        ("h:\r\n", "<> <> <> <> no"),
        ("", "<> <> <> <> no"),
    ];
    let (fe, be) = (common::reserve_addr(), common::reserve_addr());
    let got = |dir: &str, acl: &str| format!("\"<%[{dir}.hdr_ip(h)]> <%[{dir}.hdr_ip(h,1)]> <%[{dir}.hdr_ip(h,2)]> <%[{dir}.hdr_ip(h,-2)]> {acl}\"");
    let cfg = format!(
        "frontend f\n  bind {fe}\n  acl ten req.hdr_ip(h) 10.0.0.0/8\n  http-request return status 200 hdr x-got {} if ten {{ path / }}\n  http-request return status 200 hdr x-got {} if {{ path / }}\n\
         \x20 http-response set-header x-got {} if {{ res.hdr_ip(h) 10.0.0.0/8 }}\n  http-response set-header x-got {} unless {{ res.hdr_ip(h) 10.0.0.0/8 }}\n  default_backend b\nbackend b\n  server s {be}\n",
        got("req", "yes"),
        got("req", "no"),
        got("res", "yes"),
        got("res", "no")
    );
    // The server sends the lines it is asked for back.
    let server = std::net::TcpListener::bind(be).unwrap();
    std::thread::spawn(move || {
        for s in server.incoming() {
            let mut s = s.unwrap();
            let mut req = Vec::new();
            let mut b = [0; 4096];
            while !req.ends_with(b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(n @ 1..) => req.extend(&b[..n]),
                    _ => break,
                }
            }
            let text = String::from_utf8_lossy(&req);
            let lines = text.split("\r\n").filter(|l| l.starts_with("h:")).fold(String::new(), |all, l| all + l + "\r\n");
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n{lines}\r\n").as_bytes());
        }
    });
    let _proxy = start("ip", &cfg, &[fe]);
    check(ROWS.iter().flat_map(|(h, want)| ["/", "/res"].map(|path| (format!("{path} {h}"), get(fe, path, h), format!("200|{want}")))));
}

/// The `rfc7239_*` converters read what they are given: `req.hdr` hands over the last value,
/// `req.fhdr` the line, which a comma makes no valid value unless all four parameters are before it.
#[test]
fn a_forwarded_line_is_not_its_last_value() {
    let fe = common::reserve_addr();
    let cfg = format!(
        "frontend f\n  bind {fe}\n  http-request return status 200 hdr x-got \"%[req.fhdr(h),rfc7239_is_valid] <%[req.fhdr(h),rfc7239_field(for)]> %[req.hdr(h),rfc7239_is_valid] <%[req.hdr(h),rfc7239_field(for)]>\"\n"
    );
    let _proxy = start("fwd", &cfg, &[fe]);
    check(
        [
            ("for=1.1.1.1, for=2.2.2.2", "200|0 <> 1 <2.2.2.2>"),
            ("for=1.1.1.1", "200|1 <1.1.1.1> 1 <1.1.1.1>"),
            ("for=1.1.1.1;by=3.3.3.3;host=a;proto=http, for=2.2.2.2", "200|1 <1.1.1.1> 1 <2.2.2.2>"),
            ("for=\"a, for=2.2.2.2", "200|0 <> 1 <2.2.2.2>"),
        ]
        .map(|(h, want)| (h.to_string(), get(fe, "/", &format!("h: {h}\r\n")), want.to_string())),
    );
}

/// The header lists the proxy reads itself: `Connection`, `Upgrade` and `Transfer-Encoding`.
#[test]
fn a_lone_quote_does_not_hide_a_connection_token() {
    let fe = common::reserve_addr();
    let cfg = format!("frontend f\n  bind {fe}\n  http-request return status 200 hdr x-got \"<%[req.fhdr(connection)]> <%[req.fhdr(upgrade)]>\"\n");
    let _proxy = start("conn", &cfg, &[fe]);
    let ask = |headers: &str| {
        let raw = exchange(fe, format!("GET / HTTP/1.1\r\nhost: a\r\n{headers}\r\nGET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n").as_bytes());
        format!("{} {}", String::from_utf8_lossy(&raw).matches("HTTP/1.1 ").count(), answer(&raw))
    };
    check(
        [
            // One answer: the connection was closed after the first.
            ("connection: a\", close\r\n", "1 200|<a\"> <>"),
            ("connection: \"a, close\"\r\n", "2 200|<\"a, close\"> <>"),
            ("connection: \"a, close\r\n", "1 200|<\"a> <>"),
            ("connection: upgrade\r\nupgrade: a\", h2c, b\r\n", "1 200|<upgrade> <a\",b>"),
            ("connection: upgrade\r\nupgrade: \"a, h2c\", b\r\n", "1 200|<upgrade> <\"a, h2c\", b>"),
            ("transfer-encoding: \"a, chunked\"\r\n", "1 400"),
            ("transfer-encoding: \"a, chunked\r\n", "1 422"),
            ("transfer-encoding: a\", chunked\r\n", "1 422"),
        ]
        .map(|(h, want)| (h.to_string(), ask(h), want.to_string())),
    );
}

/// A TLS `ClientHello` with one extension.
fn client_hello(ext_type: u16, ext: &[u8]) -> Vec<u8> {
    let be = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
    let mut body = vec![3, 3];
    body.extend([0x11; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    body.extend(be(ext.len() + 4));
    body.extend(ext_type.to_be_bytes());
    body.extend(be(ext.len()));
    body.extend(ext);
    let mut out = vec![0x16, 3, 1];
    out.extend(be(body.len() + 4));
    out.extend([1, 0]);
    out.extend(be(body.len()));
    out.extend(body);
    out
}

fn sni(name: &[u8]) -> Vec<u8> {
    let len = u8::try_from(name.len()).unwrap();
    client_hello(0, &[&[0, len + 3, 0, 0, len][..], name].concat())
}

fn alpn(names: &[&[u8]]) -> Vec<u8> {
    let list: Vec<u8> = names.iter().flat_map(|n| [&[u8::try_from(n.len()).unwrap()][..], *n].concat()).collect();
    client_hello(16, &[&[0, u8::try_from(list.len()).unwrap()][..], &list].concat())
}

fn rdp(value: &[u8]) -> Vec<u8> {
    let cookie = [b"Cookie: mstshash=", value, b"\r\n"].concat();
    let len = u8::try_from(cookie.len() + 19).unwrap();
    [&[3, 0, 0, len, len - 5, 0xe0, 0, 0, 0, 0, 0][..], &cookie, &[1, 0, 8, 0, 0, 0, 0, 0]].concat()
}

#[test]
fn a_sample_of_raw_bytes_has_no_nul() {
    let (fsni, falpn, frdp, web) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let mut cfg = String::new();
    for (name, addr, fetch) in [("sni", fsni, "req.ssl_sni"), ("alpn", falpn, "req.ssl_alpn"), ("rdp", frdp, "req.rdp_cookie(mstshash)")] {
        // The names that match, by a digit each, end in the port's answer.
        let _ = write!(
            cfg,
            "frontend {name}\n  mode tcp\n  bind {addr}\n  tcp-request inspect-delay 5s\n  tcp-request content set-var(sess.got) {fetch}\n  tcp-request content reject unless {{ {fetch} -m str good }}\n  default_backend b\n"
        );
    }
    let _ = write!(
        cfg,
        "backend b\n  mode tcp\n  server s {web}\nfrontend w\n  bind {web}\n  option http-buffer-request\n  http-request deny deny_status 401 if {{ req.body_param(x) -m str bad }}\n\
         \x20 http-request return status 200 hdr x-got \"<%[req.body_param(x)]> <%[req.body_param(x,i)]>\"\n"
    );
    let _proxy = start("nul", &cfg, &[fsni, falpn, frdp, web]);
    // The bytes go on to the HTTP frontend, which answers 400: an answer is a match.
    let passes = |addr: SocketAddr, hello: &[u8]| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        s.write_all(hello).unwrap();
        let _ = s.shutdown(Shutdown::Write);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        if out.is_empty() { "no" } else { "yes" }.to_string()
    };
    let row = |what: &str, got: String, want: &str| (what.to_string(), got, want.to_string());
    check([
        row("sni", passes(fsni, &sni(b"good")), "yes"),
        row("sni nul", passes(fsni, &sni(b"good\0.evil")), "no"),
        row("alpn", passes(falpn, &alpn(&[b"x", b"good"])), "yes"),
        row("alpn nul", passes(falpn, &alpn(&[b"good\0z"])), "no"),
        row("alpn after a nul", passes(falpn, &alpn(&[b"h2\0z", b"good"])), "yes"),
        row("rdp", passes(frdp, &rdp(b"good")), "yes"),
        row("rdp nul", passes(frdp, &rdp(b"good\0z")), "no"),
    ]);
    let post = |body: &[u8]| {
        let head = format!("POST / HTTP/1.1\r\nhost: a\r\nconnection: close\r\ncontent-length: {}\r\n\r\n", body.len());
        answer(&exchange(web, &[head.as_bytes(), body].concat()))
    };
    check([
        row("param", post(b"x=1&X=2"), "200|<1> <1>"),
        row("param nul", post(b"x=bad\0z"), "200|<> <>"),
        row("param after a nul", post(b"y=0&x=a\0b&x=2"), "200|<2> <2>"),
        row("bad after a nul", post(b"x=a\0b&x=bad"), "401"),
        row("any param is tried", post(b"x=a&x=bad"), "401"),
    ]);
}

#[test]
fn ungrpc_reads_each_message_from_its_start() {
    let fe = common::reserve_addr();
    let cfg = format!(
        "frontend f\n  bind {fe}\n  option http-buffer-request\n  http-request return status 200 hdr x-got \"<%[req.body,ungrpc(1,int64)]> <%[req.body,ungrpc(1),hex]> <%[req.body,ungrpc(4,int64)]>\"\n"
    );
    let _proxy = start("grpc", &cfg, &[fe]);
    // A message whose field 1 is a string that reads as a message itself, then one with 9999.
    let inner: &[u8] = &[0, 0, 0, 0, 10, 0x0a, 8, 0, 0, 0, 0, 3, 8, 0xb9, 0x0a];
    let last: &[u8] = &[0, 0, 0, 0, 3, 8, 0x8f, 0x4e];
    let post = |body: &[u8]| {
        let head = format!("POST / HTTP/1.1\r\nhost: a\r\nconnection: close\r\ncontent-length: {}\r\n\r\n", body.len());
        answer(&exchange(fe, &[head.as_bytes(), body].concat()))
    };
    let flag = |f: u8| [&[f][..], &last[1..], last].concat();
    let row = |what: &str, got: String, want: &str| (what.to_string(), got, want.to_string());
    check([
        row("the second message", post(&[inner, last].concat()), "200|<9999> <000000000308B90A> <>"),
        row("a compressed one is skipped", post(&flag(1)), "200|<9999> <8F4E> <>"),
        row("a flag that is not one", post(&flag(2)), "200|<> <> <>"),
    ]);
}
