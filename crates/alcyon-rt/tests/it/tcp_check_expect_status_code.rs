// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-check expect ... status-code <expr>`: a sample expression evaluated at the check
//! completion (the expect rule that decides pass or failure), stored as the check's code:
//! `check_code` in `show stat` and `code:` in the health-check log when the final status
//! carries a code. Every expectation here was measured on `HAProxy` 3.5-dev11 (2026-11-23,
//! IPv6 localhost, `server s1 [::1]:<srv> id 7 check inter 300 rise 1 fall 1`,
//! `option tcp-check`):
//!
//! ```text
//! expect string OK status-code int(42)          server replies OK\n   L7OK   check_code 42  code: 42
//! expect string OK status-code int(99)          server replies NO\n     L7RSP  check_code "" (no code:)
//! ... int(11) / ... int(22) (two rules)         replies OK\n            L7OK   check_code 22  code: 22
//! expect string OK status-code env(NO_VAR)      replies OK\n            L7OK   check_code 0   code: 0
//! ```
//!
//! Load-time (`-c`):
//!
//! ```text
//! tcp-check expect string OK ! status-code int(1)      [!] not supported with 'status-code'.
//! tcp-check expect string OK status-code               'status-code' expects an expression as argument.
//! tcp-check expect string OK status-code bogus()       error detected while parsing status-code
//!                                                       expression : unknown fetch method 'bogus'.
//! tcp-check expect string OK status-code req.hdr(host) error detected while parsing status-code
//!                                                       expression :  fetch method 'req.hdr(host)'
//!                                                       extracts information from 'HTTP request
//!                                                       headers', none of which is available here.
//! ```

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A fake server: `handler` runs per connection.
fn fake(handler: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { break };
            let h = Arc::clone(&handler);
            thread::spawn(move || h(s));
        }
    });
    addr
}

/// Runs the proxy with `backend b` made of `body`, logging health checks to UDP, and
/// returns the first health-check log line for server `b/s`.
fn check_line(body: &str) -> String {
    check_line_env(body, &[])
}

/// As `check_line`, but with extra variables in the proxy's environment (the `env`
/// sample fetch reads them from the process environment).
fn check_line_env(body: &str, envs: &[(&str, &str)]) -> String {
    let dir = tempfile::TempDir::new().expect("tmp");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode tcp\n  log 127.0.0.1:{} local0\n  option log-health-checks\n  \
         timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n  timeout check 1s\n\
         frontend f\n  bind {front}\n  default_backend b\nbackend b\n{body}\n",
        syslog.local_addr().unwrap().port()
    );
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .envs(envs.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let _p = Proxy(child);
    assert!(common::wait_listening(front), "never listened:\n{cfg}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if line.contains("Health check for server b/s") {
                return line;
            }
        }
    }
    panic!("no health-check log line within 5s for:\n{cfg}");
}

fn tcp_body(srv: SocketAddr, rules: &str, timeout: &str) -> String {
    format!(
        "  timeout check {timeout}\n  option tcp-check\n{rules}\n  server s {srv} check inter 200ms rise 1 fall 1"
    )
}

/// What `alcyon -c` says about a mode-tcp backend made of `body`.
fn check_load(body: &str) -> (Option<i32>, String) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n  \
         timeout check 1s\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n{body}\n"
    );
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("alcyon_tcexpect_{}_{n}.cfg", std::process::id()));
    std::fs::write(&path, &cfg).expect("write config");
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("alcyon -c");
    let _ = std::fs::remove_file(&path);
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

/// The column `col` of the `show stat` row of server `s`, once its first check has
/// finished (or `None` if the column is empty).
fn stat_col(body: &str, col: &str) -> Option<String> {
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let front = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {}\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  \
         timeout server 2s\n  timeout check 1s\nfrontend f\n  bind {front}\n  default_backend b\n\
         backend b\n{}\n",
        sock.display(),
        body
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let _alcyon = Proxy(child);
    let start = Instant::now();
    while !sock.exists() && start.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(sock.exists(), "no stats socket for:\n{cfg}");
    let mut out = String::new();
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(300));
        let mut s = UnixStream::connect(&sock).expect("connect stats");
        s.write_all(b"show stat\n").expect("write");
        out.clear();
        let _ = s.read_to_string(&mut out);
        let Some(row) = out
            .lines()
            .find(|l| l.split(',').nth(1) == Some("s"))
        else {
            continue;
        };
        let header: Vec<&str> = out
            .lines()
            .next()
            .expect("header")
            .trim_start_matches("# ")
            .split(',')
            .collect();
        let vals: Vec<&str> = row.split(',').collect();
        let Some(p) = header.iter().position(|h| *h == "check_status") else {
            continue;
        };
        let Some(v) = vals.get(p) else {
            continue;
        };
        // `* L7OK`: the next check runs, and its code is 0 until it ends (as in HAProxy).
        if !v.is_empty() && !v.starts_with('*') && *v != "L4CON" && *v != "UNK" && *v != "INI" && *v != "START" && *v != "CHECKED" {
            break;
        }
    }
    let header: Vec<&str> = out
        .lines()
        .next()
        .expect("header")
        .trim_start_matches("# ")
        .split(',')
        .collect();
    let row: Vec<&str> = out
        .lines()
        .find(|l| l.split(',').nth(1) == Some("s"))
        .expect("server row")
        .split(',')
        .collect();
    let p = header.iter().position(|h| *h == col).unwrap_or_else(|| panic!("no {col} column"));
    row.get(p).map(|v| v.to_string()).filter(|v| !v.is_empty())
}

// ---- load -----------------------------------------------------------------------------

/// The `[!]` form: a `!` (alone) directly before the keyword.
/// (Re-listed for the updated message: the oracle frames every expect error as
/// `'tcp-check expect' : ...`.)
#[test]
fn a_status_code_after_a_negated_pattern_is_refused_with_the_directive_frame() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK ! status-code int(1)\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("'tcp-check expect' : [!] not supported with 'status-code'."),
        "{text}"
    );
}

/// `status-code <expr>` is accepted (`HAProxy` 3.5-dev11 loads it; the base refused it).
#[test]
fn a_status_code_expression_is_accepted_at_load() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code int(42)\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(0), "{text}");
}

/// A `status-code` with no expression at the end of the line.
#[test]
fn a_status_code_without_an_expression_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("'tcp-check expect' : 'status-code' expects an expression as argument."),
        "{text}"
    );
}

/// The `[!]` form: a `!` (alone) directly before the keyword.
#[test]
fn a_status_code_after_a_negated_pattern_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK ! status-code int(1)\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("[!] not supported with 'status-code'."), "{text}");
}

/// A fetch that does not exist at all.
#[test]
fn an_unknown_status_code_fetch_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code bogus()\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("error detected while parsing status-code expression : unknown fetch method 'bogus'."),
        "{text}"
    );
}

/// A fetch that exists but `SMP_VAL_BE_CHK_RUL` does not admit here: it extracts request
/// information. Measured on the oracle (`status-code req.hdr(host)`).
#[test]
fn a_request_side_status_code_fetch_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code req.hdr(host)\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains(
            "error detected while parsing status-code expression :  fetch method 'req.hdr(host)' \
             extracts information from 'HTTP request headers', none of which is available here."
        ),
        "{text}"
    );
}

// ---- runtime --------------------------------------------------------------------------

/// The server says OK at once and then holds the connection.
fn says_ok_then_holds(mut s: TcpStream) {
    let _ = s.write_all(b"OK\n");
    thread::sleep(Duration::from_millis(800));
}

/// The server says NO and closes: the rule is conclusive at the end of the response.
fn says_no_then_closes(mut s: TcpStream) {
    let _ = s.write_all(b"NO\n");
    thread::sleep(Duration::from_millis(100));
}

/// Row 1: the passing expect rule's expression becomes the code.
#[test]
fn a_passing_expect_rule_sets_the_code() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(&tcp_body(
        srv,
        "  tcp-check expect string OK status-code int(42)",
        "300ms",
    ));
    for part in [
        "succeeded, reason: Layer7 check passed",
        "code: 42",
        "info: \"(tcp-check)\"",
    ] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
}

/// Row 2: a failed rule still evaluates its expression, but `L7RSP` does not carry a
/// code, so neither the log nor `show stat` show one.
#[test]
fn a_failed_rule_omits_the_code_from_the_log() {
    let srv = fake(says_no_then_closes);
    let line = check_line(&tcp_body(
        srv,
        "  tcp-check expect string OK status-code int(99)",
        "300ms",
    ));
    for part in [
        "failed, reason: Layer7 invalid response",
        "TCPCHK did not match content 'OK' at step 1",
    ] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
    assert!(!line.contains("code:"), "L7RSP must not carry a code:\n{line}");
}

/// Row 3: with several passing rules, the last one's expression wins.
#[test]
fn the_last_passing_rule_wins() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(&tcp_body(
        srv,
        "  tcp-check expect string OK status-code int(11)\n  \
         tcp-check expect string OK status-code int(22)",
        "300ms",
    ));
    for part in ["succeeded, reason: Layer7 check passed", "code: 22"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
    assert!(!line.contains("code: 11"), "the earlier rule must not win:\n{line}");
}

/// Row 4: an expression that gives no sample leaves the code at 0.
#[test]
fn an_empty_status_code_expression_is_zero() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(&tcp_body(
        srv,
        "  tcp-check expect string OK status-code env(NO_VAR)",
        "300ms",
    ));
    for part in ["succeeded, reason: Layer7 check passed", "code: 0"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
}

/// Row 1 again, through `show stat`: the `check_code` column.
#[test]
fn show_stat_reports_the_check_code() {
    let srv = fake(says_ok_then_holds);
    let body = tcp_body(
        srv,
        "  tcp-check expect string OK status-code int(42)",
        "300ms",
    );
    assert_eq!(stat_col(&body, "check_status").as_deref(), Some("L7OK"));
    assert_eq!(stat_col(&body, "check_code").as_deref(), Some("42"));
}

// ---- `!` handling, `short` wrap, and the source refusal ------------------------------

/// A trailing bare `!`: the oracle rescans the argument terminator as an unknown keyword.
/// The message ends in `..`: the unknown-keyword text already carries a period and the
/// `'tcp-check expect' : %s.` wrapper adds the last one.
#[test]
fn a_trailing_bare_negation_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK !\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("'tcp-check expect' : 'only supports min-recv, '[!]binary', '[!]string', '[!]rstring', '[!]string-lf''[!]rbinary', '[!]binary-lf' or comment but got '' as argument.."),
        "{text}"
    );
}

/// A `!` before the pattern *type* does not keep `status-code` refused: the oracle's
/// `in_pattern` flag is per-iteration, so this loads (measured exit 0).
#[test]
fn a_status_code_after_a_negated_type_is_accepted() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect !string OK status-code int(1)\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(0), "{text}");
}

/// `check->code` is a `short` in the oracle: the value wraps into the low 16 bits, so
/// `int(70000)` stores 4464 (70000 mod 65536).
#[test]
fn an_out_of_range_status_code_wraps_to_the_low_16_bits() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(
        &tcp_body(srv, "  tcp-check expect string OK status-code int(70000)", "300ms"),
    );
    for part in ["succeeded, reason: Layer7 check passed", "code: 4464"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
    let body = tcp_body(srv, "  tcp-check expect string OK status-code int(70000)", "300ms");
    assert_eq!(stat_col(&body, "check_code").as_deref(), Some("4464"));
}

/// A negative value is stored two's-complement in the `short`: the health-check log
/// prints it signed (`code: -5`), `show stat` prints the same 16 bits promoted to an
/// unsigned 32-bit value (4294967291).
#[test]
fn a_negative_status_code_is_stored_twos_complement() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(
        &tcp_body(srv, "  tcp-check expect string OK status-code int(-5)", "300ms"),
    );
    for part in ["succeeded, reason: Layer7 check passed", "code: -5"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
    let body = tcp_body(srv, "  tcp-check expect string OK status-code int(-5)", "300ms");
    assert_eq!(stat_col(&body, "check_code").as_deref(), Some("4294967291"));
}

/// A non-integer sample is cast through a string, as the oracle's two-step cast does:
/// `str(77)` is the string "77" and becomes the code 77.
#[test]
fn a_string_status_code_is_cast_to_an_integer() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(
        &tcp_body(srv, "  tcp-check expect string OK status-code str(77)", "300ms"),
    );
    for part in ["succeeded, reason: Layer7 check passed", "code: 77"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
}

/// A non-numeric string sample fails the cast to a signed int exactly like an empty
/// sample: the check still passes and the code stays where it was (0). Measured on the
/// oracle: `status-code str(notanint)` -> `Layer7 check passed, code: 0`,
/// `check_code: "0"`.
#[test]
fn a_non_numeric_string_status_code_stays_zero() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(
        &tcp_body(srv, "  tcp-check expect string OK status-code str(notanint)", "300ms"),
    );
    for part in ["succeeded, reason: Layer7 check passed", "code: 0"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
}

/// A variable that is set but empty is an empty string sample, whose cast to a signed
/// int fails like the unset case: the check still passes and the code stays where it
/// was (0). Measured on the oracle: `status-code env(EMPT)` with `EMPT=""` ->
/// `Layer7 check passed, code: 0`, `check_code: "0"`.
#[test]
fn a_set_but_empty_env_status_code_stays_zero() {
    let srv = fake(says_ok_then_holds);
    let line = check_line_env(
        &tcp_body(srv, "  tcp-check expect string OK status-code env(EMPT_TCSC)", "300ms"),
        &[("EMPT_TCSC", "")],
    );
    for part in ["succeeded, reason: Layer7 check passed", "code: 0"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
}

/// `SMP_VAL_BE_CHK_RUL` source refusals, one per distinct part name, measured on the
/// oracle (note the double space after the first colon: the inner message begins with
/// a space and the wrapper ends in ` :`).
#[test]
fn a_request_line_status_code_fetch_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code method\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("error detected while parsing status-code expression :  fetch method 'method' extracts information from 'HTTP request', none of which is available here."),
        "{text}"
    );
}

#[test]
fn a_request_buffer_status_code_fetch_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code req.bytes_in\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("error detected while parsing status-code expression :  fetch method 'req.bytes_in' extracts information from 'request buffer statistics', none of which is available here."),
        "{text}"
    );
}

#[test]
fn a_frontend_status_code_fetch_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code fe_name\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("error detected while parsing status-code expression :  fetch method 'fe_name' extracts information from 'frontend', none of which is available here."),
        "{text}"
    );
}

#[test]
fn a_client_ssl_status_code_fetch_is_refused() {
    let (code, text) = check_load(
        "  option tcp-check\n  tcp-check expect string OK status-code ssl_fc_cipher\n  \
         server s 127.0.0.1:1 check inter 300ms rise 1 fall 1",
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("error detected while parsing status-code expression :  fetch method 'ssl_fc_cipher' extracts information from 'client-side connection', none of which is available here."),
        "{text}"
    );
}

/// Every client-side connection fetch (`SMP_USE_L5CLI`) Alcyon knows, not only `ssl_fc_*`:
/// HAProxy 3.5-dev11 refuses each of the 92 such fetches here (measured 12-06).
#[test]
fn every_client_side_status_code_fetch_is_refused() {
    for f in [
        "fc_settings_streams_limit", "ssl_c_ca_err", "ssl_c_err", "ssl_c_used", "ssl_c_verify", "ssl_fc",
        "ssl_f_der", "ssl_f_i_dn", "ssl_f_key_alg", "ssl_f_notafter", "ssl_f_notbefore", "ssl_f_s_dn",
        "ssl_f_serial", "ssl_f_sha1", "ssl_f_sig_alg", "ssl_f_version",
    ] {
        let (code, text) = check_load(&format!(
            "  option tcp-check\n  tcp-check expect string OK status-code {f}\n  \
             server s 127.0.0.1:1 check inter 300ms rise 1 fall 1"
        ));
        assert_eq!(code, Some(1), "{f}: {text}");
        assert!(
            text.contains(&format!("fetch method '{f}' extracts information from 'client-side connection', none of which is available here.")),
            "{f}: {text}"
        );
    }
}

/// A `tcp-check comment` after the last expect rule is not a rule that decides the check:
/// the expect rule's `status-code` still sets the code (measured on 3.5-dev11: `code: 11`).
#[test]
fn a_trailing_comment_rule_does_not_hide_the_last_status_code() {
    let srv = fake(says_ok_then_holds);
    let line = check_line(&tcp_body(
        srv,
        "  tcp-check expect string OK status-code int(11)\n  tcp-check comment foo",
        "300ms",
    ));
    for part in ["succeeded, reason: Layer7 check passed", "code: 11"] {
        assert!(line.contains(part), "expected `{part}` in:\n{line}");
    }
}
