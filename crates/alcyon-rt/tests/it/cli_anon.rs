// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! CLI anonymized mode: `anonkey`, `set anon on|off`, `set anon global-key`, `show anon`,
//! `debug dev hash`, and the anonymized `show servers state` (HAProxy reg-test `cli/anon.vtc`).
//!
//! The configuration for every row is:
//!
//! ```text
//! global
//!     thread-groups 1
//!     stats socket <dir>/s.sock level admin
//!     stats socket <dir>/o.sock level operator
//!     stats socket <dir>/u.sock level user
//!     <global line>
//! defaults
//!     mode http
//!     timeout client 2s
//!     timeout server 2s
//!     timeout connect 1s
//! frontend f
//!     bind 127.0.0.1:<port>
//!     default_backend web
//! backend web
//!     server app1 127.0.0.1:<port2>
//!     server db.example 10.1.2.3:8080 disabled
//!     server v6 [2001:db8::7]:80 disabled
//! ```
//!
//! `<global line>` is empty unless the row supplies one (e.g. `anonkey 777`). Every expected
//! byte was measured on the oracle (HAProxy 3.5-dev11). `T281_ORACLE` runs the same
//! expectations against the reference binary.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::common;

/// One non-interactive CLI command on a fresh worker-socket connection, whole answer.
fn cli(sock: &Path, cmd: &str) -> String {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(cmd.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    String::from_utf8(out).expect("cli answer is ascii")
}

struct Daemon {
    child: Child,
    s_sock: PathBuf,
    o_sock: PathBuf,
    u_sock: PathBuf,
    port2: u16,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

static TMP_GEN: AtomicUsize = AtomicUsize::new(0);

fn start(global_line: &str) -> Daemon {
    let tmp = std::env::temp_dir().join(format!(
        "alcyon-cli-anon-{}-{}",
        std::process::id(),
        TMP_GEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let s_sock = tmp.join("s.sock");
    let o_sock = tmp.join("o.sock");
    let u_sock = tmp.join("u.sock");
    let port = common::reserve_port();
    let port2 = common::reserve_port();
    let cfg = tmp.join("cfg");
    let global = if global_line.is_empty() {
        String::new()
    } else {
        format!("    {global_line}\n")
    };
    let conf = format!(
        "global\n    thread-groups 1\n    stats socket {} level admin\n    stats socket {} level operator\n    stats socket {} level user\n{}\n    defaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n    frontend f\n    bind 127.0.0.1:{}\n    default_backend web\n    backend web\n    server app1 127.0.0.1:{}\n    server db.example 10.1.2.3:8080 disabled\n    server v6 [2001:db8::7]:80 disabled\n",
        s_sock.display(),
        o_sock.display(),
        u_sock.display(),
        global,
        port,
        port2,
    );
    std::fs::write(&cfg, conf).unwrap();
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = common::alcyon_command(&bin)
        .args(["-f", &cfg.to_string_lossy(), "-db"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        // Bound one after the other: the first there does not mean the last is.
        if [&s_sock, &o_sock, &u_sock].iter().all(|s| UnixStream::connect(s).is_ok()) {
            return Daemon { child, s_sock, o_sock, u_sock, port2 };
        }
        std::thread::sleep(Duration::from_millis(10));
        if child.try_wait().unwrap().is_some() {
            panic!("proxy exited before the stats socket appeared");
        }
    }
    panic!("stats socket never appeared");
}

/// The data lines of a `show servers state` answer (columns, whitespace-separated). Column 9
/// (`srv_time_since_last_change`) must be 0 or 1; column 18 is the port (the app1 row uses the
/// reserved port, the others are fixed); every other column is matched exactly against `expected`.
fn assert_state(out: &str, port2: u16, expected: &[Vec<&str>]) {
    assert!(
        out.contains("# be_id be_name srv_id srv_name srv_addr "),
        "output: {out:?}"
    );
    let data: Vec<Vec<&str>> = out
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "1")
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(data.len(), expected.len(), "data lines: {data:?}\nexpected: {expected:?}");
    let port = port2.to_string();
    for (i, (actual, exp)) in data.iter().zip(expected.iter()).enumerate() {
        assert_eq!(actual.len(), 25, "row {i}: {actual:?}");
        for (j, (av, ev)) in actual.iter().zip(exp.iter()).enumerate() {
            match j {
                // `srv_time_since_last_change`: 0 or 1 depending on time; not asserted exactly.
                9 => assert!(*av == "0" || *av == "1", "row {i} col 10 not 0/1: {av:?}"),
                // The port column: only the app1 row (index 0) uses the reserved port.
                18 if i == 0 => assert_eq!(*av, port.as_str(), "row {i} port: {av:?}"),
                _ => assert_eq!(*av, *ev, "row {i} col {j}: got {av:?} expected {ev:?}"),
            }
        }
    }
}

/// The expected `show servers state` data lines (25 columns) with anonymization on (key 12345).
/// Columns 9 and 18 are dynamic; they are marked with the "?" placeholder and checked
/// separately by `assert_state`.
fn anon_state() -> Vec<Vec<&'static str>> {
    vec![
        vec!["3", "a0cc7a", "1", "34ccb0", "127.0.0.1", "2", "0", "1", "1",
              "?", "1", "0", "0", "0", "0", "0", "0", "-", "?", "-", "0", "0", "-", "-", "0"],
        vec!["3", "a0cc7a", "2", "2d7ed7", "IPV4(c47107)", "0", "5", "1", "1",
              "?", "1", "0", "0", "8", "0", "0", "0", "-", "8080", "-", "0", "0", "-", "-", "0"],
        vec!["3", "a0cc7a", "3", "130408", "IPV6(3c7854)", "0", "5", "1", "1",
              "?", "1", "0", "0", "8", "0", "0", "0", "-", "80", "-", "0", "0", "-", "-", "0"],
    ]
}

/// The expected `show servers state` data lines (25 columns) with anonymization off.
fn clear_state() -> Vec<Vec<&'static str>> {
    vec![
        vec!["3", "web", "1", "app1", "127.0.0.1", "2", "0", "1", "1",
              "?", "1", "0", "0", "0", "0", "0", "0", "-", "?", "-", "0", "0", "-", "-", "0"],
        vec!["3", "web", "2", "db.example", "10.1.2.3", "0", "5", "1", "1",
              "?", "1", "0", "0", "8", "0", "0", "0", "-", "8080", "-", "0", "0", "-", "-", "0"],
        vec!["3", "web", "3", "v6", "2001:db8::7", "0", "5", "1", "1",
              "?", "1", "0", "0", "8", "0", "0", "0", "-", "80", "-", "0", "0", "-", "-", "0"],
    ]
}

#[test]
fn a1_show_anon_disabled() {
    let d = start("");
    assert_eq!(cli(&d.s_sock, "show anon"), "Anonymized mode disabled\n\n");
}

#[test]
fn a2_set_anon_on_key_show_anon() {
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon on 12345; show anon"),
        "\nAnonymized mode enabled\nKey : 12345\n\n"
    );
}

#[test]
fn a3_debug_dev_hash_app1() {
    let d = start("");
    assert_eq!(cli(&d.s_sock, "set anon on 12345; debug dev hash app1"), "\n34ccb0\n\n");
}

#[test]
fn a4_debug_dev_hash_web() {
    let d = start("");
    assert_eq!(cli(&d.s_sock, "set anon on 12345; debug dev hash web"), "\na0cc7a\n\n");
}

#[test]
fn a5_debug_dev_hash_key_1() {
    let d = start("");
    assert_eq!(cli(&d.s_sock, "set anon on 1; debug dev hash app1"), "\nd0e8db\n\n");
}

#[test]
fn a6_debug_dev_hash_anon_off() {
    let d = start("");
    assert_eq!(cli(&d.s_sock, "debug dev hash app1"), "app1\n\n");
}

#[test]
fn a7_set_anon_on_off_show_anon() {
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon on 12345; set anon off; show anon"),
        "\n\nAnonymized mode disabled\n\n"
    );
}

#[test]
fn a8_debug_dev_hash_empty_word() {
    let d = start("");
    assert_eq!(cli(&d.s_sock, "set anon on 12345; debug dev hash"), "\n\n\n");
}

#[test]
fn a9_anonkey_global_set_anon_on() {
    let d = start("anonkey 777");
    assert_eq!(
        cli(&d.s_sock, "set anon on; show anon"),
        "\nAnonymized mode enabled\nKey : 777\n\n"
    );
}

#[test]
fn a10_anonkey_global_debug_dev_hash() {
    let d = start("anonkey 777");
    assert_eq!(cli(&d.s_sock, "set anon on; debug dev hash app1"), "\nba0d58\n\n");
}

#[test]
fn a11_anonkey_global_does_not_enable() {
    let d = start("anonkey 777");
    assert_eq!(cli(&d.s_sock, "debug dev hash app1"), "app1\n\n");
}

#[test]
fn a12_set_anon_on_random_key() {
    let d = start("");
    let out = cli(&d.s_sock, "set anon on; show anon");
    assert!(out.starts_with("\nAnonymized mode enabled\nKey : "), "{out:?}");
    assert!(out.ends_with("\n\n"), "{out:?}");
    let body = out.trim_start_matches('\n').trim_end_matches('\n');
    let key_line = body.split('\n').nth(1).expect("Key : line");
    let key_str = key_line.strip_prefix("Key : ").expect("Key : prefix");
    let key: u32 = key_str.parse().unwrap_or_else(|e| panic!("key {key_str:?} not a u32: {e}"));
    assert!((1..=4294967295).contains(&key), "key {key} out of range 1..=4294967295");
}

#[test]
fn a13_operator_set_anon_on_key() {
    let d = start("");
    assert_eq!(
        cli(&d.o_sock, "set anon on 12345; show anon"),
        "\nAnonymized mode enabled\nKey : 12345\n\n"
    );
}

#[test]
fn a14_user_set_anon_on_no_key() {
    let d = start("");
    assert_eq!(
        cli(&d.u_sock, "set anon on 12345; show anon"),
        "\nAnonymized mode enabled\n\n"
    );
}

#[test]
fn a15_user_debug_dev_hash_with_off() {
    let d = start("");
    assert_eq!(
        cli(
            &d.u_sock,
            "set anon on 99; debug dev hash db.example; set anon off; debug dev hash db.example"
        ),
        "\nf08a17\n\n\ndb.example\n\n"
    );
}

#[test]
fn a16_user_show_anon_disabled() {
    let d = start("");
    assert_eq!(cli(&d.u_sock, "show anon"), "Anonymized mode disabled\n\n");
}

#[test]
fn e1_set_anon_on_zero() {
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon on 0"),
        "Value out of range (1 to 4294967295 expected).\n\n"
    );
}

#[test]
fn e2_set_anon_on_too_big() {
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon on 4294967296"),
        "Value out of range (1 to 4294967295 expected).\n\n"
    );
}

#[test]
fn e3_set_anon_on_non_numeric() {
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon on abc"),
        "Value out of range (1 to 4294967295 expected).\n\n"
    );
}

#[test]
fn e4_set_anon_off_with_key() {
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon off 5"),
        "Key can't be added while disabling anonymized mode\n\n"
    );
}

#[test]
fn e5_operator_set_anon_global_key_denied() {
    let d = start("");
    assert_eq!(cli(&d.o_sock, "set anon global-key 5"), "Permission denied\n\n");
}

#[test]
fn e6_set_anon_bare_unknown_command() {
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon"),
        "Unknown command: 'set', but maybe one of the following ones is a better match:\n  \
         set anon global-key <value>             : change the global anonymizing key\n  \
         set anon off                            : deactivate the anonymized mode\n  \
         set anon on [value]                     : activate the anonymized mode\n  \
         help [<command>]                        : list matching or all commands\n  \
         prompt [help | n | i | p | timed ]*     : toggle interactive mode with prompt\n  \
         quit                                    : disconnect\n\n"
    );
}

#[test]
fn e7_set_anon_unknown_sub_unknown_command() {
    // `set anon` with an unsupported sub-command is not a real command: it is answered as an
    // unknown command (usage list). `HAProxy` excludes `set anon global-key` here because its
    // remaining words are not near `foo`.
    let d = start("");
    assert_eq!(
        cli(&d.s_sock, "set anon foo"),
        "Unknown command: 'set', but maybe one of the following ones is a better match:\n  \
         set anon off                            : deactivate the anonymized mode\n  \
         set anon on [value]                     : activate the anonymized mode\n  \
         help [<command>]                        : list matching or all commands\n  \
         prompt [help | n | i | p | timed ]*     : toggle interactive mode with prompt\n  \
         quit                                    : disconnect\n\n"
    );
}

#[test]
fn s1_show_servers_state_anon() {
    let d = start("");
    let out = cli(&d.s_sock, "set anon on 12345; show servers state");
    assert_state(&out, d.port2, &anon_state());
}

#[test]
fn s2_show_servers_state_anon_web() {
    let d = start("");
    let out = cli(&d.s_sock, "set anon on 12345; show servers state web");
    assert_state(&out, d.port2, &anon_state());
}

#[test]
fn s3_show_servers_state_clear() {
    let d = start("");
    let out = cli(&d.s_sock, "show servers state");
    assert_state(&out, d.port2, &clear_state());
}

#[test]
fn set_anon_global_key_with_value() {
    let d = start("");
    // `set anon global-key <n>`: the key is the next word, 0..=4294967295, 0 disables it.
    // Skipped when T281_ORACLE is set: the oracle reads the key from the wrong word, so every
    // value sets the global key to 0 and the range errors never appear.
    if std::env::var("T281_ORACLE").is_ok() {
        return;
    }
    // The global key is the next word; it is used by a later `set anon on` with no argument.
    assert_eq!(
        cli(&d.s_sock, "set anon global-key 42; set anon on; show anon"),
        "\n\nAnonymized mode enabled\nKey : 42\n\n"
    );
    // 0 is in range (it disables the global key) and succeeds.
    assert_eq!(cli(&d.s_sock, "set anon global-key 0"), "\n");
    // No word.
    assert_eq!(cli(&d.s_sock, "set anon global-key"), "Expects an integer value.\n\n");
    // Out of range.
    assert_eq!(
        cli(&d.s_sock, "set anon global-key 4294967296"),
        "Value out of range (0 to 4294967295 expected).\n\n"
    );
}

/// Run the binary in config-check mode (`-c`) with the given global line; return `(exit code,
/// stderr)`. The rest of the configuration is the same valid one as `start`, so the only
/// difference is the global line under test.
fn config_check(global_line: &str) -> (i32, String) {
    let tmp = std::env::temp_dir().join(format!(
        "alcyon-cli-anon-cfg-{}-{}",
        std::process::id(),
        TMP_GEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let port = common::reserve_port();
    let port2 = common::reserve_port();
    let cfg = tmp.join("cfg");
    let global = if global_line.is_empty() {
        String::new()
    } else {
        format!("    {global_line}\n")
    };
    let conf = format!(
        "global\n    thread-groups 1\n    {}\n    defaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n    frontend f\n    bind 127.0.0.1:{}\n    default_backend web\n    backend web\n    server app1 127.0.0.1:{}\n    server db.example 10.1.2.3:8080 disabled\n    server v6 [2001:db8::7]:80 disabled\n",
        global, port, port2
    );
    std::fs::write(&cfg, conf).unwrap();
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = common::alcyon_command(&bin)
        .args(["-f", &cfg.to_string_lossy(), "-c"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn l1_anonkey_no_key() {
    let (rc, err) = config_check("anonkey");
    assert_ne!(rc, 0, "anonkey with no key must be fatal: {err}");
    assert!(err.contains("a key is expected after 'anonkey'."), "got: {err}");
}

#[test]
fn l2_anonkey_negative() {
    let (rc, err) = config_check("anonkey -1");
    assert_ne!(rc, 0, "anonkey -1 must be fatal: {err}");
    assert!(
        err.contains("'anonkey' value must be within range 0-4294967295 (was '-1')."),
        "got: {err}"
    );
}

#[test]
fn l3_anonkey_too_big() {
    let (rc, err) = config_check("anonkey 4294967296");
    assert_ne!(rc, 0, "anonkey 4294967296 must be fatal: {err}");
    assert!(
        err.contains("'anonkey' value must be within range 0-4294967295 (was '4294967296')."),
        "got: {err}"
    );
}

#[test]
fn l4_anonkey_too_many_args() {
    let (rc, err) = config_check("anonkey 5 6");
    assert_ne!(rc, 0, "anonkey 5 6 must be fatal: {err}");
    assert!(
        err.contains("'anonkey' cannot handle unexpected argument '6'."),
        "got: {err}"
    );
}

#[test]
fn l5_anonkey_non_numeric_and_zero_load() {
    // `anonkey abc` loads, reading as 0 (no global key).
    let (rc, err) = config_check("anonkey abc");
    assert_eq!(rc, 0, "anonkey abc must load: {err}");
    // `anonkey 0` loads (no global key).
    let (rc, err) = config_check("anonkey 0");
    assert_eq!(rc, 0, "anonkey 0 must load: {err}");
}

#[test]
fn l_anonkey_plus() {
    // `anonkey +5` loads, reading as 5 (the leading `+` is accepted).
    let (rc, err) = config_check("anonkey +5");
    assert_eq!(rc, 0, "anonkey +5 must load: {err}");
}
