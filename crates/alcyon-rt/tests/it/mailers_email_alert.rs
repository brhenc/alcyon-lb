// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `mailers` sections and the `email-alert` keywords: accept and warn as `HAProxy 3.5` does.
//!
//! In `HAProxy 3.5` the built-in mail sender is gone: a `mailers` section and a proxy's
//! `email-alert` lines still load, but unless Lua mailers are loaded (`examples/lua/mailers.lua`)
//! nothing is sent and the process warns at start-up. Alcyon has no Lua, so this is exactly
//! what it should do too.
//!
//! Measured on `HAProxy 3.5-dev11` on 2026-11-29. Run against `HAProxy` with
//! `T281_ORACLE=/path/to/haproxy`; it passes all.
//!
//! | #  | mailers section                          | email-alert lines                                      | rc | message |
//! |----|------------------------------------------|--------------------------------------------------------|----|---------|
//! | M1 | `mailers m` / `mailer smtp1 127.0.0.1:<p>` / `timeout mail 2s` | `email-alert mailers m`, `email-alert from a@b`, `email-alert to c@d` | 0 | none under `-c`; at start-up: `mailers 'm' is referenced ... Lua mailers are not configured so the setting will be ignored. Use 'examples/lua/mailers.lua' file for basic mailers support.` |
//! | M2 | `mailers m` / `mailer smtp1 127.0.0.1:<p>` | (none)                                                   | 0 | `Removing incomplete section 'mailers m'.` |
//! | M3 | (none) | `email-alert from a@b`, `email-alert to c@d`             | 0 | `'email-alert' will be ignored for backend 'b' (...)` |
//! | M4 | (none) | `email-alert mailers nosuch`, `email-alert from a@b`, `email-alert to c@d` | 1 | `Proxy 'b': unable to find mailers 'nosuch'.` |
//! | M5 | as M2 | `email-alert mailers m`, `email-alert level foo`         | 1 | `unknown log level 'foo' after 'level'` |
//! | M6 | `mailers m` / `mailer smtp1` | (none)                                                   | 1 | `'mailer' expects <name> and <addr>[:<port>] as arguments.` |
//! | M7 | `mailers m` / `timeout mail` | (none)                                                   | 1 | `'timeout mail' expects <time> as argument.` |
//! | M8 | `mailers` / `mailer x 127.0.0.1:25` | (none)                                                   | 1 | `missing name for mailers section.` |
//! | M9 | `mailers m` / `mailer x 127.0.0.1:25`, then a second `mailers m` / `mailer y 127.0.0.1:25` | (none) | 1 | `mailers section 'm' has the same name as another mailers section declared at <file>:3.` |
//! | M10| `mailers m` / `foo` | (none)                                                   | 1 | `unknown keyword 'foo' in 'mailers' section` |

use crate::common;

use std::process::{Command, Stdio};
use std::time::Duration;

/// The binary under test: Alcyon by default, `HAProxy` when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Runs `bin -c -f <config>` and returns the exit code and the normalized standard error
/// (the temp directory is replaced with `<dir>`).
fn check(files: &[(&str, &str)]) -> (i32, String) {
    let dir = tempfile::tempdir().expect("tmp dir");
    let mut cmd = Command::new(bin());
    cmd.arg("-c");
    for (name, text) in files {
        let path = dir.path().join(name);
        std::fs::write(&path, text).expect("write cfg");
        cmd.arg("-f").arg(&path);
    }
    let out = cmd.output().expect("run -c");
    // `HAProxy` prints the warnings to stderr and the `Warnings were found.` line to
    // stdout; combine them so the assertions see both.
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    )
    .replace(&dir.path().display().to_string(), "<dir>");
    (out.status.code().expect("exit code"), text)
}

/// A configuration with the mailers section (`mailers`) and, if given, the `email-alert`
/// lines in the backend. `port` is the SMTP port, `port2` the backend's.
fn cfg(mailers: &str, email_alert: &str) -> String {
    format!(
        "global\n    thread-groups 1\n{mailers}defaults\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\nfrontend f\n    bind 127.0.0.1:18181\n    default_backend b\nbackend b\n    {email_alert}server s1 127.0.0.1:18182\n"
    )
}

#[test]
fn m1_startup_warning_and_no_mail() {
    // The SMTP port gets a listener so any mail attempt shows up as a connection.
    let smtp_port = common::reserve_port();
    let be_port = common::reserve_port();
    let fe_port = common::reserve_port();
    let dir = tempfile::tempdir().expect("tmp dir");
    let path = dir.path().join("m1.cfg");
    std::fs::write(
        &path,
        format!(
            "global\n    thread-groups 1\nmailers m\n    mailer smtp1 127.0.0.1:{smtp_port}\n    timeout mail 2s\ndefaults\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\nfrontend f\n    bind 127.0.0.1:{fe_port}\n    default_backend b\nbackend b\n    email-alert mailers m\n    email-alert from a@b\n    email-alert to c@d\n    server s1 127.0.0.1:{be_port} check inter 300 fall 1\n"
        ),
    )
    .expect("write cfg");

    let listener = std::net::TcpListener::bind(("127.0.0.1", smtp_port)).expect("bind smtp port");

    let mut child = Command::new(bin())
        .arg("-db")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start process");

    // Read the stderr in the background so it can be captured after the binary is stopped
    // cleanly (the soft stop only writes the coverage profile on a normal exit).
    let mut stderr_pipe = child.stderr.take().expect("stderr");
    let stderr_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    // Accept in a thread so we can time out waiting for a (nonexistent) mail connection.
    let accept = std::thread::spawn(move || listener.accept().is_ok());

    // The server is down after its first failed check (`inter 300 fall 1`), well inside
    // this window; `HAProxy` would send a mail then, and it must not.
    std::thread::sleep(Duration::from_secs(3));

    // No mail: nothing connected to the SMTP port (the accept thread is still blocked).
    let no_mail = !accept.is_finished();
    assert!(no_mail, "a connection reached the SMTP port: mail was sent");

    // Soft-stop (SIGUSR1): a clean exit records the start-up warning's coverage; `kill()`
    // (SIGKILL) would discard it.
    common::stop(&mut child);
    let stderr = stderr_handle.join().expect("read stderr");
    assert!(
        stderr.contains(
            "mailers 'm' is referenced on at least one proxy but Lua mailers are not configured so the setting will be ignored. Use 'examples/lua/mailers.lua' file for basic mailers support."
        ),
        "start-up stderr: {stderr}"
    );
}

#[test]
fn m1_check_mode_is_quiet() {
    let (rc, err) = check(&[
        (
            "m1.cfg",
            "global\n    thread-groups 1\nmailers m\n    mailer smtp1 127.0.0.1:18182\n    timeout mail 2s\ndefaults\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\nfrontend f\n    bind 127.0.0.1:18181\n    default_backend b\nbackend b\n    email-alert mailers m\n    email-alert from a@b\n    email-alert to c@d\n    server s1 127.0.0.1:18183\n",
        ),
    ]);
    assert_eq!(rc, 0, "{err}");
    assert!(
        !err.contains("mailers 'm' is referenced"),
        "M1 must be quiet under -c: {err}"
    );
    assert!(!err.contains("Warnings were found."), "M1 must be quiet under -c: {err}");
}

#[test]
fn m2_removing_incomplete_section() {
    let (rc, err) = check(&[("m2.cfg", &cfg(
        "mailers m\n    mailer smtp1 127.0.0.1:18182\n",
        "",
    ))]);
    assert_eq!(rc, 0, "{err}");
    assert!(
        err.contains("Removing incomplete section 'mailers m'.") && err.contains("Warnings were found."),
        "M2: {err}"
    );
}

#[test]
fn m3_email_alert_incomplete_is_ignored() {
    let (rc, err) = check(&[("m3.cfg", &cfg(
        "",
        "email-alert from a@b\n    email-alert to c@d\n",
    ))]);
    assert_eq!(rc, 0, "{err}");
    assert!(
        err.contains(
            "'email-alert' will be ignored for backend 'b' (the presence any of \
             'email-alert from', 'email-alert level' 'email-alert mailers', \
             'email-alert myhostname', or 'email-alert to' requires each of \
             'email-alert from', 'email-alert mailers' and 'email-alert to' to be present)."
        )
            && err.contains("Warnings were found."),
        "M3: {err}"
    );
}

#[test]
fn m4_unknown_mailers() {
    let (rc, err) = check(&[("m4.cfg", &cfg(
        "",
        "email-alert mailers nosuch\n    email-alert from a@b\n    email-alert to c@d\n",
    ))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("Proxy 'b': unable to find mailers 'nosuch'.") && !err.contains("Warnings were found."),
        "M4: {err}"
    );
}

#[test]
fn m5_unknown_log_level() {
    let (rc, err) = check(&[("m5.cfg", &cfg(
        "mailers m\n    mailer smtp1 127.0.0.1:18182\n",
        "email-alert mailers m\n    email-alert level foo\n",
    ))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("unknown log level 'foo' after 'level'"),
        "M5: {err}"
    );
}

#[test]
fn m6_mailer_missing_address() {
    let (rc, err) = check(&[("m6.cfg", &cfg(
        "mailers m\n    mailer smtp1\n",
        "",
    ))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("'mailer' expects <name> and <addr>[:<port>] as arguments."),
        "M6: {err}"
    );
}

#[test]
fn m7_timeout_mail_missing_time() {
    let (rc, err) = check(&[("m7.cfg", &cfg(
        "mailers m\n    timeout mail\n",
        "",
    ))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("'timeout mail' expects <time> as argument."),
        "M7: {err}"
    );
}

#[test]
fn m8_missing_mailers_name() {
    let (rc, err) = check(&[("m8.cfg", &cfg(
        "mailers\n    mailer x 127.0.0.1:25\n",
        "",
    ))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("missing name for mailers section."),
        "M8: {err}"
    );
}

#[test]
fn m9_duplicate_mailers_name() {
    let (rc, err) = check(&[("m9.cfg", &cfg(
        "mailers m\n    mailer x 127.0.0.1:25\nmailers m\n    mailer y 127.0.0.1:25\n",
        "",
    ))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("mailers section 'm' has the same name as another mailers section declared at <dir>/m9.cfg:3."),
        "M9: {err}"
    );
}

#[test]
fn m10_unknown_mailers_keyword() {
    let (rc, err) = check(&[("m10.cfg", &cfg(
        "mailers m\n    foo\n",
        "",
    ))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("unknown keyword 'foo' in 'mailers' section"),
        "M10: {err}"
    );
}

// The remaining `mailers` / `email-alert` error branches, each measured on the oracle.

#[test]
fn m6b_mailer_missing_name() {
    let (rc, err) = check(&[("m6b.cfg", &cfg("mailers m\n    mailer\n", ""))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("'mailer' expects <name> and <addr>[:<port>] as arguments."),
        "M6b: {err}"
    );
}

#[test]
fn m7b_timeout_missing_target() {
    let (rc, err) = check(&[("m7b.cfg", &cfg("mailers m\n    timeout\n", ""))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("'timeout' expects 'mail' and <time> as arguments."),
        "M7b: {err}"
    );
}

#[test]
fn m7c_timeout_wrong_target() {
    let (rc, err) = check(&[("m7c.cfg", &cfg("mailers m\n    timeout foo\n", ""))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("'timeout' expects 'mail' and <time> as arguments got 'foo'."),
        "M7c: {err}"
    );
}

#[test]
fn m3b_email_alert_missing_kind() {
    let (rc, err) = check(&[("m3b.cfg", &cfg("", "email-alert\n"))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("missing argument after 'email-alert'."),
        "M3b: {err}"
    );
}

#[test]
fn m3c_email_alert_missing_value() {
    let (rc, err) = check(&[("m3c.cfg", &cfg("", "email-alert from\n"))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("missing argument after 'from'."),
        "M3c: {err}"
    );
}

#[test]
fn m3d_email_alert_unknown_argument() {
    let (rc, err) = check(&[("m3d.cfg", &cfg("", "email-alert foo\n"))]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("email-alert: unknown argument 'foo'."),
        "M3d: {err}"
    );
}

#[test]
fn m1b_email_alert_myhostname_loads() {
    let (rc, err) = check(&[("m1b.cfg", &cfg(
        "mailers m\n    mailer smtp1 127.0.0.1:18182\n",
        "email-alert mailers m\n    email-alert from a@b\n    email-alert to c@d\n    email-alert level emerg\n    email-alert myhostname myhost\n",
    ))]);
    assert_eq!(rc, 0, "{err}");
    assert!(
        !err.contains("Warnings were found."),
        "M1b should be quiet: {err}"
    );
}

#[test]
fn m1c_email_alert_in_defaults_loads() {
    // `email-alert` is allowed in `defaults` (and inherited by the backend); a complete,
    // well-referenced alert there is quiet. The directive must live in the `defaults`
    // section, so the config is built directly (cfg() only places email-alert in the
    // backend).
    let defaults_cfg = "global\n    thread-groups 1\nmailers m\n    mailer smtp1 127.0.0.1:18182\ndefaults\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\n    email-alert mailers m\n    email-alert from a@b\n    email-alert to c@d\nfrontend f\n    bind 127.0.0.1:18181\n    default_backend b\nbackend b\n    server s1 127.0.0.1:18183\n";
    let (rc, err) = check(&[("m1c.cfg", defaults_cfg)]);
    assert_eq!(rc, 0, "{err}");
    assert!(
        !err.contains("Warnings were found."),
        "M1c should be quiet: {err}"
    );
}

#[test]
fn m1d_email_alert_in_listen_loads() {
    // `email-alert` is allowed in a `listen` section; a complete, well-referenced alert
    // there is quiet. This also exercises the listen branch of the "referenced mailers"
    // check.
    let listen_cfg = "global\n    thread-groups 1\nmailers m\n    mailer smtp1 127.0.0.1:18182\ndefaults\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\nlisten l\n    bind 127.0.0.1:18181\n    email-alert mailers m\n    email-alert from a@b\n    email-alert to c@d\n    server s1 127.0.0.1:18183\n";
    let (rc, err) = check(&[("m1d.cfg", listen_cfg)]);
    assert_eq!(rc, 0, "{err}");
    assert!(
        !err.contains("Warnings were found."),
        "M1d should be quiet: {err}"
    );
}

#[test]
fn m1e_email_alert_in_frontend_loads() {
    // `email-alert` is allowed in a `frontend` section; a complete, well-referenced alert
    // there is quiet.
    let frontend_cfg = "global\n    thread-groups 1\nmailers m\n    mailer smtp1 127.0.0.1:18182\ndefaults\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\nfrontend f\n    bind 127.0.0.1:18181\n    default_backend b\n    email-alert mailers m\n    email-alert from a@b\n    email-alert to c@d\nbackend b\n    server s1 127.0.0.1:18183\n";
    let (rc, err) = check(&[("m1e.cfg", frontend_cfg)]);
    assert_eq!(rc, 0, "{err}");
    assert!(
        !err.contains("Warnings were found."),
        "M1e should be quiet: {err}"
    );
}

/// M11 (measured 12-05 on 3.5-dev11): `email-alert` lines are inherited through named
/// `defaults` (`from`), chained (`defaults d2 from d1`) and unnamed (`defaults from d1`). A
/// proxy completed by what it inherits plus its own lines is not warned about; one left
/// incomplete is, under its own name and kind.
#[test]
fn m11_email_alert_inherited_from_named_defaults() {
    let text = "global\n    thread-groups 1\nmailers m\n    mailer smtp1 127.0.0.1:2525\n\
        defaults d1\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\n\
        \x20   email-alert mailers m\n    email-alert from a@b\n\
        defaults d2 from d1\n    email-alert to c@d\n\
        defaults from d1\n\
        frontend f\n    bind 127.0.0.1:18183\n    default_backend b\n\
        backend b from d1\n    email-alert to c@d\n    server s1 127.0.0.1:18184\n\
        listen l from d1\n    bind 127.0.0.1:18185\n    server s1 127.0.0.1:18184\n\
        backend b2 from d2\n    server s1 127.0.0.1:18184\n";
    let (rc, err) = check(&[("m11.cfg", text)]);
    assert_eq!(rc, 0, "{err}");
    assert!(err.contains("'email-alert' will be ignored for frontend 'f' ("), "M11 f: {err}");
    assert!(err.contains("'email-alert' will be ignored for proxy 'l' ("), "M11 l: {err}");
    assert!(!err.contains("for backend 'b"), "M11: b and b2 are complete: {err}");
}
