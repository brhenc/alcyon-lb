// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A certificate or CA file that is not there is reported with the line that names it, in the
//! alert form tools read (the Data Plane API shows only `[ALERT] (pid) : config : ...` lines).
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`.

use std::process::Command;

const DEFAULTS: &str = "defaults
  mode http
  timeout connect 1s
  timeout client 1s
  timeout server 1s
";

/// The alerts of `-c` on `body`, the pid masked and the file named `cfg`.
fn alerts(name: &str, body: &str) -> Vec<String> {
    let cfg = std::env::temp_dir().join(format!("alcyon-place-{name}-{}.cfg", std::process::id()));
    std::fs::write(&cfg, format!("{DEFAULTS}{body}")).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin).args(["-c", "-f"]).arg(&cfg).output().unwrap();
    let _ = std::fs::remove_file(&cfg);
    assert_eq!(out.status.code(), Some(1), "{name}");
    let err = String::from_utf8_lossy(&out.stderr).replace(cfg.to_str().unwrap(), "cfg");
    err.lines().filter_map(|l| l.strip_prefix("[ALERT]")?.split_once(") : ")).map(|(_, t)| t.to_string()).collect()
}

fn has(alerts: &[String], want: &str) {
    assert!(alerts.iter().any(|a| a == want), "{want}\n{alerts:#?}");
}

#[test]
fn a_missing_bind_certificate_names_its_line() {
    for kind in ["frontend", "listen"] {
        let a = alerts(kind, &format!("{kind} f\n  bind 127.0.0.1:1 ssl crt /nonexistent.pem\n"));
        has(
            &a,
            &format!(
                "config : parsing [cfg:7] : 'bind 127.0.0.1:1' in section '{kind}' : unable to stat SSL certificate from file \
                 '/nonexistent.pem' : No such file or directory."
            ),
        );
        has(&a, "config : Fatal errors found in configuration.");
    }
}

#[test]
fn a_missing_server_ca_file_names_its_line() {
    let a = alerts("ca", "backend b\n  server ok 127.0.0.1:1\n  server s 127.0.0.1:1 ssl ca-file /nonexistent.pem\n");
    has(&a, "config : [cfg:8] : 'server b/s' : Couldn't open the ca-file '/nonexistent.pem' (No such file or directory).");
    has(&a, "config : 'ca-file' : unable to load /nonexistent.pem.");
    has(&a, "config : Fatal errors found in configuration.");
}

#[test]
fn a_missing_server_certificate_names_its_line() {
    let a = alerts("crt", "backend b\n  server s 127.0.0.1:1 ssl verify none crt /nope.pem\n");
    let text = "[cfg:7] : 'server b/s' : unable to stat SSL certificate from file '/nope.pem' : No such file or directory.";
    // HAProxy finds this one after its `config` stage and leaves the word out.
    let prefix = if std::env::var_os("T281_ORACLE").is_some() { "" } else { "config : " };
    has(&a, &format!("{prefix}{text}"));
}

#[test]
fn a_missing_peers_certificate_names_its_line() {
    let a = alerts("peers", "global\n  localpeer x\npeers p\n  bind 127.0.0.1:1 ssl crt /nonexistent.pem\n  server x\n");
    has(
        &a,
        "config : parsing [cfg:9] : 'bind 127.0.0.1:1' in section 'peers' : unable to stat SSL certificate from file \
         '/nonexistent.pem' : No such file or directory.",
    );
}
