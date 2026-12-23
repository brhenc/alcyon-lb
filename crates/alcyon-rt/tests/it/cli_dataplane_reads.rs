// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What HAProxy's Data Plane API reads at its start and Alcyon had no answer for (T685):
//! `show ssl crl-file`, `acme status`, `show profiling status`, and the version, which
//! `tune.alcyon.reported-version` sets (Alcyon only).
//!
//! Measured on HAProxy 3.6-dev1; run with `T281_ORACLE=/path/to/haproxy` to check against it.

use crate::cert_commit_live::{on_haproxy, Proxy, OK};
use crate::common;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/client_auth");

fn start(global: &str) -> Proxy {
    let dir = Proxy::dir();
    for f in ["common.pem", "crl-root-ca.crt", "crl-all.pem", "crl-root.pem"] {
        std::fs::copy(format!("{FIXTURES}/{f}"), dir.join(f)).unwrap();
    }
    let at = common::reserve_addr();
    let body = format!(
        "frontend f\n  bind {at} ssl crt {{d}}/common.pem ca-file {{d}}/crl-root-ca.crt verify optional crl-file {{d}}/crl-all.pem\n{OK}\
         backend b\n  server s 127.0.0.1:1 ssl verify required ca-file {{d}}/crl-root-ca.crt crl-file {{d}}/crl-root.pem\n"
    );
    Proxy::start(dir, global, &body, at)
}

const ROOT: &str = "Certificate Revocation List #1:
Version 2
Signature Algorithm: sha256WithRSAEncryption
Issuer: /C=FR/O=Alcyon Test/CN=Alcyon Test CRL Root CA v3
Last Update: Nov 24 06:03:17 2026 GMT
Next Update: Mar  3 06:03:17 2050 GMT
Revoked Certificates:
    Serial Number: 1001
        Revocation Date: Nov 24 06:03:17 2026 GMT
    Serial Number: 1004
        Revocation Date: Nov 24 06:03:17 2026 GMT
";

#[test]
fn show_ssl_crl_file() {
    let p = start("");
    let show = |what: &str| p.cli(&format!("show ssl crl-file{what}"));
    assert_eq!(show(""), "# filename\n{d}/crl-all.pem\n{d}/crl-root.pem\n\n");
    // Only a bind counts as a user.
    assert_eq!(show(" {d}/crl-root.pem"), format!("Filename: {{d}}/crl-root.pem\nStatus: Unused\n \n{ROOT}\n"));
    // OpenSSL lists the revocation lists of a file in an order of its own.
    let all = show(" {d}/crl-all.pem");
    let mut parts = all.split(" \nCertificate Revocation List #");
    assert_eq!(parts.next(), Some("Filename: {d}/crl-all.pem\nStatus: Used\n"));
    let lists: Vec<&str> = parts.map(|l| l.split_once(":\n").unwrap().1.trim_end()).collect();
    assert_eq!(lists.len(), 4, "{all}");
    assert!(lists.contains(&ROOT.split_once(":\n").unwrap().1.trim_end()), "{all}");
    assert_eq!(lists.iter().filter(|l| l.ends_with("\nNo Revoked Certificates.")).count(), 2, "{all}");
    let third = show(" {d}/crl-all.pem:3");
    assert_eq!(third, format!("Filename: {{d}}/crl-all.pem\nStatus: Used\n \nCertificate Revocation List #3:\n{}\n\n", lists[2]));
    assert_eq!(show(" {d}/crl-all.pem:9"), "Filename: {d}/crl-all.pem\nStatus: Used\n\n");
    for bad in ["x", "0", "-1", ""] {
        assert_eq!(show(&format!(" {{d}}/crl-all.pem:{bad}")), format!("wrong CRL index after colons in '{{d}}/crl-all.pem:{bad}'!\n\n"));
    }
    for none in ["nope", "{d}/crl-root-ca.crt", "*{d}/crl-all.pem"] {
        assert_eq!(show(&format!(" {none}")), "Can't display the CRL file : Not found!\n\n");
    }
}

#[test]
fn acme_and_profiling_have_nothing_to_show() {
    let p = start("");
    assert_eq!(p.cli("acme status"), "# certificate\tsection\tstate\texpiration date (UTC)\texpires in\tscheduled date (UTC)\tscheduled in\n\n");
    // HAProxy starts at `auto-off`; Alcyon has no profiler that could turn itself on.
    let tasks = if on_haproxy() { "auto-off" } else { "off     " };
    let status = p.cli("show profiling status");
    assert_eq!(status, format!("Per-task CPU profiling              : {tasks}      # set profiling tasks {{on|auto|off}}\nMemory usage profiling              : off           # set profiling memory {{on|off}}\n\n"));
    if !on_haproxy() {
        for what in ["", " tasks", " memory", " all"] {
            assert_eq!(p.cli(&format!("show profiling{what}")), "Alcyon has no profiler: only 'show profiling status' is supported.\n\n");
        }
    }
}

#[test]
fn the_reported_version() {
    if on_haproxy() {
        return;
    }
    let version = |p: &Proxy| {
        let info = p.cli("show info");
        let v = info.lines().find_map(|l| l.strip_prefix("Version: ")).unwrap_or_default().to_string();
        assert!(info.starts_with("Name: Alcyon\n"), "{info}");
        (v, p.cli("show version").trim_end().to_string())
    };
    let (info, show) = version(&start(""));
    assert!(info.starts_with(env!("CARGO_PKG_VERSION")) && show == env!("CARGO_PKG_VERSION"), "{info} {show}");
    let p = start("  tune.alcyon.reported-version 3.6.0-alcyon\n");
    assert_eq!(version(&p), ("3.6.0-alcyon".into(), "3.6.0-alcyon".into()));
    assert!(p.cli("show info typed").contains(":str:3.6.0-alcyon\n"));
}
