// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! `errorfile` with a missing file: the refusal message must match HAProxy.
//!
//! Measured on `HAProxy` 3.6-dev1 (`/home/bhenc/reference/haproxy/haproxy`,
//! 2026-12-17) with `-c -f`, each row a config under `/tmp/.../cfgs`:
//!
//! - E1 `frontend` `errorfile 503 /nonexistent/503.http`: rc=1, alert contains
//!   `parsing [<cfg>:8] : errorfile : error opening file '/nonexistent/503.http'.`
//! - E2 `defaults`, `backend`, and `listen` `errorfile 503 /nonexistent/503.http`:
//!   the same text (line number differs per row).
//! - E3 `http-errors` section `errorfile 503 /nonexistent/503.http`: the same text;
//!   `http-request return status 503 errorfile /nonexistent/503.http`:
//!   `error detected in frontend 'f' while parsing 'http-request return' rule :
//!   error opening file '/nonexistent/503.http'..`
//! - E4 control: `errorfile 503 <existing-file>` is still accepted (rc=0).
//!
//! `T281_ORACLE=/path/to/haproxy` runs these against the reference.

use crate::common;

use std::fs;
use std::process::{Child, Command, Stdio};

const MISSING: &str = "/nonexistent/503.http";

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run `bin -c -f <cfg>`; return exit code and stderr.
fn run(cfg: &str) -> (i32, String) {
    let path = std::env::temp_dir().join(format!(
        "alcyon-errorfile-missing-{}-{}.cfg",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = fs::remove_file(&path);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn frontend_missing() -> (i32, String) {
    let cfg = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:18011\n  errorfile 503 /nonexistent/503.http\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n";
    run(cfg)
}

/// E1: frontend errorfile with a missing file.
#[test]
fn e1_frontend_errorfile_missing() {
    let (rc, err) = frontend_missing();
    assert_eq!(rc, 1, "rc: {rc}");
    assert!(
        err.contains("errorfile : error opening file '/nonexistent/503.http'."),
        "{err}"
    );
}

/// E2: `defaults`, `backend` and `listen` `errorfile` with a missing file.
#[test]
fn e2_defaults_backend_listen_errorfile_missing() {
    let cfg_defaults = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n  errorfile 503 /nonexistent/503.http\nfrontend f\n  bind 127.0.0.1:18012\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n";
    let (rc, err) = run(cfg_defaults);
    assert_eq!(rc, 1, "rc: {rc}");
    assert!(
        err.contains("errorfile : error opening file '/nonexistent/503.http'."),
        "{err}"
    );

    let cfg_backend = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:18013\n  default_backend b\nbackend b\n  errorfile 503 /nonexistent/503.http\n  server s 127.0.0.1:1\n";
    let (rc, err) = run(cfg_backend);
    assert_eq!(rc, 1, "rc: {rc}");
    assert!(
        err.contains("errorfile : error opening file '/nonexistent/503.http'."),
        "{err}"
    );

    let cfg_listen = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nlisten l\n  bind 127.0.0.1:18014\n  errorfile 503 /nonexistent/503.http\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n";
    let (rc, err) = run(cfg_listen);
    assert_eq!(rc, 1, "rc: {rc}");
    assert!(
        err.contains("errorfile : error opening file '/nonexistent/503.http'."),
        "{err}"
    );
}

/// E3a: `http-errors` section `errorfile` with a missing file.
#[test]
fn e3a_http_errors_section_errorfile_missing() {
    let cfg = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nhttp-errors site\n  errorfile 503 /nonexistent/503.http\nfrontend f\n  bind 127.0.0.1:18015\n  default_backend b\nbackend b\n  errorfiles site\n  server s 127.0.0.1:1\n";
    let (rc, err) = run(&cfg);
    assert_eq!(rc, 1, "rc: {rc}");
    assert!(
        err.contains("errorfile : error opening file '/nonexistent/503.http'."),
        "{err}"
    );
}

/// E3b: `http-request return` with `errorfile` missing.
#[test]
fn e3b_http_request_return_errorfile_missing() {
    let cfg = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:18016\n  http-request return status 503 file /nonexistent/503.http\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n";
    let (rc, err) = run(&cfg);
    assert_eq!(rc, 1, "rc: {rc}");
    assert!(
        err.contains("error opening file '/nonexistent/503.http'"),
        "{err}"
    );
}

/// E4: `errorfile` with an existing file is still accepted.
#[test]
fn e4_existing_errorfile_accepted() {
    let dir = std::env::temp_dir().join(format!(
        "alcyon-errorfile-missing-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir_all(&dir).expect("dir");
    let page = dir.join("existing.http");
    fs::write(&page, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").expect("write page");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:18017\n  errorfile 503 {page}\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n",
        page = page.display()
    );
    let (rc, err) = run(&cfg);
    assert_eq!(rc, 0, "rc: {rc}; err: {err}");
}

/// The message has the place in front that `HAProxy` puts there: the directive's name for
/// `errorfile` and `http-error`, the rule for a rule (which ends every message with a dot
/// of its own). A directory opens, and cannot be read.
#[test]
fn each_place_has_its_own_prefix() {
    let rule = "error detected in frontend 'f' while parsing 'http-request return' rule : ";
    let deny = "error detected in frontend 'f' while parsing 'http-request deny' rule : ";
    for (line, message) in [
        ("errorfile 503 /tmp", "errorfile : error reading file '/tmp'.\n".to_string()),
        ("http-error status 503 errorfile /nonexistent/x", "http-error : error opening file '/nonexistent/x'.\n".to_string()),
        ("http-error status 503 errorfile /tmp", "http-error : error reading file '/tmp'.\n".to_string()),
        ("http-error status 503 content-type a/b file /nonexistent/x", "http-error : error opening file '/nonexistent/x'\n".to_string()),
        ("http-request return status 503 errorfile /nonexistent/x", format!("{rule}error opening file '/nonexistent/x'..\n")),
        ("http-request deny deny_status 503 errorfile /nonexistent/x", format!("{deny}error opening file '/nonexistent/x'..\n")),
        ("http-request return status 503 errorfile /tmp", format!("{rule}error reading file '/tmp'..\n")),
        // A status an error page cannot have.
        ("http-error status 99 string x", "http-error : Unexpected status code '99'\n".to_string()),
        ("http-error status 600 string x", "http-error : Unexpected status code '600'\n".to_string()),
        ("http-error status 599 content-type a/b string x", "http-error: status code '599' not handled.\n".to_string()),
        ("http-error status 411 content-type a/b string x", String::new()),
        ("errorfile 599 /dev/null", "errorfile : status code '599' not handled.\n".to_string()),
        ("errorfile abc /dev/null", "errorfile : status code '0' not handled.\n".to_string()),
        ("errorfile 411 /dev/null", String::new()),
        ("errorloc 411 /x", String::new()),
        ("http-request deny deny_status 411", String::new()),
        ("http-error status 299 default-errorfiles", "http-error : status code '299' not handled by default with 'default-errorfiles' argument.\n".to_string()),
        ("http-request return status 299 default-errorfiles", format!("{rule}status code '299' not handled by default with 'default-errorfiles' argument..\n")),
        // (`HAProxy` adds the offset of the error.)
        ("http-request return status 503 errorfile /dev/null", String::new()),
        ("http-request return status 503 errorfile /etc/passwd", format!("{rule}'/etc/passwd': unable to parse headers")),
        ("http-error status 503 errorfile /etc/passwd", "http-error : '/etc/passwd': unable to parse headers".to_string()),
    ] {
        let (rc, err) = run(&format!(
            "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:18018\n  {line}\n"
        ));
        assert_eq!(rc, i32::from(!message.is_empty()), "{line}: {err}");
        let expected = if message.is_empty() { String::new() } else { format!(":8] : {message}") };
        assert!(err.contains(&expected), "{line}: {err}");
    }
}
