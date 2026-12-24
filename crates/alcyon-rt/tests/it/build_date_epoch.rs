// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Reproducible build metadata from `crates/alcyon-rt/build.rs` (T706).
//!
//! Compiles the real `build.rs` script and runs it in controlled environments to verify:
//! - `SOURCE_DATE_EPOCH` formats UTC `YYYY/MM/DD` into `ALCYON_DATE` and emits
//!   `cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH`, both with and without `.git`;
//! - explicit `ALCYON_BUILD_DATE` takes precedence over `SOURCE_DATE_EPOCH`, while empty
//!   `ALCYON_BUILD_DATE` falls back to `SOURCE_DATE_EPOCH`;
//! - invalid `SOURCE_DATE_EPOCH` fails the build rather than silently substituting a date;
//! - git-derived `ALCYON_DATE` is invariant to local `TZ`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Compile `crates/alcyon-rt/build.rs` once per test process into a temp binary.
fn compiled_build_script() -> &'static Path {
    static BIN: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    let (_, path) = BIN.get_or_init(|| {
        let dir = tempfile::tempdir().expect("tempdir for build.rs binary");
        let bin = dir.path().join("alcyon_rt_build_script");
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs");
        let out = Command::new("rustc")
            .arg("--edition=2021")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .output()
            .expect("invoke rustc on crates/alcyon-rt/build.rs");
        assert!(
            out.status.success(),
            "rustc failed on build.rs:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        (dir, bin)
    });
    path.as_path()
}

fn run_build_script(cwd: &Path, envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(compiled_build_script());
    cmd.current_dir(cwd)
        .env_remove("SOURCE_DATE_EPOCH")
        .env_remove("ALCYON_BUILD_VERSION")
        .env_remove("ALCYON_BUILD_COMMIT")
        .env_remove("ALCYON_BUILD_DATE")
        .env("CARGO_PKG_VERSION", "0.1.0");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run compiled build.rs")
}

fn rustc_env<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("cargo:rustc-env={key}=");
    stdout.lines().find_map(|line| line.strip_prefix(&prefix))
}

#[test]
fn source_date_epoch_without_git() {
    let tmp = tempfile::tempdir().expect("tempdir without git");
    for (epoch, expected) in [
        ("0", "1970/01/01"),
        ("1700000000", "2023/11/14"),
        ("1709164800", "2024/02/29"),
        ("1798111631", "2026/12/24"),
        ("4102444800", "2100/01/01"),
    ] {
        let out = run_build_script(tmp.path(), &[("SOURCE_DATE_EPOCH", epoch)]);
        assert!(
            out.status.success(),
            "build.rs failed for SOURCE_DATE_EPOCH={epoch}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.lines().any(|l| l == "cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH"),
            "missing rerun-if-env-changed for SOURCE_DATE_EPOCH:\n{stdout}"
        );
        assert_eq!(
            rustc_env(&stdout, "ALCYON_DATE"),
            Some(expected),
            "wrong ALCYON_DATE for SOURCE_DATE_EPOCH={epoch}:\n{stdout}"
        );
    }
}

#[test]
fn source_date_epoch_overrides_git_commit_date() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let out = run_build_script(repo, &[("SOURCE_DATE_EPOCH", "1700000000")]);
    assert!(
        out.status.success(),
        "build.rs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(rustc_env(&stdout, "ALCYON_DATE"), Some("2023/11/14"));
    assert!(
        rustc_env(&stdout, "ALCYON_COMMIT").is_some_and(|c| !c.is_empty()),
        "git commit should still be populated:\n{stdout}"
    );
}

#[test]
fn explicit_build_date_beats_source_date_epoch_and_empty_falls_back() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let out_explicit = run_build_script(
        tmp.path(),
        &[
            ("ALCYON_BUILD_VERSION", "0.1.0-pkg"),
            ("ALCYON_BUILD_COMMIT", "deadbeef"),
            ("ALCYON_BUILD_DATE", "2025/05/06"),
            ("SOURCE_DATE_EPOCH", "1700000000"),
        ],
    );
    assert!(out_explicit.status.success());
    let stdout = String::from_utf8_lossy(&out_explicit.stdout);
    assert_eq!(rustc_env(&stdout, "ALCYON_VERSION"), Some("0.1.0-pkg"));
    assert_eq!(rustc_env(&stdout, "ALCYON_COMMIT"), Some("deadbeef"));
    assert_eq!(rustc_env(&stdout, "ALCYON_DATE"), Some("2025/05/06"));

    let out_fallback = run_build_script(
        tmp.path(),
        &[
            ("ALCYON_BUILD_VERSION", "0.1.0-pkg"),
            ("ALCYON_BUILD_COMMIT", "deadbeef"),
            ("ALCYON_BUILD_DATE", ""),
            ("SOURCE_DATE_EPOCH", "1700000000"),
        ],
    );
    assert!(out_fallback.status.success());
    let stdout = String::from_utf8_lossy(&out_fallback.stdout);
    assert_eq!(rustc_env(&stdout, "ALCYON_DATE"), Some("2023/11/14"));
}

#[test]
fn invalid_source_date_epoch_fails_build() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = run_build_script(tmp.path(), &[("SOURCE_DATE_EPOCH", "not-a-timestamp")]);
    assert!(
        !out.status.success(),
        "invalid SOURCE_DATE_EPOCH must fail build.rs, stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn git_date_is_invariant_across_timezones() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let west = run_build_script(repo, &[("TZ", "Pacific/Honolulu")]);
    let east = run_build_script(repo, &[("TZ", "Pacific/Kiritimati")]);
    let utc = run_build_script(repo, &[("TZ", "UTC")]);
    assert!(west.status.success() && east.status.success() && utc.status.success());
    let d_west = rustc_env(&String::from_utf8_lossy(&west.stdout), "ALCYON_DATE")
        .unwrap_or("")
        .to_string();
    let d_east = rustc_env(&String::from_utf8_lossy(&east.stdout), "ALCYON_DATE")
        .unwrap_or("")
        .to_string();
    let d_utc = rustc_env(&String::from_utf8_lossy(&utc.stdout), "ALCYON_DATE")
        .unwrap_or("")
        .to_string();
    assert!(!d_utc.is_empty(), "expected non-empty git ALCYON_DATE");
    assert_eq!(d_west, d_utc);
    assert_eq!(d_east, d_utc);
}
