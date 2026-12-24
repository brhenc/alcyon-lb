// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The version `alcyon -v` and `show info` print, from git, as HAProxy's `3.5-dev8-885761-29`
//! comes from its tree: `ALCYON_VERSION` is the package version plus `git describe` of the last
//! `alcyon-*` tag (`0.1.0-rc1`, `0.1.0-rc1-3-gabcdef12`), `ALCYON_COMMIT` the short commit and
//! `ALCYON_DATE` its date (`2026/10/18`). Without git (a source tarball) the last two are empty
//! and the version is the package's.
//!
//! A build from a tree without `.git` (the container image) can give the three strings as
//! `ALCYON_BUILD_VERSION`, `ALCYON_BUILD_COMMIT` and `ALCYON_BUILD_DATE`. A non-empty
//! `ALCYON_BUILD_VERSION` takes all three from the environment instead of git.
//!
//! `SOURCE_DATE_EPOCH` (seconds since 1970-01-01T00:00:00Z, formatted as UTC `YYYY/MM/DD`)
//! sets `ALCYON_DATE` for reproducible builds — both with and without `.git` — unless an
//! explicit non-empty `ALCYON_BUILD_DATE` is supplied alongside `ALCYON_BUILD_VERSION`.

use std::io::Write;
use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !s.is_empty()).then_some(s)
}

/// Format a non-negative Unix timestamp as UTC `YYYY/MM/DD` (Howard Hinnant's civil-from-days).
fn format_epoch_utc(secs: u64) -> String {
    let z = secs / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + u64::from(m <= 2);
    format!("{y:04}/{m:02}/{d:02}")
}

/// Parse `SOURCE_DATE_EPOCH` if set and non-empty; fail the build on an invalid value.
fn source_date_epoch() -> Option<String> {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let raw = std::env::var("SOURCE_DATE_EPOCH").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<u64>() {
        Ok(secs) => Some(format_epoch_utc(secs)),
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "error: invalid SOURCE_DATE_EPOCH={raw:?}: {err}");
            std::process::exit(1);
        }
    }
}

/// The version, commit and date of the git tree around the sources.
fn from_git(pkg: String) -> (String, String, String) {
    let commit = git(&["rev-parse", "--short=8", "HEAD"]).unwrap_or_default();
    let version = match git(&["describe", "--tags", "--match", "alcyon-*", "--abbrev=8"]) {
        Some(d) => format!("{pkg}-{}", d.trim_start_matches("alcyon-")),
        None if !commit.is_empty() => format!("{pkg}-g{commit}"),
        None => pkg,
    };
    let date = git(&["log", "-1", "--format=%ct"])
        .and_then(|s| s.parse::<u64>().ok())
        .map_or_else(String::new, format_epoch_utc);
    (version, commit, date)
}

/// The version, commit and date given by the builder, if a version was given.
fn given() -> Option<(String, String, String)> {
    let var = |name: &str| {
        println!("cargo:rerun-if-env-changed={name}");
        std::env::var(name).unwrap_or_default().trim().to_string()
    };
    let (version, commit, date) = (var("ALCYON_BUILD_VERSION"), var("ALCYON_BUILD_COMMIT"), var("ALCYON_BUILD_DATE"));
    (!version.is_empty()).then_some((version, commit, date))
}

fn main() {
    let pkg = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let epoch_date = source_date_epoch();
    let (version, commit, date) = if let Some((v, c, d)) = given() {
        (v, c, if d.is_empty() { epoch_date.unwrap_or_default() } else { d })
    } else {
        let (v, c, git_date) = from_git(pkg);
        (v, c, epoch_date.unwrap_or(git_date))
    };
    println!("cargo:rustc-env=ALCYON_VERSION={version}");
    println!("cargo:rustc-env=ALCYON_COMMIT={commit}");
    println!("cargo:rustc-env=ALCYON_DATE={date}");

    // Run again when HEAD moves (a commit, a checkout) or a tag is added. In a worktree HEAD
    // is in its own git dir, the branches and tags in the common one.
    println!("cargo:rerun-if-changed=build.rs");
    if let (Some(dir), Some(common)) = (git(&["rev-parse", "--git-dir"]), git(&["rev-parse", "--git-common-dir"])) {
        println!("cargo:rerun-if-changed={dir}/HEAD");
        println!("cargo:rerun-if-changed={common}/packed-refs");
        println!("cargo:rerun-if-changed={common}/refs/tags");
        if let Some(head_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
            let path = Path::new(&common).join(head_ref);
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}
