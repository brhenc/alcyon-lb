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

use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !s.is_empty()).then_some(s)
}

/// The version, commit and date of the git tree around the sources.
fn from_git(pkg: String) -> (String, String, String) {
    let commit = git(&["rev-parse", "--short=8", "HEAD"]).unwrap_or_default();
    let version = match git(&["describe", "--tags", "--match", "alcyon-*", "--abbrev=8"]) {
        Some(d) => format!("{pkg}-{}", d.trim_start_matches("alcyon-")),
        None if !commit.is_empty() => format!("{pkg}-g{commit}"),
        None => pkg,
    };
    let date = git(&["log", "-1", "--format=%cd", "--date=format:%Y/%m/%d"]).unwrap_or_default();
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
    let (version, commit, date) = given().unwrap_or_else(|| from_git(pkg));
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
