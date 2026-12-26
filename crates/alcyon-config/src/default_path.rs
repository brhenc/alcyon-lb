// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The global `default-path` keyword.
//!
//! `default-path { current | config | parent | origin <path> }` decides where the files named by
//! a *relative* path in the configuration are loaded from. An absolute path (a leading `/`) is
//! never affected. Alcyon must not `chdir()` (it is multi-threaded, and later code may rely on
//! the working directory), so each relative path is resolved against the current default-path base
//! when the configuration names it: the base depends on the mode and on which configuration file
//! the path comes from, and it is recomputed for each file when several are loaded.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

/// The mode of the global `default-path` keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultPathMode {
    /// Relative paths are read from the process's working directory (the default).
    #[default]
    Current,
    /// Relative paths are read from the directory of the configuration file being parsed.
    Config,
    /// Relative paths are read from the parent of that directory.
    Parent,
    /// Relative paths are read from the given directory.
    Origin,
}

/// The value of the global `default-path` keyword.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefaultPath {
    pub mode: DefaultPathMode,
    /// For `origin`: the directory.
    pub origin: Option<String>,
}

impl DefaultPath {
    /// The base directory that relative paths in the configuration are resolved against, for the
    /// configuration file `file`.
    pub fn base_for(&self, file: &str, cwd: &Path) -> PathBuf {
        match self.mode {
            DefaultPathMode::Current => cwd.to_path_buf(),
            DefaultPathMode::Config => config_dir(file, cwd),
            DefaultPathMode::Parent => parent_dir(file),
            DefaultPathMode::Origin => self
                .origin
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| cwd.to_path_buf()),
        }
    }

    /// Resolve a path named in the configuration against the base for `file`. An absolute path
    /// (starting with `/`) and a reference that names no file (`@`-prefixed, e.g. `@system-ca`,
    /// or `virt@`) are returned unchanged. For `file@`/`opt@` the file after the prefix is
    /// resolved and the prefix is kept.
    pub fn resolve(&self, path: &str, file: &str, cwd: &Path) -> String {
        // `current` (the default) is the working directory, which a relative path already
        // reads from: the path stays as written, so the name `show acl`/`show map` print and
        // the CLI finds a file by is the one in the configuration, as in HAProxy.
        if self.mode == DefaultPathMode::Current
            || path.starts_with('/')
            || path.starts_with('@')
            || path.starts_with("virt@")
        {
            return path.to_string();
        }
        if let Some(rest) = path.strip_prefix("file@").or_else(|| path.strip_prefix("opt@")) {
            let prefix = if path.starts_with("file@") { "file@" } else { "opt@" };
            return format!("{prefix}{}", self.resolve_inner(rest, file, cwd));
        }
        self.resolve_inner(path, file, cwd)
    }

    /// Resolve `path` (no special prefix) against the base for `file`.
    fn resolve_inner(&self, path: &str, file: &str, cwd: &Path) -> String {
        self.base_for(file, cwd).join(path).to_string_lossy().into_owned()
    }
}

/// The directory of the configuration file `file`: the part up to its last `/`, or the current
/// directory if there is no `/`.
fn config_dir(file: &str, cwd: &Path) -> PathBuf {
    match file.rfind('/') {
        Some(pos) => {
            let dir = &file[..pos];
            // A file directly in the root (e.g. `/mode.cfg`): the directory is `/`.
            PathBuf::from(if dir.is_empty() { "/" } else { dir })
        }
        None => cwd.to_path_buf(),
    }
}

/// The parent of the configuration file `file`'s directory: `<dir>/..`, or `..` if there is no
/// `/`.
fn parent_dir(file: &str) -> PathBuf {
    match file.rfind('/') {
        Some(pos) => {
            let dir = &file[..pos];
            if dir.is_empty() {
                PathBuf::from("/..")
            } else {
                PathBuf::from(dir).join("..")
            }
        }
        None => PathBuf::from(".."),
    }
}

/// The path-resolution context for a parse, kept in a thread-local so every read site
/// (errorfile, `http-request return ... file`, `h1-case-adjust-file`, TLS certificates) can
/// resolve a relative path against the current default-path base without the parser passing it
/// around. The binary sets the file starts and the working directory before `parse_str`; the
/// mode itself is updated as the `default-path` directive is parsed.
pub struct PathCtx {
    /// The (line, file) starts of the merged configuration, or `None` for an inline config.
    pub file_starts: Option<Vec<(usize, String)>>,
    /// The process's working directory at start.
    pub cwd: PathBuf,
    /// The `default-path` as parsed so far.
    pub default_path: DefaultPath,
    /// The relative names of map and pattern files, and the file each one is ([`note_files`]).
    named: Vec<(String, String)>,
}

impl Default for PathCtx {
    fn default() -> Self {
        Self {
            file_starts: None,
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            default_path: DefaultPath::default(),
            named: Vec::new(),
        }
    }
}

thread_local! {
    static PATH_CTX: RefCell<PathCtx> = RefCell::new(PathCtx::default());
}

impl PathCtx {
    /// The configuration file the line `line` belongs to, from the file starts (the empty
    /// string when there are none). The starts are in file order, so the file is the last one
    /// whose start is at or before `line`.
    pub fn file_for(&self, line: usize) -> &str {
        self.file_starts
            .as_deref()
            .and_then(|starts| starts.iter().rev().find(|(l, _)| *l <= line))
            .map(|(_, p)| p.as_str())
            .unwrap_or("")
    }

    /// Notes the file that `name`, read at `line`, is, unless an earlier line did.
    fn note(&mut self, name: &str, line: usize) {
        let name = name.strip_prefix("file@").or_else(|| name.strip_prefix("opt@")).unwrap_or(name);
        if name.is_empty() || name.starts_with('/') || name.starts_with("virt@") || self.named.iter().any(|(n, _)| n == name) {
            return;
        }
        let path = self.resolve(name, line);
        self.named.push((name.to_string(), path));
    }

    /// Resolve a path named at `line` against the current default-path base.
    pub fn resolve(&self, path: &str, line: usize) -> String {
        self.default_path.resolve(path, self.file_for(line), &self.cwd)
    }

    /// The configuration file the last loaded configuration file is. The TLS files are loaded
    /// after the whole configuration is read, when HAProxy's working directory points at the
    /// last configuration file; this is the file a TLS path is resolved against.
    pub fn resolve_last_file(&self, path: &str) -> String {
        let file = self
            .file_starts
            .as_deref()
            .and_then(|starts| starts.last())
            .map(|(_, p)| p.as_str())
            .unwrap_or("");
        self.default_path.resolve(path, file, &self.cwd)
    }
}

/// Set the file starts and the working directory for the parse about to happen. The binary calls
/// this before `parse_str`; the mode itself is updated as the `default-path` directive is parsed.
pub fn set_path_ctx(file_starts: Option<Vec<(usize, String)>>, cwd: Option<PathBuf>) {
    PATH_CTX.with(|c| {
        let mut ctx = c.borrow_mut();
        ctx.file_starts = file_starts;
        if let Some(cwd) = cwd {
            ctx.cwd = cwd;
        }
    });
}

/// Reset the parsed `default-path` to the default, for a fresh parse. `parse_str` calls this so a
/// mode set by a previous parse (in the same process) does not leak into this one.
pub fn reset_path_ctx() {
    PATH_CTX.with(|c| {
        let mut ctx = c.borrow_mut();
        ctx.default_path = DefaultPath::default();
        ctx.named.clear();
    });
}

/// Record a parsed `default-path` mode in the current parse context, so the read sites that follow
/// the directive resolve their relative paths against the new base.
pub fn set_default_path(default_path: DefaultPath) {
    PATH_CTX.with(|c| c.borrow_mut().default_path = default_path);
}

/// Resolve a configuration-relative path at `line` using the current parse context.
pub fn resolve_path(path: &str, line: usize) -> String {
    PATH_CTX.with(|c| c.borrow().resolve(path, line))
}

/// The directory a relative path at `line` is in; `None` for the working directory.
pub fn base_dir(line: usize) -> Option<String> {
    PATH_CTX.with(|c| {
        let ctx = c.borrow();
        (ctx.default_path.mode != DefaultPathMode::Current)
            .then(|| ctx.default_path.base_for(ctx.file_for(line), &ctx.cwd).to_string_lossy().into_owned())
    })
}

/// Notes where the map and pattern files that a line names are (`map*(<file>)`,
/// `set-map(<file>)`, `del-acl(<file>)`, `-f <file>` …). `HAProxy` reads such a file once,
/// from the directory of the line that names it first, and knows it by the name written there.
pub(crate) fn note_files(tokens: &[crate::lexer::Token]) {
    PATH_CTX.with(|c| {
        let mut ctx = c.borrow_mut();
        if ctx.default_path.mode == DefaultPathMode::Current {
            return;
        }
        for (i, tok) in tokens.iter().enumerate() {
            if i > 0 && tokens[i - 1].text == "-f" {
                ctx.note(&tok.text, tok.line);
            }
            for (at, _) in tok.text.match_indices('(') {
                if names_a_file(&tok.text[..at]) {
                    let rest = &tok.text[at + 1..];
                    let name = rest.split([',', ')']).next().unwrap_or(rest);
                    ctx.note(name.trim_matches(['"', '\'']), tok.line);
                }
            }
        }
    });
}

/// Whether the argument of the word that ends `text` is a map or pattern file.
fn names_a_file(text: &str) -> bool {
    let word = text.rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-').next().unwrap_or(text);
    word == "map" || word.starts_with("map_") || matches!(word, "set-map" | "del-map" | "add-acl" | "del-acl")
}

/// What [`note_files`] noted since the parse began: each name and its path.
pub fn take_named_files() -> Vec<(String, String)> {
    PATH_CTX.with(|c| std::mem::take(&mut c.borrow_mut().named))
}

/// Resolve a TLS path against the current default-path base, using the last configuration file's
/// directory (the TLS files are loaded after the whole configuration is read).
pub fn resolve_path_last_file(path: &str) -> String {
    PATH_CTX.with(|c| c.borrow().resolve_last_file(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn resolve_absolute_untouched() {
        let dp = DefaultPath { mode: DefaultPathMode::Config, origin: None };
        assert_eq!(dp.resolve("/abs", "f.cfg", &p("/d")), "/abs");
    }

    #[test]
    fn resolve_config() {
        let dp = DefaultPath { mode: DefaultPathMode::Config, origin: None };
        assert_eq!(dp.resolve("files/e503.http", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "/d/pkg/conf/files/e503.http");
        // no slash in the file: the current directory
        assert_eq!(dp.resolve("e503.http", "mode.cfg", &p("/d")), "/d/e503.http");
    }

    #[test]
    fn resolve_parent() {
        let dp = DefaultPath { mode: DefaultPathMode::Parent, origin: None };
        assert_eq!(dp.resolve("e503.http", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "/d/pkg/conf/../e503.http");
        assert_eq!(dp.resolve("files/paths.lst", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "/d/pkg/conf/../files/paths.lst");
        // no slash in the file: base is `..`
        assert_eq!(dp.resolve("e503.http", "mode.cfg", &p("/d")), "../e503.http");
    }

    #[test]
    fn resolve_origin() {
        let dp = DefaultPath { mode: DefaultPathMode::Origin, origin: Some("/d/pkg/files".into()) };
        assert_eq!(dp.resolve("e503.http", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "/d/pkg/files/e503.http");
    }

    #[test]
    fn resolve_current() {
        let dp = DefaultPath::default();
        // The path stays as written: the working directory is where it is read from.
        assert_eq!(dp.resolve("pkg/files/paths.lst", "/d/pkg/conf/mode.cfg", &p("/d")), "pkg/files/paths.lst");
    }

    #[test]
    fn resolve_prefixes() {
        // `virt@` and `@`-prefixed references name no file: returned unchanged.
        let dp = DefaultPath { mode: DefaultPathMode::Config, origin: None };
        assert_eq!(dp.resolve("virt@vlist", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "virt@vlist");
        assert_eq!(dp.resolve("@system-ca", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "@system-ca");
        // `file@`/`opt@`: the file after the prefix is resolved, the prefix is kept.
        assert_eq!(dp.resolve("file@e503.http", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "file@/d/pkg/conf/e503.http");
        assert_eq!(dp.resolve("opt@e503.http", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "opt@/d/pkg/conf/e503.http");
        // An absolute file part is not affected.
        assert_eq!(dp.resolve("file@/abs/m.map", "/d/pkg/conf/mode.cfg", &p("/elsewhere")), "file@/abs/m.map");
    }

    #[test]
    fn base_for_current_is_the_working_directory() {
        assert_eq!(DefaultPath::default().base_for("/d/pkg/conf/mode.cfg", &p("/d")), p("/d"));
    }

    #[test]
    fn resolve_origin_without_origin_falls_back_to_cwd() {
        // An origin-less Origin mode is not produced by the parser; resolve() falls back to the cwd.
        let dp = DefaultPath { mode: DefaultPathMode::Origin, origin: None };
        assert_eq!(dp.resolve("e503.http", "/d/pkg/conf/mode.cfg", &p("/d")), "/d/e503.http");
    }

    #[test]
    fn resolve_parent_root_dir() {
        // A configuration file directly in the root: the parent of `/` is `/`.
        let dp = DefaultPath { mode: DefaultPathMode::Parent, origin: None };
        assert_eq!(dp.resolve("e503.http", "/mode.cfg", &p("/elsewhere")), "/../e503.http");
    }
}
