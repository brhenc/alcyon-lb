// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/pattern.c (`pat_ref`) and src/map.c (the `show/add/set/del/clear
// map|acl` CLI commands).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Pattern references: the files an ACL (`-f`) or a map converter reads, as objects the
//! runtime CLI can list and change while requests are being served.
//!
//! One process-wide registry holds them, so a change made on the stats socket by one thread
//! is what every worker thread matches against on its next request:
//!
//! * a map file's entries live here, indexed for each way a converter matches them
//!   ([`PatTable`]), and [`crate::registry::match_map`] reads them in place;
//! * an ACL file's patterns are compiled once per `(method, -i)` in the same table and read
//!   by [`Matcher::File`].
//!
//! A change on the CLI changes one entry and its indexes, never the whole file (T251).
//!
//! The CLI answers are those measured on `HAProxy 3.5-dev8-885761-29` (see
//! `tests/ops_patref_cli.rs`).

use crate::matcher::Matcher;
use crate::pattable::PatTable;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Whether a reference backs an ACL or a map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefKind {
    Acl,
    Map,
}

impl RefKind {
    const fn word(self) -> &'static str {
        match self {
            Self::Acl => "acl",
            Self::Map => "map",
        }
    }
}

/// What a map's keys are, from the converter that reads it: it decides what `add map`
/// accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKeys {
    Str,
    Int,
    Ip,
    /// `map_reg`: compiled without auto-capture, as an ACL regex.
    Reg,
    /// `map_regm`: every group captures.
    Regm,
}

/// What a map's values must be, from the converter's output type (`map_str_int`, `_ip`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapVals {
    Str,
    Int,
    Ip,
}

/// The key and value types of converter `name` (`map`, `map_<in>`, `map_<in>_<out>`), or
/// `None` when it is no map converter.
#[must_use]
pub fn converter_map(name: &str) -> Option<(MapKeys, MapVals)> {
    let rest = if name == "map" { "str" } else { name.strip_prefix("map_")? };
    let (inp, out) = rest.split_once('_').map_or((rest, ""), |(i, o)| (i, o));
    let keys = match inp {
        "str" | "beg" | "end" | "sub" | "dir" | "dom" => MapKeys::Str,
        "int" => MapKeys::Int,
        "ip" => MapKeys::Ip,
        "reg" => MapKeys::Reg,
        "regm" => MapKeys::Regm,
        _ => return None,
    };
    let vals = match out {
        "" | "key" | "str" => MapVals::Str,
        "int" => MapVals::Int,
        "ip" => MapVals::Ip,
        _ => return None,
    };
    Some((keys, vals))
}

/// The refusal (without the period) of value `val` for a map of values `vals`.
fn map_val_error(vals: MapVals, val: &str) -> Option<String> {
    let ok = match vals {
        MapVals::Str => true,
        MapVals::Int => pat_number(val).is_some(),
        MapVals::Ip => val.parse::<std::net::IpAddr>().is_ok(),
    };
    (!ok).then(|| format!("unable to parse '{val}'"))
}

/// One entry: what `show map` prints is `<id> <key> <value>`.
#[derive(Clone, Debug)]
pub struct PatEntry {
    pub id: u64,
    pub key: String,
    pub val: String,
}

/// The generations of a reference's patterns, kept by the stats socket's `prepare` and
/// `commit`: `curr` is the generation the requests see, `next` the newest prepared one,
/// and `versions` the entries of each prepared, not yet committed, generation. A
/// generation's table is swapped in whole on `commit`, so a request never sees half a
/// version.
///
/// `nodes` mirrors which generation *nodes* HAProxy's per-reference generation tree holds:
/// a node is created by the first append to its generation and deleted only when a purge
/// removes it, so a generation whose entries were all `del`ed still counts as a node.
/// `clear` depends on that: HAProxy's `pat_ref_purge_range` walks the nodes in order and
/// stops at the first one outside its range, so a `clear @<ver>` (or a plain `clear`)
/// purges its generation only when that is the reference's oldest node.
///
/// All of it is CLI-only state, taken only by the `prepare`, `add @<ver>`, `show @<ver>`,
/// `clear @<ver>` and `commit` commands; the request path reads the current table through
/// the `entries` lock and never touches it.
#[derive(Debug)]
struct GenSet {
    curr: u32,
    next: u32,
    nodes: BTreeSet<u32>,
    versions: Vec<(u32, PatTable)>,
}

/// A pattern file, as loaded and as changed since.
#[derive(Debug)]
pub struct PatRef {
    /// The id, set at load and renumbered in configuration order by [`scan_config`]; it is
    /// read from the request/CLI threads, so it is an atomic.
    id: AtomicI32,
    /// Explicit `-u <id>` unique id from the ACL expression, if any (`None` = auto-assigned).
    explicit_id: Option<i32>,
    pub kind: RefKind,
    pub file: String,
    /// The match methods (fetches) that read this reference: `entry_cnt` is the entries
    /// times the distinct methods, as `HAProxy`'s `entry_cnt` counts one per method.
    methods: Mutex<Vec<String>>,
    users: Mutex<Vec<String>>,
    /// Modification time and size of the file when it was read.
    stamp: Mutex<Option<(Option<std::time::SystemTime>, u64)>>,
    map_keys: Mutex<MapKeys>,
    map_vals: Mutex<MapVals>,
    /// The entries, their indexes, and the patterns compiled for every ACL reader.
    entries: RwLock<PatTable>,
    /// The prepared generations (`prepare`, `@<ver>`, `commit`).
    gens: Mutex<GenSet>,
    version: AtomicU64,
    /// Whether any CLI or rule action has changed this reference since it was made:
    /// set by [`changed`](Self::changed), read with an `Acquire` load by an inline
    /// expression's matcher, which answers from its statically compiled patterns
    /// while this is clear and reads the live table once it is set (AGENTS.md
    /// rule 8: no lock read on the request path). A file reference's matcher has no
    /// static copy, so it reads the table either way.
    written: AtomicBool,
    /// Whether a matcher reads this reference's entries, so a CLI change reaches the
    /// request path: a file reference's (and an inline expression's, when
    /// [`crate::expr::Expr::parse`] created it and bound a reader to it). A reference
    /// [`scan_config`] recorded only to number and list it has no matcher, and a change
    /// to it is refused rather than answered with success and dropped.
    live: bool,
    /// The proxy whose ACLs were being compiled when [`crate::expr::Expr::parse`] made
    /// this reference (set by [`with_build_proxy`]), so [`scan_config`]'s adoption can
    /// tell two identical expressions in different proxies apart; `None` for a reference
    /// made outside a proxy's ACLs (a rule's inline condition, a file).
    proxy: Option<String>,
}

/// Locks, taking the data of a lock a panicking thread poisoned: the registry holds plain
/// lists that a panic cannot leave half-written.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn read<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

static REFS: Mutex<Vec<Arc<PatRef>>> = Mutex::new(Vec::new());
static NEXT_ENTRY: AtomicU64 = AtomicU64::new(0x5581_0000);

/// Whether a panic unwound through a change of a pattern reference (T447): its registry, or
/// a reference's entries, keys, values, users or stamp.
pub(crate) fn poisoned() -> bool {
    // One line: a closure that runs only with references loaded still counts as executed.
    // `methods` is not checked: it is only written by the single-threaded config scan, so it
    // cannot be poisoned, unlike the other fields the CLI changes at run time.
    REFS.is_poisoned() || lock(&REFS).iter().any(|r| r.entries.is_poisoned() || r.map_keys.is_poisoned() || r.map_vals.is_poisoned() || r.users.is_poisoned() || r.stamp.is_poisoned() || r.gens.is_poisoned())
}

fn table_of(pairs: Vec<(String, String)>) -> PatTable {
    let mut t = PatTable::new();
    for (key, val) in pairs {
        t.insert(next_entry_id(), &key, &val);
    }
    t
}

fn next_entry_id() -> u64 {
    NEXT_ENTRY.fetch_add(0x40, Ordering::Relaxed)
}

/// Whether generation `v` is older than `genid` by no more than half the generation
/// space: what a `commit` of `genid` drops (`HAProxy`'s `pat_ref_purge_range`, which
/// keeps the future's, so a version prepared after the committed one survives it).
fn superseded(v: u32, genid: u32) -> bool {
    (1..=0x8000_0000).contains(&genid.wrapping_sub(v))
}

/// A version number: `HAProxy`'s `str2uic`, a decimal that stops at the first
/// non-digit and saturates at `u32::MAX`.
fn str2u32(s: &str) -> u32 {
    let mut v: u32 = 0;
    for c in s.bytes() {
        match c {
            b'0'..=b'9' => v = v.saturating_mul(10).saturating_add(u32::from(c - b'0')),
            _ => break,
        }
    }
    v
}

/// The lines of a map file as `(key, value)`: `#` comments and blank lines skipped, the
/// value is what follows the first blank (blanks inside it kept as one space).
fn parse_lines(content: &str) -> Vec<(String, String)> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            (parts[0].to_string(), parts[1..].join(" "))
        })
        .collect()
}

impl PatRef {
    fn new(id: i32, kind: RefKind, file: &str, pairs: Vec<(String, String)>, live: bool) -> Self {
        // HAProxy's `pat_ref_new` starts with an empty generation tree; a loaded file
        // creates the node of generation 0 on its first append. An append never deletes a
        // node (a `del` leaves an emptied one), so the node set is tracked on its own.
        let mut nodes = BTreeSet::new();
        if !pairs.is_empty() {
            nodes.insert(0);
        }
        Self {
            id: AtomicI32::new(id),
            explicit_id: None,
            kind,
            file: file.to_string(),
            methods: Mutex::new(Vec::new()),
            users: Mutex::new(Vec::new()),
            stamp: Mutex::new(None),
            map_keys: Mutex::new(MapKeys::Str),
            map_vals: Mutex::new(MapVals::Str),
            entries: RwLock::new(table_of(pairs)),
            gens: Mutex::new(GenSet { curr: 0, next: 0, nodes, versions: Vec::new() }),
            version: AtomicU64::new(1),
            written: AtomicBool::new(false),
            live,
            proxy: None,
        }
    }

    /// The generation the requests see, and the newest prepared one.
    #[must_use]
    pub fn generations(&self) -> (u32, u32) {
        let st = lock(&self.gens);
        (st.curr, st.next)
    }

    /// The reference's id, set once at load in configuration order.
    #[must_use]
    pub fn id(&self) -> i32 {
        self.id.load(Ordering::Acquire)
    }

    /// Remember the match method (fetch) that reads this reference: `entry_cnt` counts one
    /// entry per distinct method, as in `HAProxy`.
    pub fn add_method(&self, method: &str) {
        let mut m = lock(&self.methods);
        if !m.contains(&method.to_string()) {
            m.push(method.to_string());
        }
    }

    /// `prepare`: a new generation, started empty with the current table's readers. The
    /// new generation's number.
    fn prepare(&self) -> u32 {
        let mut st = lock(&self.gens);
        st.next = st.next.wrapping_add(1);
        let n = st.next;
        st.versions.push((n, PatTable::with_readers_of(&read(&self.entries))));
        n
    }

    /// `add` to a prepared generation (`HAProxy`'s `cli_parse_add_map` with `@<ver>`):
    /// a future generation refuses, the current one is the table itself, and the rest go
    /// into the generation's table, created on first use as `HAProxy`'s does.
    fn add_gen(&self, gen: u32, key: &str, val: &str) -> Result<(), String> {
        if gen == lock(&self.gens).curr {
            return self.add(key, val);
        }
        self.version_future_err(gen)?;
        self.check_key(key)?;
        if self.kind == RefKind::Map {
            self.check_val(val)?;
        }
        let mut st = lock(&self.gens);
        st.nodes.insert(gen);
        if let Some((_, t)) = st.versions.iter_mut().find(|(v, _)| *v == gen) {
            t.insert(next_entry_id(), key, val);
        } else {
            let mut t = PatTable::with_readers_of(&read(&self.entries));
            t.insert(next_entry_id(), key, val);
            st.versions.push((gen, t));
        }
        Ok(())
    }

    /// `commit`: make `genid` the generation the requests see, and drop the generations
    /// it supersedes (`HAProxy`'s `pat_ref_commit` + `pat_ref_purge_range`).
    fn commit(&self, genid: u32) -> Result<(), String> {
        let table = {
            let mut st = lock(&self.gens);
            // A commit is `curr < gen <= next`.
            if !(genid.wrapping_sub(st.curr.wrapping_add(1)) < st.next.wrapping_sub(st.curr))
                || (genid.wrapping_sub(st.curr) as i32) <= 0
            {
                return Err("Version number out of range.".to_string());
            }
            st.curr = genid;
            // The commit purges every generation in the range below `genid`, node for
            // node, and keeps `genid` itself (a later `show @<genid>` still lists its
            // entries) and the not-yet-committed newer ones.
            st.versions.retain(|(v, _)| !superseded(*v, genid));
            st.nodes.retain(|v| !superseded(*v, genid));
            st.versions
                .iter()
                .position(|(v, _)| *v == genid)
                .map(|i| st.versions.remove(i).1)
        };
        let new = match table {
            Some(t) => t,
            // A version that was prepared but never added to: empty, like the one above.
            None => PatTable::with_readers_of(&read(&self.entries)),
        };
        *write(&self.entries) = new;
        self.changed();
        Ok(())
    }

    /// `clear` of a generation. `HAProxy` purges it with `pat_ref_purge_range(gen, gen)`,
    /// which walks the generation nodes in order and stops at the first one outside the
    /// range: the generation is purged (node and entries) only when it is the reference's
    /// oldest node -- an unknown, or not-oldest, one is a no-op. An emptied node still
    /// blocks the ones after it.
    fn clear_gen(&self, gen: u32) {
        let (purge, is_curr) = {
            let st = lock(&self.gens);
            let purge = st.nodes.contains(&gen) && st.nodes.iter().next() == Some(&gen);
            (purge, purge && gen == st.curr)
        };
        if !purge {
            return;
        }
        {
            let mut st = lock(&self.gens);
            st.nodes.remove(&gen);
            st.versions.retain(|(v, _)| *v != gen);
        }
        if is_curr {
            write(&self.entries).clear();
            self.changed();
        }
    }

    /// The `add map|acl @<ver>` error when the version was never prepared.
    fn version_future_err(&self, gen: u32) -> Result<(), String> {
        let st = lock(&self.gens);
        if (gen.wrapping_sub(st.next) as i32) > 0 {
            return Err(format!(
                "Version number in the future, please use 'prepare {}' before.",
                if self.kind == RefKind::Map { "map" } else { "acl" }
            ));
        }
        Ok(())
    }

    /// The version of the entries; it moves on every change.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Whether any CLI or rule action has changed this reference since it was made
    /// (see [`changed`](Self::changed)). An inline expression's matcher uses this as
    /// its write-free fast path: clear means the patterns are still the ones written
    /// in the configuration.
    #[must_use]
    pub fn written(&self) -> bool {
        self.written.load(Ordering::Acquire)
    }

    /// A copy of the entries, in the order they were added.
    #[must_use]
    pub fn entries(&self) -> Vec<PatEntry> {
        read(&self.entries).iter().map(|(id, e)| PatEntry { id, key: e.key.to_string(), val: e.val.to_string() }).collect()
    }

    /// The entries and their indexes, for a lookup.
    pub fn table(&self) -> std::sync::RwLockReadGuard<'_, PatTable> {
        read(&self.entries)
    }

    /// Records a reader of this file: what `show` says it is "used by".
    pub fn add_user(&self, text: String) {
        let mut u = lock(&self.users);
        if !u.contains(&text) {
            u.push(text);
        }
    }

    fn changed(&self) {
        self.version.fetch_add(1, Ordering::AcqRel);
        // The first change retires every inline matcher's static copy of the
        // patterns; it reads the live table from here on.
        self.written.store(true, Ordering::Release);
    }

    /// A reference no matcher reads (one [`scan_config`] recorded only to number and list
    /// it) cannot be changed: the change would be answered with success and dropped
    /// (AGENTS.md rule 5). A reference [`crate::expr::Expr::parse`] created for an inline
    /// expression is live -- its matcher reads the entries through a reader, as a file
    /// reference's does -- so `add`/`del`/`clear` reach the next request.
    /// [`check_key`](Self::check_key) validates first, so a bad pattern gets `HAProxy`'s
    /// own refusal (`add acl #3 y` on `src`).
    fn writable(&self) -> Result<(), String> {
        if !self.live {
            return Err("the inline patterns of an ACL cannot be changed at runtime (not supported); use an ACL file with -f".to_string());
        }
        Ok(())
    }

    fn check_key(&self, key: &str) -> Result<(), String> {
        self.check_key_syntax(key)?;
        self.writable()
    }

    fn check_key_syntax(&self, key: &str) -> Result<(), String> {
        match self.kind {
            RefKind::Map => match map_key_error(*lock(&self.map_keys), key, false) {
                Some(e) => Err(format!("{e}.")),
                None => Ok(()),
            },
            RefKind::Acl => {
                let readers = read(&self.entries).reader_methods();
                // An inline expression has no reader registered: it validates against the
                // match method of its fetch, as `HAProxy` does (`add acl #3 y` on `src` is
                // refused as a bad IP).
                let methods = if readers.is_empty() {
                    lock(&self.methods).clone()
                } else {
                    Vec::new()
                };
                for (method, ci) in readers.iter().map(|(m, ci)| (m.as_str(), *ci)).chain(
                    methods.iter().map(|m| (m.as_str(), false)),
                ) {
                    if method == "reg" {
                        // `HAProxy`'s answer to `add acl` with a regex PCRE2 refuses.
                        alcyon_regex::UserRegex::with_case_nocapture(key, ci).map_err(|e| format!("{}.", regex_refusal(key, &e)))?;
                    } else {
                        Matcher::compile_with_flags(method, key, ci).map_err(|e| format!("{e}."))?;
                    }
                }
                Ok(())
            }
        }
    }

    fn check_val(&self, val: &str) -> Result<(), String> {
        map_val_error(*lock(&self.map_vals), val).map_or(Ok(()), |e| Err(format!("{e}.")))
    }

    fn add(&self, key: &str, val: &str) -> Result<(), String> {
        self.check_key(key)?;
        if self.kind == RefKind::Map {
            self.check_val(val)?;
        }
        // The first append to a generation creates its node, as `HAProxy`'s does.
        {
            let mut st = lock(&self.gens);
            let curr = st.curr;
            st.nodes.insert(curr);
        }
        write(&self.entries).insert(next_entry_id(), key, val);
        self.changed();
        Ok(())
    }

    /// The `add-acl(<file>) <key>` action, and what the CLI's `add acl` adds: the key goes
    /// in when it is not already there (`HAProxy`'s `http_action_set_map` looks the entry up
    /// first and calls `pat_ref_add` only when it is absent), and its value is what an ACL
    /// entry's is.
    pub fn add_acl(&self, key: &str) -> Result<(), String> {
        self.check_key(key)?;
        let mut t = write(&self.entries);
        if !t.has_key(key) {
            t.insert(next_entry_id(), key, "");
        }
        self.changed();
        Ok(())
    }

    /// The `set-map(<file>) <key> <value>` action, and what the CLI's `set map` does: every
    /// entry with the key gets the value, or the entry is added when the key is not there
    /// (`pat_ref_set_elt_duplicate`, then `pat_ref_add`).
    pub fn set_map(&self, key: &str, val: &str) -> Result<(), String> {
        self.check_key(key)?;
        if self.kind == RefKind::Map { self.check_val(val)?; }
        let mut t = write(&self.entries);
        if !t.update_key(key, val) {
            t.insert(next_entry_id(), key, val);
        }
        self.changed();
        Ok(())
    }

    /// The `del-acl(<file>) <key>` and `del-map(<file>) <key>` actions: every entry with the
    /// key is removed, and when none is there `HAProxy`'s `pat_ref_delete` found nothing and
    /// the action is a no-op, as this is.
    pub fn del(&self, key: &str) -> Result<(), String> {
        self.writable()?;
        write(&self.entries).remove_key(key);
        self.changed();
        Ok(())
    }
}

/// The name a pattern file is registered under and the path on disk it reads, if it reads
/// one (`HAProxy`'s `pat_ref_new`, `src/pattern.c`): a `virt@` reference keeps its prefix
/// and has no file; `file@` and `opt@` are stripped, and a plain name is both.
fn pat_file_name(path: &str) -> (String, Option<String>) {
    if path.starts_with("virt@") {
        (path.to_string(), None)
    } else if let Some(p) = path.strip_prefix("file@").or_else(|| path.strip_prefix("opt@")) {
        (p.to_string(), Some(p.to_string()))
    } else {
        (path.to_string(), Some(path.to_string()))
    }
}

/// The reference of ACL file `path`, created (and read) when none is registered. A
/// `virt@` reference has no file and is created empty.
///
/// # Errors
/// The file cannot be read.
pub fn acl_file(path: &str) -> Result<Arc<PatRef>, String> {
    let (name, on_disk) = pat_file_name(path);
    let failed = || format!("failed to open pattern file <{path}>");
    let mut refs = lock(&REFS);
    let stamp = match on_disk.as_ref() {
        Some(p) => Some(std::fs::metadata(p).map_err(|_| failed()).map(|m| (m.modified().ok(), m.len()))?),
        None => None,
    };
    if let Some(r) = refs.iter().find(|r| r.kind == RefKind::Acl && r.file == name) {
        // A file that changed on disk since it was read, and that the CLI has not touched,
        // is read again: parsing an ACL reads its file, as it always did.
        let stale = *lock(&r.stamp) != stamp;
        if stale && r.version() == 1 {
            let Some(p) = on_disk.as_deref() else { return Ok(Arc::clone(r)) };
            let pairs = read_acl_file(p).ok_or_else(failed)?;
            let mut t = write(&r.entries);
            t.clear();
            for (key, val) in pairs {
                t.insert(next_entry_id(), &key, &val);
            }
            drop(t);
            *lock(&r.stamp) = stamp;
        }
        return Ok(Arc::clone(r));
    }
    let pairs = match on_disk {
        Some(ref p) => read_acl_file(p).ok_or_else(failed)?,
        None => Vec::new(),
    };
    let r = Arc::new(PatRef::new(i32::try_from(refs.len()).unwrap_or(i32::MAX), RefKind::Acl, &name, pairs, true));
    *lock(&r.stamp) = stamp;
    refs.push(Arc::clone(&r));
    Ok(r)
}

/// The patterns of an ACL file (`pat_ref_read_from_file`): leading and trailing blanks
/// dropped, a CR ends the line, empty lines and `#` lines skipped.
fn read_acl_file(path: &str) -> Option<Vec<(String, String)>> {
    let text = std::fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&text);
    Some(
        text.split('\n')
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.trim_start_matches([' ', '\t']))
            .map(|l| l.split('\r').next().unwrap_or(l))
            .map(|l| l.trim_end_matches([' ', '\t']))
            .filter(|l| !l.is_empty())
            .map(|l| (l.to_string(), String::new()))
            .collect(),
    )
}

thread_local! {
    /// The proxy whose ACLs [`crate::expr::Expr::parse`] is compiling, set by
    /// [`with_build_proxy`] while a proxy's ACLs are built: [`inline_ref`] stamps the
    /// reference it makes with it. Build is single-threaded and the stamp is only read
    /// by the config scan that follows it.
    static BUILD_PROXY: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Run `f` with `name` as the proxy being built, so an inline reference [`inline_ref`]
/// makes during it carries the proxy (see [`PatRef::proxy`]).
pub fn with_build_proxy<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let prev = BUILD_PROXY.with(|c| c.borrow_mut().replace(name.to_string()));
    let out = f();
    BUILD_PROXY.with(|c| *c.borrow_mut() = prev);
    out
}

/// A reference for an ACL expression's inline patterns (it has no file), created by
/// [`crate::expr::Expr::parse`] and bound to the expression's matcher with a reader: the
/// one copy of the patterns, so `add`/`del`/`clear acl #<id>` change what the next
/// request matches, as `HAProxy`'s `pat_ref_add` on the expression's own reference does.
/// [`scan_config`] adopts it (its where and its id) once the configuration is loaded.
pub(crate) fn inline_ref(patterns: &[String], explicit_id: Option<i32>) -> Arc<PatRef> {
    let mut refs = lock(&REFS);
    let pairs: Vec<(String, String)> = patterns.iter().map(|p| (p.clone(), String::new())).collect();
    let initial = explicit_id.filter(|&id| id != -1).unwrap_or_else(|| i32::try_from(refs.len()).unwrap_or(i32::MAX));
    let mut r = PatRef::new(initial, RefKind::Acl, "", pairs, true);
    r.explicit_id = explicit_id.filter(|&id| id != -1);
    r.proxy = BUILD_PROXY.with(|c| c.borrow().clone());
    let r = Arc::new(r);
    refs.push(Arc::clone(&r));
    r
}

/// A reference for an ACL expression's inline patterns (it has no file), recorded by
/// [`scan_config`] when no parse created the live one (a validation-only pass, or a scan
/// with no engine built): it is listed so that ids are numbered as `HAProxy` numbers
/// them, but no matcher reads it, so its entries cannot be changed at runtime.
/// `patterns` are the patterns written inline, recorded so that `show acl #<id>` lists
/// them.
fn acl_expr(desc: String, patterns: &[&str], explicit_id: Option<i32>) -> Arc<PatRef> {
    let mut refs = lock(&REFS);
    let pairs: Vec<(String, String)> = patterns.iter().map(|p| (p.to_string(), String::new())).collect();
    let initial = explicit_id.filter(|&id| id != -1).unwrap_or_else(|| i32::try_from(refs.len()).unwrap_or(i32::MAX));
    let mut r = PatRef::new(initial, RefKind::Acl, "", pairs, false);
    r.explicit_id = explicit_id.filter(|&id| id != -1);
    let r = Arc::new(r);
    r.add_user(desc);
    refs.push(Arc::clone(&r));
    r
}

/// `regex '<key>' is invalid (error=<why>, erroffset=<n>)`, as `HAProxy` words a regex PCRE2
/// refuses; the offset is left out when the parser did not say where it stopped.
fn regex_refusal(key: &str, e: &alcyon_regex::Error) -> String {
    match e.offset() {
        Some(at) => format!("regex '{key}' is invalid (error={e}, erroffset={at})"),
        None => format!("regex '{key}' is invalid (error={e})"),
    }
}

/// `HAProxy`'s `strl2llrc`: optional `-`, then decimal digits, within `i64`; no `+`, no
/// blanks, no digits is an error (a lone `-` is 0).
fn pat_number(s: &str) -> Option<i64> {
    let (neg, digits) = s.strip_prefix('-').map_or((false, s), |d| (true, d));
    if (!neg && digits.is_empty()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: i128 = 0;
    for b in digits.bytes() {
        v = v * 10 + i128::from(b - b'0');
        if v > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let v = if neg { -v } else { v };
    // the positive form stops at `i64::MAX`
    i64::try_from(v).ok()
}

/// `HAProxy`'s `pat_parse_int`: a number, or a range `a-b`, `a:b`, `-b` (up to), `a-` (from).
fn int_key_error(key: &str) -> Option<String> {
    let range = || Some(format!("'{key}' is not a valid number range"));
    if key.is_empty() {
        return range();
    }
    let Some(at) = key.find([':', '-']) else {
        return pat_number(key).is_none().then(|| format!("'{key}' is not a number"));
    };
    let (lo, hi) = (&key[..at], &key[at + 1..]);
    if at == 0 && !hi.is_empty() {
        return if pat_number(hi).is_none() { range() } else { None };
    }
    if hi.is_empty() {
        return if pat_number(lo).is_none() { range() } else { None };
    }
    match (pat_number(lo), pat_number(hi)) {
        (Some(a), Some(b)) if a <= b => None,
        _ => range(),
    }
}

/// `HAProxy`'s `str2net` / `str62net`: an IPv4 or IPv6 address with an optional `/<bits>` or
/// (IPv4) `/<dotted mask>`. `resolve`: at load `HAProxy` also resolves a name that is not an
/// address; so does this, for a name with a letter in it.
fn ip_key_error(key: &str, resolve: bool) -> Option<String> {
    let bad = || Some(format!("'{key}' is not a valid IPv4 or IPv6 address"));
    let (addr, mask) = key.rsplit_once('/').map_or((key, None), |(a, m)| (a, Some(m)));
    let bits = |m: &str, max: u32| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()) && m.parse::<u32>().is_ok_and(|n| n <= max);
    let v4_mask = mask.is_none_or(|m| if m.contains('.') { m.parse::<std::net::Ipv4Addr>().is_ok() } else { bits(m, 32) });
    if v4_mask && addr.parse::<std::net::Ipv4Addr>().is_ok() {
        return None;
    }
    if mask.is_none_or(|m| bits(m, 128)) && addr.parse::<std::net::Ipv6Addr>().is_ok() {
        return None;
    }
    if resolve && v4_mask && addr.bytes().any(|b| b.is_ascii_alphabetic()) {
        use std::net::ToSocketAddrs as _;
        if (addr, 0).to_socket_addrs().is_ok_and(|mut a| a.any(|a| a.is_ipv4())) {
            return None;
        }
    }
    bad()
}

/// Why `key` cannot be a key of a map read by a converter of kind `keys`, as `HAProxy` words
/// it (without the closing period). `resolve`: the map is being loaded, not changed at
/// runtime.
fn map_key_error(keys: MapKeys, key: &str, resolve: bool) -> Option<String> {
    match keys {
        MapKeys::Str => None,
        MapKeys::Int => int_key_error(key),
        MapKeys::Ip => ip_key_error(key, resolve),
        MapKeys::Reg => alcyon_regex::UserRegex::new_nocapture(key).err().map(|e| regex_refusal(key, &e)),
        MapKeys::Regm => alcyon_regex::UserRegex::new(key).err().map(|e| regex_refusal(key, &e)),
    }
}

/// The first key of map file `path` that a converter of kind `keys` refuses, as `HAProxy`
/// words it when it loads the file: `<why> at line <n> of file '<path>'.` `None` when every
/// key is fine; for a file that cannot be read, `HAProxy`'s message (T343). A key of a regex map is
/// otherwise compiled only when a lookup first reaches it, and one that does not compile
/// then never matches (T277).
#[must_use]
pub fn map_file_error(path: &str, keys: MapKeys, vals: MapVals) -> Option<String> {
    // T343: a map file that cannot be read is refused (`pat_ref_read_from_file`), but for a
    // virtual (`virt@`) or optional (`opt@`) one, which `HAProxy` loads without a file.
    // A `file@`-named file is read like a plain one; only the name it is registered under
    // differs, and this is about the file, not the name.
    let path = path.strip_prefix("file@").unwrap_or(path);
    if path.starts_with("virt@") || path.starts_with("opt@") {
        return None;
    }
    if std::path::Path::new(path).is_dir() {
        return Some(format!("error encountered while reading  <{path}> : Is a directory."));
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return Some(format!("failed to open pattern file <{path}>."));
    };
    text.lines().enumerate().find_map(|(n, l)| {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            return None;
        }
        let mut it = l.split_whitespace();
        let key = it.next()?;
        map_key_error(keys, key, true)
            .or_else(|| it.next().and_then(|v| map_val_error(vals, v)))
            .map(|e| format!("{e} at line {} of file '{path}'.", n + 1))
    })
}

/// The reference of map file `path`, created (and read) when none is registered; `keys` and
/// `user` describe the converter that reads it. `None` when the file cannot be read.
#[must_use]
pub fn map_file(path: &str, keys: MapKeys, user: Option<String>) -> Option<Arc<PatRef>> {
    map_file_typed(path, keys, MapVals::Str, user)
}

/// [`map_file`] for a converter whose output is of type `vals`. A `virt@` reference, and an
/// `opt@` one whose file is not there, is created empty, as `HAProxy` loads them: neither
/// has a file to read.
#[must_use]
pub fn map_file_typed(path: &str, keys: MapKeys, vals: MapVals, user: Option<String>) -> Option<Arc<PatRef>> {
    let (name, on_disk) = pat_file_name(path);
    let mut refs = lock(&REFS);
    let found = refs.iter().find(|r| r.kind == RefKind::Map && r.file == name).cloned();
    let r = if let Some(r) = found {
        r
    } else {
        let pairs = on_disk
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map_or_else(Vec::new, |c| parse_lines(&c));
        let r = Arc::new(PatRef::new(i32::try_from(refs.len()).unwrap_or(i32::MAX), RefKind::Map, &name, pairs, true));
        *lock(&r.map_keys) = keys;
        *lock(&r.map_vals) = vals;
        refs.push(Arc::clone(&r));
        r
    };
    drop(refs);
    if let Some(u) = user {
        r.add_user(u);
    }
    Some(r)
}

/// Resolves `path` to its registered map [`PatRef`], loading it from disk when readable or
/// creating an empty one for `virt@` / `opt@` (when not already registered by `scan_config`).
/// Returns `None` without registering when a plain file does not exist on disk, so load-time
/// argument checks fail without leaving an entry in `show map`.
#[must_use]
pub fn resolve_map(path: &str, keys: MapKeys, vals: MapVals) -> Option<Arc<PatRef>> {
    let (name, on_disk) = pat_file_name(path);
    if let Some(r) = lock(&REFS).iter().find(|r| r.kind == RefKind::Map && r.file == name).cloned() {
        return Some(r);
    }
    if !path.starts_with("virt@") && !path.starts_with("opt@") {
        let p = on_disk.as_deref()?;
        if !std::path::Path::new(p).is_file() {
            return None;
        }
    }
    map_file_typed(path, keys, vals, None)
}

/// Every registered reference of `kind`, in id order.
#[must_use]
pub fn list(kind: RefKind) -> Vec<Arc<PatRef>> {
    let mut v = lock(&REFS).iter().filter(|x| x.kind == kind).cloned().collect::<Vec<_>>();
    v.sort_by_key(|r| r.id());
    v
}

/// The registered reference named `ident`, by `file` or by `#<id>`; `None` when none
/// answers it. The `file@` and `opt@` prefixes are stripped before the name is compared,
/// as `HAProxy`'s `pat_ref_lookup` does (`virt@` names keep theirs, and are found as a
/// whole). The rule actions look their reference up through this, and a reference no one
/// registered answers with `None` as `HAProxy`'s does.
#[must_use]
pub fn lookup(kind: RefKind, ident: &str) -> Option<Arc<PatRef>> {
    let name = ident.strip_prefix("file@").or_else(|| ident.strip_prefix("opt@")).unwrap_or(ident);
    lock(&REFS).iter().find(|r| r.kind == kind && r.file == name).cloned()
}

fn find(kind: RefKind, ident: &str) -> Result<Arc<PatRef>, String> {
    let unknown = || format!("Unknown {} identifier. Please use #<id> or <file>.", if kind == RefKind::Map { "map" } else { "ACL" });
    let refs = list(kind);
    if let Some(id) = ident.strip_prefix('#') {
        let id: i32 = id.parse().map_err(|_| unknown())?;
        refs.into_iter().find(|r| r.id() == id).ok_or_else(unknown)
    } else {
        lookup(kind, ident).ok_or_else(unknown)
    }
}

/// The reference an `add` names. `HAProxy`'s `cli_parse_add_map` looks it up by id or
/// file alone (`pat_ref_lookup_ref`), then refuses an `add acl` on a reference holding
/// samples -- a map's id, as `add acl #3 /y` on the map's reference.
fn find_for_add(kind: RefKind, ident: &str) -> Result<Arc<PatRef>, String> {
    match find(kind, ident) {
        Ok(r) => Ok(r),
        Err(e) => {
            if kind == RefKind::Acl && find_any("ACL", ident).is_ok_and(|r| r.kind == RefKind::Map) {
                return Err("This ACL is shared with a map containing samples. You must use the command 'add map' to add values.".to_string());
            }
            Err(e)
        }
    }
}

/// `get map` and `get acl` look the reference up by id or file without filtering by kind
/// (`HAProxy`'s `pat_ref_lookup_ref`): a `get map` on an ACL's id answers from its entries,
/// and the error names the requested kind, not the one found.
fn find_any(name: &str, ident: &str) -> Result<Arc<PatRef>, String> {
    let unknown = || format!("Unknown {name} identifier. Please use #<id> or <file>.");
    let refs = list(RefKind::Acl).into_iter().chain(list(RefKind::Map)).collect::<Vec<_>>();
    if let Some(id) = ident.strip_prefix('#') {
        let id: i32 = id.parse().map_err(|_| unknown())?;
        refs.into_iter().find(|r| r.id() == id).ok_or_else(unknown)
    } else {
        let file = ident.strip_prefix("file@").or_else(|| ident.strip_prefix("opt@")).unwrap_or(ident);
        refs.into_iter().find(|r| r.file == file).ok_or_else(unknown)
    }
}

/// The match method of an inline ACL fetch or a map converter, as `HAProxy` derives it: the
/// `map_*` converter's suffix is the method, `src`/`dst` match on IPs, a fetch ending in a
/// match-method suffix uses it, and everything else is a string. This is what `entry_cnt`
/// counts per method, and what `add acl` validates the patterns against. Load-time only.
fn match_method_of(fetch: &str) -> String {
    if let Some(suffix) = fetch.strip_prefix("map_") {
        return suffix.to_string();
    }
    match fetch {
        "src" | "dst" => "ip".to_string(),
        _ => match fetch.rsplit_once('_') {
            Some((_, suffix)) if matches!(suffix, "beg" | "end" | "sub" | "dir" | "dom" | "reg" | "len") => suffix.to_string(),
            _ => "str".to_string(),
        },
    }
}

/// Scans the configuration text for the files its ACLs and maps read, so that they are
/// registered in the order they are written, with where they are used. `locate` turns a
/// line of `text` into the file and line it came from; `resolve` turns a relative path named
/// at `line` into the absolute path to read (the global `default-path` decides the base).
pub fn scan_config(text: &str, locate: &dyn Fn(usize) -> (String, usize), resolve: &dyn Fn(&str, usize) -> String) {
    // First line at which each reference is read, and whether it is a file: the ids are
    // renumbered in configuration order (line, file before inline) so they match `HAProxy`'s.
    let mut ordered: Vec<(Arc<PatRef>, usize, bool)> = Vec::new();
    // The section the current line is in (`frontend`/`backend`/`listen` header): an
    // adoption matches on it, so identical expressions in different proxies keep their
    // own references (see [`PatRef::proxy`]).
    let mut section: Option<String> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split(" #").next().unwrap_or(raw);
        let line = if line.trim_start().starts_with('#') { "" } else { line };
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        if matches!(tokens[0], "frontend" | "backend" | "listen") {
            section = tokens.get(1).map(|s| s.to_string());
        }
        let (file, fline) = locate(n + 1);
        // Each ACL expression is a reference of its own (patterns written inline), after the
        // references of the files its `-f` options name: `acl <name> <expr>` and `{ <expr> }`.
        let mut groups: Vec<&[&str]> = Vec::new();
        if tokens[0] == "acl" && tokens.len() > 2 {
            groups.push(&tokens[2..]);
        } else {
            for (i, t) in tokens.iter().enumerate() {
                if *t == "{" {
                    let end = tokens[i..].iter().position(|t| *t == "}").map_or(tokens.len(), |e| i + e);
                    groups.push(&tokens[i + 1..end]);
                }
            }
        }
        for group in groups {
            let Some(fetch) = group.first() else { continue };
            let name = fetch.split('(').next().unwrap_or(fetch);
            // The patterns written inline, and the files the `-f` options name: the file
            // reference's method is the fetch's (or the `-m` one), and the inline patterns are
            // recorded so that `show acl #<id>` lists them. The flags are `parse_acl_expr`'s:
            // `-i`, `-n`, `-M`, `-f <file>`, `-m <method>`, `-u <id>`; after `--` every word
            // is a pattern.
            let mut patterns: Vec<&str> = Vec::new();
            let mut files: Vec<Arc<PatRef>> = Vec::new();
            let mut method = None;
            let mut case_insensitive = false;
            let mut explicit_id: Option<i32> = None;
            let mut i = 1;
            let mut flags = true;
            while i < group.len() {
                let w = group[i];
                match w {
                    "-f" if flags && i + 1 < group.len() => {
                        if let Ok(r) = acl_file(&resolve(group[i + 1], n + 1)) {
                            r.add_user(format!("acl at file '{file}' line {fline}"));
                            files.push(r);
                        }
                        i += 2;
                    }
                    "-m" if flags && i + 1 < group.len() => {
                        method = Some(group[i + 1].to_string());
                        i += 2;
                    }
                    "-i" if flags => {
                        case_insensitive = true;
                        i += 1;
                    }
                    "-u" if flags && i + 1 < group.len() => {
                        explicit_id = crate::expr::parse_unique_id(group[i + 1]).filter(|&id| id != -1);
                        i += 2;
                    }
                    "-n" | "-M" if flags => i += 1,
                    "--" if flags => {
                        flags = false;
                        i += 1;
                    }
                    _ => {
                        patterns.push(w);
                        i += 1;
                    }
                }
            }
            let method_override = method.clone();
            let method = method.unwrap_or_else(|| match_method_of(name));
            let n_files = files.len();
            for r in files {
                r.add_method(&method);
                record_first(&mut ordered, r, n + 1, true);
            }
            // The live reference `Expr::parse` created for this group, adopted so that
            // its id and where are numbered in configuration order; the recorded
            // reference is the fallback when no parse made one.
            let desc = format!("acl '{name}' file '{file}' line {fline}");
            if let Some(adopted) = adopt_inline(&ordered, &desc, fetch, method_override.as_deref(), &patterns, n_files, case_insensitive, explicit_id, section.as_deref()) {
                record_first(&mut ordered, adopted, n + 1, false);
            } else {
                let r = acl_expr(desc, &patterns, explicit_id);
                r.add_method(&method);
                record_first(&mut ordered, r, n + 1, false);
            }
        }
        // `map(<file>,...)`, `map_beg(<file>,...)`, ...: the sample converters register the
        // files they read. The `set-map(<file>)` and `del-map(<file>)` actions do not: like
        // `HAProxy`'s `http_action_set_map`, they look the reference up at run time and do
        // nothing when no converter or `acl` line loaded it, so a `-` before `map` is no
        // converter.
        let mut from = 0;
        while let Some(at) = line[from..].find("map") {
            let start = from + at;
            from = start + 3;
            let before = line[..start].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                continue;
            }
            let rest = &line[start..];
            let name_len = rest.find('(').unwrap_or(0);
            let name = &rest[..name_len];
            let Some((keys, vals)) = converter_map(name) else { continue };
            let args = &rest[name_len + 1..];
            let end = args.find([',', ')']).unwrap_or(args.len());
            let path = args[..end].trim_matches(['"', '\'']);
            if !path.is_empty() {
                if let Some(r) = map_file_typed(&resolve(path, n + 1), keys, vals, Some(format!("map at file '{file}' line {fline}"))) {
                    r.add_method(&match_method_of(name));
                    record_first(&mut ordered, r, n + 1, true);
                }
            }
        }
    }
    // Renumber every reference in configuration order: line, with a file before the inline
    // expression on the same line. The references `scan_config` did not meet keep the order
    // they were registered in (they get the largest lines).
    let meta = |r: &Arc<PatRef>| ordered
        .iter()
        .find(|(x, _, _)| Arc::ptr_eq(x, r))
        .map(|(_, l, f)| (*l, *f))
        .unwrap_or((usize::MAX, false));
    let all: Vec<Arc<PatRef>> = list(RefKind::Acl).into_iter().chain(list(RefKind::Map)).collect();
    let mut sorted: Vec<(usize, bool, Arc<PatRef>)> = all.into_iter().map(|r| (meta(&r).0, meta(&r).1, r)).collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| (!a.1).cmp(&!b.1)));
    // HAProxy's `pattern_finalize_config`: references with an explicit `-u <id>` keep it;
    // the rest take sequential ids starting at 0, skipping every claimed explicit id.
    let mut claimed: HashSet<i32> = HashSet::new();
    for (_, _, r) in &sorted {
        if let Some(id) = r.explicit_id {
            r.id.store(id, Ordering::Relaxed);
            claimed.insert(id);
        }
    }
    let mut next_id: i32 = 0;
    for (_, _, r) in &sorted {
        if r.explicit_id.is_none() {
            while claimed.contains(&next_id) {
                next_id = next_id.saturating_add(1);
            }
            r.id.store(next_id, Ordering::Relaxed);
            claimed.insert(next_id);
            next_id = next_id.saturating_add(1);
        }
    }
}

/// The live reference [`crate::expr::Expr::parse`] created for this group, if any: the
/// one whose single reader is the group's method and case flag and whose entries are
/// exactly the group's patterns as the parse normalized them, and which no earlier group
/// has adopted. Adopting it gives it the group's where and its id in configuration
/// order, as the file references get theirs. `None` when no parse made one (a
/// validation-only pass, or a scan with no engine built): the caller records a
/// listing-only reference instead.
#[allow(clippy::too_many_arguments)]
fn adopt_inline(
    ordered: &[(Arc<PatRef>, usize, bool)],
    desc: &str,
    fetch: &str,
    forced: Option<&str>,
    raw_patterns: &[&str],
    n_files: usize,
    case_insensitive: bool,
    explicit_id: Option<i32>,
    section: Option<&str>,
) -> Option<Arc<PatRef>> {
    // The method and patterns as `Expr::parse_with` computes them: an ACL keyword's own
    // method, else the fetch's (or its last converter's) output type; the `int`
    // operators folded in. A group the parse refused (an unknown `-m`, a bad range)
    // makes no live reference, so a failure here is no adoption.
    let mut segments = fetch.split(',');
    let raw_name = segments.next().unwrap_or(fetch).split('(').next().unwrap_or(fetch);
    let converters: Vec<(String, Vec<String>)> = segments
        .map(|s| (s.split('(').next().unwrap_or(s).to_string(), Vec::new()))
        .collect();
    let (canonical, default_method) = crate::expr::acl_keyword(raw_name)
        .map_or((raw_name, "found"), |(f, m)| (f, m));
    let canonical = crate::expr::fetch_alias(canonical).unwrap_or(canonical);
    let has_patterns = n_files > 0 || !raw_patterns.is_empty();
    let method = if let Some(forced) = forced {
        forced
    } else if has_patterns && default_method == "found" {
        crate::expr::default_match_method(canonical, &converters)
    } else {
        default_method
    };
    if !has_patterns || method == "found" {
        return None;
    }
    let patterns = normalize_patterns(method, canonical, raw_patterns)?;
    list(RefKind::Acl).into_iter().find(|r| {
        r.live
            && r.file.is_empty()
            && r.explicit_id == explicit_id
            // When both know their proxy, an identical expression in another proxy is
            // not this group's: the proxies build in listen/backend/frontend order, not
            // configuration order, so first-match alone swaps them (C0228).
            && !matches!((section, r.proxy.as_deref()), (Some(s), Some(p)) if s != p)
            && !ordered.iter().any(|(x, _, _)| Arc::ptr_eq(x, r))
            && {
                let readers = read(&r.entries).reader_methods();
                readers.len() == 1 && readers[0] == (method.to_string(), case_insensitive)
                    && r.entries().into_iter().map(|e| e.key).collect::<Vec<_>>() == patterns
            }
    }).map(|r| {
        r.add_user(desc.to_string());
        r.add_method(method);
        r
    })
}

/// The patterns of a group as [`crate::expr::Expr::parse_with`] stores them: unescaped,
/// with the `int` operators (`eq`, `ge`, ...) folded into ranges.
fn normalize_patterns(method: &str, fetch_name: &str, raw: &[&str]) -> Option<Vec<String>> {
    if method != "int" {
        return Some(raw.iter().map(|w| crate::expr::unescape_pattern(w)).collect());
    }
    let mut op = "eq";
    let mut out = Vec::with_capacity(raw.len());
    for word in raw {
        if matches!(*word, "eq" | "ge" | "gt" | "le" | "lt") {
            op = word;
            continue;
        }
        let word = crate::expr::unescape_pattern(word);
        let word = if fetch_name == "req.ssl_ver" {
            crate::expr::dotted_ver(&word).ok()?  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        } else {
            word
        };
        out.push(crate::expr::int_pattern_with_op(op, &word).ok()?);
    }
    Some(out)
}

/// Add a reference to `ordered` the first time it is met (its first line), keeping the
/// configuration order.
fn record_first(ordered: &mut Vec<(Arc<PatRef>, usize, bool)>, r: Arc<PatRef>, line: usize, is_file: bool) {
    if ordered.iter().any(|(x, _, _)| Arc::ptr_eq(x, &r)) {
        return;
    }
    ordered.push((r, line, is_file));
}

/// `# id (file) description` and one line per reference.
fn show_list(kind: RefKind) -> String {
    let mut out = String::from("# id (file) description\n");
    for r in list(kind) {
        // `HAProxy` writes `used by X, by Y` (a `by` before each user); an inline
        // expression has a single user, so the join leaves it alone.
        let users = lock(&r.users).join(", by ");
        // `entry_cnt` is `ref->entry_cnt`: the entries of every generation, not only the
        // current one (a `prepare` + `add @<ver>` raises it before the `commit`), each counted
        // once per distinct method that reads the reference.
        let n = {
            let st = lock(&r.gens);
            let entries = read(&r.entries).len() + st.versions.iter().map(|(_, t)| t.len()).sum::<usize>();
            entries * lock(&r.methods).len().max(1)
        };
        let (curr, next) = r.generations();
        let what = if r.file.is_empty() { users } else { format!("pattern loaded from file '{}' used by {users}", r.file) };
        let _ = writeln!(out, "{} ({}) {what}. curr_ver={curr} next_ver={next} entry_cnt={n}", r.id(), r.file);
    }
    out
}

fn show_entries(r: &PatRef) -> String {
    let t = read(&r.entries);
    show_table(&t, r.kind)
}

fn show_table(t: &PatTable, kind: RefKind) -> String {
    let mut out = String::new();
    for (id, e) in t.iter() {
        match kind {
            RefKind::Map => {
                let _ = writeln!(out, "0x{:x} {} {}", id, e.key, e.val);
            }
            RefKind::Acl => {
                let _ = writeln!(out, "0x{:x} {}", id, e.key);
            }
        }
    }
    out
}

/// `get map <id> <key>` (`HAProxy`'s `cli_parse_get_map` + `cli_io_handler_map_lookup`),
/// what the CLI prints, without the closing empty line.
///
/// The line is built piece by piece against a `limit` of bytes: `HAProxy` assembles the
/// answer in one `tune.bufsize` trash chunk, and a piece that does not fit is dropped
/// whole — a value longer than the chunk leaves the line truncated after
/// `key="..."` instead of losing the connection (T281).
///
/// # Errors
/// What the CLI answers for a missing argument or an unknown reference.
pub fn get_map(id: Option<&str>, key: Option<&str>, limit: usize) -> Result<String, String> {
    let missing = "Missing map identifier and/or key.";
    let (Some(id), Some(key)) = (id, key) else {
        return Err(missing.to_string());
    };
    let r = find_any("map", id)?;
    let keys = *lock(&r.map_keys);
    let vals = *lock(&r.map_vals);
    let hit = {
        let t = read(&r.entries);
        match keys {
            MapKeys::Str => t.match_str(key),
            MapKeys::Int => t.match_int(key),
            MapKeys::Ip => t.match_ip(key),
            MapKeys::Reg => t.match_reg(key),
            // `match_regm` answers the value with the `\<n>` groups substituted, but the
            // CLI prints the stored pattern value (`pat->ref->sample`), so take the raw
            // value of the entry that matched.
            MapKeys::Regm => t.match_regm(key).map(|(_, k)| {
                let v = t.iter().find(|(_, e)| e.key.as_ref() == k.as_str()).map(|(_, e)| e.val.to_string()).unwrap_or_default();
                (v, k)
            }),
        }
    };
    let method = match keys {
        MapKeys::Str => "str",
        MapKeys::Int => "int",
        MapKeys::Ip => "ip",
        MapKeys::Reg => "reg",
        MapKeys::Regm => "regm",
    };
    let mut line = String::new();
    let put = |line: &mut String, piece: &str| {
        if line.len() + piece.len() <= limit {
            line.push_str(piece);
        }
    };
    put(&mut line, &format!("type={method}"));
    put(&mut line, ", case=sensitive");
    match hit {
        None => put(&mut line, ", found=no"),
        Some((v, k)) => {
            // `match_*` answers `(value, key)`.
            put(&mut line, ", found=yes");
            // `str`, `beg` and `ip` map through an ebtree, the rest are lists.
            put(&mut line, if matches!(keys, MapKeys::Int | MapKeys::Reg | MapKeys::Regm) { ", idx=list" } else { ", idx=tree" });
            // Pieces that do not fit in the CLI buffer are dropped whole. Compute the
            // length before building the piece so an oversized key/value never allocates
            // a piece that is immediately discarded.
            if line.len() + 8 + k.len() <= limit {
                line.push_str(&format!(", key=\"{k}\""));
            }
            if v.is_empty() {
                // An entry without a value (an ACL pattern) answers `value=none`.
                if line.len() + 12 <= limit {
                    line.push_str(", value=none");
                }
            } else {
                // `smp_to_type` names of the stored value's sample type.
                let value_type = match vals {
                    MapVals::Str => "str",
                    MapVals::Int => "sint",
                    MapVals::Ip => if v.contains(':') { "ipv6" } else { "ipv4" },
                };
                if line.len() + 19 + value_type.len() + v.len() <= limit {
                    line.push_str(&format!(", value=\"{v}\", type=\"{value_type}\""));
                }
            }
        }
    }
    put(&mut line, "\n");
    Ok(line)
}

/// `get acl <id> <value>` (`HAProxy`'s `cli_parse_get_acl`, reusing
/// `cli_io_handler_map_lookup`): one line per ACL reader of the file, in the order they
/// were registered, each saying whether the sample matched one of the reader's patterns
/// and, when it did, the first one, in file order.
///
/// # Errors
/// What the CLI answers for a missing argument or an unknown reference.
pub fn get_acl(id: Option<&str>, key: Option<&str>, limit: usize) -> Result<String, String> {
    let missing = "Missing ACL identifier and/or key.";
    let (Some(id), Some(key)) = (id, key) else {
        return Err(missing.to_string());
    };
    let r = find(RefKind::Acl, id)?;
    let t = read(&r.entries);
    let sample = crate::sample::Sample::Str(key.to_string());
    let mut out = String::new();
    for (i, (method, ci)) in t.reader_methods().iter().enumerate() {
        let mut line = String::new();
        let put = |line: &mut String, piece: &str| {
            if line.len() + piece.len() <= limit {
                line.push_str(piece);
            }
        };
        put(&mut line, &format!("type={method}"));
        put(&mut line, if *ci { ", case=insensitive" } else { ", case=sensitive" });
        match t.reader_match(i, &sample) {
            None => put(&mut line, ", match=no"),
            Some(pat) => {
                put(&mut line, ", match=yes");
                // `str`, `beg` and `ip` map through an ebtree, the rest are lists.
                put(&mut line, if matches!(method.as_str(), "str" | "beg" | "ip") { ", idx=tree" } else { ", idx=list" });
                if line.len() + 10 + pat.len() <= limit {
                    line.push_str(&format!(", pattern=\"{pat}\""));
                }
            }
        }
        put(&mut line, "\n");
        out.push_str(&line);
    }
    Ok(out)
}

/// Runs `show|add|set|del|clear|prepare|commit map|acl <args>` (`verb` and `kind` already
/// split off). `payload` carries the lines of an `add map <id> <<` command. The answer is
/// what the CLI prints, without the closing empty line.
#[must_use]
pub fn command(verb: &str, kind: RefKind, args: &[&str], payload: Option<&str>) -> String {
    match run(verb, kind, args, payload) {
        Ok(s) => s,
        Err(e) => format!("{e}\n"),
    }
}

/// `@<ver> <ref>`: the versioned form of `add`, `show`, `clear` and `commit` carries the
/// version before the identifier. The other commands do not parse it: `@` reaches the
/// lookup as part of the name, where it is not found.
fn versioned<'a>(args: &[&'a str]) -> (Option<u32>, Option<&'a str>) {
    match args.first() {
        Some(a0) if a0.starts_with('@') => (Some(str2u32(&a0[1..])), args.get(1).copied()),
        _ => (None, args.first().copied()),
    }
}

#[allow(clippy::too_many_lines)]
///
/// # Errors
/// What the CLI answers when it refuses the command.
pub fn run(verb: &str, kind: RefKind, args: &[&str], payload: Option<&str>) -> Result<String, String> {
    let word = kind.word();
    let unknown = || format!("Unknown {} identifier. Please use #<id> or <file>.", if kind == RefKind::Map { "map" } else { "ACL" });
    let missing_id = || format!("Missing {} identifier.", if kind == RefKind::Map { "map" } else { "ACL" });
    // `@<ver> <ref>`: the versioned form of `add`, `show`, `clear` and `commit` carries
    // the version before the identifier. The other commands do not parse it: `@` reaches
    // the lookup as part of the name, where it is not found.
    match verb {
        "show" => {
            let (gen, id) = versioned(args);
            let out = match (gen, id) {
                (None, None) => show_list(kind),
                (None, Some(id)) => {
                    let r = find(kind, id)?;
                    show_entries(&r)
                }
                (Some(_), None) => return Err(unknown()),
                (Some(g), Some(id)) => {
                    let r = find(kind, id)?;
                    if g == lock(&r.gens).curr {
                        show_entries(&r)
                    } else {
                        let st = lock(&r.gens);
                        st.versions.iter().find(|(v, _)| *v == g).map(|(_, t)| show_table(t, kind)).unwrap_or_default()
                    }
                }
            };
            Ok(out)
        }
        "clear" => {
            let (gen, id) = versioned(args);
            let Some(id) = id else {
                // Both `clear map` and `clear map @<ver>` with no identifier.
                return Err(missing_id());
            };
            let r = find(kind, id)?;
            r.writable()?;
            // A plain `clear` purges the current generation, through the same rule as a
            // `clear @<ver>`: only when that generation is the reference's oldest node.
            r.clear_gen(gen.unwrap_or_else(|| r.generations().0));
            Ok(String::new())
        }
        "add" => {
            let (gen, rest): (Option<u32>, &[&str]) = match args.first() {
                Some(a0) if a0.starts_with('@') => (Some(str2u32(&a0[1..])), &args[1..]),
                _ => (None, args),
            };
            if let Some(body) = payload.filter(|_| kind == RefKind::Map && rest.len() == 1) {
                let r = find(kind, rest[0])?;
                if let Some(g) = gen {
                    r.version_future_err(g)?;
                }
                for line in body.lines() {
                    let mut it = line.split_whitespace();
                    let Some(key) = it.next() else { continue };
                    let Some(val) = it.next() else { return Err(format!("Missing value for key '{key}'.")) };
                    match gen {
                        None => r.add(key, val)?,
                        Some(g) => r.add_gen(g, key, val)?,
                    }
                }
                return Ok(String::new());
            }
            let usage = if kind == RefKind::Map {
                "'add map' expects three parameters (map identifier, key and value) or one parameter (map identifier) and a payload".to_string()
            } else {
                "'add acl' expects two parameters: ACL identifier and pattern.".to_string()
            };
            let want = if kind == RefKind::Map { 3 } else { 2 };
            if rest.len() < want {
                return Err(usage);
            }
            let r = find_for_add(kind, rest[0])?;
            let val = if kind == RefKind::Map { rest[2] } else { "" };
            match gen {
                None => r.add(rest[1], val)?,
                Some(g) => r.add_gen(g, rest[1], val)?,
            }
            Ok(String::new())
        }
        "prepare" => {
            let Some(id) = args.first().copied() else {
                return Err(unknown());
            };
            let r = find(kind, id)?;
            Ok(format!("New version created: {}\n", r.prepare()))
        }
        "commit" => {
            let (gen, id) = versioned(args);
            let Some(gen) = gen else {
                return Err("Missing version number.".to_string());
            };
            let Some(id) = id else {
                return Err(missing_id());
            };
            let r = find(kind, id)?;
            r.commit(gen)?;
            Ok(String::new())
        }
        "set" => {
            if kind != RefKind::Map || args.len() < 3 {
                return Err("'set map' expects three parameters: map identifier, key and value.".to_string());
            }
            let r = find(kind, args[0])?;
            r.check_val(args[2])?;
            let hit = {
                let mut t = write(&r.entries);
                let ids = t.ids(args[1]);
                for id in &ids {
                    t.set_val(*id, args[2]);
                }
                !ids.is_empty()
            };
            if !hit {
                return Err(if args[1].starts_with('#') { "key or pattern not found." } else { "entry not found." }.to_string());
            }
            r.changed();
            Ok(String::new())
        }
        "del" => {
            if args.len() < 2 {
                return Err(format!(
                    "This command expects two parameters: {} identifier and key.",
                    if kind == RefKind::Map { "map" } else { "ACL" }
                ));
            }
            let r = find(kind, args[0])?;
            r.writable()?;
            let removed = {
                let mut t = write(&r.entries);
                t.ids(args[1]).into_iter().filter(|id| t.remove(*id)).count()
            };
            // `HAProxy`'s `pat_ref_delete` found nothing: the entry is not in the current
            // generation, and the CLI says so, `#<id>` reference or key.
            if removed == 0 {
                return Err("Key not found.".to_string());
            }
            r.changed();
            Ok(String::new())
        }
        _ => Err(format!("Unknown {word} command.")),
    }
}

/// An ACL's `-f` file as a matcher: the patterns of the file, compiled once per method in
/// the file's table and kept up to date entry by entry when the CLI changes the file.
/// An inline expression's matcher is the same, but keeps a statically compiled copy of
/// the patterns it was written with, and answers from that copy while the reference
/// has not been changed: an `Acquire` load of [`PatRef::written`](PatRef::written)
/// is the whole request-path cost, no lock (AGENTS.md rule 8).
#[derive(Debug)]
pub struct FileMatcher {
    pat: Arc<PatRef>,
    /// The reader's index in the table.
    reader: usize,
    /// The patterns written inline, compiled once: `Some` only for an inline
    /// expression's matcher, `None` for a `-f` file's, which has no static copy.
    static_matchers: Option<Vec<Matcher>>,
}

impl FileMatcher {
    /// # Errors
    /// A pattern of the file does not compile with `method`.
    pub fn new(pat: Arc<PatRef>, method: &str, case_insensitive: bool) -> Result<Self, String> {
        let reader = write(&pat.entries).reader(method, case_insensitive)?;
        Ok(Self { pat, reader, static_matchers: None })
    }

    /// An inline expression's matcher, bound to its reference's reader and keeping a
    /// static copy of `patterns` for the fast path. The reader is registered first,
    /// as for a file, so a pattern the method cannot compile is refused the same way.
    ///
    /// # Errors
    /// A pattern does not compile with `method`.
    pub fn new_inline(pat: Arc<PatRef>, patterns: &[String], method: &str, case_insensitive: bool) -> Result<Self, String> {
        let reader = write(&pat.entries).reader(method, case_insensitive)?;
        let mut static_matchers = Vec::with_capacity(patterns.len());
        for p in patterns {
            static_matchers.push(Matcher::compile_with_flags(method, p, case_insensitive)?);
        }
        Ok(Self { pat, reader, static_matchers: Some(static_matchers) })
    }

    /// The static copy, while the reference is still exactly as written; `None` for a
    /// `-f` file, and for an inline reference the CLI has changed.
    fn static_list(&self) -> Option<&[Matcher]> {
        self.static_matchers.as_deref().filter(|_| !self.pat.written.load(Ordering::Acquire))
    }

    /// Whether any pattern of the file matches `sample`, as the file is now.
    #[must_use]
    pub fn matches(&self, sample: &crate::sample::Sample) -> bool {
        if let Some(list) = self.static_list() {
            return list.iter().any(|m| m.matches(sample));
        }
        read(&self.pat.entries).compiled(self.reader).any(|m| m.matches(sample))
    }

    /// Whether any pattern of the file matches `sample`, as the file is now: on the
    /// `Smp` directly, so the request path pays no conversion (and no spare string) for
    /// a pattern read from a reference.
    #[must_use]
    pub fn matches_smp(&self, sample: &crate::sample::Smp) -> bool {
        if let Some(list) = self.static_list() {
            return list.iter().any(|m| m.matches_smp(sample));
        }
        read(&self.pat.entries).compiled(self.reader).any(|m| m.matches_smp(sample))
    }

    /// Whether the file has no pattern now.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        read(&self.pat.entries).is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::Sample;

    /// The references are process-wide and [`scan_config`] renumbers them all, so a test
    /// that holds an id must not run beside one that scans.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn tmp(name: &str, text: &str) -> String {
        let p = std::env::temp_dir().join(format!("alcyon-t171-{}-{name}", std::process::id()));
        std::fs::write(&p, text).expect("write");
        p.display().to_string()
    }

    #[test]
    fn a_file_matcher_follows_the_commands() {
        let _serial = serial();
        let path = tmp("a.acl", "/x\n");
        let r = acl_file(&path).expect("file");
        let m = Matcher::File(Arc::new(FileMatcher::new(Arc::clone(&r), "beg", false).expect("matcher")));
        let s = |t: &str| Sample::Str(t.to_string());
        assert!(m.matches(&s("/x1")) && !m.matches(&s("/z")));
        assert_eq!(command("add", RefKind::Acl, &[&path, "/z"], None), "");
        assert!(m.matches(&s("/z1")));
        r.add_user("acl at file 'c' line 1".to_string());
        r.add_user("acl at file 'c' line 1".to_string());
        assert_eq!(command("frob", RefKind::Acl, &[&path], None), "Unknown acl command.\n");
        // A pattern no reader can compile is refused, and the file is unchanged.
        let ints = tmp("i.acl", "5\n");
        let ri = acl_file(&ints).expect("file");
        let mi = FileMatcher::new(Arc::clone(&ri), "int", false).expect("matcher");
        assert!(command("add", RefKind::Acl, &[&ints, "x"], None).contains('x'));
        assert_eq!(ri.entries().len(), 1);
        assert!(!mi.is_empty());
        // `del` by the id `show` prints.
        let id = format!("#0x{:x}", r.entries()[0].id);
        assert_eq!(command("del", RefKind::Acl, &[&path, &id], None), "");
        assert!(!m.matches(&s("/x1")));
        assert_eq!(command("del", RefKind::Acl, &[&path, "#0xdead"], None), "Key not found.\n");
        // A reload of the file on disk is picked up by a new parse until the CLI has edited it.
        let reread = tmp("r.acl", "/a\n");
        let rr = acl_file(&reread).expect("file");
        std::fs::write(&reread, "/a\n/bb\n").expect("write");
        assert_eq!(acl_file(&reread).expect("file").entries().len(), 2);
        assert_eq!(rr.entries().len(), 2);
        assert_eq!(command("clear", RefKind::Acl, &[&reread], None), "");
        std::fs::write(&reread, "/a\n/bb\n/ccc\n").expect("write");
        assert!(acl_file(&reread).expect("file").entries().is_empty(), "edited by the CLI: kept");
    }

    /// An inline expression's matcher answers from its statically compiled patterns
    /// until the first change to its reference (FB-C0228): no lock read on the
    /// request path. A table edit that does not go through `changed` stays invisible
    /// to the static path, which is what proves the path is taken; the first `add`
    /// flips the flag and the live table answers from then on.
    #[test]
    fn an_inline_matcher_takes_the_static_path_until_a_change() {
        let _serial = serial();
        let patterns: Vec<String> = vec!["/x".to_string()];
        let r = inline_ref(&patterns, None);
        assert!(!r.written());
        let m = FileMatcher::new_inline(Arc::clone(&r), &patterns, "beg", false).expect("matcher");
        let s = |t: &str| Sample::Str(t.to_string());
        assert!(m.matches(&s("/x1")) && !m.matches(&s("/z")));
        assert!(m.matches_smp(&crate::sample::Smp::of_sample(&s("/x1"))));
        {
            let mut t = write(&r.entries);
            t.insert(next_entry_id(), "/z", "");
        }
        assert!(!m.matches(&s("/z1")), "the static copy must not see the unannounced insert");
        r.add("/z", "").expect("add");
        assert!(r.written());
        assert!(m.matches(&s("/z1")), "the first change must reach the next match");
        r.del("/x").expect("del");
        assert!(!m.matches(&s("/x1")), "a del must reach the next match too");
    }

    #[test]
    fn key_parsers_follow_haproxy_at_the_edges() {
        let _serial = serial();
        // strl2llrc rejects what overflows, however many digits
        assert_eq!(int_key_error("99999999999999999999999999999999999999999"), Some("'99999999999999999999999999999999999999999' is not a number".to_string()));
        // an empty key is "not a valid number range" (pat_parse_int)
        assert_eq!(int_key_error(""), Some("'' is not a valid number range".to_string()));
        // at load a name is resolved, as HAProxy does; at runtime it is not
        assert_eq!(ip_key_error("localhost", true), None);
        assert!(ip_key_error("localhost", false).is_some());
        assert!(ip_key_error("no-such-host.invalid", true).is_some());
    }

    #[test]
    fn a_map_file_that_cannot_be_read_is_refused_unless_virtual_or_optional() {
        let _serial = serial();
        // T343, measured on HAProxy 3.5-dev8: "failed to open pattern file </nonexistent>.";
        // `virt@` and `opt@` maps load without a file.
        let args = ["/nonexistent".to_string()];
        let refused = Some("invalid args in converter 'map_str_int' : failed to open pattern file </nonexistent>.".to_string());
        assert_eq!(crate::registry::check_converter_args("map_str_int", &args), refused);
        assert!(crate::registry::check_converter_args("map", &args).is_some());
        assert_eq!(crate::registry::check_converter_args("map", &["virt@x".to_string()]), None);
        assert_eq!(crate::registry::check_converter_args("map_int", &["opt@/nonexistent".to_string()]), None);
    }

    #[test]
    fn map_keys_are_checked_by_the_converter_that_reads_them() {
        let _serial = serial();
        let ints = tmp("i.map", "1 one\n");
        let ips = tmp("ip.map", "10.0.0.0/8 ten\n");
        let regs = tmp("r.map", "^/a x\n");
        let ri = map_file(&ints, MapKeys::Int, None).expect("map");
        let rp = map_file(&ips, MapKeys::Ip, Some("map at file 'c' line 1".to_string())).expect("map");
        let rr = map_file(&regs, MapKeys::Reg, None).expect("map");
        let run = |r: &PatRef, key: &str| command("add", RefKind::Map, &[&format!("#{}", r.id()), key, "v"], None);
        assert_eq!(run(&ri, "7"), "");
        assert_eq!(run(&ri, "5-9"), "");
        assert_eq!(run(&ri, "x"), "'x' is not a number.\n");
        assert_eq!(run(&rp, "1.2.3.0/24"), "");
        assert_eq!(run(&rp, "foo"), "'foo' is not a valid IPv4 or IPv6 address.\n");
        assert_eq!(run(&rr, "^/b.*"), "");
        assert!(run(&rr, "[").starts_with("regex '[' is invalid"));
        let sel = |r: &PatRef| format!("#{}", r.id());
        let id = format!("#0x{:x}", ri.entries()[0].id);
        assert_eq!(command("set", RefKind::Map, &[&sel(&ri), &id, "uno"], None), "");
        assert_eq!(command("set", RefKind::Map, &[&sel(&ri), "#0xdead", "x"], None), "key or pattern not found.\n");
        assert_eq!(command("del", RefKind::Map, &[&sel(&ri), &id], None), "");
        assert_eq!(command("show", RefKind::Map, &[&sel(&ri)], None).lines().count(), 2);
    }

    /// Map values are checked by the converter's output type (T287 item 5). Measured on
    /// HAProxy 3.5-dev8-885761-29: `map_str_int` over a file with `b xx` is refused at load
    /// with `unable to parse 'xx' at line 2 of file '<f>'`, `map_str_ip` the same with
    /// `notip`; `add map` and `set map` answer `unable to parse 'xx'.`, and so does a
    /// payload line (the lines before it stay added).
    #[test]
    fn map_values_are_checked_by_the_converters_output_type() {
        let _serial = serial();
        let f = tmp("vi.map", "a 1\nb xx\n");
        let args = [f.clone()];
        let why = |n: &str| crate::registry::check_converter_args(n, &args);
        assert_eq!(why("map_str_int"), Some(format!("invalid args in converter 'map_str_int' : unable to parse 'xx' at line 2 of file '{f}'.")));
        assert!(why("map_str_ip").is_some_and(|e| e.contains("unable to parse '1' at line 1")));
        assert!(why("map_int_int").is_some());
        assert_eq!(why("map_str"), None);
        assert_eq!(why("map_str_key"), None);
        let ok = tmp("vok.map", "a 1\n");
        let ri = map_file_typed(&ok, MapKeys::Str, MapVals::Int, None).expect("map");
        let id = format!("#{}", ri.id());
        assert_eq!(command("add", RefKind::Map, &[&id, "k", "xx"], None), "unable to parse 'xx'.\n");
        assert_eq!(command("add", RefKind::Map, &[&id, "k", "-5"], None), "");
        assert_eq!(command("set", RefKind::Map, &[&id, "k", "yy"], None), "unable to parse 'yy'.\n");
        assert_eq!(command("add", RefKind::Map, &[&id], Some("p1 7\np2 zz\np3 8\n")), "unable to parse 'zz'.\n");
        let shown = command("show", RefKind::Map, &[&id], None);
        assert!(shown.contains(" p1 7") && !shown.contains("p2") && !shown.contains("p3"), "{shown}");
        let ip = tmp("vip.map", "a 1.2.3.4\n");
        let rp = map_file_typed(&ip, MapKeys::Str, MapVals::Ip, None).expect("map");
        let id = format!("#{}", rp.id());
        assert_eq!(command("add", RefKind::Map, &[&id, "k", "zz"], None), "unable to parse 'zz'.\n");
        assert_eq!(command("add", RefKind::Map, &[&id, "k", "::1"], None), "");
    }

    #[test]
    fn converter_map_knows_only_map_converters() {
        let _serial = serial();
        assert_eq!(converter_map("map"), Some((MapKeys::Str, MapVals::Str)));
        assert_eq!(converter_map("map_ip_int"), Some((MapKeys::Ip, MapVals::Int)));
        assert_eq!(converter_map("map_foo"), None);
        assert_eq!(converter_map("map_str_foo"), None);
        assert_eq!(converter_map("lower"), None);
    }

    #[test]
    fn the_scan_registers_acl_and_map_files_in_the_order_written() {
        let _serial = serial();
        let acl = tmp("s.acl", "/s\n");
        let map = tmp("s.map", "k v\n");
        let (mi, mp, mr) = (tmp("s_i.map", "1 a\n"), tmp("s_p.map", "1.1.1.1 a\n"), tmp("s_r.map", "^a b\n"));
        let text = format!("frontend f\n  acl a path -f {acl}\n  http-request set-var(txn.x) path,map_beg({map},d)\n  use_backend b if {{ path -f {acl} }} # c\n  http-request set-var(txn.y) path,map_int({mi},0),map_ip({mp},0),map_reg({mr},0)\n");
        scan_config(&text, &|l| ("c.cfg".to_string(), l), &|p, _| p.to_string());
        let shown = command("show", RefKind::Acl, &[], None);
        assert!(shown.contains("used by acl at file 'c.cfg' line 2, by acl at file 'c.cfg' line 4"), "{shown}");
        assert!(shown.contains("acl 'path' file 'c.cfg' line 2."), "{shown}");
        let maps = command("show", RefKind::Map, &[], None);
        for f in [&mi, &mp, &mr] {
            assert!(maps.contains(&format!("({f}) pattern loaded from file '{f}' used by map at file 'c.cfg' line 5")), "{maps}");
        }
        assert!(maps.contains(&format!("({map}) pattern loaded from file '{map}' used by map at file 'c.cfg' line 3")), "{maps}");
        // The inline patterns of an expression are not changeable: refused, not ignored
        // (a pattern its method refuses still gets that refusal first).
        let expr = list(RefKind::Acl).into_iter().find(|r| r.file.is_empty()).expect("an expression ref");
        let out = command("add", RefKind::Acl, &[&format!("#{}", expr.id()), "/q"], None);
        assert!(out.contains("cannot be changed at runtime"), "{out}");
    }

    /// `parse_acl_expr`'s flags are not patterns; after `--` every word is one, and `-m`
    /// names the method `add acl` validates by.
    #[test]
    fn inline_acl_flags_are_skipped() {
        let _serial = serial();
        let text = "frontend f\n  acl fl src -m ip -n -M -u 7 -i -- 10.0.0.1 10.0.0.2\n";
        scan_config(text, &|l| ("flags.cfg".to_string(), l), &|p, _| p.to_string());
        let expr = list(RefKind::Acl)
            .into_iter()
            .find(|r| lock(&r.users).iter().any(|u| u.contains("'flags.cfg'")))
            .expect("the flags.cfg expression");
        let keys: Vec<String> = expr.entries().into_iter().map(|e| e.key).collect();
        assert_eq!(keys, ["10.0.0.1", "10.0.0.2"]);
        let out = command("add", RefKind::Acl, &[&format!("#{}", expr.id()), "nope"], None);
        assert_eq!(out, "'nope' is not a valid IPv4 or IPv6 address.\n");
    }
}
