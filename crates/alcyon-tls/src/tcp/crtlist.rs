// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `crt-list` files, and the same list for a `crt <directory>` (`src/ssl_crtlist.c`, T685): what
//! the configuration loads, and `show`, `add` and `del ssl crt-list`.
//!
//! A list is one for the process, whatever binds use it. It is read when the first of them is
//! built; from then on `add` and `del` change it and every bind that has it.

use crate::ca_store::{self, Kind};
use super::renew::{self, BindCert};
use super::BindTls;
use alcyon_config::parser::crt_list::CrtListOptions;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

/// `CRT_LINESIZE`.
const LINE_MAX: usize = 65536;
/// `MAX_CRT_ARGS`.
const ARGS_MAX: usize = 2048;

/// Where a certificate of a bind comes from, when that is a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) list: Arc<str>,
    /// 0 for what a directory held at the start.
    pub(crate) num: usize,
    /// What it is served for instead of the certificate's names, when not empty.
    pub(crate) filters: Arc<[String]>,
    /// What it is served with instead of the settings of the bind.
    pub(crate) options: Option<Arc<CrtListOptions>>,
}

/// One entry of a list.
#[derive(Clone, Debug)]
pub struct Entry {
    pub crt: Arc<str>,
    pub num: usize,
    pub filters: Arc<[String]>,
    pub options: Option<Arc<CrtListOptions>>,
}

struct List {
    dir: bool,
    /// What a relative certificate name of it is relative to.
    base: String,
    ca_base: String,
    entries: Vec<Entry>,
    /// The number of its last line.
    lines: usize,
}

static LISTS: Mutex<BTreeMap<Arc<str>, List>> = Mutex::new(BTreeMap::new());

fn lists() -> std::sync::MutexGuard<'static, BTreeMap<Arc<str>, List>> {
    LISTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name a list is known by: without the slashes at its end.
pub(crate) fn name_of(path: &str) -> &str {
    path.trim_end_matches('/')
}

/// Makes a list known that a bind was built with; the first one of a name stays.
pub(crate) fn register(name: &Arc<str>, dir: bool, (base, ca_base): (&str, &str), entries: Vec<Entry>, lines: usize) {
    lists().entry(Arc::clone(name)).or_insert_with(|| List { dir, base: base.to_string(), ca_base: ca_base.to_string(), entries, lines });
}

/// What a line of a list says.
#[derive(Debug, PartialEq, Eq)]
struct Parsed {
    crt: String,
    options: Option<CrtListOptions>,
    filters: Vec<String>,
}

/// `crtlist_parse_line`: `None` for an empty line. `at` is `<file>:<line>`.
fn parse_line(line: &str, at: &str, ca_base: &str) -> Result<Option<Parsed>, String> {
    if line.len() >= LINE_MAX - 1 {
        return Err(format!("parsing [{at}]: line too long, limit is {} characters", LINE_MAX - 1));
    }
    let mut args: Vec<String> = Vec::new();
    let mut within = false;
    // How many words come before the brackets.
    let (mut open, mut close) = (None, None);
    for c in line.chars() {
        match c {
            c if c.is_ascii_whitespace() || c == '\x0b' => within = false,
            '[' => {
                if open.is_some() {
                    return Err(format!("parsing [{at}]: too many '['"));
                }
                if args.is_empty() {
                    return Err(format!("parsing [{at}]: file must start with a cert"));
                }
                open = Some(args.len());
                within = false;
            }
            ']' => {
                if close.is_some() {
                    return Err(format!("parsing [{at}]: too many ']'"));
                }
                if open.is_none() {
                    return Err(format!("parsing [{at}]: missing '['"));
                }
                close = Some(args.len());
                within = false;
            }
            c => {
                if !within {
                    if args.len() == ARGS_MAX {
                        return Err(format!("parsing [{at}]: too many args "));
                    }
                    args.push(String::new());
                    within = true;
                }
                if let Some(word) = args.last_mut() {
                    word.push(c);
                }
            }
        }
    }
    let Some(first) = open.or(Some(1)).filter(|_| !args.is_empty()) else { return Ok(None) };
    if first > 1 {
        alcyon_config::stderr_line!(
            "[WARNING]  ({}) : parsing [{at}]: malformated line, filters can't be between filename and options!",
            std::process::id()
        );
    }
    let filters = args.split_off(close.unwrap_or(first));
    let options = CrtListOptions::parse(args.get(first..).unwrap_or_default(), ca_base).map_err(|e| format!("parsing [{at}]: {e}"))?;
    for w in options.iter().flat_map(CrtListOptions::warnings) {
        alcyon_config::stderr_line!("[WARNING]  ({}) : parsing [{at}]: {w}", std::process::id());
    }
    args.truncate(1);
    Ok(args.pop().map(|crt| Parsed { crt, options, filters }))
}

/// Says what `HAProxy` warns of in the filters of a line.
fn check_filters(filters: &[String], crt: &str, at: &str) {
    let (mut not, mut wild) = (false, false);
    for f in filters {
        match f.strip_prefix('!') {
            Some(name) if name.starts_with('*') => {
                if name.len() > 1 {
                    alcyon_config::stderr_line!(
                        "[WARNING]  ({}) : parsing [{at}]: crt-list: Unsupported exclusion (!) on a wildcard filter \"{f}\"",
                        std::process::id()
                    );
                }
            }
            Some(_) => not = true,
            None => wild |= f.len() > 1 && f.starts_with('*'),
        }
    }
    if not && !wild {
        alcyon_config::stderr_line!(
            "[WARNING]  ({}) : parsing [{at}]: crt-list: negative filters on crt-list line \"{crt}\" without a positive wildcard filter won't do anything!",
            std::process::id()
        );
    }
}

/// A certificate name of a list, under the list's base.
fn under(base: &str, crt: &str) -> String {
    if crt.starts_with(['/', '@']) { crt.to_string() } else { format!("{base}{crt}") }
}

/// `crtlist_parse_file`: the entries of the file, and the number of its last line.
pub(crate) fn read(file: &str, (base, ca_base): (&str, &str)) -> Result<(Vec<Entry>, usize), String> {
    let text = std::fs::read(file).map_err(|e| {
        let e = e.to_string();
        format!("cannot open file '{file}' : {}", e.split(" (os error").next().unwrap_or(&e))
    })?;
    let text = String::from_utf8_lossy(&text);
    let mut entries = Vec::new();
    let mut num = 0;
    for line in text.split_inclusive('\n') {
        num += 1;
        let at = format!("{file}:{num}");
        let Some(body) = line.strip_suffix('\n') else {
            return Err(format!("parsing [{at}]: Missing LF on last line, file might have been truncated at position {}.", line.len() + 1));
        };
        if body.starts_with(['#', '\r']) {
            continue;
        }
        if let Some(Parsed { crt, options, filters }) = parse_line(body, &at, ca_base)? {
            check_filters(&filters, &crt, &at);
            entries.push(Entry { crt: under(base, &crt).into(), num, filters: filters.into(), options: options.map(Arc::new) });
        }
    }
    Ok((entries, num))
}

/// `show ssl crt-list`: the lists, by name.
#[must_use]
pub fn names() -> Vec<String> {
    lists().keys().map(|n| n.to_string()).collect()
}

/// `show ssl crt-list <list>`: the name of the list and its entries.
#[must_use]
pub fn entries(list: &str) -> Option<(String, Vec<Entry>)> {
    let name = name_of(list);
    lists().get(name).map(|l| (name.to_string(), l.entries.clone()))
}

/// The answer of an `add ssl crt-list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Added {
    /// `crt` is in the list `list`, and in what `dots` binds serve.
    Done { crt: String, list: String, dots: usize },
    /// It cannot be served; the list is as it was.
    Failed { crt: String, list: String, why: String },
    /// Refused as it is.
    Refused(String),
}

/// `add ssl crt-list <list> <crt>`, or with a line of a list for a payload.
pub fn add(list: &str, crt: Option<&str>, payload: Option<&str>) -> Added {
    let _change = renew::change();
    add_entry(name_of(list), crt, payload).unwrap_or_else(Added::Refused)
}

fn add_entry(name: &str, crt: Option<&str>, payload: Option<&str>) -> Result<Added, String> {
    let mut lists = lists();
    let Some((name, list)) = lists.get_key_value(name).map(|(k, _)| Arc::clone(k)).and_then(|k| lists.get_mut(&k).map(|l| (k, l))) else {
        return Err(format!("crt-list '{name}' does not exist!"));
    };
    let Parsed { crt, options, filters } = match payload {
        Some(p) => {
            let p = p.strip_suffix('\n').unwrap_or(p);
            if p.contains('\n') {
                return Err("only one line of payload is supported!".into());
            }
            parse_line(p, "CLI:1", &list.ca_base)?.ok_or("'add ssl crtlist' should contain the certificate name in the payload")?
        }
        None => Parsed { crt: crt.unwrap_or_default().to_string(), options: None, filters: Vec::new() },
    };
    // Only what the process has read already (`from_cli` in `src/cfgparse-ssl.c`).
    if let Some(why) = options.as_ref().and_then(|o| {
        let files = [("ca-file", &o.ca_file, Kind::Ca), ("ca-verify-file", &o.ca_verify_file, Kind::Ca), ("crl-file", &o.crl_file, Kind::Crl)];
        files.into_iter().find_map(|(word, f, kind)| f.as_ref().filter(|f| !ca_store::usable(f, kind)).map(|f| format!("'{word}' : unable to load {f}")))
    }) {
        return Err(why);
    }
    let crt = under(&list.base, &crt);
    loaded(&crt)?;
    if list.dir {
        if list.entries.iter().any(|e| *e.crt == *crt) {
            return Err("file already exists in this directory!".into());
        }
        if !filters.is_empty() || options.is_some() {
            return Err("this is a directory, SSL configuration, crt-store keywords and filters are not allowed".into());
        }
    }
    check_filters(&filters, &crt, "CLI:1");
    let num = list.lines + 1;
    let line = Line { list: Arc::clone(&name), num, filters: filters.into(), options: options.map(Arc::new) };
    let path: Arc<str> = crt.as_str().into();
    let done = renew::republish(|bind, p| {
        if !bind.lists.contains(&name) {
            return Ok(None);
        }
        let creds = renew::credentials_of(Path::new(&crt), p)
            .ok_or_else(|| format!("unable to load SSL private key into SSL Context '{crt}'."))?;
        let mut certs = bind.certs.clone();
        // The first of a bind that had none is no default: it has `strict-sni`.
        certs.push(BindCert::new(Arc::clone(&path), creds, false, Some(line.clone())));
        Ok(Some(certs))
    });
    let list_name = name.to_string();
    if let Err(why) = done {
        return Ok(Added::Failed { crt, list: list_name, why });
    }
    list.lines = num;
    list.entries.push(Entry { crt: path, num, filters: line.filters, options: line.options });
    Ok(Added::Done { crt, list: list_name, dots: renew::lines_with(|b| b.lists.contains(&name)).len() })
}

/// That `crt` is a certificate file of the process, and not an empty one.
fn loaded(crt: &str) -> Result<(), String> {
    match crate::config::cert_file_entry(Path::new(crt)) {
        None => Err(format!("certificate '{crt}' does not exist!")),
        Some((_, certs, _)) if certs.is_empty() => Err(format!("certificate '{crt}' is empty!")),
        Some(_) => Ok(()),
    }
}

/// Why a `del ssl crt-list` was not done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kept {
    Refused(String),
    /// It is the default certificate of the `bind` lines at these lines of the configuration.
    Default { crt: String, binds: Vec<usize> },
}

/// `del ssl crt-list <list> <crt>[:<line>]`: the entry and what the binds serve of it go. The
/// names of the certificate and of the list, as the answer has them.
///
/// # Errors
/// What `HAProxy` refuses; nothing changed then.
pub fn del(list: &str, crt: &str) -> Result<(String, String), Kept> {
    let _change = renew::change();
    let refused = |e: String| Kept::Refused(e);
    let (crt, num) = match crt.split_once(':') {
        Some((c, n)) => (c, n.parse::<usize>().map_err(|_| refused(format!("wrong line number after colons in '{crt}'!")))?),
        None => (crt, 0),
    };
    let name = name_of(list);
    let mut lists = lists();
    let Some(list) = lists.get_mut(name) else { return Err(refused(format!("crt-list '{name}' does not exist!"))) };
    loaded(crt).map_err(refused)?;
    let of: Vec<usize> = list.entries.iter().filter(|e| *e.crt == *crt).map(|e| e.num).collect();
    if of.is_empty() {
        return Err(refused(format!("certificate '{crt}' can't be found in crt-list '{name}'!")));
    }
    let numbers = || of.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let Some(&at) = of.iter().find(|&&n| num == 0 || n == num) else {
        return Err(refused(format!(
            "found a certificate '{crt}' but the line number is incorrect, please specify a correct line number preceded by colons ({})!",
            numbers()
        )));
    };
    if num == 0 && of.len() > 1 {
        return Err(refused(format!(
            "found the certificate '{crt}' in several entries, please specify a line number preceded by colons ({})!",
            numbers()
        )));
    }
    let is_it = |c: &BindCert| *c.path == *crt && c.line.as_ref().is_some_and(|l| *l.list == *name && l.num == at);
    let binds = renew::lines_with(|b: &BindTls| !b.resolver.strict_sni() && b.certs.iter().any(|c| c.default && is_it(c)));
    if !binds.is_empty() {
        return Err(Kept::Default { crt: crt.to_string(), binds });
    }
    renew::republish(|bind, _| Ok(bind.certs.iter().any(is_it).then(|| bind.certs.iter().filter(|c| !is_it(c)).cloned().collect()))).map_err(refused)?;
    list.entries.retain(|e| !(*e.crt == *crt && e.num == at));
    Ok((crt.to_string(), name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::parse_line;

    fn ok(line: &str) -> Option<(String, Vec<String>)> {
        parse_line(line, "f:3", "").expect(line).map(|p| {
            assert_eq!(p.options, None, "{line}");
            (p.crt, p.filters)
        })
    }

    #[test]
    fn a_line_is_a_certificate_and_its_filters() {
        let owned = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(ok("   \t "), None);
        assert_eq!(ok("a.pem"), Some(("a.pem".into(), vec![])));
        assert_eq!(ok("  a.pem *.x !b.x  "), Some(("a.pem".into(), owned(&["*.x", "!b.x"]))));
        assert_eq!(ok("a.pem []"), Some(("a.pem".into(), vec![])));
        assert_eq!(ok("a.pem[]b"), Some(("a.pem".into(), owned(&["b"]))));
        assert_eq!(ok("a.pem ["), Some(("a.pem".into(), vec![])));
    }

    #[test]
    fn options_are_printed_in_haproxys_order() {
        let line = "a.pem [ssl-max-ver TLSv1.3 ssl-min-ver TLSv1.2 ciphersuites S ciphers C crl-file l ca-file /c allow-0rtt no-ca-names verify optional alpn h2,http/1.1] x";
        let p = parse_line(line, "f:3", "base/").expect("a line").expect("not empty");
        assert_eq!(
            p.options.expect("options").to_string(),
            "alpn h2,http/1.1 verify optional no-ca-names allow-0rtt ca-file /c crl-file base/l ciphers C ciphersuites S ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3"
        );
        assert_eq!(p.filters, ["x"]);
    }

    #[test]
    fn a_line_that_is_none_is_refused() {
        for (line, why) in [
            ("[] a.pem", "file must start with a cert"),
            ("a.pem [ [", "too many '['"),
            ("a.pem [ ] ]", "too many ']'"),
            ("a.pem ]", "missing '['"),
            ("a.pem [alpn] x", "ssl args out of '[]' for alpn"),
            ("a.pem [verify none nope] x", "unknown ssl keyword nope"),
            ("a.pem [verify maybe]", "'verify' : unknown verify method 'maybe', only 'none', 'optional', and 'required' are supported"),
            ("a.pem [sigalgs RSA+SHA256]", "'sigalgs' is not supported: Alcyon does not implement it, and would serve the certificate without it"),
        ] {
            assert_eq!(parse_line(line, "f:3", ""), Err(format!("parsing [f:3]: {why}")), "{line}");
        }
        assert!(parse_line(&"a".repeat(65535), "f:3", "").is_err_and(|e| e.contains("line too long, limit is 65535")));
        assert!(parse_line(&"a ".repeat(2049), "f:3", "").is_err_and(|e| e.contains("too many args")));
    }
}
