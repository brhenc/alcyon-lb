// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The CA and CRL files of the process (`cafile_tree` in `src/ssl_ckch.c`, T655).
//!
//! A file is read once, when a line of the configuration first names it. From then on every
//! build of a TLS configuration takes its content from here, also after a chroot, and the
//! runtime CLI replaces it: `set ssl ca-file` holds new content as a transaction, and
//! `commit ssl ca-file` ([`commit`]) builds every live `bind` and server that names the file
//! again (`crate::provider::renew`) before any of them is replaced.
//!
//! Both kinds share one name space; each kind has one transaction. `@system-ca` is not in here.

use crate::provider;
use crate::x509::{Cert, Crl};
use rustls24::pki_types::{CertificateDer, CertificateRevocationListDer};
use sha2::Digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What the commands call a file: `ca-file` or `crl-file`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ca,
    Crl,
}

/// What a file holds: each certificate and each list once, in the file's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaFile {
    pub certs: Vec<CertificateDer<'static>>,
    pub crls: Vec<CertificateRevocationListDer<'static>>,
}

impl CaFile {
    /// Nothing in it that a line of `kind` can use.
    fn lacks(&self, kind: Kind) -> bool {
        match kind {
            Kind::Ca => self.certs.is_empty(),
            Kind::Crl => self.crls.is_empty(),
        }
    }

    fn push(&mut self, item: rustls_pemfile::Item) {
        match item {
            rustls_pemfile::Item::X509Certificate(c) if !self.certs.contains(&c) => self.certs.push(c),
            rustls_pemfile::Item::Crl(c) if !self.crls.contains(&c) => self.crls.push(c),
            _ => {}
        }
    }

    /// Adds the content of a payload. `false`: it is none (no PEM in it, or a certificate or a
    /// list that cannot be read).
    fn extend(&mut self, payload: &str) -> bool {
        let mut any = false;
        for item in rustls_pemfile::read_all(&mut payload.as_bytes()) {
            let good = match &item {
                Ok(rustls_pemfile::Item::X509Certificate(c)) => Cert::parse(c).is_some(),
                Ok(rustls_pemfile::Item::Crl(c)) => Crl::parse(c).is_some(),
                Ok(_) => true,
                Err(_) => false,
            };
            let (true, Ok(item)) = (good, item) else { return false };
            self.push(item);
            any = true;
        }
        any
    }

    /// The CA file `path`, which the process does not keep.
    pub(crate) fn read_ca(path: &Path) -> Result<Self, String> {
        let file = Self::read(path, Kind::Ca)?;
        file.checked(path, Kind::Ca)?;
        Ok(file)
    }

    /// It, when it has something of `kind`.
    fn checked(&self, path: &Path, kind: Kind) -> Result<&Self, String> {
        if self.lacks(kind) {
            let what = if kind == Kind::Ca { "CA certificates" } else { "CRL" };
            return Err(format!("No {what} found in {}", path.display()));
        }
        Ok(self)
    }

    /// Reads the file `path`, for a line of `kind`.
    fn read(path: &Path, kind: Kind) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| match kind {
            Kind::Ca => format!("Couldn't open the ca-file '{}' ({}).", path.display(), crate::config::strerror(&e)),
            Kind::Crl => format!("Couldn't open the crl-file '{}' ({e})", path.display()),
        })?;
        let mut file = Self::default();
        for item in rustls_pemfile::read_all(&mut &*bytes) {
            file.push(item.map_err(|e| format!("Failed to read PEM in {}: {e}", path.display()))?);
        }
        Ok(file)
    }
}

#[derive(Clone, Debug)]
struct Entry {
    kind: Kind,
    /// Empty: made by `new`, and nothing committed yet.
    content: Arc<CaFile>,
}

struct Store {
    files: BTreeMap<PathBuf, Entry>,
    /// The transaction of each kind.
    transactions: [Option<(PathBuf, Arc<CaFile>)>; 2],
    /// Deleted files that a live line still names, for a provider swap to build it from.
    gone: BTreeMap<PathBuf, Arc<CaFile>>,
}

static STORE: Mutex<Store> = Mutex::new(Store { files: BTreeMap::new(), transactions: [None, None], gone: BTreeMap::new() });

fn store() -> MutexGuard<'static, Store> {
    STORE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The content of `path` for a line of `kind`: the process's, or the file's, which is the
/// process's from then on.
///
/// # Errors
/// It cannot be read, or has nothing of `kind`.
pub(crate) fn load(path: &Path, kind: Kind) -> Result<Arc<CaFile>, String> {
    let mut store = store();
    let known = store.files.get(path).map(|e| &e.content);
    let content = match known.filter(|c| !c.lacks(kind)).or_else(|| store.gone.get(path)).or(known) {
        Some(c) => Arc::clone(c),
        None => Arc::new(CaFile::read(path, kind)?),
    };
    content.checked(path, kind)?;
    if !store.gone.contains_key(path) {
        store.files.entry(path.to_path_buf()).or_insert_with(|| Entry { kind, content: Arc::clone(&content) });
    }
    Ok(content)
}

/// Whether the process has `path` with something in it for a line of `kind`: what a line added
/// at run time may name.
#[must_use]
pub fn usable(path: &str, kind: Kind) -> bool {
    path.starts_with('@') || store().files.get(Path::new(path)).is_some_and(|e| !e.content.lacks(kind))
}

/// What the lines that name these files verify with: a session of another one is not theirs.
pub(crate) fn fingerprint(files: &[(Option<&Path>, Kind)]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    for (n, (path, kind)) in (0u8..).zip(files) {
        let Some(content) = path.and_then(|p| load(p, *kind).ok()) else { continue };
        h.update([n]);
        for der in content.certs.iter().map(AsRef::<[u8]>::as_ref).chain(content.crls.iter().map(AsRef::as_ref)) {
            h.update((der.len() as u64).to_be_bytes());
            h.update(der);
        }
    }
    h.finalize().into()
}

/// `new ssl ca-file` and `new ssl crl-file`: an empty file. `false`: there is one of that name.
#[must_use]
pub fn create(path: &str, kind: Kind) -> bool {
    let mut store = store();
    if path == "@system-ca" || store.files.contains_key(Path::new(path)) {
        return false;
    }
    store.files.insert(path.into(), Entry { kind, content: Arc::default() });
    true
}

/// What a `set` or an `add` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Set {
    Created,
    Updated,
    NotReferenced,
    Other(PathBuf),
    Invalid,
}

/// Holds `payload` as the new content of `path` until [`commit`]; `append` puts it after what
/// the transaction, or else the file, has.
pub fn set(path: &str, kind: Kind, payload: &str, append: bool) -> Set {
    let path = Path::new(path);
    let mut store = store();
    let Store { files, transactions, .. } = &mut *store;
    let slot = &mut transactions[kind as usize];
    let held = match slot {
        Some((other, _)) if other != path => return Set::Other(other.clone()),
        Some((_, content)) => Some(content),
        None => None,
    };
    let Some(entry) = files.get(path) else { return Set::NotReferenced };
    let old = held.as_deref().unwrap_or(&entry.content);
    let mut content = if append { CaFile::clone(old) } else { CaFile::default() };
    if !content.extend(payload) {
        return Set::Invalid;
    }
    let done = if held.is_some() { Set::Updated } else { Set::Created };
    *slot = Some((path.to_path_buf(), Arc::new(content)));
    done
}

/// What a `commit` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Commit {
    /// On that many of `HAProxy`'s instances.
    Done(usize),
    NoTransaction,
    Other(PathBuf),
    /// A line cannot be built with it: nothing changed, and the transaction is over.
    Failed(String),
}

/// Makes the transaction on `path` its content, and builds what names it again: the handshakes
/// that start from now on, of every worker, verify with it.
pub fn commit(path: &str, kind: Kind) -> Commit {
    let path = Path::new(path);
    let _change = crate::tcp::change();
    let (old, gone) = {
        let mut store = store();
        let Store { files, transactions, gone } = &mut *store;
        let slot = &mut transactions[kind as usize];
        let content = match slot.take() {
            None => return Commit::NoTransaction,
            Some((other, content)) if other != path => {
                *slot = Some((other.clone(), content));
                return Commit::Other(other);
            }
            Some((_, content)) => content,
        };
        // A file with a transaction is not deleted, so it is there.
        let old = files.get(path).cloned();
        // A CRL makes a CRL file of any; a CA file stays what it is.
        let kind = old.as_ref().filter(|_| kind == Kind::Ca).map_or(kind, |e| e.kind);
        files.insert(path.to_path_buf(), Entry { kind, content });
        (old, gone.remove(path))
    };
    match provider::renew(path) {
        Ok(()) => Commit::Done(provider::uses(path).unwrap_or(0)),
        Err(why) => {
            let mut store = store();
            store.files.extend(old.map(|e| (path.to_path_buf(), e)));
            store.gone.extend(gone.map(|c| (path.to_path_buf(), c)));
            Commit::Failed(why)
        }
    }
}

/// What an `abort` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Abort {
    Done,
    NoTransaction,
    Other(PathBuf),
}

/// Drops the transaction on `path`.
pub fn abort(path: &str, kind: Kind) -> Abort {
    let slot = &mut store().transactions[kind as usize];
    match slot {
        None => Abort::NoTransaction,
        Some((other, _)) if other != Path::new(path) => Abort::Other(other.clone()),
        Some(_) => {
            *slot = None;
            Abort::Done
        }
    }
}

/// What a `del` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Del {
    Done,
    Transaction,
    NotFound,
    /// `del ssl crl-file` of a CA file.
    CaFile,
    InUse,
}

/// Forgets `path`. A line that verifies nobody, or a server without a certificate of its own,
/// does not keep it, as with `HAProxy`; it goes on with what it has.
pub fn delete(path: &str, kind: Kind) -> Del {
    let path = Path::new(path);
    let _change = crate::tcp::change();
    let uses = provider::uses(path);
    let mut store = store();
    if store.transactions[kind as usize].as_ref().is_some_and(|(p, _)| p == path) {
        return Del::Transaction;
    }
    match store.files.get(path) {
        None => return Del::NotFound,
        Some(e) if kind == Kind::Crl && e.kind == Kind::Ca => return Del::CaFile,
        Some(_) if uses.is_some_and(|n| n > 0) => return Del::InUse,
        Some(_) => {}
    }
    let old = store.files.remove(path);
    store.gone.retain(|p, _| provider::uses(p).is_some());
    if uses.is_some() {
        // One made again since, and still empty, is not what the line has.
        let old = old.filter(|e| e.content.certs.len() + e.content.crls.len() > 0);
        store.gone.extend(old.map(|e| (path.to_path_buf(), e.content)));
    }
    Del::Done
}

/// The files of `kind`, sorted, with how many certificates each has.
#[must_use]
pub fn names(kind: Kind) -> Vec<(PathBuf, usize)> {
    store().files.iter().filter(|(_, e)| e.kind == kind).map(|(p, e)| (p.clone(), e.content.certs.len())).collect()
}

/// The transaction of `kind`.
#[must_use]
pub fn transaction(kind: Kind) -> Option<(PathBuf, Arc<CaFile>)> {
    store().transactions[kind as usize].clone()
}

/// The content of the file `path` of `kind`, and whether something that verifies with it is
/// live.
#[must_use]
pub fn file(path: &Path, kind: Kind) -> Option<(Arc<CaFile>, bool)> {
    let content = store().files.get(path).filter(|e| e.kind == kind).map(|e| Arc::clone(&e.content))?;
    Some((content, provider::uses(path).is_some_and(|n| n > 0)))
}

#[cfg(test)]
mod tests {
    use super::{CaFile, Kind};
    use std::path::Path;

    #[test]
    fn what_cannot_be_read_is_refused() {
        let broken = "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n";
        assert!(!CaFile::default().extend(broken));
        let none = Path::new("/nonexistent/crl");
        assert!(CaFile::read(none, Kind::Crl).unwrap_err().starts_with("Couldn't open the crl-file '/nonexistent/crl' ("));
    }
}
