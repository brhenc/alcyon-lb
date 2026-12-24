// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Server certificate resolver backed by `EbMbTree` (`AlcyonCertResolver`).
//!
//! $O(k)$ exact domain and wildcard SNI lookup without dynamic hash collisions or regex
//! matching; [`crate::tcp::CertResolver`] serves rustls 0.24 from it. The choice is
//! `ssl_sock_choose_sni_ctx`'s (`src/ssl_clienthello.c`): several certificates may have one name,
//! and the client gets the ECDSA one when it can verify it, else the RSA one.

use ebtree::EbMbTree;
use std::borrow::Cow;
use std::sync::Arc;

/// What a certificate signs with, as far as the choice between two is concerned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sig {
    Ecdsa,
    Rsa,
    #[default]
    Other,
}

/// What signatures a client verifies.
#[derive(Clone, Copy, Debug)]
pub struct Verifies {
    pub ecdsa: bool,
    pub rsa: bool,
}

#[derive(Clone, Debug)]
struct Cert<K> {
    key: Arc<K>,
    /// The configured path/name: what `ssl_fc_crtname` reads.
    path: Option<Arc<str>>,
    sig: Sig,
    /// The names its own wildcards do not cover (`!name` in a `crt-list`), in lower case.
    not: Box<[Box<str>]>,
}

/// Fast, memory-safe certificate resolver using `ebtree::EbMbTree`.
///
/// `K` is what a name resolves to: rustls 0.24's `Credentials` for a bind ([`crate::tcp`]).
#[derive(Clone, Debug)]
pub struct AlcyonCertResolver<K> {
    certs: Vec<Cert<K>>,
    /// The certificates of each name of the trees, in the order they were added.
    named: Vec<Vec<u32>>,
    exact_tree: EbMbTree,
    /// By what follows the `*.`.
    wildcard_tree: EbMbTree,
    /// What a client without a name, or with one nothing matches, gets the best of.
    defaults: Vec<u32>,
    /// `strict-sni`: an SNI that matches no certificate refuses the handshake instead of
    /// falling back to the default.
    strict_sni: bool,
}

impl<K> Default for AlcyonCertResolver<K> {
    fn default() -> Self {
        Self::empty()
    }
}

/// The best certificate so far, by [`Sig`]: the first of each.
#[derive(Default)]
struct Found([Option<u32>; 3]);

impl Found {
    fn add(&mut self, sig: Sig, idx: u32) {
        self.0[sig as usize].get_or_insert(idx);
    }

    fn best(&self, client: Verifies) -> Option<u32> {
        let [ecdsa, rsa, other] = self.0;
        ecdsa.filter(|_| client.ecdsa).or(rsa.filter(|_| client.rsa)).or(other).or(ecdsa).or(rsa)
    }
}

impl<K> AlcyonCertResolver<K> {
    /// Creates an empty certificate resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::empty()
    }

    /// Creates an empty certificate resolver for keys of type `K`.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            certs: Vec::new(),
            named: Vec::new(),
            exact_tree: EbMbTree::new_unique(),
            wildcard_tree: EbMbTree::new_unique(),
            defaults: Vec::new(),
            strict_sni: false,
        }
    }

    /// Sets `strict-sni`: an SNI that matches no certificate refuses the handshake.
    pub fn set_strict_sni(&mut self, strict_sni: bool) {
        self.strict_sni = strict_sni;
    }

    /// Whether `strict-sni` is set.
    #[must_use]
    pub fn strict_sni(&self) -> bool {
        self.strict_sni
    }

    /// Adds a certificate for `patterns`, which are a certificate's names or the filters of a
    /// `crt-list` line (`ckch_inst_add_cert_sni`, `src/ssl_sock.c`): `name`, `*.name`, `!name` (not
    /// this one, for the wildcards beside it) and `*` (a default certificate, as `default`
    /// makes it).
    pub fn add(&mut self, patterns: &[String], key: Arc<K>, path: Option<Arc<str>>, sig: Sig, default: bool) {
        let idx = u32::try_from(self.certs.len()).unwrap_or(u32::MAX);
        let mut not = Vec::new();
        let mut is_default = default;
        for pattern in patterns {
            let pattern = pattern.to_ascii_lowercase();
            if let Some(name) = pattern.strip_prefix('!') {
                if !name.starts_with('*') && !name.is_empty() {
                    not.push(name.into());
                }
            } else if pattern == "*" {
                is_default = true;
            } else if let Some(suffix) = pattern.strip_prefix('*') {
                // The lookup is by what follows the first dot of a name: nothing else matches.
                if let Some(suffix) = suffix.strip_prefix('.') {
                    Self::name(&mut self.wildcard_tree, &mut self.named, suffix, idx);
                }
            } else if !pattern.is_empty() {
                Self::name(&mut self.exact_tree, &mut self.named, &pattern, idx);
            }
        }
        if is_default {
            self.defaults.push(idx);
        }
        self.certs.push(Cert { key, path, sig, not: not.into() });
    }

    fn name(tree: &mut EbMbTree, named: &mut Vec<Vec<u32>>, name: &str, idx: u32) {
        if let Some(group) = tree.lookup(name.as_bytes()).and_then(|g| named.get_mut(g as usize)) {
            if group.last() != Some(&idx) {
                group.push(idx);
            }
        } else {
            tree.insert(name.as_bytes(), u32::try_from(named.len()).unwrap_or(u32::MAX));
            named.push(vec![idx]);
        }
    }

    /// Sets the default fallback certificate returned when SNI is absent or matches no entry.
    pub fn set_default_cert(&mut self, cert: Arc<K>) {
        self.add(&[], cert, None, Sig::Other, true);
    }

    /// The first default certificate.
    #[must_use]
    pub fn default_cert(&self) -> Option<&Arc<K>> {
        self.cert(*self.defaults.first()?)
    }

    /// Adds a certificate for an exact domain name (e.g. `"example.com"`, `"api.example.com"`).
    pub fn add_exact(&mut self, domain: &str, cert: Arc<K>) {
        self.add(&[domain.to_string()], cert, None, Sig::Other, false);
    }

    /// Adds a certificate for a wildcard domain pattern (e.g. `"*.example.com"` or `"example.com"`).
    pub fn add_wildcard(&mut self, wildcard_domain: &str, cert: Arc<K>) {
        let suffix = wildcard_domain.strip_prefix("*.").unwrap_or(wildcard_domain);
        self.add(&[format!("*.{suffix}")], cert, None, Sig::Other, false);
    }

    /// The certificate of a client that asks for `sni` and verifies `client`: its index.
    #[must_use]
    pub fn find(&self, sni: Option<&str>, client: Verifies) -> Option<u32> {
        let mut found = Found::default();
        if let Some(sni) = sni {
            let sni = if sni.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(sni.to_ascii_lowercase()) } else { Cow::Borrowed(sni) };
            let group = |g: Option<u32>| g.and_then(|g| self.named.get(g as usize)).into_iter().flatten().filter_map(|&i| Some((i, self.certs.get(i as usize)?)));
            for (i, c) in group(self.exact_tree.lookup(sni.as_bytes())) {
                found.add(c.sig, i);
            }
            if let Some((_, parent)) = sni.split_once('.') {
                for (i, c) in group(self.wildcard_tree.lookup(parent.as_bytes())) {
                    if !c.not.iter().any(|n| **n == *sni) {
                        found.add(c.sig, i);
                    }
                }
            }
        }
        if let Some(best) = found.best(client) {
            return Some(best);
        }
        if self.strict_sni {
            return None;
        }
        for &i in &self.defaults {
            if let Some(c) = self.certs.get(i as usize) {
                found.add(c.sig, i);
            }
        }
        found.best(client)
    }

    /// The certificate at `idx`, which [`Self::find`] gave.
    #[must_use]
    pub fn cert(&self, idx: u32) -> Option<&Arc<K>> {
        self.certs.get(idx as usize).map(|c| &c.key)
    }

    /// The configured path/name of the certificate at `idx`, if it has one.
    #[must_use]
    pub fn path(&self, idx: u32) -> Option<&Arc<str>> {
        self.certs.get(idx as usize)?.path.as_ref()
    }

    /// Resolves a domain name directly to its key (or the default), for a client that verifies
    /// every kind.
    #[must_use]
    pub fn resolve_domain(&self, sni: &str) -> Option<Arc<K>> {
        self.find(Some(sni), Verifies { ecdsa: true, rsa: true }).and_then(|i| self.cert(i)).cloned()
    }
}
