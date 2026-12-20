// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Server certificate resolver backed by `EbMbTree` (`AlcyonCertResolver`).
//!
//! $O(k)$ exact domain and wildcard SNI lookup without dynamic hash collisions or regex
//! matching; [`crate::tcp::CertResolver`] serves rustls 0.24 from it.

use ebtree::EbMbTree;
use std::sync::Arc;

/// Fast, memory-safe certificate resolver using `ebtree::EbMbTree`.
///
/// `K` is what a name resolves to: rustls 0.24's `Credentials` for a bind ([`crate::tcp`]).
#[derive(Clone, Debug)]
pub struct AlcyonCertResolver<K> {
    certs: Vec<Arc<K>>,
    /// The configured path/name of each cert, parallel to `certs` (`None` when the entry was
    /// added without one). What `ssl_fc_crtname` reads.
    paths: Vec<Option<Arc<str>>>,
    exact_tree: EbMbTree,
    wildcard_tree: EbMbTree,
    default_cert: Option<Arc<K>>,
    default_path: Option<Arc<str>>,
    /// `strict-sni`: an SNI that matches no certificate refuses the handshake instead of
    /// falling back to the default.
    strict_sni: bool,
}

impl<K> Default for AlcyonCertResolver<K> {
    fn default() -> Self {
        Self::empty()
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
            paths: Vec::new(),
            exact_tree: EbMbTree::new_unique(),
            wildcard_tree: EbMbTree::new_unique(),
            default_cert: None,
            default_path: None,
            strict_sni: false,
        }
    }

    /// Sets the default fallback certificate returned when SNI is absent or matches no entry.
    pub fn set_default_cert(&mut self, cert: Arc<K>) {
        self.set_default_cert_with_path(cert, None);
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

    /// As [`Self::set_default_cert`], with the configured path/name of the certificate.
    pub fn set_default_cert_with_path(&mut self, cert: Arc<K>, path: Option<Arc<str>>) {
        self.default_cert = Some(cert);
        self.default_path = path;
    }

    /// The configured path/name of the default certificate, if it has one.
    #[must_use]
    pub fn default_path(&self) -> Option<Arc<str>> {
        self.default_path.clone()
    }

    /// Returns the default fallback certificate, if configured.
    #[must_use]
    pub fn default_cert(&self) -> Option<Arc<K>> {
        self.default_cert.clone()
    }

    /// Adds a certificate for an exact domain name (e.g. `"example.com"`, `"api.example.com"`).
    pub fn add_exact(&mut self, domain: &str, cert: Arc<K>) {
        self.add_exact_with_path(domain, cert, None);
    }

    /// As [`Self::add_exact`], with the configured path/name of the certificate.
    pub fn add_exact_with_path(&mut self, domain: &str, cert: Arc<K>, path: Option<Arc<str>>) {
        let cert_idx = u32::try_from(self.certs.len()).unwrap_or(u32::MAX);
        self.certs.push(cert);
        self.paths.push(path);
        let domain_lower = domain.to_ascii_lowercase();
        self.exact_tree.insert(domain_lower.as_bytes(), cert_idx);
    }

    /// Adds a certificate for a wildcard domain pattern (e.g. `"*.example.com"` or `"example.com"`).
    pub fn add_wildcard(&mut self, wildcard_domain: &str, cert: Arc<K>) {
        self.add_wildcard_with_path(wildcard_domain, cert, None);
    }

    /// As [`Self::add_wildcard`], with the configured path/name of the certificate.
    pub fn add_wildcard_with_path(&mut self, wildcard_domain: &str, cert: Arc<K>, path: Option<Arc<str>>) {
        let cert_idx = u32::try_from(self.certs.len()).unwrap_or(u32::MAX);
        self.certs.push(cert);
        self.paths.push(path);
        let domain_lower = wildcard_domain.to_ascii_lowercase();
        let suffix = domain_lower.strip_prefix("*.").unwrap_or(&domain_lower);
        self.wildcard_tree.insert(suffix.as_bytes(), cert_idx);
    }

    /// Registers a domain or wildcard certificate, with the configured path/name of the
    /// certificate. If `domain_pattern` starts with `*.`, it is registered as a wildcard,
    /// otherwise as an exact match.
    pub fn add_cert_with_path(&mut self, domain_pattern: &str, cert: Arc<K>, path: Option<Arc<str>>) {
        if domain_pattern.starts_with("*.") {
            self.add_wildcard_with_path(domain_pattern, cert, path);
        } else {
            self.add_exact_with_path(domain_pattern, cert, path);
        }
    }

    /// Resolves a domain name directly to its key (or the default).
    #[must_use]
    pub fn resolve_domain(&self, sni: &str) -> Option<Arc<K>> {
        let sni_lower = sni.to_ascii_lowercase();
        let sni_bytes = sni_lower.as_bytes();

        // 1. Exact match lookup in exact EbMbTree
        if let Some(idx) = self.exact_tree.lookup(sni_bytes) {
            return self.certs.get(idx as usize).cloned();
        }

        // 2. Wildcard match lookup: foo.example.com -> matches wildcard for example.com
        if let Some(dot_pos) = sni_lower.find('.') {
            let parent_suffix = &sni_lower[dot_pos + 1..];
            if let Some(idx) = self.wildcard_tree.lookup(parent_suffix.as_bytes()) {
                return self.certs.get(idx as usize).cloned();
            }
        }

        // 3. Fallback to default cert, unless `strict-sni` refuses the handshake.
        if self.strict_sni {
            return None;
        }
        self.default_cert.clone()
    }

    /// The configured path/name of the certificate a domain name resolves to, or the
    /// default's, if the default has one.
    #[must_use]
    pub fn path_for_domain(&self, sni: &str) -> Option<Arc<str>> {
        let sni_lower = sni.to_ascii_lowercase();
        let sni_bytes = sni_lower.as_bytes();

        if let Some(idx) = self.exact_tree.lookup(sni_bytes) {
            return self.paths.get(idx as usize).and_then(|p| p.clone());
        }
        if let Some(dot_pos) = sni_lower.find('.') {
            let parent_suffix = &sni_lower[dot_pos + 1..];
            if let Some(idx) = self.wildcard_tree.lookup(parent_suffix.as_bytes()) {
                return self.paths.get(idx as usize).and_then(|p| p.clone());
            }
        }
        if self.strict_sni {
            return None;
        }
        self.default_path.clone()
    }
}
