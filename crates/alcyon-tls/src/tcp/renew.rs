// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Replacing a certificate that live binds serve (`commit ssl cert`, T685).
//!
//! A bind keeps the object it was built as for its whole life. What a commit builds is a copy of
//! it with another certificate table, and the bind's [`Later`] is where the handshakes that
//! start from then on find it: the same place as the build of a crypto provider swap (T460), and
//! the two combine. Everything but the certificates is shared with the bind: the session cache
//! and the ticket keys, the client verifier, the cipher suites. Nothing is read from a file, so
//! a commit works after a chroot or a privilege drop.
//!
//! A commit builds every copy before it publishes the first one, so it applies to every bind
//! or to none.

use super::crtlist::Line;
use super::{BindTls, CertResolver};
use crate::config::BindPlan;
use crate::provider;
use crate::resolver::Sig;
use crate::TlsCryptoProvider;
use alcyon_config::parser::crt_list::CrtListOptions;
use rustls24::crypto::{Credentials, Identity, SignatureScheme};
use rustls24::pki_types::{CertificateDer, PrivateKeyDer};
use rustls24::server::ServerCredentialResolver;
use rustls24::ServerConfig;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};

const PROVIDERS: usize = TlsCryptoProvider::ALL.len();

/// One certificate of a bind, in the order of its line.
#[derive(Clone, Debug)]
pub(super) struct BindCert {
    pub(super) path: Arc<str>,
    /// What it is served for: the filters of its line of a `crt-list`, else its names.
    names: Arc<[String]>,
    pub(super) creds: Arc<Credentials>,
    sig: Sig,
    /// The first of the bind, or its `default-crt`.
    pub(super) default: bool,
    /// The list it comes from.
    pub(super) line: Option<Line>,
}

impl BindCert {
    pub(super) fn new(path: Arc<str>, creds: Arc<Credentials>, default: bool, line: Option<Line>) -> Self {
        // A raw public key, which no file here holds, has no names.
        let leaf = if let Identity::X509(id) = &*creds.identity { std::slice::from_ref(&id.end_entity) } else { &[] };
        let names = match &line {
            Some(l) if !l.filters.is_empty() => Arc::clone(&l.filters),
            _ => crate::config::cert_names(leaf).into(),
        };
        let sig = sig_of(&creds);
        Self { path, names, creds, sig, default, line }
    }

    /// This one with other credentials.
    fn renewed(&self, creds: Arc<Credentials>) -> Self {
        Self::new(Arc::clone(&self.path), creds, self.default, self.line.clone())
    }
}

/// What the key signs with.
fn sig_of(creds: &Credentials) -> Sig {
    use SignatureScheme as S;
    if creds.signer(&[S::ECDSA_NISTP256_SHA256, S::ECDSA_NISTP384_SHA384, S::ECDSA_NISTP521_SHA512]).is_some() {
        Sig::Ecdsa
    } else if creds.signer(&[S::RSA_PSS_SHA256, S::RSA_PKCS1_SHA256]).is_some() {
        Sig::Rsa
    } else {
        Sig::Other
    }
}

/// What the handshakes of a bind use instead of the bind itself, by crypto provider: the build
/// of a provider swap, the copy of a certificate commit, or both in one.
#[derive(Debug, Default)]
pub(super) struct Later {
    /// Whether there is one for the bind's own provider: all that a handshake reads of this
    /// until a certificate was replaced.
    renewed: AtomicBool,
    by: RwLock<[Option<Arc<BindTls>>; PROVIDERS]>,
}

impl Later {
    pub(super) fn is_renewed(&self) -> bool {
        self.renewed.load(Ordering::Acquire)
    }

    pub(super) fn get(&self, p: TlsCryptoProvider) -> Option<Arc<BindTls>> {
        self.by.read().unwrap_or_else(PoisonError::into_inner)[usize::from(provider::index(p))].clone()
    }

    /// Makes `b` what `of`'s handshakes on `b`'s provider use.
    pub(super) fn put(of: &BindTls, b: Arc<BindTls>) {
        let own = b.provider == of.provider;
        let slot = usize::from(provider::index(b.provider));
        of.later.by.write().unwrap_or_else(PoisonError::into_inner)[slot] = Some(b);
        if own {
            of.later.renewed.store(true, Ordering::Release);
        }
    }
}

/// Held over a provider swap and over a commit: each sees the other's result whole.
static CHANGE: Mutex<()> = Mutex::new(());

/// Taken by whatever builds a configuration that a swap or a commit must then find.
pub fn change() -> std::sync::MutexGuard<'static, ()> {
    CHANGE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The binds a commit reaches. Weak, as the provider swap's list is.
static BINDS: Mutex<Vec<Weak<BindTls>>> = Mutex::new(Vec::new());

/// The certificates committed since the start, on each provider (`None`: it cannot sign with
/// that key): a bind that a provider swap builds from its files gets them instead of what the
/// files hold.
type Committed = BTreeMap<PathBuf, [Option<Arc<Credentials>>; PROVIDERS]>;
static COMMITTED: Mutex<Committed> = Mutex::new(BTreeMap::new());

pub(super) fn register(b: &Arc<BindTls>) {
    let mut binds = BINDS.lock().unwrap_or_else(PoisonError::into_inner);
    if binds.len() == binds.capacity() {
        binds.retain(|w| w.strong_count() > 0);
    }
    binds.push(Arc::downgrade(b));
}

fn live() -> Vec<Arc<BindTls>> {
    BINDS.lock().unwrap_or_else(PoisonError::into_inner).iter().filter_map(Weak::upgrade).collect()
}

/// How many times live binds use the certificate `path`: `HAProxy`'s instances, one per `bind`
/// line that names it.
#[must_use]
pub fn uses(path: &Path) -> usize {
    live()
        .iter()
        .map(|b| b.now().certs.iter().filter(|c| Path::new(&*c.path) == path).count() * b.lines())
        .sum()
}

/// What a private key and its certificates are not good for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// The key is another certificate's.
    Mismatch,
    /// The certificate cannot be parsed.
    Certificate,
    /// The provider does not load the key.
    Key(String),
}

/// A certificate chain and its key, ready to sign with provider `kind`.
pub(crate) fn credentials(certs: &[CertificateDer<'static>], key: &PrivateKeyDer<'static>, kind: TlsCryptoProvider) -> Result<Arc<Credentials>, Unfit> {
    let identity = Arc::new(Identity::from_cert_chain(certs.to_vec()).map_err(|_| Unfit::Certificate)?);
    // The keys are loaded by the provider that signs with them; its key provider is the same
    // whatever the suites.
    let signing = provider::of(kind, true, true)
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| Unfit::Key(format!("{e:?}")))?;
    // rustls-ring's three signing keys (RSA, ECDSA, Ed25519) all know their public half, so
    // the inconsistency is always a mismatch (never `InconsistentKeys::Unknown`); any other
    // error is a leaf that does not parse as a certificate.
    Credentials::new(identity, signing).map(Arc::new).map_err(|e| match e {
        rustls24::Error::InconsistentKeys(_) => Unfit::Mismatch,
        _ => Unfit::Certificate,
    })
}

/// The table of `certs`. A client that asks for none of their names gets the best of the
/// default ones: the first of the bind, its `default-crt` and those with a `*` filter.
pub(super) fn resolver(certs: &[BindCert], strict_sni: bool) -> CertResolver {
    let mut resolver = CertResolver::empty();
    for c in certs {
        resolver.add(&c.names, Arc::clone(&c.creds), Some(Arc::clone(&c.path)), c.sig, c.default);
    }
    resolver.set_strict_sni(strict_sni);
    resolver
}

impl BindTls {
    /// What its handshakes use now.
    pub(super) fn now(self: &Arc<Self>) -> Arc<Self> {
        Arc::clone(self).into_current()
    }

    /// It as it serves on `p`, if it was built for that.
    pub(super) fn on(self: &Arc<Self>, p: TlsCryptoProvider) -> Option<Arc<Self>> {
        self.later.get(p).or_else(|| (p == self.provider).then(|| Arc::clone(self)))
    }

    /// Its settings, with the certificates of `resolver`.
    pub(super) fn resolving(&self, resolver: &Arc<CertResolver>) -> Self {
        let with = |c: &ServerConfig| {
            let mut c = c.clone();
            c.cert_resolver = Arc::clone(resolver) as Arc<dyn ServerCredentialResolver>;
            Arc::new(c)
        };
        let mut b = Self::from_parts(with(&self.config), with(&self.no_alpn), Arc::clone(resolver), self.provider);
        b.client_verifier = self.client_verifier.clone();
        b.maxrecord = self.maxrecord;
        b.keylog = self.keylog;
        b.session_cache_size = self.session_cache_size;
        b.session_lifetime = self.session_lifetime;
        b
    }

    /// This bind with `certs`.
    fn with_certs(&self, certs: Vec<BindCert>) -> Result<Arc<Self>, String> {
        let resolver = Arc::new(resolver(&certs, self.resolver.strict_sni()));
        let mut b = self.resolving(&resolver);
        b.store_map = Arc::clone(&self.store_map);
        b.source.clone_from(&self.source);
        b.certs = certs;
        b.lists.clone_from(&self.lists);
        // Those nothing has the options of any more go.
        let used = |o| b.certs.iter().any(|c| c.line.as_ref().is_some_and(|l| l.options.as_ref() == Some(o)));
        b.variants = self.variants.iter().filter(|(o, _)| used(o)).map(|(o, v)| (Arc::clone(o), Arc::new(v.resolving(&resolver)))).collect();
        b.make_variants()?;
        Ok(Arc::new(b))
    }

    /// This bind of the line `source`, with what its CA and CRL files hold now: where the line's
    /// own settings or the options of a certificate name `file`, they are built again. A session
    /// from before does not resume there: the cache and the ticket keys are new, or the ticket
    /// has what it was verified with.
    pub(super) fn verifying_anew(&self, source: &alcyon_config::ast::BindConfig, file: &Path) -> Result<Arc<Self>, String> {
        let mut b = if super::names(source, file).is_some_and(|n| n > 0) {
            let plan = BindPlan::settings(source, Vec::new(), Vec::new(), self.session_cache_size, self.session_lifetime)?;
            let v = plan.versions(source)?;
            super::build(&plan, self.provider, v.tls12, v.tls13)?.resolving(&self.resolver)
        } else {
            self.resolving(&self.resolver)
        };
        b.store_map = Arc::clone(&self.store_map);
        b.source.clone_from(&self.source);
        b.certs.clone_from(&self.certs);
        b.lists.clone_from(&self.lists);
        let stays = |o: &CrtListOptions| o.over(source).is_ok_and(|s| super::names(&s, file).is_none());
        b.variants = self.variants.iter().filter(|(o, _)| stays(o)).cloned().collect();
        b.make_variants()?;
        Ok(Arc::new(b))
    }

    /// This bind, just built from its files on its provider, with the certificates that `now`
    /// has: those added, removed or replaced since the start.
    pub(super) fn caught_up(self: Arc<Self>, now: &Self, source: &alcyon_config::ast::BindConfig) -> Result<Arc<Self>, String> {
        let same = |(a, b): (&BindCert, &BindCert)| a.path == b.path && a.line == b.line;
        if self.certs.len() == now.certs.len() && self.certs.iter().zip(&now.certs).all(same) && !now.certs.iter().any(|c| was_committed(&c.path)) {
            return Ok(self);
        }
        let certs = now.certs.iter().map(|c| {
            let of = Path::new(&*c.path);
            let creds = committed(of, self.provider)
                .or_else(|| self.certs.iter().find(|b| b.path == c.path).map(|b| Arc::clone(&b.creds)))
                .or_else(|| credentials_of(of, self.provider));
            let creds = match creds {
                Some(creds) => creds,
                // Added from what another bind loaded: from its file, as that bind has it.
                None => {
                    let (certs, key) = crate::config::load_cert_file(of, &source.ssl_load_extra_files.unwrap_or_default(), source.ssl_load_extra_del_ext.unwrap_or(false))?;
                    credentials(&certs, &key, self.provider).map_err(|e| format!("{}: {e:?}", c.path))?
                }
            };
            Ok(c.renewed(creds))
        });
        self.with_certs(certs.collect::<Result<_, String>>()?)
    }
}

fn was_committed(path: &str) -> bool {
    COMMITTED.lock().unwrap_or_else(PoisonError::into_inner).contains_key(Path::new(path))
}

/// What was committed for `path`, on `p`.
fn committed(path: &Path, p: TlsCryptoProvider) -> Option<Arc<Credentials>> {
    COMMITTED.lock().unwrap_or_else(PoisonError::into_inner).get(path)?[usize::from(provider::index(p))].clone()
}

/// The certificate file `path` ready to sign on `p`: as committed, or as a live bind has it.
/// `None` when the process has no key of it.
pub(super) fn credentials_of(path: &Path, p: TlsCryptoProvider) -> Option<Arc<Credentials>> {
    committed(path, p).or_else(|| {
        live().iter().find_map(|bind| bind.on(p)?.certs.iter().find(|c| Path::new(&*c.path) == path).map(|c| Arc::clone(&c.creds)))
    })
}

/// Forgets the certificate `path`, which no bind uses.
pub(crate) fn forget(path: &Path) {
    COMMITTED.lock().unwrap_or_else(PoisonError::into_inner).remove(path);
}

/// The lines of the configuration whose live binds `test` holds for.
pub(super) fn lines_with(test: impl Fn(&BindTls) -> bool) -> Vec<usize> {
    let of = |b: &Arc<BindTls>| b.of_lines.lock().unwrap_or_else(PoisonError::into_inner).iter().copied().collect::<Vec<_>>();
    let mut lines: Vec<usize> = live().iter().filter(|b| test(&b.now())).flat_map(of).collect();
    lines.sort_unstable();
    lines
}

/// Gives every live bind, on each provider it was built for, the certificates `change` makes of
/// it (`None`: it stays). The caller holds [`change`].
///
/// # Errors
/// The first one that cannot be made; then no bind changed.
pub(super) fn republish(change: impl Fn(&BindTls, TlsCryptoProvider) -> Result<Option<Vec<BindCert>>, String>) -> Result<(), String> {
    let mut publish = Vec::new();
    for bind in live() {
        // Without a build on `p`, a swap to it will make one.
        for p in TlsCryptoProvider::ALL {
            let Some(now) = bind.on(p) else { continue };
            if let Some(certs) = change(&now, p)? {
                publish.push((Arc::clone(&bind), now.with_certs(certs)?));
            }
        }
    }
    for (bind, b) in publish {
        Later::put(&bind, b);
    }
    Ok(())
}

/// Makes `certs` and `key` what every live bind serves for the certificate `path`. The caller
/// holds [`change`].
///
/// # Errors
/// The first bind it cannot be done for; then no bind changed.
pub(crate) fn commit(path: &Path, certs: &[CertificateDer<'static>], key: &PrivateKeyDer<'static>) -> Result<(), String> {
    let on = TlsCryptoProvider::ALL.map(|p| credentials(certs, key, p));
    let is_it = |c: &BindCert| Path::new(&*c.path) == path;
    republish(|bind, p| {
        if !bind.certs.iter().any(is_it) {
            return Ok(None);
        }
        let creds = on[usize::from(provider::index(p))].as_ref().map_err(|e| format!("{e:?}"))?;
        Ok(Some(bind.certs.iter().map(|c| if is_it(c) { c.renewed(Arc::clone(creds)) } else { c.clone() }).collect()))
    })?;
    COMMITTED.lock().unwrap_or_else(PoisonError::into_inner).insert(path.to_path_buf(), on.map(Result::ok));
    Ok(())
}
