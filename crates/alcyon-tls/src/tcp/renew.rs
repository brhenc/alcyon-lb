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

use super::{BindTls, CertResolver};
use crate::provider;
use crate::TlsCryptoProvider;
use rustls24::crypto::{Credentials, Identity};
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
    /// The names it is served for.
    pub(super) names: Arc<[String]>,
    pub(super) creds: Arc<Credentials>,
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

pub(crate) fn change() -> std::sync::MutexGuard<'static, ()> {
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

fn priority(c: &BindCert) -> u8 {
    match &*c.creds.identity {
        Identity::X509(id) => crate::config::cert_sig_priority(id.end_entity.as_ref()),
        _ => 0,
    }
}

/// The table of `certs`. The default certificate is the `default-crt` one when the bind names
/// one, else the first `crt` (`HAProxy`'s implicit default). `HAProxy` ranks the two candidates
/// by signature priority (ECDSA > RSA > DSA), ties broken by insertion order, so the stronger of
/// the two wins rather than the later one. It is registered in the SNI tree like any other
/// certificate.
pub(super) fn resolver(certs: &[BindCert], default_crt: Option<usize>, strict_sni: bool) -> CertResolver {
    let default = match default_crt {
        Some(d) if d != 0 && priority(&certs[d]) > priority(&certs[0]) => d,
        _ => 0,
    };
    let mut resolver = CertResolver::empty();
    for (idx, c) in certs.iter().enumerate() {
        if idx == default {
            resolver.set_default_cert_with_path(Arc::clone(&c.creds), Some(Arc::clone(&c.path)));
        }
        for name in c.names.iter() {
            resolver.add_cert_with_path(name, Arc::clone(&c.creds), Some(Arc::clone(&c.path)));
        }
    }
    resolver.set_strict_sni(strict_sni);
    resolver
}

impl BindTls {
    /// What its handshakes use now.
    fn now(self: &Arc<Self>) -> Arc<Self> {
        Arc::clone(self).into_current()
    }

    /// This bind with `certs`.
    fn with_certs(&self, certs: Vec<BindCert>) -> Arc<Self> {
        let resolver = Arc::new(resolver(&certs, self.default_crt, self.resolver.strict_sni()));
        let with = |c: &ServerConfig| {
            let mut c = c.clone();
            c.cert_resolver = Arc::clone(&resolver) as Arc<dyn ServerCredentialResolver>;
            Arc::new(c)
        };
        let mut b = Self::from_parts(with(&self.config), with(&self.no_alpn), Arc::clone(&resolver), self.provider);
        b.client_verifier = self.client_verifier.clone();
        b.maxrecord = self.maxrecord;
        b.keylog = self.keylog;
        b.session_cache_size = self.session_cache_size;
        b.session_lifetime = self.session_lifetime;
        b.store_map = Arc::clone(&self.store_map);
        b.certs = certs;
        b.default_crt = self.default_crt;
        Arc::new(b)
    }

    /// This bind with what was committed for its certificates since the start; itself when
    /// nothing was.
    pub(super) fn with_committed(self: Arc<Self>) -> Arc<Self> {
        let committed = COMMITTED.lock().unwrap_or_else(PoisonError::into_inner);
        let new_of = |c: &BindCert| committed.get(Path::new(&*c.path))?[usize::from(provider::index(self.provider))].clone();
        if self.certs.iter().all(|c| new_of(c).is_none()) {
            return self;
        }
        let certs = self.certs.iter().map(|c| new_of(c).map_or_else(|| c.clone(), |creds| renewed(c, creds))).collect();
        self.with_certs(certs)
    }
}

fn renewed(old: &BindCert, creds: Arc<Credentials>) -> BindCert {
    let names = match &*creds.identity {
        Identity::X509(id) => crate::config::cert_names(std::slice::from_ref(&id.end_entity)),
        _ => Vec::new(),
    };
    BindCert { path: Arc::clone(&old.path), names: names.into(), creds }
}

/// Makes `certs` and `key` what every live bind serves for the certificate `path`. The caller
/// holds [`change`].
///
/// # Errors
/// The first bind it cannot be done for; then no bind changed.
pub(crate) fn commit(path: &Path, certs: &[CertificateDer<'static>], key: &PrivateKeyDer<'static>) -> Result<(), String> {
    let on = TlsCryptoProvider::ALL.map(|p| credentials(certs, key, p));
    let mut publish = Vec::new();
    for bind in live() {
        for (p, creds) in TlsCryptoProvider::ALL.into_iter().zip(&on) {
            // The bind as it serves on `p`; without one, a swap to `p` will build it.
            let Some(now) = bind.later.get(p).or_else(|| (p == bind.provider).then(|| Arc::clone(&bind))) else { continue };
            if !now.certs.iter().any(|c| Path::new(&*c.path) == path) {
                continue;
            }
            let creds = creds.as_ref().map_err(|e| format!("{e:?}"))?;
            let certs = now.certs.iter().map(|c| if Path::new(&*c.path) == path { renewed(c, Arc::clone(creds)) } else { c.clone() }).collect();
            publish.push((Arc::clone(&bind), now.with_certs(certs)));
        }
    }
    for (bind, b) in publish {
        Later::put(&bind, b);
    }
    COMMITTED.lock().unwrap_or_else(PoisonError::into_inner).insert(path.to_path_buf(), on.map(Result::ok));
    Ok(())
}
