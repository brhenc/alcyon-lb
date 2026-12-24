// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What the `ssl_fc*` and `ssl_f_*` fetches read of a QUIC connection's TLS session. On TCP
//! [`crate::conn::TlsCtx`] gathers it; QUIC's handshake runs in `alcyon-quic`, which shows each
//! step to a [`QuicFacts`].

use crate::capture::HelloTap;
use crate::conn::fill_info;
use crate::keylog::Secrets;
use crate::tcp::BindTls;
use crate::transport::{LocalCert, RustlsTlsInfo};
use rustls24::server::ClientHello;
use rustls24::ConnectionOutputs;
use std::sync::Arc;

/// Held by a connection from its first packet until its handshake is over and its facts are read.
pub struct QuicFacts {
    /// The build of the bind the handshake runs on.
    bind: Arc<BindTls>,
    info: RustlsTlsInfo,
    tap: Option<HelloTap>,
}

impl QuicFacts {
    /// `capture`: `tune.ssl.capture-buffer-size` (0 captures nothing), and whether JA4 follows
    /// its specification text (`alcyon.ja4-compat spec`).
    #[must_use]
    pub fn new(bind: Arc<BindTls>, capture: (usize, bool)) -> Box<Self> {
        let mut tap = HelloTap::new(capture.0);
        if let Some(t) = &mut tap {
            t.set_ja4_spec(capture.1);
        }
        let info = RustlsTlsInfo { keylog: bind.keylog.then(Secrets::new), ..RustlsTlsInfo::default() };
        Box::new(Self { bind, info, tap })
    }

    /// Runs `step`, a step of the handshake on the client's `crypto` bytes; `tune.ssl.keylog on`
    /// keeps the secrets it makes.
    pub fn step<R>(&mut self, crypto: &[u8], step: impl FnOnce(&mut Self) -> R) -> R {
        if let Some(t) = &mut self.tap {
            t.feed_messages(crypto);
        }
        let Some(secrets) = self.info.keylog.take() else { return step(self) };
        let (r, secrets) = crate::keylog::collect(secrets, || step(self));
        self.info.keylog = secrets;
        r
    }

    /// The `ClientHello` is in: which certificate it gets (the resolver answers the same way
    /// when rustls asks it).
    pub fn hello(&mut self, hello: &ClientHello<'_>) {
        let resolver = &self.bind.resolver;
        let cert = resolver.find_for(hello);
        self.info.local_cert = cert.and_then(|i| resolver.cert(i)).cloned().map(LocalCert::Tcp);
        self.info.crt_name = cert.and_then(|i| resolver.path(i)).cloned();
    }

    /// The session as `outputs` has it now.
    #[must_use]
    pub fn info(&self, outputs: &ConnectionOutputs, sni: Option<String>) -> RustlsTlsInfo {
        let mut info = self.info.clone();
        info.capture = self.tap.as_ref().and_then(HelloTap::capture).cloned();
        fill_info(&mut info, outputs, sni, true);
        info
    }

    /// The same once the handshake is over.
    #[must_use]
    pub fn finish(self, outputs: &ConnectionOutputs, sni: Option<String>) -> RustlsTlsInfo {
        let mut info = self.info;
        info.capture = self.tap.and_then(HelloTap::into_capture);
        fill_info(&mut info, outputs, sni, true);
        info
    }
}
