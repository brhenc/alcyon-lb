// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a TLS connection negotiated ([`RustlsTlsInfo`], the `ssl_*` fetches' source) and the
//! certificate it presented ([`LocalCert`]); filled by [`crate::conn::TlsCtx`].

use alcyon_proto::transport::{TlsInfo, VerifyResult};

/// Cached TLS session attributes implementing the sealed [`TlsInfo`] trait.
#[derive(Clone, Debug)]
pub struct RustlsTlsInfo {
    pub sni: Option<String>,
    pub cipher: Option<String>,
    pub protocol_version: Option<String>,
    pub alpn: Option<Vec<u8>>,
    pub session_resumed: bool,
    pub peer_verify: VerifyResult,
    /// OpenSSL `X509_V_ERR` verification results (`ssl_c_verify`, `ssl_c_err`, `ssl_c_ca_err`).
    pub peer_verify_codes: crate::client_verify::ClientVerifyCodes,
    pub peer_subject_dn: Option<String>,
    pub peer_issuer_dn: Option<String>,
    pub peer_not_after: Option<i64>,
    pub peer_has_cert: bool,
    /// The DER of the certificate the client presented (its CN feeds the `cert-cn` PROXY v2
    /// sub-TLV). `None` when the client sent no certificate.
    pub client_cert: Option<Vec<u8>>,
    /// The DER of the chain the peer sent, as OpenSSL's `SSL_get_peer_cert_chain` gives it:
    /// on a bind, every certificate the client sent after its leaf (`ssl_c_chain_der`), `None`
    /// when it sent only the leaf; towards a server, the whole chain, leaf first
    /// (`ssl_s_chain_der`). `None` when the peer sent no certificate.
    pub client_chain: Option<Vec<u8>>,
    /// The negotiated key-exchange group name, OpenSSL/IANA style (`ssl_bc_curve`).
    pub curve: Option<&'static str>,
    /// The negotiated cipher's symmetric key size in bits (`ssl_bc_use_keysize`,
    /// `ssl_bc_alg_keysize`).
    pub keysize: Option<u16>,
    /// The DER of the subject DN of the root CA the client certificate chain verified to
    /// (`ssl_c_r_dn`). `None` when no client certificate was verified.
    pub client_root_dn: Option<Vec<u8>>,
    /// The certificate this side presented (server side: the one the resolver picked for the
    /// `ClientHello`), for the `ssl_f_*` fetches. A shared handle: nothing is copied per connection.
    pub local_cert: Option<LocalCert>,
    /// The `ClientHello` as `tune.ssl.capture-buffer-size` keeps it (server side only); `None`
    /// when the size is 0 or the hello was too short to reach its cipher suites.
    pub capture: Option<crate::capture::SslCapture>,
    /// The configured path/name of the certificate this side presented (server side: the one
    /// the resolver picked for the `ClientHello`), for the `ssl_fc_crtname` fetch. A shared
    /// handle into the bind's resolver: nothing is copied per connection.
    pub crt_name: Option<std::sync::Arc<str>>,
    /// The connection's secrets (`tune.ssl.keylog on`, server side); `None` without the key log.
    pub keylog: Option<Box<crate::keylog::Secrets>>,
    /// The client sent TLS 1.3 early data and the bind took it (`allow-0rtt`).
    pub early_rcvd: bool,
    /// [`Self::early_rcvd`], and the handshake is not finished: what was read so far may be a
    /// replay, and nothing the client proves with its `Finished` is known.
    pub early_pending: bool,
}

/// The certificate a connection presented: a shared handle into its bind's resolver
/// ([`crate::conn`]).
#[derive(Clone, Debug)]
pub enum LocalCert {
    Tcp(std::sync::Arc<rustls24::crypto::Credentials>),
}

impl LocalCert {
    /// The DER of the leaf certificate.
    #[must_use]
    pub fn leaf(&self) -> Option<&[u8]> {
        match self {
            // A bind's identities are X.509 (`Identity::from_cert_chain`): never a raw key.
            Self::Tcp(c) => if let rustls24::crypto::Identity::X509(x) = &*c.identity { Some(x.end_entity.as_ref()) } else { None },
        }
    }
}

impl Default for RustlsTlsInfo {
    fn default() -> Self {
        Self {
            sni: None,
            cipher: None,
            protocol_version: None,
            alpn: None,
            session_resumed: false,
            peer_verify: VerifyResult::NotRequested,
            peer_verify_codes: crate::client_verify::ClientVerifyCodes::OK,
            peer_subject_dn: None,
            peer_issuer_dn: None,
            peer_not_after: None,
            peer_has_cert: false,
            client_cert: None,
            client_chain: None,
            curve: None,
            keysize: None,
            client_root_dn: None,
            local_cert: None,
            capture: None,
            crt_name: None,
            keylog: None,
            early_rcvd: false,
            early_pending: false,
        }
    }
}

impl TlsInfo for RustlsTlsInfo {
    fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    fn cipher(&self) -> Option<&str> {
        self.cipher.as_deref()
    }

    fn protocol_version(&self) -> Option<&str> {
        self.protocol_version.as_deref()
    }

    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    fn session_resumed(&self) -> bool {
        self.session_resumed
    }

    fn peer_verify(&self) -> VerifyResult {
        self.peer_verify
    }

    fn peer_subject_dn(&self) -> Option<&str> {
        self.peer_subject_dn.as_deref()
    }

    fn peer_issuer_dn(&self) -> Option<&str> {
        self.peer_issuer_dn.as_deref()
    }

    fn peer_not_after(&self) -> Option<i64> {
        self.peer_not_after
    }

    fn peer_has_cert(&self) -> bool {
        self.peer_has_cert
    }
}
