// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/ssl_sock.c (SSL_CTX_keylog, ssl_init_keylog).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a connection keeps of the key log under `tune.ssl.keylog on`, for the
//! `ssl_fc_*_secret*`, `ssl_fc_session_key` and `ssl_fc_client_random` fetches.
//!
//! rustls hands each secret to the [`KeyLog`] of the *configuration*, which every connection of
//! a bind shares, without saying whose it is. It does so inside the call that runs the
//! handshake, on that thread: [`collect`] lends the connection's [`Secrets`] to the thread for
//! the length of that call, and [`ConnKeyLog`] writes there.

use rustls24::KeyLog;
use std::cell::RefCell;

/// The secrets kept, by their label in the key log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret {
    ClientEarlyTraffic,
    ClientHandshakeTraffic,
    ServerHandshakeTraffic,
    ClientTraffic0,
    ServerTraffic0,
    Exporter,
    EarlyExporter,
    /// The TLS 1.2 master secret, logged as `CLIENT_RANDOM`.
    Master,
    /// The `ClientHello` random: no secret, but given with each of them.
    ClientRandom,
}

impl Secret {
    const COUNT: usize = 9;

    fn of_label(label: &str) -> Option<Self> {
        Some(match label {
            "CLIENT_EARLY_TRAFFIC_SECRET" => Self::ClientEarlyTraffic,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Self::ClientHandshakeTraffic,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => Self::ServerHandshakeTraffic,
            "CLIENT_TRAFFIC_SECRET_0" => Self::ClientTraffic0,
            "SERVER_TRAFFIC_SECRET_0" => Self::ServerTraffic0,
            "EXPORTER_SECRET" => Self::Exporter,
            "EARLY_EXPORTER_SECRET" => Self::EarlyExporter,
            "CLIENT_RANDOM" => Self::Master,
            _ => return None,
        })
    }
}

/// The longest one: a SHA-384 output, and the TLS 1.2 master secret.
const MAX: usize = 48;

/// One connection's secrets, zeroed when it goes.
#[derive(Clone)]
pub struct Secrets {
    len: [usize; Secret::COUNT],
    bytes: [[u8; MAX]; Secret::COUNT],
}

impl Secrets {
    #[must_use]
    pub fn new() -> Box<Self> {
        Box::new(Self { len: [0; Secret::COUNT], bytes: [[0; MAX]; Secret::COUNT] })
    }

    fn set(&mut self, which: Secret, secret: &[u8]) {
        if let Some(to) = self.bytes[which as usize].get_mut(..secret.len()) {
            to.copy_from_slice(secret);
            self.len[which as usize] = secret.len();
        }
    }

    /// The secret; `None` when the handshake had none.
    #[must_use]
    pub fn get(&self, which: Secret) -> Option<&[u8]> {
        let n = self.len[which as usize];
        (n > 0).then(|| &self.bytes[which as usize][..n])
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        alcyon_alloc::wipe_ssl(self.bytes.as_flattened_mut());
    }
}

/// The secrets are never printed.
impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Box<Secrets>>> = const { RefCell::new(None) };
}

/// Runs `step`, the secrets rustls logs meanwhile going to `secrets`; gives both back.
pub(crate) fn collect<R>(secrets: Box<Secrets>, step: impl FnOnce() -> R) -> (R, Option<Box<Secrets>>) {
    CURRENT.set(Some(secrets));
    let r = step();
    (r, CURRENT.take())
}

/// The `key_log` of a bind's configuration under `tune.ssl.keylog on`. Outside [`collect`]
/// (a QUIC connection) it drops what it is given.
#[derive(Debug)]
pub(crate) struct ConnKeyLog;

impl KeyLog for ConnKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        if let Some(which) = Secret::of_label(label) {
            CURRENT.with_borrow_mut(|c| {
                if let Some(s) = c {
                    s.set(which, secret);
                    s.set(Secret::ClientRandom, client_random);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_goes_to_the_connection_being_stepped_only() {
        ConnKeyLog.log("EXPORTER_SECRET", &[], &[9; 32]);
        let ((), s) = collect(Secrets::new(), || {
            ConnKeyLog.log("EXPORTER_SECRET", &[2; 32], &[7; 48]);
            ConnKeyLog.log("CLIENT_TRAFFIC_SECRET_0", &[2; 32], &[5; 32]);
            ConnKeyLog.log("CLIENT_TRAFFIC_SECRET_1", &[2; 32], &[4; 32]);
            ConnKeyLog.log("SERVER_TRAFFIC_SECRET_0", &[2; 32], &[3; 49]);
        });
        let s = s.unwrap();
        assert_eq!(s.get(Secret::Exporter), Some(&[7; 48][..]));
        assert_eq!(s.get(Secret::ClientTraffic0), Some(&[5; 32][..]));
        assert_eq!(s.get(Secret::ServerTraffic0), None, "longer than any TLS 1.3 secret");
        assert_eq!(s.get(Secret::ClientEarlyTraffic), None);
        assert_eq!(s.get(Secret::Master), None);
        assert_eq!(s.get(Secret::ClientRandom), Some(&[2; 32][..]));
        assert_eq!(format!("{s:?}"), "Secrets(..)");
    }

    #[test]
    fn every_label_has_its_own_place() {
        let labels = [
            "CLIENT_EARLY_TRAFFIC_SECRET", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET", "EARLY_EXPORTER_SECRET",
            "CLIENT_RANDOM",
        ];
        for (i, l) in labels.iter().enumerate() {
            assert_eq!(Secret::of_label(l).map(|s| s as usize), Some(i), "{l}");
        }
    }
}
