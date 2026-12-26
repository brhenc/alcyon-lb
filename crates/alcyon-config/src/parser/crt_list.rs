// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The options in brackets on a line of a `crt-list` (`ssl_crtlist_kws`, `src/cfgparse-ssl.c`):
//! what they say replaces the `bind` line's own setting for the certificate of that line.

use super::tls_versions::{version_keyword, TlsRange};
use super::Token;
use crate::ast::{BindConfig, BindVerify, TlsVersion};
use std::fmt;

/// The options of a line. What it does not say is the `bind` line's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtListOptions {
    /// Empty for `no-alpn`.
    alpn: Option<Vec<String>>,
    verify: Option<BindVerify>,
    no_ca_names: bool,
    allow_0rtt: bool,
    pub ca_file: Option<String>,
    pub ca_verify_file: Option<String>,
    pub crl_file: Option<String>,
    ciphers: Option<String>,
    ciphersuites: Option<String>,
    curves: Option<String>,
    ecdhe: Option<String>,
    versions: TlsRange,
}

/// The ones `HAProxy` has and Alcyon does not, those of a `crt-store` among them.
const NOT_SUPPORTED: [&str; 10] =
    ["client-sigalgs", "ktls", "npn", "sigalgs", "ocsp-update", "ocsp", "issuer", "key", "sctl", "alias"];

impl CrtListOptions {
    /// Reads `words`; `ca_base` is what comes before a relative CA or CRL file.
    ///
    /// # Errors
    /// What `HAProxy` says of a wrong one, and what Alcyon does not have.
    pub fn parse(words: &[String], ca_base: &str) -> Result<Option<Self>, String> {
        let mut o = Self::default();
        let mut words = words.iter();
        while let Some(word) = words.next() {
            let mut arg = || words.next().cloned().ok_or_else(|| format!("ssl args out of '[]' for {word}"));
            let under = |file: String| if file.starts_with(['/', '@']) { file } else { format!("{ca_base}{file}") };
            match word.as_str() {
                "alpn" => o.alpn = Some(arg()?.split(',').filter(|p| !p.is_empty()).map(String::from).collect()),
                "no-alpn" => o.alpn = Some(Vec::new()),
                "verify" => {
                    o.verify = Some(match arg()?.as_str() {
                        "none" => BindVerify::None,
                        "optional" => BindVerify::Optional,
                        "required" => BindVerify::Required,
                        other => {
                            return Err(format!("'verify' : unknown verify method '{other}', only 'none', 'optional', and 'required' are supported"));
                        }
                    });
                }
                "no-ca-names" => o.no_ca_names = true,
                "allow-0rtt" => o.allow_0rtt = true,
                "ca-file" => o.ca_file = Some(under(arg()?)),
                "ca-verify-file" => o.ca_verify_file = Some(under(arg()?)),
                "crl-file" => o.crl_file = Some(under(arg()?)),
                "ciphers" => o.ciphers = Some(arg()?),
                "ciphersuites" => o.ciphersuites = Some(arg()?),
                "curves" => o.curves = Some(arg()?),
                "ecdhe" => o.ecdhe = Some(arg()?),
                "ssl-min-ver" | "ssl-max-ver" => {
                    let token = |text: &str| Token { text: text.to_string(), line: 0, col: 0 };
                    version_keyword(&mut o.versions, &[token(word), token(&arg()?)], 0, "crt-list").map_err(|e| e.message)?;
                }
                other if NOT_SUPPORTED.contains(&other) => {
                    return Err(format!("'{other}' is not supported: Alcyon does not implement it, and would serve the certificate without it"));
                }
                other => return Err(format!("unknown ssl keyword {other}")),
            }
        }
        Ok((o != Self::default()).then_some(o))
    }

    /// What its lists of suites and groups name that Alcyon does not have, as warnings. A list
    /// that cannot be used is refused where the certificate is built.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        [("ciphers", &self.ciphers), ("ciphersuites", &self.ciphersuites), ("curves", &self.curves), ("ecdhe", &self.ecdhe)]
            .into_iter()
            .filter_map(|(keyword, list)| super::list_warning(keyword, list.as_deref()?).ok().flatten())
            .collect()
    }

    /// `bind` with these options over its own.
    ///
    /// # Errors
    /// The options cannot go with what the line says.
    pub fn over(&self, bind: &BindConfig) -> Result<BindConfig, String> {
        let mut b = bind.clone();
        if let Some(alpn) = &self.alpn {
            b.no_alpn = alpn.is_empty();
            b.alpn.clone_from(alpn);
        }
        if self.verify.is_some() || self.no_ca_names || self.ca_file.is_some() || self.ca_verify_file.is_some() || self.crl_file.is_some() {
            let auth = b.client_auth.get_or_insert_default();
            if let Some(verify) = self.verify {
                auth.verify = verify;
            }
            auth.no_ca_names |= self.no_ca_names;
            for (own, line) in [(&self.ca_file, &mut auth.ca_file), (&self.ca_verify_file, &mut auth.ca_verify_file), (&self.crl_file, &mut auth.crl_file)] {
                if own.is_some() {
                    line.clone_from(own);
                }
            }
        }
        for (own, line) in [(&self.ciphers, &mut b.ciphers), (&self.ciphersuites, &mut b.ciphersuites), (&self.curves, &mut b.curves), (&self.ecdhe, &mut b.ecdhe)] {
            if own.is_some() {
                line.clone_from(own);
            }
        }
        b.min_ver = self.versions.min.or(b.min_ver);
        b.max_ver = self.versions.max.or(b.max_ver);
        if self.allow_0rtt && b.allow_0rtt.is_none() {
            let early = b.crt_lists.as_deref().and_then(|l| l.early_data.clone());
            b.allow_0rtt = Some(early.unwrap_or(Ok(super::EARLY_DATA_DEFAULT)).map_err(|why| format!("'allow-0rtt' {why} in Alcyon"))?);
        }
        Ok(b)
    }
}

/// As `show ssl crt-list` prints them, in its order (`dump_crtlist_conf`, `src/ssl_crtlist.c`),
/// which leaves `ca-verify-file` out.
impl fmt::Display for CrtListOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let version = |v: TlsVersion| if v == TlsVersion::Tls12 { "TLSv1.2" } else { "TLSv1.3" };
        let named = |name: &str, v: &Option<String>| v.as_ref().map(|v| format!("{name} {v}"));
        let words = [
            self.alpn.as_ref().map(|p| if p.is_empty() { "no-alpn".to_string() } else { format!("alpn {}", p.join(",")) }),
            self.verify.map(|v| format!("verify {}", ["none", "optional", "required"][v as usize])),
            self.no_ca_names.then(|| "no-ca-names".to_string()),
            self.allow_0rtt.then(|| "allow-0rtt".to_string()),
            named("ca-file", &self.ca_file),
            named("crl-file", &self.crl_file),
            named("ciphers", &self.ciphers),
            named("ciphersuites", &self.ciphersuites),
            named("curves", &self.curves),
            named("ecdhe", &self.ecdhe),
            self.versions.min.map(|v| format!("ssl-min-ver {}", version(v))),
            self.versions.max.map(|v| format!("ssl-max-ver {}", version(v))),
        ];
        f.write_str(&words.into_iter().flatten().collect::<Vec<_>>().join(" "))
    }
}
