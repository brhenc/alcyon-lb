// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T721: `from_bind_config_with_stores` cache key isolation, sharing, and stale-file prevention.
//!
//! Proves that:
//! - Two identical binds referencing `crt @m/c1` (or `default-crt @m/c1`) share one `BindTls`.
//! - Two binds referencing the same `@m/c1` with differing TLS options (`verify`, `alpn`,
//!   `ssl-min-ver`, `strict-sni`, `quic`, `ciphers`, `ciphersuites`, `prefer-client-ciphers`,
//!   `session_cache_size`, `session_lifetime`, `ssl_maxrecord`, `ssl_keylog`, `default_crt_pos`)
//!   NEVER share a `BindTls`.
//! - A certificate renewed on disk (both direct file `crt` and `crt-store` reload in the same
//!   process) is never served from a stale cache entry.
//! - A bind referencing a file that cannot be inspected does not share or pollute the cache.

use crate::common;
use alcyon_config::ast::{BindClientAuth, BindConfig, BindVerify, CrtStoreEntry, CrtStoreSection, TlsVersion};
use alcyon_tls::config::build_crt_store_map;
use alcyon_tls::tcp::from_bind_config_with_stores;
use alcyon_tls::TlsCryptoProvider;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

fn base_bind() -> BindConfig {
    BindConfig {
        line: 10,
        sock: None,
        client_auth: None,
        addr: "127.0.0.1:443".parse().expect("addr"),
        unix: None,
        abstract_bind: None,
        quic: false,
        ssl: true,
        strict_sni: None,
        default_crt: None,
        default_crt_pos: 0,
        crt: vec![],
        crt_lists: None,
        issuers_chain_path: None,
        skip_self_issued_ca: false,
        alpn: vec![],
        proto: None,
        accept_proxy: false,
        accept_proxy_v2: false,
        accept_netscaler_cip: None,
        name: None,
        id: None,
        min_ver: None,
        max_ver: None,
        tls_tickets: None,
        allow_0rtt: None,
        tls_ticket_keys: None,
        no_alpn: false,
        ssl_maxrecord: 0,
        ssl_keylog: false,
        unix_mode: None,
        unix_uid: None,
        unix_gid: None,
        ssl_load_extra_files: None,
        ssl_load_extra_del_ext: None,
        nice: 0,
        guid: None,
        http_hardening: None,
        ciphers: None,
        ciphersuites: None,
        curves: None,
        ecdhe: None,
        prefer_client_ciphers: false,
    }
}

fn write_cert(dir: &TempDir, file: &str, cn: &str) -> (std::path::PathBuf, String) {
    let cert = common::TestCert::new(vec![cn.to_string()]);
    let path = dir.path().join(file);
    fs::write(&path, cert.bundle_pem()).expect("write cert");
    (path, cert.cert_pem)
}

fn store_for(store_name: &str, alias: &str, crt_path: &Path) -> Arc<alcyon_tls::config::CrtStoreMap> {
    let key = format!("@{store_name}/{alias}");
    let sec = CrtStoreSection {
        name: store_name.to_string(),
        line: 1,
        crt_base: None,
        key_base: None,
        entries: vec![CrtStoreEntry {
            crt: crt_path.to_string_lossy().to_string(),
            key: None,
            alias: Some(alias.to_string()),
            dir: None,
            store_key: key,
            jwt: false,
            line: 2,
        }],
        loaded: true,
    };
    Arc::new(build_crt_store_map(&[sec], &None).expect("build crt-store"))
}

fn handshake_trusting(bind: Arc<alcyon_tls::tcp::BindTls>, cert_pem: &str, sni: &str) -> bool {
    let mut p = common::Pair::new(bind, &common::client_trusting(cert_pem, vec![]), sni);
    let (s, c) = p.handshake();
    s.is_ok() && c.is_ok()
}

#[test]
fn identical_crt_store_binds_share_one_setup() {
    let dir = TempDir::new().expect("tempdir");
    let (crt, _) = write_cert(&dir, "s.pem", "share.test");
    let stores = store_for("m", "c1", &crt);

    let mut b1 = base_bind();
    b1.line = 10;
    b1.addr = "127.0.0.1:18451".parse().expect("addr");
    b1.crt = vec!["@m/c1".to_string()];

    let mut b2 = b1.clone();
    b2.line = 20;
    b2.addr = "127.0.0.1:18452".parse().expect("addr");

    let t1 = from_bind_config_with_stores(&b1, TlsCryptoProvider::Ring, &stores, None, None).expect("b1");
    let t2 = from_bind_config_with_stores(&b2, TlsCryptoProvider::Ring, &stores, None, None).expect("b2");
    assert!(
        Arc::ptr_eq(&t1, &t2),
        "two identical binds on crt @m/c1 must share one BindTls instance"
    );

    // Same for default-crt @m/c1.
    let mut d1 = base_bind();
    d1.default_crt = Some("@m/c1".to_string());
    let mut d2 = d1.clone();
    d2.line = 30;
    let td1 = from_bind_config_with_stores(&d1, TlsCryptoProvider::Ring, &stores, None, None).expect("d1");
    let td2 = from_bind_config_with_stores(&d2, TlsCryptoProvider::Ring, &stores, None, None).expect("d2");
    assert!(
        Arc::ptr_eq(&td1, &td2),
        "two identical binds on default-crt @m/c1 must share one BindTls instance"
    );
}

#[test]
fn crt_store_binds_with_different_options_never_share() {
    let dir = TempDir::new().expect("tempdir");
    let (crt, _) = write_cert(&dir, "s.pem", "iso.test");
    let (ca, _) = write_cert(&dir, "ca.pem", "ca.test");
    let stores = store_for("m", "c1", &crt);

    let mut open = base_bind();
    open.crt = vec!["@m/c1".to_string()];
    let t_open = from_bind_config_with_stores(&open, TlsCryptoProvider::Ring, &stores, None, None).expect("open");

    let mut closed = open.clone();
    closed.client_auth = Some(Box::new(BindClientAuth {
        verify: BindVerify::Required,
        ca_file: Some(ca.to_string_lossy().to_string()),
        ..Default::default()
    }));
    let t_closed = from_bind_config_with_stores(&closed, TlsCryptoProvider::Ring, &stores, None, None).expect("closed");
    assert!(!Arc::ptr_eq(&t_open, &t_closed), "verify required bind must not share with verify none bind");
    assert!(t_open.client_verifier.is_none());
    assert!(t_closed.client_verifier.is_some(), "verify required bind lost its client_verifier");

    let mut h1 = open.clone();
    h1.alpn = vec!["http/1.1".to_string()];
    let t_h1 = from_bind_config_with_stores(&h1, TlsCryptoProvider::Ring, &stores, None, None).expect("h1");
    assert!(!Arc::ptr_eq(&t_open, &t_h1), "alpn must separate cache entries");
    assert_eq!(t_h1.config.alpn_protocols.len(), 1);
    assert_eq!(t_h1.config.alpn_protocols[0].as_ref(), b"http/1.1");

    let mut tls13 = open.clone();
    tls13.min_ver = Some(TlsVersion::Tls13);
    let t_tls13 = from_bind_config_with_stores(&tls13, TlsCryptoProvider::Ring, &stores, None, None).expect("tls13");
    assert!(!Arc::ptr_eq(&t_open, &t_tls13), "ssl-min-ver must separate cache entries");

    let mut strict = open.clone();
    strict.strict_sni = Some(true);
    let t_strict = from_bind_config_with_stores(&strict, TlsCryptoProvider::Ring, &stores, None, None).expect("strict");
    assert!(!Arc::ptr_eq(&t_open, &t_strict), "strict-sni must separate cache entries");
    assert!(t_strict.resolver.strict_sni());

    let mut quic = open.clone();
    quic.quic = true;
    quic.alpn = vec!["h3".to_string()];
    let t_quic = from_bind_config_with_stores(&quic, TlsCryptoProvider::Ring, &stores, None, None).expect("quic");
    assert!(!Arc::ptr_eq(&t_open, &t_quic), "quic bind must not share with tcp bind");
    assert_eq!(t_quic.config.alpn_protocols[0].as_ref(), b"h3");
}

#[test]
fn file_binds_with_ciphers_and_tuning_options_never_share() {
    let dir = TempDir::new().expect("tempdir");
    let (crt, _) = write_cert(&dir, "s.pem", "opts.test");
    let empty = Arc::new(alcyon_tls::config::CrtStoreMap::new());

    let mut base = base_bind();
    base.crt = vec![crt.to_string_lossy().to_string()];
    let t_base = from_bind_config_with_stores(&base, TlsCryptoProvider::Ring, &empty, None, None).expect("base");

    let mut c12 = base.clone();
    c12.ciphers = Some("ECDHE-ECDSA-AES128-GCM-SHA256".to_string());
    let t_c12 = from_bind_config_with_stores(&c12, TlsCryptoProvider::Ring, &empty, None, None).expect("ciphers");
    assert!(!Arc::ptr_eq(&t_base, &t_c12), "ciphers must be part of shared_key");

    let mut c13 = base.clone();
    c13.ciphersuites = Some("TLS_CHACHA20_POLY1305_SHA256".to_string());
    let t_c13 = from_bind_config_with_stores(&c13, TlsCryptoProvider::Ring, &empty, None, None).expect("ciphersuites");
    assert!(!Arc::ptr_eq(&t_base, &t_c13), "ciphersuites must be part of shared_key");

    let mut pref = base.clone();
    pref.prefer_client_ciphers = true;
    let t_pref = from_bind_config_with_stores(&pref, TlsCryptoProvider::Ring, &empty, None, None).expect("prefer");
    assert!(!Arc::ptr_eq(&t_base, &t_pref), "prefer_client_ciphers must be part of shared_key");

    let mut maxrec = base.clone();
    maxrec.ssl_maxrecord = 4096;
    let t_maxrec = from_bind_config_with_stores(&maxrec, TlsCryptoProvider::Ring, &empty, None, None).expect("maxrecord");
    assert!(!Arc::ptr_eq(&t_base, &t_maxrec), "ssl_maxrecord must be part of shared_key");
    assert_eq!(t_maxrec.maxrecord, 4096);

    let mut keylog = base.clone();
    keylog.ssl_keylog = true;
    let t_keylog = from_bind_config_with_stores(&keylog, TlsCryptoProvider::Ring, &empty, None, None).expect("keylog");
    assert!(!Arc::ptr_eq(&t_base, &t_keylog), "ssl_keylog must be part of shared_key");
    assert!(t_keylog.keylog);

    let t_nocache = from_bind_config_with_stores(&base, TlsCryptoProvider::Ring, &empty, Some(0), None).expect("cachesize 0");
    assert!(!Arc::ptr_eq(&t_base, &t_nocache), "session_cache_size must be part of cache key");

    let t_life = from_bind_config_with_stores(&base, TlsCryptoProvider::Ring, &empty, None, Some(60)).expect("lifetime 60");
    assert!(!Arc::ptr_eq(&t_base, &t_life), "session_lifetime must be part of cache key");
}

#[test]
fn renewed_crt_store_and_disk_file_are_not_served_stale() {
    let dir = TempDir::new().expect("tempdir");

    // 1. Renewed certificate behind a crt-store entry (same path & same store alias, reloaded in-process).
    let (store_crt, pem1) = write_cert(&dir, "store.pem", "old.store.test");
    let stores1 = store_for("m", "c1", &store_crt);
    let mut b_store = base_bind();
    b_store.crt = vec!["@m/c1".to_string()];
    let t1 = from_bind_config_with_stores(&b_store, TlsCryptoProvider::Ring, &stores1, None, None).expect("t1");
    assert!(handshake_trusting(Arc::clone(&t1), &pem1, "old.store.test"), "t1 must serve cert 1");

    // Overwrite the backing file with a brand new certificate (even with identical CN length).
    let (_p, pem2) = write_cert(&dir, "store.pem", "new.store.test");
    let stores2 = store_for("m", "c1", &store_crt);
    let t2 = from_bind_config_with_stores(&b_store, TlsCryptoProvider::Ring, &stores2, None, None).expect("t2");
    assert!(
        !Arc::ptr_eq(&t1, &t2),
        "reloading a renewed crt-store entry in the same process must not reuse stale BindTls"
    );
    assert!(handshake_trusting(Arc::clone(&t2), &pem2, "new.store.test"), "t2 must serve renewed cert 2");
    assert!(!handshake_trusting(Arc::clone(&t2), &pem1, "old.store.test"), "t2 must not serve stale cert 1");

    // 2. Renewed direct file `crt` on disk (atomic rename guarantees new inode + new content).
    let file_crt = dir.path().join("direct.pem");
    let c1 = common::TestCert::new(vec!["first.direct.test".to_string()]);
    fs::write(&file_crt, c1.bundle_pem()).expect("write c1");
    let empty = Arc::new(alcyon_tls::config::CrtStoreMap::new());
    let mut b_file = base_bind();
    b_file.crt = vec![file_crt.to_string_lossy().to_string()];
    let f1 = from_bind_config_with_stores(&b_file, TlsCryptoProvider::Ring, &empty, None, None).expect("f1");
    assert!(handshake_trusting(Arc::clone(&f1), &c1.cert_pem, "first.direct.test"), "f1 must serve cert 1");

    let c2 = common::TestCert::new(vec!["second-longer-name.direct.test".to_string()]);
    let tmp_crt = dir.path().join("direct.pem.new");
    fs::write(&tmp_crt, c2.bundle_pem()).expect("write c2");
    fs::rename(&tmp_crt, &file_crt).expect("rename");
    let f2 = from_bind_config_with_stores(&b_file, TlsCryptoProvider::Ring, &empty, None, None).expect("f2");
    assert!(
        !Arc::ptr_eq(&f1, &f2),
        "renewing a direct crt file on disk must not reuse stale BindTls"
    );
    assert!(
        handshake_trusting(Arc::clone(&f2), &c2.cert_pem, "second-longer-name.direct.test"),
        "f2 must serve renewed cert 2"
    );
    assert!(
        !handshake_trusting(Arc::clone(&f2), &c1.cert_pem, "first.direct.test"),
        "f2 must not serve stale cert 1"
    );
}

#[test]
fn unkeyed_bind_is_never_shared_or_cached() {
    let dir = TempDir::new().expect("tempdir");
    let (crt, _) = write_cert(&dir, "s.pem", "unkeyed.test");
    let (ca, _) = write_cert(&dir, "ca.pem", "ca.test");
    let stores = store_for("m", "c1", &crt);

    // An unreadable `issuers_chain_path` makes `shared_key` return `None` while `BindPlan::of`
    // still builds the bind (since `load_issuer_index` tolerates an unreadable directory).
    let missing_dir = dir.path().join("does-not-exist-issuers").to_string_lossy().to_string();

    let mut b1 = base_bind();
    b1.crt = vec!["@m/c1".to_string()];
    b1.issuers_chain_path = Some(missing_dir.clone());

    let mut b2 = b1.clone();
    b2.line = 20;

    let t1 = from_bind_config_with_stores(&b1, TlsCryptoProvider::Ring, &stores, None, None).expect("b1");
    let t2 = from_bind_config_with_stores(&b2, TlsCryptoProvider::Ring, &stores, None, None).expect("b2");
    assert!(
        !Arc::ptr_eq(&t1, &t2),
        "when shared_key is None, identical binds must NOT share or be cached"
    );

    let mut b3 = b1.clone();
    b3.client_auth = Some(Box::new(BindClientAuth {
        verify: BindVerify::Required,
        ca_file: Some(ca.to_string_lossy().to_string()),
        ..Default::default()
    }));
    let t3 = from_bind_config_with_stores(&b3, TlsCryptoProvider::Ring, &stores, None, None).expect("b3");
    assert!(!Arc::ptr_eq(&t1, &t3), "unkeyed bind must never collide with a verify required bind");
    assert!(t3.client_verifier.is_some(), "unkeyed verify required bind must keep its client_verifier");
}

#[test]
fn crt_list_with_store_entry_shares_and_invalidates() {
    let dir = TempDir::new().expect("tempdir");
    let (crt, pem1) = write_cert(&dir, "list-s.pem", "list1.test");
    let list_path = dir.path().join("certs.list");
    fs::write(&list_path, "@m/c1\n").expect("write list");
    let stores1 = store_for("m", "c1", &crt);

    let mut b1 = base_bind();
    b1.crt_lists = Some(Box::new(alcyon_config::ast::CrtLists {
        files: vec![(0, list_path.to_string_lossy().to_string())],
        base: String::new(),
        ca_base: String::new(),
        early_data: None,
    }));
    let mut b2 = b1.clone();
    b2.line = 25;

    let t1 = from_bind_config_with_stores(&b1, TlsCryptoProvider::Ring, &stores1, None, None).expect("t1");
    let t2 = from_bind_config_with_stores(&b2, TlsCryptoProvider::Ring, &stores1, None, None).expect("t2");
    assert!(Arc::ptr_eq(&t1, &t2), "identical crt-list binds referencing @m/c1 should share");
    assert!(handshake_trusting(Arc::clone(&t1), &pem1, "list1.test"));

    let (_, pem2) = write_cert(&dir, "list-s.pem", "list2.test");
    let stores2 = store_for("m", "c1", &crt);
    let t3 = from_bind_config_with_stores(&b1, TlsCryptoProvider::Ring, &stores2, None, None).expect("t3");
    assert!(!Arc::ptr_eq(&t1, &t3), "renewed @m/c1 in crt-list must not reuse stale BindTls");
    assert!(handshake_trusting(Arc::clone(&t3), &pem2, "list2.test"));
    assert!(!handshake_trusting(Arc::clone(&t3), &pem1, "list1.test"));
}

/// `crtlist_load_cert_dir`: a dead link of a `crt` directory is refused by its name, unless the
/// file would be passed over anyway (hidden, or `.key`, `.issuer`, `.ocsp`, `.sctl`).
#[test]
fn a_dead_link_in_a_crt_directory_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    write_cert(&dir, "a.pem", "dir.test");
    let dead = dir.path().join("z.pem");
    std::os::unix::fs::symlink("/nonexistent", &dead).expect("link");
    let empty = Arc::new(alcyon_tls::config::CrtStoreMap::new());
    let mut b = base_bind();
    b.crt = vec![dir.path().to_string_lossy().to_string()];

    let got = from_bind_config_with_stores(&b, TlsCryptoProvider::Ring, &empty, None, None);
    let why = got.err().expect("a dead link must be refused").to_string();
    let want = format!("unable to stat SSL certificate from file '{}' : No such file or directory.", dead.display());
    assert!(why.contains(&want), "{why}");
}

/// Every worker builds the setup of its binds and must get the same one: with one each, a TLS
/// session is resumed only when the client meets the same worker again.
#[test]
fn a_dead_link_that_is_passed_over_does_not_prevent_sharing() {
    let dir = TempDir::new().expect("tempdir");
    write_cert(&dir, "a.pem", "dir.test");
    for name in [".#a.pem", "a.pem.key", "b.issuer", "b.ocsp", "b.sctl"] {
        std::os::unix::fs::symlink("/nonexistent", dir.path().join(name)).expect("link");
    }
    let empty = Arc::new(alcyon_tls::config::CrtStoreMap::new());
    let mut b = base_bind();
    b.crt = vec![dir.path().to_string_lossy().to_string()];

    let t1 = from_bind_config_with_stores(&b, TlsCryptoProvider::Ring, &empty, None, None).expect("first");
    let t2 = from_bind_config_with_stores(&b, TlsCryptoProvider::Ring, &empty, None, None).expect("second");
    assert!(Arc::ptr_eq(&t1, &t2), "the same bind got two setups");
}
