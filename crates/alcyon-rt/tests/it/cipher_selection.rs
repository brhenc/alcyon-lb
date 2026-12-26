// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Choosing cipher suites and key-exchange groups: `ciphers`, `ciphersuites`, `curves` and
//! `ecdhe` on `bind`, `server` and `crt-list` lines, and `ssl-default-{bind,server}-*`. What each
//! handshake negotiates was measured on `HAProxy` 3.6-dev1 with OpenSSL 4.0.4: set
//! `T281_ORACLE=/path/to/haproxy` to run the handshakes against it.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};

const CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");
const DEFAULTS: &str = "defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n";

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `-c` of `cfg`: whether it loads, and what it says.
fn check(cfg: &str) -> (bool, String) {
    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(f.path(), cfg).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

struct Proxy(std::process::Child, tempfile::TempDir);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(dir: tempfile::TempDir, cfg: &str, addr: SocketAddr) -> Proxy {
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let log = std::fs::File::create(dir.path().join("log")).unwrap();
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(log).spawn().unwrap();
    let p = Proxy(child, dir);
    assert!(common::wait_listening(addr), "not listening: {}", std::fs::read_to_string(p.1.path().join("log")).unwrap());
    p
}

/// What `openssl s_client` negotiates with `addr`: `<suite> <group>`, or `none`.
fn negotiated(addr: SocketAddr, args: &str) -> String {
    let out = Command::new("openssl")
        .args(["s_client", "-connect", &addr.to_string()])
        .args(args.split_whitespace())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let after = |what: &str| text.lines().find_map(|l| l.split_once(what)).map(|(_, v)| v.trim().to_string());
    match after("Cipher is ").filter(|c| c != "(NONE)") {
        None => "none".to_string(),
        Some(suite) => {
            let group = after("Temp Key: ").unwrap_or_default().replace("ECDH, ", "");
            format!("{suite} {}", group.split(',').next().unwrap_or_default())
        }
    }
}

/// One `bind` per row, all in one process: the `global` lines above it, its options, the
/// client's, and what they negotiate.
#[test]
fn a_bind_negotiates_what_its_lists_choose() {
    const RSA: &str = "ECDHE-RSA-";
    let rows = [
        ("", "ciphers HIGH:!aNULL", "-tls1_2 -groups X25519", format!("{RSA}AES256-GCM-SHA384 X25519")),
        ("", "ciphers CHACHA20:AESGCM", "-tls1_2 -groups X25519", format!("{RSA}CHACHA20-POLY1305 X25519")),
        ("", "ciphers ALL:!AESGCM", "-tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256", "none".into()),
        ("", "ciphers ECDSA+AESGCM", "-tls1_2", "none".into()),
        ("", "ciphersuites TLS_CHACHA20_POLY1305_SHA256", "-groups X25519", "TLS_CHACHA20_POLY1305_SHA256 X25519".into()),
        ("", "curves P-384 ciphersuites TLS_AES_128_GCM_SHA256", "", "TLS_AES_128_GCM_SHA256 secp384r1".into()),
        ("", "curves P-384", "-groups X25519:P-256", "none".into()),
        ("", "ecdhe P-384 ciphersuites TLS_AES_128_GCM_SHA256", "", "TLS_AES_128_GCM_SHA256 secp384r1".into()),
        ("", "ecdhe P-384 curves P-256 ciphersuites TLS_AES_128_GCM_SHA256", "", "TLS_AES_128_GCM_SHA256 prime256v1".into()),
        // The defaults, for what a line does not name.
        ("ssl-default-bind-ciphers CHACHA20", "", "-tls1_2 -groups X25519", format!("{RSA}CHACHA20-POLY1305 X25519")),
        ("ssl-default-bind-ciphers CHACHA20", "ciphers AES128", "-tls1_2 -groups X25519", format!("{RSA}AES128-GCM-SHA256 X25519")),
        ("ssl-default-bind-curves P-256\n  ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384", "ecdhe P-384", "", "TLS_AES_256_GCM_SHA384 prime256v1".into()),
        ("ssl-default-bind-ciphersuites TLS_CHACHA20_POLY1305_SHA256", "curves P-384", "", "TLS_CHACHA20_POLY1305_SHA256 secp384r1".into()),
    ];
    let addrs: Vec<_> = rows.iter().map(|_| common::reserve_addr()).collect();
    let mut cfg = DEFAULTS.to_string();
    for (i, ((global, bind, ..), addr)) in rows.iter().zip(&addrs).enumerate() {
        cfg.push_str(&format!("global\n  {global}\nfrontend f{i}\n  bind {addr} ssl crt {CERT} {bind}\n  http-request return status 200\n"));
    }
    // A default counts for the lines below it only.
    cfg.push_str("global\n  ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256\n");
    let p = start(tempfile::tempdir().unwrap(), &cfg, addrs[rows.len() - 1]);
    for ((global, bind, client, want), addr) in rows.iter().zip(&addrs) {
        assert_eq!(&negotiated(*addr, client), want, "global '{global}', bind '{bind}', client '{client}'");
    }
    drop(p);
}

/// The lists of a `crt-list` line go before the bind's, for its names only.
#[test]
fn a_crt_list_line_has_its_own_lists() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("l");
    std::fs::write(&list, format!("{CERT} [curves P-384 ciphersuites TLS_CHACHA20_POLY1305_SHA256] a.test\n{CERT} [ecdhe P-384] b.test\n{CERT} [ciphers foo:CHACHA20] c.test\n{CERT}\n")).unwrap();
    let addr = common::reserve_addr();
    let cfg = format!("{DEFAULTS}frontend f\n  bind {addr} ssl crt-list {} ciphersuites TLS_AES_128_GCM_SHA256 ecdhe P-256\n  http-request return status 200\n", list.display());
    let p = start(dir, &cfg, addr);
    assert_eq!(negotiated(addr, "-servername a.test"), "TLS_CHACHA20_POLY1305_SHA256 secp384r1");
    assert_eq!(negotiated(addr, "-servername b.test"), "TLS_AES_128_GCM_SHA256 secp384r1");
    assert_eq!(negotiated(addr, "-servername c.test -tls1_2"), "ECDHE-RSA-CHACHA20-POLY1305 prime256v1");
    assert_eq!(negotiated(addr, "-servername other.test"), "TLS_CHACHA20_POLY1305_SHA256 secp384r1", "the first line's");
    let log = std::fs::read_to_string(p.1.path().join("log")).unwrap();
    if std::env::var_os("T281_ORACLE").is_none() {
        assert!(log.contains("'ciphers': Alcyon does not have 'foo', the rest of the list is used."), "{log}");
    }
}

fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// What a server is offered: its own lists, else the `ssl-default-server-*` above it; an
/// `add server` gets those of the end of the file.
#[test]
fn a_server_is_offered_what_its_lists_choose() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("s");
    let (tls, plain) = (common::reserve_addr(), common::reserve_addr());
    let cfg = format!(
        "global\n  stats socket {} level admin\n  ssl-default-server-ciphers AES128\n  ssl-default-server-ciphersuites TLS_AES_128_GCM_SHA256\n  ssl-default-server-curves P-384\n{DEFAULTS}\
         frontend f\n  bind {plain}\n  use_backend %[path,field(2,/)]\n\
         backend own\n  server s {tls} ssl verify none ciphersuites TLS_CHACHA20_POLY1305_SHA256 curves P-256\n\
         backend def\n  server s {tls} ssl verify none\n\
         backend old\n  server s {tls} ssl verify none ssl-max-ver TLSv1.2 ciphers CHACHA20\n\
         backend dyn\n  balance roundrobin\n\
         frontend t\n  bind {tls} ssl crt {CERT}\n  http-request return status 200 hdr x-tls \"%[ssl_fc_cipher] %[ssl_fc_curve]\"\n\
         global\n  ssl-default-server-ciphersuites TLS_AES_256_GCM_SHA384\n",
        sock.display()
    );
    let _p = start(dir, &cfg, plain);
    let seen = |backend: &str| {
        let mut s = TcpStream::connect(plain).unwrap();
        s.write_all(format!("GET /{backend} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.lines().find_map(|l| l.strip_prefix("x-tls: ")).unwrap_or(&out).to_string()
    };
    assert_eq!(seen("own"), "TLS_CHACHA20_POLY1305_SHA256 secp256r1");
    assert_eq!(seen("def"), "TLS_AES_128_GCM_SHA256 secp384r1");
    assert_eq!(seen("old"), "ECDHE-RSA-CHACHA20-POLY1305 secp384r1");
    let added = cli(&sock, &format!("add server dyn/d {tls} ssl verify none"));
    assert!(added.contains("New server registered."), "{added}");
    cli(&sock, "enable server dyn/d");
    assert_eq!(seen("dyn"), "TLS_AES_256_GCM_SHA384 secp384r1");
}

/// Mozilla's intermediate configuration loads; what Alcyon does not have of it is a warning.
#[test]
fn what_alcyon_does_not_have_is_a_warning_and_what_it_cannot_do_an_error() {
    let intermediate = "global\n  ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-CHACHA20-POLY1305\n  \
         ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256\n  ssl-default-bind-curves X25519:prime256v1:secp384r1\n";
    let bind = |global: &str, options: &str| check(&format!("{global}{DEFAULTS}frontend f\n  bind 127.0.0.1:1 ssl crt {CERT} {options}\n  http-request return status 200\n"));
    let (ok, text) = bind(intermediate, "");
    assert!(ok, "{text}");
    let ours = std::env::var_os("T281_ORACLE").is_none();
    if ours {
        assert_eq!(text.matches("Alcyon does not have 'DHE-RSA-AES128-GCM-SHA256', 'DHE-RSA-CHACHA20-POLY1305', the rest").count(), 1, "{text}");
        let (ok, text) = bind("", "curves P-521:X25519");
        assert!(ok && text.contains("'curves': Alcyon does not have 'P-521'"), "{text}");
        let (ok, text) = bind("", "curves P-521");
        assert!(!ok && text.contains("(Alcyon has none of these groups)"), "{text}");
        let (ok, text) = bind("", "ciphers ALL:@SECLEVEL=4");
        assert!(!ok && text.contains("Alcyon does not enforce '@SECLEVEL=4'"), "{text}");
    }
    for (options, why) in [
        ("ciphers foo", "Proxy 'f': unable to set SSL cipher list to 'foo'"),
        ("ciphersuites foo", "Proxy 'f': unable to set TLS 1.3 cipher suites to 'foo'"),
        ("curves X25519:foo", "Proxy 'f': unable to set SSL curves list to 'X25519:foo'"),
        ("ecdhe foo", "Proxy 'f': unable to set elliptic named curve to 'foo'"),
        ("curves", "missing curve suite"),
        ("ecdhe", "missing named curve"),
    ] {
        let (ok, text) = bind("", options);
        assert!(!ok && text.contains(why), "{options}: {text}");
    }
    // `curves` counts, a bad `ecdhe` beside it does not.
    assert!(bind("", "curves P-256 ecdhe foo").0);
    for (options, why) in [("ciphers foo", "unable to set SSL cipher list to 'foo'"), ("curves foo", "unable to set SSL curves list to 'foo'")] {
        let (ok, text) = check(&format!("{DEFAULTS}backend b\n  server s 127.0.0.1:1 ssl verify none {options}\n"));
        assert!(!ok && text.contains(why), "{options}: {text}");
    }
    for (line, why) in [
        ("ssl-default-server-curves foo", "unable to set SSL curves list to 'foo'"),
        ("ssl-default-bind-curves", "global statement 'ssl-default-bind-curves' expects a curves suite as an arguments"),
        ("ssl-default-bind-ciphers", "global statement 'ssl-default-bind-ciphers' expects a cipher suite as an arguments"),
        ("ssl-default-bind-ciphers ALL x", "'ssl-default-bind-ciphers' cannot handle unexpected argument 'x'"),
    ] {
        let (ok, text) = bind(&format!("global\n  {line}\n"), "");
        assert!(!ok && text.contains(why), "{line}: {text}");
    }
}
