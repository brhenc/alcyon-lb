// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `new ssl cert` / `del ssl cert` and `show ssl cert` on such entries (C0226), plus the
//! `set ssl cert` + `commit ssl cert` / `abort ssl cert` an entry made by `new` needs.
//! Measured byte for byte on HAProxy 3.6-dev1 and 3.5-dev11, 2026-12-20: the answers are
//! identical on both. The certificates are generated with `openssl` in a temporary
//! directory; `new` paths need not exist on disk (`/x/` does not).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against HAProxy.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Alcyon(Child, PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// A self-signed RSA 2048 certificate with its key appended, so the single file can serve
/// as a `crt`.
fn gen_rsa_cert(dir: &Path, name: &str, subj: &str) -> PathBuf {
    let cert = dir.join(name);
    let key = dir.join(format!("{name}.key"));
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
            "-days", "365", "-subj", subj,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl")
        .wait_with_output()
        .expect("wait openssl");
    assert!(
        out.status.success(),
        "openssl req {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut cert_data = std::fs::read(&cert).unwrap();
    let key_data = std::fs::read(&key).unwrap();
    cert_data.extend_from_slice(&key_data);
    std::fs::write(&cert, cert_data).unwrap();
    cert
}

struct Env {
    bind: String,
    newfull: String,
    sock: String,
    op_sock: String,
    port: u16,
}

fn start() -> (Alcyon, Env) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "qh-sslcertnewdel-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let sock = dir.join("cli.sock").display().to_string();
    let op_sock = dir.join("op.sock").display().to_string();
    let bind = gen_rsa_cert(&dir, "bind.pem", "/CN=server");
    let newfull = gen_rsa_cert(&dir, "newfull.pem", "/CN=newone");
    let port = common::reserve_port();
    let cfg = format!(
        "global\n  stats socket {sock} level admin\n  stats socket {op_sock} level operator\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{port} ssl crt {}\n  http-request return status 200\n",
        bind.display(),
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();

    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let alcyon = Alcyon(child, dir);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    assert!(common::wait_listening(addr), "did not listen on {addr}");
    let deadline = Instant::now() + Duration::from_secs(5);
    for s in [&sock, &op_sock] {
        while !std::path::Path::new(s).exists() {
            assert!(Instant::now() < deadline, "no stats socket {s}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    (
        alcyon,
        Env {
            bind: bind.to_string_lossy().into_owned(),
            newfull: newfull.to_string_lossy().into_owned(),
            sock,
            op_sock,
            port,
        },
    )
}

/// One command, read to EOF. A non-interactive connection closes after its answer.
fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// `set ssl cert <path> <<END`, the PEM file's contents as payload, then `END`.
fn cli_set(sock: &str, path: &str, pem: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut req = format!("set ssl cert {path} <<END\n");
    req.push_str(pem);
    if !req.ends_with('\n') {
        req.push('\n');
    }
    req.push_str("END\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The path `new` creates: it need not exist on disk.
fn new_path() -> String {
    "/x/n.pem".to_string()
}

// N1: `new` creates an empty store, without touching the disk.
#[test]
fn n1_new_creates_empty_store() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, &format!("new ssl cert {}", new_path()));
    assert_eq!(out, format!("New empty certificate store '{}'!\n\n", new_path()), "N1:\n{out:?}");
    assert!(!std::path::Path::new(&new_path()).exists(), "N1: new must not write a file");
}

// N2: `new` on an existing entry refuses.
#[test]
fn n2_new_again_already_exists() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let out = cli(&e.sock, &format!("new ssl cert {}", new_path()));
    assert_eq!(out, format!("Certificate '{}' already exists!\n\n", new_path()), "N2:\n{out:?}");
}

// N3: `new` on a file a bind loaded also refuses.
#[test]
fn n3_new_on_loaded_file_already_exists() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, &format!("new ssl cert {}", e.bind));
    assert_eq!(out, format!("Certificate '{}' already exists!\n\n", e.bind), "N3:\n{out:?}");
}

// N4: the list gains the new entry (sorted), and its detail is the five empty lines.
#[test]
fn n4_show_list_and_empty_detail() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let out = cli(&e.sock, "show ssl cert");
    let mut want = vec![e.bind.clone(), new_path()];
    want.sort();
    let mut expected = String::from("# filename\n");
    for name in &want {
        expected.push_str(name);
        expected.push('\n');
    }
    expected.push('\n');
    assert_eq!(out, expected, "N4 list:\n{out:?}");

    let out = cli(&e.sock, &format!("show ssl cert {}", new_path()));
    let expected = format!(
        "Filename: {}\nOption: ocsp-update off\nOption: jwt off\nStatus: Empty\nOCSP Response Key: \n\n",
        new_path()
    );
    assert_eq!(out, expected, "N4 detail:\n{out:?}");
}

// N5: `set` + `commit` fills the entry; the detail then shows the certificate and no
// `Crt`/`Key`/`OCSP`/`SCTL` filename lines.
#[test]
fn n5_set_commit_then_show_unused() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let pem = std::fs::read_to_string(&e.newfull).unwrap();
    let out = cli_set(&e.sock, &new_path(), &pem);
    assert_eq!(
        out,
        format!("Transaction created for certificate {}!\n\n", new_path()),
        "N5 set:\n{out:?}"
    );
    let out = cli(&e.sock, &format!("commit ssl cert {}", new_path()));
    assert_eq!(
        out,
        format!("Committing {}\nSuccess!\n\n", new_path()),
        "N5 commit (no dot for an unused entry):\n{out:?}"
    );
    let out = cli(&e.sock, &format!("show ssl cert {}", new_path()));
    assert!(out.starts_with(&format!("Filename: {}\n", new_path())), "N5 detail:\n{out:?}");
    assert!(out.contains("Status: Unused\n"), "N5 status:\n{out:?}");
    assert!(out.contains("Serial: "), "N5 serial:\n{out:?}");
    assert!(out.contains("Algorithm: RSA2048\n"), "N5 algorithm:\n{out:?}");
    assert!(out.contains("Subject: /CN=newone\n"), "N5 subject:\n{out:?}");
    for absent in ["Crt filename:", "Key filename:", "OCSP filename:", "SCTL filename:"] {
        assert!(!out.contains(absent), "N5: {absent} must not print for an unused entry:\n{out:?}");
    }
    assert!(out.ends_with("OCSP Response Key: \n\n"), "N5 tail:\n{out:?}");
}

// N6: `del` on a file a bind uses refuses, and the file stays usable.
#[test]
fn n6_del_used_refused() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, &format!("del ssl cert {}", e.bind));
    assert_eq!(
        out,
        format!(
            "Can't remove the certificate: certificate '{}' in use, can't be deleted!\n\n",
            e.bind
        ),
        "N6:\n{out:?}"
    );
    let detail = cli(&e.sock, &format!("show ssl cert {}", e.bind));
    assert!(detail.contains("Status: Used\n"), "N6: entry must stay:\n{detail:?}");
}

// N7: `del` removes an unused entry; a second `del` and the list agree.
#[test]
fn n7_del_then_again_and_list() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let out = cli(&e.sock, &format!("del ssl cert {}", new_path()));
    assert_eq!(out, format!("Certificate '{}' deleted!\n\n", new_path()), "N7 del:\n{out:?}");
    let out = cli(&e.sock, &format!("del ssl cert {}", new_path()));
    assert_eq!(
        out,
        format!("Can't remove the certificate: certificate '{}' doesn't exist!\n\n", new_path()),
        "N7 again:\n{out:?}"
    );
    let list = cli(&e.sock, "show ssl cert");
    assert!(!list.contains(&new_path()), "N7: list must drop the entry:\n{list:?}");
    assert!(list.contains(&e.bind), "N7: bind file stays:\n{list:?}");
}

// N8: `del` during a `set` transaction refuses with the ongoing-transaction text.
#[test]
fn n8_del_during_transaction() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let pem = std::fs::read_to_string(&e.newfull).unwrap();
    cli_set(&e.sock, &new_path(), &pem);
    let out = cli(&e.sock, &format!("del ssl cert {}", new_path()));
    assert_eq!(
        out,
        format!(
            "Can't remove the certificate: ongoing transaction for the certificate '{}'\n\n",
            new_path()
        ),
        "N8:\n{out:?}"
    );
}

// N9: the no-argument texts, for each of the five verbs.
#[test]
fn n9_no_argument() {
    let (_alcyon, e) = start();
    for (cmd, want) in [
        ("new ssl cert", "'new ssl cert' expects a filename"),
        ("del ssl cert", "'del ssl cert' expects a certificate name"),
        ("set ssl cert", "'set ssl cert' expects a filename and a certificate as a payload"),
        ("commit ssl cert", "'commit ssl cert' expects a filename"),
        ("abort ssl cert", "'abort ssl cert' expects a filename"),
    ] {
        let out = cli(&e.sock, cmd);
        assert_eq!(out, format!("{want}\n\n"), "N9 {cmd}:\n{out:?}");
    }
    // A filename but no payload marker is the same refusal for `set`.
    let out = cli(&e.sock, &format!("set ssl cert {}", new_path()));
    assert_eq!(
        out,
        "'set ssl cert' expects a filename and a certificate as a payload\n\n",
        "N9 set without payload:\n{out:?}"
    );
}

// N10: an operator connection is refused for the write verbs; `show` still answers.
#[test]
fn n10_operator_refused() {
    let (_alcyon, e) = start();
    for cmd in [
        format!("new ssl cert {}", new_path()),
        format!("del ssl cert {}", new_path()),
        format!("set ssl cert {}", new_path()),
        format!("commit ssl cert {}", new_path()),
        format!("abort ssl cert {}", new_path()),
    ] {
        let out = cli(&e.op_sock, &cmd);
        assert_eq!(out, "Permission denied\n\n", "N10 {cmd}:\n{out:?}");
    }
    let out = cli(&e.op_sock, "show ssl cert");
    assert!(out.contains("# filename"), "N10 show must answer:\n{out:?}");
}

// N11: `show ssl cert <bind file>` is unchanged: `Status: Used` and the filename lines.
#[test]
fn n11_show_loaded_file_unchanged() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, &format!("show ssl cert {}", e.bind));
    assert!(out.starts_with(&format!("Filename: {}\n", e.bind)), "N11:\n{out:?}");
    for want in [
        format!("Crt filename: {}\n", e.bind),
        format!("Key filename: {}\n", e.bind),
        format!("OCSP filename: {}.ocsp\n", e.bind),
        format!("SCTL filename: {}.sctl\n", e.bind),
        "Status: Used\n".to_string(),
        "Serial: ".to_string(),
    ] {
        assert!(out.contains(&want), "N11: missing {want:?}:\n{out:?}");
    }
}

// Extra rows for the transaction verbs the C0226 rows do not name.

// `commit` with no transaction in flight.
#[test]
fn x1_commit_without_transaction() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let out = cli(&e.sock, &format!("commit ssl cert {}", new_path()));
    assert_eq!(
        out,
        format!("No ongoing transaction! !\nCan't commit {}!\n\n", new_path()),
        "X1:\n{out:?}"
    );
}

// `abort` with no transaction in flight.
#[test]
fn x2_abort_without_transaction() {
    let (_alcyon, e) = start();
    let out = cli(&e.sock, &format!("abort ssl cert {}", new_path()));
    assert_eq!(out, "No ongoing transaction!\n\n", "X2:\n{out:?}");
}

// A second `set` on the same file updates the transaction; `abort` drops it and the
// entry goes back to `Empty`.
#[test]
fn x3_set_again_then_abort() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let pem = std::fs::read_to_string(&e.newfull).unwrap();
    cli_set(&e.sock, &new_path(), &pem);
    let out = cli_set(&e.sock, &new_path(), &pem);
    assert_eq!(
        out,
        format!("Transaction updated for certificate {}!\n\n", new_path()),
        "X3 second set:\n{out:?}"
    );
    let out = cli(&e.sock, &format!("abort ssl cert {}", new_path()));
    assert_eq!(
        out,
        format!("Transaction aborted for certificate '{}'!\n\n", new_path()),
        "X3 abort:\n{out:?}"
    );
    let detail = cli(&e.sock, &format!("show ssl cert {}", new_path()));
    assert!(detail.contains("Status: Empty\n"), "X3: entry back to Empty:\n{detail:?}");
}

// `set` on a name that was never created.
#[test]
fn x4_set_unknown_file() {
    let (_alcyon, e) = start();
    let pem = std::fs::read_to_string(&e.newfull).unwrap();
    let out = cli_set(&e.sock, "/nope/x.pem", &pem);
    assert_eq!(
        out,
        "Can't replace a certificate which is not referenced by the configuration!\nCan't update /nope/x.pem!\n\n",
        "X4:\n{out:?}"
    );
}

// `set` on a file a bind uses: HAProxy opens a transaction and its `commit` rebuilds the
// bind's certificate. Alcyon cannot rebuild a bind's handshake certificate yet (C0225),
// so it refuses the `set` instead of reporting a `Success!` that handshakes never see
// (rule 5): no transaction is created and the entry stays `Used`.
#[test]
fn x6_set_on_used_file_refused() {
    let (_alcyon, e) = start();
    let pem = std::fs::read_to_string(&e.newfull).unwrap();
    let out = cli_set(&e.sock, &e.bind, &pem);
    assert!(out.contains("not implemented"), "X6 set:\n{out:?}");
    assert!(out.contains(&format!("Can't update {}!", e.bind)), "X6 set:\n{out:?}");
    let out = cli(&e.sock, &format!("commit ssl cert {}", e.bind));
    assert!(out.contains("No ongoing transaction!"), "X6 commit:\n{out:?}");
    let detail = cli(&e.sock, &format!("show ssl cert {}", e.bind));
    assert!(detail.contains("Status: Used\n"), "X6: still Used:\n{detail:?}");
}

// A certificate-only payload (no key) is accepted, as the oracle accepts it.
#[test]
fn x7_set_certificate_only_payload() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let pem = std::fs::read_to_string(&e.newfull).unwrap();
    // Just the certificate block, no key.
    let cert_only = {
        let start = pem.find("-----BEGIN CERTIFICATE-----").unwrap();
        let end = pem[start..].find("-----END CERTIFICATE-----").unwrap() + start + "-----END CERTIFICATE-----".len();
        pem[start..end].to_string()
    };
    let out = cli_set(&e.sock, &new_path(), &cert_only);
    assert_eq!(
        out,
        format!("Transaction created for certificate {}!\n\n", new_path()),
        "X7 set:\n{out:?}"
    );
    let out = cli(&e.sock, &format!("commit ssl cert {}", new_path()));
    assert_eq!(
        out,
        format!("Committing {}\nSuccess!\n\n", new_path()),
        "X7 commit:\n{out:?}"
    );
}

// A payload with no filename before the marker is the same refusal.
#[test]
fn x8_set_payload_without_filename() {
    let (_alcyon, e) = start();
    let mut s = UnixStream::connect(&e.sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(b"set ssl cert <<END\nnot a pem\nEND\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert_eq!(
        out,
        "'set ssl cert' expects a filename and a certificate as a payload\n\n",
        "X8:\n{out:?}"
    );
}

// A payload that is not PEM leaves no transaction behind.
#[test]
fn x5_set_bad_payload() {
    let (_alcyon, e) = start();
    cli(&e.sock, &format!("new ssl cert {}", new_path()));
    let out = cli_set(&e.sock, &new_path(), "not a pem\n");
    assert!(
        out.contains("Can't load the payload\n") && out.contains(&format!("Can't update {}!\n\n", new_path())),
        "X5:\n{out:?}"
    );
    let out = cli(&e.sock, &format!("commit ssl cert {}", new_path()));
    assert_eq!(
        out,
        format!("No ongoing transaction! !\nCan't commit {}!\n\n", new_path()),
        "X5: bad payload must leave no transaction:\n{out:?}"
    );
}
