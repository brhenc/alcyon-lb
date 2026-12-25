// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors.
//
// `crt-store` sections: load a certificate and its key (from separate files if wanted) once,
// under a name, and use it from `bind ... ssl crt @<store>/<name>`.
//
// The `load` options `ocsp`, `issuer`, `sctl` and `ocsp-update` are out of scope;
// Alcyon refuses them with a "not supported" message. Those rows are only checked against
// Alcyon (the reference supports them, so they are skipped when `T281_ORACLE` is set).
//
// `T281_ORACLE=/path/to/haproxy` runs the same rows against the reference binary.

use crate::common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

/// Split a PEM bundle into its `CERTIFICATE` block and its `PRIVATE KEY` block.
///
/// Each piece keeps its `-----BEGIN/END -----` markers, so it stays valid PEM. The key block
/// may be `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` or `EC PRIVATE KEY` (PKCS#1).
fn split_pem(pem: &str) -> (String, String) {
    let mut cert = String::new();
    let mut key = String::new();
    let mut block: Vec<String> = Vec::new();
    let mut is_cert = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN") {
            is_cert = t.contains("CERTIFICATE");
            block.clear();
            block.push(line.to_string());
            continue;
        }
        if !block.is_empty() {
            block.push(line.to_string());
            if t.starts_with("-----END") {
                let mut s = block.join("\n");
                s.push('\n');
                if is_cert {
                    cert.push_str(&s);
                } else {
                    key.push_str(&s);
                }
                block.clear();
            }
        }
    }
    (cert, key)
}

/// Build the fixture directory holding `ecdsa.crt`/`ecdsa.key` and `common.crt`/`common.key`,
/// split out of the in-tree PEM bundles, plus `ecdsa_combined.pem` (the full bundle, so the
/// key lives in the certificate file itself).
fn make_fixtures(dir: &Path) -> PathBuf {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    for name in ["ecdsa", "common"] {
        let pem = std::fs::read_to_string(data.join(format!("ssl_f_{name}.pem"))).unwrap_or_else(|e| {
            panic!("read ssl_f_{name}.pem: {e}")
        });
        let (cert, key) = split_pem(&pem);
        std::fs::write(dir.join(format!("{name}.crt")), &cert).unwrap_or_else(|e| {
            panic!("write {name}.crt: {e}")
        });
        std::fs::write(dir.join(format!("{name}.key")), &key).unwrap_or_else(|e| {
            panic!("write {name}.key: {e}")
        });
    }
    // The full ecdsa bundle: certificate and key in one file, so a `load crt` without a
    // separate `key` file can find the key inside the certificate file.
    let ecdsa_pem = std::fs::read_to_string(data.join("ssl_f_ecdsa.pem")).unwrap_or_else(|e| {
        panic!("read ssl_f_ecdsa.pem: {e}")
    });
    std::fs::write(dir.join("ecdsa_combined.pem"), &ecdsa_pem).unwrap_or_else(|e| {
        panic!("write ecdsa_combined.pem: {e}")
    });
    dir.to_path_buf()
}

/// Build the full config. `store` is the (possibly multi-line) `crt-store` section body,
/// `crt_args` the arguments after `ssl` on the bind line, and `port` the bind port.
fn config(store: &str, crt_args: &str, port: u16) -> String {
    format!(
        "global\n  thread-groups 1\n{}\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{port} ssl {crt_args}\n  http-request return status 200 content-type text/plain lf-string \"ok\\n\"\n",
        store
    )
}

/// Run `openssl s_client` against `addr` with the given SNI, send one `GET /`, and return the
/// combined stdout+stderr.
fn s_client_sni(addr: &str, sni: &str) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client")
        .arg("-connect")
        .arg(addr)
        .arg("-servername")
        .arg(sni)
        .arg("-ign_eof");
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }
    let out = child.wait_with_output().expect("wait openssl s_client");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

/// Extract the `subject=` line from `s_client` output.
fn subject(out: &str) -> Option<String> {
    for line in out.lines() {
        if let Some(rest) = line.trim().strip_prefix("subject=") {
            return Some(rest.to_string());
        }
    }
    None
}

struct Server {
    child: std::process::Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Start the proxy with the given config and return its `SocketAddr` once it is listening.
fn start_server(cfg: &str, port: u16) -> (Server, String) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let cfg_path = dir.path().join("cfg");
    std::fs::write(&cfg_path, cfg).unwrap_or_else(|e| panic!("write cfg: {e}"));
    let addr = format!("127.0.0.1:{port}");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let server = Server { child };
    assert!(
        common::wait_listening(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
        "proxy never listened on {addr}"
    );
    (server, addr)
}

/// Run `bin -c -f <cfg>` and return `(rc, stderr)`.
fn check_config(cfg: &str) -> (i32, String) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let cfg_path = dir.path().join("cfg");
    std::fs::write(&cfg_path, cfg).unwrap_or_else(|e| panic!("write cfg: {e}"));
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// Run one C-row: start the proxy, and for each (SNI, expected subject) verify the subject.
fn run_c_row(label: &str, store: &str, crt_args: &str, cases: &[(&str, &str)]) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let fixtures = make_fixtures(&dir.path());
    let d = fixtures.display().to_string();
    let port = common::reserve_port();
    // Expand any `<d>` placeholder in the store/crt_args to the fixtures dir.
    let store = store.replace("<d>", &d);
    let crt_args = crt_args.replace("<d>", &d);
    let cfg = config(&store, &crt_args, port);

    let (_server, addr) = start_server(&cfg, port);
    for (sni, expected) in cases {
        let out = s_client_sni(&addr, sni);
        let got = subject(&out).unwrap_or_else(|| {
            panic!("{label}: no subject line for SNI {sni} in:\n{out}")
        });
        assert_eq!(got, *expected, "{label}: SNI {sni} subject mismatch (expected {expected}, got {got})");
    }
}

/// Run one E-row: `bin -c -f` must fail with `expected` on stderr. `alcyon_expected` overrides the
/// expected message when running Alcyon (the two binaries format the missing-certificate error
/// differently: HAProxy reports `'bind ...' in section 'frontend' :`, Alcyon reports `'f': bind ...
/// ssl: Failed to read metadata for ...`).
fn run_e_row(label: &str, store: &str, crt_args: &str, port: u16, expected: &str, alcyon_expected: Option<&str>) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let fixtures = make_fixtures(&dir.path());
    let d = fixtures.display().to_string();
    let store = store.replace("<d>", &d);
    let crt_args = crt_args.replace("<d>", &d);
    let want = if is_oracle() { expected } else { alcyon_expected.unwrap_or(expected) };
    let expected = want.replace("<d>", &d);
    let cfg = config(&store, &crt_args, port);
    let (rc, stderr) = check_config(&cfg);
    assert_eq!(rc, 1, "{label}: expected rc 1, got {rc}; stderr:\n{stderr}");
    assert!(
        stderr.contains(&expected),
        "{label}: expected stderr to contain {expected:?}, got:\n{stderr}"
    );
}

#[test]
fn c1_store_no_name_direct_bind() {
    run_c_row(
        "C1",
        "crt-store\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key",
        "crt <d>/ecdsa.crt",
        &[("localhost", "CN=localhost")],
    );
}

#[test]
fn c2_store_alias() {
    run_c_row(
        "C2",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key alias e",
        "crt @web/e",
        &[("localhost", "CN=localhost")],
    );
}

#[test]
fn c3_store_base() {
    run_c_row(
        "C3",
        "crt-store web\n  crt-base <d>\n  key-base <d>\n  load crt ecdsa.crt key ecdsa.key",
        "crt @web/ecdsa.crt",
        &[("localhost", "CN=localhost")],
    );
}

#[test]
fn c4_store_two_certs_sni() {
    run_c_row(
        "C4",
        "crt-store web\n  crt-base <d>\n  key-base <d>\n  load crt ecdsa.crt key ecdsa.key\n  load crt common.crt key common.key",
        "crt @web/ecdsa.crt crt @web/common.crt",
        &[
            ("localhost", "CN=localhost"),
            ("www.test1.com", "C=FR, L=Paris, O=test1, CN=www.test1.com"),
        ],
    );
}

#[test]
fn c5_store_absolute_path() {
    run_c_row(
        "C5",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key",
        "crt @web<d>/ecdsa.crt",
        &[("localhost", "CN=localhost")],
    );
}

#[test]
fn c6_store_base_alias() {
    run_c_row(
        "C6",
        "crt-store web\n  crt-base <d>\n  key-base <d>\n  load crt ecdsa.crt key ecdsa.key alias e",
        "crt @web/e",
        &[("localhost", "CN=localhost")],
    );
}

#[test]
fn c7_store_combined_no_separate_key() {
    // The key lives in the certificate file itself; no separate `key` argument.
    run_c_row(
        "C7",
        "crt-store web\n  crt-base <d>\n  load crt ecdsa_combined.pem",
        "crt @web/ecdsa_combined.pem",
        &[("localhost", "CN=localhost")],
    );
}

#[test]
fn e1_load_mandatory_crt() {
    run_e_row(
        "E1",
        "crt-store web\n  load key <d>/ecdsa.key",
        "crt @web/x",
        common::reserve_port(),
        "'load' in section 'crt-store': mandatory 'crt' parameter not found.",
        None,
    );
}

#[test]
fn e2_unknown_keyword_in_store() {
    run_e_row(
        "E2",
        "crt-store web\n  foo bar",
        "crt <d>/ecdsa.crt",
        common::reserve_port(),
        "unknown keyword 'foo' in 'crt-store' section",
        None,
    );
}

#[test]
fn e3_store_already_defined() {
    run_e_row(
        "E3",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key alias e\n  load crt <d>/common.crt key <d>/common.key alias e",
        "crt @web/e",
        common::reserve_port(),
        "'load' in section 'crt-store': store '@web/e' was already defined.",
        None,
    );
}

#[test]
fn e4_unknown_keyword_in_load() {
    run_e_row(
        "E4",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key foo bar",
        "crt @web/e",
        common::reserve_port(),
        "'load foo' in section 'crt-store': unknown keyword 'foo'.",
        None,
    );
}

#[test]
fn e5_crt_base_after_load() {
    run_e_row(
        "E5",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key\n  crt-base <d>",
        "crt @web/e",
        common::reserve_port(),
        "'crt-base' can't be used after a load line, use it at the beginning of the section.",
        None,
    );
}

#[test]
fn e6_bind_undefined_store_ref() {
    let port = common::reserve_port();
    run_e_row(
        "E6",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key",
        "crt @web/nosuch",
        port,
        &format!(
            "'bind 127.0.0.1:{port}' in section 'frontend' : unable to stat SSL certificate from file '@web/nosuch' : No such file or directory."
        ),
        None,
    );
}

#[test]
fn e7_bind_store_ref_two_slashes() {
    let port = common::reserve_port();
    run_e_row(
        "E7",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key",
        "crt @web/<d>/ecdsa.crt",
        port,
        &format!(
            "'bind 127.0.0.1:{port}' in section 'frontend' : unable to stat SSL certificate from file '@web/<d>/ecdsa.crt' : No such file or directory."
        ),
        None,
    );
}

#[test]
fn e8_load_options_not_supported() {
    // The reference supports these options, so this row only runs against Alcyon.
    if is_oracle() {
        eprintln!("SKIP E8: only checked against Alcyon, the oracle supports these options");
        return;
    }
    for opt in ["ocsp", "issuer", "sctl", "ocsp-update"] {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let fixtures = make_fixtures(&dir.path());
        let d = fixtures.display().to_string();
        let cfg = config(
            &format!(
                "crt-store web\n  load crt {d}/ecdsa.crt key {d}/ecdsa.key {opt} /tmp/nonexistent"
            ),
            "crt @web/e",
            common::reserve_port(),
        );
        let (rc, stderr) = check_config(&cfg);
        assert_eq!(rc, 1, "E8({opt}): expected rc 1, got {rc}; stderr:\n{stderr}");
        assert!(
            stderr.contains("not supported"),
            "E8({opt}): expected 'not supported' in stderr, got:\n{stderr}"
        );
    }
}

// E9/E10 (measured 12-05 on 3.5-dev11): a `load` line whose files cannot be used fails the load
// at that line, whether or not a bind references the entry. HAProxy's text ends in
// `'<file>' cannot be read or parsed.`, naming the file that failed.
#[test]
fn e9_unreferenced_entry_with_missing_key() {
    run_e_row(
        "E9",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/nosuch.key alias e",
        "crt <d>/ecdsa_combined.pem",
        common::reserve_port(),
        "'<d>/nosuch.key' cannot be read or parsed.",
        None,
    );
}

#[test]
fn e10_entry_with_missing_certificate() {
    run_e_row(
        "E10",
        "crt-store web\n  load crt <d>/nosuch.crt key <d>/ecdsa.key alias e",
        "crt @web/e",
        common::reserve_port(),
        "'<d>/nosuch.crt' cannot be read or parsed.",
        None,
    );
}

/// E11 (measured 12-05 on 3.5-dev11): a certificate file whose PEM body does not decode fails
/// the load at the `load` line like a missing one (HAProxy adds a first line, "unable to load
/// certificate ...: bad base64 decode.").
#[test]
fn e11_entry_with_undecodable_certificate() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let fixtures = make_fixtures(&dir.path());
    let d = fixtures.display().to_string();
    std::fs::write(
        fixtures.join("broken.crt"),
        "-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap_or_else(|e| panic!("write broken.crt: {e}"));
    let cfg = config(
        &format!("crt-store web\n  load crt {d}/broken.crt key {d}/ecdsa.key alias e"),
        "crt @web/e",
        common::reserve_port(),
    );
    let (rc, stderr) = check_config(&cfg);
    assert_eq!(rc, 1, "E11: expected rc 1, got {rc}; stderr:\n{stderr}");
    let want = format!("'{d}/broken.crt' cannot be read or parsed.");
    assert!(stderr.contains(&want), "E11: expected {want:?} in:\n{stderr}");
}

#[test]
fn c8_default_crt_store_ref() {
    run_c_row(
        "C8",
        "crt-store web\n  load crt <d>/ecdsa.crt key <d>/ecdsa.key alias e",
        "crt <d>/ecdsa_combined.pem default-crt @web/e",
        &[("localhost", "CN=localhost"), ("nomatch.example", "CN=localhost")],
    );
}

#[test]
fn e12_default_crt_empty_dir() {
    // Only checked against Alcyon: the reference refuses the same config with a different
    // message ("unable to load certificate from file").
    if is_oracle() {
        eprintln!("SKIP E12: only checked against Alcyon");
        return;
    }
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap_or_else(|e| panic!("create empty dir: {e}"));
    let fixtures = make_fixtures(&dir.path());
    let d = fixtures.display().to_string();
    let cfg = config(
        "",
        &format!("crt {d}/ecdsa_combined.pem default-crt {}", empty.display()),
        common::reserve_port(),
    );
    let (rc, stderr) = check_config(&cfg);
    assert_eq!(rc, 1, "E12: expected rc 1, got {rc}; stderr:\n{stderr}");
    assert!(
        stderr.contains("No certificates loaded for default-crt"),
        "E12: expected the default-crt error in stderr, got:\n{stderr}"
    );
}

/// A `crt` directory with a dead link: refused by the link's name, unless its name is one that
/// is passed over (T721).
#[test]
fn e13_dead_link_in_a_crt_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let crts = dir.path().join("crts");
    std::fs::create_dir(&crts).expect("mkdir");
    make_fixtures(dir.path());
    let pem = ["ecdsa.crt", "ecdsa.key"].map(|f| std::fs::read_to_string(dir.path().join(f)).expect("fixture"));
    std::fs::write(crts.join("a.pem"), pem.concat()).expect("pem");
    for name in [".#a.pem", "b.key", "b.issuer", "b.ocsp", "b.sctl"] {
        std::os::unix::fs::symlink("/nonexistent", crts.join(name)).expect("link");
    }
    let port = common::reserve_port();
    let cfg = config("", &format!("crt {}", crts.display()), port);
    let (rc, out) = check_config(&cfg);
    assert_eq!(rc, 0, "{out}");

    let dead = crts.join("z.pem");
    std::os::unix::fs::symlink("/nonexistent", &dead).expect("link");
    let (rc, out) = check_config(&cfg);
    assert_eq!(rc, 1, "{out}");
    let want = format!(
        "'bind 127.0.0.1:{port}' in section 'frontend' : unable to stat SSL certificate from file '{}' : No such file or directory.",
        dead.display()
    );
    assert!(out.contains(&want), "{out}");
}
