// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl-passphrase-cmd <cmd> [<args>...]` (C0360): the passphrase of an encrypted private key is
//! what a command prints. Measured on `HAProxy` 3.6-dev1 with `haproxy -c` (12-23); `p8.pem` is a
//! certificate and its key encrypted with `secret`:
//!
//! | #   | global line                         | crt       | rc | text |
//! |-----|-------------------------------------|-----------|----|------|
//! | P1  | `<cmd>` prints `secret`             | p8.pem    | 0  | |
//! | P1n | prints `secret\n`                   | p8.pem    | 1  | `No Private Key found in '<dir>/p8.pem.key'.` |
//! | P1w | prints `wrong`                      | p8.pem    | 1  | as P1n |
//! | P2  | prints `secret`                     | plain.pem | 0  | the command is not run |
//! | P3  | no argument                         | plain.pem | 0  | a `[WARNING]` |
//! | Q1  | `<cmd> a1 b2`                       | p8.pem    | 0  | argv is `<dir>/p8.pem a1 b2` |
//! | Q2  | prints `secret`, exits 3            | p8.pem    | 1  | `external tool error (3)`, then as P1n |
//! | Q4  | none                                | p8.pem    | 1  | `Trying to load a passphrase-protected ...`, then as P1n |
//! | Q5  | a path that does not exist          | p8.pem    | 1  | `external tool error (1)`, then as P1n |
//! | F1  | prints `secret`                     | s.pem, its key in s.pem.key | 0 | argv is `<dir>/s.pem.key` |
//! | F2  | prints `wrong`                      | fb.pem (encrypted), plain fb.pem.key | 0 | |
//! | T1  | prints `secret`                     | `crt-store` entries, key in the crt and apart | 0 | |
//! | V1  | prints `secret` / `wrong`           | the `crt` of a server | 0 / 1 | |
//! | C1  | prints `secret`                     | two keys, same passphrase | 0 | the command runs once |
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const DEFAULTS: &str = "defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n";
const NO_CMD: &str = "Trying to load a passphrase-protected private key without an 'ssl-passphrase-cmd' defined.";

fn is_oracle() -> bool {
    std::env::var_os("T281_ORACLE").is_some()
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn openssl(dir: &Path, args: &str) -> String {
    let out = Command::new("openssl").current_dir(dir).args(args.split(' ')).output().expect("openssl");
    assert!(out.status.success(), "openssl {args}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("PEM")
}

struct Fx(tempfile::TempDir);

impl Fx {
    fn new() -> Self {
        let fx = Self(tempfile::tempdir().expect("dir"));
        let d = fx.0.path();
        openssl(d, "ecparam -genkey -name prime256v1 -noout -out k");
        openssl(d, "req -x509 -new -key k -out c -days 30 -subj /CN=localhost");
        let read = |n: &str| std::fs::read_to_string(d.join(n)).expect("read");
        let (key, crt) = (read("k"), read("c"));
        let p8 = |pass: &str| openssl(d, &format!("pkcs8 -topk8 -in k -passout pass:{pass}"));
        let legacy = openssl(d, "ec -in k -aes256 -passout pass:secret");
        fx.write("plain.pem", &format!("{crt}{key}"));
        fx.write("p8.pem", &format!("{crt}{}", p8("secret")));
        fx.write("legacy.pem", &format!("{crt}{legacy}"));
        fx.write("other.pem", &format!("{crt}{}", p8("other")));
        fx.write("s.pem", &crt);
        fx.write("s.pem.key", &p8("secret"));
        fx.write("fb.pem", &format!("{crt}{}", p8("secret")));
        fx.write("fb.pem.key", &key);
        fx.script("ok.sh", "printf %s secret");
        fx
    }

    fn write(&self, name: &str, data: &str) {
        std::fs::write(self.0.path().join(name), data).expect("write");
    }

    /// A script that appends its arguments to `calls`, then does `body`.
    fn script(&self, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        self.write(name, &format!("#!/bin/sh\necho \"$@\" >> {}\n{body}\n", self.path("calls")));
        std::fs::set_permissions(self.0.path().join(name), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    fn path(&self, name: &str) -> String {
        self.0.path().join(name).display().to_string()
    }

    /// The lines the scripts logged, one per run.
    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.path("calls")).unwrap_or_default().lines().map(str::to_string).collect()
    }

    fn cmd(&self, rest: &str) -> String {
        format!("ssl-passphrase-cmd {}", self.path(rest))
    }

    /// `-c` on `cfg`: the exit code and the output, which never holds the passphrase (S1).
    fn check(&self, cfg: &str) -> (Option<i32>, String) {
        self.write("cfg", cfg);
        // The oracle hangs on some of what a regression could turn these rows into.
        let out = Command::new("timeout").arg("20").arg(bin()).arg("-c").arg("-f").arg(self.path("cfg")).output().expect("run");
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!text.contains("secret"), "S1: the passphrase is in the output: {text}");
        (out.status.code(), text)
    }

    /// `-c` (nothing is bound) with one TLS bind per file of `crts`.
    fn load(&self, global: &str, crts: &[&str]) -> (Option<i32>, String) {
        let binds: String = crts.iter().zip(18443..).map(|(c, port)| format!("  bind 127.0.0.1:{port} ssl crt {}\n", self.path(c))).collect();
        self.check(&format!("global\n  {global}\n{DEFAULTS}frontend f\n{binds}  http-request return status 200\n"))
    }

    fn no_key(&self, pem: &str) -> String {
        format!("No Private Key found in '{}.key'.", self.path(pem))
    }
}

/// `parts` appear in `text`, in that order.
fn in_order(text: &str, parts: &[&str]) {
    let mut rest = text;
    for p in parts {
        let at = rest.find(p).unwrap_or_else(|| panic!("no {p:?} (in order) in {text}"));
        rest = &rest[at + p.len()..];
    }
}

#[test]
fn p1_the_output_is_the_passphrase() {
    let fx = Fx::new();
    for pem in ["p8.pem", "legacy.pem"] {
        let (rc, o) = fx.load(&fx.cmd("ok.sh"), &[pem]);
        assert_eq!(rc, Some(0), "{pem}: {o}");
        assert!(!o.contains("ALERT"), "{o}");
    }
    assert_eq!(fx.calls(), [fx.path("p8.pem"), fx.path("legacy.pem")]);
}

/// Byte for byte: a line end is part of it.
#[test]
fn p1n_p1w_a_wrong_passphrase_is_no_key() {
    let fx = Fx::new();
    fx.script("nl.sh", "echo secret");
    fx.script("wrong.sh", "printf %s wrong");
    fx.script("empty.sh", "");
    for cmd in ["nl.sh", "wrong.sh", "empty.sh"] {
        let (rc, o) = fx.load(&fx.cmd(cmd), &["p8.pem"]);
        assert_eq!(rc, Some(1), "{cmd}: {o}");
        in_order(&o, &[&fx.no_key("p8.pem")]);
        assert!(!o.contains("tool error"), "{o}");
    }
}

#[test]
fn p2_the_command_does_not_run_for_a_plain_key() {
    let fx = Fx::new();
    let (rc, o) = fx.load(&fx.cmd("ok.sh"), &["plain.pem"]);
    assert_eq!(rc, Some(0), "{o}");
    assert!(fx.calls().is_empty(), "{:?}", fx.calls());
}

#[test]
fn p3_no_command_is_a_warning() {
    let fx = Fx::new();
    let warning = "global statement 'ssl-passphrase-cmd' expects a command line to a passphrase-providing tool (script/binary...) and its arguments.";
    let (rc, o) = fx.load("ssl-passphrase-cmd", &["plain.pem"]);
    assert_eq!(rc, Some(0), "{o}");
    in_order(&o, &["[WARNING]", "cfg:2] : ", warning]);
    // And has no effect.
    let (rc, o) = fx.load("ssl-passphrase-cmd", &["p8.pem"]);
    assert_eq!(rc, Some(1), "{o}");
    in_order(&o, &[warning, NO_CMD, &fx.no_key("p8.pem")]);
}

/// No shell: an argument reaches the command as it is. The last `ssl-passphrase-cmd` wins.
#[test]
fn q1_arguments() {
    let fx = Fx::new();
    let (rc, o) = fx.load(&format!("ssl-passphrase-cmd /nonexistent\n  {} b2", fx.cmd("ok.sh a1 '$(id);'")), &["p8.pem"]);
    assert_eq!(rc, Some(0), "{o}");
    assert_eq!(fx.calls(), [format!("{} a1 $(id); b2", fx.path("p8.pem"))]);
}

/// The status is checked even when the output was right.
#[test]
fn q2_q5_a_failing_command_is_no_key() {
    let fx = Fx::new();
    fx.script("ex3.sh", "printf %s secret\nexit 3");
    for (cmd, status) in [("ex3.sh", 3), ("does-not-exist", 1)] {
        let (rc, o) = fx.load(&fx.cmd(cmd), &["p8.pem"]);
        assert_eq!(rc, Some(1), "{o}");
        in_order(&o, &["[ALERT]", &format!("ssl_sock_passwd_cb: external tool error ({status})"), &fx.no_key("p8.pem")]);
    }
}

#[test]
fn q4_an_encrypted_key_without_the_keyword() {
    let fx = Fx::new();
    for pem in ["p8.pem", "legacy.pem"] {
        let (rc, o) = fx.load("", &[pem]);
        assert_eq!(rc, Some(1), "{o}");
        in_order(&o, &["[ALERT]", NO_CMD, &fx.no_key(pem)]);
    }
}

/// The `<crt>.key` file: it is the path the command gets, and it is still looked at when the
/// key in the PEM does not open.
#[test]
fn f1_f2_the_key_file() {
    let fx = Fx::new();
    let (rc, o) = fx.load(&fx.cmd("ok.sh"), &["s.pem"]);
    assert_eq!(rc, Some(0), "{o}");
    assert_eq!(fx.calls(), [fx.path("s.pem.key")]);
    fx.script("wrong.sh", "printf %s wrong");
    let (rc, o) = fx.load(&fx.cmd("wrong.sh"), &["fb.pem"]);
    assert_eq!(rc, Some(0), "{o}");
    let (rc, o) = fx.load(&fx.cmd("wrong.sh"), &["s.pem"]);
    assert_eq!(rc, Some(1), "{o}");
    in_order(&o, &[&format!("'{}' is present but cannot be read or parsed'.", fx.path("s.pem.key"))]);
}

#[test]
fn t1_crt_store_entries() {
    let fx = Fx::new();
    let cfg = |global: &str| {
        format!(
            "global\n  {global}\ncrt-store web\n  load crt {} alias a\n  load crt {} key {} alias b\n{DEFAULTS}frontend f\n  bind 127.0.0.1:18443 ssl crt @web/a crt @web/b\n  http-request return status 200\n",
            fx.path("p8.pem"),
            fx.path("s.pem"),
            fx.path("s.pem.key")
        )
    };
    let (rc, o) = fx.check(&cfg(&fx.cmd("ok.sh")));
    assert_eq!(rc, Some(0), "{o}");
    assert_eq!(fx.calls(), [fx.path("p8.pem")]);
    let (rc, o) = fx.check(&cfg(""));
    assert_eq!(rc, Some(1), "{o}");
    in_order(&o, &[NO_CMD, "cannot be read or parsed."]);
}

/// `jwt_decrypt_cert` reads its key while the rules are checked, before the binds are built.
#[test]
fn t2_the_key_of_jwt_decrypt_cert() {
    let fx = Fx::new();
    let store = format!("crt-store\n  load crt {} jwt on\n", fx.path("p8.pem"));
    let rule = format!("  http-request set-header x %[req.hdr(t),jwt_decrypt_cert(\"{}\")]\n", fx.path("p8.pem"));
    let cfg = |cmd: &str| format!("global\n  {cmd}\n{store}{DEFAULTS}frontend f\n  bind 127.0.0.1:18443\n{rule}");
    let (rc, text) = fx.check(&cfg(&fx.cmd("ok.sh")));
    assert_eq!(rc, Some(0), "{text}");
    assert_eq!(fx.calls(), [fx.path("p8.pem")]);
    let (rc, text) = fx.check(&cfg(""));
    assert_eq!(rc, Some(1), "{text}");
    assert!(text.contains(NO_CMD), "{text}");
}

#[test]
fn v1_the_certificate_of_a_server() {
    let fx = Fx::new();
    fx.script("wrong.sh", "printf %s wrong");
    for (cmd, want) in [("ok.sh", 0), ("wrong.sh", 1)] {
        let (rc, o) = fx.check(&format!(
            "global\n  {}\n{DEFAULTS}frontend f\n  bind 127.0.0.1:18443\n  default_backend b\nbackend b\n  server s 127.0.0.1:1 check ssl verify none crt {}\n",
            fx.cmd(cmd),
            fx.path("p8.pem")
        ));
        assert_eq!(rc, Some(want), "{o}");
        assert_eq!(o.contains(&fx.no_key("p8.pem")), want == 1, "{o}");
    }
}

#[test]
fn c1_one_passphrase_for_two_keys_is_asked_for_once() {
    let fx = Fx::new();
    let (rc, o) = fx.load(&fx.cmd("ok.sh"), &["p8.pem", "legacy.pem", "p8.pem"]);
    assert_eq!(rc, Some(0), "{o}");
    assert_eq!(fx.calls(), [fx.path("p8.pem")]);
}

/// Alcyon only: `HAProxy` spins for ever on a second key whose passphrase is not the cached one.
/// It tries the cached one, then reads on from where the first attempt left the file instead of
/// from its start (`src/ssl_ckch.c`, no `BIO_reset` in the retry loop), so the passphrase callback
/// never runs again. Still so on 3.6-dev1, on one bind or on two.
#[test]
fn c2_two_passphrases_run_the_command_twice() {
    if is_oracle() {
        return;
    }
    let fx = Fx::new();
    fx.script("two.sh", "case $1 in *other*) printf %s other;; *) printf %s secret;; esac");
    let (rc, o) = fx.load(&fx.cmd("two.sh"), &["p8.pem", "other.pem", "legacy.pem", "other.pem"]);
    assert_eq!(rc, Some(0), "{o}");
    assert_eq!(fx.calls(), [fx.path("p8.pem"), fx.path("other.pem")]);
}

/// Alcyon only: a command killed by a signal has failed, whatever it printed (`HAProxy` reads the
/// exit status of a killed process, 0). One that prints more than the 1024 bytes read and dies of
/// the closed pipe has not: the first 1024 bytes are the passphrase, as in `HAProxy`.
#[test]
fn a_command_killed_by_a_signal() {
    if is_oracle() {
        return;
    }
    let fx = Fx::new();
    fx.script("killed.sh", "printf %s secret\nkill -9 $$");
    let (rc, o) = fx.load(&fx.cmd("killed.sh"), &["p8.pem"]);
    assert_eq!(rc, Some(1), "{o}");
    in_order(&o, &["external tool error (137)", &fx.no_key("p8.pem")]);
    fx.script("long.sh", "exec yes");
    let (rc, o) = fx.load(&fx.cmd("long.sh"), &["p8.pem"]);
    assert_eq!(rc, Some(1), "{o}");
    assert!(!o.contains("tool error") && o.contains(&fx.no_key("p8.pem")), "{o}");
}

/// Alcyon only: a key no passphrase could open is refused before the command is run, with the
/// reason (`HAProxy` knows PBES1, and does not limit the PBKDF2 iterations).
#[test]
fn an_unsupported_scheme_does_not_run_the_command() {
    if is_oracle() {
        return;
    }
    let fx = Fx::new();
    let crt = std::fs::read_to_string(fx.path("c")).expect("crt");
    for (opts, why) in [("-v1 PBE-SHA1-3DES", "unsupported scheme PBE-SHA1-3DES"), ("-iter 10000001", "PBKDF2 iteration count 10000001 is over the limit of 10000000")] {
        fx.write("old.pem", &format!("{crt}{}", openssl(fx.0.path(), &format!("pkcs8 -topk8 -in k -passout pass:secret {opts}"))));
        let (rc, o) = fx.load(&fx.cmd("ok.sh"), &["old.pem"]);
        assert_eq!(rc, Some(1), "{o}");
        in_order(&o, &[&format!("cannot decrypt the private key in '{}': {why}.", fx.path("old.pem")), &fx.no_key("old.pem")]);
        assert!(fx.calls().is_empty());
    }
}

/// A running proxy, stopped with `SIGUSR1`.
struct Proxy(std::process::Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(fx: &Fx, cfg: &str, args: &[&str], port: u16) -> Proxy {
    fx.write("cfg", cfg);
    let log = std::fs::File::create(fx.path("log")).expect("log");
    let child = common::alcyon_command(bin())
        .args(args)
        .arg("-f")
        .arg(fx.path("cfg"))
        .stdout(log.try_clone().expect("log"))
        .stderr(log)
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn");
    let p = Proxy(child);
    assert!(common::wait_listening(([127, 0, 0, 1], port).into()), "not listening: {}", log_of(fx));
    p
}

fn log_of(fx: &Fx) -> String {
    std::fs::read_to_string(fx.path("log")).expect("log")
}

fn get(port: u16) -> String {
    let out = Command::new("curl")
        .args(["-sk", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}"])
        .arg(format!("https://127.0.0.1:{port}/"))
        .output()
        .expect("curl");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Q3: the decrypted key serves handshakes. Every worker thread builds its binds and its
/// `crt-store`; the command still runs once.
#[test]
fn q3_a_request_over_tls() {
    let fx = Fx::new();
    let port = common::reserve_port();
    let cfg = format!(
        "global\n  nbthread 4\n  {}\ncrt-store web\n  load crt {} alias a\n{DEFAULTS}frontend f\n  bind 127.0.0.1:{port} ssl crt {} crt @web/a\n  http-request return status 200\n",
        fx.cmd("ok.sh"),
        fx.path("legacy.pem"),
        fx.path("p8.pem")
    );
    let p = start(&fx, &cfg, &["-db"], port);
    assert_eq!(get(port), "200", "{}", log_of(&fx));
    drop(p);
    assert_eq!(fx.calls().len(), 1, "{:?}", fx.calls());
    assert!(!log_of(&fx).contains("secret"), "S1: {}", log_of(&fx));
}

/// Master-worker: the process that loads the configuration runs the command, so each reload
/// runs it again, once.
#[test]
fn w1_a_reload_runs_the_command_again() {
    let fx = Fx::new();
    let port = common::reserve_port();
    let cfg = format!("global\n  {}\n{DEFAULTS}frontend f\n  bind 127.0.0.1:{port} ssl crt {}\n  http-request return status 200\n", fx.cmd("ok.sh"), fx.path("p8.pem"));
    let pidfile = fx.path("pid");
    let p = start(&fx, &cfg, &["-W", "-p", &pidfile], port);
    assert_eq!(get(port), "200", "{}", log_of(&fx));
    assert_eq!(fx.calls().len(), 1);
    let pid = rustix::process::Pid::from_child(&p.0);
    rustix::process::kill_process(pid, rustix::process::Signal::Usr2).expect("SIGUSR2");
    let end = std::time::Instant::now() + Duration::from_secs(15);
    while fx.calls().len() < 2 && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    // Long enough for a third run, had there been one.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(fx.calls().len(), 2, "{}", log_of(&fx));
    assert_eq!(get(port), "200", "{}", log_of(&fx));
    // Alcyon's reloaded process takes the place of the one started here, which ends by itself;
    // `HAProxy`'s master stays. The pidfile names the one to stop.
    let now: i32 = std::fs::read_to_string(&pidfile).expect("pidfile").trim().parse().expect("pid");
    if now != pid.as_raw_nonzero().get() {
        rustix::process::kill_process(rustix::process::Pid::from_raw(now).expect("pid"), rustix::process::Signal::Usr1).expect("SIGUSR1");
    }
    drop(p);
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while std::path::Path::new(&format!("/proc/{now}")).exists() {
        assert!(std::time::Instant::now() < end, "process {now} is left behind");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Alcyon only: once it runs, nothing is decrypted and the command does not run, neither for a
/// certificate given on the CLI (`HAProxy` tries to there) nor for a server added with one.
#[test]
fn r1_no_decryption_at_runtime() {
    use std::io::{Read as _, Write as _};
    if is_oracle() {
        return;
    }
    let fx = Fx::new();
    let port = common::reserve_port();
    let sock = fx.path("cli.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\n  {}\n{DEFAULTS}frontend f\n  bind 127.0.0.1:{port} ssl crt {}\n  default_backend b\nbackend b\n",
        fx.cmd("ok.sh"),
        fx.path("p8.pem")
    );
    let p = start(&fx, &cfg, &["-db"], port);
    let cli = |cmd: &str| {
        let mut s = std::os::unix::net::UnixStream::connect(&sock).expect("cli");
        s.write_all(cmd.as_bytes()).expect("write");
        let mut o = String::new();
        s.read_to_string(&mut o).expect("read");
        o
    };
    assert_eq!(fx.calls().len(), 1);
    cli("new ssl cert new.pem\n");
    for pem in ["p8.pem", "legacy.pem"] {
        let payload = std::fs::read_to_string(fx.path(pem)).expect("pem");
        let o = cli(&format!("set ssl cert new.pem <<\n{payload}\n\n"));
        assert!(o.contains("passphrase-protected private keys can only be loaded with the configuration"), "{pem}: {o}");
    }
    let o = cli(&format!("add server b/s 127.0.0.1:1 ssl verify none crt {}\n", fx.path("p8.pem")));
    assert!(o.contains(&fx.no_key("p8.pem")), "{o}");
    assert!(log_of(&fx).contains("it can only be decrypted while the configuration is loaded"), "{}", log_of(&fx));
    assert_eq!(fx.calls().len(), 1, "{:?}", fx.calls());
    drop(p);
}
