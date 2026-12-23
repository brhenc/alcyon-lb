// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl-passphrase-cmd` (C0360): the passphrases of encrypted private keys while the
//! configuration is loaded, as `ssl_sock_passwd_cb` (`src/ssl_sock.c`) gets them.
//!
//! [`begin_load`] and [`end_load`] bracket the load. Between them an encrypted key is tried with
//! every passphrase that opened an earlier one, then the command is asked. Outside them no key is
//! decrypted and nothing is run: a certificate given on the CLI does not start a process from a
//! thread that serves traffic.
//!
//! The state is process-wide, as `HAProxy`'s is, because the binds are built by each worker thread
//! and the servers by the main one, and the command must run once for all of them. `end_load`
//! wipes it.

use crate::enckey::{decrypt, EncryptedKey};
use rustls24::pki_types::PrivateKeyDer;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use zeroize::{Zeroize as _, Zeroizing};

/// The most of the command's output that is read: `PEM_BUFSIZE`, the buffer OpenSSL gives the
/// passphrase callback.
const MAX_PASSPHRASE: usize = 1024;

struct Load {
    /// The command and its arguments; empty without the keyword.
    command: Vec<String>,
    /// Those that opened a key.
    passphrases: Vec<Zeroizing<Vec<u8>>>,
    /// The keys opened, by their encrypted block: each worker thread reads the `crt-store` files
    /// again, and a key derivation is slow by design.
    keys: Vec<(Vec<u8>, PrivateKeyDer<'static>)>,
}

impl Drop for Load {
    fn drop(&mut self) {
        for (_, key) in &mut self.keys {
            key.zeroize();
        }
    }
}

static LOAD: Mutex<Option<Load>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<Load>> {
    LOAD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The configuration is about to be loaded: encrypted keys may be decrypted, with `command`
/// (`ssl-passphrase-cmd`; empty when it is not set).
pub fn begin_load(command: &[String]) {
    *state() = Some(Load { command: command.to_vec(), passphrases: Vec::new(), keys: Vec::new() });
}

/// The configuration is loaded: wipes the passphrases and the keys held.
pub fn end_load() {
    *state() = None;
}

fn alert(text: &str) {
    alcyon_config::stderr_line!("[ALERT]    ({}) : {text}", std::process::id());
}

/// Decrypts the key found in `pem`, the contents of `path`. `None` after an alert that says why,
/// or with none when the passphrase was wrong: the caller then reports the missing key, as
/// `HAProxy` does.
pub(crate) fn open_key(path: &Path, pem: &[u8], key: &EncryptedKey) -> Option<PrivateKeyDer<'static>> {
    let mut state = state();
    let Some(load) = state.as_mut() else {
        alert(&format!("the private key in '{}' is passphrase-protected: it can only be decrypted while the configuration is loaded.", path.display()));
        return None;
    };
    let block = &pem[key.block()];
    if let Some((_, known)) = load.keys.iter().find(|(b, _)| b == block) {
        return Some(known.clone_key());
    }
    // Before anyone is asked for a passphrase that could not help.
    if let Err(why) = key.supported() {
        alert(&format!("cannot decrypt the private key in '{}': {why}.", path.display()));
        return None;
    }
    let opened = if let Some(opened) = load.passphrases.iter().find_map(|p| decrypt(key, p).ok()) {
        opened
    } else {
        let passphrase = ask(&load.command, path)?;
        let opened = decrypt(key, &passphrase).ok()?;
        load.passphrases.push(passphrase);
        opened
    };
    load.keys.push((block.to_vec(), opened.clone_key()));
    Some(opened)
}

/// Runs `<command> <path> <args...>` and returns what it prints, byte for byte.
fn ask(command: &[String], path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let Some((program, args)) = command.split_first() else {
        alert("Trying to load a passphrase-protected private key without an 'ssl-passphrase-cmd' defined.");
        return None;
    };
    // Its final size from the start: growing it would leave copies behind.
    let mut out = Zeroizing::new(vec![0u8; MAX_PASSPHRASE]);
    let mut len = 0;
    // No shell. A program that cannot be started is status 1, what `HAProxy`'s child exits with.
    let status = match Command::new(program).arg(path).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).spawn() {
        Err(_) => 1,
        Ok(mut child) => {
            if let Some(pipe) = child.stdout.take() {
                // Stops at the end of the output or of the buffer, and then closes the pipe.
                while let Ok(n @ 1..) = rustix::io::retry_on_intr(|| rustix::io::read(&pipe, &mut out[len..])) {
                    len += n;
                }
            }
            child.wait().map_or(1, |s| exit_status(s, len == MAX_PASSPHRASE))
        }
    };
    if status != 0 {
        alert(&format!("ssl_sock_passwd_cb: external tool error ({status})"));
        return None;
    }
    out.truncate(len);
    Some(out)
}

/// The status of the command as a shell gives it. `HAProxy` takes one killed by a signal for a
/// success (`WEXITSTATUS` of it is 0); here only the `SIGPIPE` it got for printing more than was
/// read (`cut`) is one.
fn exit_status(s: ExitStatus, cut: bool) -> i32 {
    match s.signal() {
        Some(sig) if cut && sig == rustix::process::Signal::Pipe as i32 => 0,
        Some(sig) => 128 + sig,
        None => s.code().unwrap_or(1),
    }
}
