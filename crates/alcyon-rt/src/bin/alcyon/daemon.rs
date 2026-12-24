// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Going to the background, for `-D` and for `daemon` in `global` (`apply_daemon_mode` in
//! `src/haproxy.c`).
//!
//! The command that was typed (the launcher) reads the configuration, then starts this binary
//! again and waits. The process that stays writes `READY` when it serves, or when its first
//! worker does, and only then lets go of the terminal: what it says while it starts is seen,
//! and a start that fails gives the launcher its exit code. Nothing can `fork` here without
//! `unsafe`, so the second process reads the configuration again; it keeps quiet meanwhile,
//! the launcher has already said what there is to say about it.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::process::{self, Command, Stdio};

/// Set for the process that stays; its standard input is then the pipe to the launcher.
const CHILD_ENV: &str = "ALCYON_DAEMON_CHILD";

fn dev_null() -> io::Result<File> {
    File::options().read(true).write(true).open("/dev/null")
}

/// The process that stays, until it has reported itself ready.
pub struct Detached {
    launcher: File,
    stderr: OwnedFd,
}

impl Detached {
    /// `Some` in a process started by [`launch`]: it gets a session of its own and is quiet
    /// until [`Self::speak`]. Called first thing in `main`, before any other thread or child.
    pub fn enter() -> io::Result<Option<Self>> {
        if std::env::var_os(CHILD_ENV).is_none() {
            return Ok(None);
        }
        std::env::remove_var(CHILD_ENV);
        let launcher = File::from(io::stdin().as_fd().try_clone_to_owned()?);
        let stderr = io::stderr().as_fd().try_clone_to_owned()?;
        let null = dev_null()?;
        rustix::stdio::dup2_stdin(&null)?;
        rustix::stdio::dup2_stderr(&null)?;
        // Fails only for a process that leads a group already, which a new child does not.
        let _ = rustix::process::setsid();
        Ok(Some(Self { launcher, stderr }))
    }

    /// The configuration is read: messages go to the launcher's terminal from here on.
    pub fn speak(&self) {
        let _ = rustix::stdio::dup2_stderr(&self.stderr);
    }

    /// Serving: the terminal is let go of, and the launcher returns.
    pub fn ready(mut self) {
        if let Ok(null) = dev_null() {
            let _ = rustix::stdio::dup2_stdout(&null);
            let _ = rustix::stdio::dup2_stderr(&null);
        }
        let _ = self.launcher.write_all(b"READY\n");
    }
}

/// Starts the process that stays, with the arguments, the directory and the environment this
/// one was started with, waits until it is ready or gone, and exits.
pub fn launch(args: &[String], dir: Option<&Path>, env: Vec<(OsString, OsString)>, quiet: bool) -> ! {
    let started = io::pipe().and_then(|(status, theirs)| {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.args(args).env_clear().envs(env).env(CHILD_ENV, "1").stdin(Stdio::from(theirs));
        if let Some(d) = dir {
            cmd.current_dir(d);
        }
        // `cmd`, and with it this process's copy of the writing end, goes at the end of the block:
        // the read below ends when the child does.
        Ok((status, cmd.spawn()?))
    });
    let (mut status, mut child) = started.unwrap_or_else(|e| {
        alcyon_rt::stderr_line!("Failed to daemonize: {e}");
        process::exit(1);
    });
    if status.read_exact(&mut [0]).is_ok() {
        process::exit(0);
    }
    let (code, why) = child.wait().map_or_else(|e| (1, e.to_string()), crate::master::exit_text);
    if !quiet {
        alcyon_rt::stderr_line!("[ALERT]    ({}) : Process {} exited with code {code} ({why})", process::id(), child.id());
    }
    // Stopped while it started (128 + SIGTERM): not a failure.
    process::exit(if code == 143 { 0 } else { code });
}
