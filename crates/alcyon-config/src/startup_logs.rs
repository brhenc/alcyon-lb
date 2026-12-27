// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The in-memory log of the messages printed while the process is starting (alerts,
//! warnings, notices). `show startup-logs` returns this log, exactly as the messages were
//! written to stderr, with the trailing blank line HAProxy adds.
//!
//! The buffer is bounded and allocated once, never on the request path. It is frozen once
//! the process has started (`mark_started`), after which `push` records nothing, matching
//! HAProxy's `startup_logs` ring which is frozen after startup.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The size of the startup log, matching HAProxy's `STARTUP_LOG_SIZE` (64 KiB). Lines that
/// do not fit are dropped, as the ring discards them once it fills.
pub const STARTUP_LOG_SIZE: usize = 64 * 1024;

struct StartupLogs {
    data: Vec<u8>,
}

impl StartupLogs {
    /// Allocate the buffer. Returns `None` if the allocation fails, so the caller can skip
    /// recording the line instead of aborting. The global allocator aborts on OOM; under
    /// `-m` the process must still refuse cleanly (print its alert and exit), not crash.
    fn try_new(size: usize) -> Option<StartupLogs> {
        let mut data = Vec::new();
        if data.try_reserve_exact(size).is_err() {
            return None;
        }
        Some(StartupLogs { data })
    }

    fn append(&mut self, line: &[u8]) {
        if self.data.len() + line.len() > STARTUP_LOG_SIZE {
            return;
        }
        self.data.extend_from_slice(line);
    }
}

/// The startup log buffer; allocated at most once, lazily on the first recorded line. The
/// `Mutex` is only locked while the process is still starting (before `mark_started`) and
/// by the `show startup-logs` command -- never on the request path.
static STARTUP_LOGS: Mutex<Option<StartupLogs>> = Mutex::new(None);
/// Set once the process has finished starting; after this `push` records nothing.
static STARTED: AtomicBool = AtomicBool::new(false);

pub fn push(line: &[u8]) {
    if !STARTED.load(Ordering::SeqCst) {
        let mut guard = STARTUP_LOGS.lock().unwrap();
        record(&mut guard, line, STARTUP_LOG_SIZE);
    }
}

/// Record `line` in `slot`, allocating a buffer of `size` bytes on the first line. If that
/// allocation fails the line is dropped and the next line tries again.
fn record(slot: &mut Option<StartupLogs>, line: &[u8], size: usize) {
    if slot.is_none() {
        match StartupLogs::try_new(size) {
            Some(logs) => *slot = Some(logs),
            None => return,
        }
    }
    if let Some(logs) = slot.as_mut() {
        logs.append(line);
    }
}

/// Stop recording: the process has started.
pub fn mark_started() {
    STARTED.store(true, Ordering::SeqCst);
}

/// The startup log, as a byte slice (a copy); empty if nothing was recorded or the buffer
/// could not be allocated.
pub fn data() -> Vec<u8> {
    let guard = STARTUP_LOGS.lock().unwrap();
    guard.as_ref().map(|s| s.data.clone()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{STARTUP_LOG_SIZE, StartupLogs};

    fn contains(data: &[u8], needle: &[u8]) -> bool {
        data.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn a_failed_allocation_records_nothing_and_the_next_line_retries() {
        // `usize::MAX` overflows the capacity check, so the reservation fails without
        // touching the allocator -- the path taken when `-m` leaves no room for the buffer.
        assert!(StartupLogs::try_new(usize::MAX).is_none());
        let mut slot = None;
        super::record(&mut slot, b"dropped\n", usize::MAX);
        assert!(slot.is_none());
        super::record(&mut slot, b"kept\n", STARTUP_LOG_SIZE);
        assert_eq!(slot.as_ref().map(|s| s.data.as_slice()), Some(&b"kept\n"[..]));
    }

    #[test]
    fn append_records_a_line() {
        let mut logs = StartupLogs { data: Vec::new() };
        logs.append(b"line\n");
        assert_eq!(logs.data, b"line\n");
    }

    #[test]
    fn append_drops_when_full() {
        let mut logs = StartupLogs { data: vec![0u8; STARTUP_LOG_SIZE] };
        logs.append(b"fill\n");
        assert_eq!(logs.data.len(), STARTUP_LOG_SIZE);
    }

    #[test]
    fn eprint_line_records_while_starting_and_stops_after() {
        // `eprint_line` is the single funnel for every startup message; exercising it here
        // records the buffer lines (the integration test spawns the binary as a subprocess,
        // so the lib unit tests are the in-process coverage for these lines).
        assert!(!contains(&super::data(), b"STARTUP_LINE_A\n"));
        crate::eprint_line(format_args!("[WARNING]  (1) : STARTUP_LINE_A\n"));
        assert!(contains(&super::data(), b"STARTUP_LINE_A\n"));
        super::mark_started();
        crate::eprint_line(format_args!("[WARNING]  (1) : STARTUP_LINE_B\n"));
        assert!(!contains(&super::data(), b"STARTUP_LINE_B\n"));
    }
}
