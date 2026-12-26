#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""Run HAProxy's reg-tests against Alcyon and fail on any lost passing test (T718).

Runs `harness/vtc_runner.py --no-triage` over `$ALCYON_REFERENCE/haproxy/reg-tests`, one
process per `.vtc` file, in parallel (`--jobs 16`). Reads each test's verdict from `--json`
(never from `vtc_runner.py`'s exit code, which is 0 even when a test fails).

- A test in `data/regtests_passing.txt` that fails in the parallel pass is re-run alone up to
  2 more times (`--solo-retries 2`). It counts as lost only if it fails all solo retries.
- A test annotated with `# flaky: <reason>` in `data/regtests_passing.txt` is reported as known
  flaky rather than failing the stage if it still fails alone.
- A test annotated with `# force-features` passes only when its `feature cmd` conditions are not
  evaluated (Alcyon's rustls build fails `ssllib_name_startswith(OpenSSL)`, for instance); it is
  always run with `vtc_runner.py --force-features`. The two notes combine as
  `# force-features; flaky: <reason>`. Without the mark such a test is a SKIP, and
  `--add-passing` tries every SKIP once with the flag.
- Newly passing tests are reported, not failed; `--add-passing` appends them to the list file
  in sorted order.
- If `$ALCYON_REFERENCE` is unset or `$ALCYON_REFERENCE/haproxy/reg-tests` does not exist, the
  stage skips cleanly (exit 0, writing the reason to `--skip-file` if given).
- Bounded by `--deadline` (default 300s = 5 min); every child runs in its own process group and
  is killed on timeout, deadline, or signal so no process is left behind.

Usage:
    python3 harness/regtests.py                 # check against data/regtests_passing.txt
    python3 harness/regtests.py --add-passing   # add newly passing tests to the list
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import reference  # noqa: E402

DEFAULT_LIST = os.path.join(REPO, "data", "regtests_passing.txt")
DEFAULT_RUNNER = os.path.join(HERE, "vtc_runner.py")
DEFAULT_BINARY = os.path.join(
    os.environ.get("CARGO_TARGET_DIR") or os.path.join(REPO, "target"),
    "debug",
    "alcyon",
)

# The mark in the list file, and vtc_runner.py's option without its dashes.
FORCE_FEATURES = "force-features"


@dataclass
class ListEntry:
    path: str
    comment: str = ""
    flaky_reason: str | None = None
    force_features: bool = False

    def format_line(self) -> str:
        if self.comment:
            return f"{self.path}  # {self.comment}"
        return self.path


@dataclass
class RunResult:
    rel: str
    status: str
    error: str = ""
    elapsed: float = 0.0


def load_list(path: str) -> tuple[list[str], dict[str, ListEntry]]:
    """Load `data/regtests_passing.txt`. Returns (header_lines, {rel_path: ListEntry})."""
    headers: list[str] = []
    entries: dict[str, ListEntry] = {}
    if not os.path.exists(path):
        return headers, entries
    seen_entry = False
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            stripped = line.strip()
            if not stripped:
                if not seen_entry:
                    headers.append(line)
                continue
            if stripped.startswith("#"):
                if not seen_entry:
                    headers.append(line)
                continue
            seen_entry = True
            comment = ""
            flaky_reason: str | None = None
            force_features = False
            if "#" in line:
                left, right = line.split("#", 1)
                rel = left.strip()
                comment = right.strip()
                note = comment
                if note == FORCE_FEATURES or note.startswith(FORCE_FEATURES + ";"):
                    force_features = True
                    note = note[len(FORCE_FEATURES) + 1:].strip()
                if note.lower().startswith("flaky:"):
                    flaky_reason = note.split(":", 1)[1].strip() or "known flaky"
            else:
                rel = stripped
            if rel:
                entries[rel] = ListEntry(rel, comment, flaky_reason, force_features)
    return headers, entries


def save_list(path: str, headers: list[str], entries: dict[str, ListEntry]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    lines: list[str] = list(headers)
    for rel in sorted(entries):
        lines.append(entries[rel].format_line())
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def discover_vtc_files(regtests_dir: str) -> list[str]:
    out: list[str] = []
    for root, _dirs, files in os.walk(regtests_dir):
        for name in files:
            if name.endswith(".vtc"):
                full = os.path.join(root, name)
                rel = os.path.relpath(full, regtests_dir).replace(os.sep, "/")
                out.append(rel)
    out.sort()
    return out


class ProcessTracker:
    """Tracks active child process groups and kills them cleanly on timeout/deadline/signal."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pgids: set[int] = set()
        self.stop_event = threading.Event()

    def add(self, pgid: int) -> None:
        with self._lock:
            self._pgids.add(pgid)

    def remove(self, pgid: int) -> None:
        with self._lock:
            self._pgids.discard(pgid)

    @staticmethod
    def kill_pgid(pgid: int, grace: float = 0.3) -> None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except PermissionError:
            return
        if grace > 0:
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline:
                try:
                    os.killpg(pgid, 0)
                except ProcessLookupError:
                    return
                time.sleep(0.05)
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def kill_all(self) -> None:
        self.stop_event.set()
        with self._lock:
            pgids = list(self._pgids)
        for pgid in pgids:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        if pgids:
            time.sleep(0.2)
            for pgid in pgids:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass


def run_one(
    rel: str,
    regtests_dir: str,
    binary: str,
    runner: str,
    test_timeout: float,
    deadline_mono: float,
    tmp_dir: str,
    tag: str,
    tracker: ProcessTracker,
    force_features: bool = False,
) -> RunResult:
    if tracker.stop_event.is_set() or time.monotonic() >= deadline_mono:
        tracker.stop_event.set()
        return RunResult(rel=rel, status="TIMEOUT", error="overall deadline reached")

    safe = rel.replace("/", "__")
    json_path = os.path.join(tmp_dir, f"{tag}_{safe}.json")
    log_path = os.path.join(tmp_dir, f"{tag}_{safe}.log")
    vtc_path = os.path.join(regtests_dir, rel)
    cmd = [
        sys.executable,
        runner,
        "--no-triage",
        "--timeout",
        str(test_timeout),
        "--binary",
        binary,
        "--json",
        json_path,
        vtc_path,
    ]
    if force_features:
        cmd.insert(2, "--" + FORCE_FEATURES)
    t0 = time.monotonic()
    timed_out = False
    proc: subprocess.Popen | None = None
    try:
        with open(log_path, "w", encoding="utf-8") as logf:
            proc = subprocess.Popen(
                cmd,
                cwd=REPO,
                stdin=subprocess.DEVNULL,
                stdout=logf,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            tracker.add(proc.pid)
            hard_limit = test_timeout + 20.0
            while True:
                now = time.monotonic()
                rem_overall = deadline_mono - now
                rem_test = hard_limit - (now - t0)
                if rem_overall <= 0:
                    tracker.stop_event.set()
                    timed_out = True
                    tracker.kill_pgid(proc.pid)
                    break
                if rem_test <= 0:
                    timed_out = True
                    tracker.kill_pgid(proc.pid)
                    break
                if tracker.stop_event.is_set():
                    timed_out = True
                    tracker.kill_pgid(proc.pid)
                    break
                step = min(0.5, rem_overall, rem_test)
                try:
                    proc.wait(timeout=max(0.05, step))
                    break
                except subprocess.TimeoutExpired:
                    continue
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                tracker.kill_pgid(proc.pid, grace=0.0)
                proc.wait()
    except OSError as e:
        return RunResult(rel=rel, status="ERROR", error=str(e), elapsed=time.monotonic() - t0)
    finally:
        if proc is not None:
            tracker.remove(proc.pid)

    elapsed = time.monotonic() - t0
    if timed_out:
        return RunResult(
            rel=rel,
            status="TIMEOUT",
            error="overall deadline exceeded" if tracker.stop_event.is_set() else f"timed out after {elapsed:.1f}s",
            elapsed=elapsed,
        )

    try:
        with open(json_path, encoding="utf-8") as f:
            data = json.load(f)
        rows = data.get("results", []) if isinstance(data, dict) else data
        if not rows:
            return RunResult(rel=rel, status="ERROR", error="empty json results", elapsed=elapsed)
        row = rows[0]
        status = str(row.get("status", "ERROR"))
        err = str(row.get("error_message") or "")
        return RunResult(rel=rel, status=status, error=err, elapsed=elapsed)
    except (OSError, ValueError, KeyError, IndexError) as e:
        tail = ""
        try:
            lines = open(log_path, encoding="utf-8", errors="replace").read().splitlines()
            if lines:
                tail = " | " + lines[-1][:160]
        except OSError:
            pass
        return RunResult(rel=rel, status="ERROR", error=f"json read error: {e}{tail}", elapsed=elapsed)


def resolve_regtests_dir(arg_dir: str | None) -> tuple[str | None, str | None]:
    """Return (dir_path, skip_reason). If skip_reason is set, the stage should skip."""
    if arg_dir is not None:
        if os.path.isdir(arg_dir):
            return arg_dir, None
        return None, f"{arg_dir} does not exist"
    p = reference.path(reference.REGTESTS)
    if p is None:
        return None, f"{reference.VAR} is not set (needed: ${reference.VAR}/{reference.REGTESTS})"
    if not os.path.isdir(p):
        return None, f"{p} does not exist ({reference.VAR}={reference.root() or ''})"
    return p, None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run HAProxy reg-tests against Alcyon (gate stage)")
    ap.add_argument("--binary", default=DEFAULT_BINARY, help="Path to alcyon binary")
    ap.add_argument("--regtests-dir", default=None, help="Path to HAProxy reg-tests directory")
    ap.add_argument("--list", dest="list_path", default=DEFAULT_LIST, help="Path to committed passing list")
    ap.add_argument("--runner", default=DEFAULT_RUNNER, help="Path to vtc_runner.py")
    ap.add_argument(
        "--jobs",
        type=int,
        default=int(os.environ.get("ALCYON_REGTESTS_JOBS", "16")),
        help="Parallel workers for pass 1 (default: 16)",
    )
    ap.add_argument(
        "--retry-jobs",
        type=int,
        default=4,
        help="Parallel workers for pass 2 when --add-passing is set (default: 4)",
    )
    ap.add_argument(
        "--solo-retries",
        type=int,
        default=2,
        help="Solo retries for a committed passing test that failed pass 1 (default: 2)",
    )
    ap.add_argument("--test-timeout", type=float, default=30.0, help="Per-test timeout in seconds (default: 30)")
    ap.add_argument("--deadline", type=float, default=300.0, help="Overall deadline in seconds (default: 300)")
    ap.add_argument("--add-passing", action="store_true", help="Add newly passing tests to the list file")
    ap.add_argument("--skip-file", default=None, help="Write skip reason here if reference dir is missing")
    ap.add_argument("--json", dest="json_out", default=None, help="Optional JSON summary output path")
    args = ap.parse_args(argv)

    regtests_dir, skip_reason = resolve_regtests_dir(args.regtests_dir)
    if skip_reason is not None:
        print(f"regtests: skipped: {skip_reason}")
        if args.skip_file:
            with open(args.skip_file, "w", encoding="utf-8") as f:
                f.write(skip_reason + "\n")
        return 0

    assert regtests_dir is not None
    if not os.path.isfile(args.binary) or not os.access(args.binary, os.X_OK):
        print(f"regtests: binary not found or not executable: {args.binary}", file=sys.stderr)
        return 2

    vtc_files = discover_vtc_files(regtests_dir)
    if not vtc_files:
        print(f"regtests: no .vtc files found under {regtests_dir}", file=sys.stderr)
        return 2

    headers, expected = load_list(args.list_path)
    forced = {rel for rel, entry in expected.items() if entry.force_features}
    t0 = time.monotonic()
    deadline_mono = t0 + args.deadline
    tracker = ProcessTracker()

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _on_signal(signum: int, _frame: object) -> None:
        tracker.kill_all()
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    slot = os.environ.get("ALCYON_GATE_SLOT", "0")
    results: dict[str, RunResult] = {}
    flaky_recovered: dict[str, tuple[str, int]] = {}
    known_flaky_failed: dict[str, tuple[str, str]] = {}
    lost: dict[str, RunResult] = {}

    try:
        with tempfile.TemporaryDirectory(prefix=f"alcyon-regtests-s{slot}-") as tmp_dir:
            # Pass 1: all .vtc files in parallel.
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
                futs = {
                    pool.submit(
                        run_one,
                        rel,
                        regtests_dir,
                        args.binary,
                        args.runner,
                        args.test_timeout,
                        deadline_mono,
                        tmp_dir,
                        "p1",
                        tracker,
                        rel in forced,
                    ): rel
                    for rel in vtc_files
                }
                for fut in concurrent.futures.as_completed(futs):
                    res = fut.result()
                    results[res.rel] = res

            if tracker.stop_event.is_set():
                tracker.kill_all()
                print(f"regtests: FAIL: overall deadline ({args.deadline:.0f}s) exceeded during pass 1")
                return 1

            # Optional Pass 2 at lower concurrency for non-expected failures when updating the list.
            if args.add_passing:
                # A SKIP is tried with --force-features; it stays a SKIP unless it passes that way.
                other_fails = [
                    rel
                    for rel, res in sorted(results.items())
                    if rel not in expected and res.status != "PASS"
                ]
                if other_fails and not tracker.stop_event.is_set():
                    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.retry_jobs)) as pool:
                        futs = {
                            pool.submit(
                                run_one,
                                rel,
                                regtests_dir,
                                args.binary,
                                args.runner,
                                args.test_timeout,
                                deadline_mono,
                                tmp_dir,
                                "p2",
                                tracker,
                                results[rel].status == "SKIP",
                            ): rel
                            for rel in other_fails
                        }
                        for fut in concurrent.futures.as_completed(futs):
                            res = fut.result()
                            if res.status == "PASS":
                                if results[res.rel].status == "SKIP":
                                    forced.add(res.rel)
                                results[res.rel] = res

            # Solo retries for committed passing tests that failed pass 1.
            expected_failed = [
                rel for rel in sorted(expected) if rel in results and results[rel].status != "PASS"
            ]
            missing_from_tree = [rel for rel in sorted(expected) if rel not in results]
            for rel in missing_from_tree:
                entry = expected[rel]
                if entry.flaky_reason:
                    known_flaky_failed[rel] = ("MISSING", entry.flaky_reason)
                else:
                    lost[rel] = RunResult(rel=rel, status="MISSING", error="file not found in reg-tests dir")

            for rel in expected_failed:
                if tracker.stop_event.is_set() or time.monotonic() >= deadline_mono:
                    tracker.stop_event.set()
                    break
                p1_status = results[rel].status
                recovered_attempt = 0
                last_res = results[rel]
                for attempt in range(1, args.solo_retries + 1):
                    r = run_one(
                        rel,
                        regtests_dir,
                        args.binary,
                        args.runner,
                        args.test_timeout,
                        deadline_mono,
                        tmp_dir,
                        f"s{attempt}",
                        tracker,
                        rel in forced,
                    )
                    last_res = r
                    if r.status == "PASS":
                        recovered_attempt = attempt
                        results[rel] = r
                        break
                    if tracker.stop_event.is_set():
                        break
                if recovered_attempt > 0:
                    flaky_recovered[rel] = (p1_status, recovered_attempt)
                else:
                    entry = expected[rel]
                    if entry.flaky_reason:
                        known_flaky_failed[rel] = (last_res.status, entry.flaky_reason)
                    else:
                        lost[rel] = last_res

            if tracker.stop_event.is_set():
                tracker.kill_all()
                print(f"regtests: FAIL: overall deadline ({args.deadline:.0f}s) exceeded during solo retries")
                return 1
    finally:
        tracker.kill_all()
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)

    elapsed = time.monotonic() - t0
    passed_all = sorted(rel for rel, r in results.items() if r.status == "PASS")
    skipped_all = sum(1 for r in results.values() if r.status == "SKIP")
    failed_all = len(results) - len(passed_all) - skipped_all
    still_passing = [rel for rel in sorted(expected) if results.get(rel) and results[rel].status == "PASS"]
    new_passes = [rel for rel in passed_all if rel not in expected]

    print(f"=== regtests ({elapsed:.1f}s) ===")
    print(f"total: {len(vtc_files)} ({len(passed_all)} PASS, {skipped_all} SKIP, {failed_all} FAIL)")
    print(f"committed passing: {len(still_passing)}/{len(expected)} passing"
          + (f", {len(flaky_recovered)} flaky-recovered" if flaky_recovered else "")
          + (f", {len(known_flaky_failed)} known-flaky" if known_flaky_failed else "")
          + (f", {len(lost)} LOST" if lost else ""))

    if flaky_recovered:
        print(f"flaky (passed on solo retry, not counted as lost): {len(flaky_recovered)}")
        for rel, (p1_st, att) in sorted(flaky_recovered.items()):
            print(f"  ~ {rel} (pass 1: {p1_st}, passed solo retry {att}/{args.solo_retries})")

    if known_flaky_failed:
        print(f"known flaky (annotated in list, not failing stage): {len(known_flaky_failed)}")
        for rel, (st, reason) in sorted(known_flaky_failed.items()):
            print(f"  ~ {rel} ({st}; flaky: {reason})")

    if new_passes:
        print(f"new passes ({len(new_passes)}, not a failure; run with --add-passing to record):")
        for rel in new_passes:
            print(f"  + {rel}")
        if args.add_passing:
            for rel in new_passes:
                force = rel in forced
                expected[rel] = ListEntry(rel, FORCE_FEATURES if force else "", None, force)
            save_list(args.list_path, headers, expected)
            print(f"regtests: added {len(new_passes)} test(s) to {args.list_path} (total {len(expected)})")

    if lost:
        print(f"\n!! REGRESSION: {len(lost)} committed passing test(s) failed pass 1 and {args.solo_retries} solo retries:")
        for rel, res in sorted(lost.items()):
            detail = f" -- {res.error}" if res.error else ""
            print(f"  - {rel} ({res.status}){detail}")

    if args.json_out:
        summary = {
            "elapsed_s": round(elapsed, 2),
            "total": len(vtc_files),
            "passed": len(passed_all),
            "skipped": skipped_all,
            "failed": failed_all,
            "committed_total": len(expected),
            "committed_passing": len(still_passing),
            "flaky_recovered": {k: {"pass1": v[0], "solo_attempt": v[1]} for k, v in sorted(flaky_recovered.items())},
            "known_flaky_failed": {k: {"status": v[0], "reason": v[1]} for k, v in sorted(known_flaky_failed.items())},
            "new_passes": new_passes,
            "lost": {k: {"status": v.status, "error": v.error} for k, v in sorted(lost.items())},
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
            f.write("\n")

    if lost:
        return 1
    print("regtests: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
