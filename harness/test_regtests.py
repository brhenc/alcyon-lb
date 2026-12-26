#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""Tests for harness/regtests.py (T718: HAProxy reg-tests gate stage)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SCRIPT = os.path.join(HERE, "regtests.py")


def _write_exec(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


FAKE_RUNNER = """#!/usr/bin/env python3
import argparse, json, os, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--no-triage", action="store_true")
ap.add_argument("--timeout", type=float, default=30.0)
ap.add_argument("--binary", required=True)
ap.add_argument("--json", required=True)
ap.add_argument("--force-features", action="store_true")
ap.add_argument("vtc")
args = ap.parse_args()

# Record each invocation and read per-test scripted outcomes from FAKE_STATE_DIR.
state_dir = os.environ["FAKE_STATE_DIR"]
rel = args.vtc.split("reg-tests" + os.sep, 1)[1].replace(os.sep, "/")
key = rel.replace("/", "__")
count_file = os.path.join(state_dir, key + ".count")
try:
    n = int(open(count_file).read().strip())
except OSError:
    n = 0
with open(count_file, "w") as f:
    f.write(str(n + 1))

# Optional sleep/grandchild test for deadline cleanup.
plan_file = os.path.join(state_dir, "plan.json")
plan = json.load(open(plan_file))
action = plan.get(rel, ["PASS"])
outcome = action[min(n, len(action) - 1)]

# "FORCED:<status>": a test whose `feature cmd` condition does not hold is SKIP unless
# --force-features lifts the condition.
if outcome.startswith("FORCED:"):
    outcome = outcome.split(":", 1)[1] if args.force_features else "SKIP"

if outcome.startswith("HANG:"):
    pid_file = outcome.split(":", 1)[1]
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open(pid_file, "w") as f:
        f.write(str(p.pid))
    time.sleep(60)
    sys.exit(0)

# Match vtc_runner.py: exit 0 even when status is FAIL; caller must read --json.
res = {
    "results": [
        {
            "file_path": args.vtc,
            "status": outcome,
            "error_message": "" if outcome == "PASS" else f"simulated {outcome} on attempt {n + 1}",
        }
    ]
}
with open(args.json, "w") as f:
    json.dump(res, f)
sys.exit(0)
"""


class RegtestsCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="test-regtests-")
        self.root = self._td.name
        self.regtests_dir = os.path.join(self.root, "reg-tests")
        os.makedirs(self.regtests_dir)
        self.state_dir = os.path.join(self.root, "state")
        os.makedirs(self.state_dir)
        self.fake_runner = os.path.join(self.root, "fake_vtc_runner.py")
        _write_exec(self.fake_runner, FAKE_RUNNER)
        self.fake_bin = os.path.join(self.root, "alcyon")
        _write_exec(self.fake_bin, "#!/bin/sh\nexit 0\n")
        self.list_path = os.path.join(self.root, "passing.txt")
        self.skip_file = os.path.join(self.root, "skipped")

    def tearDown(self) -> None:
        self._td.cleanup()

    def make_vtc(self, *rels: str) -> None:
        for rel in rels:
            p = os.path.join(self.regtests_dir, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write("varnishtest \"stub\"\n")

    def write_plan(self, plan: dict[str, list[str]]) -> None:
        with open(os.path.join(self.state_dir, "plan.json"), "w", encoding="utf-8") as f:
            json.dump(plan, f)

    def write_list(self, text: str) -> None:
        with open(self.list_path, "w", encoding="utf-8") as f:
            f.write(text)

    def run_count(self, rel: str) -> int:
        key = rel.replace("/", "__")
        p = os.path.join(self.state_dir, key + ".count")
        try:
            with open(p, encoding="utf-8") as f:
                return int(f.read().strip())
        except OSError:
            return 0

    def run_tool(self, *extra: str, env_override: dict[str, str | None] | None = None,
                 with_regtests_dir: bool = True) -> subprocess.CompletedProcess:
        cmd = [
            sys.executable,
            SCRIPT,
            "--binary", self.fake_bin,
            "--runner", self.fake_runner,
            "--list", self.list_path,
            "--jobs", "4",
            "--skip-file", self.skip_file,
        ]
        if with_regtests_dir:
            cmd.extend(["--regtests-dir", self.regtests_dir])
        cmd.extend(extra)
        env = dict(os.environ, FAKE_STATE_DIR=self.state_dir)
        if env_override:
            for k, v in env_override.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        return subprocess.run(cmd, cwd=REPO, env=env, capture_output=True, text=True, timeout=30)

    def test_missing_reference_env_skips(self) -> None:
        self.write_list("a/one.vtc\n")
        p = self.run_tool(with_regtests_dir=False, env_override={"ALCYON_REFERENCE": None})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("skipped", (p.stdout + p.stderr).lower())
        self.assertIn("ALCYON_REFERENCE", p.stdout + p.stderr)
        self.assertTrue(os.path.exists(self.skip_file))
        with open(self.skip_file, encoding="utf-8") as f:
            self.assertTrue(f.read().strip())

    def test_missing_reference_dir_skips(self) -> None:
        self.write_list("a/one.vtc\n")
        missing = os.path.join(self.root, "does-not-exist")
        p = self.run_tool("--regtests-dir", missing, with_regtests_dir=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("skipped", (p.stdout + p.stderr).lower())
        self.assertTrue(os.path.exists(self.skip_file))
        with open(self.skip_file, encoding="utf-8") as f:
            self.assertTrue(f.read().strip())

    def test_all_expected_pass(self) -> None:
        self.make_vtc("a/one.vtc", "b/two.vtc")
        self.write_list("a/one.vtc\nb/two.vtc\n")
        self.write_plan({"a/one.vtc": ["PASS"], "b/two.vtc": ["PASS"]})
        p = self.run_tool()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.run_count("a/one.vtc"), 1)
        self.assertEqual(self.run_count("b/two.vtc"), 1)

    def test_lost_test_fails_after_two_solo_retries(self) -> None:
        self.make_vtc("a/good.vtc", "b/lost.vtc")
        self.write_list("a/good.vtc\nb/lost.vtc\n")
        self.write_plan({
            "a/good.vtc": ["PASS"],
            "b/lost.vtc": ["FAIL", "FAIL", "FAIL"],
        })
        p = self.run_tool()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("b/lost.vtc", p.stdout + p.stderr)
        # 1 parallel run + 2 solo retries = 3 runs total.
        self.assertEqual(self.run_count("b/lost.vtc"), 3)
        self.assertEqual(self.run_count("a/good.vtc"), 1)

    def test_flake_passing_on_solo_retry_does_not_fail(self) -> None:
        self.make_vtc("a/good.vtc", "b/flaky.vtc")
        self.write_list("a/good.vtc\nb/flaky.vtc\n")
        self.write_plan({
            "a/good.vtc": ["PASS"],
            "b/flaky.vtc": ["FAIL", "FAIL", "PASS"],
        })
        p = self.run_tool()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("b/flaky.vtc", p.stdout + p.stderr)
        self.assertEqual(self.run_count("b/flaky.vtc"), 3)

    def test_known_flaky_annotated_test_does_not_fail(self) -> None:
        self.make_vtc("a/good.vtc", "b/known_flake.vtc")
        self.write_list("a/good.vtc\nb/known_flake.vtc  # flaky: timing race in vtc\n")
        self.write_plan({
            "a/good.vtc": ["PASS"],
            "b/known_flake.vtc": ["FAIL", "FAIL", "FAIL"],
        })
        p = self.run_tool()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("b/known_flake.vtc", p.stdout + p.stderr)
        self.assertIn("flaky", (p.stdout + p.stderr).lower())

    def test_new_pass_reported_not_failed_and_add_passing_updates_sorted_list(self) -> None:
        self.make_vtc("a/new_first.vtc", "b/existing.vtc", "c/new_last.vtc", "d/still_fail.vtc")
        header = "# Committed passing HAProxy reg-tests.\n"
        self.write_list(header + "b/existing.vtc  # flaky: note preserved\n")
        self.write_plan({
            "a/new_first.vtc": ["PASS"],
            "b/existing.vtc": ["PASS"],
            "c/new_last.vtc": ["PASS"],
            "d/still_fail.vtc": ["FAIL"],
        })
        # Without --add-passing: exits 0, reports new passes, does not edit list.
        p = self.run_tool()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("a/new_first.vtc", p.stdout)
        self.assertIn("c/new_last.vtc", p.stdout)
        with open(self.list_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), header + "b/existing.vtc  # flaky: note preserved\n")

        # With --add-passing: adds new passes, sorted, preserving header and inline comment.
        p2 = self.run_tool("--add-passing")
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        with open(self.list_path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(lines, [
            "# Committed passing HAProxy reg-tests.",
            "a/new_first.vtc",
            "b/existing.vtc  # flaky: note preserved",
            "c/new_last.vtc",
        ])

    def test_force_features_entry_is_enforced(self) -> None:
        self.make_vtc("a/alpn.vtc", "a/plain.vtc")
        self.write_list("a/alpn.vtc  # force-features\na/plain.vtc\n")
        self.write_plan({"a/alpn.vtc": ["FORCED:PASS"], "a/plain.vtc": ["PASS"]})
        p = self.run_tool()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.run_count("a/alpn.vtc"), 1)

        # A failure is retried alone with the same flag, then counted as lost.
        self.write_plan({"a/alpn.vtc": ["FORCED:FAIL"], "a/plain.vtc": ["PASS"]})
        p = self.run_tool()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("a/alpn.vtc (FAIL)", p.stdout)
        self.assertEqual(self.run_count("a/alpn.vtc"), 4)

    def test_force_features_mark_goes_with_a_flaky_note(self) -> None:
        self.make_vtc("a/alpn.vtc")
        self.write_list("a/alpn.vtc  # force-features; flaky: slow handshake\n")
        self.write_plan({"a/alpn.vtc": ["FORCED:FAIL"]})
        p = self.run_tool()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("a/alpn.vtc (FAIL; flaky: slow handshake)", p.stdout)

    def test_add_passing_marks_a_skip_that_passes_with_force_features(self) -> None:
        self.make_vtc("a/alpn.vtc", "a/lua.vtc", "b/plain.vtc")
        self.write_list("b/plain.vtc\n")
        self.write_plan({
            "a/alpn.vtc": ["FORCED:PASS"],
            "a/lua.vtc": ["FORCED:FAIL"],
            "b/plain.vtc": ["PASS"],
        })
        p = self.run_tool("--add-passing")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        with open(self.list_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), "a/alpn.vtc  # force-features\nb/plain.vtc\n")
        self.assertIn("1 SKIP", p.stdout)

    def test_deadline_kills_process_group_leaves_no_child(self) -> None:
        pid_file = os.path.join(self.root, "grandchild.pid")
        self.make_vtc("a/hang.vtc")
        self.write_list("a/hang.vtc\n")
        self.write_plan({"a/hang.vtc": [f"HANG:{pid_file}"]})
        t0 = time.monotonic()
        p = self.run_tool("--deadline", "1.5", "--test-timeout", "30")
        elapsed = time.monotonic() - t0
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertLess(elapsed, 10.0)
        self.assertIn("deadline", (p.stdout + p.stderr).lower())
        # Verify the grandchild process spawned by the runner is dead.
        self.assertTrue(os.path.exists(pid_file), "fake runner did not spawn grandchild")
        with open(pid_file, encoding="utf-8") as f:
            gpid = int(f.read().strip())
        # Give the kernel a moment to reap.
        dead = False
        for _ in range(20):
            try:
                os.kill(gpid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                dead = True
                break
        self.assertTrue(dead, f"grandchild pid {gpid} survived deadline kill")


class StageBuildFailureTest(unittest.TestCase):
    """A stage of tools/checkin.sh that builds the alcyon it runs must fail when the build does:
    otherwise it judges whatever binary an earlier build left there."""

    def run_stage(self, stage: str, cargo: str) -> tuple[str, str, bool]:
        with open(os.path.join(REPO, "tools", "checkin.sh"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        # The one-line helpers and `build_for_stage`, then the stage itself.
        code: list[str] = []
        keep = False
        for line in lines:
            if line.startswith(("note_fail()", "check()", "note_skip()")):
                code.append(line)
            elif line in ("build_for_stage() {", f"stage_{stage}() {{"):
                keep = True
            if keep:
                code.append(line)
                keep = line != "}"
        with tempfile.TemporaryDirectory(prefix="test-stage-") as td:
            _write_exec(os.path.join(td, "bin", "cargo"), cargo)
            # Stands for the harness script; a mark says it was started.
            _write_exec(os.path.join(td, "bin", "python3"), f"#!/bin/sh\ntouch {td}/ran\n")
            os.makedirs(os.path.join(td, "ref", "haproxy", "reg-tests"))
            env = dict(os.environ, PATH=os.path.join(td, "bin") + ":" + os.environ["PATH"],
                       FAIL_FILE=os.path.join(td, "fail"), RUN_DIR=td,
                       ALCYON_REFERENCE=os.path.join(td, "ref"))
            p = subprocess.run(["bash", "-c", "\n".join(code) + f"\nstage_{stage}"], cwd=td,
                               env=env, capture_output=True, text=True, timeout=30)
            try:
                with open(os.path.join(td, "fail"), encoding="utf-8") as f:
                    failed = f.read()
            except OSError:
                failed = ""
            return failed, p.stdout + p.stderr, os.path.exists(os.path.join(td, "ran"))

    def test_a_failed_build_fails_the_stage(self) -> None:
        broken = "#!/bin/sh\necho 'error[E0425]: cannot find value' >&2\nexit 101\n"
        for stage in ("smoke", "regtests", "diff-fuzz"):
            with self.subTest(stage=stage):
                failed, out, ran = self.run_stage(stage, broken)
                self.assertIn("build", failed)
                self.assertIn("error[E0425]", out)
                self.assertFalse(ran, "the stage went on with an old binary")

    def test_a_failed_generator_build_fails_diff_fuzz(self) -> None:
        only_fuzz = "#!/bin/sh\ncase \"$*\" in *fuzz*) exit 101;; esac\n"
        failed, _out, ran = self.run_stage("diff-fuzz", only_fuzz)
        self.assertIn("build", failed)
        self.assertFalse(ran)

    def test_a_good_build_runs_the_stage(self) -> None:
        for stage in ("smoke", "regtests", "diff-fuzz"):
            with self.subTest(stage=stage):
                failed, out, ran = self.run_stage(stage, "#!/bin/sh\nexit 0\n")
                self.assertEqual(failed, "", out)
                self.assertTrue(ran)


class RepoListFileTest(unittest.TestCase):
    def test_committed_list_is_sorted_and_unique(self) -> None:
        path = os.path.join(REPO, "data", "regtests_passing.txt")
        self.assertTrue(os.path.isfile(path), f"missing {path}")
        entries: list[str] = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                rel = s.split("#", 1)[0].strip()
                self.assertTrue(rel.endswith(".vtc"), f"unexpected entry: {line!r}")
                entries.append(rel)
        self.assertGreater(len(entries), 100, "passing list unexpectedly small")
        self.assertEqual(entries, sorted(entries), "data/regtests_passing.txt is not sorted")
        self.assertEqual(len(entries), len(set(entries)), "data/regtests_passing.txt has duplicates")


if __name__ == "__main__":
    unittest.main()
