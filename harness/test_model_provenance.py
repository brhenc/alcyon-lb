#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""Tests for the commit lines tools/model_provenance.py reads a model's case from.

Run:  python3 -m unittest harness/test_model_provenance.py

Since 2026-12-05 a case is named `C<NNNN>-<SLUG>` (cases/newcase.sh in the harness), so a
case name has a "-" in it. The patterns read the case as `\\w+` and stopped at the "-": a
merge of `C0191-FOO` would have been recorded as case `C0191`.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import model_provenance  # noqa: E402

PATTERNS = dict(model_provenance.PATTERNS)
MODEL = "Ternary-Bonsai-2.5-27B"


def case(kind: str, text: str) -> str | None:
    m = PATTERNS[kind].search(text)
    return m.group("case") if m else None


class TestCaseNames(unittest.TestCase):
    def test_an_old_case_name_still_reads(self) -> None:
        self.assertEqual(case("trailer", f"{MODEL} (HASHKEY, HASHKEY-bonsai25-x)"), "HASHKEY")
        self.assertEqual(case("as-written", f"x, as written by {MODEL} (HASHKEY case, unmodified)"),
                         "HASHKEY")

    def test_an_old_trailer_suffix_is_not_part_of_the_case(self) -> None:
        # The 11-19 agy trailers say "(CONNADDR-fix, ...)": the ledger has always read CONNADDR.
        self.assertEqual(case("trailer", f"{MODEL} (CONNADDR-fix, r1)"), "CONNADDR")

    def test_a_numbered_case_name_reads_whole_in_the_trailer(self) -> None:
        self.assertEqual(case("trailer", f"{MODEL} (C0191-FOO, C0191-FOO-bonsai25-x)"), "C0191-FOO")

    def test_a_numbered_case_name_reads_whole_in_the_subject(self) -> None:
        self.assertEqual(case("as-written", f"x, as written by {MODEL} (C0191-FOO case, unmodified)"),
                         "C0191-FOO")

    def test_a_numbered_case_name_reads_whole_in_the_body(self) -> None:
        self.assertEqual(case("body", f"Written by {MODEL} (local, bonsai C0191-FOO run x)"),
                         "C0191-FOO")


class TestSupervisorMessages(unittest.TestCase):
    """`Supervisor-Messages: <n>` on the model's commit: how many supervisor messages the harness
    passed to the model during the run (result.json `supervisor_message_count`, since 2026-12-06)."""

    def test_a_recorded_count_is_shown(self) -> None:
        self.assertEqual(model_provenance.supervisor_cell("3"), "3")
        self.assertEqual(model_provenance.supervisor_cell("0"), "0")

    def test_a_commit_without_the_trailer_is_not_recorded(self) -> None:
        self.assertEqual(model_provenance.supervisor_cell(""), "not recorded")

    def test_a_value_that_is_not_a_count_is_shown_as_written(self) -> None:
        self.assertEqual(model_provenance.supervisor_cell(" 2 (1 nudge) "), "2 (1 nudge)")

    def test_the_commits_table_has_the_column(self) -> None:
        text = model_provenance.render([])
        self.assertIn("| Supervisor messages |", text)

    def test_an_unnumbered_hyphenated_case_name_reads_whole(self) -> None:
        # STATSFILE-LOAD (12-06) was recorded as STATSFILE: only C<NNNN>- names read past the "-".
        self.assertEqual(case("trailer", f"{MODEL} (STATSFILE-LOAD, STATSFILE-LOAD-bonsai25-x)"),
                         "STATSFILE-LOAD")
        self.assertEqual(case("as-written", f"x, as written by {MODEL} (STATSFILE-LOAD case, unmodified)"),
                         "STATSFILE-LOAD")
        self.assertEqual(case("body", f"Written by {MODEL} (local, bonsai STATSFILE-LOAD run x)"),
                         "STATSFILE-LOAD")


    def test_a_numbered_slice_suffix_is_not_part_of_the_case(self) -> None:
        # T644's slices were committed as T644-15, T644-33, ...: one case in the ledger.
        self.assertEqual(case("trailer", "gemini-4-hydrogen-high (T644-33, r1)"), "T644")


class TestLeanLedger(unittest.TestCase):
    """12-19: the ledger lists the model commits; it does not count lines (`git blame` over every
    file took ~40 s a run, and the counts are in the history anyway)."""

    def test_the_ledger_has_no_line_counts(self) -> None:
        text = model_provenance.render([dict(hash="a" * 40, date="2026-12-19", subject="x",
                                             model=MODEL, case="C0001-X", note="", paths={},
                                             supervisor="")])
        self.assertNotIn("Lines on HEAD", text)
        self.assertNotIn("Lines added", text)
        self.assertIn(f"| 2026-12-19 | C0001-X | {MODEL} | `aaaaaaaaaa` | not recorded |", text)

    def test_a_merge_in_progress_counts_the_merged_branch(self) -> None:
        # Regenerating inside the merge: before the merge commit exists, the model's commit is
        # reachable only from MERGE_HEAD.
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as d:
            def g(*a):
                subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)
            g("init", "-q", "-b", "main")
            g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "base")
            g("checkout", "-q", "-b", "case")
            open(os.path.join(d, "f"), "w").write("x\n")
            g("add", "f")
            g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m",
              f"f, as written by {MODEL} (C0001-X case, unmodified)\n\nModel-Authored-By: {MODEL} (C0001-X, r)")
            g("checkout", "-q", "main")
            g("-c", "user.name=t", "-c", "user.email=t@t", "merge", "-q", "--no-ff", "--no-commit", "case")
            cwd = os.getcwd()
            os.chdir(d)
            try:
                found = model_provenance.model_commits()
            finally:
                os.chdir(cwd)
            self.assertEqual([c["case"] for c in found], ["C0001-X"])


class TestSquashedSection(unittest.TestCase):
    def test_a_model_commit_present_but_outside_the_history_is_still_squashed(self) -> None:
        # The clone the public history is built in also holds the full history's objects. The
        # section was left out there, and `--check` then failed in a fresh clone (12-25).
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as d:
            def g(*a):
                return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                      check=True, capture_output=True, text=True).stdout.strip()
            g("init", "-q", "-b", "full")
            g("commit", "-q", "--allow-empty", "-m", "the model's commit")
            orig = g("rev-parse", "HEAD")
            g("checkout", "-q", "--orphan", "public")
            g("commit", "-q", "--allow-empty", "-m", "Merge qwen/x: squashed")
            squashed = g("rev-parse", "HEAD")
            table, cwd = model_provenance.SQUASHED, os.getcwd()
            model_provenance.SQUASHED = {"Merge qwen/x:": (MODEL, "X", orig)}
            os.chdir(d)
            try:
                public = model_provenance.squashed_commits()
                g("merge", "-q", "--allow-unrelated-histories", "--no-ff", "-m", "joined", "full")
                joined = model_provenance.squashed_commits()
            finally:
                os.chdir(cwd)
                model_provenance.SQUASHED = table
            self.assertEqual([(c[1], c[3]) for c in public], [("X", squashed)])
            self.assertEqual(joined, [])


if __name__ == "__main__":
    unittest.main()
