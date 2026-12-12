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


if __name__ == "__main__":
    unittest.main()
