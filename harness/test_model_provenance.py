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


if __name__ == "__main__":
    unittest.main()
