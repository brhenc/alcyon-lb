#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""Every Rust source file carries the licence LICENSE gives its directory (T758).

Run:  python3 -m unittest harness.test_licences

Vendored code keeps its own headers and is not looked at. The copyright line is checked for the
name of the authors whose code Alcyon rewrites: a file without it was written from a wrong
template, not a file with other authors.
"""
from __future__ import annotations

import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# LICENSE's table; everything else is DEFAULT.
BY_DIR = {"crates/ebtree/": "LGPL-2.1-only", "crates/slz/": "MIT"}
DEFAULT = "GPL-2.0-or-later"
# Kept byte for byte by tools/checkin.sha256, and written without the copyright line.
NO_LINE = {"crates/alcyon-sample/tests/sample_semantics.rs"}
SPDX = re.compile(r"SPDX-License-Identifier: *(\S+)")


def wrong(path: str, text: str) -> str:
    """What is wrong with the header of `path`, or an empty string."""
    want = next((v for k, v in BY_DIR.items() if path.startswith(k)), DEFAULT)
    head = "\n".join(text.splitlines()[:8])
    m = SPDX.search(head)
    if not m:
        return "no SPDX identifier in the first lines"
    if m.group(1) != want:
        return f"{m.group(1)}, LICENSE says {want}"
    return "" if "Willy Tarreau" in head or path in NO_LINE else "no copyright line of the HAProxy authors"


class Licences(unittest.TestCase):
    def test_every_source_file_has_its_licence(self):
        files = subprocess.run(["git", "ls-files", "crates/*.rs", "fuzz/*.rs", "tools/*.rs"], cwd=ROOT,
                               capture_output=True, text=True, check=True).stdout.split()
        self.assertGreater(len(files), 500)
        bad = []
        for f in files:
            p = os.path.join(ROOT, f)
            if os.path.exists(p):
                with open(p, encoding="utf-8") as h:
                    why = wrong(f, h.read(4096))
                if why:
                    bad.append(f"{f}: {why}")
        self.assertEqual(bad, [], "\n" + "\n".join(bad))

    def test_the_table_is_the_one_in_license(self):
        with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as h:
            text = h.read()
        for d, lic in [*((k.rstrip("/"), v) for k, v in BY_DIR.items()), ("everything else", DEFAULT)]:
            self.assertRegex(text, rf"(?m)^ +{re.escape(d)} +{re.escape(lic)} ")

    def test_a_wrong_header_is_seen(self):
        who = "\n// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.\n"
        self.assertEqual(wrong("crates/a/b.rs", "// SPDX-License-Identifier: GPL-2.0-or-later" + who), "")
        self.assertIn("Apache-2.0", wrong("crates/a/b.rs", "// SPDX-License-Identifier: Apache-2.0" + who))
        self.assertIn("GPL-2-0", wrong("crates/a/b.rs", "// SPDX-License-Identifier: GPL-2-0-or-later" + who))
        self.assertIn("MIT", wrong("crates/slz/b.rs", "// SPDX-License-Identifier: GPL-2.0-or-later" + who))
        self.assertIn("no SPDX", wrong("crates/a/b.rs", who))
        self.assertIn("copyright", wrong("crates/a/b.rs", "// SPDX-License-Identifier: GPL-2.0-or-later\n"))


if __name__ == "__main__":
    unittest.main()
