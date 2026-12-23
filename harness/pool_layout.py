#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""A hand-written per-thread cache is a defect (AGENTS.md section 8, design/memory-2026-10-24.md 7c).

Greps crates/*/src (not crates/alcyon-alloc, not tests/) for `thread_local!` blocks whose body
holds a cache-shaped type: RefCell<Vec<, RefCell<VecDeque<, Cell<Option<Vec<,
Cell<Option<String> or Vec<Box<. A match not in ALLOWLIST fails, with file, line and the rule.

ALLOWLIST is what is left of today's list (design 2.1): each entry names the slice that removes
it. It is empty after S4 (the mechanism stays, so a future exception is explicit). NOT_CACHES is
live state or configuration the pattern matches by shape. Keyed by (file, static name) so a line move does not
break it; a new static in an allowlisted file is not allowlisted.

    python3 harness/pool_layout.py [repo-root]
"""
import os
import re
import sys

RULE = ("AGENTS.md section 8: a cache, pool, spare list or arena is an alcyon_alloc::Pool/Arena "
        "(docs/design/memory-2026-10-24.md), or it does not exist")

PATTERNS = ("RefCell<Vec<", "RefCell<VecDeque<", "Cell<Option<Vec<", "Cell<Option<String>",
            "Vec<Box<")

# (file under the repo root, static name) -> slice that removes it
ALLOWLIST: dict[tuple[str, str], str] = {}

# (file, static name) -> why it is not a cache. Live state that happens to be a Vec/RefCell: a
# list of what is waiting, a value a fetch reads. It holds no spare memory for a later owner,
# so a pool (take, give, evict, drain) would be the wrong shape.
NOT_CACHES: dict[tuple[str, str], str] = {
    ("crates/alcyon-rt/src/proxy.rs", "QUEUED"): "the requests waiting on this thread, oldest first (live queue state)",
    ("crates/alcyon-config/src/ast/userlist.rs", "USERLISTS"): "the userlist sections of the parse in progress, handed to the config by `take_userlists` (configuration, built once at start-up; no spare memory is kept for a later owner)",
    ("crates/alcyon-config/src/ast/http_hardening.rs", "HTTP_HARDENING_PROFILES"): "the http-hardening sections of the parse in progress, registered by `register_http_hardening_profile` and read by `resolve_profile_mask` (configuration, built once at start-up; no spare memory is kept for a later owner)",
    ("crates/alcyon-config/src/local_peer.rs", "KEYWORD"): "what `localpeer` says in the configuration being parsed, emptied by `begin` and read by `name` for its `peers` sections (configuration; no spare memory is kept for a later owner)",
    ("crates/alcyon-sample/src/patref.rs", "BUILD_PROXY"): "the name of the proxy whose ACLs are being compiled, set by `with_build_proxy` around one proxy's build and read by `inline_ref` to stamp the reference it makes (configuration build context; no spare memory is kept for a later owner)",
    ("crates/alcyon-sample/src/registry.rs", "DEBUG_DESTS"): "the `debug()` destinations named while a config was checked, handed to the runtime once by `take_debug_destinations` (configuration)",
}

SKIP_CRATES = {"alcyon-alloc"}


def thread_local_blocks(text: str):
    """Yields (start offset of the body, body) for each thread_local! { ... } / ( ... )."""
    for m in re.finditer(r"\bthread_local!\s*([{(\[])", text):
        open_c = m.group(1)
        close_c = {"{": "}", "(": ")", "[": "]"}[open_c]
        depth, i = 1, m.end()
        while i < len(text) and depth:
            c = text[i]
            if c == open_c:
                depth += 1
            elif c == close_c:
                depth -= 1
            i += 1
        yield m.end(), text[m.end():i - 1]


def scan_file(path: str, rel: str):
    """Returns [(line, static name, pattern)] for the cache-shaped statics of one file."""
    text = open(path, encoding="utf-8", errors="replace").read()
    found = []
    for start, body in thread_local_blocks(text):
        # one static per `static NAME:` in the block; judge each declaration by its own text
        decls = list(re.finditer(r"\bstatic\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", body))
        for k, d in enumerate(decls):
            end = decls[k + 1].start() if k + 1 < len(decls) else len(body)
            chunk = body[d.start():end]
            for pat in PATTERNS:
                idx = chunk.find(pat)
                if idx >= 0:
                    off = start + d.start() + idx
                    found.append((text.count("\n", 0, off) + 1, d.group(1), pat))
                    break
    return found


def scan(root: str):
    hits = []
    crates = os.path.join(root, "crates")
    for crate in sorted(os.listdir(crates)) if os.path.isdir(crates) else []:
        if crate in SKIP_CRATES:
            continue
        src = os.path.join(crates, crate, "src")
        for dp, dn, fn in os.walk(src):
            dn[:] = [d for d in dn if d != "tests"]
            for f in sorted(fn):
                if f.endswith(".rs"):
                    p = os.path.join(dp, f)
                    rel = os.path.relpath(p, root)
                    for line, name, pat in scan_file(p, rel):
                        hits.append((rel, line, name, pat))
    return hits


def violations(root: str, allowlist=None):
    allowlist = ALLOWLIST if allowlist is None else allowlist
    return [h for h in scan(root) if (h[0], h[2]) not in allowlist and (h[0], h[2]) not in NOT_CACHES]


def main(argv) -> int:
    root = argv[1] if len(argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bad = violations(root)
    for rel, line, name, pat in bad:
        print(f"{rel}:{line}: thread_local! static {name} holds `{pat}`: {RULE}")
    if bad:
        print(f"pool_layout: {len(bad)} hand-written per-thread cache(s) not on the allowlist")
        return 1
    print(f"pool_layout: ok ({len(ALLOWLIST)} allowlisted, {len(NOT_CACHES)} not caches)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
