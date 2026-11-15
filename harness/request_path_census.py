#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""Ratchet on writes to shared memory: locks and atomic read-modify-writes, per function.

PROTOTYPE (docs/design/request-path-2026-11-15.md section 5). Not wired into tools/checkin.sh.

Counts, per function of crates/*/src (unit-test modules cut off), the tokens that write a
cache line another thread reads:

    lock   .lock()  .read()  .write()  .try_lock()  .try_read()  .try_write()
           (no arguments: a Mutex or RwLock; io::Read::read takes a buffer)
    rmw    fetch_*(  compare_exchange*(  .swap(.., Ordering  -- on an atomic
    decl   Mutex<  RwLock<  in the function's file scope is counted under the pseudo-function
           `<types>`: a new lock-holding field or static

and compares them with data/request_path_census.tsv (file, function, kind, count, when, why).
A count ABOVE its row, or a function with no row, fails: the row is added by hand, with how
often the function runs (`when`: request, pick, conn, change, load, cold, test) and why the
write is needed. A count below its row passes and says "lower the row". So the diff of the
.tsv in a merge is the list of every shared write the merge added, with its frequency.

What it cannot see: a new per-request CALLER of a function that already locks (counted at
run time instead: design section 5.2), Arc clones, and code behind macros.

    python3 harness/request_path_census.py [repo-root]           check against the baseline
    python3 harness/request_path_census.py --write [repo-root]   rewrite counts, keep when/why
    python3 harness/request_path_census.py --list [repo-root]    file:line of every token
"""
import os
import re
import sys

BASELINE = "data/request_path_census.tsv"
RULE = "AGENTS.md section 8: no new write to memory another thread reads on the request path"

KINDS = {
    "lock": re.compile(r"\.(?:try_)?(?:lock|read|write)\s*\(\s*\)"),
    "rmw": re.compile(r"\.(?:fetch_(?:add|sub|max|min|and|or|xor|nand|update)|try_update|compare_exchange(?:_weak)?|compare_and_swap)\s*\(|\.swap\s*\([^()]*Ordering"),
}
DECL = re.compile(r"\b(?:Mutex|RwLock)\s*<")
FN = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
TEST_MOD = re.compile(r"#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{")


def blank(text: str) -> str:
    """`text` with comments, string and char literals replaced by spaces (newlines kept)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c, d = text[i], text[i + 1] if i + 1 < n else ""
        if c == "/" and d == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif c == "/" and d == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j += 1
        elif c == "r" and re.match(r'r#*"', text[i:i + 8]) and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")):
            hashes = len(re.match(r"r(#*)", text[i:i + 8]).group(1))
            j = text.find('"' + "#" * hashes, i + 2 + hashes)
            j = n if j < 0 else j + 1 + hashes
        elif c == "'" and (m := re.match(r"'(?:\\.[^']*|[^'\\])'", text[i:i + 12])):
            j = i + m.end()
        else:
            out.append(c)
            i += 1
            continue
        out.append("".join(ch if ch == "\n" else " " for ch in text[i:j]))
        i = j
    return "".join(out)


def cut_test_modules(text: str) -> str:
    """`text` with the body of each `#[cfg(test)] mod x { ... }` blanked (newlines kept)."""
    while m := TEST_MOD.search(text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        text = text[:m.start()] + "".join(c if c == "\n" else " " for c in text[m.start():i]) + text[i:]
    return text


def scan_text(text: str):
    """Returns [(line, function, kind)] for one file's source text."""
    text = blank(text)
    text = cut_test_modules(text)
    hits = []
    # (name, depth at which the function's body opened); a token belongs to the innermost one
    stack, depth, pending, pending_off = [], 0, None, 0
    events = [(m.start(), "fn", m.group(1)) for m in FN.finditer(text)]
    events += [(m.start(), k, None) for k, rx in KINDS.items() for m in rx.finditer(text)]
    events += [(m.start(), "decl", None) for m in DECL.finditer(text)]
    events += [(m.start(), text[m.start()], None) for m in re.finditer(r"[{};]", text)]
    for off, what, name in sorted(events):
        if what == "fn":
            pending, pending_off = name, off
        elif what == "{":
            depth += 1
            if pending:
                stack.append((pending, depth))
                pending = None
        elif what == "}":
            if stack and stack[-1][1] == depth:
                stack.pop()
            depth -= 1
        elif what == ";":
            sig = text[pending_off:off]
            if pending and sig.count("(") == sig.count(")") and sig.count("[") == sig.count("]"):
                pending = None  # a declaration without a body (trait method, extern), not `[u8; 4]`
        else:
            line = text.count("\n", 0, off) + 1
            if what == "decl":
                if not stack and not pending:
                    hits.append((line, "<types>", "decl"))
            else:
                hits.append((line, stack[-1][0] if stack else (pending or "<file>"), what))
    return hits


def scan(root: str):
    """Returns {(file, function, kind): [lines]} over crates/*/src."""
    found = {}
    crates = os.path.join(root, "crates")
    for crate in sorted(os.listdir(crates)) if os.path.isdir(crates) else []:
        for dp, dn, fn in os.walk(os.path.join(crates, crate, "src")):
            dn[:] = sorted(d for d in dn if d != "tests")
            for f in sorted(fn):
                if not f.endswith(".rs") or f == "tests.rs":
                    continue
                p = os.path.join(dp, f)
                rel = os.path.relpath(p, root)
                for line, func, kind in scan_text(open(p, encoding="utf-8", errors="replace").read()):
                    found.setdefault((rel, func, kind), []).append(line)
    return found


def read_baseline(path: str):
    """Returns {(file, function, kind): (count, when, why)}."""
    rows = {}
    if os.path.exists(path):
        for ln in open(path, encoding="utf-8"):
            if ln.startswith("#") or not ln.strip():
                continue
            f = ln.rstrip("\n").split("\t")
            f += [""] * (6 - len(f))
            rows[(f[0], f[1], f[2])] = (int(f[3]), f[4], f[5])
    return rows


def write_baseline(path: str, found, old):
    with open(path, "w", encoding="utf-8") as out:
        out.write("# file\tfunction\tkind\tcount\twhen\twhy -- harness/request_path_census.py; when: "
                  "request pick conn change load cold test, - (a declaration), or ? (not yet classified)\n")
        for key in sorted(found):
            _, when, why = old.get(key, (0, "?", ""))
            out.write("\t".join([*key, str(len(found[key])), when or "?", why]) + "\n")


def compare(found, base):
    """Returns (failures, notes): rows above their baseline or missing; rows below it."""
    bad, low = [], []
    for key in sorted(found):
        have, lines = len(found[key]), found[key]
        allowed = base.get(key, (0, "", ""))[0]
        if have > allowed:
            bad.append((key, have, allowed, lines))
        elif have < allowed:
            low.append((key, have, allowed))
    low += [(key, 0, base[key][0]) for key in sorted(base) if key not in found]
    return bad, low


def main(argv) -> int:
    flags = [a for a in argv[1:] if a.startswith("--")]
    args = [a for a in argv[1:] if not a.startswith("--")]
    root = args[0] if args else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    found = scan(root)
    path = os.path.join(root, BASELINE)
    base = read_baseline(path)
    if "--list" in flags:
        for (rel, func, kind), lines in sorted(found.items()):
            when = base.get((rel, func, kind), (0, "?", ""))[1]
            for line in lines:
                print(f"{rel}:{line}\t{func}\t{kind}\t{when}")
        return 0
    if "--write" in flags:
        write_baseline(path, found, base)
        print(f"request_path_census: wrote {len(found)} rows to {BASELINE}")
        return 0
    bad, low = compare(found, base)
    for (rel, func, kind), have, allowed, lines in bad:
        print(f"{rel}:{lines[-1]}: fn {func}: {have} `{kind}` (baseline {allowed}): {RULE}. "
              f"If it runs per request, remove it; if it does not, add the row to {BASELINE} saying when it runs.")
    for (rel, func, kind), have, allowed in low:
        print(f"note: {rel}: fn {func}: {have} `{kind}`, baseline {allowed}: lower the row")
    if bad:
        print(f"request_path_census: {len(bad)} function(s) gained a lock or an atomic write")
        return 1
    unclassified = sum(1 for v in base.values() if v[1] in ("", "?"))
    print(f"request_path_census: ok ({len(base)} rows, {unclassified} not yet classified, {len(low)} to lower)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
