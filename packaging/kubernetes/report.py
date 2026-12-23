#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Summarises follow-test.sh's output directory, phase by phase."""
import collections
import sys

d = sys.argv[1]
events = [(float(t), e.strip()) for t, _, e in (line.split(maxsplit=2) for line in open(d + "/events") if " begin " in line)]
end = float(open(d + "/events").read().split("\n")[-2].split()[0])
requests = [line.split() for line in open(d + "/requests")]
for i, (start, name) in enumerate(events):
    stop = events[i + 1][0] if i + 1 < len(events) else end
    rows = [r for r in requests if start <= float(r[0]) < stop]
    bad = [r for r in rows if r[1] != "200"]
    echo = collections.Counter(r[4] for r in rows if r[1] == "200")
    before = {r[4] for r in requests if start - 5 <= float(r[0]) < start and r[1] == "200"}
    new = set(echo) - before
    first = [float(r[0]) - start for r in rows if r[1] == "200" and r[4] in new]
    # The last answer from each pod that was there before and stops answering.
    last = [max(float(r[0]) - start for r in rows if r[1] == "200" and r[4] == p)
            for p in before if p in echo and max(float(r[0]) for r in rows if r[4:] == [p]) < stop - 3]
    slow = max((float(r[2]) for r in rows if r[1] == "200"), default=0)
    print(f"{name}: {len(rows)} requests, {len(bad)} failed, slowest ok {slow:.3f}s, "
          f"{len(echo)} echo pods answered")
    if new:
        print(f"   first answer of a new pod {min(first):.2f}s, last new pod first seen "
              f"{max(min(float(r[0]) - start for r in rows if r[1] == '200' and r[4] == p) for p in new):.2f}s")
    if last:
        print(f"   pods that stopped answering: {len(last)}, last answer {min(last):.2f}s to {max(last):.2f}s")
    if bad:
        print(f"   failures from {float(bad[0][0]) - start:.2f}s to {float(bad[-1][0]) - start:.2f}s: "
              f"{dict(collections.Counter(r[1] for r in bad))}")
    if name == "balance":
        print("   per echo pod:", sorted(echo.values()), " per alcyon:",
              dict(collections.Counter(r[3] for r in rows if r[1] == "200")))
