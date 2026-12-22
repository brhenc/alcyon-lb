#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
"""Soak report. Usage: report.py RUNDIR [WARMUP_H=1]
Per proxy: alive, RSS after warm-up (first, last, max, growth %), fd range, client-side
status counts and errors, proxy error counters (deltas). M1 bar: RSS growth <= 5% after
warm-up, fd flat, no error the other proxy does not also produce."""
import json, sys
from collections import Counter

run = sys.argv[1]; warm = float(sys.argv[2]) * 3600 if len(sys.argv) > 2 else 3600
S = [json.loads(l) for l in open(f"{run}/samples.jsonl")]
t0 = S[0]["t"]
print(f"samples {len(S)}, span {(S[-1]['t'] - t0) / 3600:.1f} h, warm-up {warm / 3600:.1f} h")
for p in ("alcyon", "haproxy"):
    rows = [s[p] for s in S if p in s]
    dead = [s["t"] for s in S if p in s and not s[p]["alive"]]
    pids = sorted({r["pid"] for r in rows})
    w = [r for s, r in zip([s for s in S if p in s], rows) if s["t"] - t0 >= warm and r["alive"]]
    print(f"\n== {p}: pids {pids}, dead samples {len(dead)}" + (f" (first at +{(dead[0]-t0)/3600:.2f} h)" if dead else ""))
    if w:
        rss = [r["VmRSS"] for r in w]; fds = [r["fds"] for r in w]
        g = 100.0 * (rss[-1] - rss[0]) / rss[0]
        print(f"  RSS kB after warm-up: first {rss[0]}, last {rss[-1]}, min {min(rss)}, max {max(rss)}, growth {g:+.1f}%"
              f" {'OK' if g <= 5 else 'OVER 5%'}")
        print(f"  fds: {min(fds)}..{max(fds)}; threads {w[-1].get('Threads')}; CumReq {w[-1].get('CumReq')}")
        a, b = w[0].get("stat", {}), w[-1].get("stat", {})
        for k in sorted(b):
            d = {c: int(b[k][c]) - int(a.get(k, {}).get(c, 0)) for c in ("ereq", "econ", "eresp", "wretr", "wredis", "hrsp_4xx", "hrsp_5xx", "cli_abrt", "srv_abrt")
                 if b[k].get(c, "").lstrip("-").isdigit() and a.get(k, {}).get(c, "0").lstrip("-").isdigit()}
            d = {c: v for c, v in d.items() if v}
            if d: print(f"  {k}: {d}")
    for kind in ("load", "sticky"):
        try: L = [json.loads(l) for l in open(f"{run}/{p}-{kind}.jsonl")]
        except OSError: continue
        c = Counter(); mv = 0; mx = 0
        for l in L:
            c.update(l["codes"]); mv += l.get("moved", 0); mx = max(mx, l["max"] or 0)
        bad = {k: v for k, v in c.items() if k != "200"}
        print(f"  client {kind}: {sum(c.values())} requests, non-200 {bad or 0}, max latency {mx} ms" + (f", server moves {mv}" if kind == "sticky" else ""))
