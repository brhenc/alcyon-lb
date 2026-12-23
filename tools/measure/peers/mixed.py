#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
"""Who limits a lesson when the two ends differ: rate, and the busiest thread at each end.
usage: mixed.py HAPROXY ALCYON N ROUNDS SENDER:RECEIVER...   (h = HAProxy, a = Alcyon with 1 lane)"""
import os, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from teach import port, start, fill, used
from peerflood import updates
BIN = {'h': sys.argv[1], 'a': sys.argv[2]}
HZ = os.sysconf('SC_CLK_TCK')

def threads(pid):
    out = {}
    for t in os.listdir(f'/proc/{pid}/task'):
        f = open(f'/proc/{pid}/task/{t}/stat').read().rpartition(')')[2].split()
        out[t] = (int(f[11]) + int(f[12])) / HZ
    return out

def run(s, r, n, data):
    with tempfile.TemporaryDirectory() as d:
        a, b = port(), port()
        first = start(BIN[s], d, 'A', n, s == 'a' and 1, [('A', a), ('B', b), ('L', port())])
        second = None
        try:
            fill(a, n, data).close()
            time.sleep(1 + n / 1e6)
            assert used(f'{d}/A') == n
            second = start(BIN[r], d, 'B', n, r == 'a' and 1, [('A', a), ('B', b)])
            def at(share):
                end = time.monotonic() + 60
                while (u := used(f'{d}/B')) < n * share:
                    assert time.monotonic() < end, u
                    time.sleep(.001)
                return time.monotonic(), u, threads(first.pid), threads(second.pid)
            x, y = at(.05), at(.95)
            assert used(f'{d}/B') <= n
            w = y[0] - x[0]
            busy = [100 * max(y[i][t] - x[i].get(t, 0) for t in y[i]) / w for i in (2, 3)]
            return (y[1] - x[1]) / w / 1e3, *busy
        finally:
            for p in (first, second):
                if p: p.terminate(); p.wait()

n, rounds = int(sys.argv[3]), int(sys.argv[4])
data = updates(0, n, 1, 5)
for _ in range(rounds):
    for pair in sys.argv[5:]:
        s, r = pair.split(':')
        v, bs, br = run(s, r, n, data)
        print(f'{pair}  {v:6.0f} k entries/s   busiest thread: sender {bs:3.0f}%  receiver {br:3.0f}%', flush=True)
