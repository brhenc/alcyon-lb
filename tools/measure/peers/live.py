#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
"""How far a node is behind while another one takes requests, each of which inserts a new key.

"behind" is what B lacks when the load stops, "catchup" how long until it has it, "missing" what it never gets.

usage: live.py max|rps:N SECONDS ROUNDS BIN:LANES...
       LANES -: no other node, 0: a binary without the setting (HAProxy)
"""
import os, subprocess, sys, tempfile, time, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from teach import port, cli, used
T = os.sysconf('SC_CLK_TCK')
def cpu(p):
    f = open(f'/proc/{p.pid}/stat').read().rsplit(')', 1)[1].split()
    return (int(f[11]) + int(f[12])) / T
def start(b, d, me, lanes, peers, web):
    c = f'{d}/{me}.cfg'
    with open(c, 'w') as f:
        f.write(f'global\n nbthread 16\n maxconn 4000\n localpeer {me}\n stats socket {d}/{me} level admin\n')
        if lanes not in ('-', '0'): f.write(f' tune.alcyon.peers-lanes {lanes}\n')
        f.write('defaults\n mode http\n timeout client 9s\n timeout server 9s\n timeout connect 1s\npeers p\n')
        f.writelines(f' peer {n} 127.0.0.1:{at}\n' for n, at in peers)
        f.write(' table t type integer size 16m expire 10m store gpc0,http_req_cnt\n')
        f.write(f'frontend f\n bind 127.0.0.1:{web}\n http-request track-sc0 rand(2000000000) table p/t\n http-request return status 200\n')
    p = subprocess.Popen([b, '-db', '-f', c], stdout=subprocess.DEVNULL, stderr=open(f'{d}/{me}.err', 'w'))
    while True:
        try: cli(f'{d}/{me}', 'show info'); return p
        except OSError:
            assert p.poll() is None, open(f'{d}/{me}.err').read()
            time.sleep(.02)
def run(b, lanes, rate, secs):
    with tempfile.TemporaryDirectory() as d:
        a, bb, wa, wb = port(), port(), port(), port()
        peers = [('A', a)] + ([] if lanes == '-' else [('B', bb)])
        ps = [start(b, d, 'A', lanes, peers, wa)]
        try:
            if lanes != '-': ps.append(start(b, d, 'B', lanes, peers, wb))
            time.sleep(4)
            c0 = [cpu(p) for p in ps]
            cmd = ['h2load', '--h1', '-t', '16', '-c', '256', '-D', str(secs), f'http://127.0.0.1:{wa}/']
            if rate != 'max':
                n = int(rate[4:]); cmd[5] = '16'; cmd[3] = '4'; cmd[1:1] = ['--rps', str(n / 16)]
            out = subprocess.run(cmd, capture_output=True, text=True).stdout
            rps = float(re.search(r'([\d.]+) req/s', out).group(1))
            na = used(f'{d}/A'); lag = 0; t0 = time.monotonic(); nb = na
            if lanes != '-':
                nb = used(f'{d}/B'); lag = na - nb
                while used(f'{d}/B') < used(f'{d}/A') and time.monotonic() - t0 < 20: time.sleep(.005)
                nb = used(f'{d}/B')
            catch = time.monotonic() - t0
            c = [cpu(p) - x for p, x in zip(ps, c0)]
            return rps, lag, catch, na - nb, c[0] / rps / secs * 1e6, (c[1] / rps / secs * 1e6 if len(c) > 1 else 0)
        finally:
            for p in ps: p.terminate()
            for p in ps: p.wait()
rate, secs, rounds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
print(f'{"setup":14} {"req/s":>9} {"behind":>9} {"catchup s":>9} {"missing":>8} {"A us/req":>9} {"B us/req":>9}')
for _ in range(rounds):
    for s in sys.argv[4:]:
        b, l = s.rsplit(':', 1)
        r = run(b, l, rate, secs)
        print(f'{os.path.basename(b)+":"+l:14} {r[0]:9.0f} {r[1]:9d} {r[2]:9.2f} {r[3]:8d} {r[4]:9.2f} {r[5]:9.2f}', flush=True)
