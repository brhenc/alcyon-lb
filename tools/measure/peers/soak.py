#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
"""Three nodes of one section under load on the first; the second restarts in every other cycle.

After each cycle the tables of B and C are compared with A's. A key that is missing is a fault. A value
that differs is one only in a cycle without a restart: a node that is taught by C while A sends it
changes keeps what arrives last, which may be C's older copy (HAProxy does the same).

usage: soak.py ALCYON HAPROXY MIX LANES MINUTES LOAD_SECONDS
       MIX: what A, B and C are, a for Alcyon and h for HAProxy, such as aah
"""
import os, re, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from teach import port, cli
al, ha, MIX, lanes = sys.argv[1], sys.argv[2], dict(zip('ABC', sys.argv[3])), sys.argv[4]
end, secs = time.time() + float(sys.argv[5]) * 60, int(sys.argv[6])
d = tempfile.mkdtemp(prefix='peersoak-')
at = {n: port() for n in 'ABC'}; web = {n: port() for n in 'ABC'}
def start(n):
    c = f'{d}/{n}.cfg'
    with open(c, 'w') as f:
        f.write(f'global\n nbthread 4\n localpeer {n}\n stats socket {d}/{n} level admin\n' + (f' tune.alcyon.peers-lanes {lanes}\n' if MIX[n] == 'a' else ''))
        f.write('defaults\n mode http\n timeout client 9s\n timeout server 9s\n timeout connect 1s\npeers p\n')
        f.writelines(f' peer {x} 127.0.0.1:{at[x]}\n' for x in 'ABC')
        f.write(' table t type integer size 2m expire 30s store gpc0,http_req_cnt\n')
        f.write(f'frontend f\n bind 127.0.0.1:{web[n]}\n http-request track-sc0 rand(1000000) table p/t\n http-request return status 200\n')
    p = subprocess.Popen([al if MIX[n] == 'a' else ha, '-db', '-f', c], stdout=subprocess.DEVNULL, stderr=open(f'{d}/{n}.err', 'a'))
    while True:
        try: cli(f'{d}/{n}', 'show info'); return p
        except OSError:
            assert p.poll() is None, open(f'{d}/{n}.err').read()
            time.sleep(.02)
R = re.compile(r'key=(\d+) .*?exp=(\d+) .*?http_req_cnt=(\d+)')
def dump(n): return {k: (int(e), int(c)) for k, e, c in R.findall(cli(f'{d}/{n}', 'show table p/t'))}
def stat(p):
    s = open(f'/proc/{p.pid}/status').read()
    return f"{int(re.search(r'VmRSS:\s+(\d+)', s)[1])//1024}MB/{len(os.listdir(f'/proc/{p.pid}/fd'))}fd/{re.search(r'Threads:\s+(\d+)', s)[1]}th"
P = {n: start(n) for n in 'ABC'}; time.sleep(4); cyc = bad = 0
try:
    while time.time() < end:
        cyc += 1; restart = cyc % 2 == 0
        load = subprocess.Popen(['h2load', '--h1', '-t', '2', '-c', '16', '--rps', '1250', '-D', str(secs), f'http://127.0.0.1:{web["A"]}/'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if restart:
            time.sleep(secs / 2); P['B'].terminate(); t = time.time(); rc = P['B'].wait(); took = time.time() - t; P['B'] = start('B')
        load.wait(); time.sleep(3)
        if restart: print('  B:', re.sub(r'\s+', ' ', ' | '.join(l for l in cli(f'{d}/B', 'show peers').splitlines() if re.search('remote,|last_acked', l)))[:700])
        T = {n: dump(n) for n in 'BCA'}  # A last: what it still holds then
        live = {k: v for k, v in T['A'].items() if v[0] > 8000}
        miss = {n: sum(k not in T[n] for k in live) for n in 'BC'}
        diff = {n: sum(k in T[n] and T[n][k][1] != v[1] for k, v in live.items()) for n in 'BC'}
        dead = [n for n in 'ABC' if P[n].poll() is not None]
        bad += bool(dead or miss['B'] or miss['C'] or (not restart and diff['B']))
        print(time.strftime('%H:%M:%S'), f'cycle {cyc}', f'restart B rc={rc} {took:.1f}s' if restart else '-', f'compared {len(live)} missing {miss} other-value {diff}', ' '.join(f'{n}={stat(P[n])}' for n in 'ABC' if n not in dead), f'DEAD {dead}' if dead else '', flush=True)
        if dead: break
    print('cycles', cyc, 'to look at', bad, 'dir', d)
finally:
    for p in P.values(): p.terminate()
    for p in P.values(): p.wait()
    for n in 'ABC': print(n, 'stderr:', open(f'{d}/{n}.err').read()[-300:])
