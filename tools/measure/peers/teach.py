#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
"""How fast one node teaches another its table (a resync), by the number of lanes.

Node A is filled by a peer this script plays (peerflood.py); then node B starts and learns. Timed
is B's table between 5% and 95% of the entries, so that neither the start nor the end counts, and
afterwards both nodes have to hold every entry.

usage: teach.py BIN N ROUNDS LANES...      LANES 0: a binary without the setting (HAProxy)
"""
import os, socket, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peerflood import Rx, pump, updates


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def cli(path, command):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
        s.sendall(command.encode() + b'\n')
        out = b''
        while x := s.recv(1 << 16):
            out += x
    return out.decode()


def used(path):
    # Only the first header: Alcyon's `show table` goes on with every entry.
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
        s.sendall(b'show table\n')
        out = b''
        while b'\n' not in out.partition(b'used:')[2]:
            x = s.recv(4096)
            if not x:
                raise RuntimeError(f'no table header: {out!r}')
            out += x
    return int(out.split(b'used:')[1].split()[0])


def start(binary, dir, me, n, lanes, peers):
    cfg = f'{dir}/{me}.cfg'
    with open(cfg, 'w') as f:
        f.write(f'global\n nbthread 8\n localpeer {me}\n stats socket {dir}/{me} level admin\n')
        f.write(f' tune.alcyon.peers-lanes {lanes}\n' if lanes else '')
        f.write('defaults\n mode http\n timeout client 9s\n timeout server 9s\n timeout connect 1s\npeers p\n')
        f.writelines(f' peer {name} 127.0.0.1:{at}\n' for name, at in peers)
        f.write(f' table t type string len 32 size {2 * n} expire 10m store gpc0,http_req_cnt\n')
    p = subprocess.Popen([binary, '-db', '-f', cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while True:
        try:
            cli(f'{dir}/{me}', 'show info')
            return p
        except OSError:
            assert p.poll() is None, 'not started'
            time.sleep(.02)


def fill(at, n, data):
    s = socket.create_connection(('127.0.0.1', at))
    s.sendall(b'HAProxyS 2.1\nA\nL 1 1\n')
    status = b''
    while not status.endswith(b'\n'):
        status += s.recv(1)
    assert status == b'200\n', status
    s.setblocking(False)
    rx = Rx()
    time.sleep(.3)
    s.send(b'\x00\x01')
    time.sleep(.3)
    pump(s, rx, data, lambda: rx.ack == n)
    return s


def run(binary, n, lanes, data):
    with tempfile.TemporaryDirectory() as dir:
        a, b = port(), port()
        first = start(binary, dir, 'A', n, lanes, [('A', a), ('B', b), ('L', port())])
        second = None
        try:
            loader = fill(a, n, data)
            loader.close()
            # HAProxy files what it learned a moment after it acknowledged it.
            time.sleep(1 + n / 1e6)
            assert used(f'{dir}/A') == n
            second = start(binary, dir, 'B', n, lanes, [('A', a), ('B', b)])
            seen, end = [], time.monotonic() + 60
            while not seen or seen[-1][1] < n:
                assert time.monotonic() < end, seen[-1]
                seen.append((time.monotonic(), used(f'{dir}/B')))
                time.sleep(.001)
            low = [s for s in seen if s[1] >= n * .05][0]
            high = [s for s in seen if s[1] <= n * .95][-1]
            assert high[1] - low[1] > n * .4, 'too few entries for this clock'
            return (high[1] - low[1]) / (high[0] - low[0])
        finally:
            for p in (first, second):
                if p:
                    p.terminate()
                    p.wait()


def main():
    binary, n, rounds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    lanes = [int(l) for l in sys.argv[4:]]
    data = updates(0, n, 1, 5)
    results = {l: [] for l in lanes}
    for _ in range(rounds):
        for l in lanes:
            results[l].append(run(binary, n, l, data) / 1e3)
    for l, r in results.items():
        print(f'lanes {l}: ' + ' '.join(f'{x:.0f}' for x in sorted(r)) + ' thousand entries/s')


if __name__ == '__main__':
    main()
