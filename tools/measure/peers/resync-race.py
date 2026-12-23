#!/usr/bin/env python3
"""Finds the per-session ceiling of a peers node (HAProxy today, Alcyon later).

Speaks HAProxyS 2.1 as K fake remote peers. Per peer, on its own connection:
  1. insert: N updates with distinct keys, timed until the last one is acknowledged;
  2. update: the same N keys again (no insert);
  3. teach:  a resync-request on ONE peer, timed until resync-finished (the whole table).
All message bytes are built before the clock starts, so this client is not what is measured.

usage: peerflood.py BIN N K NBTHREAD [BASEPORT]
"""
import multiprocessing as mp, os, select, socket, struct, subprocess, sys, tempfile, time

BITS = 0x204                                   # gpc0 (bit 2), http_req_cnt (bit 9)

def enc(v):
    if v < 240: return bytes([v])
    o = [(v & 255) | 240]; v = (v - 240) >> 4
    while v >= 128: o.append((v & 255) | 128); v = (v - 128) >> 7
    o.append(v); return bytes(o)

def dec(d, p):
    v = d[p]; p += 1
    if v < 240: return v, p
    sh = 4
    while True:
        c = d[p]; p += 1; v += c << sh; sh += 7
        if c < 128: return v, p

def msg(t, d): return bytes([10, t]) + enc(len(d)) + d

DEFINE = msg(0x82, enc(1) + enc(2) + b'/t' + enc(6) + enc(33) + enc(BITS) + enc(600000))

def updates(k, n, first_id, val):
    out = bytearray(DEFINE); tail = enc(1) + enc(val)
    for i in range(n):
        key = b'k%d-%d' % (k, i); body = enc(len(key)) + key + tail
        out += msg(0x80, struct.pack('>I', first_id) + body) if i == 0 else msg(0x81, body)
    return bytes(out)

class Rx:
    """Message splitter for what the node sends: acks, control, its own updates."""
    def __init__(self): self.b = bytearray(); self.ack = 0; self.ctrl = set(); self.upd = 0
    def feed(self, x):
        b = self.b; b += x; p = 0
        while p + 2 <= len(b):
            c, t = b[p], b[p + 1]
            if not t & 128: self.ctrl.add((c, t)); p += 2; continue
            try: n, q = dec(b, p + 2)
            except IndexError: break
            if q + n > len(b): break
            if t == 0x84: self.ack = int.from_bytes(b[q + n - 4:q + n], 'big')
            elif t in (0x80, 0x81, 0x85, 0x86): self.upd += 1
            p = q + n
        del b[:p]

def pump(s, rx, data, done, limit=300):
    mv, off, end = memoryview(data), 0, time.monotonic() + limit
    while not done():
        if time.monotonic() > end: raise SystemExit('timeout: ack=%d upd=%d' % (rx.ack, rx.upd))
        r, w, _ = select.select([s], [s] if off < len(mv) else [], [], 1)
        if r:
            x = s.recv(1 << 18)
            if not x: raise SystemExit('node closed the session')
            rx.feed(x)
        if w: off += s.send(mv[off:off + (1 << 18)])

def peer(k, n, port, barrier, q):
    b1, b2 = updates(k, n, 1, 5), updates(k, n, n + 1, 6)
    s = socket.create_connection(('127.0.0.1', port))
    s.sendall(b'HAProxyS 2.1\nA\nB%d 1 1\n' % k)
    st = b''
    while not st.endswith(b'\n'): st += s.recv(1)
    assert st == b'200\n', st
    s.setblocking(False); rx = Rx()
    # answer a possible resync-request at once, so that live updates are acknowledged
    time.sleep(0.5); s.send(b'\x00\x01'); time.sleep(0.5)
    r = []
    for data, last in ((b1, n), (b2, 2 * n)):
        barrier.wait(); t = time.monotonic()
        pump(s, rx, data, lambda: rx.ack == last); r.append(time.monotonic() - t)
    barrier.wait()
    if k == 0:
        time.sleep(float(os.environ.get('WAIT','0')))
        rx.upd = 0; rx.ctrl.clear(); raw = []; s.setblocking(True); s.settimeout(120)
        t = time.monotonic(); s.sendall(b'\x00\x00')
        while True:                             # parse after the clock stops: Python would be the limit
            x = s.recv(1 << 20)
            if not x: raise SystemExit('node closed the session')
            raw.append(x); el = time.monotonic() - t
            if (raw[-2][-1:] if len(raw) > 1 and len(x) < 2 else b'') + x[-2:] in (b'\x00\x01', b'\x00\x02'):
                chk = Rx(); chk.feed(b''.join(raw))
                if chk.ctrl & {(0, 1), (0, 2)}: break
        r += [el, chk.upd]; s.sendall(b'\x00\x03')
        late = Rx(); end = time.monotonic() + 8; s.settimeout(1)
        while time.monotonic() < end:
            s.sendall(b'\x00\x04')
            try: x = s.recv(1 << 20)
            except socket.timeout: continue
            if not x: print('closed'); break
            late.feed(x)
        print('taught', chk.upd, 'then, in 8 s more:', late.upd, late.ctrl, flush=True)
        s.settimeout(60); raw = Rx(); s.sendall(b'\x00\x00')
        while not raw.ctrl & {(0, 1), (0, 2)}: 
            x = s.recv(1 << 20)
            if not x: print('closed 2', raw.upd, flush=True); break
            raw.feed(x)
        print('second resync:', raw.upd, flush=True)
    q.put((k, r)); barrier.wait()

def ticks(pid):
    o = {}
    for t in os.listdir(f'/proc/{pid}/task'):
        f = open(f'/proc/{pid}/task/{t}/stat').read().rsplit(')', 1)[1].split(); o[t] = int(f[11]) + int(f[12])
    return o

def used(d):
    c = socket.socket(socket.AF_UNIX); c.connect(d + '/cli'); c.sendall(b'show table\n'); o = b''
    while True:
        x = c.recv(65536)
        if not x: break
        o += x
    return [l for l in o.decode().splitlines() if 'mp/t' in l or 'table:' in l]

def main():
    binary, n, k, nbt = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    port = int(sys.argv[5]) if len(sys.argv) > 5 else 53120
    d = tempfile.mkdtemp(prefix='peerflood-')
    cfg = f'global\n  stats socket {d}/cli level admin\n  nbthread {nbt}\n  localpeer A\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\npeers mp\n  peer A 127.0.0.1:{port}\n'
    cfg += ''.join(f'  peer B{i} 127.0.0.1:9\n' for i in range(k))      # port 9: the node's own connects are refused
    cfg += f'  table t type string len 32 size {max(2 * n * k, 1000)} expire 10m store gpc0,http_req_cnt\n'
    cfg += f'frontend fe\n  bind 127.0.0.1:{port + 1}\n  http-request track-sc0 path table mp/t\n  http-request return status 200\n'
    open(d + '/a.cfg', 'w').write(cfg)
    node = subprocess.Popen([binary, '-f', d + '/a.cfg', '-db'], stderr=open(d + '/log', 'w'))
    try:
        time.sleep(1); bar, q = mp.Barrier(k + 1), mp.Queue()
        ps = [mp.Process(target=peer, args=(i, n, port, bar, q), daemon=True) for i in range(k)]
        [p.start() for p in ps]
        marks = []
        for ph in ('start', 'after insert', 'after update'): bar.wait(600); marks.append(ticks(node.pid)); print(ph, used(d))
        res = dict(q.get(timeout=600) for _ in ps); marks.append(ticks(node.pid)); print('after teach', used(d)); bar.wait(60)
        for i, name in enumerate(('insert', 'update')):
            w = max(r[i] for r in res.values())
            busy = sorted((marks[i + 1][t] - marks[i].get(t, 0) for t in marks[i + 1]), reverse=True)[:k + 1]
            print(f'{name}: {k} peers x {n}: {w:.3f} s, {n * k / w / 1e3:.0f} k updates/s total, busiest threads (10 ms ticks) {busy}')
        t, u = res[0][2], res[0][3]
        print(f'teach:  1 peer, {u} entries: {t:.3f} s, {u / t / 1e3:.0f} k entries/s')
    finally:
        node.terminate(); node.wait()

if __name__ == '__main__': main()
