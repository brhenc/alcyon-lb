import socket,time,struct
def enc(v):
    if v<240: return bytes([v])
    o=[(v&255)|240]; v=(v-240)>>4
    while v>=128: o.append((v&255)|128); v=(v-128)>>7
    o.append(v); return bytes(o)
def msg(t,d): return bytes([10,t])+enc(len(d))+d
def cli(c):
    s=socket.socket(socket.AF_UNIX); s.connect('/tmp/peers-probe.sock'); s.sendall(c.encode()+b'\n'); o=b''
    while (x:=s.recv(65536)): o+=x
    return o.decode()
def conn(hello):
    s=socket.create_connection(('127.0.0.1',53101)); s.settimeout(1.0); s.sendall(hello.encode()); return s
def rd(s,t=0.6):
    s.settimeout(t); o=b''
    try:
        while True:
            x=s.recv(65536)
            if not x: return o,'CLOSED'
            o+=x
    except socket.timeout: return o,'open'
    except OSError as e: return o,repr(e)
# table A defines: gpc0 bit?, taken from A's own definition below
print('1 extra tokens on line 3'); b=conn('HAProxyS 2.1\nA\nB 1234 1 lanes=8 x=y\n'); r=rd(b); print(r)
print('2 wrong host'); w=conn('HAProxyS 2.1\nA2\nB 1 1\n'); print(rd(w))
print('3 unknown control 0x40, 0xC0+payload, unknown class 0x20'); b.sendall(b'\x00\x40'+b'\x00\xc0'+enc(5)+b'hello'+b'\x20\x01'+b'\x20\x81'+enc(3)+b'abc'); print(rd(b))
def define(tid): return msg(0x82, enc(tid)+enc(2)+b'/t'+enc(6)+enc(33)+enc(BITS)+enc(600000))

BITS=0x204
def upd(uid,k,gpc,req): 
    d=struct.pack('>I',uid)+enc(len(k))+k+enc(gpc)+enc(req); return msg(0x80,d)
def inc(k,gpc,req): return msg(0x81,enc(len(k))+k+enc(gpc)+enc(req))
import re
def acks(d): return [(a[0][0],int.from_bytes(a[1],'big')) for a in re.findall(rb'\x0a\x84\x05(.)(....)',d,re.S)]
def show(): return [l for l in cli('show table mp/t').splitlines() if 'key=' in l]
b.sendall(b'\x00\x01'); print('3b resync-finished',rd(b))
print('4 session-local ids starting at 7, then inc'); b.sendall(define(5)+upd(7,b'/k1',1,11)+inc(b'/k2',2,22)); r=rd(b); print(r,acks(r[0])); print(show())
print('5 same table under a second id 6, own id space 1000'); b.sendall(define(6)+upd(1000,b'/k3',3,33)); r=rd(b); print(acks(r[0]))
print('  switch back to id 5, update 9'); b.sendall(msg(0x83,enc(5))+upd(9,b'/k4',4,44)); r=rd(b); print(r); print(show())
print('6 ids going backwards'); b.sendall(define(5)+upd(3,b'/k5',5,55)); r=rd(b); print(acks(r[0]),show()[-1:])
print('7 local update at A reaches B'); 
import urllib.request; urllib.request.urlopen('http://127.0.0.1:53102/loc').read(); print(rd(b))
print('8 peer C too: threads of both sessions'); c=conn('HAProxyS 2.1\nA\nC 1234 1\n'); print(rd(c,0.4))
sa=cli('show sess all'); print([l.strip()[:170] for l in sa.splitlines() if re.search('tid=|frontend=mp|task=',l)][:12])
print('9 second session as B'); b2=conn('HAProxyS 2.1\nA\nB 1235 1\n'); print('new',rd(b2,0.4)); print('old',rd(b,0.4))
print([l for l in cli('show peers').splitlines() if 'id=' in l or 'last_acked' in l])
