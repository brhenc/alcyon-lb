// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The fake UDP/TCP nameserver shared by the resolver tests: one zone per name, changed
//! while Alcyon runs, every query logged with its time, type and id.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// What the fake nameserver answers for a name.
#[derive(Clone, Debug)]
pub enum Zone {
    A(Vec<Ipv4Addr>),
    Nx,
    Refused,
    ServFail,
    /// NOERROR, no answer.
    NoData,
    /// No reply at all.
    Silent,
    /// TC over UDP (header and question only), the full answer over TCP.
    Truncated(Vec<Ipv4Addr>),
    /// TC on both transports.
    AlwaysTruncated,
    /// TC over UDP, then over TCP a frame of one byte (shorter than a DNS header id).
    ShortTcpFrame,
    /// This many A records (10.x.y.z), whatever the transport.
    Many(usize),
    /// One AAAA record, whatever the type asked.
    Aaaa(std::net::Ipv6Addr),
    /// A records to an A query, AAAA records to an AAAA query (T489); either may be empty
    /// (NODATA).
    Dual(Vec<Ipv4Addr>, Vec<std::net::Ipv6Addr>),
    /// SRV records `(priority, weight, port, target)` and additional A records
    /// `(owner, address)` (T487); an SRV query only, NODATA for the others.
    Srv(Vec<(u16, u16, u16, String)>, Vec<(String, Ipv4Addr)>),
    /// An SRV record of the name asked (to `t1.test:80`), then this A record to an A query:
    /// an answer record that is no address.
    SrvThenA(Ipv4Addr),
}

/// An SRV zone whose additional records are the targets' addresses (`ar`) or none.
pub fn srv_zone(recs: &[(u16, u16, &str, Option<[u8; 4]>)]) -> Zone {
    Zone::Srv(
        recs.iter().map(|&(w, p, t, _)| (10, w, p, t.to_string())).collect(),
        recs.iter().filter_map(|&(_, _, t, ip)| ip.map(|ip| (t.to_string(), Ipv4Addr::from(ip)))).collect(),
    )
}

/// `name` in DNS wire form, uncompressed.
pub fn wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for l in name.split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(l.len()).expect("label"));
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    out
}

/// One query the fake nameserver saw.
#[derive(Clone, Debug)]
pub struct Query {
    pub at: Instant,
    pub qtype: u16,
    pub name: String,
    pub id: u16,
    /// Asked over TCP.
    pub tcp: bool,
    /// The OPT record's payload size, 0 without one.
    pub edns: u16,
}

pub struct FakeDns {
    pub addr: SocketAddr,
    zone: Arc<Mutex<HashMap<String, Zone>>>,
    log: Arc<Mutex<Vec<Query>>>,
    stop: Arc<AtomicBool>,
    /// TCP connections accepted.
    pub tcp_conns: Arc<AtomicUsize>,
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn base_zone() -> HashMap<String, Zone> {
    let a = |v: &[[u8; 4]]| Zone::A(v.iter().map(|o| Ipv4Addr::from(*o)).collect());
    HashMap::from([
        ("a1.test".to_string(), a(&[[10, 0, 0, 1]])),
        ("multi.test".to_string(), a(&[[10, 0, 0, 1], [10, 0, 0, 2], [10, 0, 0, 3]])),
        ("be.test".to_string(), a(&[[127, 0, 0, 1]])),
        ("nx.test".to_string(), Zone::Nx),
    ])
}

impl FakeDns {
    #[allow(clippy::many_single_char_names)]
    pub fn start() -> Self {
        // The same port over UDP and TCP.
        let (sock, tcp) = loop {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("bind the fake nameserver");
            if let Ok(t) = TcpListener::bind(sock.local_addr().expect("addr")) {
                break (sock, t);
            }
        };
        sock.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
        tcp.set_nonblocking(true).expect("nonblocking");
        let addr = sock.local_addr().expect("addr");
        let zone = Arc::new(Mutex::new(base_zone()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let tcp_conns = Arc::new(AtomicUsize::new(0));
        let (z, l, s) = (Arc::clone(&zone), Arc::clone(&log), Arc::clone(&stop));
        thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while !s.load(Ordering::Relaxed) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
                let Some((q, qend)) = parse_query(&buf[..n], false) else { continue };
                let answer = z.lock().expect("zone").get(&q.name).cloned().unwrap_or(Zone::Nx);
                l.lock().expect("log").push(q.clone());
                if let Some(reply) = build_reply(&buf[..qend], &answer, false) {
                    let _ = sock.send_to(&reply, from);
                }
            }
        });
        let (z, l, s, c) = (Arc::clone(&zone), Arc::clone(&log), Arc::clone(&stop), Arc::clone(&tcp_conns));
        thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                let Ok((mut conn, _)) = tcp.accept() else {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                c.fetch_add(1, Ordering::Relaxed);
                let (z, l, s) = (Arc::clone(&z), Arc::clone(&l), Arc::clone(&s));
                thread::spawn(move || {
                    conn.set_nonblocking(false).expect("blocking");
                    conn.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
                    while !s.load(Ordering::Relaxed) {
                        let mut len = [0u8; 2];
                        match conn.read_exact(&mut len) {
                            Ok(()) => {}
                            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                            Err(_) => return,
                        }
                        let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
                        conn.set_read_timeout(None).expect("timeout");
                        if conn.read_exact(&mut msg).is_err() {
                            return;
                        }
                        conn.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
                        let Some((q, qend)) = parse_query(&msg, true) else { continue };
                        let answer = z.lock().expect("zone").get(&q.name).cloned().unwrap_or(Zone::Nx);
                        l.lock().expect("log").push(q);
                        if let Some(reply) = build_reply(&msg[..qend], &answer, true) {
                            let mut out = u16::try_from(reply.len()).expect("size").to_be_bytes().to_vec();
                            out.extend_from_slice(&reply);
                            if conn.write_all(&out).is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Self { addr, zone, log, stop, tcp_conns }
    }

    pub fn set(&self, name: &str, z: Zone) {
        self.zone.lock().expect("zone").insert(name.to_string(), z);
    }

    pub fn queries(&self) -> Vec<Query> {
        self.log.lock().expect("log").clone()
    }
}

/// The question of a query, and where it ends.
pub fn parse_query(b: &[u8], tcp: bool) -> Option<(Query, usize)> {
    if b.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([b[0], b[1]]);
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*b.get(i)?);
        i += 1;
        if len == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(b.get(i..i + len)?).to_ascii_lowercase());
        i += len;
    }
    let qtype = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]);
    let qend = i + 4;
    // The OPT record follows the question: root name, type 41, then the payload size.
    let edns = match b.get(qend..qend + 5) {
        Some([0, 0, 41, hi, lo]) => u16::from_be_bytes([*hi, *lo]),
        _ => 0,
    };
    Some((Query { at: Instant::now(), qtype, name: labels.join("."), id, tcp, edns }, qend))
}

pub fn build_reply(question: &[u8], z: &Zone, tcp: bool) -> Option<Vec<u8>> {
    let truncated = match z {
        Zone::Truncated(_) | Zone::ShortTcpFrame => !tcp,
        Zone::AlwaysTruncated => true,
        _ => false,
    };
    if matches!(z, Zone::ShortTcpFrame) && tcp {
        return Some(vec![0xff]);
    }
    let rcode = match z {
        Zone::Silent => return None,
        Zone::Nx => 3,
        Zone::Refused => 5,
        Zone::ServFail => 2,
        Zone::A(_) | Zone::NoData | Zone::Truncated(_) | Zone::AlwaysTruncated | Zone::ShortTcpFrame | Zone::Many(_) | Zone::Aaaa(_) | Zone::Dual(..) | Zone::Srv(..) | Zone::SrvThenA(_) => 0,
    };
    let many: Vec<Ipv4Addr>;
    let ips: &[Ipv4Addr] = match z {
        Zone::A(v) => v,
        Zone::Truncated(v) if tcp => v,
        Zone::Dual(v, _) => v,
        Zone::Many(n) => {
            many = (0..*n).map(|i| Ipv4Addr::new(10, u8::try_from(i >> 16).expect("octet"), u8::try_from((i >> 8) & 255).expect("octet"), u8::try_from(i & 255).expect("octet"))).collect();
            &many
        }
        _ => &[],
    };
    let qtype = u16::from_be_bytes([question[question.len() - 4], question[question.len() - 3]]);
    // An A query is answered with the A records; an AAAA one with nothing (NODATA).
    let ips = if qtype == 1 { ips } else { &[] };
    let v6: Vec<std::net::Ipv6Addr> = match z {
        Zone::Aaaa(v6) => vec![*v6],
        Zone::Dual(_, v6) if qtype == 28 => v6.clone(),
        _ => Vec::new(),
    };
    if let Zone::Srv(recs, ar) = z {
        let (recs, ar): (&[_], &[_]) = if qtype == 33 { (recs, ar) } else { (&[], &[]) };
        let mut r = Vec::with_capacity(512);
        r.extend_from_slice(&question[..2]);
        r.extend_from_slice(&[0x81, 0x80, 0, 1]);
        r.extend_from_slice(&u16::try_from(recs.len()).expect("count").to_be_bytes());
        r.extend_from_slice(&[0, 0]);
        r.extend_from_slice(&u16::try_from(ar.len()).expect("count").to_be_bytes());
        r.extend_from_slice(&question[12..]);
        for (prio, weight, port, target) in recs {
            let t = wire_name(target);
            r.extend_from_slice(&[0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 1, 0x2c]);
            r.extend_from_slice(&u16::try_from(6 + t.len()).expect("len").to_be_bytes());
            for v in [prio, weight, port] {
                r.extend_from_slice(&v.to_be_bytes());
            }
            r.extend_from_slice(&t);
        }
        for (owner, ip) in ar {
            r.extend_from_slice(&wire_name(owner));
            r.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
            r.extend_from_slice(&ip.octets());
        }
        return Some(r);
    }
    if let Zone::SrvThenA(ip) = z {
        let t = wire_name("t1.test");
        let mut r = Vec::with_capacity(512);
        r.extend_from_slice(&question[..2]);
        r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, if qtype == 1 { 2 } else { 1 }, 0, 0, 0, 0]);
        r.extend_from_slice(&question[12..]);
        r.extend_from_slice(&[0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 1, 0x2c]);
        r.extend_from_slice(&u16::try_from(6 + t.len()).expect("len").to_be_bytes());
        r.extend_from_slice(&[0, 10, 0, 10, 0, 80]);
        r.extend_from_slice(&t);
        if qtype == 1 {
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
            r.extend_from_slice(&ip.octets());
        }
        return Some(r);
    }
    let mut r = Vec::with_capacity(512);
    r.extend_from_slice(&question[..2]);
    r.extend_from_slice(&[0x81 | if truncated { 2 } else { 0 }, 0x80 | rcode, 0, 1]);
    r.extend_from_slice(&u16::try_from(ips.len() + v6.len()).expect("count").to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(&question[12..]);
    for ip in ips {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
        r.extend_from_slice(&ip.octets());
    }
    for v6 in v6 {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 1, 0x2c, 0, 16]);
        r.extend_from_slice(&v6.octets());
    }
    Some(r)
}

