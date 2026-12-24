// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Early data on one endpoint, without a socket: a quinn client, and a clock the test moves.

use super::*;
use crate::config::QuicConfig;
use crate::fused::endpoint::{encode_long_header, Arc, LongPacketType, SocketAddr, QUIC_VERSION_1};
use crate::transport::{DatagramOutcome, QuicTransport};
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, NoneTokenStore};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

#[derive(Debug)]
struct Any;

impl ServerCertVerifier for Any {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn client_addr() -> SocketAddr {
    "127.0.0.1:55555".parse().unwrap()
}

fn server_addr() -> SocketAddr {
    "127.0.0.1:4433".parse().unwrap()
}

fn endpoint(opts: &str) -> FusedEndpoint {
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let cfg = alcyon_config::parse_config(&format!("frontend f\n  mode http\n  bind quic4@127.0.0.1:4433 ssl crt {crt} alpn h3 {opts}\n")).unwrap();
    let bind = alcyon_tls::tcp::from_bind_config(&cfg.frontends[0].binds[0]).unwrap();
    FusedEndpoint::new(QuicConfig::default(), bind, None).unwrap()
}

fn profile() -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = true;
    ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()))
}

struct Client {
    ep: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
}

impl Client {
    fn new(now: Instant, prof: &ClientConfig) -> Self {
        let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, conn) = ep.connect(now, prof.clone(), server_addr(), "localhost").unwrap();
        Self { ep, handle, conn }
    }

    fn sends(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let (mut all, mut out) = (Vec::new(), Vec::new());
        while let Some(t) = self.conn.poll_transmit(now, 1, &mut out) {
            all.push(out[..t.size].to_vec());
            out.clear();
        }
        all
    }

    fn receives(&mut self, now: Instant, d: &[u8]) {
        if let Some(DatagramEvent::ConnectionEvent(_, e)) = self.ep.handle(now, server_addr(), None, None, d.into(), &mut Vec::new()) {
            self.conn.handle_event(e);
        }
        while let Some(ev) = self.conn.poll_endpoint_events() {
            if let Some(ce) = self.ep.handle_event(self.handle, ev) {
                self.conn.handle_event(ce);
            }
        }
        while self.conn.poll().is_some() {}
    }
}

fn answers(now: Instant, s: &mut FusedEndpoint) -> Vec<Vec<u8>> {
    let (mut all, mut buf) = (Vec::new(), vec![0u8; 2048]);
    while let Some(t) = s.poll_transmit(now, &mut buf) {
        all.push(buf[..t.size].to_vec());
    }
    all
}

fn give(now: Instant, s: &mut FusedEndpoint, d: &[u8]) -> DatagramOutcome {
    s.handle_datagram(now, client_addr(), None, d).unwrap()
}

fn exchange(now: Instant, s: &mut FusedEndpoint, c: &mut Client) {
    for _ in 0..8 {
        for d in c.sends(now) {
            give(now, s, &d);
        }
        for d in answers(now, s) {
            c.receives(now, &d);
        }
    }
}

/// A client's first connection: it leaves with a ticket and an address token.
fn warm(now: Instant, s: &mut FusedEndpoint, prof: &ClientConfig) {
    let mut c = Client::new(now, prof);
    exchange(now, s, &mut c);
    assert!(!c.conn.is_handshaking());
    let h = events(s).iter().find_map(|e| if let TransportEvent::HandshakeComplete { conn, .. } = e { Some(*conn) } else { None }).unwrap();
    s.remove_connection(h, 0, Vec::new());
    events(s);
}

fn events(s: &mut FusedEndpoint) -> Vec<TransportEvent> {
    std::iter::from_fn(|| s.poll_event()).collect()
}

/// A resumed connection whose first flight, with `len` bytes on a stream, the server read.
fn early(now: Instant, s: &mut FusedEndpoint, prof: &ClientConfig, len: usize) -> (Client, ConnHandle, bool) {
    let mut c = Client::new(now, prof);
    assert!(c.conn.has_0rtt());
    let id = c.conn.streams().open(Dir::Bi).unwrap();
    assert_eq!(c.conn.send_stream(id).write(&vec![b'x'; len]).unwrap(), len);
    for d in c.sends(now) {
        give(now, s, &d);
    }
    let (h, serve) = events(s).iter().find_map(|e| if let TransportEvent::EarlyData { conn, serve, .. } = e { Some((*conn, *serve)) } else { None }).expect("early data accepted");
    (c, h, serve)
}

/// A 0-RTT packet of the connection `h` made with its own keys, as its client would.
fn forge(s: &FusedEndpoint, h: ConnHandle, pn: u64, payload: &[u8]) -> Vec<u8> {
    let c = s.conn_ref(h).unwrap();
    let keys = c.early.as_ref().unwrap().keys.as_ref().unwrap();
    let mut out = vec![0u8; payload.len() + 100];
    let (hdr, pn_off) = encode_long_header(LongPacketType::ZeroRtt, QUIC_VERSION_1, c.scid.as_bytes(), c.dcid.as_bytes(), &[], pn, 4, payload.len() + 16, &mut out).unwrap();
    out[hdr..hdr + payload.len()].copy_from_slice(payload);
    let n = seal_in_place(keys.header.as_ref(), keys.packet.as_ref(), &mut out, pn_off, 4, pn, payload.len()).unwrap();
    out.truncate(n);
    out
}

/// RFC 9000 12.4: these frames in a 0-RTT packet are a `PROTOCOL_VIOLATION`, said in a packet
/// the client can read before it has an answer.
#[test]
fn frames_a_0rtt_packet_cannot_carry_close_the_connection() {
    let now = Instant::now();
    let mut s = endpoint("allow-0rtt");
    let prof = profile();
    for (name, payload) in [
        ("ACK", &[0x02, 0, 0, 0, 0][..]),
        ("CRYPTO", &[0x06, 0, 1, b'x'][..]),
        ("NEW_TOKEN", &[0x07, 1, b'x', 0][..]),
        ("RETIRE_CONNECTION_ID", &[0x19, 0, 0, 0][..]),
        ("PATH_RESPONSE", &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0][..]),
        ("HANDSHAKE_DONE", &[0x1e, 0, 0, 0][..]),
    ] {
        warm(now, &mut s, &prof);
        let (_c, h, _) = early(now, &mut s, &prof, 100);
        let ok = forge(&s, h, 50, &[0x01, 0, 0, 0]);
        assert_eq!(give(now, &mut s, &ok), DatagramOutcome::Accepted);
        assert!(s.conn_ref(h).unwrap().closing.is_none(), "PING");
        let bad = forge(&s, h, 51, payload);
        give(now, &mut s, &bad);
        assert_eq!(s.conn_ref(h).unwrap().closing.as_ref().map(|c| c.error_code), Some(ERR_PROTOCOL_VIOLATION), "{name}");
        let last = answers(now, &mut s).pop().unwrap();
        assert_eq!(last[0] & 0xf0, 0xc0, "{name}: an Initial packet");
        assert!(s.conn_ref(h).is_none());
        events(&mut s);
    }
}

/// An application's close before the client's answer says so without its code (RFC 9000 10.2.3).
#[test]
fn an_early_application_close_goes_in_an_initial_packet() {
    let now = Instant::now();
    let mut s = endpoint("allow-0rtt");
    let prof = profile();
    warm(now, &mut s, &prof);
    let (mut c, h, _) = early(now, &mut s, &prof, 100);
    s.close_connection(h, 0x0102, b"secret");
    for d in answers(now, &mut s) {
        c.receives(now, &d);
    }
    assert!(c.conn.is_closed() || c.conn.is_drained(), "the client understood it");
}

/// Packets without a `ClientHello` cost a bounded number of buffers, for a bounded time.
#[test]
fn packets_that_wait_for_a_client_hello_are_bounded() {
    let now = Instant::now();
    let packet = |cid: u8, len: usize| {
        let mut out = vec![0u8; len + 100];
        let (hdr, _) = encode_long_header(LongPacketType::ZeroRtt, QUIC_VERSION_1, &[cid; 8], &[9; 8], &[], 0, 4, len, &mut out).unwrap();
        out.truncate(hdr + len);
        out
    };
    let held = |s: &FusedEndpoint| s.early.as_ref().map(|e| e.held.len());
    let mut s = endpoint("allow-0rtt");
    for _ in 0..100 {
        give(now, &mut s, &packet(1, 1000));
    }
    assert_eq!(held(&s), Some(MAX_HELD_PER_CID));
    assert_eq!(give(now, &mut s, &packet(2, 4000)), DatagramOutcome::Ignored);
    for cid in 0..200 {
        give(now, &mut s, &packet(cid, 1000));
    }
    assert_eq!(held(&s), Some(MAX_HELD));
    assert_eq!(s.early.as_ref().unwrap().held.back().unwrap().dcid.as_bytes(), [199; 8], "the oldest went");
    s.handle_timeout(now + HELD_FOR);
    assert_eq!(held(&s), Some(0));
    // A stopping endpoint takes no new connection, so it waits for none.
    s.stop_accepting();
    assert_eq!(give(now, &mut s, &packet(1, 1000)), DatagramOutcome::Ignored);
    // Nor does one whose bind takes no early data.
    let mut s = endpoint("");
    assert_eq!(give(now, &mut s, &packet(1, 1000)), DatagramOutcome::Ignored);
    assert_eq!(held(&s), None);
}

/// Packets held for one client's `ClientHello` stay held when another's comes, and a `Retry`
/// from a client is nothing.
#[test]
fn held_packets_wait_for_their_own_client() {
    let now = Instant::now();
    let mut s = endpoint("allow-0rtt");
    let prof = profile();
    warm(now, &mut s, &prof);
    let mut p = vec![0u8; 200];
    let (hdr, _) = encode_long_header(LongPacketType::ZeroRtt, QUIC_VERSION_1, &[7; 8], &[9; 8], &[], 0, 4, 100, &mut p).unwrap();
    p.truncate(hdr + 100);
    assert_eq!(give(now, &mut s, &p), DatagramOutcome::Accepted);
    p[0] |= 0x30;
    assert_eq!(give(now, &mut s, &p), DatagramOutcome::Ignored, "a Retry");
    // The second client's 0-RTT packets are first too: they are taken with its `ClientHello`.
    let mut c = Client::new(now, &prof);
    let id = c.conn.streams().open(Dir::Bi).unwrap();
    assert_eq!(c.conn.send_stream(id).write(&[b'x'; 3000]).unwrap(), 3000);
    let first = c.sends(now);
    assert!(first.len() > 1);
    for d in first.iter().rev() {
        give(now, &mut s, d);
    }
    let h = events(&mut s).iter().find_map(|e| if let TransportEvent::EarlyData { conn, .. } = e { Some(*conn) } else { None }).expect("accepted");
    assert!(s.conn_ref(h).unwrap().early.as_ref().unwrap().taken > 1000);
    let held: Vec<_> = s.early.as_ref().unwrap().held.iter().map(|p| p.dcid.as_bytes().to_vec()).collect();
    assert_eq!(held, [[7; 8]]);
}

/// Early data is decided once the whole `ClientHello` is read, and not at all when it is refused.
#[test]
fn early_data_waits_for_the_whole_client_hello() {
    let now = Instant::now();
    let mut s = endpoint("allow-0rtt");
    let with_alpn = |names: Vec<Vec<u8>>| {
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Any))
            .with_no_client_auth();
        tls.alpn_protocols = names;
        ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()))
    };
    // Two datagrams of it.
    let long = (0..12u8).map(|i| vec![b'a' + i; 200]).chain([b"h3".to_vec()]).collect();
    let mut c = Client::new(now, &with_alpn(long));
    let hello = c.sends(now);
    assert!(hello.len() > 1);
    give(now, &mut s, &hello[0]);
    let h = s.slots[0].live.as_ref().unwrap().handle;
    assert!(s.conn_ref(h).unwrap().early.is_none(), "not decided on a part");
    for d in &hello[1..] {
        give(now, &mut s, d);
    }
    assert!(s.conn_ref(h).unwrap().early.as_ref().unwrap().keys.is_none(), "none was offered");
    exchange(now, &mut s, &mut c);
    assert!(!c.conn.is_handshaking());

    let mut s = endpoint("allow-0rtt");
    let mut c = Client::new(now, &with_alpn(vec![b"nope".to_vec()]));
    for d in c.sends(now) {
        give(now, &mut s, &d);
    }
    let conn = s.slots[0].live.as_ref().unwrap();
    assert!(conn.closing.is_some() && conn.early.is_none());
}

/// RFC 9001 4.9.3: the keys outlive the handshake by three PTO, for packets that were late.
#[test]
fn the_keys_go_three_pto_after_the_handshake() {
    let now = Instant::now();
    let mut s = endpoint("allow-0rtt");
    let prof = profile();
    warm(now, &mut s, &prof);
    let (mut c, h, serve) = early(now, &mut s, &prof, 100);
    assert!(serve);
    assert!(!s.initial_dcids.is_empty());
    let late = [forge(&s, h, 60, &[0x01, 0, 0, 0]), forge(&s, h, 61, &[0x01, 0, 0, 0])];
    exchange(now, &mut s, &mut c);
    assert!(s.conn_ref(h).unwrap().handshake_complete);
    assert!(!s.initial_dcids.is_empty(), "the client's first connection ID is still known");
    assert_eq!(give(now, &mut s, &late[0]), DatagramOutcome::Accepted);
    let until = s.conn_ref(h).unwrap().early.as_ref().unwrap().until.unwrap();
    assert!(until > now && until < now + Duration::from_secs(5));
    s.handle_timeout(until);
    let e = s.conn_ref(h).unwrap().early.as_ref().unwrap();
    assert!(e.keys.is_none() && e.until.is_none());
    assert!(s.initial_dcids.is_empty());
    assert_eq!(give(until, &mut s, &late[1]), DatagramOutcome::Ignored);
}

/// RFC 9000 8.1: early data from an address no token proves is neither served nor kept without
/// limit, and draws at most three times what came.
#[test]
fn an_unproved_address_gets_little() {
    let now = Instant::now();
    let mut s = endpoint("allow-0rtt");
    let prof = profile();
    warm(now, &mut s, &prof);
    let mut bare = prof.clone();
    bare.token_store(Arc::new(NoneTokenStore));
    let (_c, h, serve) = early(now, &mut s, &bare, 100);
    assert!(!serve);
    // Stream 4, from offset 0 on, in 1000 byte frames.
    let mut accepted = 0;
    for i in 0..200u32 {
        let mut f = vec![0x0e, 4];
        f.extend_from_slice(&((i * 1000) | 0x8000_0000).to_be_bytes());
        f.extend_from_slice(&(1000u16 | 0x4000).to_be_bytes());
        f.resize(f.len() + 1000, b'y');
        let p = forge(&s, h, 100 + u64::from(i), &f);
        if give(now, &mut s, &p) == DatagramOutcome::Accepted {
            accepted += p.len();
        }
    }
    assert!(accepted <= MAX_UNPROVED && accepted > MAX_UNPROVED - 4000, "{accepted}");
    let mut t = now;
    let mut sent = 0;
    for _ in 0..50 {
        sent += answers(t, &mut s).iter().map(Vec::len).sum::<usize>();
        t += Duration::from_millis(300);
        s.handle_timeout(t);
    }
    let c = s.conn_ref(h).unwrap();
    assert!(!c.address_validated);
    assert_eq!(sent as u64, c.bytes_sent);
    assert!(c.bytes_sent <= 3 * c.bytes_received, "{} for {}", c.bytes_sent, c.bytes_received);
    // A small flight, its answers lost: three times that.
    let (_c, h, _) = {
        warm(now, &mut s, &prof);
        let mut bare = prof.clone();
        bare.token_store(Arc::new(NoneTokenStore));
        early(now, &mut s, &bare, 100)
    };
    let mut t = now;
    for _ in 0..50 {
        answers(t, &mut s);
        t += Duration::from_millis(300);
        s.handle_timeout(t);
    }
    let c = s.conn_ref(h).unwrap();
    assert!(c.bytes_received < 3000 && c.bytes_sent <= 3 * c.bytes_received, "{} for {}", c.bytes_sent, c.bytes_received);
}

/// The token names an address, for a week; anything else proves nothing and is no error.
#[test]
fn address_tokens() {
    let now = Instant::now();
    let (ip, other): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
    let t = seal_token(now, ip).unwrap();
    assert!(opens_token(now, ip, &t));
    assert!(!opens_token(now, other, &t));
    assert!(opens_token(now + Duration::from_secs(TOKEN_LIFE), ip, &t));
    assert!(!opens_token(now + Duration::from_secs(TOKEN_LIFE + 2), ip, &t));
    assert_ne!(t, seal_token(now, ip).unwrap(), "two tokens cannot be linked");
    let mut bad = t;
    bad[20] ^= 1;
    assert!(!opens_token(now, ip, &bad));
    assert!(!opens_token(now, ip, &t[1..]));

    // An Initial with a token of another process: served as one without.
    let mut s = endpoint("allow-0rtt");
    let prof = profile();
    warm(now, &mut s, &prof);
    let mut other = endpoint("");
    let mut c = Client::new(now, &prof);
    exchange(now, &mut other, &mut c);
    assert!(!c.conn.is_handshaking(), "the token of another endpoint does not lose the Initial");
}

/// A lost `NEW_TOKEN` is sent again; a bind without early data sends none.
#[test]
fn a_lost_token_is_sent_again() {
    let now = Instant::now();
    let mut s = endpoint("allow-0rtt");
    let mut c = Client::new(now, &profile());
    exchange(now, &mut s, &mut c);
    let h = events(&mut s).iter().find_map(|e| if let TransportEvent::HandshakeComplete { conn, .. } = e { Some(*conn) } else { None }).unwrap();
    let conn = s.conn_mut(h).unwrap();
    assert!(!conn.early.as_ref().unwrap().token_due);
    let mut pkt = SentPacket::new(1, now, 80, true, true);
    pkt.ctrl_flags = CTRL_NEW_TOKEN;
    super::super::requeue_lost_packets(conn, 2, &[pkt], None, 3);
    assert!(conn.has_pending_tx());
    assert_eq!(answers(now, &mut s).len(), 1);
    assert!(!s.conn_ref(h).unwrap().has_pending_tx());
    // It waits for room in the congestion window, as any packet that is not an ACK.
    let conn = s.conn_mut(h).unwrap();
    conn.early.as_mut().unwrap().token_due = true;
    let was = std::mem::replace(&mut conn.recovery.cc.bytes_in_flight, conn.recovery.cc.cwnd - 63);
    assert!(answers(now, &mut s).is_empty());
    let conn = s.conn_mut(h).unwrap();
    assert!(super::token_packet(conn, now, &mut [0; 1500]).is_none() && conn.early.as_ref().unwrap().token_due);
    conn.recovery.cc.bytes_in_flight = was;
    assert_eq!(answers(now, &mut s).len(), 1);

    let mut s = endpoint("");
    let mut c = Client::new(now, &profile());
    exchange(now, &mut s, &mut c);
    assert!(!c.conn.is_handshaking());
    assert!(s.early.is_none() && s.slots[0].live.as_ref().unwrap().early.is_none());
    // The TLS session's facts are there with or without the keyword, once.
    let h = s.slots[0].live.as_ref().unwrap().handle;
    let facts = s.tls_facts(h).unwrap();
    assert!(!facts.early_rcvd && !facts.early_pending);
    assert!(s.tls_facts(h).is_none());
}
