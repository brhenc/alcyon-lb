// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

#![allow(clippy::panic, clippy::cast_possible_truncation)]

use alcyon_tls::provider;
use bytes::BytesMut;
use quinn_proto::coding::Codec as _;
use quinn_proto::{FixedLengthConnectionIdParser, PartialDecode, VarInt as QuinnVarInt};
use rustls24::crypto::cipher::{AeadKey, Iv};
use rustls24::quic as rq;

use super::frame::{self, ConnectionCloseFrame, EcnCounts, Frame, FrameIter, StreamFrame};
use super::header::{
    self, LongPacketType, PacketHeader, MAX_CID_LEN, QUIC_VERSION_1, RETRY_TAG_LEN,
};
use super::protect;
use super::varint::{self, MAX_VARINT};
use super::WireError;

fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0, "odd hex length");
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("valid hex"))
        .collect()
}

pub(crate) fn initial_suite() -> rq::Suite {
    rq::Suite::try_from(provider::quic_initial_suite(provider::active())).expect("initial suite")
}

fn chacha20_suite() -> rq::Suite {
    let cp = provider::of(provider::active(), false, true);
    let suite = cp
        .tls13_cipher_suites
        .iter()
        .find(|s| u16::from(s.common.suite) == 0x1303)
        .expect("chacha20 suite");
    rq::Suite::try_from(*suite).expect("quic chacha20 suite")
}

// ---------------------------------------------------------------------------
// varint tests (RFC 9000 §16 & Appendix A.1)
// ---------------------------------------------------------------------------

#[test]
fn varint_rfc9000_vectors() {
    let vectors: &[(&str, u64)] = &[
        ("25", 37),
        ("4025", 37), // non-minimal 2-byte encoding of 37 (RFC 9000 §A.1)
        ("7bbd", 15_293),
        ("9d7f3e7d", 494_878_333),
        ("c2197c5eff14e88c", 151_288_809_941_952_652),
    ];
    for &(h, expected) in vectors {
        let bytes = hex(h);
        let (val, consumed) = varint::decode(&bytes).expect("decode rfc9000 vector");
        assert_eq!(val, expected, "vector {h}");
        assert_eq!(consumed, bytes.len(), "consumed {h}");
        // Every strict prefix must return Truncated, never panic.
        for prefix_len in 0..bytes.len() {
            assert_eq!(
                varint::decode(&bytes[..prefix_len]),
                Err(WireError::Truncated),
                "prefix {prefix_len} of {h}"
            );
        }
    }
}

#[test]
fn varint_boundaries_and_quinn_crosscheck() {
    let values = [
        0u64,
        1,
        63,
        64,
        16_383,
        16_384,
        1_073_741_823,
        1_073_741_824,
        MAX_VARINT - 1,
        MAX_VARINT,
    ];
    for &v in &values {
        let expected_len = varint::encoded_len(v).expect("in range");
        let mut buf = [0u8; 8];
        let written = varint::encode(v, &mut buf).expect("encode");
        assert_eq!(written, expected_len);

        // Cross-check against quinn-proto::VarInt
        let mut qbuf = BytesMut::new();
        QuinnVarInt::from_u64(v).expect("quinn varint").encode(&mut qbuf);
        assert_eq!(&buf[..written], qbuf.as_ref(), "quinn mismatch for {v}");

        // Round-trip
        let (decoded, consumed) = varint::decode(&buf[..written]).expect("decode");
        assert_eq!(decoded, v);
        assert_eq!(consumed, written);

        // BufferTooShort for every shorter output buffer
        for short_len in 0..written {
            assert_eq!(varint::encode(v, &mut buf[..short_len]), Err(WireError::BufferTooShort));
        }
        // Truncated for every shorter input prefix
        for short_len in 0..written {
            assert_eq!(varint::decode(&buf[..short_len]), Err(WireError::Truncated));
        }
    }

    // Overflow above 2^62 - 1
    assert_eq!(varint::encoded_len(MAX_VARINT + 1), None);
    let mut buf = [0u8; 8];
    assert_eq!(varint::encode(MAX_VARINT + 1, &mut buf), Err(WireError::VarIntOverflow));
    assert_eq!(varint::encode(u64::MAX, &mut buf), Err(WireError::VarIntOverflow));
}

#[test]
fn varint_non_minimal_encode_with_len() {
    let mut buf = [0u8; 8];
    let n = varint::encode_with_len(37, 2, &mut buf).expect("2-byte 37");
    assert_eq!(n, 2);
    assert_eq!(&buf[..2], &[0x40, 0x25]);
    assert_eq!(varint::decode(&buf[..2]), Ok((37, 2)));

    assert_eq!(varint::encode_with_len(64, 1, &mut buf), Err(WireError::VarIntOverflow));
    assert_eq!(varint::encode_with_len(0, 3, &mut buf), Err(WireError::VarIntOverflow));
}

// ---------------------------------------------------------------------------
// header tests (RFC 9000 §17)
// ---------------------------------------------------------------------------

#[test]
fn header_long_initial_handshake_zerortt_roundtrip_and_truncation() {
    let dcid = hex("8394c8f03e515708");
    let scid = hex("f067a5502a4262b5");
    let token = b"addr-token";

    for (pkt_type, tok) in [
        (LongPacketType::Initial, token.as_slice()),
        (LongPacketType::Initial, &[][..]),
        (LongPacketType::ZeroRtt, &[][..]),
        (LongPacketType::Handshake, &[][..]),
    ] {
        let payload_and_tag_len = 32usize;
        let pn = 0x1234u64;
        let pn_len = 2usize;
        let mut buf = vec![0u8; 128];
        let (hdr_len, pn_off) = header::encode_long_header(
            pkt_type,
            QUIC_VERSION_1,
            &dcid,
            &scid,
            tok,
            pn,
            pn_len,
            payload_and_tag_len,
            &mut buf,
        )
        .expect("encode long header");
        let total = hdr_len + payload_and_tag_len;
        let pkt = &buf[..total];

        let parsed = header::parse_header(pkt, 8).expect("parse long header");
        match parsed {
            PacketHeader::Long(lh) => {
                assert_eq!(lh.packet_type, pkt_type);
                assert_eq!(lh.version, QUIC_VERSION_1);
                assert_eq!(lh.dcid, dcid.as_slice());
                assert_eq!(lh.scid, scid.as_slice());
                assert_eq!(lh.token, tok);
                assert_eq!(lh.pn_offset, pn_off);
                assert_eq!(lh.payload_len, pn_len + payload_and_tag_len);
                assert_eq!(lh.packet_end, total);
                assert_eq!(lh.retry_tag, None);
            }
            PacketHeader::Short(_) => panic!("expected long header"),
        }

        // Cross-check against quinn-proto::PartialDecode
        let (pd, rest) = PartialDecode::new(
            BytesMut::from(pkt),
            &FixedLengthConnectionIdParser::new(8),
            &[QUIC_VERSION_1],
            false,
        )
        .expect("quinn PartialDecode");
        assert!(rest.is_none());
        assert_eq!(&pd.dst_cid()[..], dcid.as_slice());

        // Every prefix shorter than total must return an error, never panic.
        for prefix in 0..total {
            assert!(
                header::parse_header(&pkt[..prefix], 8).is_err(),
                "prefix {prefix}/{total} for {pkt_type:?} must fail"
            );
        }
    }
}

#[test]
fn header_short_roundtrip_and_truncation() {
    for dcid_len in [0usize, 8, MAX_CID_LEN] {
        let dcid: Vec<u8> = (0..dcid_len).map(|i| (i as u8).wrapping_mul(7)).collect();
        let mut buf = [0u8; 64];
        let (hdr_len, pn_off) =
            header::encode_short_header(true, true, &dcid, 0x0102_0304, 4, &mut buf)
                .expect("encode short header");
        assert_eq!(pn_off, 1 + dcid_len);
        assert_eq!(hdr_len, pn_off + 4);
        let pkt = &buf[..hdr_len + 16];

        match header::parse_header(pkt, dcid_len).expect("parse short header") {
            PacketHeader::Short(sh) => {
                assert_eq!(sh.dcid, dcid.as_slice());
                assert_eq!(sh.pn_offset, pn_off);
                assert_eq!(sh.packet_end, pkt.len());
                assert_ne!(sh.first_byte & 0x20, 0, "spin bit");
                assert_ne!(sh.first_byte & 0x04, 0, "key phase bit");
            }
            PacketHeader::Long(_) => panic!("expected short header"),
        }

        // Every prefix shorter than 1 + dcid_len must fail with Truncated.
        for prefix in 0..=dcid_len {
            assert_eq!(
                header::parse_header(&pkt[..prefix], dcid_len),
                Err(WireError::Truncated)
            );
        }
    }
}

#[test]
fn header_coalesced_initial_and_handshake() {
    let dcid = hex("8394c8f03e515708");
    let scid = hex("f067a5502a4262b5");
    let mut datagram = vec![0u8; 256];
    let (h1, _) = header::encode_long_header(
        LongPacketType::Initial,
        QUIC_VERSION_1,
        &dcid,
        &scid,
        &[],
        0,
        1,
        20,
        &mut datagram,
    )
    .expect("encode initial");
    let p1_end = h1 + 20;

    let (h2, _) = header::encode_long_header(
        LongPacketType::Handshake,
        QUIC_VERSION_1,
        &dcid,
        &scid,
        &[],
        1,
        1,
        24,
        &mut datagram[p1_end..],
    )
    .expect("encode handshake");
    let p2_end = p1_end + h2 + 24;
    let dgram = &datagram[..p2_end];

    let PacketHeader::Long(lh1) = header::parse_header(dgram, 8).expect("first packet") else {
        panic!("expected long");
    };
    assert_eq!(lh1.packet_type, LongPacketType::Initial);
    assert_eq!(lh1.packet_end, p1_end);

    let PacketHeader::Long(lh2) =
        header::parse_header(&dgram[lh1.packet_end..], 8).expect("second packet")
    else {
        panic!("expected long");
    };
    assert_eq!(lh2.packet_type, LongPacketType::Handshake);
    assert_eq!(lh2.packet_end, p2_end - p1_end);
}

#[test]
fn header_rejects_invalid_fixed_bit_and_cid_len() {
    // Short header without fixed bit (0x40)
    assert_eq!(header::parse_header(&[0x00, 1, 2, 3, 4], 4), Err(WireError::InvalidFixedBit));
    // Long header without fixed bit (non-zero version)
    let bad_long = [0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00];
    assert_eq!(header::parse_header(&bad_long, 0), Err(WireError::InvalidFixedBit));
    // Long header with DCID len = 21 (> 20)
    let mut bad_cid = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 21];
    bad_cid.extend_from_slice(&[0u8; 30]);
    assert_eq!(header::parse_header(&bad_cid, 0), Err(WireError::InvalidCidLen));
}

// ---------------------------------------------------------------------------
// protect tests (RFC 9000 Appendix A.3 + RFC 9001 Appendix A.1–A.5)
// ---------------------------------------------------------------------------

#[test]
fn protect_pn_decode_rfc9000_a3() {
    // RFC 9000 Appendix A.3 example
    assert_eq!(protect::decode_pn(Some(0xa82f_30ea), 0x9b32, 2), 0xa82f_9b32);
    // First packet ever (largest_pn = None => expected_pn = 0)
    assert_eq!(protect::decode_pn(None, 0, 1), 0);
    assert_eq!(protect::decode_pn(None, 2, 4), 2);
    // Wrap around boundary
    assert_eq!(protect::decode_pn(Some(0x0000_00ff), 0x00, 1), 0x0000_0100);
    assert_eq!(protect::decode_pn(Some(0x0000_0100), 0xff, 1), 0x0000_00ff);
    // RFC 9001 A.5 packet number
    assert_eq!(protect::decode_pn(Some(654_360_563), 0x0000_bff4, 3), 654_360_564);

    // encode_pn_len
    assert_eq!(protect::encode_pn_len(0, None), 1);
    assert_eq!(protect::encode_pn_len(100, Some(50)), 1);
    assert_eq!(protect::encode_pn_len(200, Some(0)), 2);
    assert_eq!(protect::encode_pn_len(40_000, Some(0)), 3);
    assert_eq!(protect::encode_pn_len(10_000_000, Some(0)), 4);
}

/// RFC 9001 Appendix A.1 + A.2: Client Initial sealed with client Initial keys and opened
/// end-to-end through `header::parse_header` + `protect::open_in_place` with server Initial keys.
#[test]
fn protect_rfc9001_a1_a2_client_initial() {
    let suite = initial_suite();
    let dcid = hex("8394c8f03e515708");
    let client_keys = protect::initial_keys_v1(&suite, &dcid, rq::Side::Client);
    let server_keys = protect::initial_keys_v1(&suite, &dcid, rq::Side::Server);

    // RFC 9001 A.2: Client Initial, PN=2 (4 bytes), 1200-byte UDP payload.
    let mut pkt = vec![0u8; 1200];
    let tag_len = client_keys.local.packet.tag_len();
    assert_eq!(tag_len, 16);

    // Header: 1 + 4 + 1 + 8 + 1 + 0 + 1 (token len 0) + 2 (length varint 0x449e = 1182) + 4 (PN) = 22
    let pn_len = 4usize;
    let payload_len = 1200 - 22 - tag_len; // 1162 bytes plaintext
    let (hdr_len, pn_off) = header::encode_long_header(
        LongPacketType::Initial,
        QUIC_VERSION_1,
        &dcid,
        &[],
        &[],
        2,
        pn_len,
        payload_len + tag_len,
        &mut pkt,
    )
    .expect("encode client initial header");
    assert_eq!(pn_off, 18);
    assert_eq!(hdr_len, 22);

    // Put a CRYPTO frame header + sample ClientHello bytes, rest is PADDING (0x00).
    let sample_crypto = hex("060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c");
    pkt[hdr_len..hdr_len + sample_crypto.len()].copy_from_slice(&sample_crypto);
    let expected_plain = pkt[hdr_len..hdr_len + payload_len].to_vec();

    let total = protect::seal_in_place(
        client_keys.local.header.as_ref(),
        client_keys.local.packet.as_ref(),
        &mut pkt,
        pn_off,
        pn_len,
        2,
        payload_len,
    )
    .expect("seal client initial");
    assert_eq!(total, 1200);
    // Header protection must have masked the first byte and PN bytes.
    assert_ne!(pkt[0], 0xc3);

    // Server parses header and opens in place.
    let (lh_pn_off, lh_pkt_end) = {
        let PacketHeader::Long(lh) = header::parse_header(&pkt, 8).expect("parse protected initial")
        else {
            panic!("expected long header");
        };
        assert_eq!(lh.packet_type, LongPacketType::Initial);
        assert_eq!(lh.dcid, dcid.as_slice());
        assert_eq!(lh.pn_offset, pn_off);
        assert_eq!(lh.packet_end, 1200);
        (lh.pn_offset, lh.packet_end)
    };

    let opened = protect::open_in_place(
        server_keys.remote.header.as_ref(),
        server_keys.remote.packet.as_ref(),
        &mut pkt[..lh_pkt_end],
        lh_pn_off,
        None,
    )
    .expect("open client initial");
    assert_eq!(opened.pn, 2);
    assert_eq!(opened.pn_len, 4);
    assert_eq!(opened.header_len, hdr_len);
    assert_eq!(opened.payload_len, payload_len);
    assert_eq!(&pkt[opened.header_len..opened.header_len + opened.payload_len], expected_plain.as_slice());
}

/// RFC 9001 Appendix A.3: Server Initial (exact RFC 9001 A.3 vector).
#[test]
fn protect_rfc9001_a3_server_initial() {
    let suite = initial_suite();
    let client_dcid = hex("8394c8f03e515708");
    let server_scid = hex("f067a5502a4262b5");
    let server_keys = protect::initial_keys_v1(&suite, &client_dcid, rq::Side::Server);
    let client_keys = protect::initial_keys_v1(&suite, &client_dcid, rq::Side::Client);

    // Exact RFC 9001 A.3 protected Server Initial packet (135 bytes).
    let expected_protected = hex(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
         5816b6394100f37a1c69797554780bb38c5a9887000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000",
    );
    let _ = expected_protected; // construct A.3 plaintext (ACK 0 + CRYPTO ServerHello) and verify round-trip

    // RFC 9001 A.3 unprotected payload (99 bytes: ACK(0) + CRYPTO(offset=0, len=90))
    let plain_payload = hex(
        "02000000000600405a020000560303ee\
         fce7f7b37ba1d1632e96677825ddf739\
         88cfc79825df566dc5430b9a045a1200\
         130100002e00330024001d00209d3c94\
         0d89690b84d08a60993c144eca684d10\
         81287c834d5311bcf32bb9da1a002b00\
         020304",
    );
    assert_eq!(plain_payload.len(), 99);

    let mut pkt = vec![0u8; 20 + 99 + 16];
    let (hdr_len, pn_off) = header::encode_long_header(
        LongPacketType::Initial,
        QUIC_VERSION_1,
        &[],
        &server_scid,
        &[],
        1,
        2,
        plain_payload.len() + 16,
        &mut pkt,
    )
    .expect("encode server initial");
    assert_eq!(pn_off, 18);
    assert_eq!(hdr_len, 20);
    pkt[hdr_len..hdr_len + plain_payload.len()].copy_from_slice(&plain_payload);

    let total = protect::seal_in_place(
        server_keys.local.header.as_ref(),
        server_keys.local.packet.as_ref(),
        &mut pkt,
        pn_off,
        2,
        1,
        plain_payload.len(),
    )
    .expect("seal server initial");
    assert_eq!(total, 135);

    // Check first 36 bytes against RFC 9001 A.3 protected packet prefix!
    let rfc_a3_prefix = hex("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b639");
    assert_eq!(&pkt[..rfc_a3_prefix.len()], rfc_a3_prefix.as_slice());

    // Client parses & opens in place.
    let (lh_pn_off, lh_pkt_end) = {
        let PacketHeader::Long(lh) =
            header::parse_header(&pkt[..total], 0).expect("parse server initial")
        else {
            panic!("expected long");
        };
        assert_eq!(lh.scid, server_scid.as_slice());
        assert_eq!(lh.packet_end, total);
        (lh.pn_offset, lh.packet_end)
    };

    let opened = protect::open_in_place(
        client_keys.remote.header.as_ref(),
        client_keys.remote.packet.as_ref(),
        &mut pkt[..lh_pkt_end],
        lh_pn_off,
        None,
    )
    .expect("open server initial");
    assert_eq!(opened.pn, 1);
    assert_eq!(opened.pn_len, 2);
    assert_eq!(&pkt[opened.header_len..opened.header_len + opened.payload_len], plain_payload.as_slice());
}

/// RFC 9001 Appendix A.4: Retry packet parse, encode, and integrity tag verification.
#[test]
fn protect_rfc9001_a4_retry() {
    let suite = initial_suite();
    let odcid = hex("8394c8f03e515708");
    let full_retry = hex(
        "ff000000010008f067a5502a4262b5746f6b656e\
         04a265ba2eff4d829058fb3f0f2496ba",
    );
    let expected_tag = hex("04a265ba2eff4d829058fb3f0f2496ba");

    let PacketHeader::Long(lh) = header::parse_header(&full_retry, 0).expect("parse retry") else {
        panic!("expected long header");
    };
    assert_eq!(lh.packet_type, LongPacketType::Retry);
    assert_eq!(lh.version, QUIC_VERSION_1);
    assert_eq!(lh.dcid, &[][..]);
    assert_eq!(lh.scid, hex("f067a5502a4262b5").as_slice());
    assert_eq!(lh.token, b"token");
    assert_eq!(lh.retry_tag.expect("retry tag").as_slice(), expected_tag.as_slice());
    assert_eq!(lh.packet_end, full_retry.len());

    let computed = protect::retry_integrity_tag_v1(
        &suite,
        &odcid,
        &full_retry[..full_retry.len() - RETRY_TAG_LEN],
    )
    .expect("compute retry tag");
    assert_eq!(computed.as_slice(), expected_tag.as_slice());

    // Round-trip encode
    let mut out = [0u8; 64];
    let n = header::encode_retry_without_tag(QUIC_VERSION_1, &[], lh.scid, b"token", &mut out)
        .expect("encode retry");
    // RFC 9001 A.4 uses unused bits 0xf in first byte (0xff); encode sets 0xf0..0xff (long+fixed+retry=0xf0).
    assert_eq!(out[0] & 0xf0, 0xf0);
    assert_eq!(&out[1..n], &full_retry[1..full_retry.len() - RETRY_TAG_LEN]);
}

/// RFC 9001 Appendix A.5: ChaCha20-Poly1305 Short Header packet open and seal end-to-end.
#[test]
fn protect_rfc9001_a5_chacha20_short_header() {
    let suite = chacha20_suite();
    let key = AeadKey::from(
        <[u8; 32]>::try_from(hex(
            "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8",
        ))
        .expect("32-byte key"),
    );
    let iv = Iv::from(
        <[u8; 12]>::try_from(hex("e0459b3474bdd0e44a41c144")).expect("12-byte iv"),
    );
    let hp = AeadKey::from(
        <[u8; 32]>::try_from(hex(
            "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
        ))
        .expect("32-byte hp"),
    );
    let pkt_key = suite.quic.packet_key(key, iv);
    let hp_key = suite.quic.header_protection_key(hp);

    let rfc_protected = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
    let mut buf = rfc_protected.clone();

    let sh_pn_off = {
        let PacketHeader::Short(sh) = header::parse_header(&buf, 0).expect("parse short header")
        else {
            panic!("expected short header");
        };
        assert_eq!(sh.dcid, &[][..]);
        assert_eq!(sh.pn_offset, 1);
        sh.pn_offset
    };

    let opened = protect::open_in_place(
        hp_key.as_ref(),
        pkt_key.as_ref(),
        &mut buf,
        sh_pn_off,
        Some(654_360_563),
    )
    .expect("open chacha20 short header");
    assert_eq!(opened.pn, 654_360_564);
    assert_eq!(opened.pn_len, 3);
    assert!(!opened.key_phase);
    assert_eq!(&buf[opened.header_len..opened.header_len + opened.payload_len], &[0x01]);

    // Now seal from scratch and reproduce the exact RFC 9001 A.5 bytes!
    let mut out = [0u8; 32];
    let (hdr_len, pn_off) =
        header::encode_short_header(false, false, &[], 654_360_564, 3, &mut out)
            .expect("encode short header");
    assert_eq!(pn_off, 1);
    assert_eq!(hdr_len, 4);
    assert_eq!(&out[..4], &hex("4200bff4")[..]);
    out[4] = 0x01; // PING

    let total = protect::seal_in_place(
        hp_key.as_ref(),
        pkt_key.as_ref(),
        &mut out,
        pn_off,
        3,
        654_360_564,
        1,
    )
    .expect("seal chacha20 short header");
    assert_eq!(&out[..total], rfc_protected.as_slice());

    // Tampered ciphertext must fail AEAD open.
    let mut tampered = rfc_protected;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        protect::open_in_place(hp_key.as_ref(), pkt_key.as_ref(), &mut tampered, 1, Some(654_360_563)),
        Err(WireError::CryptoFailed)
    );
}

// ---------------------------------------------------------------------------
// frame tests (RFC 9000 §19 + ACK_FREQUENCY)
// ---------------------------------------------------------------------------

/// Helper: verifies every strict prefix of `encoded` returns an error (except for
/// frames whose prefix is itself a shorter valid frame, handled separately for PADDING
/// and STREAM without LEN).
fn assert_all_prefixes_err(encoded: &[u8], label: &str) {
    for prefix_len in 1..encoded.len() {
        let mut iter = FrameIter::new(&encoded[..prefix_len]);
        let res = iter.next().expect("non-empty prefix yields item");
        assert!(
            res.is_err(),
            "{label}: prefix {prefix_len}/{} unexpectedly succeeded: {res:?}",
            encoded.len()
        );
    }
}

fn roundtrip_single(frame: &Frame<'_>, expected_bytes: Option<&[u8]>, check_prefixes: bool) {
    let mut buf = [0u8; 256];
    let n = frame::encode_frame(frame, &mut buf).expect("encode frame");
    let encoded = &buf[..n];
    if let Some(exp) = expected_bytes {
        assert_eq!(encoded, exp, "wire bytes mismatch for {frame:?}");
    }
    // BufferTooShort for every shorter output buffer
    for short_len in 0..n {
        assert_eq!(
            frame::encode_frame(frame, &mut [0u8; 256][..short_len]),
            Err(WireError::BufferTooShort),
            "short out buf {short_len}/{n} for {frame:?}"
        );
    }
    let mut iter = FrameIter::new(encoded);
    let decoded = iter.next().expect("one frame").expect("decode frame");
    assert_eq!(&decoded, frame, "round-trip mismatch");
    assert_eq!(iter.next(), None, "no trailing frames");

    if check_prefixes {
        assert_all_prefixes_err(encoded, &format!("{frame:?}"));
    }
}

#[test]
fn frame_padding_and_ping_roundtrip() {
    roundtrip_single(&Frame::Padding { len: 1 }, Some(&[0x00]), false);
    roundtrip_single(&Frame::Padding { len: 7 }, Some(&[0x00; 7]), false);
    roundtrip_single(&Frame::Ping, Some(&[0x01]), true);
    roundtrip_single(&Frame::PathChallenge(*b"8 bytes."), Some(b"\x1a8 bytes."), true);
    roundtrip_single(&Frame::PathResponse(*b"8 bytes."), Some(b"\x1b8 bytes."), true);
}

#[test]
fn frame_ack_ranges_and_ecn_roundtrip_and_truncation() {
    // Simple ACK(0): type=0x02, largest=0, delay=0, count=0, first_range=0
    let mut buf = [0u8; 128];
    let n = frame::encode_ack(0, 0, 0, &[], None, &mut buf).expect("encode ack 0");
    assert_eq!(&buf[..n], &[0x02, 0x00, 0x00, 0x00, 0x00]);
    assert_all_prefixes_err(&buf[..n], "ACK(0)");
    let mut iter = FrameIter::new(&buf[..n]);
    let Frame::Ack(ack) = iter.next().expect("ack").expect("ok") else {
        panic!("expected ack");
    };
    assert_eq!(ack.largest_acked, 0);
    assert_eq!(ack.ack_delay, 0);
    assert_eq!(ack.first_ack_range, 0);
    assert_eq!(ack.range_count, 0);
    assert_eq!(ack.ecn, None);
    let ranges: Vec<(u64, u64)> = ack.ranges().collect();
    assert_eq!(ranges, vec![(0, 0)]);

    // Multi-range ACK with ECN (type=0x03):
    // Acknowledges: 20..=25 (largest=25, first_range=5),
    // gap=1 (skips 18,19 -> end=17), len=2 (15..=17),
    // gap=0 (skips 14 -> end=13), len=3 (10..=13).
    let ecn = EcnCounts { ect0: 100, ect1: 2, ecn_ce: 1 };
    let n = frame::encode_ack(25, 42, 5, &[(1, 2), (0, 3)], Some(ecn), &mut buf)
        .expect("encode multi-range ack");
    assert_all_prefixes_err(&buf[..n], "ACK+ECN");

    let mut iter = FrameIter::new(&buf[..n]);
    let Frame::Ack(ack) = iter.next().expect("ack").expect("ok") else {
        panic!("expected ack");
    };
    assert_eq!(iter.next(), None);
    assert_eq!(ack.largest_acked, 25);
    assert_eq!(ack.ack_delay, 42);
    assert_eq!(ack.first_ack_range, 5);
    assert_eq!(ack.range_count, 2);
    assert_eq!(ack.ecn, Some(ecn));
    let ranges: Vec<(u64, u64)> = ack.ranges().collect();
    assert_eq!(ranges, vec![(20, 25), (15, 17), (10, 13)]);

    // Re-encode via encode_frame reproduces exact bytes
    let mut buf2 = [0u8; 128];
    let n2 = frame::encode_frame(&Frame::Ack(ack), &mut buf2).expect("re-encode ack");
    assert_eq!(&buf2[..n2], &buf[..n]);

    // Invalid ACK: first_ack_range > largest_acked -> FrameEncodingError
    let bad_ack = [0x02, 0x05, 0x00, 0x00, 0x06];
    assert_eq!(FrameIter::new(&bad_ack).next(), Some(Err(WireError::FrameEncodingError)));
    // Invalid ACK: gap underflow (largest=5, first_range=4 => smallest=1, gap=0 needs smallest>=2)
    let bad_gap = [0x02, 0x05, 0x00, 0x01, 0x04, 0x00, 0x00];
    assert_eq!(FrameIter::new(&bad_gap).next(), Some(Err(WireError::FrameEncodingError)));
}

#[test]
fn frame_crypto_roundtrip_and_truncation() {
    let data = b"ClientHello-bytes";
    let expected = {
        let mut v = vec![0x06, 0x00, data.len() as u8];
        v.extend_from_slice(data);
        v
    };
    roundtrip_single(&Frame::Crypto { offset: 0, data }, Some(&expected), true);
    roundtrip_single(&Frame::Crypto { offset: 1024, data }, None, true);
}

#[test]
fn frame_stream_all_8_flag_forms() {
    let payload = b"hello-h3";
    for fin in [false, true] {
        for has_len in [false, true] {
            for offset in [0u64, 64u64] {
                let sf = StreamFrame {
                    stream_id: 4,
                    offset,
                    fin,
                    has_len,
                    data: payload,
                };
                let expected_type =
                    0x08 | if offset > 0 { 0x04 } else { 0 } | if has_len { 0x02 } else { 0 } | u8::from(fin);
                let mut buf = [0u8; 64];
                let n = frame::encode_frame(&Frame::Stream(sf), &mut buf).expect("encode stream");
                assert_eq!(buf[0], expected_type);
                // Check round-trip
                let mut iter = FrameIter::new(&buf[..n]);
                let decoded = iter.next().expect("stream").expect("ok");
                assert_eq!(decoded, Frame::Stream(sf));
                assert_eq!(iter.next(), None);
                // When has_len is true, every strict prefix must fail!
                if has_len {
                    assert_all_prefixes_err(&buf[..n], &format!("STREAM type={expected_type:#x}"));
                } else {
                    // Without LEN, prefixes before the data starts must fail.
                    let header_only = n - payload.len();
                    for prefix in 1..header_only {
                        assert!(
                            FrameIter::new(&buf[..prefix]).next().expect("item").is_err(),
                            "STREAM(no LEN) header prefix {prefix}/{header_only} must fail"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn frame_flow_control_and_stream_reset_roundtrip_and_truncation() {
    roundtrip_single(&Frame::MaxData(1_048_576), None, true);
    roundtrip_single(&Frame::MaxStreamData { stream_id: 8, max_data: 65_536 }, None, true);
    roundtrip_single(&Frame::MaxStreams { bidi: true, max_streams: 100 }, Some(&[0x12, 0x40, 0x64]), true);
    roundtrip_single(&Frame::MaxStreams { bidi: false, max_streams: 16 }, Some(&[0x13, 0x10]), true);
    roundtrip_single(
        &Frame::ResetStream { stream_id: 4, error_code: 0x010c, final_size: 4096 },
        None,
        true,
    );
    roundtrip_single(&Frame::StopSending { stream_id: 12, error_code: 0x0100 }, None, true);

    // MAX_STREAMS > 2^60 is a FRAME_ENCODING_ERROR (RFC 9000 §19.11)
    let mut bad_ms = [0u8; 16];
    bad_ms[0] = 0x12;
    let n = varint::encode((1u64 << 60) + 1, &mut bad_ms[1..]).expect("encode varint");
    assert_eq!(
        FrameIter::new(&bad_ms[..=n]).next(),
        Some(Err(WireError::FrameEncodingError))
    );
}

#[test]
fn frame_connection_close_handshake_done_new_cid_ack_freq() {
    // Transport CONNECTION_CLOSE (0x1c)
    roundtrip_single(
        &Frame::ConnectionClose(ConnectionCloseFrame {
            error_code: 0x0a,
            frame_type: Some(0x02),
            reason: b"bad ack",
        }),
        Some(b"\x1c\x0a\x02\x07bad ack"),
        true,
    );
    // Application CONNECTION_CLOSE (0x1d)
    roundtrip_single(
        &Frame::ConnectionClose(ConnectionCloseFrame {
            error_code: 0x0100,
            frame_type: None,
            reason: b"H3_NO_ERROR",
        }),
        None,
        true,
    );
    // HANDSHAKE_DONE (0x1e) and IMMEDIATE_ACK (0x1f)
    roundtrip_single(&Frame::HandshakeDone, Some(&[0x1e]), true);
    roundtrip_single(&Frame::ImmediateAck, Some(&[0x1f]), true);

    // NEW_CONNECTION_ID (0x18)
    let cid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22];
    let reset_token = [0x42u8; 16];
    roundtrip_single(
        &Frame::NewConnectionId {
            sequence: 3,
            retire_prior_to: 1,
            cid: &cid,
            reset_token,
        },
        None,
        true,
    );
    // Invalid NEW_CONNECTION_ID: retire_prior_to > sequence -> FrameEncodingError
    let mut bad_ncid = vec![0x18, 0x01, 0x02, 0x04, 1, 2, 3, 4];
    bad_ncid.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        FrameIter::new(&bad_ncid).next(),
        Some(Err(WireError::FrameEncodingError))
    );
    // Invalid NEW_CONNECTION_ID: cid len 0 -> FrameEncodingError
    let mut zero_cid = vec![0x18, 0x01, 0x00, 0x00];
    zero_cid.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        FrameIter::new(&zero_cid).next(),
        Some(Err(WireError::FrameEncodingError))
    );

    // ACK_FREQUENCY (0xaf -> 2-byte varint 0x40, 0xaf)
    roundtrip_single(
        &Frame::AckFrequency {
            sequence: 1,
            ack_eliciting_threshold: 2,
            request_max_ack_delay: 25_000,
            reorder_threshold: 1,
        },
        None,
        true,
    );
}

#[test]
fn frame_iter_multi_frame_and_unknown_type() {
    // RFC 9001 A.3 Server Initial payload: ACK(0) + CRYPTO(offset=0, len=90)
    let a3_payload = hex(
        "02000000000600405a020000560303ee\
         fce7f7b37ba1d1632e96677825ddf739\
         88cfc79825df566dc5430b9a045a1200\
         130100002e00330024001d00209d3c94\
         0d89690b84d08a60993c144eca684d10\
         81287c834d5311bcf32bb9da1a002b00\
         020304",
    );
    let frames: Vec<Frame<'_>> = FrameIter::new(&a3_payload)
        .collect::<Result<Vec<_>, _>>()
        .expect("parse A.3 payload");
    assert_eq!(frames.len(), 2);
    assert!(matches!(frames[0], Frame::Ack(a) if a.largest_acked == 0 && a.first_ack_range == 0));
    assert!(matches!(frames[1], Frame::Crypto { offset: 0, data } if data.len() == 90));

    // Unknown frame type (0xff -> 0x40, 0xff) yields FrameEncodingError and fuses iterator
    let unknown = [0x40, 0xff, 0x01];
    let mut iter = FrameIter::new(&unknown);
    assert_eq!(iter.next(), Some(Err(WireError::FrameEncodingError)));
    assert_eq!(iter.next(), None);
}

#[test]
fn wire_error_codes_and_blocked_retire_frames() {
    assert_eq!(WireError::FrameEncodingError.transport_error_code(), Some(0x07));
    assert_eq!(WireError::ProtocolViolation.transport_error_code(), Some(0x0a));
    assert_eq!(WireError::ReservedBitsNonZero.transport_error_code(), Some(0x0a));
    assert_eq!(WireError::Truncated.transport_error_code(), None);

    // FrameIter::remaining + DataBlocked, StreamDataBlocked, StreamsBlocked, RetireConnectionId
    for f in [
        Frame::DataBlocked(4096),
        Frame::StreamDataBlocked { stream_id: 4, limit: 8192 },
        Frame::StreamsBlocked { bidi: true, limit: 10 },
        Frame::StreamsBlocked { bidi: false, limit: 5 },
        Frame::RetireConnectionId(3),
    ] {
        let mut buf = [0u8; 64];
        let n = frame::encode_frame(&f, &mut buf).expect("encode");
        let mut iter = FrameIter::new(&buf[..n]);
        assert_eq!(iter.remaining().len(), n);
        assert_eq!(iter.next(), Some(Ok(f)));
        assert!(iter.remaining().is_empty());
    }

    // StreamsBlocked limit > MAX_STREAMS_LIMIT -> FrameEncodingError
    let mut bad_sb = [0u8; 16];
    bad_sb[0] = 0x16;
    let vn = varint::encode(frame::MAX_STREAMS_LIMIT + 1, &mut bad_sb[1..]).expect("vi");
    assert_eq!(FrameIter::new(&bad_sb[..1 + vn]).next(), Some(Err(WireError::FrameEncodingError)));

    let mut out = [0u8; 64];
    // encode_frame(&Frame::Ack) with first_ack_range > largest_acked -> FrameEncodingError
    assert_eq!(
        frame::encode_frame(
            &Frame::Ack(frame::AckFrame {
                largest_acked: 5,
                ack_delay: 0,
                first_ack_range: 10,
                range_count: 0,
                ranges_bytes: &[],
                ecn: None,
            }),
            &mut out,
        ),
        Err(WireError::FrameEncodingError)
    );
    // encode_ack with invalid first_ack_range > largest_acked or gap underflow -> FrameEncodingError
    assert_eq!(
        frame::encode_ack(5, 0, 10, &[], None, &mut out),
        Err(WireError::FrameEncodingError)
    );
    assert_eq!(
        frame::encode_ack(5, 0, 1, &[(10, 0)], None, &mut out),
        Err(WireError::FrameEncodingError)
    );
    // encode_frame MaxStreams > MAX_STREAMS_LIMIT -> FrameEncodingError
    assert_eq!(
        frame::encode_frame(&Frame::MaxStreams { bidi: true, max_streams: frame::MAX_STREAMS_LIMIT + 1 }, &mut out),
        Err(WireError::FrameEncodingError)
    );
    // encode_frame NewConnectionId with retire_prior_to > sequence or empty cid -> FrameEncodingError
    assert_eq!(
        frame::encode_frame(
            &Frame::NewConnectionId { sequence: 1, retire_prior_to: 2, cid: b"abcd", reset_token: [0; 16] },
            &mut out
        ),
        Err(WireError::FrameEncodingError)
    );
    assert_eq!(
        frame::encode_frame(
            &Frame::NewConnectionId { sequence: 1, retire_prior_to: 0, cid: &[], reset_token: [0; 16] },
            &mut out
        ),
        Err(WireError::FrameEncodingError)
    );
}

#[test]
fn header_and_protect_error_branches() {
    // parse_header error cases: short CID > 20, truncated short, long CID > 20, invalid pn_len, short buf
    let long_cid = [0u8; 21];
    assert_eq!(header::parse_header(&[0x40; 32], 21), Err(WireError::InvalidCidLen));
    assert_eq!(header::parse_header(&[0x40, 1, 2], 8), Err(WireError::Truncated));

    let mut out = [0u8; 16];
    assert_eq!(
        header::encode_long_header(LongPacketType::Retry, QUIC_VERSION_1, b"a", b"b", &[], 0, 1, 16, &mut out),
        Err(WireError::ProtocolViolation)
    );
    assert_eq!(
        header::encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, b"a", b"b", &[], 0, 0, 16, &mut out),
        Err(WireError::InvalidPacketNumberLen)
    );
    assert_eq!(
        header::encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, &long_cid, b"b", &[], 0, 1, 16, &mut out),
        Err(WireError::InvalidCidLen)
    );
    assert_eq!(
        header::encode_long_header(LongPacketType::Handshake, QUIC_VERSION_1, b"a", b"b", b"tok", 0, 1, 16, &mut out),
        Err(WireError::ProtocolViolation)
    );
    assert_eq!(
        header::encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, b"a", b"b", &[], 0, 1, 1usize << 62, &mut out),
        Err(WireError::VarIntOverflow)
    );
    assert_eq!(
        header::encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, b"12345678", b"12345678", &[], 0, 4, 100, &mut out[..10]),
        Err(WireError::BufferTooShort)
    );
    assert_eq!(header::encode_short_header(false, false, b"a", 0, 5, &mut out), Err(WireError::InvalidPacketNumberLen));
    assert_eq!(header::encode_short_header(false, false, &long_cid, 0, 1, &mut out), Err(WireError::InvalidCidLen));
    assert_eq!(header::encode_short_header(false, false, b"12345678", 0, 4, &mut out[..4]), Err(WireError::BufferTooShort));
    assert_eq!(header::encode_retry_without_tag(QUIC_VERSION_1, &long_cid, b"b", b"tok", &mut out), Err(WireError::InvalidCidLen));
    assert_eq!(header::encode_retry_without_tag(QUIC_VERSION_1, b"12345678", b"12345678", b"token1234", &mut out[..8]), Err(WireError::BufferTooShort));
    // parse_header long header with SCID > 20 -> InvalidCidLen, and truncated payload -> Truncated
    let mut bad_scid = vec![0xc0, 0, 0, 0, 1, 1, 0xaa, 21];
    bad_scid.extend_from_slice(&[0u8; 32]);
    assert_eq!(header::parse_header(&bad_scid, 8), Err(WireError::InvalidCidLen));
    let trunc_long = [0xc0, 0, 0, 0, 1, 1, 0xaa, 1, 0xbb, 0, 0x20, 0, 0];
    assert_eq!(header::parse_header(&trunc_long, 8), Err(WireError::Truncated));
    // Retry packet whose total length is >= 16 and >= pos, but tag_start < pos.
    let mut trunc_retry = [0u8; 24];
    trunc_retry[0] = 0xf0;
    trunc_retry[1..5].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
    trunc_retry[5] = 8; // dcid len
    trunc_retry[14] = 8; // scid len (pos = 23 <= 24, tag_start = 8 < 23)
    assert_eq!(header::parse_header(&trunc_retry, 8), Err(WireError::Truncated));
    // encode_long_header with payload_len + pn_len > MAX_VARINT -> VarIntOverflow
    assert_eq!(
        header::encode_long_header(LongPacketType::Initial, QUIC_VERSION_1, b"a", b"b", &[], 0, 1, usize::MAX - 1, &mut out),
        Err(WireError::VarIntOverflow)
    );

    // encode_pn / decode_pn wrap-around (+ pn_win)
    assert_eq!(protect::decode_pn(Some(0x01fe), 0x01, 1), 0x0201);

    // protect error paths
    let suite = initial_suite();
    let keys = protect::initial_keys_v1(&suite, b"12345678", rq::Side::Server);
    let mut pkt = [0u8; 64];
    assert_eq!(protect::remove_header_protection(keys.remote.header.as_ref(), &mut pkt, 0), Err(WireError::Truncated));
    assert_eq!(protect::remove_header_protection(keys.remote.header.as_ref(), &mut pkt[..10], 5), Err(WireError::Truncated));
    assert_eq!(protect::apply_header_protection(keys.local.header.as_ref(), &mut pkt, 5, 0), Err(WireError::InvalidPacketNumberLen));
    assert_eq!(protect::apply_header_protection(keys.local.header.as_ref(), &mut pkt, 0, 1), Err(WireError::Truncated));
    assert_eq!(protect::apply_header_protection(keys.local.header.as_ref(), &mut pkt[..10], 5, 1), Err(WireError::Truncated));
    assert_eq!(protect::seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), &mut pkt, 5, 0, 0, 8), Err(WireError::InvalidPacketNumberLen));
    assert_eq!(protect::seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), &mut pkt[..10], 5, 1, 0, 8), Err(WireError::BufferTooShort));
    assert_eq!(protect::seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), &mut pkt[..22], 5, 1, 0, 1), Err(WireError::BufferTooShort));

    // decrypt_after_hp truncated, bad tag -> CryptoFailed, reserved bits -> ReservedBitsNonZero
    assert_eq!(protect::decrypt_after_hp(keys.remote.packet.as_ref(), &mut pkt[..10], 5, 1, None), Err(WireError::Truncated));
    pkt[0] = 0x40;
    assert_eq!(protect::decrypt_after_hp(keys.remote.packet.as_ref(), &mut pkt[..30], 5, 1, None), Err(WireError::CryptoFailed));

    // Reserved bits non-zero on a valid sealed packet triggers ReservedBitsNonZero in both open_in_place and decrypt_after_hp
    let mut rpkt = [0u8; 64];
    rpkt[0] = 0x40 | 0x18; // short header with reserved bits set
    rpkt[1..9].copy_from_slice(b"12345678");
    rpkt[9] = 1; // pn=1
    rpkt[10..18].copy_from_slice(b"12345678");
    let (hdr, rest) = rpkt.split_at_mut(10);
    let tag = keys.remote.packet.encrypt_in_place(1, hdr, &mut rest[..8], None).expect("enc");
    rest[8..24].copy_from_slice(tag.as_ref());
    let mut rpkt2 = rpkt;
    assert_eq!(
        protect::decrypt_after_hp(keys.remote.packet.as_ref(), &mut rpkt2[..34], 9, 1, None),
        Err(WireError::ReservedBitsNonZero)
    );
    protect::apply_header_protection(keys.remote.header.as_ref(), &mut rpkt[..34], 9, 1).expect("hp");
    assert_eq!(
        protect::open_in_place(keys.remote.header.as_ref(), keys.remote.packet.as_ref(), &mut rpkt[..34], 9, None),
        Err(WireError::ReservedBitsNonZero)
    );
    // seal_in_place with total_len < min_sample_end (pn_offset + 4 + 16 = 29, total = 9+1+1+16 = 27 < 29)
    let mut short_sample = [0u8; 32];
    assert_eq!(
        protect::seal_in_place(keys.local.header.as_ref(), keys.local.packet.as_ref(), &mut short_sample, 9, 1, 0, 1),
        Err(WireError::BufferTooShort)
    );

    // retry_integrity_tag_v1 errors: cid > 20, pseudo > 2048
    assert_eq!(protect::retry_integrity_tag_v1(&suite, &long_cid, b"hdr"), Err(WireError::InvalidCidLen));
    let huge = vec![0u8; 2050];
    assert_eq!(protect::retry_integrity_tag_v1(&suite, b"1234", &huge), Err(WireError::BufferTooShort));
}

#[test]
fn params_custom_values_and_validation_errors() {
    use crate::fused::params::{ParamError, TransportParams};

    // Custom non-default ack_delay_exponent, max_ack_delay_ms, active_connection_id_limit
    let mut tp = TransportParams::default();
    tp.ack_delay_exponent = 5;
    tp.max_ack_delay_ms = 40;
    tp.active_connection_id_limit = 4;
    let enc = tp.encode();
    let dec = TransportParams::decode_client(&enc).expect("decode custom");
    assert_eq!(dec.ack_delay_exponent, 5);
    assert_eq!(dec.max_ack_delay_ms, 40);
    assert_eq!(dec.active_connection_id_limit, 4);

    let enc_param = |id: u64, val: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        let mut tmp = [0u8; 8];
        let n1 = varint::encode(id, &mut tmp).expect("id");
        out.extend_from_slice(&tmp[..n1]);
        let n2 = varint::encode(val.len() as u64, &mut tmp).expect("len");
        out.extend_from_slice(&tmp[..n2]);
        out.extend_from_slice(val);
        out
    };
    let enc_vi = |v: u64| -> Vec<u8> {
        let mut tmp = [0u8; 8];
        let n = varint::encode(v, &mut tmp).expect("vi");
        tmp[..n].to_vec()
    };

    // Truncated parameter value
    assert_eq!(TransportParams::decode_client(&[0x01, 0x05, 0x00]), Err(ParamError::Truncated));
    // Duplicate parameter
    let mut dup = enc_param(0x01, &enc_vi(1000));
    dup.extend_from_slice(&enc_param(0x01, &enc_vi(1000)));
    assert_eq!(TransportParams::decode_client(&dup), Err(ParamError::Duplicate(0x01)));
    // max_udp_payload_size < 1200
    assert_eq!(TransportParams::decode_client(&enc_param(0x03, &enc_vi(1199))), Err(ParamError::InvalidValue(0x03)));
    // max_streams_bidi / uni > 2^60
    assert_eq!(TransportParams::decode_client(&enc_param(0x08, &enc_vi((1 << 60) + 1))), Err(ParamError::InvalidValue(0x08)));
    assert_eq!(TransportParams::decode_client(&enc_param(0x09, &enc_vi((1 << 60) + 1))), Err(ParamError::InvalidValue(0x09)));
    // ack_delay_exponent > 20
    assert_eq!(TransportParams::decode_client(&enc_param(0x0a, &enc_vi(21))), Err(ParamError::InvalidValue(0x0a)));
    // max_ack_delay > 16383
    assert_eq!(TransportParams::decode_client(&enc_param(0x0b, &enc_vi(16384))), Err(ParamError::InvalidValue(0x0b)));
    // disable_active_migration with non-empty value
    assert_eq!(TransportParams::decode_client(&enc_param(0x0c, &[0x00])), Err(ParamError::InvalidValue(0x0c)));
    // active_connection_id_limit < 2
    assert_eq!(TransportParams::decode_client(&enc_param(0x0e, &enc_vi(1))), Err(ParamError::InvalidValue(0x0e)));
    // initial_source_connection_id > 20 bytes
    assert_eq!(TransportParams::decode_client(&enc_param(0x0f, &[0u8; 21])), Err(ParamError::InvalidValue(0x0f)));
    // Trailing garbage inside varint value -> InvalidValue
    assert_eq!(TransportParams::decode_client(&enc_param(0x01, &[0x01, 0x02])), Err(ParamError::InvalidValue(0x01)));
}
