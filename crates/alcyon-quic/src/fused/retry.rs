// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Stateless Retry token seal/open and Retry packet construction (RFC 9000 §8.1.2, RFC 9001 §5.8).

use std::net::IpAddr;

use alcyon_tls::provider;

use rustls24::quic as rq;

use crate::connection::{ConnectionId, MAX_CID_LEN};
use crate::crypto::TokenKey;
use crate::fused::header::{encode_retry_without_tag, QUIC_VERSION_1, RETRY_TAG_LEN};
use crate::fused::protect::retry_integrity_tag_v1;

/// Salt length prepended to each Retry token for per-token HKDF key derivation.
const SALT_LEN: usize = 16;

/// Token format version byte.
const TOKEN_FMT_V1: u8 = 1;

/// Maximum plaintext length: fmt(1) + issued_secs(8) + odcid_len(1) + odcid(20) + rscid_len(1) + rscid(20).
const MAX_PLAINTEXT_LEN: usize = 1 + 8 + 1 + MAX_CID_LEN + 1 + MAX_CID_LEN;

/// Maximum wire token length: salt(16) + plaintext(51) + tag(16) = 83 bytes.
pub const MAX_RETRY_TOKEN_LEN: usize = SALT_LEN + MAX_PLAINTEXT_LEN + RETRY_TAG_LEN;

/// Builds AAD binding the Retry token to the peer IP address and QUIC version.
pub(super) fn token_aad(peer_ip: IpAddr, out: &mut [u8; 21]) -> &[u8] {
    out[0..4].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
    match peer_ip {
        IpAddr::V4(v4) => {
            out[4] = 4;
            out[5..9].copy_from_slice(&v4.octets());
            &out[..9]
        }
        IpAddr::V6(v6) => {
            out[4] = 6;
            out[5..21].copy_from_slice(&v6.octets());
            &out[..21]
        }
    }
}

/// Seals a stateless Retry token into `out` and returns its byte length.
pub fn seal_retry_token(
    key: &TokenKey,
    now_secs: u64,
    peer_ip: IpAddr,
    odcid: &[u8],
    rscid: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if odcid.len() > MAX_CID_LEN || rscid.len() > MAX_CID_LEN {
        return None;
    }
    let pt_len = 1 + 8 + 1 + odcid.len() + 1 + rscid.len();
    let total = SALT_LEN + pt_len + RETRY_TAG_LEN;
    if out.len() < total {
        return None;
    }

    let mut salt = [0u8; SALT_LEN];
    provider::fill_random(provider::active(), &mut salt).ok()?;
    out[..SALT_LEN].copy_from_slice(&salt);

    let pt = &mut out[SALT_LEN..SALT_LEN + pt_len];
    pt[0] = TOKEN_FMT_V1;
    pt[1..9].copy_from_slice(&now_secs.to_be_bytes());
    pt[9] = u8::try_from(odcid.len()).ok()?;
    pt[10..10 + odcid.len()].copy_from_slice(odcid);
    let r_off = 10 + odcid.len();
    pt[r_off] = u8::try_from(rscid.len()).ok()?;
    pt[r_off + 1..r_off + 1 + rscid.len()].copy_from_slice(rscid);

    let mut aad_buf = [0u8; 21];
    let aad = token_aad(peer_ip, &mut aad_buf);
    let pkt_key = key.packet_key(&salt);
    let tag = pkt_key.encrypt_in_place(0, aad, pt, None).ok()?;
    out[SALT_LEN + pt_len..total].copy_from_slice(tag.as_ref());
    Some(total)
}

/// Opens and validates a Retry token, returning `(original_dcid, retry_scid)`.
pub fn open_retry_token(
    key: &TokenKey,
    now_secs: u64,
    max_age_secs: u64,
    peer_ip: IpAddr,
    token: &[u8],
) -> Option<(ConnectionId, ConnectionId)> {
    if token.len() < SALT_LEN + 11 + RETRY_TAG_LEN || token.len() > MAX_RETRY_TOKEN_LEN {
        return None;
    }
    let salt = &token[..SALT_LEN];
    let mut work = [0u8; MAX_PLAINTEXT_LEN + RETRY_TAG_LEN];
    let ct_len = token.len() - SALT_LEN;
    work[..ct_len].copy_from_slice(&token[SALT_LEN..]);

    let mut aad_buf = [0u8; 21];
    let aad = token_aad(peer_ip, &mut aad_buf);
    let pkt_key = key.packet_key(salt);
    let pt = pkt_key.decrypt_in_place(0, aad, &mut work[..ct_len], None).ok()?;
    if pt.len() < 11 || pt[0] != TOKEN_FMT_V1 {
        return None;
    }
    let issued_secs = u64::from_be_bytes(pt[1..9].try_into().ok()?);
    if now_secs < issued_secs || now_secs.saturating_sub(issued_secs) > max_age_secs {
        return None;
    }
    let odcid_len = usize::from(pt[9]);
    if odcid_len > MAX_CID_LEN || pt.len() < 10 + odcid_len + 1 {
        return None;
    }
    let odcid = ConnectionId::new(&pt[10..10 + odcid_len]);
    let r_off = 10 + odcid_len;
    let rscid_len = usize::from(pt[r_off]);
    if rscid_len > MAX_CID_LEN || pt.len() != r_off + 1 + rscid_len {
        return None;
    }
    let rscid = ConnectionId::new(&pt[r_off + 1..r_off + 1 + rscid_len]);
    Some((odcid, rscid))
}

/// Encodes a complete QUIC v1 Retry packet (header + token + 16-byte integrity tag) into `out`.
#[allow(clippy::too_many_arguments)]
pub fn build_retry_packet(
    suite: &rq::Suite,
    key: &TokenKey,
    now_secs: u64,
    peer_ip: IpAddr,
    client_scid: &[u8],
    client_dcid: &[u8],
    retry_scid: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let mut tok = [0u8; MAX_RETRY_TOKEN_LEN];
    let tok_len = seal_retry_token(key, now_secs, peer_ip, client_dcid, retry_scid, &mut tok)?;
    let hdr_len = encode_retry_without_tag(QUIC_VERSION_1, client_scid, retry_scid, &tok[..tok_len], out).ok()?;
    if out.len() < hdr_len + RETRY_TAG_LEN {
        return None;
    }
    let tag = retry_integrity_tag_v1(suite, client_dcid, &out[..hdr_len]).ok()?;
    out[hdr_len..hdr_len + RETRY_TAG_LEN].copy_from_slice(&tag);
    Some(hdr_len + RETRY_TAG_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn retry_token_roundtrip_and_ip_binding() {
        let key = TokenKey::new().expect("token key");
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let odcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
        let rscid = b"\x11\x22\x33\x44\x55\x66\x77\x88";

        let mut buf = [0u8; MAX_RETRY_TOKEN_LEN];
        let n = seal_retry_token(&key, 100, ip, odcid, rscid, &mut buf).expect("seal");
        let (got_o, got_r) = open_retry_token(&key, 105, 10, ip, &buf[..n]).expect("open");
        assert_eq!(got_o.as_bytes(), odcid);
        assert_eq!(got_r.as_bytes(), rscid);

        // Wrong peer IP fails.
        let other_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(open_retry_token(&key, 105, 10, other_ip, &buf[..n]).is_none());

        // Expired token fails.
        assert!(open_retry_token(&key, 111, 10, ip, &buf[..n]).is_none());
    }

    #[test]
    fn retry_token_ipv6_and_error_paths() {
        use std::net::Ipv6Addr;

        let key = TokenKey::new().expect("token key");
        let ip6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let odcid = b"\x01\x02\x03\x04";
        let rscid = b"\x05\x06\x07\x08";
        let mut tok = [0u8; MAX_RETRY_TOKEN_LEN];
        let len = seal_retry_token(&key, 200, ip6, odcid, rscid, &mut tok).expect("seal v6");
        let (o, r) = open_retry_token(&key, 210, 60, ip6, &tok[..len]).expect("open v6");
        assert_eq!(o.as_bytes(), odcid);
        assert_eq!(r.as_bytes(), rscid);

        // Oversized CIDs and short output buffer are refused.
        let big_cid = [0u8; MAX_CID_LEN + 1];
        assert!(seal_retry_token(&key, 200, ip6, &big_cid, rscid, &mut tok).is_none());
        assert!(seal_retry_token(&key, 200, ip6, odcid, &big_cid, &mut tok).is_none());
        let mut tiny = [0u8; 8];
        assert!(seal_retry_token(&key, 200, ip6, odcid, rscid, &mut tiny).is_none());

        // Truncated / oversized tokens are refused.
        assert!(open_retry_token(&key, 210, 60, ip6, &[0u8; 10]).is_none());
        assert!(open_retry_token(&key, 210, 60, ip6, &[0u8; MAX_RETRY_TOKEN_LEN + 1]).is_none());

        // Forged plaintext with bad version byte, bad odcid_len, and bad rscid_len.
        let forge = |pt_bytes: &[u8]| -> Vec<u8> {
            let salt = [7u8; SALT_LEN];
            let mut aad_buf = [0u8; 21];
            let aad = token_aad(ip6, &mut aad_buf);
            let mut buf = pt_bytes.to_vec();
            let pkt_key = key.packet_key(&salt);
            let tag = pkt_key.encrypt_in_place(0, aad, &mut buf, None).expect("encrypt");
            let mut out = Vec::from(salt);
            out.extend_from_slice(&buf);
            out.extend_from_slice(tag.as_ref());
            out
        };
        let mut bad_ver = vec![99u8; 12];
        assert!(open_retry_token(&key, 210, 60, ip6, &forge(&bad_ver)).is_none());
        bad_ver[0] = TOKEN_FMT_V1;
        bad_ver[1..9].copy_from_slice(&200u64.to_be_bytes());
        bad_ver[9] = (MAX_CID_LEN + 1) as u8;
        assert!(open_retry_token(&key, 210, 60, ip6, &forge(&bad_ver)).is_none());
        let mut bad_rscid = vec![TOKEN_FMT_V1; 14];
        bad_rscid[1..9].copy_from_slice(&200u64.to_be_bytes());
        bad_rscid[9] = 1;
        bad_rscid[10] = 0xaa;
        bad_rscid[11] = (MAX_CID_LEN + 1) as u8;
        assert!(open_retry_token(&key, 210, 60, ip6, &forge(&bad_rscid)).is_none());

        // build_retry_packet refuses a buffer too small for the 16-byte Retry integrity tag.
        let suite = crate::fused::tests::initial_suite();
        let mut short_pkt = vec![0u8; 7 + 4 + 4 + len + 4];
        assert!(build_retry_packet(&suite, &key, 200, ip6, odcid, odcid, rscid, &mut short_pkt).is_none());
    }
}
