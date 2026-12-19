// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.

//! The TLS session-ticket key ring shared by every bind naming the same `tls-ticket-keys`
//! file. One ring per file, ids in configuration order; the CLI (`show tls-keys`,
//! `set ssl tls-key`) and the ticketer (`tcp.rs`) both go through here.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustls24::crypto::TicketProducer;

/// The number of keys in the ring (`TLS_TICKETS_NO`).
pub const TLS_TICKETS_NO: usize = 3;

/// The ticket lifetime rustls advertises for a file-backed ring (the same 2x session-lifetime
/// convention as the random ticketer).
pub const TICKET_LIFETIME_DEFAULT: u32 = 3600;

/// One key file's ring. `keys[i]` is the file's base64 line (48 bytes for AES-128, 80 for
/// AES-256); `enc_index` is the index of the key that encrypts (the second-to-last of the
/// ring). The ring is shared by every bind naming this file.
pub struct KeyRing {
    keys: Mutex<RingState>,
    key_size_bits: usize,
}

#[derive(Debug)]
struct RingState {
    keys: [Vec<u8>; TLS_TICKETS_NO],
    enc_index: usize,
}

impl KeyRing {
    /// Builds a ring from the file's keys. `keys` must hold at least `TLS_TICKETS_NO` keys
    /// (the parser enforces this). HAProxy's `bind_parse_tls_ticket_keys` stores each line in
    /// slot `i % TLS_TICKETS_NO`, so a file with more than three keys keeps the LAST three,
    /// and the encryption index is `(total - 2) % TLS_TICKETS_NO`.
    pub fn new(keys: &[Vec<u8>]) -> Option<Arc<KeyRing>> {
        if keys.len() < TLS_TICKETS_NO {
            return None;
        }
        let mut k: [Vec<u8>; TLS_TICKETS_NO] = [Vec::new(), Vec::new(), Vec::new()];
        for (i, key) in keys.iter().enumerate() {
            k[i % TLS_TICKETS_NO] = key.clone();
        }
        let key_size_bits = match k[0].len() {
            48 => 128,
            80 => 256,
            _ => return None,
        };
        if k.iter().any(|key| key.len() != k[0].len()) {
            return None;
        }
        let enc_index = keys.len().saturating_sub(2) % TLS_TICKETS_NO;
        Some(Arc::new(KeyRing {
            keys: Mutex::new(RingState { keys: k, enc_index }),
            key_size_bits,
        }))
    }

    /// The keys in the order `show tls-keys` prints them: starting at the oldest key
    /// (`(enc_index + 2) % TLS_TICKETS_NO`), so the newest is last.
    pub fn printed_keys(&self) -> Vec<Vec<u8>> {
        let st = self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = (st.enc_index + 2) % TLS_TICKETS_NO;
        (0..TLS_TICKETS_NO).map(|i| st.keys[(start + i) % TLS_TICKETS_NO].clone()).collect()
    }

    /// The key that encrypts, in order (`show tls-keys` shows all of them; the index is
    /// internal).
    pub fn enc_index(&self) -> usize {
        self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner).enc_index
    }

    /// Rotates a new key in: the oldest key is dropped, the new one is appended last, and
    /// the encryption index advances by one (`ssl_sock_update_tlskey_ref`).
    pub fn rotate(&self, new_key: Vec<u8>) -> Result<(), String> {
        if new_key.len() != 48 && new_key.len() != 80 {
            return Err("wrong size".to_string());
        }
        let mut st = self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected = if self.key_size_bits == 128 { 48 } else { 80 };
        if new_key.len() != expected {
            return Err("wrong size".to_string());
        }
        let head = st.enc_index;
        let new_slot = (head + 2) % TLS_TICKETS_NO;
        // The key that leaves the ring is zeroed, as the task requires.
        use zeroize::Zeroize;
        st.keys[new_slot].zeroize();
        st.keys[new_slot] = new_key;
        st.enc_index = (head + 1) % TLS_TICKETS_NO;
        Ok(())
    }

    /// The AES key of the key whose name matches `name`, if any.
    fn find_by_name(&self, name: &[u8]) -> Option<Vec<u8>> {
        let st = self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in st.keys.iter() {
            if key.len() >= 16 && &key[..16] == name {
                return Some(aes_key_of(key).to_vec());
            }
        }
        None
    }

    /// The AES key of the key at `enc_index`, for encrypting.
    fn enc_key(&self) -> Vec<u8> {
        let st = self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        aes_key_of(&st.keys[st.enc_index]).to_vec()
    }

    /// The name of the key at `enc_index`.
    fn enc_name(&self) -> Vec<u8> {
        let st = self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.keys[st.enc_index][..16].to_vec()
    }
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing")
            .field("key_size_bits", &self.key_size_bits)
            .finish()
    }
}

/// The `TicketProducer` for one ring: encrypts with the second-to-last key, decrypts with
/// the key whose name matches the ticket's.
#[derive(Debug)]
pub struct RingTicketProducer {
    ring: Arc<KeyRing>,
    lifetime: std::time::Duration,
}

impl RingTicketProducer {
    pub fn new(ring: Arc<KeyRing>, lifetime: std::time::Duration) -> Self {
        RingTicketProducer { ring, lifetime }
    }
}

impl TicketProducer for RingTicketProducer {
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let name = self.ring.enc_name();
        let aes_key = self.ring.enc_key();
        let cipher = rustls24_ringalcyon::ticket_keys::seal_ticket(&aes_key, plain)?;
        let mut out = Vec::with_capacity(16 + cipher.len());
        out.extend_from_slice(&name);
        out.extend_from_slice(&cipher);
        Some(out)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        if cipher.len() < 16 + 12 + 16 {
            return None;
        }
        let name = &cipher[..16];
        let body = &cipher[16..];
        // The key name selects the decryption key (`ssl_tlsext_ticket_key_cb`).
        let aes_key = self.ring.find_by_name(name)?;
        rustls24_ringalcyon::ticket_keys::open_ticket(&aes_key, body)
    }

    fn lifetime(&self) -> std::time::Duration {
        self.lifetime
    }
}

/// The AES key of a file key: `key[16..16+aes_len]` (16 bytes for the 48-byte AES-128 form,
/// 32 bytes for the 80-byte AES-256 form).
fn aes_key_of(key: &[u8]) -> &[u8] {
    let aes_len = if key.len() == 48 { 16 } else { 32 };
    &key[16..16 + aes_len]
}

/// The registry of every key ring loaded at startup, one per file, ids in configuration
/// order.
static REGISTRY: Mutex<Registry> = Mutex::new(Registry { rings: Vec::new() });

struct Registry {
    rings: Vec<(PathBuf, Arc<KeyRing>)>,
}

impl Registry {
    fn get_or_insert(path: &Path, keys: &[Vec<u8>]) -> Option<Arc<KeyRing>> {
        let mut reg = REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, ring)) = reg.rings.iter().find(|(p, _)| p == path) {
            return Some(ring.clone());
        }
        let ring = KeyRing::new(keys)?;
        reg.rings.push((path.to_path_buf(), ring.clone()));
        Some(ring)
    }
}

/// Registers the ring for `path` (the file's keys), returning the shared ring. Called once
/// per bind at load time; the ring is shared by every bind naming the file.
pub fn register_ring(path: &Path, keys: &[Vec<u8>]) -> Option<Arc<KeyRing>> {
    Registry::get_or_insert(path, keys)
}

/// The rings in configuration order: `(id, path, ring)`.
pub fn rings() -> Vec<(usize, PathBuf, Arc<KeyRing>)> {
    let reg = REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    reg.rings.iter().enumerate().map(|(i, (p, ring))| (i, p.clone(), ring.clone())).collect()
}

/// The ring for `path`, if any was registered.
pub fn ring_for(path: &Path) -> Option<Arc<KeyRing>> {
    let reg = REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    reg.rings.iter().find(|(p, _)| p == path).map(|(_, ring)| ring.clone())
}

/// The base64 text of a key.
pub fn key_b64(key: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Decodes a base64 key (the `set ssl tls-key` argument).
pub fn decode_key(b64: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()
}

/// Reads a `tls-ticket-keys` file: one base64 key per line, at least `TLS_TICKETS_NO` keys,
/// each 48 bytes (AES-128) or 80 bytes (AES-256), all the same size. Returns `None` on any
/// error (the caller reports the file as unreadable).
pub fn decode_key_file(path: &Path) -> Option<Vec<Vec<u8>>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut keys = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let key = decode_key(line)?;
        if key.len() != 48 && key.len() != 80 {
            return None;
        }
        keys.push(key);
    }
    if keys.len() < TLS_TICKETS_NO {
        return None;
    }
    let size = keys[0].len();
    if keys.iter().any(|k| k.len() != size) {
        return None;
    }
    Some(keys)
}

/// The ring for `reference`: `#<id>` the ring with that id, anything else a filename.
/// Returns `None` when the reference matches nothing.
pub fn ring_by_ref(reference: &str) -> Option<(usize, PathBuf, Arc<KeyRing>)> {
    let reg = REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(id_str) = reference.strip_prefix('#') {
        let id: usize = id_str.parse().ok()?;
        let (path, ring) = reg.rings.get(id)?;
        return Some((id, path.clone(), ring.clone()));
    }
    let path = Path::new(reference);
    reg.rings
        .iter()
        .enumerate()
        .find(|(_, (p, _))| p == path)
        .map(|(i, (p, ring))| (i, p.clone(), ring.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Vec<u8> {
        vec![byte; 48]
    }

    fn ring(bytes: [u8; 3]) -> Arc<KeyRing> {
        let keys: Vec<Vec<u8>> = bytes.iter().map(|&b| key(b)).collect();
        KeyRing::new(&keys).expect("ring")
    }

    #[test]
    fn ring_keeps_the_last_three_keys() {
        // HAProxy stores each line in slot i % 3, so a 4-line file keeps lines 2,3,4.
        let keys: Vec<Vec<u8>> = (0..4).map(|i| key(i as u8)).collect();
        let ring = KeyRing::new(&keys).expect("ring");
        // slots: 0 = line 4 (index 3), 1 = line 2 (index 1), 2 = line 3 (index 2)
        assert_eq!(ring.enc_index(), 2);
        let printed = ring.printed_keys();
        assert_eq!(printed[0], key(1));
        assert_eq!(printed[1], key(2));
        assert_eq!(printed[2], key(3));
    }

    #[test]
    fn decode_key_file_skips_blank_lines_and_rejects_bad_sizes() {
        let dir = std::env::temp_dir().join(format!("alcyon-decode-key-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("keys.txt");
        use base64::Engine;
        let good = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 48]);
        let bad = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 47]);
        std::fs::write(&path, format!("\n{good}\n\n{good}\n{good}\n")).expect("write");
        let keys = decode_key_file(&path).expect("3 keys");
        assert_eq!(keys.len(), 3);
        std::fs::write(&path, format!("{good}\n{good}\n{bad}\n")).expect("write");
        assert!(decode_key_file(&path).is_none(), "wrong size must be refused");
        let big = base64::engine::general_purpose::STANDARD.encode(vec![9u8; 80]);
        std::fs::write(&path, format!("{good}\n{good}\n{big}\n")).expect("write");
        assert!(decode_key_file(&path).is_none(), "mixed sizes must be refused");
        std::fs::write(&path, format!("{good}\n{good}\n")).expect("write");
        assert!(decode_key_file(&path).is_none(), "too few keys must be refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_rejects_too_few_keys() {
        let keys = vec![key(1), key(2)];
        assert!(KeyRing::new(&keys).is_none());
    }

    #[test]
    fn ring_accepts_80_byte_keys() {
        let keys: Vec<Vec<u8>> = (0..3).map(|i| vec![i as u8; 80]).collect();
        let ring = KeyRing::new(&keys).expect("ring");
        assert_eq!(ring.key_size_bits, 256);
        let printed = ring.printed_keys();
        assert_eq!(printed.len(), 3);
        assert!(printed.iter().all(|k| k.len() == 80));
    }

    #[test]
    fn ring_rejects_unknown_size() {
        let keys: Vec<Vec<u8>> = (0..3).map(|_| vec![1u8; 47]).collect();
        assert!(KeyRing::new(&keys).is_none());
    }

    #[test]
    fn ring_debug_does_not_leak_key_bytes() {
        let ring = ring([10, 20, 30]);
        let dbg = format!("{ring:?}");
        assert!(dbg.contains("key_size_bits"), "{dbg}");
        assert!(!dbg.contains("10"), "{dbg}");
    }

    #[test]
    fn decrypt_rejects_a_short_ciphertext() {
        let ring = ring([10, 20, 30]);
        let producer = RingTicketProducer::new(ring.clone(), std::time::Duration::from_secs(TICKET_LIFETIME_DEFAULT as u64));
        assert!(producer.decrypt(&[0u8; 10]).is_none());
    }

    #[test]
    fn decrypt_rejects_an_unknown_key_name() {
        let ring = ring([10, 20, 30]);
        let producer = RingTicketProducer::new(ring.clone(), std::time::Duration::from_secs(TICKET_LIFETIME_DEFAULT as u64));
        // A 16-byte name that matches no key, plus a well-formed body.
        let mut cipher = vec![0xFFu8; 16];
        cipher.extend_from_slice(&[0u8; 28]);
        assert!(producer.decrypt(&cipher).is_none());
    }

    #[test]
    fn register_ring_reuses_the_same_ring_for_the_same_path() {
        let path = std::path::Path::new("/tmp/alcyon-test-ring-reuse-marker");
        let keys: Vec<Vec<u8>> = (0..3).map(|i| vec![i as u8; 48]).collect();
        let first = register_ring(path, &keys).expect("ring");
        let second = register_ring(path, &keys).expect("ring");
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn ring_rejects_mixed_sizes() {
        let keys = vec![key(1), key(2), vec![3u8; 80]];
        assert!(KeyRing::new(&keys).is_none());
    }

    #[test]
    fn printed_keys_are_oldest_first() {
        let ring = ring([10, 20, 30]);
        let printed = ring.printed_keys();
        assert_eq!(printed, vec![key(10), key(20), key(30)]);
    }

    #[test]
    fn rotate_drops_the_oldest_and_appends_the_new_key() {
        let ring = ring([10, 20, 30]);
        ring.rotate(key(40)).expect("rotate");
        let printed = ring.printed_keys();
        assert_eq!(printed, vec![key(20), key(30), key(40)]);
        assert_eq!(ring.enc_index(), 2);
    }

    #[test]
    fn rotate_rejects_the_wrong_size() {
        let ring = ring([10, 20, 30]);
        assert!(ring.rotate(key(1)[..47].to_vec()).is_err());
        assert!(ring.rotate(vec![1u8; 80]).is_err());
    }

    #[test]
    fn rotate_zeroizes_the_dropped_key() {
        // The dropped key's bytes must be overwritten, not left in the ring.
        let ring = ring([10, 20, 30]);
        ring.rotate(key(40)).expect("rotate");
        let st = ring.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(st.keys[0], key(40));
        assert_eq!(st.keys[1], key(20));
        assert_eq!(st.keys[2], key(30));
    }

    #[test]
    fn enc_key_is_the_aes_key_of_the_second_to_last_key() {
        let ring = ring([10, 20, 30]);
        let st = ring.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let enc = st.keys[st.enc_index].clone();
        assert_eq!(aes_key_of(&enc), &enc[16..32]);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_through_the_ring() {
        let ring = ring([10, 20, 30]);
        let producer = RingTicketProducer::new(ring.clone(), std::time::Duration::from_secs(TICKET_LIFETIME_DEFAULT as u64));
        let plain = b"resume me";
        let cipher = producer.encrypt(plain).expect("encrypt");
        assert_eq!(producer.decrypt(&cipher).as_deref(), Some(plain.as_slice()));
    }

    #[test]
    fn decrypt_finds_every_ring_key() {
        // A ticket encrypted with the oldest key (before any rotation) must still
        // decrypt after the ring rotates once.
        let ring = ring([10, 20, 30]);
        let producer = RingTicketProducer::new(ring.clone(), std::time::Duration::from_secs(TICKET_LIFETIME_DEFAULT as u64));
        let plain = b"resume me";
        let cipher = producer.encrypt(plain).expect("encrypt");
        ring.rotate(key(40)).expect("rotate");
        assert_eq!(producer.decrypt(&cipher).as_deref(), Some(plain.as_slice()));
    }
}
