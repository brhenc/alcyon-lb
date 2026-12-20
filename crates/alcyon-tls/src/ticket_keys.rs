// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.

//! The TLS session-ticket key ring shared by every bind naming the same `tls-ticket-keys`
//! file. One ring per file, ids in configuration order; the CLI (`show tls-keys`,
//! `set ssl tls-key`) and the ticketer (`tcp.rs`) both go through here.
//!
//! A ticket is `name (16) || nonce (12) || AES-GCM(created (8, unix seconds, BE) || state) ||
//! tag (16)`, the key name as additional data. The key whose name the ticket carries opens
//! it; a ticket older than `tune.ssl.lifetime` is refused, as OpenSSL refuses a session past
//! its timeout in HAProxy (a file ring never rotates by itself, so nothing else expires it).
//! The file key's HMAC half is not used (GCM authenticates). Tickets are not interchangeable
//! with HAProxy's: they wrap rustls session state.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use rustls24::crypto::TicketProducer;
use rustls24_ringalcyon::ticket_keys::{TicketKey, NONCE_LEN, TAG_LEN};
use zeroize::Zeroizing;

pub use alcyon_config::parser::ticket_keys::{KEY_128, KEY_256, TLS_TICKETS_NO};

/// The key name's length at the start of a file key and of a ticket.
const NAME_LEN: usize = 16;
/// The creation time sealed in front of the state.
const CREATED_LEN: usize = 8;

/// One key of the ring: the file's bytes (for `show tls-keys`), its name, and the AEAD key
/// built from it once.
struct Key {
    raw: Zeroizing<Vec<u8>>,
    name: [u8; NAME_LEN],
    aead: TicketKey,
}

impl Key {
    fn new(raw: Zeroizing<Vec<u8>>) -> Option<Key> {
        let aes_len = match raw.len() {
            KEY_128 => 16,
            KEY_256 => 32,
            _ => return None,
        };
        let name = raw[..NAME_LEN].try_into().ok()?;
        let aead = TicketKey::new(&raw[NAME_LEN..NAME_LEN + aes_len])?;
        Some(Key { raw, name, aead })
    }
}

struct RingState {
    keys: [Key; TLS_TICKETS_NO],
    enc_index: usize,
}

/// One key file's ring. `enc_index` is the key that encrypts (the second-to-last of the
/// ring). Shared by every bind naming the file; read-locked once per ticket, write-locked by
/// `set ssl tls-key`.
pub struct KeyRing {
    state: RwLock<RingState>,
    key_len: usize,
}

impl KeyRing {
    /// Builds a ring from the file's keys (at least `TLS_TICKETS_NO`, all one size; the
    /// parser enforces both). HAProxy's `bind_parse_tls_ticket_keys` stores line `i` in slot
    /// `i % TLS_TICKETS_NO`, so a file with more than three keys keeps the LAST three, and
    /// the encryption index is `(total - 2) % TLS_TICKETS_NO`.
    pub fn new(keys: &[Zeroizing<Vec<u8>>]) -> Option<Arc<KeyRing>> {
        if keys.len() < TLS_TICKETS_NO || keys.iter().any(|k| k.len() != keys[0].len()) {
            return None;
        }
        let mut slots: [Option<Key>; TLS_TICKETS_NO] = [None, None, None];
        for (i, k) in keys.iter().enumerate().skip(keys.len() - TLS_TICKETS_NO) {
            slots[i % TLS_TICKETS_NO] = Some(Key::new(k.clone())?);
        }
        let [Some(a), Some(b), Some(c)] = slots else { return None };
        let enc_index = (keys.len() - 2) % TLS_TICKETS_NO;
        Some(Arc::new(KeyRing { state: RwLock::new(RingState { keys: [a, b, c], enc_index }), key_len: keys[0].len() }))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, RingState> {
        self.state.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The keys in the order `show tls-keys` prints them: starting at the oldest key
    /// (`(enc_index + 2) % TLS_TICKETS_NO`), so the newest is last.
    pub fn printed_keys(&self) -> Vec<Zeroizing<Vec<u8>>> {
        let st = self.read();
        let start = (st.enc_index + 2) % TLS_TICKETS_NO;
        (0..TLS_TICKETS_NO).map(|i| st.keys[(start + i) % TLS_TICKETS_NO].raw.clone()).collect()
    }

    /// The index of the key that encrypts.
    pub fn enc_index(&self) -> usize {
        self.read().enc_index
    }

    /// Rotates a new key in (`ssl_sock_update_tlskey_ref`): it replaces the oldest key (which
    /// is wiped as it drops) and the encryption index advances by one. The key must be the
    /// ring's size.
    pub fn rotate(&self, new_key: Zeroizing<Vec<u8>>) -> Result<(), &'static str> {
        if new_key.len() != self.key_len {
            return Err("wrong size");
        }
        let key = Key::new(new_key).ok_or("wrong size")?;
        let old = {
            let mut st = self.state.write().unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = (st.enc_index + 2) % TLS_TICKETS_NO;
            st.enc_index = (st.enc_index + 1) % TLS_TICKETS_NO;
            std::mem::replace(&mut st.keys[slot], key)
        };
        drop(old);
        Ok(())
    }

    /// Seals `plain` under the encryption key, stamped `created` (unix seconds).
    fn seal(&self, created: u64, plain: &[u8]) -> Option<Vec<u8>> {
        let st = self.read();
        let key = &st.keys[st.enc_index];
        key.aead.seal(&key.name, &[&created.to_be_bytes(), plain])
    }

    /// Opens a ticket with the key its name selects: `(created, state)`.
    fn open(&self, ticket: &[u8]) -> Option<(u64, Vec<u8>)> {
        if ticket.len() < NAME_LEN + NONCE_LEN + CREATED_LEN + TAG_LEN {
            return None;
        }
        let (name, body) = ticket.split_at(NAME_LEN);
        let mut plain = {
            let st = self.read();
            let key = st.keys.iter().find(|k| k.name[..] == *name)?;
            key.aead.open(name, body)?
        };
        let created = u64::from_be_bytes(plain.get(..CREATED_LEN)?.try_into().ok()?);
        plain.drain(..CREATED_LEN);
        Some((created, plain))
    }
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing").field("key_len", &self.key_len).finish_non_exhaustive()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The `TicketProducer` for one ring: encrypts with the second-to-last key, decrypts with
/// the key whose name matches the ticket's, refuses a ticket older than `lifetime_secs`
/// (`tune.ssl.lifetime`, which is also the lifetime hint).
#[derive(Debug)]
pub struct RingTicketProducer {
    ring: Arc<KeyRing>,
    lifetime_secs: u32,
}

impl RingTicketProducer {
    pub fn new(ring: Arc<KeyRing>, lifetime_secs: u32) -> Self {
        RingTicketProducer { ring, lifetime_secs }
    }

    fn decrypt_at(&self, cipher: &[u8], now: u64) -> Option<Vec<u8>> {
        let (created, plain) = self.ring.open(cipher)?;
        // A ticket from the future (the clock went back) is not expired, as in OpenSSL.
        (now.saturating_sub(created) <= u64::from(self.lifetime_secs)).then_some(plain)
    }
}

impl TicketProducer for RingTicketProducer {
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.ring.seal(unix_now(), plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.decrypt_at(cipher, unix_now())
    }

    fn lifetime(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.lifetime_secs))
    }
}

/// The registry of every key ring loaded at startup, one per file, ids in configuration
/// order. Filled while the binds are built; the process never reloads in place.
static REGISTRY: Mutex<Vec<(PathBuf, Arc<KeyRing>)>> = Mutex::new(Vec::new());

fn registry() -> std::sync::MutexGuard<'static, Vec<(PathBuf, Arc<KeyRing>)>> {
    REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The shared ring for `path`: the registered one, or one built from the file and
/// registered. `Err` carries the parser's message (`'<file>' : ...`).
pub fn ring_for_file(path: &Path) -> Result<Arc<KeyRing>, String> {
    let mut reg = registry();
    if let Some((_, ring)) = reg.iter().find(|(p, _)| p == path) {
        return Ok(Arc::clone(ring));
    }
    let keys = alcyon_config::parser::ticket_keys::load(path).map_err(|e| format!("'{}' : {e}", path.display()))?;
    let ring = KeyRing::new(&keys).ok_or_else(|| format!("'{}' : wrong sized key", path.display()))?;
    reg.push((path.to_path_buf(), Arc::clone(&ring)));
    Ok(ring)
}

/// The rings in configuration order: `(id, path, ring)`.
pub fn rings() -> Vec<(usize, PathBuf, Arc<KeyRing>)> {
    registry().iter().enumerate().map(|(i, (p, ring))| (i, p.clone(), Arc::clone(ring))).collect()
}

/// The base64 text of a key.
pub fn key_b64(key: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Decodes a `set ssl tls-key` argument as HAProxy's `base64dec` does (strict; the size is
/// checked by [`KeyRing::rotate`]).
pub fn decode_key(b64: &str) -> Option<Zeroizing<Vec<u8>>> {
    alcyon_config::parser::ticket_keys::base64dec(b64.as_bytes(), usize::MAX)
}

/// The ring for `reference` (`tlskeys_ref_lookup_ref`): `#<id>` the ring with that id (the
/// digits read as `strtol` reads them, so a bare `#` is id 0), anything else a filename.
pub fn ring_by_ref(reference: &str) -> Option<(usize, PathBuf, Arc<KeyRing>)> {
    let reg = registry();
    if let Some(id_str) = reference.strip_prefix('#') {
        let id: i64 = if id_str.is_empty() { 0 } else { id_str.parse().ok()? };
        let id = usize::try_from(id).ok()?;
        let (path, ring) = reg.get(id)?;
        return Some((id, path.clone(), Arc::clone(ring)));
    }
    let path = Path::new(reference);
    reg.iter().enumerate().find(|(_, (p, _))| p == path).map(|(i, (p, ring))| (i, p.clone(), Arc::clone(ring)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Zeroizing<Vec<u8>> {
        // A distinct name per key: the name selects the decryption key.
        Zeroizing::new(vec![byte; KEY_128])
    }

    fn ring(bytes: [u8; 3]) -> Arc<KeyRing> {
        let keys: Vec<_> = bytes.iter().map(|&b| key(b)).collect();
        KeyRing::new(&keys).expect("ring")
    }

    fn producer(ring: &Arc<KeyRing>) -> RingTicketProducer {
        RingTicketProducer::new(Arc::clone(ring), 300)
    }

    #[test]
    fn ring_keeps_the_last_three_keys() {
        // HAProxy stores each line in slot i % 3, so a 4-line file keeps lines 2,3,4.
        let keys: Vec<_> = (0..4).map(|i| key(i as u8)).collect();
        let ring = KeyRing::new(&keys).expect("ring");
        assert_eq!(ring.enc_index(), 2);
        assert_eq!(ring.printed_keys(), vec![key(1), key(2), key(3)]);
    }

    #[test]
    fn ring_rejects_too_few_keys() {
        assert!(KeyRing::new(&[key(1), key(2)]).is_none());
    }

    #[test]
    fn ring_accepts_80_byte_keys() {
        let keys: Vec<_> = (0..3).map(|i| Zeroizing::new(vec![i as u8; KEY_256])).collect();
        let ring = KeyRing::new(&keys).expect("ring");
        assert_eq!(ring.key_len, KEY_256);
        assert!(ring.printed_keys().iter().all(|k| k.len() == KEY_256));
        let p = producer(&ring);
        let t = p.encrypt(b"x").expect("encrypt");
        assert_eq!(p.decrypt(&t).as_deref(), Some(&b"x"[..]));
    }

    #[test]
    fn ring_rejects_unknown_and_mixed_sizes() {
        let keys: Vec<_> = (0..3).map(|_| Zeroizing::new(vec![1u8; 47])).collect();
        assert!(KeyRing::new(&keys).is_none());
        assert!(KeyRing::new(&[key(1), key(2), Zeroizing::new(vec![3u8; KEY_256])]).is_none());
    }

    #[test]
    fn ring_debug_does_not_leak_key_bytes() {
        let dbg = format!("{:?}", ring([10, 20, 30]));
        assert!(dbg.contains("key_len"), "{dbg}");
        assert!(!dbg.contains("10,") && !dbg.contains("[10"), "{dbg}");
    }

    #[test]
    fn decrypt_rejects_short_and_unknown_tickets() {
        let ring = ring([10, 20, 30]);
        let p = producer(&ring);
        assert!(p.decrypt(&[0u8; 10]).is_none());
        let mut t = p.encrypt(b"resume me").expect("encrypt");
        t[..NAME_LEN].copy_from_slice(&[0xFF; NAME_LEN]);
        assert!(p.decrypt(&t).is_none(), "no key has that name");
    }

    #[test]
    fn the_key_name_is_authenticated() {
        // Every key below has the same AES half but its own name: a ticket relabelled with
        // another key's name must not open even though that key would decrypt it.
        let mk = |n: u8| {
            let mut k = vec![7u8; KEY_128];
            k[..NAME_LEN].fill(n);
            Zeroizing::new(k)
        };
        let ring = KeyRing::new(&[mk(1), mk(2), mk(3)]).expect("ring");
        let p = producer(&ring);
        let mut t = p.encrypt(b"resume me").expect("encrypt");
        let enc = t[0];
        let other = if enc == 1 { 2 } else { 1 };
        t[..NAME_LEN].fill(other);
        assert!(p.decrypt(&t).is_none());
    }

    #[test]
    fn printed_keys_are_oldest_first() {
        assert_eq!(ring([10, 20, 30]).printed_keys(), vec![key(10), key(20), key(30)]);
    }

    #[test]
    fn rotate_drops_the_oldest_and_appends_the_new_key() {
        let ring = ring([10, 20, 30]);
        ring.rotate(key(40)).expect("rotate");
        assert_eq!(ring.printed_keys(), vec![key(20), key(30), key(40)]);
        assert_eq!(ring.enc_index(), 2);
    }

    #[test]
    fn rotate_rejects_the_wrong_size() {
        let ring = ring([10, 20, 30]);
        assert!(ring.rotate(Zeroizing::new(vec![1u8; 47])).is_err());
        assert!(ring.rotate(Zeroizing::new(vec![1u8; KEY_256])).is_err());
    }

    #[test]
    fn encrypt_decrypt_roundtrip_through_the_ring() {
        let ring = ring([10, 20, 30]);
        let p = producer(&ring);
        let t = p.encrypt(b"resume me").expect("encrypt");
        assert_eq!(&t[..NAME_LEN], &[20u8; NAME_LEN], "the second-to-last key encrypts");
        assert_eq!(p.decrypt(&t).as_deref(), Some(&b"resume me"[..]));
    }

    #[test]
    fn a_ticket_survives_one_rotation_not_two() {
        let ring = ring([10, 20, 30]);
        let p = producer(&ring);
        let t = p.encrypt(b"resume me").expect("encrypt");
        ring.rotate(key(40)).expect("rotate");
        assert_eq!(p.decrypt(&t).as_deref(), Some(&b"resume me"[..]));
        // Key 20 (the encrypting one) is now the oldest: the next rotation drops it (k7).
        ring.rotate(key(50)).expect("rotate");
        assert!(p.decrypt(&t).is_none(), "key 20 left the ring");
    }

    #[test]
    fn a_ticket_expires_after_the_lifetime() {
        let ring = ring([10, 20, 30]);
        let p = RingTicketProducer::new(Arc::clone(&ring), 300);
        assert_eq!(p.lifetime(), std::time::Duration::from_secs(300));
        let t = ring.seal(1_000_000, b"s").expect("seal");
        assert_eq!(p.decrypt_at(&t, 1_000_300).as_deref(), Some(&b"s"[..]));
        assert!(p.decrypt_at(&t, 1_000_301).is_none());
        assert_eq!(p.decrypt_at(&t, 999_000).as_deref(), Some(&b"s"[..]), "clock went back");
    }

    #[test]
    fn ring_by_ref_reads_the_id_as_strtol() {
        let path = Path::new("/nonexistent/alcyon-test-ring-by-ref");
        let id = {
            let mut reg = registry();
            reg.push((path.to_path_buf(), ring([1, 2, 3])));
            reg.len() - 1
        };
        assert_eq!(ring_by_ref(&format!("#{id}")).map(|r| r.0), Some(id));
        assert_eq!(ring_by_ref(&format!("#+{id}")).map(|r| r.0), Some(id));
        assert!(ring_by_ref("#-1").is_none());
        assert!(ring_by_ref(&format!("#{id}x")).is_none());
        assert_eq!(ring_by_ref(path.to_str().unwrap()).map(|r| r.0), Some(id));
        assert_eq!(ring_by_ref("#").map(|r| r.0), Some(0));
    }
}
