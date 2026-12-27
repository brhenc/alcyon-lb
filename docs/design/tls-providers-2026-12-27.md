<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE. -->

# T740: OpenSSL, LibreSSL and BoringSSL as TLS providers, chosen at run time

**Status: design, for the user's decision. No code yet.** Asked for on 2026-12-26: ring, our ring fork, OpenSSL,
LibreSSL and BoringSSL selectable at run time. This also answers the five questions of T669.

## In short

- The new libraries become **rustls crypto providers**, next to ring and `ring-alcyon`. rustls keeps the TLS
  protocol; the library does ciphers, key exchange, signatures, hashes and random numbers.
- Alcyon **loads a library only when the configuration or the CLI asks for it** (`dlopen`). Nobody else needs it
  installed, and the binary does not grow by it.
- Choosing one works as today: `tune.alcyon.crypto-provider` at start, `set ssl crypto-provider` while running.
- ring stays the default.
- What it does **not** give: HAProxy's behaviour where that comes from OpenSSL's own TLS code. Section 2 lists it.

## 1. What exists

`crates/alcyon-tls/src/provider.rs` holds the choice, and a swap rebuilds every bind, server and check configuration
on the new provider before the first handshake uses it; if one does not build, nothing changes. Connections already
open keep the provider they started with. The glue for our ring fork, `vendor/rustls-ringalcyon`, is 3,381 lines
and shows what a provider has to supply: TLS 1.2 and 1.3 suites, key exchange, signing, verification, HMAC and
HKDF, random numbers, session tickets, and QUIC packet and header protection.

## 2. Question 1: where the seam sits

| | A: under rustls (`CryptoProvider`) | B: the library's whole TLS engine (`SSL_*`) |
|---|---|---|
| new code | one glue crate | a second TLS path: handshake, records, samples, resumption, QUIC, for each library |
| P-521, X448, ML-KEM | yes, where the library has them | yes |
| a certified or distribution-patched crypto library | yes | yes |
| a security hole in OpenSSL's TLS code | not affected | affected |
| a security hole in rustls | affected | not affected |
| X.509 v1 client certificates | no (webpki) | yes |
| TLS 1.0 and 1.1, renegotiation, `ssl-engine`, DHE | no | yes |
| zero-copy path and memory pools (rule 8) | kept | to be built again |

**Recommendation: A.** B would be a second TLS implementation to test, and most of what it adds is what the project
decided not to have (weak suites, DHE).

## 3. The libraries do not share one interface

Exported symbols, looked up on 2026-12-27:

| | OpenSSL 3.5.9 and 4.0.4 (Fedora) | LibreSSL 4.4.0 (OpenBSD) | AWS-LC 1.72.1 (headers) |
|---|---|---|---|
| `EVP_CIPHER_fetch`, `EVP_MAC_fetch`, `EVP_KDF_fetch` | yes | no (first two looked up) | to check |
| `EVP_AEAD_CTX_seal`, `EVP_aead_*` | no | yes | `aead.h` |
| ML-KEM | `EVP_PKEY_encapsulate` | `MLKEM_encap` | to check |
| `CRYPTO_set_mem_functions` | yes | yes | to check |

So there are **two call sets**: `EVP_CIPHER` for OpenSSL, `EVP_AEAD` for LibreSSL and the BoringSSL family. BoringSSL itself
was not checked: Fedora has no package, and it promises no stable interface between revisions. AWS-LC comes from
the same code and makes releases. **I suggest offering AWS-LC under the BoringSSL choice**, or BoringSSL only from a
revision we name.

## 4. Loading

- `dlopen(path, RTLD_NOW | RTLD_LOCAL)` and one `dlsym` per function into a table that is complete or refused. `RTLD_LOCAL` lets
  libraries that share function names sit in one process.
- `tune.alcyon.crypto-library <provider> <path>` names the file; without it a short list of sonames per provider is tried.
- At load: the version is read and compared with the versions tested, then known-answer tests run for each algorithm used. A
  failure is a configuration error (at start) or a refused command (at run time), never a fallback to another provider.
- Loading comes **before** `chroot`, `user` and `setrlimit`. A library not named in the configuration can therefore not be loaded
  later from a chroot: the CLI says so. Naming it in the configuration loads it without choosing it.
- It is never unloaded.
- `show ssl crypto-provider` adds the library's version string and path.

## 5. Safety

All `unsafe` goes in one new crate, `alcyon-libcrypto`, and the other crates keep `forbid(unsafe_code)`. Rules for it: a context
belongs to one connection and one direction, is freed by `Drop`, is `Send` and not `Sync`; every length is checked before the call;
no callback into Rust except the allocator. To load any C library is to trust it with the whole process, so the documentation has
to say that a memory error in it is a memory error in Alcyon.

## 6. Memory and speed

- One cipher context per direction per connection, made at the handshake; a record sets the nonce and encrypts in place. No
  allocation per record is the requirement; whether OpenSSL keeps to it is measured first (slice 1).
- `CRYPTO_set_mem_functions` can send the library's allocations to `alcyon_alloc`, so that `show pools` and `-m` see them. It has to
  be called before the library allocates anything.
- Budget: nothing for ring users (an index into the provider table, as now). For the others the figures are published and
  not judged against ring's.

## 7. T669's other questions

- **kTLS:** independent of the provider. rustls hands out the traffic secrets, and the kernel does the records. Own task, measured first.
- **In-kernel QUIC:** nothing to do here; its status in Linux has to be looked up when somebody needs it.
- **Post-quantum:** X25519MLKEM768 comes with this work for all three families, but not for ring users, for whom HAProxy's default
  group stays missing. A pure Rust ML-KEM (`ml-kem`) would close that and is a new dependency: decision 4.
- **Binary size:** not affected, as nothing is linked.

## 8. Slices

1. **OpenSSL, proof of concept.** The crate, the loader, AES-GCM and ChaCha20-Poly1305 for TLS 1.3, X25519. Measured: allocations and
   instructions per record, handshakes per second against ring. Stop here if a record allocates.
2. **OpenSSL complete:** TLS 1.2, P-256/384/521, X448, signing and verification, tickets, QUIC; keyword, CLI and documentation. The `ssl` tests run
   on every provider that is installed.
3. **ML-KEM** groups through OpenSSL.
4. **LibreSSL** (the `EVP_AEAD` call set), tested on the OpenBSD VM.
5. **AWS-LC or BoringSSL** on the same call set.

A provider name the parser knows is refused until its slice is in (rule 5).

## 9. Decisions for the user

1. The seam under rustls (A), knowing that section 2's right-hand column stays out?
2. AWS-LC in BoringSSL's place, or BoringSSL at a named revision?
   **Decided by the user, 2026-12-27: both, if possible.** AWS-LC first (it has releases), then BoringSSL at a named revision.
3. Loading with `dlopen`: a few declarations of our own in the new crate, or the `libloading` crate (a new dependency)? I suggest our own.
4. ML-KEM for ring users with a pure Rust crate: now, later, or not?
