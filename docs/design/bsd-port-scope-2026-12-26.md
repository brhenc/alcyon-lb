<!--
SPDX-License-Identifier: GPL-2.0-or-later
Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
-->
# FreeBSD and OpenBSD: what a port takes (2026-12-26)

Status: scope, no code. HAProxy runs on both (`src/ev_kqueue.c`, build targets `freebsd` and
`openbsd`), so the oracle exists there too.

**Short answer:** getting it to compile is small. The work is in proving that it behaves: the
event loop, sharing a port between threads, and the descriptor hand-over at a reload.

## What was measured

`cargo check` of main `ee89c2344` with Rust 1.100.1 for `x86_64-unknown-freebsd` and (building the
standard library from source) `x86_64-unknown-openbsd`. The C compiler was a stand-in, so nothing
was linked or run and `ring`'s own code was not compiled. `alcyon-mmsg` stops the check first; to
see the crates behind it, its missing names were stubbed in a scratch copy.

| Crate | FreeBSD | OpenBSD | What is missing |
|---|---|---|---|
| `alcyon-mmsg` | 28 | 30 | `IP_PKTINFO`, `TCP_DEFER_ACCEPT`, `IP_TRANSPARENT`, `SO_BINDTODEVICE`, `IP_FREEBIND`, `SO_MARK`, `TCP_MD5SIG`; `sin_len`; integer types; on OpenBSD also `TCP_FASTOPEN` |
| `alcyon-rt` | 29 | 38 | below |
| the others | 0 | 0 | config, tls, quic, peers, dns, sched, alloc pass |

| In `alcyon-rt` | FreeBSD | OpenBSD | Answer |
|---|---|---|---|
| `poller.rs` (epoll) | yes | yes | a kqueue version of the same interface |
| abstract UNIX sockets (`abns@`) in 5 files | yes | yes | Linux only: refuse `abns@` with a message |
| `TCP_INFO` fields (`raw.rs`) | yes | yes | other names on FreeBSD; OpenBSD to check |
| `TCP_USER_TIMEOUT`, `TCP_REPAIR`, original destination, `MSG_MORE`, `TCP_NOTSENT_LOWAT`, `TCP_FASTOPEN_CONNECT`, setting `TCP_MAXSEG` | yes | yes | where the system has no equivalent, refuse the keyword as HAProxy built there does |
| `eventfd` (`mailbox.rs`, `peers/mod.rs`) | exists | missing | a pipe, or kqueue's `EVFILT_USER` |
| keep-alive counters, congestion algorithm | exist | missing | system-wide on OpenBSD: refuse |

The compiler cannot see these; each needs a check on a running system:

- **Reads of `/proc`**: descriptor count (`globalconn.rs`), CPU time (`cpu.rs`), the watchdog's thread
  clock, memory headroom, host name, UUID, the master's re-exec through `/proc/self/exe`. Most fall
  back quietly to "unknown", which would be a silent loss. Neither system has these files by default.
- **`SO_REUSEPORT`** spreads connections over sockets only on Linux. FreeBSD needs `SO_REUSEPORT_LB`;
  OpenBSD has no equivalent known to us. TCP and QUIC listeners that rely on it need another way there.
- **kqueue semantics**: read and write are two registrations; end-of-file arrives as a flag with data
  still unread; closing a descriptor removes it; an idle server connection is removed from another
  thread's set (`Poller::forget_in`). The poller's own tests cover part of this.
- **UDP batches**: `recvmmsg`/`sendmmsg` exist, but on FreeBSD as library loops over the single call.
- **systemd** (`-Ws`) means nothing there: rc.d scripts. CPU pinning exists on FreeBSD, not on OpenBSD.
- **OpenBSD's memory rules** (no page both writable and executable, execute-only code, branch-target
  checks on newer CPUs): `ring`'s assembly has to be proven on a real run.
- The **allocator** was tuned on glibc. Memory figures have to be taken again.
- OpenBSD is a tier 3 Rust target: no prebuilt library from the Rust project. Its own packages have a
  Rust, whose version must be new enough (see the M4 scope).

## Slices

| # | Slice | Size | Done when |
|---|---|---|---|
| 1 | Two VMs, each with HAProxy from packages and a Rust toolchain; one command that copies the tree, builds and runs tests | S | HAProxy answers on both |
| 2 | Split by system: `alcyon-mmsg` and the socket options in one place per system; keywords without an equivalent refused by name | M | both compile; the Linux binary costs no more instructions per request |
| 3 | `poller.rs` for kqueue, `eventfd` replacement | M | poller tests and a proxied request on both |
| 4 | Threads sharing a port, TCP and QUIC | M | load spread over the workers as HAProxy spreads it there |
| 5 | What `/proc` gave; privileges; reload with descriptor hand-over | M | reload under load loses nothing |
| 6 | The integration suite and the reg-tests on both, compared with HAProxy on the same system | M to L | differences listed |
| 7 | rc.d scripts, a FreeBSD port, an OpenBSD port | S each | installs from packages |

Rules: no `unsafe` outside `alcyon-mmsg` and `alcyon-alloc`; `rustix` has a kqueue interface, but
adding to a kqueue is an `unsafe` call there, so that call belongs in `alcyon-mmsg`. Linux stays the
platform that is gated on every merge; the BSD checks run on the VMs before a release, plus a
compile check with each gate once slice 2 is in.

**Recommendation:** slices 1 to 3 first, FreeBSD leading and OpenBSD compiled along, then decide on
the rest. It should not hold up M4 on Linux.

## Found while porting (T737, same day)

State and what is left: `tasks/T737-bsd-port.md`. Where the facts differ from the above:
`rustix` 0.38 panics on a bound UNIX socket's address on FreeBSD; the BSDs' loopback does not
deliver before the send returns, which several tests assume; OpenBSD does send all TCP
connections of a shared port to one socket; `ring` runs on OpenBSD (TLS 1.3 and HTTP/3 served).

