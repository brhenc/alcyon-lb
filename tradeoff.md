# Tradeoffs

Every entry here is a decision that bought something and cost something. The cost column
is the point: a tradeoff recorded only by its benefit is marketing, not engineering.

**Status** is one of:

- **measured** — verified on this machine, with the number
- **reasoned** — argued from the source or from first principles, not yet measured
- **unverified** — a prediction that could be wrong, recorded so it can be falsified

The last column is what would make us reverse the decision. A tradeoff without a
reversal condition is a belief, not a choice.

---

## 1. Architecture

### 1.1 Own scheduler instead of tokio

| | |
|---|---|
| **Gained** | Class budgets (`Heavy`=1 stops TLS handshake floods starving established connections), bounded work per pass, lazy timer requeue (slowloris), key-width-bounded tree depth |
| **Gave up** | The async ecosystem. No `hyper`, no `tokio-rustls`, no `async fn`. Every I/O path is a hand-written state machine. Far more code, and all of it ours to get wrong |
| **Status** | **measured** — 100k timeout extensions produce 0 tree inserts and 0 deletes; 10k queued handshakes still let all 10 ready I/O items run in pass 1 |
| **Revisit if** | The state machines become the dominant source of bugs, or someone ships class-budgeted scheduling in a general runtime. Tokio's coop budget counts *operations*; the moment it can express cost, this weakens |

Honest caveat: tokio is not naive. It has a per-poll cooperative budget and a competent
work-stealing scheduler. The gap is specific — it has no notion of work *classes*, and
one expensive computation is one unit of its budget.

### 1.2 Thread-per-core with hard connection affinity

| | |
|---|---|
| **Gained** | Zero locks on the data path, as a consequence rather than an optimisation. Connection state is legitimately `!Send`, so the compiler enforces the invariant |
| **Gave up** | No automatic rebalancing. **One pathological connection degrades its core with no safety net** — a work-stealing runtime would paper over this and we will not. Idle server connections are the one exception: a worker with none for a server takes another worker's under that worker's slot lock (§6.3) |
| **Status** | **reasoned** — the lock-free property follows structurally; the imbalance risk is untested under real load |
| **Revisit if** | Load testing shows meaningful core imbalance that admission-time placement cannot fix |

### 1.3 Nothing is async

| | |
|---|---|
| **Gained** | Control over per-connection memory. An `async fn` gives every connection a suspended future whose size the compiler chooses, which is the opposite of the 32-byte discipline applied to tasks |
| **Gave up** | Ergonomics, and the ecosystem again. Readiness-driven state machines are harder to read than `await` |
| **Status** | **reasoned** — matches HAProxy, which is readiness-driven, not coroutine-based |
| **Revisit if** | Per-future sizes turn out controllable enough that the memory argument fails |

### 1.4 Traits open, dispatch closed at the composition root

| | |
|---|---|
| **Gained** | No per-connection allocation. `Box<dyn Transport>` + `Box<dyn Mux>` at 60k connections is 120k heap allocations answering questions with three possible answers |
| **Gave up** | Adding a transport or mux means touching the root enum. A plugin that ships its own transport is impossible by construction |
| **Status** | **reasoned** |
| **Revisit if** | Out-of-tree extensions become a goal. They are explicitly not one (no Lua, no SPOE) |

---

## 2. Data structures

### 2.1 ebtree over an arena with tagged `u32` indices, not tagged pointers

| | |
|---|---|
| **Gained** | 4-byte references instead of 8; **28-byte nodes carrying key *and* payload against C's 40 carrying neither**; every deref bounds-checked; zero `unsafe`. A use-after-free becomes a stale index returning the wrong node — a logic bug, not memory corruption |
| **Gave up** | Max 2^31 nodes per tree. Deletion leaves holes, so a free list is needed. Stale indices are possible and are *not* caught by the type system |
| **Status** | **measured** for the sizes; **unverified** for the claim that denser descent beats C's one-allocation locality |
| **Revisit if** | A benchmark shows the extra indirection at dispatch costs more than the denser descent saves. §6.1 |

### 2.2 Enum work-kind instead of a function pointer

| | |
|---|---|
| **Gained** | 8 bytes against C's 16 (`process` + `context`). Jump-table dispatch, no indirect call. **Introspection is free** — the tag *is* the answer, where HAProxy's `void *context` erases the type and forces `show sess`/`show fd` to rebuild that knowledge separately |
| **Gave up** | The scheduler must know every task variant, so adding a subsystem touches the enum |
| **Status** | **measured** — sizes confirmed by `const` assertion and `show pools` on the reference binary |
| **Revisit if** | Never, realistically — in a statically linked binary with no plugin surface, the coupling is free |

### 2.3 Task at 32 bytes, with tree nodes split out

| | |
|---|---|
| **Gained** | Two tasks per cache line against HAProxy's two cache lines *per task*. Queue nodes are allocated only when actually queued: 32 B unqueued vs HAProxy's flat 128 B |
| **Gave up** | HAProxy embeds the `eb32_node`s so walking the run queue prefetches the task itself; we pay one extra indirection at dispatch. Dropping `tid` only works while thread-per-core holds |
| **Status** | **measured** at 32 bytes; the descent-vs-dispatch balance is **unverified** |
| **Revisit if** | §6.1 |

### 2.4 Singly-linked tasklet lists with lazy `KILLED` removal

| | |
|---|---|
| **Gained** | The link fits in the 32-byte budget. Removal is O(1) — set a bit |
| **Gave up** | No true arbitrary removal. A killed task occupies its slot until it is popped, so a large tasklet list holds dead entries longer than a doubly-linked list would |
| **Status** | **reasoned** |
| **Revisit if** | Kill-heavy workloads (mass connection teardown) leave lists full of corpses |

### 2.5 `Sample` split from `TypeSpec`

| | |
|---|---|
| **Gained** | 30 `ABORT_NOW()` cells in HAProxy's cast matrix become **uninhabitable rather than unreachable-by-convention**. HAProxy encodes "this cast cannot exist" as a deliberate runtime crash because its type system cannot say it |
| **Gave up** | Two types where C has one enum. Slightly more ceremony at every signature |
| **Status** | **reasoned**, and directly supported by upstream's own comments annotating `ANY`, `SAME` and `ADDR` as pseudo types |
| **Revisit if** | Nothing foreseeable |

---

## 3. Runtime

### 3.1 `SO_REUSEPORT` instead of HAProxy's accept rings

| | |
|---|---|
| **Gained** | Trivial to implement. No shared accept queue, no cross-thread ring, no contention |
| **Gave up** | **The kernel hashes by 4-tuple: distribution is even across connections but blind to how expensive each one is.** HAProxy's power-of-two-choices placement can see actual queue depth and live connection counts |
| **Status** | **reasoned** — the asymmetry is real; whether it matters is untested |
| **Revisit if** | Load testing shows imbalance. The fix is to adopt HAProxy's accept-ring approach, which is why placement stays behind `Listener` rather than leaking into the accept path |

### 3.2 Level-triggered epoll

| | |
|---|---|
| **Gained** | Compatible with bounded work. A reader that stops early because it hit its budget does not lose the wakeup — which edge-triggered would require draining to `EAGAIN` to avoid |
| **Gave up** | More `epoll_wait` returns for the same traffic than edge-triggered would need |
| **Status** | **reasoned** — matches HAProxy |
| **Revisit if** | Syscall overhead dominates, and only alongside a redesign of the budget discipline, since the two are coupled |

### 3.3 Sealed TLS trait with no provider escape hatch

| | |
|---|---|
| **Gained** | Multiple TLS providers become tractable rather than aspirational. HAProxy's `xprt_ops` carries `get_ssl_sock_ctx() -> struct ssl_sock_ctx *` in its generic interface, and its `ssl_*` fetches reach into provider types directly — which is why WolfSSL and AWS-LC support has been such a grind |
| **Gave up** | Any provider-specific capability not expressible through `TlsInfo` requires changing the trait. A provider with a unique feature cannot smuggle it through |
| **Status** | **reasoned** |
| **Revisit if** | A must-have feature genuinely cannot be expressed in provider-neutral terms. Widening the trait is the correct response; reintroducing the escape hatch is not |

### 3.4 `pool_gc`: caches emptied per thread, and almost no allocation failure to retry (T445)

| | |
|---|---|
| **Gained** | `alcyon_rt::pool_gc` runs where `HAProxy`'s does: SIGQUIT (the process goes on), SIGTTOU, SIGUSR1, the stop path after a stick-table purge, and a refused allocation. No thread is stopped: each worker empties its own `thread_local!` caches at its next loop pass (at most 100 ms later), where `HAProxy`'s `thread_isolate` stops them all. Alcyon empties its caches completely: after a burst of 500 connections on 4 threads, SIGQUIT takes `show pools` `buffer` from 256 allocated (all cached) to 0, RSS 26.4 to 24.4 MB. `HAProxy`'s `pool_gc` frees only the shared free lists, not its per-thread caches: its counts stay at 112 allocated (~93 cached) and RSS goes 93.7 to 91.1 MB, the `malloc_trim` alone |
| **Gave up** | **Retry after collection exists only where the failure is seen.** Rust's global allocator aborts the process when an infallible allocation fails; nothing in rustls, ring, the h2 decoder or std returns the failure. The sites Alcyon made fallible collect and retry once, as `ssl_sock.c:6074` retries `SSL_new`: a variable's memory (`alcyon_sample::vars::reserve_more`), and since S5/T465/T465b the buffers, session slots, arena growth, the request target copy, the timer tree, the idle server lists and the error page copy (6.23); a refusal there fails one stream and counts in `show pools` `failures`. Everything else still aborts. `-m` sets `RLIMIT_DATA` as `HAProxy`'s does (6.25, since T465b), so under `-m` or an operator's `ulimit` those sites fail and collect; an allocation outside them aborts where `HAProxy` would collect and go on |
| **Status** | **measured** — `show pools` and RSS before and after each signal on both (`tests/it/pool_gc_signals.rs` header) |
| **Revisit if** | A new fallible site: it calls `pool_gc()` once before it gives up. Rust gains a recoverable OOM (6.23) |

---

## 4. Scope

### 4.1 `mode tcp` at HAProxy 1.0 parity as Milestone 0

| | |
|---|---|
| **Gained** | A finishable milestone that exercises every layer — protocol, transport, mux, sedesc, stconn, stream, session, scheduler, poller — with **zero HTTP parsing**. And 1.0.2 is 3047 lines, small enough to build and run as a live differential oracle |
| **Gave up** | Nothing shippable to a real site until HTTP landed (it has: HTTP/1.1, HTTP/2 and HTTP/3 to clients, HTTP/1.1 and HTTP/2 to servers). A TCP-only proxy is a demo, not a product |
| **Status** | **measured** — 1.0.2 compiles (one fix: glibc 2.38 now defines `strlcpy`) and proxies traffic end to end |
| **Revisit if** | Never; this is sequencing, not exclusion |

### 4.2 No Lua, filters, SPOE, FCGI, cache (QUIC/H3 was on this list until M2, `peers` until M3)

| | |
|---|---|
| **Gained** | A tractable, focused codebase. `src/hlua.c` alone is ~14k lines. Each of these is refused by name at load (`crates/alcyon-config/src/parser/scope.rs`: `lua-load`, `filter`, `compression`, `use-service`, `use-fcgi-app`, `fcgi-app`, `cache`), never accepted and dropped (AGENTS.md 5) |
| **Gave up** | Every reg-test needing them is `OUT_OF_SCOPE`, capping the scoreboard below 312 |
| **Status** | **measured** — triage in `data/regtests.json` |
| **Revisit if** | The core is finished and a concrete user requires one of them |

**QUIC/H3 is no longer excluded.** It was, on the grounds that Alcyon had no datagram I/O and
QUIC breaks the one-fd-per-connection model (the reasoning is kept in 6.9). M2 built it:
`alcyon-mmsg` (batched `recvmmsg`/`sendmmsg`), `alcyon-quic` on a vendored quinn-proto (6.30),
QUIC sessions demultiplexed by connection ID from the bind's socket, and HTTP/3 through the
same stream engine as h1 and h2 (the mux path, default since T536; the older relay path stays
selectable until slice H5, 6.31 #1). `quic4@`, `quic6@` and `quic+` binds parse and reach the
data path. What it costs is in 6.30, 6.31 and `performance.md` (HTTP/3 at 29-43% more
instructions per request than HAProxy 3.5-dev10).

### 4.3 Not "99% HAProxy compatibility"

| | |
|---|---|
| **Gained** | A claim that can be true. "Passes N of HAProxy's own reg-tests" is verifiable by anyone |
| **Gave up** | A more impressive-sounding pitch |
| **Status** | n/a — this is a decision about honesty |
| **Revisit if** | Never |

---

## 5. Process

### 5.1 Copyleft licensing inherited from HAProxy

| | |
|---|---|
| **Gained** | Correctness. These are derivative works of GPL/LGPL code, and the split matches upstream's deliberate boundary |
| **Gave up** | **`ebtree` is LGPL-2.1-*only*** — upstream grants "version 2.1 exclusively", so it cannot be relicensed to LGPL-3.0. Everything else is GPL-2.0-or-later, so no proprietary use, and permissive-licensed projects cannot vendor this |
| **Status** | **measured** — read from the upstream headers |
| **Revisit if** | Impossible without a clean-room reimplementation |

### 5.2 Three-tier delegation: flash worker, pro reviewer, Opus supervisor — **history (September 2026)**

How the specification tables were extracted at the start. It is not how the work is done now:
since October, task agents work on their own branches in separate worktrees, and every merge
passes `tools/gate.sh` (`tools/checkin.sh` and the measuring stages). The lesson below still holds.

| | |
|---|---|
| **Gained** | Volume. 570 fetches, 211 converters, 172 CLI commands, 312 reg-tests extracted in one batch |
| **Gave up** | Everything must be verified. `agy`'s `SUCCESS` means the turn completed, never that the work was done, so the orchestrator now checks the artifact and reports where it looked |
| **Status** | **measured** — 10/10 spot-checked converter citations resolved; T04's stats header matched the live binary only after a correction round |
| **Revisit if** | Verification cost exceeds the work saved |

### 5.3 Validating against the running binary, not only the source

| | |
|---|---|
| **Gained** | Caught a real defect nothing else would have. T04's extraction of the `ST_I_PX_*` table was correct at 119 fields — but the binary emits **146**, with per-module `h2_*`/`ssl_*`/`h1_*` columns registered outside that table. A positional parser like hatop sees 146, so a 119-column model is wrong at the tail |
| **Gave up** | Requires building and running the reference, which is only cheap because we already do |
| **Status** | **measured** — corrected header is now byte-identical to live output |
| **Revisit if** | Never. Where a running HAProxy can answer the question, it is the better oracle |

---

## 6. Open, unverified, and owed

### 6.1 Arena descent vs embedded-node locality — **unverified**

The claim in [`design/006`](design/006-data-layout.md) §3: 28-byte nodes at 2.28 per
cache line beat C's scattered 40-byte embedded nodes, because descent cost dominates
dispatch cost by roughly the tree depth. **This is a layout argument, not a
measurement.** Settling it needs a benchmark on the run queue's real access pattern
(monotonic keys, `first`/`delete`/`insert` dominated) against a variant that embeds
nodes in the task arena.

### 6.2 Run-queue drain re-descends instead of using `next()` — **unverified**

`process_runnable_tasks` re-runs the circular `lookup_ge` for every task pulled, where
HAProxy walks with `eb32_next()`. O(depth) per task instead of O(1) amortised, chosen
because correctness under concurrent deletion was not worth reasoning about yet. At 280
tasks per pass and depth ≤ 32 this is ~9k steps; whether that matters is unmeasured.

### 6.3 Idle server connections shared across workers — **decided 2026-10-04: per-thread pools first, a shared pool second; both built (B: T159 part B, 868eb1e5)**

**Now:** `IdlePools` (`crates/alcyon-rt/src/engine.rs`) keeps one slot per worker behind a
`Mutex`. A worker releases into and purges its own slot; one whose slot holds nothing for a
server takes another worker's connection, starting from a rotating slot as HAProxy's
`next_takeover`, and moves the socket from that worker's epoll set to its own under the slot's
lock. `tune.idle-pool.shared off` keeps each worker to its own (`full` and `on` are the
default). **Cost:** a lock on every reuse and release (uncontended on the worker's own slot);
the lock-free option C below was not taken. The history of the decision:

Idle backend connections could only be reused by their owning thread, costing some reuse
ratio under uneven load. HAProxy needs three cooperating layers and ~60 lines for this,
and it can fail at each.

HAProxy keeps idle connections per server and per thread, and with `tune.idle-pool.shared`
(on by default) a thread that finds none `TRYLOCK`s its siblings' lists and takes a
connection over (`backend.c` `conn_backend_get`, `mux->takeover()`). Alcyon keeps one pool
per worker, keyed by address and SNI, and never shares. Three ways were weighed (T151 item 7):

| | |
|---|---|
| **A** | Per-worker pools keyed by server, `pool-low-conn` / `pool-purge-delay` honoured. No locks; a connection idle on worker 1 stays invisible to worker 2. |
| **B** | One pool per server behind a mutex, `try_lock` with a fall-back to a new connect as HAProxy does, the fd moved to the taking worker's poller. HAProxy's model; a lock on every reuse and release. |
| **C** | Per-worker pools plus lock-free hand-over queues. No lock on the fast path; the most machinery and the most room for subtle bugs. |

**Decision (the user, 2026-10-04): A, then B.** A first because it fixes two keywords that are
parsed and ignored (AGENTS.md §5) and cannot cost the fast path. B second, to match HAProxy's
connection counts; it must keep `tools/allocprofile` at 4 allocations per request and put its
shared state behind a `Box` in `ProxyIdInfo` (`Proxy` is bounded in `struct_sizes.rs`).
**Gave up:** C's lock-free fast path. **Revisit if** B's lock shows in a profile.

### 6.4 Watchdog — **implemented 2026-10-17 (T361 slice 1); CPU-time like HAProxy, so a blocked (deadlocked) thread is still not caught**

`src/wdt.c` panics a thread that stops making progress. With hard affinity and no
stealing, a wedged thread silently strands every connection assigned to it.

| | |
|---|---|
| **Matches HAProxy** | A worker that spins is reported every tick (`WARNING! thread N has stopped processing traffic for M milliseconds ...`, from ~200 ms) and the process aborts about 1.2 s of that thread's CPU time into the stall (`PANIC! Thread N is about to kill the process (pid P).`, exit status 134; measured on both: HAProxy 11 warnings then the panic, Alcyon 10). The thresholds are HAProxy's (warn from one tick, `stuck` past 1 s, abort at the next tick), measured on thread CPU time, so a starved or off-CPU thread is never killed. `warn-blocked-traffic-after` (1-1000 ms, HAProxy's texts) sets the tick. `show info` `BlockedTrafficWarnings` counts the warnings. CLI `expert-mode [on\|off]` and `debug dev loop <ms> [warn]` as HAProxy's (levels and answers measured). |
| **Differs** | No thread dump: HAProxy prints the stuck thread's backtrace, current task and lock history; Alcyon prints neither (the core file has the stacks). The "M milliseconds" is counted from the monitor's first look, not from leaving the poller, so it is a lower bound by up to one tick. "S streams" counts the worker's sessions, not its CLI applets (HAProxy said 1 for a CLI loop, Alcyon 0). `debug dev loop ... isolated` is refused (no thread isolation). |
| **Cost** | One relaxed store per loop pass, per task run and per CLI command, plus two around `epoll_wait`: no syscall, no lock, no allocation on the request path. A monitor thread wakes every tick and reads `/proc/thread-self/schedstat` (opened by each worker before the chroot) only for a worker whose counter did not move. |
| **Not caught (as in HAProxy)** | A thread blocked off-CPU: a deadlocked mutex, a blocking syscall (`debug dev delay 3000` is not reported by HAProxy either). Catching it needs a wall-clock check, which can kill a process the host starved: a decision for the user (tasks/T361-watchdog.md, decision 2). |

### 6.5 `struct server` and 60k-backend memory — **measured and verified**

| | |
|---|---|
| **Gained** | Compact server struct representation. Memory for 60,000 servers measured at:<br>- **Without checks**: **14.00 MB** (14,684,947 cumulative allocated bytes, ~245 bytes/server), >14× smaller than HAProxy's 207 MB (3,456 bytes/server).<br>- **With health checks**: **29.75 MB** (31,196,612 cumulative allocated bytes, 120,035 allocations, ~520 bytes/server), 7× smaller than HAProxy's 207 MB.<br>*(Note: Both numbers refer to `bytes_allocated` from `CountingAllocator` during construction, not RSS.)* |
| **Gave up** | Some monolithic embedded state in HAProxy (`struct check` etc.) is decoupled into optional structures and indexed side arrays (`ServerCheckState`). |
| **Status** | **measured** — verified and pinned to ≤ 20 MB bound (without checks) and ≤ 35 MB bound (with checks) in `crates/alcyon-rt/tests/request_allocations.rs` (`sixty_thousand_backends_memory_bounded` and `sixty_thousand_backends_with_checks_memory_bounded`). |
| **Revisit if** | Backends require heavy embedded state that cannot be modeled compactly or shared across worker contexts. |

**Tripwire (T255, 2026-10-10):** `sixty_thousand_backends_with_checks_no_further_growth` in the same file pins the current cost (54,034,102 bytes, 180,072 allocations; +5% / +1%) so the baselined failure cannot grow silently; the 35 MB test stays the target. T304 moved its figures down to 35,525,575 bytes and 120,449 allocations (the test alone, `--exact`, as the gate runs it).

**2026-09-23: the with-checks figure moved to 47.09 MB and the bound was deliberately not
raised.** Implementing `option httpchk`, `http-check` and `tcp-check` (T36) took the
60,000-backend-with-checks measurement from 29.75 MB to 49,375,208 bytes:

```
before   29.75 MB   120,033 allocations
after    47.09 MB   120,042 allocations
```

The allocation **count** is unchanged — nine more across sixty thousand servers — so nothing
new is being allocated per server. Each `ServerCheckState` simply got bigger, because it now
carries the check configuration: method, URI, version, the expect rules, the tcp-check step
list. That is +289 bytes per server, and it is the cost of the feature rather than a leak.

`sixty_thousand_backends_with_checks_memory_bounded` fails at its 35 MB bound as a result,
and **it is being left failing on purpose.** `nudge-agy-8` set the rule when this bound was
created: *"Do not simply raise the bound. The bound is not the finding."* A bound that moves
whenever it is inconvenient measures nothing.

The reason not to optimise this now is more interesting than the number. Alcyon implements a
fraction of HAProxy's feature set, and every feature still to come — the shared idle
connection pool, stick-table synchronisation, the cache, `log-format` evaluation — will add
per-server or per-session state of its own. **We do not yet know what the memory profile of a
feature-complete Alcyon looks like**, so tuning a struct against today's partial set is
optimising toward a shape that will not exist. 47 MB is still 4.4× better than HAProxy's
207 MB for the same 60,000 backends, which is the comparison that matters, and it leaves
plenty of headroom to spend on correctness first.

The right time to revisit is when the feature set is close enough to HAProxy's that the
comparison is like-for-like. Until then this entry records the trajectory rather than a
target: **14.00 MB bare, 29.75 MB with TCP-connect checks, 47.09 MB with HTTP checks**, and
the next number belongs beside them.

**2026-10-04 (T160): the bytes above were one worker's; every worker held its own.** Each
worker got a clone of every `Proxy` (and of the parsed `Config`), and every proxy kept one
set of counters per thread. At 10,000 backends that was ~15 KB per backend per worker. The
workers now share one `Arc<Vec<Proxy>>` (`engine::Proxies`); nothing on the data path
takes it mutably (the compiler holds that line: `Proxies` has no `DerefMut`), and the rare
writer, a CLI or stats-page admin command, copies it for its worker with
`Proxies::make_mut`, as every worker had before. The redispatch's "avoid this server" moved
to a thread-local (`lb::with_avoided`); the counters are one set per proxy, as `HAProxy`'s
are per thread group; the fd table is reserved rather than filled (2 MB per worker at the
default 65,536 connections). Startup `VmRSS`, release build, `global maxconn 1000`, one
frontend and N backends of one server each (`/proc/<pid>/status`, 2 s after the bind
answers):

```
                       nbthread 1   nbthread 16   delta
HAProxy 3.5-dev8   10       22.0 MB       23.8 MB    +1.7
                 1k       30.7 MB       34.2 MB    +3.4
                10k      109.6 MB      130.6 MB   +20.9
Alcyon before      10       10.2 MB       44.8 MB   +34.6
                 1k       53.6 MB      367.9 MB  +314.3
                10k      450.4 MB    2,550.4 MB  +2,100
Alcyon after       10        8.0 MB        9.1 MB    +1.2
                 1k       33.1 MB       35.4 MB    +2.3
                10k      263.3 MB      277.6 MB   +14.3
```

Pinned by `crates/alcyon-rt/tests/worker_proxy_memory.rs`: an extra engine costs 153 KB
whatever the backend count (counting allocator), and the binary at `nbthread 16` stays
within 20 MB of `nbthread 1` at 10,000 backends. One thread at 10,000 backends is still
2.4x `HAProxy` (263 MB against 110 MB): that is per-backend heap in the one shared copy
(a suspect, not measured: the 22 predefined ACLs are compiled into every proxy), and is
the next number to chase.

**2026-10-11 (T304): back under 35 MB, 33.88 MB (35,525,575 bytes, 120,449 allocations, the test run alone).**
The figure had reached 52,598,206 bytes (50.16 MB), 180,070 allocations: ~877 bytes and
three allocations per server, of which the test's own `Server` lines are 192, the proxy
without checks 138, and the checks ~545. Per checked server there were a 440-byte `ServerCheckState`, a boxed 48-byte
`ServerCheckConfig` (the third allocation), and a scheduler task and timer node whose arenas
grew by doubling to 65,536. Now:

- `ServerCheckConfig` is an `Arc`, one per run of servers whose parameters are equal
  (`engine::server_check_configs`): one allocation per backend instead of per server.
- The resolved `option httpchk` / `http-check` / `tcp-check` configuration
  (`ResolvedCheckConfig`) is registered by the parser as an `Arc` shared by every server of
  the section that resolves to the same (it was a deep copy per server, two or three times
  over in the registry, and deep-cloned again on every check run); its compiled `http-check
  send` log-formats are shared the same way (`HttpSendFormats::shared_for`). This one does not
  show in the 60,000-server test, which builds its `Config` in code, and is the larger saving
  for a parsed configuration with HTTP checks.
- What only a running check uses (the protocol sub-state, its buffers, the `tcp-check`
  connect step, the check's variables, the fd number; the socket and its transport stay
  inline) is a `CheckRun` held while the check runs and
  returned to a per-thread pool when it ends (`CheckRunSlot`); after the first round of checks
  a check run allocates nothing for it, and memory is proportional to the checks in flight.
- `Scheduler::reserve` sizes the task arena and timer tree for the checks at boot.
- The proxy and server indexes are `u32`, the last check's `info` a `Box<str>`, and the
  check's start tick lives in its `CheckRun`.

`ServerCheckState` is 200 bytes (`struct_sizes.rs` bound lowered from 464). On the check path
nothing takes a lock or a reference count that did not before: a TCP-connect check touches
no `Arc`; an HTTP or `tcp-check` run clones the `Arc` of its resolved configuration where it
used to deep-clone the configuration itself. The margin is 1.17 MB (~20 bytes per server):
the next per-server field belongs in `CheckRun` or behind a pointer. Of the figure, ~540 KB
and ~378 allocations are the process's one-time initialisation, paid by whichever engine is
built first: 358 KB of it is compiling the predefined ACL `HTTP_URL_ABS`'s regex
(`url -m reg ^[^/:]*://`), 82 KB `LOCALHOST`, 81 KB the sample registry. The regex is the
next thing to look at if this number is chased again.
Trajectory: **14.00 MB bare, 29.75 MB with TCP-connect checks, 47.09 MB with HTTP checks,
50.16 MB at T255, 33.88 MB after T304.**


### 6.6 Map converters in-memory caching — **resolved**

`match_map` in `crates/alcyon-sample/src/registry.rs` once called `std::fs::read_to_string` and
scanned the file linearly for each sample evaluation. Since T251 a map file is a pattern
reference (`crates/alcyon-sample/src/patref.rs`, HAProxy's `pat_ref`): read and indexed once
for each match method (`PatTable`), held in the process-wide `MAP_REFS` registry by path, and
changed in place, one entry at a time, by the CLI (`add/set/del/clear map`).

Gained: no per-request filesystem I/O or re-parsing; a CLI change is what every worker matches
on its next request, as in HAProxy.
Gave up: two `RwLock` read acquisitions per lookup (`MAP_REFS`, then the reference's own), shared
cache lines written by every reader across threads on the data path.
Status: **resolved** — lookups in `crates/alcyon-sample/tests/sample_semantics.rs`, CLI answers in
`tests/ops_patref_cli.rs`. The lock cost on many threads is not measured.

### 6.7 Request and response header size limit -- **resolved 2026-10-10 (T265): Alcyon matches HAProxy**

| | |
|---|---|
| **Was** | Alcyon compared the wire length with `tune.bufsize - tune.maxrewrite` (3072 bytes at 4096/1024); HAProxy 3.5 accepts 2997, because its HTX block descriptors and start line take buffer space first. |
| **Now** | T265 models HAProxy's HTX cost for request and response heads (`txn::htx_head_cost`, `htx_response_head_cost`): 2997 bytes at 4096/1024, and the same per-repeated-header cost, measured to the byte against HAProxy 3.5-dev8 (crates/alcyon-rt/tests/request_head_limit.rs; tcp_proxy's boundary test corrected to the measured 2997/2998). A response head too large now gets 502 at once instead of a 504 after `timeout server`. With the default maxrewrite both give the same clean step (T272 D1). |
| **Revisit if** | HAProxy changes its HTX layout (the model is a byte count per block, not a copy of HTX). |

### 6.8 HTTP/2 flood mitigation knobs off by default for HAProxy compatibility

| | |
|---|---|
| **Gained** | Strict compatibility with HAProxy 3.5's tuning model. Knobs implemented and wired directly to `H2MuxContext`: `tune.h2.fe.max-total-streams` (stream cap per connection), `tune.h2.fe.glitches-threshold` (graceful `GOAWAY` advertising future stream `0x7fff_ffff` with `NO_ERROR` at 75%, hard close `GOAWAY` with `EnhanceYourCalm` at 100%), and `tune.h2.fe.max-rst-at-once`. Legitimate clients generating occasional stream resets (e.g. browser navigation cancels) are not prematurely terminated. Unimplemented `tune.glitches.kill.cpu-usage` is explicitly refused at parse time rather than silently ignored. |
| **Gave up** | Secure-by-default behavior. Shipping flood mitigations defaulted to zero (disabled) means an unconfigured proxy does not automatically kill rapid reset floods. |
| **Status** | **measured and verified** — verified in `crates/alcyon-rt/tests/h2_flood_knobs.rs` (all 3 tests pass: unconfigured flood survival, `max-total-streams` cap enforcement, and graceful 75% `GOAWAY` preceding hard close) and `crates/alcyon-rt/tests/h2_multiplexing.rs`. |
| **Revisit if** | Once compatibility is established. HAProxy's defaults here are compatibility decisions, not security ones. Shipping a flood mitigation off by default means an unconfigured Alcyon has none, and "HAProxy does it too" is a reason, not a justification. Revisit once compatibility is established: a proxy whose stated purpose is surviving hostile traffic has a weak argument for inheriting a permissive default it did not choose. |

### 6.9 QUIC stays declined — the architectural constraint is fd-per-session, not HTX — **superseded: QUIC/H3 built in M2 (4.2)**

> **History.** This was the case for declining QUIC, as of early October 2026. M2 reversed it:
> the "revisit if" below came true (a datagram path, `alcyon-mmsg`, and QUIC sessions that are
> not file descriptors, `alcyon-quic`). The `quic+`/`quic4@`/`quic6@` prefixes are no longer
> refused. The HTX analysis stays valid, and HTTP/3 does go through HTX as HAProxy's `h3.c` does.

| | |
|---|---|
| **Gained** | Architectural clarity and focus. Verified against the HAProxy codebase that HTX is not a blocker or dead end for QUIC/H3: <br>- `HTX introduced in HAProxy`: 2018-10-22 (`a3d2a16fa`)<br>- `QUIC mux introduced`: 2021-02-18 (`dfbae766b`)<br>- `htx_` calls in `src/mux_quic.c`: **0**<br>- Distinct `htx_` calls in H2 path: 40 (`mux_h2.c` + `h2.c`)<br>- Distinct `htx_` calls in H3 path: 30 (`mux_quic.c` + `h3.c`)<br>- QUIC-specific API in `htx.h`: **none**<br>HTX is 28 months older than any QUIC code in HAProxy and does not touch `mux_quic.c` (which operates on per-stream `qcs` buffers, converted to HTX by `h3.c` using a subset of H2's HTX API). |
| **Gave up** | QUIC / HTTP/3 protocol support remains declined (bind prefixes `quic+`, `dgram+`, `quic4+`, `quic6+` are refused by name at config parse time). |
| **Status** | **measured and verified** — the actual constraint is the fd-per-session architecture in `crates/alcyon-rt/src/proxy.rs` (`pub struct TcpSession { pub cli: OwnedFd, ... }`), where thousands of UDP QUIC connections share a single socket demultiplexed by Connection ID. The architectural commitment is not to deepen the fd-per-session assumption gratuitously across `alcyon-rt`. |
| **Revisit if** | Concrete user requirements demand UDP datagram I/O (`recvmmsg`/`sendmmsg`/GSO/GRO) and the session abstraction is decoupled from owning a single file descriptor. |

### 6.10 Caller-borrowed HTX buffer and zero-allocation data path

| | |
|---|---|
| **Gained** | `HtxSlice<'a>` operates directly over caller-provided byte slices backed by pooled `Buf` (`alcyon-rt/src/buf.rs`). `HtxBuffer::with_capacity` (16,384 B) and `HtxBuffer::to_h1_wire` (8,192 B) eliminated completely from the data path. Total steady-state request allocations dropped from 16 allocs / 25,038 bytes to 5 allocs / 124 bytes (`allocprofile`), and to 0 since the pool series (6.13). |
| **Gave up** | Borrow checker lifetimes require scoped borrows around `HtxSlice::new(raw_slice_mut)` in `TcpSession` and separate scratch buffers for downstream rule modifications. `HtxBuffer` becomes an ownership convenience for unit/differential tests rather than a data-path type. |
| **Status** | **measured** — 0 allocations for `HtxBuffer::with_capacity` and `to_h1_wire`; 0 per keep-alive request now, pinned in `crates/alcyon-rt/tests/request_allocations.rs` (5 allocs / 124 bytes when this entry was written). |
| **Revisit if** | Dynamic reallocation of HTX buffers becomes necessary for requests exceeding standard buffer size classes. |

### 6.11 HAProxy C FFI Differential Oracle (`alcyon-h1-sys` & `ParserKind::HaproxyFfi`)

| | |
|---|---|
| **Gained** | Pure C reference parser integration for differential testing without modifying the main daemon. Compiles reference HAProxy `h1.c` and `http.c` with a minimal stub crate (`crates/alcyon-h1-sys`). Differential testing validates 100% agreement on framing violations and documents exact semantic differences. |
| **Gave up** | Feature-gated behind `haproxy-ffi` (default off). HAProxy's C parser performs in-place byte mutation on unfolded headers (`start[eol] = ' '`), requiring an isolated mutable scratch buffer in the FFI adapter to prevent SIGSEGV on `.rodata` slices. |
| **Status** | **measured** — 20 test vectors in `haproxy_ffi_differential.rs` passing, zero unsafe in `alcyon-proto`, unsafe isolated to `alcyon-h1-sys`. |
| **Revisit if** | Upstream HAProxy changes C header parsing function signatures in future 3.x releases. |



### 6.12 `str` samples and variables stay UTF-8 (`String`), not arbitrary bytes — **decided 2026-10-10: leave unimplemented**; **sample half replaced 2026-11-02 (R2): samples are bytes on the data path**

> **R2 (2026-11-02, user decision 2026-11-01, D-18: bytes like HAProxy, no UTF-8 validation or
> re-encoding).** The "`str` samples stay UTF-8" half below is retired for the data path. A
> sample there is `Smp<'a>` (`crates/alcyon-sample/src/sample.rs`): `Str`/`Bin` are `Cow<'a, [u8]>`,
> borrowed from the HTX blocks for `req.hdr`/`hdr`/`req.fhdr`/`res.hdr`/`res.fhdr`, `path`,
> `pathq`, `url`/`req.uri`, `query`, `req.cook`/`res.cook` (no spare string, no UTF-8 check:
> `compiled_expr.rs` `a_header_acl_takes_no_spare_string`, `a_rule_run_validates_no_utf8`),
> owned once a converter makes new bytes. The matchers (`-m str/beg/end/sub/reg/len/dir/dom`,
> `-i` folding ASCII only) and the converters `lower`, `upper`, `field`, `word`, `url_enc`,
> `json` work on the bytes; `UserRegex::Linear` is `regex::bytes::Regex` with Unicode off (a
> byte is a character, as PCRE2 without UTF: `\xe9` and `[\x80-\xff]` are bytes), `Backtracking`
> stays `fancy-regex` over the bytes read one character each. Measured against HAProxy
> 3.5-dev8-885761-29: `crates/alcyon-sample/tests/it/bytes_samples.rs` (552 rows, 31 differed
> before, 0 now), `crates/alcyon-rt/tests/it/bytes_samples_oracle.rs` (ACLs, converters,
> `set-header`, log line). **What is left as `String`** (bytetext, lossless): the text form
> `Sample` that the by-name entry points (CLI, tests, `get_fetch(..).func`) and the converters
> not yet ported take; variables (R4); log-format and rule-format rendering (R4); a converter
> without a bytes form converts its input to text and back. Why two forms: the specification
> test `tests/sample_semantics.rs` (`tools/checkin.sha256`) reads `get_fetch("uuid").func` as a
> `Sample::Str(String)`, so the text form keeps the name `Sample`.

> **Revisited 2026-10-17 (T363a, T364).** Bytes are now kept losslessly (bytetext; before T363a a binary sample stored in
> a variable lost every byte >= 0x80 to U+FFFD, which broke `secure_memcmp` against a decoded hash). What remains is
> the lost **type**: a variable is always `str`, so HAProxy's `bin -> str` NUL cut and typed `set-var` conditions differ
> (measured table in tasks/T364-typed-variables.md; reg-tests `hashes.vtc`, `cond_set_var.vtc`). T364 plans typed variables.
>
> **T364 S2 (2026-10-18): the type half is done.** A variable holds a `Sample` (`crates/alcyon-sample/src/vars.rs`),
> so `var()` gives back what was stored and casts start from that type, as in HAProxy. What stays decided as above is
> the other half only: `Sample::Str` is a `String` (bytetext), not bytes.
>
> **The table below is the 2026-10-10 decision as written.** Since R2 its "Gained" holds only for what is still
> `String` (the text-form `Sample`, variables, log-format rendering; R2 note above); data-path samples are bytes.

| | |
|---|---|
| **Gained** | Every `str` sample, variable and log field is a Rust `String`: valid UTF-8 by construction, so no converter, regex or log writer has to handle invalid sequences, and `fancy-regex` (which has no byte API) can match every subject. No migration of ~1,200 lines of sample/variable code and ~290 test sites (cost measured by T272 D2, `tasks/T272-progress.md` on agy/T272D fa727b0). |
| **Gave up** | Byte-exact parity where HAProxy cuts or carries non-UTF-8 data in a `str`: `concat` past 16383 bytes keeps exactly 16383 bytes in HAProxy (a cut inside a multi-byte character), Alcyon backs up to the character boundary (16382 or 16383, measured by T265). `str` converters fed non-UTF-8 input do not see the raw bytes HAProxy would. |
| **Status** | **measured** — the 1-byte `concat` difference by T265 (`tasks/T265-progress.md`); the cost by T272 D2. No workload is known to depend on non-UTF-8 `str` samples. |
| **Revisit if** | An operator's configuration demonstrably needs raw non-UTF-8 bytes in `str` samples or variables (e.g. a binary header value round-tripped through a variable), or a reg-test on the board fails because of it. Then do it as one dedicated task after T260, with the regex question (lossy match or refuse) decided first. If everything works, leaving it unimplemented is the safer choice: a byte-string data path removes a guarantee the rest of the code relies on. |

### 6.13 Object pools and a request path with no malloc — **built (S1-S5, S7, 2026-10-24/25); S6 (buffer wait queue) in part (2026-10-25)**

| | |
|---|---|
| **Gained** | One pool abstraction, `alcyon_alloc::Pool` (6.28; design `docs/design/memory-2026-10-24.md`), that every Alcyon cache is declared with (`declare_pool!`); `harness/pool_layout.py` fails the gate on a `thread_local!` cache that is not (its allowlist is empty since S4). The keep-alive request path makes 0 allocations on the shipped binary (`crates/alcyon-rt/tests/request_allocations.rs`; over TLS `tls_request_allocations.rs`, 6.22), and an allocation Alcyon owns that fails refuses one stream or connection, not the process (6.23). |
| **Gave up** | For now, HAProxy's emergency buffers (`tune.buffers.reserve`) and the waits of a local reply and of the TLS receive buffer: those still fail their stream (S6 below). Allocations inside rustls, h2 and std stay infallible (list below). HAProxy's `-dM` pool debugging beyond `fail`/`no-fail`: there is nothing to poison in an allocator-backed pool (`docs/differences.md`). |
| **Why it matters** | The user's requirement (2026-10-17): a request must not need a malloc. In Rust a failed allocation aborts the worker (`handle_alloc_error`), a denial of service instead of one failed request; HAProxy fails only that stream. |
| **Status** | **Built and measured.** What was done, with commits and measured deltas: `docs/design/memory-2026-10-24.md` section 10. Cost of the whole series on the request path: within the +0.5% budget of AGENTS.md 8 per slice (merge messages of 0805a946, 406ad144, 39eaa6ff, da8524ca), and S7 took 16.4% off the rules scenario (6.28 "After the series"). |
| **Open** | **S6** in part (`docs/design/memory-q3-2026-10-25.md`, branch mem/s6): the request buffer (`DB_MUX_RX`) and the response buffer read from the server (`DB_SE_RX`) wait in per-thread queues by class (`crates/alcyon-rt/src/buf_wait.rs`) and are woken when a standard buffer is given back on the thread (`Buf::drop` -> `buf_wait::offer`). Still failing their stream as in S5: a local reply with no buffer (`DB_MUX_TX`, closed), the TLS receive buffer (`xprt.rs`), HTTP/2 streams (`h2_bridge`). Not built: emergency buffers, so `tune.buffers.reserve` is still refused at load (`crates/alcyon-config/src/parser/global.rs`, AGENTS.md 5); the queues' check on every take (HAProxy's `bufq_map` test in `b_alloc`), so a take served from the thread cache can overtake a waiter woken for the same buffer (it is put back at the front of its queue). |
| **Revisit if** | The Q3 measurement shows a blog-class slow-client load that HAProxy serves by queueing and Alcyon answers with 500s (then S6), or a soak shows RSS growing across bursts (then Q1's floor or Q2). |

**Q1-Q5 as decided** (design section 8, user-approved 2026-10-24), and where the code does it:

| | Decision (design section 8) | Where |
|---|---|---|
| **Q1** grow or fixed | "(a) grow and keep, with per-pool floors (buffers 64/thread). Fixed pre-sizing stays an opt-in for later (`tune.memory.prealloc`, needs explicit `maxconn`/`-m`)." | Floor 64 on the three buffer pools: `declare_pool!`s in `crates/alcyon-rt/src/buf.rs` (S2); floor objects do not count against `tune.memory.hot-size` (6.28 "Buffers"). `tune.memory.prealloc` does not exist: not built, not accepted. Under `-m` the arenas are presized for the budget (6.25). |
| **Q2** give back after a burst | "(b) keep the peak within the budget, as HAProxy; memory returns only through hot-size eviction and `pool_gc`." The leak test becomes "no growth after the first burst". | A close never shrinks an arena (`trim_tail` removed); `Engine::compact_arenas` runs under `pool_gc::poll()` (S4, 6.28 "Arenas"). Test `crates/alcyon-rt/tests/memory_baseline.rs` `mixed_traffic_no_growth_after_the_first_burst`. Pools evict by the 3/4-7/8 rule (`crates/alcyon-alloc/src/pool.rs`). |
| **Q3** no buffer available | "M1: fail the stream (S5); then HAProxy's wait queue (S6)", not settled by the 2026-10-24 runs. | S5 done: fallible `Buf`/session take, `pool_gc` and one retry, then the stream fails (6.23 "After S5"). **Measured 2026-10-25** (`docs/design/memory-q3-2026-10-25.md`): HAProxy never fails a stream for want of a buffer, serves the streams under way before new connections, answers a waiter's `timeout client` `408 cR--`; Alcyon (S5) cut responses (`ID--`) and reset new connections. **Decided: queue (S6)**, built in part, above. |
| **Q4** 0 where HAProxy mallocs | "(a) 0." | `request_allocations.rs`, `tls_request_allocations.rs`; the exceptions are the list below. |
| **Q5** `show pools` names | "(a) HAProxy's name where the object corresponds, Alcyon names otherwise, `users 1`, no `[SHARED]`." | Names come from the `declare_pool!` spec (`spare_str`, `spare_list`, `scratch_str`, `scratch_bytes`, `buffer`, `small_buffer`, `large_buffer`, `logline`, `caphdr`, `vars`, ..., and the arenas `session`, `appctx`, `task`). `users 1` was not re-checked in this slice. |

**What stays on the heap, and why.**

- **TLS handshakes**: every TLS of the binary (TCP, QUIC, the log forwarder) is on rustls 0.24 since T461 (6.22, 6.27); rustls 0.23 is left only in the test clients. A steady-state keep-alive request makes 0 allocations (TCP TLS and HTTP/3); a TLS **handshake** still allocates inside rustls/ring (not pooled, not counted as zero).
- **h2/HPACK/QPACK decoder and std internals**: infallible; a failure there aborts (6.23 status). Not pooled.
- **Configuration**: the parsed config, the regex and `Expr` caches built at load, userlists and debug destinations (`harness/pool_layout.py` `NOT_CACHES`, with a reason each). Built before traffic; they do not grow per request.
- **Per-thread state that is not a cache** (S3 progress, `tasks/S3-progress.md`): crash and watchdog state, `pool_gc`'s seen-set, the promex trash held across fills, engine flags, counters, thread ids, `capture_write`'s state, the load-balancer avoid list, check last-run state.
- **Rule paths still evaluated through `Expr::cached` by text** (S7 did not reach them, `tasks/S7-progress.md`): tcp-request/-response rules, `track-sc` keys, `set-src`/`set-dst`, `redirect`/`return` formats and the log path. They hold no per-request allocation that the allocation tests catch, but they cost instructions; follow-up T455.
- **Reading a `str`/`bin` variable** copies it into an owned `Sample` (older note, T364 S6); not re-measured here.

**Older plan and measurements** (2026-10-17/18, superseded): HAProxy has 69 named pools with a 512 KB per-thread cache and does not pre-allocate (2 buffers + 4 emergency per thread at start; grows, never shrinks), `docs/design/pools-2026-10-18.md`; Alcyon on 2026-10-17 made about 6 malloc/free pairs, 273 bytes per request (`~/ibex-worktrees/review/pools-haproxy-vs-alcyon-2026-10-17.md`); HAProxy mallocs on `set-var` (2 per request) and with OpenSSL (9 per TLS keep-alive request, 714 per new TLS connection). The 2026-10-24 design replaced the P0-P9 slices of that document.

### 6.14 Slow-client defences not implemented yet — **not a decision to leave out; tracked in T349 for M1**

| | |
|---|---|
| **Gained** | Nothing; these were missed, not traded. Everything else a blog uses against slow clients matches HAProxy (docs/differences.md "Slow clients"). |
| **Gave up** | `maxconnrate`, `maxsessrate`, `rate-limit sessions` and `timeout client-fin` are refused at load. `tcp-request content` rules decide on a partial first segment instead of waiting for the inspect delay (false rejects of slow clients). |
| **Status** | **measured** 2026-10-17 live against HAProxy 3.5-dev8 (T349 audit). The HTTP/2 idle timers (`timeout http-keep-alive`, then `timeout http-request`, then `timeout client`, as `h2c_update_timeout`) were fixed the same day (T349a). |
| **Revisit if** | Done when each is implemented with an oracle test, or deliberately refused with a reason recorded here. |

### 6.15 Keywords refused instead of accepted and dropped (T351, T358 #4) — **not implemented; refused at load**

| | |
|---|---|
| **Gained** | AGENTS.md rule 5: an operator never gets a keyword that parses and does nothing. Each one below used to load and be ignored (or, for `fc_rtt`, always return 0). |
| **Gave up** | `fc_rtt`, `fc_rttvar`, `bc_rtt`, `bc_rttvar`: reading `TCP_INFO` needs `getsockopt` with a C struct, which neither `nix` nor `rustix` exposes and `alcyon-rt` forbids `unsafe`; the reg-test `sample_fetches/tcpinfo_rtt.vtc` now fails at load. (`resolvers` sections were on this list until M2: since T484/T489 they are parsed (`crates/alcyon-config/src/parser/resolvers.rs`) and resolve at run time (`alcyon-dns`, `crates/alcyon-rt/src/resolvers.rs`: servers that name one, `do-resolve`, `parse-resolv-conf`; 6.31 #4 and #12). `resolve-prefer` and `resolve-net` reach the resolver; whether `init-addr` and `resolve-opts` reach the data path was not re-checked on 2026-11-09.) `-dM` in every form except `-dMfail` and `-dMno-fail` (S5; the poison, tag and use-after-free forms need HAProxy's per-object pools; `docs/differences.md`). `no <keyword>` other than `no option` and `no log` (HAProxy refuses those too, with the same message). |
| **Status** | **measured** 2026-10-17 against HAProxy 3.5-dev8 `-c` (exit code and message). |
| **Revisit if** | A blog configuration needs RTT in its logs (then a small audited `unsafe` wrapper for `TCP_INFO` in `alcyon-mmsg` or `alcyon-alloc`'s style). `resolvers`: done. |

### 6.16 `Tw` 1 ms on a cold first request where HAProxy logs 0 (T367) — **resolved (T375): stamped from the loop's per-iteration clock**

| | |
|---|---|
| **Gained** | Each log timer is a real clock read (`Instant::now()`) when the event happens, so `%Tw`, `%Tc`, `%Tr`, `%Ta` are elapsed time to the millisecond even inside one event-loop iteration. |
| **Gave up** | HAProxy stamps `request_ts` (src/http_ana.c) and `t_queue` (src/backend.c) from `now_ns`, the thread's clock refreshed once per loop iteration (`clock_update_date` in `run_poll_loop`, src/haproxy.c:2246, 2287): a request parsed and connected in the same iteration logs `Tw` 0 by construction, whatever ran in between. Alcyon reads the clock twice, so `Tw` is 1 whenever a millisecond boundary falls between the reads: P ≈ gap / 1 ms. Measured 2026-10-18 (`strace --seccomp-bpf -e trace=read,socket -T -tt`, host load ~10): request `read` return to `socket()` is 426-729 µs on a debug build's first request (273-381 µs on its second), 133-269 µs cold and 100-129 µs warm in release. Under that strace the debug first request logged `Tw` 1 in 3 of 4 runs, the second 0 of 4 (VV-13's observation); without strace 0 of 8 (debug) and 0 of 12 (release): the gate's load is what pushed a cold debug request past a millisecond. |
| **Why it matters** | The cold cost is real but once per worker: the first request allocates the 16 KB HTX buffer (`htx_reserve` → `Buf::alloc_if_needed` → `buf::alloc_standard`, `vec![0u8; 16384]`; the request buffer was already taken by the listening probe) and 8 small objects — 14 allocations / 18,273 bytes against 5 / 181 bytes for every later request (`tools/allocshim`) — and takes 8-10 minor page faults (3-4 zeroing the fresh buffer, 2 in glibc's heap top, 1-2 stack growth; `perf record -e page-faults/period=1/u`); it costs about twice the CPU of a warm request (`cycles/freq=20000/u`: 17-26 vs 6-17 samples debug, 9-14 vs 5-7 release), spread over the path, no single initialiser. It does not recur: the pool keeps 64 spare buffers per thread and `trim_idle` runs only after 64 fresh allocations, so after a 3 s idle the next request still made 5 allocations. HAProxy's first request pays the same (one aligned 20,832-byte allocation, 3 faults, 0 afterwards, same shim with `-db`); its `Tw` cannot show it. Not from the 2026-10-11..18 merges: the 2026-10-10 release binary makes the same first request (15 allocations / 18,321 bytes, then 6 / 229; one 48-byte allocation per request that Z1 has since removed). |
| **Status** | **measured** 2026-10-18 (T367). Note for whoever samples `allocshim` right after the listening probe: the 142 MB / 1,135 allocations it then attributes to the first request are start-up (the session arena's `with_capacity(65536)` of 1592-byte entries is 104 MB virtual, untouched, shrunk to 128 entries by `trim_tail` after the first session) — settle 0.3 s first. |
| **Resolved** | T375 (2026-10-18): every log timer (`StreamLog::start`, `first_byte_now`, `request`, `queue`, `connect`, `data`, the close time and `Ta` of the line) is read through `txnlog::loop_now()`, the thread's clock set once per loop pass right after the poller (the same `Instant` that gives the scheduler's tick, so no extra clock read). Two events of one pass share a timestamp, as `now_ns`: a request parsed and connected in one pass logs `Tw` 0 under any load. `Ta`/`Tr` now move by at most one pass (HAProxy's semantics). Test `cold_start_timers` (10 cold starts under CPU burners): red before (`Tw` 3, run 6), green after. About 10 clock reads per request fewer. |

### 6.17 `tune.vars.*` accounting differs from HAProxy's in four places (T364 S5) — **measured 2026-10-18; accepted**
| | |
|---|---|
| **Implemented** | The six `tune.vars.{global,proc,sess,txn,reqres,check}-max-size` limits (`strtol` into `unsigned int`, as `vars_max_size`) are enforced by `var_accounting_add`'s nesting (req/res in reqres, txn, sess; txn in sess; check in check and sess; all in proc and global). Cost per variable `VAR_STRUCT_COST` = 88 bytes (x86-64 build of 3.5-dev8: a limit of 87 refuses one `int`, 88 takes it) plus the bytes of a `str`/`bin`/unusual method. `tune.vars.from-map.max` is accepted; `set-vars-from-map` stays refused, so nothing reads it. |
| **Differs 1** | A `str` that does not fit turns the variable into a `bool` in both, but HAProxy's `bool` keeps the old integer in the union: `int(7)` then a 10-byte `str` under `txn-max-size 90` prints `7` and `add(1)` gives 8. Alcyon stores `Bool(old != 0)`: `1` and `2`. Decided by the user (Q1). |
| **Differs 2** | HAProxy creates a `proc.` variable (88 bytes, permanent) for every name the configuration mentions (`set-var(proc.x)`, `var(proc.x)`), at load; a limit too small makes the load fail (`error detected ... while parsing 'http-request set-var(proc.b)' rule : (null)`), and a txn variable is refused after `proc-max-size 100` once one such name exists. Alcyon charges a `proc.` variable when it is first set, and refuses nothing at load. |
| **Differs 3** | The `proc`/`global` total is the `proc.` variables plus the variables of the stream that is running, not those of every session. HAProxy's counter is process-wide. S6 (store) and S7 (sessions) are where the other sessions' counters can be kept. |
| **Differs 4** | `sess-max-size` counts one stream's variables; with several H2 streams on a connection HAProxy shares one `sess` counter (S7). |
| **Status** | `check-max-size` is enforced (`vars::set_in`, check.rs `run_var_rules`) but has no end-to-end test. |

### 6.18 No finite-field DHE (`DHE-*` ciphers, `ssl-dh-param-file`, DH in `crt` files) — **decided 2026-10-18: not supported; ECDHE only**
| | |
|---|---|
| **What HAProxy does** | With OpenSSL, a `bind ... ciphers "DHE-RSA-AES256-GCM-SHA384" ssl-max-ver TLSv1.2` offers TLS 1.2 finite-field Diffie-Hellman, with parameters from `ssl-dh-param-file`, from a DH block appended to the `crt` PEM (also via `set ssl cert`), or generated to the size of `tune.ssl.default-dh-param` (capped by the key size). `reg-tests/ssl/ssl_dh.vtc` checks it with `openssl s_client` ("Server Temp Key: DH, 2048 bits"). |
| **Why Alcyon has none** | rustls 0.23 (0.23.45 in the tree) parses DHE in its TLS 1.2 handshake and has a `SupportedKxGroup::ffdhe_group` hook, but neither of its crypto providers ships a DHE cipher suite or an FFDHE key-exchange group. Alcyon uses the `ring` provider (crates/alcyon-tls/Cargo.toml), whose groups are X25519, P-256 and P-384. Offering DHE would mean Alcyon writing its own provider: TLS 1.2 DHE suite definitions plus a constant-time modular exponentiation over 2048-4096-bit numbers. That is new crypto code of our own, which is exactly what the memory-safety rule for dependencies (pure-Rust, no home-made crypto) and the sealed TLS trait (§3.3) are there to avoid. |
| **Why that is acceptable** | rustls leaves FFDHE out by design. ECDHE gives the same forward secrecy, faster, with standard curves. DHE carries a history of weak or custom primes (Logjam, 2015), servers that reuse the key, and the Raccoon timing attack on TLS 1.2 DHE (2020). Browsers no longer offer DHE suites (Chrome since 2016, Firefox since 2020), so a client that can only do DHE is a very old or embedded one. |
| **What Alcyon does** | TLS 1.2 and 1.3 with ECDHE (X25519, P-256, P-384). `tune.ssl.default-dh-param` is accepted and has no effect (parser/mod.rs inert list): there is no DHE for it to size, so a config written for HAProxy keeps loading. `ssl-dh-param-file` is refused at load, but only as an unknown keyword (`unknown keyword 'ssl-dh-param-file' in 'global' section`, checked 2026-11-09): the message naming this section that T399 planned was not built, and how a DHE cipher name on `ciphers` and a DH block in a `crt` PEM are handled was not re-checked. |
| **Board** | `ssl/ssl_dh.vtc` cannot pass; T399 marks it OUT_OF_SCOPE in the runner. |
| **Status** | **decided** (user, 2026-10-18). |
| **Revisit if** | rustls or a provider we already depend on ships FFDHE, or a user brings a client that cannot do ECDHE. |

### 6.19 `ssl_f_*` certificate fetches: OID names and DN charsets (T398)

`ssl_f_der`, `ssl_f_sha1`, `ssl_f_serial`, `ssl_f_version`, `ssl_f_notafter`, `ssl_f_notbefore`,
`ssl_f_sig_alg`, `ssl_f_key_alg`, `ssl_f_s_dn` and `ssl_f_i_dn` read the certificate the resolver
picks for the ClientHello (`alcyon_tls::x509`, a bounds-checked DER walk; no OpenSSL). Gap against
HAProxy: attribute-type and algorithm OIDs are named from a table of the common ones. `OpenSSL`
knows many more short names; Alcyon shows a missing attribute as dotted (`1.2.3.4`) and a missing
signature or key algorithm as `UNDEF`. DN values are copied as raw bytes (no charset conversion
of BMPString/UniversalString) in the one-line form; `rfc2253` dumps non-text types as `#<hex>`.
The `ssl_c_*` fetches (the peer's certificate) are not implemented here.

### 6.20 rustls allocated 3 times per TLS request — **closed by T440 (6.22): TCP TLS on rustls 0.24.0-dev.2, 0 per request; history below**

| | |
|---|---|
| **Gained** | `rustls 0.23.45` (pure Rust, memory-safe, `#![forbid(unsafe_code)]` in `alcyon-tls`) with its buffered `ServerConnection`/`ClientConnection` API, which is the simple one to use. |
| **Gave up** | Zero allocations per steady-state keep-alive TLS request. The allocation survey of 2026-10-19 (`~/ibex-worktrees/review/alloc-survey-2026-10-19/`, `asurv.sh`) counts **3 per request inside rustls**: `read_tls` filling rustls's own receive buffer, `take_received_plaintext` -> `into_vec`, and `encrypt` -> `PrefixedPayload::with_capacity` (one per outgoing record). Everything Alcyon owns on that path is at 0. For scale, HAProxy with OpenSSL makes 13.2 mallocs per TLS keep-alive request with the same probe (8.6 from OpenSSL, 4.5 `posix_memalign` from its own pool refills: `hap-tls-h1s.txt`), so the gap is against Alcyon's own goal of 0, not against the oracle. |
| **Why not fixed now** | 0.23's `unbuffered` API removes the two receive-side allocations (decryption in place in our buffer) but keeps the one per record on send: `MessageEncrypter::encrypt` returns an owned `OutboundOpaqueMessage`, and it is a public trait, so the fix is a breaking change that cannot be backported to 0.23. The `unbuffered` module is removed in 0.24, so porting to it would gain 2 of 3 and then have to be redone. |
| **Plan** | Upstream already has the fix: rustls#2940 (externalized input buffers, merged 2026-07-07) and rustls#3127 (caller-provided `MessageEncrypter` output, merged 2026-07-22), in `0.24.0-dev.1` (2026-07-23) and `0.24.0-dev.2` (2026-10-14). In 0.24, `Connection::read_tls(&mut dyn TlsInputBuffer, &mut Vec<u8>)` decrypts in place in a caller buffer and `write(plaintext, &mut Vec<u8>)` encrypts into a caller `Vec`: 0 allocations with a reused `Vec`. T437 part 5a ports `alcyon-tls/src/transport.rs` and `alcyon-rt/src/xprt.rs` (~35 call sites, frontend and backend; not QUIC) to it, backing the input with the pooled `Buf` and keeping a pooled, reused output `Vec` per connection. Prototype on `0.24.0-dev.*` in a branch; merge only once 0.24.0 is released. Notes: `upstream/rustls-caller-owned-buffers.md`. |
| **Status** | **measured** 2026-10-19; superseded by 6.22 (T440 ported to the 0.24 dev release). Nothing to file upstream (the change exists); once the port runs on a dev release, report on rustls#3068 or #3127 whether a proxy's steady state has 0 allocations per TLS record. |
| **Revisit if** | rustls 0.24.0 is released (port, then the TLS keep-alive scenario of the allocation test goes to 0), or the 3 per request show up as a cost in a TLS soak before then. |

Related and shipped (T437 5b): `tune.alcyon.zero-buffers` zeroes the used part of a
buffer when it is released, so decrypted plaintext does not outlive its owner in the pools.
Default **off** since S1 (user 2026-10-24: "to keep the benchmarks against haproxy fair ... it
shows us where the performance gaps are"; HAProxy wipes nothing either; on the rules scenario,
ab1, off saves ~840 instructions per request). With it off, request and response bytes of the
plain I/O buffers stay in pooled or freed memory until overwritten. The TLS record buffers
(`alcyon-tls` `conn::wipe_vec`, `transport.rs`) no longer follow it: they follow their own
`tune.alcyon.ssl-zero-buffers` (default **on**, S2; 6.28). The
rustls-owned buffers are not Alcyon's to zero; rustls zeroizes its key material (the plaintext it holds internally is the 3-allocation gap above).

### 6.21 Spare strings for the rules (T437) — **closed 2026-10-25: on `alcyon_alloc::Pool` since S1 (6.28); wiped only with `tune.alcyon.zero-spares on`**

The header rules, formats, ACL fetches and `return` replies reuse per-thread strings
(`alcyon_sample::spare`, `alcyon_rt::reuse`) instead of allocating each request: a string that leaves
a header list or a sample goes back to its thread's spares, and the next one takes it with its
capacity. That is what brings the survey's rules from 65 allocations per request to 0 (and
`http-request return` from 4 to 0; `crates/alcyon-rt/tests/request_allocations.rs`). Since S1 (as
fix/t444 did) a new connection's method and URI (`ReqText`) come from the spares too.

| | |
|---|---|
| **Bound** | As `HAProxy`'s per-thread hot cache: since S1 the spare strings (`spare_str`), header lists (`spare_list`) and the scratch buffers (`scratch_str`, `scratch_bytes`) are `alcyon_alloc::Pool`s, and their footprints together stay under `tune.memory.hot-size` (524288 when unset, parsed as `HAProxy` parses it): past 3/4 of it a pool evicts down while it holds more than its share, past the whole of it the largest pools are evicted across (`pool_put_to_cache` / `pool_evict_from_local_caches`). Also at most 512 strings of 16 KiB and 16 lists. Before S1: 512 × 16 KiB = 8 MiB per thread (`tests/spare_strings.rs` measured 7864320 bytes kept after 600 requests at once; under 524288 now). |
| **Other caches** | `hot-size` bounds every `Pool`, which since S2/S3 includes the buffer pools and the box caches; the session, applet and task arenas are `Arena`s with their own rule (keep the peak, compact under `pool_gc`, S4; 6.28). |
| **Shown** | `show pools` lists `spare_str`, `spare_list`, `scratch_str`, `scratch_bytes` from the start (6.28 for how fresh the counts are); the bytes count in `show info`'s pool figures. |
| **Security** | `tune.alcyon.zero-spares on` wipes a string's used bytes (each string's, for a list) when it is given back, whether it is kept or freed (`alcyon_alloc::wipe_string`). **Default off** (user 2026-10-24: "it's one thing to wipe security-sensitive buffers, it's quite another for every request"; off keeps the comparison with HAProxy fair). With it off, header values (cookies, `Authorization`) and samples of an earlier request stay in a spare's capacity, or in freed memory, until reused or overwritten. Nothing reads past the length, but a memory disclosure elsewhere would find them. HAProxy does not wipe its pools either (`-dM` poisoning is a debug option). It costs ~1k instructions per request on the rules scenario (ab1), about 65 strings given back per request. |
| **Status** | **Closed.** The open points of this section (unbounded spares, no `show pools` line, wipe always on) were closed by S1 (merge 0805a946); wipe on request is `tune.alcyon.zero-spares` (`docs/differences.md`). |
| **Given back** | `pool_gc` (T445) empties the thread's pools (`alcyon_alloc::drain_local_pools`) along with the other caches. |

### 6.22 TCP TLS runs on a pre-release rustls, `=0.24.0-dev.2` (T440)

| | |
|---|---|
| **What changed** | The TCP TLS path (`alcyon_tls::tcp`, `alcyon_tls::conn`, `alcyon-rt/src/xprt.rs`, `srv_tls.rs`) uses rustls `=0.24.0-dev.2` with its `rustls-ring` provider, because 0.24 has caller-owned buffers: a steady-state keep-alive request over TLS makes 0 allocations (`tls_request_allocations`: TLS to plain 3 to 0 per request, TLS to TLS 13 to 0). 0.23 cannot do this. |
| **Cost** | A pre-release pin: the API may change before 0.24.0, and a fix may land on 0.23.x first and reach 0.24 later. We pin exactly (`=`) so a build never moves under us; every bump is a manual port. Two rustls versions are in the tree, but only one in the binary: since T461 every TLS the binary does (TCP, QUIC, the log forwarder) is `rustls24`; 0.23 (`rustls`, 0.23.45) is a dev-dependency of the TLS and HTTP/3 test clients (quinn's own client needs it; 0.24.0-dev.2 has no QUIC client), in `alcyon-rt`, `alcyon-proto`, `alcyon-quic` and `alcyon-tls`. Binary size (release, same tree otherwise): stripped 10 920 512 to 12 204 696 bytes (+1.2 MB, +11.8%); with `debug = true` as `[profile.release]` ships it, 183 079 104 to 206 240 360 bytes. |
| **Why that is acceptable** | The zero-allocation request path is an M1 requirement; the dev pin is merged once gated green (user decision 2026-10-19). `ring` stays the crypto, so the memory-safety rule for dependencies holds. |
| **Status** | Open. |
| **Revisit** | Move to `0.24.0` when it is released (expected around Q1 2027; low confidence) and drop rustls 0.23 once the test clients can move (a 0.24 QUIC client). |

### 6.23 A failed allocation aborts the whole process; HAProxy fails one stream (T446) — **measured 2026-10-24; open, waiting on Rust and on our own `try_*` work**

| | |
|---|---|
| **Difference** | In HAProxy, `malloc` returning NULL is checked: it gives memory back (`pool_gc`) and retries, fails that stream, or makes the buffer request wait (`b_alloc`). The process goes on. In Alcyon, any infallible allocation (`Vec`, `Box`, `vec![]`, std, rustls, h2) that fails calls `handle_alloc_error`, which prints `memory allocation of N bytes failed` and **aborts**: every connection on every thread is lost. Stable Rust has no switch to change this. `-Z oom=panic` was removed upstream (rust-lang/rust#147725, 2025-12-10), and `set_alloc_error_hook` is unstable (#51245). Draft for upstream: `upstream/rust-recoverable-oom.md`. |
| **Measured** (2026-10-24, main 96098341 release, Fedora HAProxy 3.0.30, both `nbthread 4`, proxy to a local HAProxy backend, `h2load --h1`; script and logs in `/tmp/t446/`, `run.sh`) | Start-up size: Alcyon VmSize 905 MB / VmData 564 MB; HAProxy 232 MB / 54 MB. **Unlimited, 20000 conns:** both 200000/200000 2xx. **HAProxy** under `RLIMIT_AS` 250-400 MB (5 runs), `-m 300` (= `RLIMIT_DATA`) and `RLIMIT_DATA` 100 MB: alive every time, 42552-191328 2xx, 1211-11341 5xx, the rest refused; `curl` afterwards gets 200. **Alcyon**, 20000 conns: `RLIMIT_AS` 990 and 1100 MB, and `RLIMIT_DATA` 640 and 700 MB: **aborted every time** (2323-10544 2xx). The core shows a 16 KiB buffer `vec![0; n]` in `buf::alloc_standard` (`buf.rs:364`), from `TcpSession::process_cli_io`. Alcyon, 5000 conns, `RLIMIT_AS` 900-960 MB (5 runs): served every request or nearly, then **aborted while freeing**. `SessionArena::trim_tail` (`engine.rs:2050`) makes a fresh `Vec::with_capacity` of 104333312 bytes to give the old one back, so for a moment it needs a second copy of the arena. At 990 MB/5000 it survived. A log line reading `1638416384 bytes` is two threads' `16384` interleaved. |
| **`-m`** | HAProxy's `-m` sets `RLIMIT_DATA` (checked in `/proc/<pid>/limits`). Alcyon's `-m` is only a `maxconn` budget (`engine::apply_memmax`) and sets no rlimit, so `alcyon -m 64` never sees a failed allocation. This was true until T465b: `-m` sets `RLIMIT_DATA` now (6.25), after the paths below were made fallible. |
| **T445 "GC and retry"** | Applies only where a failure can be seen: a `try_reserve`/`try_*` call that returns `Err`. On an infallible path there is nothing to retry, because the process is already in `abort`. |
| **What would close it** | Upstream: a stable unwinding OOM hook or `-C oom=panic`, plus a per-stream `catch_unwind` in the loop. Alcyon has no `catch_unwind` outside tests, so that would be new work: each stream's step would need to be unwind-safe and the stream torn down cleanly. Before upstream moves, Alcyon's own large or per-connection allocations can be made fallible with stable `try_reserve`. That covers the shrink copy in `trim_tail` (on `Err`, keep the old buffer: done in T453, `engine::move_to_fresh`), the buffer pool (`alloc_standard`/`small`/`large`: refuse or queue the stream, T372 Q3), and arena growth on accept. Allocations inside rustls, h2 and std stay infallible. |
| **After S5** (2026-10-25, mem/s5) | Alcyon's buffers come from their pools fallibly (`try_reserve_exact`; on a refusal `pool_gc` and one retry); a stream whose buffer cannot be had is answered `500` with `%ts` `I` and its phase, or closed once its response began (`TcpSession::fail_alloc`; tests `crates/alcyon-rt/tests/buffer_alloc_failure.rs`, `tests/it/fail_alloc.rs`). Arena growth on accept was already fallible (S4). The request's method and target copy (`ReqText::set`) is fallible too. **The T446 run still aborted** (`/tmp/t446/run.sh`, `LT=data`, `RLIMIT_DATA` 640 MB, 20000 connections, release build of mem/s5, 3 runs each round): first round `memory allocation of 1 bytes failed` (and 3), core: `String::reserve_exact` in `ReqText::set` (`proxy.rs:575`) from `process_cli_io` (now fallible); second round (283-1813 2xx before) `memory allocation of 64 bytes failed` (and 128), core: `Vec<u32>::push` in `ebtree::Eb32Tree::unlink_and_recycle` (`ebtree/src/eb32.rs:668`), the timer tree's free list growing on a delete, from `Scheduler::unlink_wq` / `destroy` (`alcyon-sched/src/sched.rs:337`). Both were fixed afterwards (T465, T465b). |
| **After T465** (2026-10-25, fix/t465, ac694b18, same run, release, 3 runs each round) | Fixed, one line each: (1) **timer tree** -- `ebtree::Eb32Tree`'s free list is intrusive (a freed slot's `data` names the next), so a delete never allocates; `Scheduler::create` reserves the timer tree to the task arena's capacity (fallibly: the task is refused, `None`), so a timer insert never grows it; the run queue grows on a wakeup fallibly, and a task woken when it cannot goes straight to the `Normal` tasklet list (where the run queue would have moved it) without its place in the order (reserving the run queue at `create` too cost 60,000 health checks 1.7 MB and broke `request_allocations`' 35 MB bound); `TaskArena::reserve` keeps room in its free list for every slot (test `crates/alcyon-sched/tests/timer_alloc_failure.rs`). (2) **idle server list** -- `WorkerPool::keep_with` `VecDeque::push_back` (`engine.rs:219`, 5120 and 20480 bytes, from `release_server`): the list and the per-server map grow fallibly, and a connection they cannot hold is closed instead of kept (test `a_server_connection_the_idle_list_cannot_hold_is_closed_and_the_request_served`). (3) **error page copy** -- `proxy_error_response` `to_vec` of the built-in page (`engine.rs:15640`, 205 bytes, from `reply_parse_error`): the copy is fallible, and an empty page closes the connection without an answer, as an empty `errorfile` does (test `an_error_page_that_cannot_be_copied_closes_its_connection_only`). With all three fixed: **8 of 9 runs survived** (36622-51469 2xx, 126-496 `5xx`, `curl` afterwards 200, VmPeak 1.37-1.43 GB); one aborted, `memory allocation of 96 bytes failed`: `Vec<((usize, usize), usize)>::push` of `closed` in `IdlePool::purge`'s closure (`engine.rs:736`), from `WorkerPool::purge_with` (`engine.rs:315`), `Engine::step` (`engine.rs:5223`). Fixed next, by T465b (below). Instructions per request (ab1, 30000, 2x5 interleaved, against da8524ca): keepalive 49253 -> 49251, rules 80579 -> 80569. |
| **S5 against HAProxy** | Measured on 3.5-dev8 (`-dMfail`, `tune.fail-alloc 5`, 400 requests): `200`, `500` with `IR--` or `IC--`, or a closed connection; Alcyon gives the same three, `IR--` for the request's buffer and `IH--` for the response's (HAProxy's refusals at that point are of its server connection). `tune.fail-alloc` counts only under `-dMfail`, as on HAProxy; the other `-dM` features are refused. A buffer past `tune.buffers.limit` fails its stream where HAProxy queues it (S6); `tune.buffers.reserve` is refused until then. An HTTP/2 stream whose buffer cannot be had closes its connection (as a stream's panic does, 6.26). |
| **T465b** (2026-10-25, fix/t465b) | (4) **idle-list purge** -- `IdlePool::purge` collected `(server, closed)` pairs in a `Vec` (96 bytes) to count them after the lock; it counts each server in place now (test `idle_server_connections_are_purged_without_memory`, SIGABRT 96 bytes before). T446 run: **6 of 6 survived** on one build (37787-56549 2xx, `curl` afterwards 200). `-m` sets `RLIMIT_DATA` (6.25, merge 82d8977c). |
| **VV-37** (2026-12-24, T704, 2615de687) | Under `-m` each worker holds a reserve of 16 KiB heap blocks (a sixteenth of the budget in all, at most 16 MiB; `alcyon_alloc::reserve`). The first allocation the system refuses gives them back to the heap and is asked again, so the infallible ones (rustls, h2, std) go on. Until the reserve is whole again that worker accepts no connection, refuses new HTTP/2 connections and streams (`REFUSED_STREAM`) and takes no buffer beyond its pool. The descriptor table is sized for the whole process at start, so it no longer grows while serving. Tests in `tests/it/memmax.rs`. The reserve bounds what the work under way may still ask for; it does not prove it enough. Without `-m` (an operator's `ulimit`, a cgroup) there is no reserve and nothing changes. |
| **Status** | Open, narrower. T446 under `RLIMIT_DATA` 640 MB: 6 of 6 survived on one build after T465b, and `alcyon -m 640` with the same load served 200000/200000 (6.25). Open for what is left infallible: buffers, sessions, the request target, the timer tree, the idle server lists and their purge, and the error page copy fail one stream or close one connection; rustls, h2, std and the remaining small infallible allocations still abort the process when they fail. |

### 6.24 HTTP/2 and HTTP/3 field bytes that are not UTF-8, and a trailer refused before the server is reached (T451, T454; values closed by E1)

| | |
|---|---|
| **What changed** | HPACK strings are octets. Alcyon keeps decoded fields as UTF-8 text (`DecodedFields`, the rules), so `hpack::push_as_text` decodes each byte that is not UTF-8 as a NUL: the block is decoded whole (the dynamic table stays the client's, sizes included) and the field checks refuse the field with `RST_STREAM` PROTOCOL_ERROR on that stream alone. It was a GOAWAY COMPRESSION_ERROR that closed every stream of the connection. For a **name** this is what HAProxy 3.5-dev8 does (measured: RST 1, the next stream answered). For a **value or `:path`** HAProxy forwards the byte as it is (measured: `x-a: \xe9`, `GET /a\xe9b`); Alcyon resets the stream. Valid UTF-8 (`é` as `C3 A9`) is forwarded byte for byte, as HAProxy does. **HTTP/3 (T454)**: QPACK did the same for the same bytes (`H3Error::QpackDecompressionFailed`, a connection error by RFC 9204 section 2.2.3). `qpack::text_of` now decodes them the same way (`hpack::push_as_text`), and `h3_relay::request_head` refuses the request as a message error: RESET_STREAM and STOP_SENDING `H3_MESSAGE_ERROR` (0x10e), no answer, the connection and its other streams go on. Measured on HAProxy 3.5-dev7 +QUIC (`reference/haproxy-quic`, aioquic with hand-built QPACK): a **name** with 0xE9, literal or Huffman, is RESET_STREAM 0x10e and the next request on the connection is served; a **value** `a\xe9b` and a `:path` `/a\xe9b` are forwarded byte for byte, which Alcyon refuses as on HTTP/2. Alcyon's QPACK decoder is static-table only (required insert count 0 is the only one accepted, no encoder stream is read), so no dynamic table is lost by decoding on. |
| **Also (T454, HTTP/3)** | Every request that `h3_relay::request_head` refuses as malformed is now a stream reset 0x10e as on HAProxy (it was a `400` answer): the `h2::check_request_fields` checks (T449) now run on HTTP/3 too, which closes `:path` with `#` or without a slash, `:authority` or `host` with `/`, `@` or a space, a bad `:scheme` or `:method`, and a request with neither `:authority` nor `host`. A field section that does not decode (for example a required insert count other than 0, with no dynamic table) closes the connection with 0x200 QPACK_DECOMPRESSION_FAILED, as on HAProxy (measured on haproxy-quic 3.5-dev7); an empty `:path` resets the stream with 0x10e. `option accept-unsafe-violations-in-http-request` is not read on HTTP/3 yet (the path is checked as strict). |
| **Also** | A request whose trailers are refused: HAProxy forwards the head and body, then resets the stream, the last chunk never sent (measured). Alcyon resets the stream the same way and never sends the last chunk, but when the trailers arrive before the server connection is made it forwards nothing at all. Forwarding a request already known to be malformed would only be for parity; the server sees an unfinished request either way. |
| **E1 (2026-11-01): values forwarded** | The decoders keep the octets (`DecodedFields`, the HPACK dynamic table, QPACK), the field checks read bytes, and the request head goes from the fields into the HTX as its blocks (`HtxSlice::put_request_head`), a value that is not UTF-8 held as Latin-1 as the HTTP/1 parser holds it. So a header **value** (a cookie too) with such bytes is forwarded byte for byte and counted in `%U`, as on HAProxy 3.5-dev8 (measured: `x-a: caf\xe9` 200 `%U` 53, `x-a: \xff\xfe`, `cookie: a=\xe9;  b=2 `), on HTTP/2 and on the HTTP/3 mux path (the relay path still refuses it). A name, `:authority` and `host` are refused as before, as on HAProxy. **X7 (2026-11-02): `:path` forwarded.** `GET /a\xe9b` over h2 is forwarded as `GET /a\xe9b HTTP/1.1` and counted in `%U` (measured on 3.5-dev8: server saw those bytes, log `GET http://x/a#E9b HTTP/2.0 U=49`); The head goes as text (`h2::TextHead`, CP2b-2: the HTTP/1 checks refuse the `bytetext` form of the path) holding the raw bytes, `path_raw` set. Still open: `%r` and the `path` fetch show the `bytetext` form where HAProxy logs `#E9`; `:method` or `:scheme` with such a byte is RST_STREAM where HAProxy answers 400; HTTP/3: the mux path forwards it too (haproxy-quic 3.5-dev10 measured: 200, `GET /r4\xe9`), the relay path (`h3_relay::request_head`) still refuses it. Trailers and responses read the fields as text, a byte that is not UTF-8 as a NUL (refused, as before). |
| **Cost** | A client that sends Latin-1 (or other non-UTF-8) bytes in an HTTP/2 or HTTP/3 `:method` or `:scheme` gets its stream reset where HAProxy answers 400. A non-UTF-8 `:path` is forwarded as raw bytes on h2 and on the h3 mux path, as HAProxy does (X7, CP2b-2); only the h3 relay path still resets it. HTTP/1 is not affected. |
| **Why that is acceptable** | RFC 9110 section 5.5 makes such bytes obs-text, which a recipient may refuse; clients that send them are rare. Carrying fields as bytes would change every type from the decoder to the rules. |
| **Status** | Open. |
| **Revisit** | When the request line is carried as bytes (`ReqText`, `%r`). R2 (2026-11-02, 6.12): the samples read the HTX blocks as bytes, so a Latin-1 value forwarded here is matched and converted byte for byte; the `:path` reset is unchanged. |

### 6.25 `-m <megs>` sizes `maxconn` and sets `RLIMIT_DATA` (T453, T465b) — **closed 2026-10-25: as HAProxy does**

| | |
|---|---|
| **HAProxy** (oracle 3.5-dev8-885761-29, this host, 64 CPUs) | `-m N` sets `RLIMIT_DATA` soft and hard to N MiB (`/proc/<pid>/limits`: `Max data size 67108864 67108864` for `-m 64`; 16777216 for `-m 16`), shows `Memmax_MB: N` / `Memmax_bytes` in `show info`, and sizes the automatic `maxconn` from it (`nbthread 1`: 1800 at `-m 64`, 450 at `-m 16`; 524174 without `-m`, from `ulimit -n`). At the cap its pools fail and it lives: `-m 16`, `maxconn 6000`, 3000 connections each holding a partial 8 KB request: `PoolFailed: 24`, `buffer` pool `11 failures`, 12 connections closed, a request afterwards gets 200. With the default `nbthread` (64 here) `-m 64` does not start serving: 4 of 64 threads exist, `curl` and `show info` get nothing, `SIGUSR1` does not stop it (the thread stacks count against `RLIMIT_DATA`). |
| **History** | Until T465b `-m` was a `maxconn` budget only (`engine::apply_memmax`) and set no rlimit, because most allocations were infallible and an rlimit would only have made Alcyon abort sooner (6.23). T465 and T465b made the remaining sites fallible; the intermediate T446 runs are in 6.23. |
| **Closed (T465b, 2026-10-25)** | `-m N` sets `RLIMIT_DATA` soft and hard to N MiB (`globalconn::apply_memmax_rlimit`, `bin/alcyon.rs` after `apply_memmax`); when the hard limit is lower and cannot be raised, `[ALERT] ... : [haproxy.main()] Cannot fix MEM limit to N megs.` and exit 1, as on 3.5-dev8 (measured under `prlimit --data=200000000`, `-m 300`). Under `-m` the session arenas are presized for the cleartext connections the budget holds instead of 65536 (100 MiB a worker, which aborted `alcyon -m 64` at startup), and grow fallibly past that. Tests `tests/it/memmax.rs`: `m_sets_rlimit_data_soft_and_hard` (`/proc/<pid>/limits`, 64 and 8), `m_above_the_hard_data_limit_is_refused`, and `m8_with_200_keepalive_connections_does_not_abort`, which now runs under the 8 MiB limit. `alcyon -m 640` with T446's config and 20000 connections: 200000/200000 2xx, 3 runs. |

### 6.26 A panic in a stream's run closes that stream, not the process (T447) — **measured 2026-10-24**

`EngineDispatcher::run_task` runs each stream task under `crash::contain` (`catch_unwind`). A
panic there is reported (the standard message and an `[ALERT]` line), the stream is closed
without an answer, logged with termination state `I` and its phase, and counted in `eint`
(frontend, backend and server), and the worker serves on. Design and the unwind-safety audit:
`tasks/T447-progress.md`; test: `crates/alcyon-rt/tests/it/panic_contained.rs`.

| | |
|---|---|
| **Contained** | Any panic in one stream's run: H1 (tested), and by construction H2 (an h2 stream's panic ends its whole h2 connection, not just the stream), H3 request streams and TCP mode, which run as the same task kind (not tested). That covers rules, fetches, converters, parsing, forwarding and the stream's own logging. |
| **Still aborts** | A panic outside a stream's run (accept, poller loop, health checks, CLI applets, reload, master); a panic that leaves a shared lock poisoned (stick tables, load balancer state, idle server connections, rings, pattern references, variables, userlists): what it guards may be half-changed; a panic while closing the panicked stream; a panic during unwinding; and an allocation failure, which aborts before any unwinding (T446, T448). |
| **Cost** | +55 `instructions:u` per request (51 820 to 51 875, +0.1%; 50 000 keep-alive requests, `ab -k -c 1`, `nbthread 1`, release builds of 96098341 and this branch, 3 rounds, all identical to ±15). Two thread-local stores and the `catch_unwind` frame per stream run. |
| **Differs from HAProxy** | HAProxy has no panic; an internal error answers 500 (`IR--`), Alcyon sends nothing: after a panic the stream's buffers may be mid-update, so the connection is closed as on a failed `stream_new`. |
| **Requires** | `panic = "unwind"`: `crash.rs` has `#[cfg(panic = "abort")] compile_error!`, so no profile, PGO build or `RUSTFLAGS` can turn it off silently. |
| **Revisit if** | A panic is seen to recur on every request of some input (a contained panic per request is a slow DoS: fix the panic, which the alert names), or h2 needs per-stream containment (`RST_STREAM INTERNAL_ERROR` instead of closing the connection). |

### 6.27 ring does not zeroize key material — **found 2026-10-24; `ring-alcyon` opt-in since T460**

| | |
|---|---|
| **What** | `ring` 0.17.14 (the crypto provider behind rustls for TLS over TCP and QUIC) frees its key material without wiping it. Its own comments say so: `src/agreement.rs` and `src/ec/suite_b/ecdh.rs`, at the ECDH shared secret, "a pretty liberal interpretation of the NIST's spec's 'Destroy' that doesn't meet the NSA requirement to 'zeroize'". Private keys, AEAD keys and the key-exchange shared secret can stay in freed memory until it is reused. |
| **What is wiped** | rustls 0.24.0-dev.2 wipes its own secrets on drop with `zeroize`: the TLS 1.3 key schedule (`crypto/tls13.rs`), HMAC/HKDF buffers (`crypto/hmac.rs`), cipher key buffers (`crypto/cipher/mod.rs`), HPKE secrets. Since T440 the TLS record buffers (plaintext and ciphertext) are Alcyon's own (`alcyon-tls/src/conn.rs`), wiped by `wipe_vec` under `tune.alcyon.ssl-zero-buffers`, default **on** since S2 of `docs/design/memory-2026-10-24.md` (user 2026-10-24: "tls keys are a real target. crypto buffers should be zeroed"); `tune.alcyon.zero-buffers`, the plain I/O buffers' setting, is default off. |
| **Differs from HAProxy** | OpenSSL clears key material with `OPENSSL_cleanse` when it frees it. |
| **Cost** | A memory disclosure (a core dump, a swapped page, a later read of freed memory by another bug) can expose keys that OpenSSL would have wiped. Rust's memory safety makes the "later read" path much less likely than in C, but core dumps and swap remain. |
| **Mitigations today** | Disable core dumps for the service (`LimitCORE=0`), no swap or encrypted swap. These are ops settings, not Alcyon code. |
| **Plan** | Patch ring (or the rustls provider) to zeroize key material on drop: the ECDH/X25519 private and shared values, the AEAD key schedules, the RSA/ECDSA private keys. Ask upstream first whether such a patch would be taken; otherwise carry it as a vendored patch, or evaluate another memory-safe provider that wipes. aws-lc-rs stays excluded (C, see the memory-safety rule). |
| **Status** | A choice since T460: `tune.alcyon.crypto-provider ring-alcyon` runs TLS over TCP on the vendored fork (`vendor/ringalcyon`, feature `zeroize`; ring-alcyon 237a254, 741d7a8 since T462). It wipes the ephemeral and shared ECDH/X25519 secrets, the AES/ChaCha/GHASH/Poly1305 key schedules, the HMAC/HKDF and digest states, the Ed25519 key pair, the ECDSA seed and the RSA private primes and exponents (inventory: `vendor/ringalcyon/ZEROIZE.md`). Not wiped even there: stack copies left by moves, registers, asm temporaries (since T462: the stack below the TLS layer and, on `ring-alcyon`, the vector registers are; next row), the ECDSA per-signature nonce, the affine coordinates of the ECDH point (TODO in ZEROIZE.md). `ring` (vanilla upstream) wipes none of it and stays the **default**: operators are right to be wary of a forked crypto library, and an upstream ring fix reaches Alcyon by a `cargo update`, a fork fix only by our re-vendoring. HTTP/3 is covered since T461: QUIC runs on rustls 0.24 and the chosen provider, quinn-proto's stateless-reset, token and Retry crypto included (`alcyon-quic/src/crypto.rs`); so do the log-forward TLS binds and the ring TLS servers (`alcyon-tls/src/blocking.rs`). No TLS of the binary is left on rustls 0.23. The stack scrub (T462) runs in `TlsCtx::handshake`, and for QUIC after each pop of rustls's handshake events (`alcyon-quic/src/crypto.rs` `take_handshake_scrubbed`, client and server, T534; 6.31 #15). |
| **Stack and registers (T462)** | **Wiped now:** the heap (T459's wipe-on-free allocator), key structs on drop (ring-alcyon), and since T462 **the stack below the TLS layer** and **the vector registers**. After every `TlsCtx::handshake` call until the handshake is done (and after `TlsCtx::connect`), front and back, `alcyon_alloc::scrub_stack` zeroes 48 KiB below `TlsCtx`'s frame (128 KiB in debug builds): the moved-from `Seed`/key copies, the `Copy` `digest::Output`/`hmac::Tag` values (the HKDF-extract result among them), the ECDH point's coordinates and assembly spills that rustls and ring leave there, on either provider. The deepest handshake step measured 23,864 B below that frame in a release build (RSA-4096, TLS 1.3; test `alcyon-tls` `stack_scrub`, which without the scrub finds the TLS 1.3 traffic secrets and the TLS 1.2 master secret in that region). Under `tune.alcyon.ssl-zero-buffers` (default on); not per record. With `ring-alcyon`, ring's assembly no longer leaves key material in xmm/ymm registers: one `vzeroall` (or 16 `pxor`) after each AEAD key setup, seal and open, key agreement, signature and HMAC (`vendor/ringalcyon/ZEROIZE.md` 2; it found two GHASH key-table entries in xmm6-7 after a seal). **Not wiped:** general-purpose registers (overwritten at once by the caller's code), the kernel's saved register state on a context switch, swap; vanilla `ring`'s registers (the default provider). Mitigations unchanged: `LimitCORE=0`, no swap or encrypted swap. |
| **Cost (T462)** | Measured 2026-10-25, `tools/measure/insreq.sh`, base 2b2bc82e against T462, min of 5 rounds, proxy instructions:u, load lock held, governor `performance` (**wwm.exe was running throughout**: the instruction counts hold, the timing does not). **Handshake** (`hs1`, one TLS 1.3 handshake per request, P-256 certificate, `tls.body`): 1,509,953 -> 1,514,905 instructions per handshake (+4,952, **+0.33%**) on `ring`; 1,519,295 -> 1,524,112 (+4,817, +0.32%) on `ring-alcyon`: the stack scrub (a 48 KiB `memset` plus the stack probes of its frame, once per handshake step). Handshakes per second were not measurable (the game's load moved the base runs from 494 to 742/s); to be re-measured on a quiet host. **TLS keep-alive** (`ab1s`): `ring-alcyon` 55,461 -> 55,399 min, 55,467 -> 55,470 median (the register clear: about 5 instructions per seal or open, inside the +-40 round-to-round spread); `ring` 55,444 -> 55,380 (unchanged path). Plain HTTP `ab1` (path not touched): keepalive 49,226 -> 49,271 (+0.09%), rules 80,620 -> 80,504 (-0.14%). The scrub has no keyword of its own: it is `tune.alcyon.ssl-zero-buffers` (off: no scrub, and no TLS buffer wiping). |

### 6.28 One pool type, `alcyon_alloc::Pool` (S1-S5, S7 of `docs/design/memory-2026-10-24.md`) — **measured 2026-10-24/25**

The spare strings and lists and the scratch buffers (6.21) were the first caches on
`alcyon_alloc::Pool<T>` (`declare_pool!`); buffers (S2) and the box caches (S3) followed: a per-thread stack per pool, one per-thread byte budget
across pools (`tune.memory.hot-size`), HAProxy's 3/4 and 7/8 eviction with per-pool floors, and a
registry `show pools` and `pool_gc` walk. Where it differs from the design (§3) and from HAProxy:

| | |
|---|---|
| **`show pools` staleness** | Accepted (user 2026-10-24). A thread publishes its counts from its loop pass at most every 10 ms (`PUBLISH_EVERY` in `pool.rs`), not on each take or give: publishing every pass cost ~300 instructions per request on the rules scenario (ab1, one request per pass), and the fast path writes nothing another thread reads (AGENTS.md §8). So `show pools` can lag a busy thread by up to 10 ms (an idle one by up to its poll timeout); the thread that runs `show pools` and `pool_gc` publishes its own counts first. HAProxy's per-thread cache counts are approximate too (`pool_cache_count` summed without locks, `needed_avg` a moving average). |
| **Counts** | `allocated` is what the threads cache plus the `PoolBox`es alive, all counted thread-locally; an object taken with `take_raw` (a spare string that becomes a sample) leaves the accounting until it is given back. Only `.limited()` pools keep a shared `grown` counter, for `tune.buffers.limit`. Per-pool bytes are summed over the items when published or evicted, not kept on the fast path. `needed_avg` is 0. |
| **Eviction** | One object at a time, newest first (the stack's top), largest pool first across pools; HAProxy evicts clusters of 8, oldest first, from a per-thread LRU across pools. Floor objects (`minavail`) are kept whatever `hot-size` is and do not count against it. |
| **Limits** | 64 pools, 256 thread slots (+1 shared overflow slot) for `show pools`. Pools register on first use, or at start for the ones `show pools` must list from the start. |
| **Wipe** | Per pool, from the thread's copy of the settings refreshed once per loop pass: the spare and scratch pools follow `tune.alcyon.zero-spares` (default off, 6.21), any other pool `tune.alcyon.zero-buffers` (default off, 6.20's note). |
| **Buffers (S2)** | The three buffer pools (`buffer`, `small_buffer`, `large_buffer`) are `declare_pool!`s of `Mem<CLASS>` (floor 64 and at most 64 per thread, as the old cache; floor objects do not count against `hot-size`). The `BUF_*` shared atomics are gone: `allocated` is cached + in use, summed from the threads' counts, so `show pools` shows a buffer taken or given on another thread's hit path up to 10 ms late (above). The only shared write left is the heap-buffer count `trim_idle` watches, on the miss path. A buffer of another size than configured now (grown by a head rewrite) is freed on give. |
| **TLS buffers wiped by default (S2)** | `tune.alcyon.ssl-zero-buffers on\|off`, default **on** (user 2026-10-24: "tls keys are a real target. crypto buffers should be zeroed"): the TLS record buffers (ciphertext `rx_raw`/`tx_raw`, decrypted plaintext) are overwritten when a connection ends, under their own setting; the plain I/O buffers and the spares are not (`zero-buffers`, `zero-spares`: default off). This is the exception to the fair-benchmark rule (Alcyon-only per-request safety extras default off while Alcyon is compared with HAProxy): the wipe costs a TLS connection two buffer-sized stores at its end, not per request, and key-adjacent bytes are the case the user wants covered. HAProxy has no such keyword (3.5-dev8 refuses it as unknown) and OpenSSL's own record buffers are cleansed only partly. |
| **Arenas (S4)** | The session, applet and task arenas (`show pools`: `session`, `appctx`, `task`) implement `alcyon_alloc::Arena<T>` and publish their slot counts once per loop pass (`ArenaStats::publish`, a plain compare when nothing moved; the per-slot process-wide atomics of `ArenaCounters` are gone, so the request path writes nothing shared). **Q2 (b) is in force: a close never shrinks an arena.** The burst capacity (free slots after the last one in use, the capacity above the pre-size, the pages a burst made resident) goes back only in `pool_gc` (SIGQUIT, SIGTTOU, SIGUSR1, the stop path, a refused allocation): `Engine::compact_arenas` runs at the next loop pass after the request. Operators tell a leak from a kept peak by `show pools`: `used` is the slots in use, `cached` the free ones kept. Growth past the pre-size is fallible (`try_reserve`): `session`/`appctx`/`task` allocation returns `None`, the connection is refused, `failures` counts it; a compaction that cannot have its fresh buffer keeps the old one (T453, `ArenaStats::compactions_skipped`). **Visible consequence:** `show pools` keeps the peak after a burst, e.g. 2000 client aborts accepted in batches left `session` at 1564 slots (2.5 MB resident) until a SIGQUIT; before S4 the arena shrank on every close and hid it. `task` is new in `show pools`. Not S4: the task arena's `reserve()` (the h2 spawn path) stays infallible (`crates/alcyon-sched/src/task.rs`); a close does not allocate, because the free list is reserved to the slot count when the arena grows (T465 reserves it again in `TaskArena::reserve`). |
| **Fallible takes (S5)** | Buffers and session slots are taken fallibly: on a refusal `pool_gc` and one retry, then 500 `IR--`/`IH--` or a close for that stream only (6.23 "After S5"). `tune.buffers.limit` is a `.limited()` pool's shared `grown` counter (standard buffers only); `tune.fail-alloc` refuses a random percentage of miss-path allocations and counts only under `-dMfail`; a pool keeps nothing (`put` frees) while the rate is not 0 (`Pool::put`). |
| **After the series (quiet, 2026-10-25)** | Instructions per request, `tools/measure/insreq.sh` ab1, llama-server stopped, min of 5, interleaved: S1 (0805a946, zero-buffers off, vs ea04167c) keepalive 49287 -> 49237, rules 95553 -> 95988 (+0.46%); S2+S3 (406ad144, vs 0805a946) keepalive 49303 -> 49339, rules 96007 -> 96147, TLS keep-alive 55485 -> 55483; S4 (39eaa6ff, vs a4702aac) keepalive 49338 -> 49412, rules 96154 -> 96247, TLS 55489 -> 55557. S7 (91d3b878, llama running, relative): rules 96208 -> 80260 (-16.6%), keepalive 49344 -> 49033; mb50 rules 76713 -> 64032. **Whole series**, quiet, main ac694b18 against 39eaa6ff (figures from the supervisor's run; the raw output is not in the tree): keepalive 49398 -> 49233, rules 96241 -> 80483 (-16.4%), TLS keep-alive 55548 -> 55367. The S5 and T465/T465b merges added at most a few tens of instructions (keepalive 49403 -> 49503 and rules 96292 -> 96292 in da8524ca's message, llama mostly sleeping; 49281 -> 49277 and 80589 -> 80585 in 82d8977c's). |

### 6.29 `tune.alcyon.zero-on-free off|soft|hard`: wipe what is freed, in Alcyon's allocator (T459) — **measured 2026-10-25; default off**

| | |
|---|---|
| **What** | The `alcyon` binary's `#[global_allocator]` is `alcyon_alloc::AlcyonAllocator` (the system allocator, nothing counted). `hard`: every `dealloc` overwrites the block with zeros (`memset`, the pointer handed to `black_box` so the stores are not dropped as dead before the free) and then frees it; a reallocation becomes allocate, copy, wipe-and-free the old block, so the C library never moves a block behind the wipe. `soft`: the block goes on the freeing thread's quarantine (an intrusive FIFO: next pointer, size, time and alignment written over the block's first 24 bytes; blocks under 24 bytes are wiped at once) and is wiped and freed by that thread's loop pass: all of it after a poll that returned no events, else at most 16 KiB per pass. A quarantined block is not reused while it waits (as an ASan quarantine). Brian Smith's suggestion for ring ("an allocator that automatically zeroizes on deallocation", ring#15) is this. |
| **Default** | `off` (user rule 2026-10-24: Alcyon-only safety extras stay off while Alcyon is compared with HAProxy). `soft` is the intended future default. |
| **The trade of `soft`** | It trades confidentiality for availability: under load the wipe is deferred, so a freed key can sit in memory unwiped for up to the age bound. Two risks and the bounds against them: (1) **a denial of service through the wipe** (a bug or an attack makes the quarantine grow, or makes wipe storms): at most `4 x tune.memory.hot-size` bytes per thread (2 MiB by default); past it the oldest blocks are wiped and freed synchronously (`ZeroOnFreeForced`), a block larger than the bound never waits, and a pass spends at most 16 KiB unless the thread is idle; `pool_gc` and a refused allocation (the allocator retries once after emptying the quarantine) drain it first. (2) **key exposure through load** (an attacker keeps the CPU busy so that freed keys are never wiped): every pass, busy or idle, first frees everything older than 100 ms (`ZeroOnFreeExpired`); the engine passes at least every 100 ms (the poll cap), so a freed secret lives at most about 200 ms whatever the load. A thread that runs no loop passes has no quarantine (its frees take the `hard` path), and a thread's end empties its quarantine. `show info` shows the bytes, blocks and oldest age waiting and both counters, so an operator sees both levers. |
| **Coverage** | Every heap free in the process: rustls, ring's heap keys, Alcyon's objects, std. Not the stack, registers or moves (ring-alcyon's drop patches cover ring's stack copies, 6.27); not pooled objects, which are not freed and are wiped by their pools (`zero-buffers`, `zero-spares`, `ssl-zero-buffers`); not memory the C library keeps in its own metadata. |
| **Differs from HAProxy** | HAProxy has no wipe of freed memory; its `-dM` options poison or pattern-fill pool objects for debugging (`docs/differences.md`), and OpenSSL clears its own key material. |
| **Cost (measured 2026-10-25, 1 thread, `tools/measure/insreq.sh`, min of 3-5 rounds, base = main da8524ca, interleaved; llama-server partly running, figures relative)** | Keep-alive requests (`ab1`, 30000): base 49211-49222, `off` 49247-49249 instructions per request (+30, +0.06%: the request path frees nothing). New connection per request (`nc1`, 5000): base 58687-58692, `off` 58726-58727 (+0.06%), `soft` 59179 (+0.8%), `hard` 59141-59142 (+0.77%). One TLS handshake per request (`hs1`, 2000): base 1506936-1506940, `off` 1508265-1508357 (+0.09%), `soft` 1514877-1514879 (+0.53%), `hard` 1512101-1512365 (+0.34%). Connections/s and handshakes/s (`ab -c 1`, client-bound) were the same within noise in every mode: ~4040/s and ~1015/s. `soft` costs more instructions than `hard` (the list and the pass), and moves them off the free. |
| **Not done** | The bounds are fixed (4 x hot-size, 100 ms, 16 KiB per busy pass), not keywords. `show pools` does not list the quarantine. Threads past the 256th publish no figures. |

### 6.30 quinn-proto allocated ~4 times per HTTP/3 request (T512) — **fixed 2026-10-31 by T543 (vendored quinn-proto, per-connection reuse); what is left is recorded below**

| | |
|---|---|
| **Gained** | quinn-proto 0.11 (pure Rust, memory-safe) as the QUIC transport. Since T542 (2026-10-31) it is vendored, `vendor/quinn-proto` (crates.io 0.11.18, pristine first commit, then one commit per Alcyon change; `vendor/README.md` lists them), taken for the whole graph by `[patch.crates-io]`. The changes add no `unsafe` and no dependency. First change: a run of PADDING is one frame (RFC 9000 19.1), which halved h3 instructions per request. |
| **Gave up** | Zero allocations per steady-state h3 request under `tune.alcyon.h3-path mux`. `crates/alcyon-rt/tests/request_allocations_h3.rs` (GET and POST, one keep-alive connection, the 220-request count over the 20-request one) measures **3.8-3.9 a request, all inside quinn-proto's per-stream state**: `streams::Send::new` (a `Box` per stream, 1.0), `SendBuffer::write` (the stream's `unacked_segments` `VecDeque`, 1.0), the `SendBuffer` acks `RangeSet` (a `BTreeMap` node on the first ACK, 1.0), `streams::Recv::new` (0.43: quinn reuses a freed `Recv` only when one is free when the stream opens) and its `Assembler` heap (0.43), the data space's `Retransmits` box (0.08), and a 1-RTT key update's new keys (rustls-ring, 0.04). Everything Alcyon owns on that path is at 0 since T512 (it was 19 of T509's 23: the listener's datagram batches, the engine's readiness list, a `BytesMut` per datagram, quinn's copy of each STREAM write, a `Vec` per DATA frame). Not measured against HAProxy (its `qcs`/`h3s`/`qc_stream_desc` are pool objects, so presumably 0). |
| **Why not fixed now** | The objects are private to quinn-proto (`StreamsState`, `Send`, `Recv`, `SendBuffer`); quinn has no hook to supply or recycle them. The fork now exists (`vendor/quinn-proto`, T542); moving these onto `alcyon_alloc` pools (a free list per connection for `Send`, as quinn already keeps for `Recv`, and clearing instead of dropping the `VecDeque`/`BTreeMap`) is T543, a change in the vendored crate. |
| **Alcyon side, kept** | `alcyon-quic` `CopyBlock`: each received datagram and each STREAM write is copied into a per-endpoint block (2 KiB receive, 16 KiB send) and handed to quinn as a piece of it (`BytesMut::split`, `Bytes` via `write_chunks`); the block is reused (`try_reclaim`) once quinn has dropped every piece. While quinn holds a piece (unread stream data, unacked data), the receive side starts a new block and the send side falls back to quinn's own copy, so the count is never above the old one; a datagram quinn holds pins one 2 KiB block (it was the datagram's own size), and the send side holds at most one 16 KiB block per endpoint. Under `tune.alcyon.zero-buffers` what the earlier pieces left is wiped when a block starts over. Under many concurrent streams the send block is rarely free and the copy is quinn's again (1 a write). |
| **Status** | **measured** 2026-10-31 (pin 4 a request in the test); **fixed** by T543 (pin 0, row below). |
| **Revisit if** | T543 lands (then this row is closed or re-measured); quinn-proto upstream gains stream-state reuse (then rebase the vendored copy and drop our change); or the h3 path's allocations show up in a soak. |
| **T543 (2026-10-31)** | quinn-proto is vendored (T542) and patched (`vendor/README.md` items 2-4): a connection keeps its freed `Send`s and `Recv`s and up to 8 emptied `Retransmits` boxes, and a stream's send deque keeps room for 16 segments. `request_allocations_h3` pins **0** a request (GET and POST). **Gave up:** these are free lists inside quinn, one per connection, not `alcyon_alloc` pools: they are not in `show pools`, and a connection holds, until it closes, one `Send` (~200 bytes plus a 512-byte deque and a `BTreeMap` leaf) and one `Recv` per stream it ever had open at once (up to `stream.max-concurrent`). Still allocating, once per connection: the spares themselves, and quinn's first 1-RTT key update (rustls-ring boxes the new keys; a random packet in 10..1000, the next near the AEAD limit; HAProxy does not initiate key updates). **Revisit if** `show pools` must account QUIC stream state, or idle h3 connections' memory matters (a cap on the free lists). |

### 6.31 Tradeoffs taken on 2026-10-31 (T489, T512-T534) — **recorded for V&V; each row says what to probe**

One row per choice made today that gives something up. "Parity" means HAProxy does the same; the
row is here because the behaviour is surprising or measurable, not because it differs.

| # | Choice (task) | Gained | Gave up / risk | V&V probe |
|---|---|---|---|---|
| 1 | **The HTTP/3 relay stays selectable** (`tune.alcyon.h3-path relay`, until slice H5; the default is `mux` since T536) | The mux (T509-T529) is the default and soaks as such; the relay is kept one step as the fallback | On the **relay** (explicit `tune.alcyon.h3-path relay`): no connection timers (RV-16: a partial h3 head is held until quinn's 30 s idle; an idle connection ignores `timeout client`, which HAProxy applies even to a client sending PINGs, T562), 1xx and response trailers dropped, 3 fds per in-flight request (mux: 1), relay resets logged `CH--` where HAProxy has `CD--`, `Ti` 0 | Run every h3 battery twice, relay and mux; slow-head attack on the mux (now the default) and on the relay; idle h3 connection with `timeout client` 1s, silent and PINGing, on both paths (mux closes at 1 s, relay does not); fd count under 200 in-flight h3 requests |
| 2 | **QUIC Retry threshold counted across workers** (T523) — one atomic per QUIC bind address | 200 simultaneous handshakes = 200/200 at nbthread 1 and 16; Retry starts at the configured half-open count as HAProxy (per thread group there) | A cross-thread atomic written on connection create / validate / release (never per request); shared per bind address, not per frontend (same thing for one QUIC bind per frontend) | Handshake flood across many threads: Retry share vs HAProxy; `perf c2c` on the counter at high handshake rate |
| 3 | **The h3 relay reuses idle server connections** (T523), as HAProxy treats every h3 request as a non-first request | Fewer server connections (≈ HAProxy's 118 for 200 instead of 193); bursts survive a small server accept queue | A server that closes its idle keep-alive connections 10-200 ms after answering now gets **every second request reset** (HAProxy parity, T516); before, the relay answered all | Backend that closes idle connections fast, h3 client that does not retry: count resets with and without `retry-on empty-response conn-failure` (T517: then all served) |
| 4 | **`do-resolve` cache is per worker** (T489), Alcyon-only `tune.resolvers.cache-size` (default 1024 entries) | Hit path takes no lock and allocates nothing (~3.4k instructions over `rules`) | ~290 KB per worker that runs a `do-resolve`; a name resolved on worker A is resolved again on B (HAProxy: one shared cache); a miss goes to worker 0 by mailbox | Many distinct names at many threads: queries per second to the nameserver vs HAProxy; RSS growth with names; nameserver outage during a burst |
| 5 | **h3 soft stop waits for the client to acknowledge every FIN** (T521) | No response lost across SIGUSR1 (was lost in 5 of 6 runs; HAProxy parity, it retransmits) | Stop takes as long as the slowest client's acknowledgement; bound not yet measured (quinn idle timeout / `hard-stop-after`?) | Soft stop with a client that never ACKs (UDP drop): how long until the process exits, with and without `hard-stop-after`; 100 reloads under h3 traffic (M2 §5.3 target: 0 lost). **T558 (VV-30):** a connection with no request yet when the stop reaches it (handshake ending during the stop, or the request still on the wire) now waits up to 1 s (`engine::H3_STOP_FIRST_REQUEST_MS`) for its first request, which is served, GOAWAY after it; HAProxy sends GOAWAY(0) and closes it at once (`mux_quic.c` `qcc_io_process`), so a request in flight is lost there. Cost: an idle fresh connection keeps the old process ≤1 s longer. QUIC listener sockets are handed over on `-x` (`quic <addr>` in `_getsocks`, as dev10 for every receiver) and the old process stops reading them at its stop, so new Initials are never refused by it; more inherited sockets than new threads: the extras are closed and the old process's copies stay in the reuseport group, unread, until it exits (Initials hashed there wait for it). A closed connection drains 3 PTO before the process can exit (RFC 9000 10.2): seconds if the client's RTT was large. A `_getsocks` reply with `quic` lines is refused by a pre-T558 binary (a downgrade reload fails to start and the old process keeps serving). Probe: `tools`-style a3 run, 100 reloads, Alcyon vs dev10; nbthread lowered across a reload |
| 6 | **`retry-on` request copy from the request buffer pool** (T519) | No malloc per armed request; copies count against `tune.buffers.limit` | With no buffer free the request goes out **without** a retry (HAProxy parity); +550 instructions per armed request (no budget for it) | `tune.buffers.limit` small + `retry-on` + failing server: retried share vs HAProxy (T519: 2 of 12 both) |
| 7 | **Interim (1xx/103) responses** forwarded on h2 and h3 mux (T520) | RFC 9114 behaviour; HAProxy dev7 had the FIN bug (fixed upstream 76454cbbf) | `send_interim` allocates (rare path, not in the allocation pin); `%B` excludes interim heads (oracle 119, Alcyon 51: needs a txn field, `SessionEntry` is size-pinned at 1648) | 103 Early Hints storm from a backend: allocations per request; `%B` accounting |
| 8 | **h2 response trailers were dropped** (T381, T520 left it) — **fixed by T549**: `h2_bridge::forward_response` sends a chunked response's trailer section as a HEADERS frame with END_STREAM after DATA without it (HAProxy dev8 frames, measured), also with an empty body (HEADERS, HEADERS, no DATA) | gRPC over h2 keeps `grpc-status` | — | gRPC client over h2 through Alcyon vs HAProxy **T559 (VV-28):** trailers after a *content-length* body from an h2 server are sent too (h2 and h3 clients: DATA without END_STREAM, then HEADERS+END_STREAM, as `HAProxy`); an h1 client gets the body and no trailer (`HAProxy` drops it). The codec holds the body's last byte until the stream ends so the trailers are known first: a server that sends the full length without END_STREAM and then waits delays that one byte until it ends the stream. |
| 9 | **QUIC knobs** (T525) | `max-idle-timeout`, `stream.max-concurrent`, `stream.max-total`, `listen` reach the data path | `max-concurrent` above 100 still queues at 100 on the mux (`mux_h3::MAX_CONCURRENT`); a client that opens stream `max-total`+1 while earlier ones are in flight gets quinn's extended credit (HAProxy stops at the total), the connection still closes after the last allowed one | Client ignoring stream credit; `max-concurrent 500` with 300 concurrent streams |
| 10 | **`show quic` columns quinn keeps private print `-`** (T524) | No invented numbers | `in_flight`, `infl_p`, both CIDs absent; first column is the first Initial's DCID, not a pointer; `CLOSE`/`DRAIN` not told apart | Operator scripts that parse `show quic` |
| 11 | **QUIC client TLS on rustls 0.24.0-dev.2** (T534) | Same TLS stack and providers (ring, ring-alcyon) as TCP and the QUIC server; stack scrubbed after handshake steps | 0-RTT refused; the step-by-step (asynchronous) certificate verification API reaches a `todo!` on dev.2, so only inline verification is usable until rustls f238d682f / a later tag | Not reachable from config yet (`server … quic4@` refused until T533's slices) |
| 12 | **A TCP DNS reply frame without one of our ids is dropped uncounted** (T527) | HAProxy parity (`dns.c` 794-803) | Less visible: a misbehaving TCP nameserver leaves no counter (`invalid`/`outdated` stay 0) | Hostile TCP nameserver: `show resolvers` vs HAProxy |
| 13 | **`%U` is the request head as the parser rewrote it** (T522) | Byte-identical `%U` to HAProxy (CONNECT default port stripped, h2c `Upgrade` removed) | `%U` no longer equals the bytes received on the wire for those requests | Log-based billing / anomaly scripts comparing `%U` with packet captures |
| 14 | **`SessionEntry` at 1648 bytes** (T489: `dr_wait` packed with the rule number; `BodyWait::resolve` in padding) | Per-connection memory flat after `do-resolve` | No padding left: the next per-connection field costs 8 bytes or a repack | RSS per idle connection at 10k/50k connections |
| 15 | **QUIC handshake events can carry secret bytes in their padding** (T534, gate 18:13) | The stack is now scrubbed after every pop of rustls's `QuicEvent` queue (`take_handshake_scrubbed`, client and server): no handshake secret left below the TLS session | The same padding bytes stay in the vacated slots of our `VecDeque<QuicEvent>` and of rustls's internal event `Vec`, freed unwiped (alcyon-quic forbids `unsafe`); `tune.alcyon.zero-on-free` (6.29) should wipe them on free — not checked | Heap scan after QUIC handshakes with and without `tune.alcyon.zero-on-free soft`; upstream rustls change (zeroed events) or a pool-backed queue |
| 16 | **A new QUIC client on the source ip:port of a peer the stopping process still holds is served by the stopping process** (T567) | Matches `HAProxy` with the private reload-loss patch (v2): the old process completes the handshake and answers the request on the reused port; no CONNECTION_REFUSED | During a reload the kernel delivers that 4-tuple to the old process's connected socket (T552), so the new process never sees it; the old one accepts the Initial read from a pinned socket (`serve_pinned_peer`) and pins nothing new (the socket is already pinned). Unpatched dev10 hangs it (completes the handshake in the old worker, never answers): a `HAProxy` bug, the reload-loss bug fixed by our v2 patch | Reload while a client holds a request, second client from the same source port (`h3_port_reuse.rs`, quinn client): Alcyon and patched `HAProxy` answer 200, dev10 times out; the old process keeps serving a connection opened after its soft stop, bounded by `hard-stop-after` |

### 6.32 The TLS send buffer is a pool chunk held only while ciphertext waits (T541, T546) — **measured 2026-10-31; a real memory-for-instructions trade**

| | |
|---|---|
| **What** | `TlsCtx::tx` (33,792 B: two full records) is taken from the `tls_tx` pool when rustls has ciphertext for the socket and given back, wiped to its high-water mark under `tune.alcyon.ssl-zero-buffers`, once it is all on the wire (`tx_done`). An idle TLS connection holds none. Before T541 each connection kept its own `Vec` for its life. |
| **Gained** | Idle memory per TLS connection: frontend 54,056 → 20,306 B, backend 55,871 → 22,536 B (HAProxy dev8: 30,988 / 39,625). One handshake per request (`tls hs1`): −3.2 % instructions (the `Vec` is no longer made per connection). |
| **Cost** | `tls ab1s` (one keep-alive TLS connection, 20,000 requests, release-perf, min of 5): 53,768 → 54,049 ins/req, **+281 (+0.52 %)**, 12 over the +0.5 % budget. Fixed per response, not per byte, except the wipe: ≈24 ins at a 130-byte record (after with `ssl-zero-buffers off`: 54,072 vs 54,096 medians) and ≈905 at a 16 KB one (≈1 ins per 18 B; T541 is then +1,157, +1.15 %, 78 % of it the wipe, which before T541 ran once per connection; wiping on pool free instead of on give-back would make it ≈0 per response: a design choice not made here). The rest is the pool pop and put (≈70 ins in `alcyon_alloc::Pool`'s fast path with its floor/budget accounting), the take/release bookkeeping around them (≈55), `write_plain`/`read_plain`'s extra branches (≈45) and ≈80 of LTO layout shift (the ±0.7 % release-perf noise the user accepts). A variant with the cold paths out of line and no `mem::take` dance changed nothing (−2..−13, inside the ±15 round spread). The other scenarios: keepalive −1, rules +75, tlsbackend +17 (all within budget). |
| **The trade** | Giving a buffer back whenever it empties is HAProxy's own policy (`SSL_MODE_RELEASE_BUFFERS`, `src/ssl_sock.c:4140`: OpenSSL frees its read and write record buffers whenever they empty; `mux_h1` frees `obuf` when empty), and HAProxy pays far more for it: 7.15 `malloc` + 7.15 `free` calls, 50 KB, per keep-alive TLS response (`LD_PRELOAD` count, 5,000 requests; Alcyon: 0.01), ≈1,370 ins/req in glibc `malloc`/`free` plus ≈1,350 in its own pool get/put, on 49,206 ins/req total. The alternative, keeping the chunk once taken ("keep" prototype, same code otherwise): 53,933 ins/req (+117 over before: the code shape of a buffer that can be absent, no pool traffic) and 54,081 B per idle connection, i.e. before's memory back. It is not a caching effect: the pooled chunk is the thread's LIFO head and serves every response hot; a chunk per connection is colder, not warmer. In a one-request-at-a-time keep-alive every response is followed by an idle gap, so any release-when-idle policy releases every time; only a time-deferred release (keep ≥ N ms after the drain, swept by a per-thread timer the engine does not have) would make the per-response cost ≈0 at the price of the sweep and a delayed idle win. Not built. |
| **Decision** | Keep T541 as it is: 34 KB per idle TLS connection against ≈260 ins (0.5 %) per keep-alive TLS response, with HAProxy on the same side of the trade at a higher price. `tune.alcyon.ssl-zero-buffers off` buys the wipe's share back. |
| **V&V probe** | RSS at 10k idle TLS connections vs HAProxy (expect Alcyon below); requests/s on one keep-alive TLS connection vs before T541 (expect within 0.5 %); `show pools` `tls_tx` used ≈ connections with ciphertext in flight, never ≈ connections. |

**T553: `tune.alcyon.ssl-zero-buffers on-free`** (user 2026-10-31, C541 option 5: "make it a setting"; default stays `on`).

| | |
|---|---|
| **What** | A third value. `on-free` wipes a `tls_tx` chunk (all of its capacity) when the pool really frees it (trim, memory budget, thread exit, stop: `TxChunk::drop`, `alcyon-tls/src/conn.rs`), not each time a drained response gives it back (`tx_release`). A chunk that is not pooled (the pool refused) is still wiped at release. The stack scrub and the plaintext buffers are unchanged. |
| **Weaker guarantee** | Between connections of a thread an idle pooled chunk carries the previous connection's ciphertext until the next response overwrites it. Only ciphertext already on the wire; safe Rust never reads past a `Vec`'s `len`; visible in a core dump or through a memory-disclosure defect in the process. Hence opt-in. |
| **Measured** | 2026-11-01, `tools/measure/insreq.sh` ab1/ab1s, release-perf, slot B (CPUs 12-14), min of 10 rounds (2 x 5), base 20d7ceb2 -> T553 with `on` / `on-free`: `tls ab1s` 54,100 -> 54,181 (+81, +0.15 %) / 54,141 (+41, +0.08 %); 16,000-byte body, ab1s (backend a Python server on CPU 14) 99,533 -> 99,628 (+95, +0.10 %) / 98,695 (**-838, -0.84 %**); keepalive ab1 48,125 -> 48,125 / 48,125; rules ab1 77,268 -> 77,243 (-25) / 77,260 (-8). The default `on` costs the pool-chunk newtype and one more thread-local flag read per give-back (about 80 instructions); `on-free` buys back the 16 KB wipe (about 1 instruction per 18 bytes) and more. |

### 6.33 `-m` with many threads is refused at start, loudly (T557, VV-29) — **measured 2026-11-01; a deliberate divergence**

| | |
|---|---|
| **HAProxy** (V&V 2026-11-01 00:25, 3.5-dev8) | `nbthread` 16/32/64 under `-m 4` or `-m 64`: the process stays up, prints no `[ALERT]`, and answers nothing (`curl` 000, `h2load` hangs). `nbthread 1 -m 64` and 16/32 without `-m` serve. |
| **Alcyon before** | Aborted (exit 134, a core): `memory allocation of 86400 bytes failed` in a worker's setup, or `failed to allocate an alternative stack` at 64 threads, and not every time: workers were spawned without waiting, so one worker's setup raced the probe for the next. |
| **Alcyon now** | Workers start one at a time (`bin/alcyon.rs`, the spawn loop waits on each worker's own ready channel). Under `-m` the first worker's cost is measured (`VmData` growth while it started, `headroom::data_bytes_under_limit`) and each later one is probed for that plus a quarter plus `THREAD_EXTRA` (`headroom::worker_need`) before it is spawned. A worker that does not fit: `[ALERT] ... Failed to create thread K (...); the memory limit (-m) is too small for N threads.`, exit 1. Test `memmax::many_threads_under_m_serve_or_refuse_cleanly` (16 and 32 threads, `-m` 8..768, 3 runs each). |
| **Gap left** | Each worker presizes for the process's whole `maxconn` (which `-m` sizes), so a worker's cost grows with `-m` and N workers need about N times it: on this host 16 threads serve at `-m` 384 and 768 but are refused at 1024 and 2048 (and serve at 4096); 32 and 64 threads are refused from 8 to 4096. Sizing each worker for `maxconn / nbthread` would let them serve; not done here. |
| **V&V probe** | The grid `nbthread` {16, 32, 64} x `-m` {8 .. 4096}: every cell serves or exits 1 with the alert; no exit 134, no core. |

### 6.34 `tune.memory.prealloc on` does not prefill the `tls_tx` pool — **postponed by the user 2026-11-01**

| | |
|---|---|
| **What** | `tune.memory.prealloc on` (T468, `crates/alcyon-rt/src/prealloc.rs`) prefills the buffer pools and the session arena at start, sized from `maxconn` or `-m`. The `tls_tx` pool (6.32, 33,792 B per chunk, held only while ciphertext waits) is not prefilled: the first responses on each thread take a chunk from the allocator. |
| **Why not done** | Prefilling it is a design change, not a fix: the chunks would have to be counted against `-m` (one per TLS connection that can have ciphertext in flight, up to `maxconn` x 33 KB), which changes how `-m` sizes `maxconn` (6.25) and how the prealloc refusal message is computed. |
| **Gap** | With prealloc on, a TLS response can still reach the allocator on a cold thread, so prealloc does not yet mean "no allocation after start" for TLS. Plain-text traffic is unaffected. |
| **Decision** | Postponed (user 2026-11-01). Revisit with the memory-budget work; until then prealloc's documentation says TLS send buffers are not prefilled. |

### 6.35 `set server <b>/<s> name` leaks the replaced name and one slot per rename (T631) — **deliberate; bounded by an operator's action**

| | |
|---|---|
| **What** | A server's names are a chain (`ServerNames`, `crates/alcyon-rt/src/srv_rt.rs`): the configured name is a slot inside the proxy's shared array, and each `set server <b>/<s> name <new>` appends one leaked slot (32 bytes) and the new name's bytes (at most 63). Nothing is ever freed or changed in place: the old name stays allocated and the old slot stays in the chain. |
| **Why** | The name is read on the request path (the response context's `srv_name`, the log line, the `use-server` scan), by every worker. A lock, even a read lock, writes the lock word (rule 8, AGENTS.md); freeing the old name needs a reader count or an epoch, which is also a write per read; `alcyon-rt` forbids `unsafe`, which rules out an atomic pointer. An append-only chain is read with `OnceLock::get`, one Acquire load per hop and no write, and a `&'static str` a reader holds never dangles. |
| **Cost** | Memory: at most 95 bytes per rename plus the allocator's overhead, for the life of the process; a reload starts from the configuration again. 10,000 renames are about 1 MB. Time: a read of a server's name walks one hop per rename that server has had since start (0 for a server never renamed), so a script that renames one server in a loop slows every read of that name linearly; a rename walks the same chain. Unrenamed servers pay nothing: the slot is as large as the lock it replaces (32 bytes; the 60,000-server figures are unchanged, 19,972,112 and 36,288,368 bytes). |
| **HAProxy** | Frees the old name (`server.c`, `srv_update_server_name` under thread isolation); no growth. |
| **Revisit if** | An operator renames servers continuously (an orchestrator that uses names as slots' labels). Then: compact the chain at a point where no worker reads (a reload, or the thread-isolation equivalent once there is one). |
| **V&V probe** | Rename one server 100,000 times under load: RSS grows by about 10 MB and no more, no crash, no stale or torn name in the log; request latency on that backend rises with the chain. |

### 6.36 Features new in HAProxy 3.5's development cycle are not ported before 3.6 LTS — **decided by the user 2026-11-17**

| | |
|---|---|
| **What** | Keywords and actions that first appear in a 3.5 development release are refused at load (`unknown keyword`, rule 5) instead of ported. Declined so far: the `http-hardening` global keyword and its profiles (3.5-dev11; reg-tests `http-messaging/http_hardening_{h1,h2,profiles,trailers}.vtc`) and the `curve2name` converter (3.5-dev11; `ssl/curve2name.vtc`, the CURVE2NAME case, held), and the `no-fail` option of `http-request`/`http-response wait-for-body` (absent from the 3.4 and 3.5-dev8 documentation; reg-test `http-messaging/http_wait_for_body_no_fail.vtc`; Alcyon refuses it at load: "expects either 'if' or 'unless' ... but found 'no-fail'"). Bug fixes and stricter parsing that dev11 brings to existing behaviour are followed as usual (CONNECTTGT, CHUNK10). |
| **Why** | These are HAProxy's own innovations, still in development. They should reach operators first in HAProxy, credited to the people who designed them, not in a reimplementation built from their unreleased tree. Alcyon is a proof of concept for a C-to-Rust translation; its target is HAProxy 3.6 LTS, which becomes the oracle when it is released (expected around May-June 2027). |
| **Cost** | A configuration that uses one of these keywords does not load in Alcyon; the matching reg-tests stay red on the board and are listed here, not counted as gaps to close. |
| **HAProxy** | Has them in 3.5-dev11 and, presumably, in 3.6. |
| **Revisit if** | 3.6 LTS is released and becomes the oracle: then each keyword here is ported against the released behaviour. |
| **V&V probe** | A configuration with `http-hardening` in `global`, `curve2name` in a sample expression, or `wait-for-body ... no-fail` is refused at load with the keyword's name; never accepted and ignored. |

### 6.37 At most 131,072 proxies (frontends, backends, listens) per process (T637 S2) — **a hard limit; to revisit**

| | |
|---|---|
| **What** | The proxy table (`crates/alcyon-rt/src/table.rs`) is 128 chunks of 1,024 proxies, with the top level an inline array indexed by a mask. `Table::new` asserts at most 131,072 proxies, so a larger configuration stops at load on that assertion (a panic with "at most 131072 proxies"), not on a configuration error naming the cause. |
| **Why** | The request path indexes the table about 91 times per request. A table with a growable top level paid two bounds checks and three loads on each of those: +2.1-2.5% instructions per request (e0ad1360). Fixed-size chunks and a masked inline top level put S2 back at base (keepalive 35177 -> 35099, rules 50518 -> 50569, h2s1 51228 -> 50937; 5b6aca4d). |
| **Cost** | A configuration with more than 131,072 proxies does not load. The table's top level costs 128 pointers whatever the configuration's size; chunks past the last proxy share one empty chunk. A slot past the table's length reads an empty filler proxy in release builds rather than panicking (`debug_assert!` only). |
| **HAProxy** | Has no such limit: proxies are a linked list and an ebtree by name, bounded by memory and by the proxy ID space. |
| **Revisit if** | Runtime `add backend` lands (T637 S6), which can grow the table past its load-time size: the limit must then become a refusal of the command (and of the configuration at load) with a message, or the top level must grow without putting a bounds check back on the request path. Also if an operator reports a configuration near the limit. |
| **V&V probe** | Generate a configuration with 131,072 proxies (loads) and 131,073 (must be refused; today it is an assertion, which is the defect to fix with S6). |

### 6.38 No cipher selection: a fixed TLS suite set, post-quantum key exchange planned — **decided by the user 2026-11-22 (T655 P2)**

| | |
|---|---|
| **What** | `ciphers`, `ciphersuites`, `curves` and `ecdhe` on `bind`, `server` and crt-list lines, and the `ssl-default-{bind,server}-ciphers` globals (and their `-ciphersuites`/`-curves` forms), are refused at load with the keyword's name. Before T655 T0, the two `-ciphers` globals were accepted and ignored (rule 5 defect). Alcyon offers a fixed set: TLS 1.3 with rustls's three suites (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), and TLS 1.2 with rustls's fixed ECDHE-AEAD suites. Key exchange is X25519, P-256 or P-384 today; the hybrid post-quantum group X25519MLKEM768 is planned as the preferred default (T655 slice PQ1, pure-Rust ML-KEM). Version bounds (`ssl-min-ver`, `ssl-max-ver`) still work; any other word in `ssl-default-{bind,server}-options` (`strict-sni`, `no-tls-tickets`, ...) is refused naming the word. |
| **Why** | Cipher agility matters less than it did. TLS 1.3 has a handful of suites, all AEAD, and post-quantum key exchange has a handful of candidates; NIST may standardise another one next year. A fixed, modern set gives operators no weak choice to make. Mapping OpenSSL's cipher-string language (aliases, `!`/`+`/`-` operators, `@STRENGTH`) onto rustls is work that would mostly let configurations select suites rustls does not have. Compatibility comes later, once the post-quantum set has settled. |
| **Cost** | Configurations with a cipher line do not load until the line is removed. That is many real HAProxy configurations, since `ssl-default-bind-ciphers` is common in hardening guides. An operator cannot narrow the set further (for example AES-256 only), or reach a peer that only speaks CBC or RSA key exchange. The reg-test `ssl/ssl_crt-list_ciphers.vtc` stays red. |
| **HAProxy** | Passes the strings to OpenSSL, so any suite the linked library has can be selected or excluded. |
| **Revisit if** | Users ask for narrowing (P2 (a) in `tasks/T655-tls-plan.md`: map exact names, drop unknown ones with a warning, refuse aliases); a new NIST post-quantum standard appears (add it as a kx group, like PQ1); or 3.6 LTS changes the defaults. |
| **V&V probe** | `global ssl-default-bind-ciphers ECDHE-RSA-AES256-GCM-SHA384` and a `bind ... ciphers ...` line are each refused at load, naming the keyword; never accepted and ignored. A TLS 1.3 handshake negotiates one of the three suites. |
