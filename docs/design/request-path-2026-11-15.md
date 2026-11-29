# Design: what a request may cost, and how a machine keeps it so (2026-11-15)

Status: **for approval.** Nothing here is wired in: `AGENTS.md`, `tools/checkin.sh`, the gate and
the local-model harness are untouched. Base: main 55fcaaa4. *(measured)* = I ran it today, the
command is in §7. *(read)* = I read the code and did not run it.

## 0. Short answers

1. **The rule.** Neither the literal sentence nor "a lock the code already takes is fine". The
   rule for everyone is **no new one**: a request allocates nothing, and a change adds no write
   to memory another thread reads. What exists today is written down in a ledger with how often
   it runs, and the ledger only shrinks. §2.
2. **Why not the literal rule.** It has never been true of the request path, and it is not true
   of HAProxy: a default-settings request does 20 counter writes to shared lines *(measured)*
   and takes one load-balancer lock per pick *(read)*; HAProxy takes the same locks (§2). The
   sentence was written about the pool's take and give, where it is true and enforced.
3. **Why not the narrowed rule as worded.** "Already takes" spread a lock today: the BALURI
   repair (53ee9aba) put a second `RwLock` into `ChashRing` and a read lock on the `balance uri`
   path, which took none before, on the grounds that the chash ring takes one.
4. **The mechanism** is three checks, each failing a command, none relying on memory (§4):
   a source ratchet on locks and atomic writes (**prototype in this branch**, 2 s), an
   allocation row per feature family, and run-time counts of locks per request. Replayed on
   today's two incidents: the ratchet fails SRVNAME at 3 places and passes BALURI; the
   allocation row is what fails BALURI. Neither alone is enough.
5. **Local model:** the same rule, said as a command to run instead of a principle to weigh,
   plus "never edit the ledger, never touch a lock that was there before you". §6.

## 1. What a request does to shared memory and to the allocator today

### 1.1 Measured

| what | result | how |
|---|---|---|
| allocations, keep-alive request, proxied | 0 (100 requests = 1100 requests) | `request_allocations` |
| same with the ten survey rules; `http-request return`; `httplog`; header capture; h2c; TLS server with automatic SNI | 0 each | same |
| same with `balance uri` (after 53ee9aba) | 0. Before it, Qwen's port: 3 per request (commit message of 53ee9aba; not re-run) | same |
| `capture` **rule** in the log line | **2 per request** (200 -> 2200; the test allows 3) | same |
| a request on a new connection (no keep-alive) | 2 allocations, 102 bytes | same |
| a TCP connection | 1 allocation, 8 bytes | same |
| counter writes to shared lines (`statcnt::add`/`max`) | **20 per request** at the default `tune.alcyon.counters shared`; **0** with `per-thread` | `engine_pass` |
| name lookups for variables (`NAMES` lock) | 0 per request for names the configuration gives | `request_allocations` (T595) |

The 20 is only what goes through `statcnt`'s two helper functions, which count themselves
(`probe::rmw`). A `fetch_add` written directly in `engine.rs` is not in it.

### 1.2 Locks and atomic writes, read from the source

Found by `harness/request_path_census.py --list` (395 sites in `crates/*/src`: 139 lock calls,
211 atomic writes, 45 lock-holding types), then read. 56 of the 272 (file, function) rows are
classified; **216 are not yet** (`?` in `data/request_path_census.tsv`): most are start-up,
the CLI, checks and the master process by their names, but I did not read them.

**Per request or per pick, on every configuration:**

| where | what | runs | HAProxy does the same? |
|---|---|---|---|
| `statcnt.rs:24`, `:41` | counters, 20 writes | request | yes, `_HA_ATOMIC_INC` on one shared set by default |
| `engine.rs:558` `IdlePools::lock` (callers 709, 745) | this worker's idle-connection `Mutex`, on keep and on take | 2 x request with a reused server connection | yes, `idle_conns_lock` (backend.c:1323) |
| `engine.rs:534-535` `srv_need`, `:546-547` `count_idle` | server need/peak, idle count: 2 + 2 writes | request | yes |
| `engine.rs:2312/2316`, `:9325`, `:9438` | `server_actconn` (the count `maxconn` and `leastconn` read) | request | yes, `served` |
| `engine.rs:9780`, `:9791` | `be_streams` | request | yes, `beconn` |
| `txnlog.rs:242`, `:307` | `STREAM_COUNTER`: **one line for the whole process** | stream | yes, `global.req_count` |
| `engine.rs:4006` | `log_count` | logged request | - |
| `lb.rs:406` `round_robin` | `Fwrr` `Mutex`, **one per backend, all threads** (the default algorithm) | pick | yes, but per thread group (lb_fwrr.c:569) |

**Per pick or per request, only with the feature configured:**

| where | what | feature | HAProxy |
|---|---|---|---|
| `lb.rs:890`, `:925` `ChashRing::ring` | **two** read locks per pick (check, then return the guard) | `hash-type consistent` | one rdlock (lb_chash.c:425) |
| `lb.rs:871` `map_pick` | read lock; plus one load per server to see whether the map is current | `balance uri` (since today) | one rdlock (lb_map.c:266) |
| `lb.rs:453` | `RANDOM_STATE`, one generator for the process | `balance random` | per-thread generator |
| `lb.rs:594`, `engine.rs:2358/2388` | `next_server_idx` | `static-rr`, fallback | lock |
| `table.rs:317` `update_entry`, `:383` `get_entry` | **one `RwLock` per stick table**, write-locked per tracked request | `track-sc`, table fetches | sharded: `buckets[].sh_lock` |
| `vars.rs:732-1099` | `GLOBAL_PROC_VARS` `RwLock` | `proc.*` variables | yes, a lock |
| `auth.rs:100` | `USERLISTS` read lock, on data that never changes after load | `http_auth` | no lock |
| `ring.rs:94`, `syslog.rs:478` | ring `Mutex` per line; sampling cursor | `log ring@`, `log ... sample` | ring: yes |

**Per connection** (12 rows): `admit_connection` (`cum_conn`, `act_conn`, rate maximum),
`cleanup_done`, `globalconn.rs` (global `maxconn`), `fdtab.rs` `USED`, the TLS session cache
`Mutex` per handshake (`alcyon-tls/src/tcp.rs:136`).

Not counted anywhere: `Arc::clone` of a shared object (a write to its reference count). The
census does not look for it and I did not inventory it.

### 1.3 Allocations still on the request path *(read; another agent is fixing these in `lb-uri-alloc`)*

| where (main 55fcaaa4) | what | runs |
|---|---|---|
| `lb.rs:783-784` `chash_lookup` | collects and sorts every ring point | pick, `hash-type consistent` |
| `lb.rs:469-486` `weighted_eligible` | a `Vec` of the usable servers | pick, `balance random` |
| `lb.rs:582` `static_rr` | the same | pick |
| `lb.rs:761-762` `balance_source_consistent` | a `Vec` of the address words | pick |

None of the four has an allocation test, which is why they are still there: the keep-alive
tests run `roundrobin` with one server.

## 2. The decision

**(a) `AGENTS.md`: strict about what a change adds, explicit about what exists.**

- *The literal sentence describes the pool, not the request path.* It comes from
  `memory-2026-10-24.md` §7a: "The fast path (take, give) writes no shared memory". §7b
  shortened it to "The fast path writes nothing another thread reads" and the subject was lost.
  For take and give it holds. For a request it does not and did not on the day it was written:
  §1.1 and §1.2.
- *HAProxy is the oracle and HAProxy locks here.* `map_get_server_hash` takes the proxy's lock
  (lb_map.c:266), consistent hashing does (lb_chash.c:425), round robin does (lb_fwrr.c:569),
  the idle lists do (backend.c:1323). Some of these writes are shared by meaning: a connection
  count that `maxconn` must hold across threads, a stick-table rate. A rule that forbids them
  forbids the port.
- *Nothing measured says the existing ones must go first.* The one figure in the tree is an
  estimate: about 20 cycles per uncontended locked write, so ~0.4k cycles a request for the
  counters at one thread (`per-thread-counters-2026-11-02.md` §6). They cost no instructions,
  so `insreq.sh` cannot see them. What they cost at 16 threads on one backend was never
  measured (T582 Part B owes it). The bar is "safe to serve a blog, performance roughly
  comparable": parity with HAProxy's locking meets it.
- *But "a lock the code already takes" is too wide.* 53ee9aba is the proof: reviewed, reasoned,
  and it added a lock to a path that had none, by analogy with a neighbouring path. It may well
  be the right trade (HAProxy locks there too). It should have been a decision somebody made,
  with a row saying so; under "already takes" it is nobody's decision.

So: **per request, the number of allocations is zero and the number of shared writes does not
go up.** "New" is not judged by the agent. It is judged by the ledger
(`data/request_path_census.tsv`) and the pinned counts. A write that is shared by meaning gets a
row, added by the supervisor with the HAProxy line beside it. Removing an existing one is a task
of its own (§3), never a side effect.

**(b) Local model: the same rule, as a command.** qwen-next-eval is right that the literal rule
sends a weak model off to redesign load-balancer locking, and right to say "do not redesign".
Its wording has the 53ee9aba hole, and it asks the model for a judgement ("the surrounding code")
that today's two incidents show even Sonnet and a supervisor get wrong. Replace the judgement by
`python3 harness/request_path_census.py`: green, or the report says which function went red. §6.

The two differ in one thing only: an agent under `AGENTS.md` may *propose* a ledger row and is
expected to name removal candidates; the local model does neither.

## 3. Existing shared writes to remove, in order

Proposed tasks. Costs are rough: a slice is ~2.5 h of agent time. None is justified by a
measurement yet except the first; P2-P4 want the thread-count A/B before they are worth a slice.

| | what | gain | cost |
|---|---|---|---|
| P1 | **Decide `tune.alcyon.counters per-thread` as the default**, after the `nbthread` 4 and 16 A/B T582 Part B owes | 20 of the ~30 shared writes a request makes; 20 -> 0 is measured | no code; one measuring session and a user decision (HAProxy's default is the shared set) |
| P2 | `ChashRing` ring and weighted map read without a lock: a generation load per pick, the worker's own copy rebuilt when it changes | 2 locks per consistent-hash pick, 1 per `balance uri` pick | 1 slice, after `lb-uri-alloc` merges (same lines) |
| P3 | `Fwrr` per worker or per thread group, as HAProxy 3.x | the only lock every thread of a backend contends on, on the default algorithm | 1-2 slices and a fairness comparison with HAProxy; measure the contention first |
| P4 | Small ones together: `USERLISTS` behind a `OnceLock` (never changes); `RANDOM_STATE` per thread; `srv_need` loads before it writes a maximum that is not beaten (as T579 did for the counters) | 1 lock per authenticated request; 1-2 writes per pick or keep | 1 slice |
| P5 | Stick table lock per shard | the write lock every tracked request takes on one table | 2+ slices; only once a `track-sc` load shows it |

**Keep, with a ledger row saying why:** `server_actconn`, `be_streams`, global `maxconn` (shared
by meaning); the idle slot `Mutex` (the worker's own slot, taken by others only to steal);
`STREAM_COUNTER` (the id is visible in logs; per-thread blocks would reorder it; HAProxy has the
same line).

## 4. The mechanism

Both incidents were caught by a person reading a diff. The checks below are judged on whether a
command would have gone red instead.

| candidate | catches | misses | false alarms / cost | verdict |
|---|---|---|---|---|
| **A. Source ratchet** on `.lock()` `.read()` `.write()`, `fetch_*`, `compare_exchange`, `Mutex<`/`RwLock<` types, per function, against a ledger | A new lock or atomic write in any function. **SRVNAME: red at 3 places** (replayed). The lock in 53ee9aba: red at 2 | Allocations (**BALURI: green**, replayed). A new per-request *caller* of a function that already locks. `Arc::clone`. Code behind macros and in dependencies | Every new lock anywhere, cold code too, needs a ledger line saying when it runs: that line is the review. 2 s, no build | **Recommended, first.** Prototype here |
| **B. Allocation row per feature family**: one table in `request_allocations.rs`, each row a config snippet held to "1100 requests allocate what 100 do"; plus a check that every `balance` algorithm and every rule action the parser accepts has a row or a stated exemption | Any steady-state allocation in a family with a row. **BALURI: red** (3 per request). The four in §1.3, which have no row today | Locks (**SRVNAME: green**). Paths the row's config does not reach: one usable server, error paths | None seen: the count is exact, the tests are already in the suite. A second or two a row (est.) | **Recommended, second.** One task |
| **C. Locks counted at run time**: the request-path locks go through one counted wrapper (thread-local count, debug builds, as `probe::rmw` is), the ratchet forbids the raw type on those paths, and `engine_pass` pins locks and writes per request per family | What A misses: a new caller, a lock moved behind a helper. SRVNAME: red (2 more per response) | Allocations. Families with no row | Touches the 16 request-path lock sites of §1.2 once; pins move only when a count moves | **Recommended, third.** One task, after B's table exists to reuse |
| D. `#[request_path]` marker and a lint | What the marker is on | Any function nobody marked, which is the failure being fixed. Reachability needs a call graph across crates: no stable tool | A custom lint to maintain, or `clippy::disallowed_methods` with ~350 `#[allow]`s scattered through `crates/` | **No.** It asks an agent to remember the marker. Reconsider clippy if A's regex proves leaky |
| E. Counting-allocator assertions inside the ordinary `it` tests | - | - | The `it` binary would need the counting allocator for all 2,600 tests (4 `SeqCst` writes per allocation), against rule 6 | **No**: B is the same idea in the binary built for it |
| F. Review checklist / "name the cost" in the report | Whatever the reviewer notices: both incidents, this time | Whatever they do not | Free | Keep (it produces the ledger's `why`), but it is not the mechanism |

`harness/malloc_per_request.py` (allocations of the release binary, with pins) already exists
and stays; it covers its own few scenarios and is B's cross-check on the real binary.

### 4.1 The prototype (A)

- `harness/request_path_census.py`: `(file, function, kind)` -> count over `crates/*/src`, unit
  test modules cut out. Fails when a count is above its row or has no row; says "lower the row"
  when below. `--list` prints every site, `--write` refreshes counts and keeps the notes.
- `data/request_path_census.tsv`: the ledger, 272 rows: file, function, kind, count, **when**
  (`request`, `pick`, `conn`, `change`, `load`, `cold`, `test`, `?`), **why**. Today: 24
  `request`, 7 `pick`, 12 `conn`, 216 `?`. A merge that adds a shared write shows it as one
  added line in this file, with its frequency: that is what the reviewer reads.
- `harness/test_request_path_census.py`: 9 tests (the SRVNAME shape, what is and is not
  counted, the ratchet). `checkin.sh`'s `harness-tests` stage discovers `test_*.py`, so these
  run there already; they test the tool, not the repository. The check itself is **not** wired.

Replay *(measured)*, each tree judged against the ledger of its parent:

```
SRVNAME, Sonnet's port f7f922c1:       srv_rt.rs:405 <types> 1 decl (baseline 0)
                                       srv_rt.rs:415 fn get  1 lock (baseline 0)
                                       srv_rt.rs:425 fn set  1 lock (baseline 0)    -> FAIL
BALURI, Qwen's port eda5e450:          ok                                           -> pass (allocations: B's job)
BALURI repair 53ee9aba:                lb.rs:852 <types> 3 decl (baseline 2)
                                       lb.rs:876 fn map_pick 2 lock (baseline 0)    -> FAIL
```

**To adopt it** (user's call): run it in `checkin.sh`'s `tripwire` stage beside
`pool_layout.py`; decide who may add rows. Proposed: an agent may add a row with `load`, `cold`,
`change` or `test` and says so in its report; a `request`, `pick` or `conn` row is the
supervisor's. Classify the 216 `?` rows once (one cheap agent pass, reading only).

### 4.2 What it will not do

It is a text match. It sees `.read()` with no argument as a lock and would miss a lock taken
through a macro or a renamed helper; C exists for that. It does not know which function is on
the request path: the `when` column is a person's statement, checked by nothing until C pins
the counts. It raises the cost of adding a lock from zero to one line someone must sign.

## 5. Proposed text for `AGENTS.md` rule 8 (not applied)

> ## 8. A request allocates nothing and adds no shared write
>
> **Memory has one owner.** A cache, pool, spare list or arena is an
> `alcyon_alloc::Pool`/`Arena` (`docs/design/memory-2026-10-24.md`), or it does not exist.
>
> **We do not malloc() to handle a request.** Code that runs per request, per stream or per
> server pick allocates nothing in steady state. What follows from the configuration or from
> server state is built at load, or when that state changes, in the structure that already
> holds that state: widen it and say why. What depends on the request's bytes comes from a
> `Pool`/`Arena`. The feature's family has a row in `request_allocations.rs` ("1100 requests
> allocate what 100 do"); a new keyword adds its row, and the row is seen red before the fix.
>
> **A change adds no write to memory another thread reads.** `Mutex::lock`, `RwLock::read` (it
> writes the lock word), `fetch_add` and its kin, `Arc::clone` of a shared object are such
> writes. Read rarely-changing state with a plain load (a generation and the thread's own
> copy, `OnceLock::get`). The writes the request path makes today are listed with how often
> each runs in `data/request_path_census.tsv`; `harness/request_path_census.py` fails when a
> function gains one. Taking a listed lock on a path that did not take it is a new write.
> If the write is shared by meaning, as HAProxy's is (a count `maxconn` must hold, a
> stick-table entry), say so in your report with the HAProxy line: the supervisor adds the
> `request`/`pick`/`conn` row, not the change that needs it. Do not remove or restructure a
> listed lock as part of other work; that is a task of its own
> (`docs/design/request-path-2026-11-15.md` §3).
>
> **A number is a result.** A change on the request path ships with its
> instructions-per-request figure before and after (`tools/measure/insreq.sh`), inside the
> task's budget (+0.5% unless the task says otherwise). "Should be cheaper" is not a result.

If the ratchet is not adopted, drop the two sentences naming the `.tsv` and the script; the
rule then rests on review alone, as today.

## 6. Proposed text for the local-model prompt, rules 8-10 (not applied)

Rule 8 (no allocation; "(a) expand the existing structure, (b) a `Pool` with a named reason")
stays as it is: it is concrete and its BALURI example is the right one. Add one sentence at its
end:

> Prove it: add a row for your feature beside `balance_uri_allocates_nothing_per_request` in
> `crates/alcyon-rt/tests/request_allocations.rs` and paste its `[MEASUREMENT]` line: the count
> for 1100 requests must equal the count for 100.

Rule 9, replaced:

> 9. NO NEW LOCK AND NO NEW ATOMIC WRITE. Run `python3 harness/request_path_census.py` before
> you start and again when you finish. It counts, per function, the locks (`.lock()`,
> `.read()`, `.write()`: a `RwLock::read` WRITES the lock word) and the atomic writes
> (`fetch_add`, `compare_exchange`, ...). It must print `ok` both times. If it fails after
> your change, you added one. Then:
>    (a) What the lock guards follows from the configuration or from server state: build it at
>    load or when that state changes, and read it per request with `.load(Ordering::Acquire)`
>    or `OnceLock::get`. Those write nothing and are not counted.
>    (b) You cannot: leave it failing, finish the rest of the task, and put the failing line in
>    your report with what it guards and how often it runs. That is an honest result; a row
>    you added yourself is not.
>    NEVER edit `data/request_path_census.tsv`. NEVER change, move or remove a lock that was
>    there before you started, even one that looks wrong: that is a different task. A function
>    that already has a row may keep exactly the count the row says.

Rule 10 ("name each new per-request operation and its complexity") stays; add "and paste both
census outputs". For the harness: refuse writes to `data/request_path_census.tsv` the way it
refuses `git stash`, so that (b) is the only way out.

What changes against today's rule 9: "a lock the surrounding code already takes is acceptable
if reported" becomes "a function keeps the count its row says". The model no longer decides
what "surrounding" means; `map_pick`'s new lock would have come back red.

## 7. What I ran

```
# allocations (37 s; 22 passed)
CARGO_TARGET_DIR=/home/bhenc/ibex-targets/request-path-policy cargo test -j 8 -p alcyon-rt \
    --test request_allocations -- --nocapture --test-threads 1
[MEASUREMENT T436 A] proxied keep-alive allocations: 100 requests 0, 1100 requests 0
[MEASUREMENT BALURI] balance uri keep-alive allocations: 100 requests 0, 1100 requests 0
[MEASUREMENT T437 rules] keep-alive (allocations, reallocations): 100 requests (0, 0), 1100 requests (0, 0)
[MEASUREMENT T437 return] keep-alive (allocations, reallocations): 100 requests (0, 0), 1100 requests (0, 0)
[MEASUREMENT T437 1] httplog allocations: 100 requests 0, 1100 requests 0
[MEASUREMENT T437 1] log-format + header capture allocations: 100 requests 0, 1100 requests 0
[MEASUREMENT T437 1] log-format + capture rule allocations: 100 requests 200, 1100 requests 2200
[MEASUREMENT T437 4] h2c allocations: 100 requests 0, 1100 requests 0
[MEASUREMENT sni-alloc] allocations for 1000 more TLS-backend requests: automatic SNI 0, no-sni-auto 0
[MEASUREMENT 2026-09-23] HTTP request allocations: 2 allocs, 102 bytes
[MEASUREMENT 2026-09-23] TCP connection allocations: 1 allocs, 8 bytes
[MEASUREMENT T595] variable name lookups over 50 requests: survey rules 0, conditions/sess/unset 0

# shared counter writes (3 s; 23 passed)
cargo test -j 8 -p alcyon-rt --test it -- engine_pass:: rules_path_work:: --nocapture --test-threads 1
rmws per request: 20
rmws per request, per-thread rows: 0

# the prototype
python3 harness/request_path_census.py            -> ok (272 rows, 216 not yet classified, 0 to lower); 2.0 s
python3 -m unittest harness/test_request_path_census.py   -> Ran 9 tests, OK
# replay: `git archive <rev> crates` into a scratch directory, --write on the parent, check the child
```

Not run: `tools/gate.sh`, `insreq.sh`, any timing. Not measured: allocations of the other
`balance` algorithms (§1.3 is read; a test would mean editing `crates/`), locks per request (no
counter exists: that is C), anything at more than one thread.
