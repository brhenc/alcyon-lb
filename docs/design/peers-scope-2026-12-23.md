<!--
SPDX-License-Identifier: GPL-2.0-or-later
Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
-->
# M3 peers: scope, with one peer pair synchronised in parallel (2026-12-23)

Status: the eight decisions of section 8 are made for the initial support, and slices P0 to P4 are built; section 11
says what differs from the plan. The rest is the brief as it was before the work. It updates
`docs/design/peers-2026-10-31.md` ("the October design"); section 9 says what in that file still holds.

- **Oracle:** HAProxy 3.6-dev1-c28e778eb, source tree `src/`. Paths such as `peers.c:1723` refer to it.
- **Alcyon:** branch `batch-1223`, commit `cf27b44d`. Paths such as `table.rs:249` refer to it.
- **Labels:** **[measured]** = run on the binary, **[read]** = read in source or commit messages, **[inferred]** = my reasoning, not verified.

## 1. Summary

- **The premise holds for one pair of nodes.** In HAProxy, one remote peer means one TCP connection, handled by one
  thread at a time. No release changes that, up to 3.6-dev1 or in the upstream `peers.c` log seen today.
- **It does not hold for a whole cluster.** Sessions to *different* peers have been spread over threads since
  2.6-dev11 (May 2022). Much lock work followed in 2023-2025.
- **Alcyon's real advantage would be several threads for one pair.** HAProxy has no setting that does this for one table.
- **Alcyon starts behind.** Its stick table has one lock for the whole table, taken for writing on every tracked
  request. Parallel peers on top of that would gain little. A sharded table exists on the shelved branch `shelf/t661-step2`.
- **Recommendation:** shard the table, build wire-compatible peers on per-shard state, then add **lanes**: several
  connections between two Alcyon nodes, each carrying a fixed part of the keys. Lanes are negotiated, and a stock
  HAProxy peer keeps its single ordinary connection.
- **Measured in the night of 12-23 (section 6.2):** eight peers together insert about as fast as one, with nine threads busy.
- **HAProxy loses entries when a peer resyncs straight after a burst** (section 6.3). Our design must not copy this.

## 2. Is HAProxy's peers protocol single-threaded?

### 2.1 What runs where in 3.6-dev1

| Work | Where it runs | Evidence |
|---|---|---|
| Sync task (reconnect, heartbeat, resync state, waking sessions) | One fixed thread per `peers` section | `peers.c:4040-4041` [read] |
| Session we open | One applet, on the thread with the fewest peer sessions | `peers.c:3554-3556` [read] |
| Session we accept | One applet, on the thread that accepted it | two fake peers ran on threads 0 and 2 [measured] |
| Encoding, decoding and applying updates | The session's thread, with the peer's lock held for the whole call | `peers.c:3131-3480` [read] |
| Second connection from the same peer name | Accepted; the first one is closed | `peers.c:3200-3222` [read], [measured] |
| Numbering updates (building the update tree) | One tasklet per table, up to 100 entries per pass, under the table's update write lock | `stick_table.c:857-920` [read] |

One session handles at most `tune.peers.max-updates-at-once` messages per call, 200 by default (`peers.c:63`).

### 2.2 Where the locks are contended

- **`updt_lock`, one per table.** Every session reads the update tree under it, and the tasklet writes under it. Both
  sides give up and retry on contention (`peers.c:1723`, `1754`, `2866`; `stick_table.c:865`). Expiry and eviction also
  take it for writing (`stick_table.c:397`, `1115`). [read]
- **Entry and bucket locks.** Applying an update takes the bucket lock and the entry's write lock (`peers.c:2004`).
  There are 64 buckets in this build, so this part does scale. [read]
- **`shards` is not parallelism for a pair.** It sends each key to only some of the *peers* (`peers.c:1742`). It cannot
  be used to list one node twice, because a node answers only to its own `localpeer` name (`503` otherwise) [measured].

So there are two serial points: **the session** (per pair) and **the update tree** (per table, shared by all peers).

### 2.3 Dated history, and why the belief is reasonable

Dates are the commits' author dates where a hash is given, from the `haproxy-3.4` git clone; otherwise release dates from CHANGELOG.

| Date | Release | Change |
|---|---|---|
| 2017-06-19 | 1.8 | Peers made thread-safe with one lock per peer (`80527f5bb`) |
| 2022-05-16 | 2.6-dev11 | **Outgoing sessions balanced across threads** (`34e4085f8`) |
| 2022-10-14 | 2.7-dev8 | Table lock becomes a read-write lock |
| 2022-10-17 | 2.7-dev9 | Peer `shards` (`36d156564`) |
| 2023-08-07 | 2.9-dev3 | Separate update lock; several peers can read updates at once (`29982ea76`) |
| 2024-03-04 | 3.0-dev7 | Table keys split into buckets (`1a088da7c`) |
| 2024-04-19 | 3.0-dev8 | Section state made thread-safe; the sync task locks one peer at a time |
| 2025-05-02 | 3.2-dev14 | **Per-thread-group `pend_updts` lists and `updt_task`** (`388539faa`); give up on a busy lock (`b3ad7b637`) |
| 2025-05-15 | 3.2-dev17 | Received updates limited per call (`f2d7aa840`) |
| 2025-09-10 | 3.3-dev9 | The sync task moves *to* a single thread, to remove contention (`ded2110ec`) |
| 2025-10-09 | 3.3-dev11 | Remaining table-wide lock removed (`d5562e31b`) |
| 2026-10 to 2026-12 | 3.5 | Peers fixes only, nothing about threading |

The message of `34e4085f8` says it avoids "many outgoing connections run on the same thread causing significant load on
single CPU core". So before 2022 that belief was also close to true for a whole cluster. The recent
work reduced contention between threads; none of it split one session.

The function that drains every group's list under one write lock is
`stktable_add_pend_updates`.

## 3. What Alcyon has today

| Area | State | Where |
|---|---|---|
| Storage | One `RwLock` per table around the slots, key tree and LRU list | `alcyon-stick-table/src/table.rs:155-162`, `245-250` |
| Update | `update_entry` takes that lock for **writing**, on every tracked event | `table.rs:313-322` |
| Lock uses per request | Several: tracking, counting, bytes, untracking | `alcyon-rt/src/engine.rs:16802`, `21250`, `25947`, `25963` |
| Expiry | Every worker walks every table every 250 ms, under the write lock | `engine.rs:9680-9690`, `708`; `table.rs:405` |
| Entry memory | Plain `Vec` slots, not an `alcyon_alloc` pool (rule 8) | `table.rs:156-157` |
| Sync state (sequence, dirty mark, remote apply) | None | `alcyon-stick-table/src/` |
| `peers` section | Refused | `alcyon-config/src/parser/scope.rs:42` |
| `stick-table ... peers`, `nopurge`, `recv-only`, `srvkey`, `write-to`, `brates-factor` | Refused | `scope.rs:52-57` |
| `peer`, `server`, `bind`, `table`, `shards` inside `peers` | Never reached, the section is refused first | `scope.rs:42` |
| `server ... shard` | Accepted with a warning that it is ignored, against rule 5 | `server_keywords.rs:87` |
| `localpeer`, `-L` | Not supported; `HAPROXY_LOCALPEER` is always the host name | `global.rs:2848`, `bin/alcyon.rs:678-682` |
| `show peers` | Missing | no match in `alcyon-rt/src` |
| `show table`, `clear table`, `set table` | Present | `applet.rs:1376-1379`, `3304` |
| Waking another worker | Exists: one atomic and an eventfd write | `mailbox.rs:236-242` |
| Peers reg-tests | `-arg "-L A"` is consumed and not passed on | `harness/vtc_runner.py:3894-3896` |

**The shelved work.** `shelf/t661-step2` (`3781807f`, 26 November) has 32 shards with their own locks, atomic counters
and slots addressed by index and generation, with no new `unsafe`. Its design note reports 413 fewer instructions per
request with one hot key and 989 fewer with 100k keys. The branch was shelved to save budget, not because it failed.
A trial merge with `batch-1223` conflicts in three files: `engine.rs`, `proxy_state.rs` and `table.rs`. Its timing runs
at 16 and 64 threads were never done.

## 4. What the protocol allows

| Rule | Consequence | Evidence |
|---|---|---|
| One session per peer name | Extra connections must never reach a stock HAProxy | [measured] |
| Update ids belong to the session: HAProxy accepted 7, 8, then 3, and acknowledged each | The sender may number updates per session, whatever its internal order | [measured] |
| A second table id for the same table replaces the first. Updates under the old id are **silently lost** | One connection cannot carry two independent streams for one table | [measured] |
| An ack covers everything up to its id | Parallel work on one connection must be put back in id order before acking | `peers.c:2853-2858`, `2336` [read] |
| `table-define` and `table-switch` apply to all later updates | They act as barriers inside one connection | `peers.c:1707-1712` [read] |
| `resync-finished` means the whole lesson was received | It must wait for every parallel part | `peers.c:2704-2713` [read] |
| The dictionary cache is per session (128 entries) | Each connection needs its own, if `server_key` is ever supported | `peers.c:213`, `1148` [read] |
| Extra words on the third hello line are ignored | Alcyon can announce lanes in its hello | [measured] |
| Unknown control messages and unknown classes are ignored | Alcyon can answer with its own control message | [measured] |

Updates replace values, they do not add. If two nodes change one key at once, one change is lost, in HAProxy too.
Parallelism neither fixes nor worsens that, as long as **each key's updates stay in order**. Different keys need no
order between them.

## 5. Designs compared

- **A. One connection, work spread over threads.** One thread reads and splits messages, others apply them by key; the reverse for sending.
- **B. Lanes.** Between two Alcyon nodes, K connections, each with its own thread, keys, ids, acks and resync.
- **C. Configuration only.** Several `peers` sections with different tables, as is possible today.
- **D. One thread per peer, as HAProxy.** This is the October design.

| | A: one connection | B: lanes | C: more sections | D: like HAProxy |
|---|---|---|---|---|
| One table, one pair, in parallel | Yes, up to the splitting thread | Yes, both ends | No | No |
| Works with stock HAProxy | Yes, but HAProxy's own end stays on one thread | Falls back to one ordinary session | Yes | Yes |
| Must be kept in order | Ids, acks, table messages, end of resync, across threads | Nothing across lanes except "resync complete" | Nothing | Nothing |
| Cost with peers off | One check | One check | None | One check |
| Cost with peers on | One dirty mark, plus a hand-over between threads per batch | One dirty mark | One dirty mark | One dirty mark |
| Extra memory | Queues between threads | Two buffers and a small cursor table per lane | One session per section | None |
| Failure handling | One session, but parts in flight must be drained | Lanes fall and return as a group | Independent | Simplest |

**Recommendation: B, on a table whose shards carry their own sync state.** It removes the serial points on both sides,
needs no reordering, and reuses the stock message format inside each lane. A remains possible later, for receiving
from a busy HAProxy node only.

### 5.1 The sharded core (used with every peer)

1. **Each table shard has its own update sequence and list.** This removes the per-table serial point of section 2.2.
2. **Marking an entry dirty.** The request thread changes the counters, then checks a "queued" flag on the entry. If it
   is clear, it sets it and adds the entry to its shard's list with one atomic operation. A hot key that is already
   queued costs one check. The list is linked through the slots, so it cannot overflow and allocates nothing.
3. **Waking.** Only the change from empty to non-empty wakes the session's worker.
4. **Ids on the wire belong to the session.** The sender remembers which shard positions each id range covered, so an
   ack moves the right shard cursors. If the peer never acks, older ranges are merged: sending never blocks, and only
   the reconnect resends more.
5. **Progress is stored per peer, table and shard**, not per connection. The lane count can then change at a reconnect
   without starting again.

The delicate point is step 2: the sender clears the flag and then reads the counters, while the request thread does the
opposite. With the wrong memory ordering an update is lost silently. This needs a `loom` test. [inferred]

Step 2 writes something another thread reads, which rule 8 forbids on the fast path. The table's own counters already
do so. It happens once per entry between two sends, not once per request. The alternative is a ring per worker, as in
October: no atomic read-modify-write, but it can overflow and takes memory per worker, table and lane.

### 5.2 Lanes

- **Negotiation.** The connecting Alcyon adds `alcyon-lanes=<k> epoch=<random>` to the third hello line. An Alcyon
  acceptor replies `200`, then a control message with its own lane count and the epoch. The smaller count is used. A
  stock HAProxy sends no such reply, so no lane is opened.
- **Distribution.** Lane = shard modulo K. Only the sender decides, so both ends need not agree on a hash.
- **Threads.** Each lane goes to the worker with the fewest peer sessions, on both nodes.
- **Resync.** Each lane teaches its own shards. A node counts as up to date when all lanes have finished; one partial
  lane makes the whole resync partial.
- **Reconnect.** Losing a lane closes the group, and a new group gets a new epoch. The receiver must finish or drop the
  old group's data first, otherwise an old value could overwrite a newer one.
- **A node replaced by stock HAProxy mid-setup.** HAProxy may treat a lane as a new ordinary session and close the
  first. Alcyon sees no lane reply, closes it, and reconnects with one session. [inferred, needs a test]
- **Reload.** The old process teaches the new one through the local peer, also with lanes. Both ends are then the same
  product, so this is the safest first use.
- **Memory bound.** With 16 KiB buffers, 8 lanes cost 256 KiB per peer, plus about 1 KiB of cursors per table and peer.
  The per-entry addition should stay near 16 bytes. [inferred]
- **Trust.** Like the protocol itself, lanes are not authenticated. The epoch avoids mistakes, not attacks.

## 6. Where the limit sits, and what shows it

**From October [measured then, on 3.5-dev8, busy host]:** one receiving thread spent 0.8-1.0 us per update. HAProxy kept
up with every load the host could generate, up to 679k updates/s on one pair.

**What follows [inferred]:**

- **A session thread with nothing else to do** saturates at roughly 1.0-1.25 million updates/s.
- **On a loaded node the limit comes much earlier.** The session shares its thread with traffic. With 10% of that thread
  left, the same cost allows about 100-125k updates/s. This is the likely high-core-count case: update volume grows with
  all cores, while the pair still has a share of one.
- **Full resync and reload.** Ten million entries take 8-10 s on one thread. HAProxy sends that peer no live updates
  during the lesson (`peers.c:2863`).

**What upstream reports [read]:**

- `b3ad7b637`: "heavy contention on both those locks" in the peers hot path.
- `d7696d11e`: warnings with 16 peers at 100k req/s each, each request doing 10 tracked updates.
- `f2d7aa840`: high latencies "and even watchdogs during reloads" with buffers of 1 MB and more, because learning a full
  table kept a thread busy too long.

### 6.1 The benchmark

`h2load` ran out before HAProxy did, so the new script acts as the peers itself. It prepares all messages in advance
and times until the last ack.

- Script: `tools/measure/peers/peerflood.py`
- Run: `tools/measure/peers/run-oracle.sh`

It measures three things: inserting new keys, updating existing keys, and teaching the whole table to one peer. It does
so with 1, 2, 4 and 8 separate peers. One peer gives the ceiling of a pair. The growth from 1 to 8 shows how far
HAProxy's table scales when the sessions *are* on different threads, which estimates what lanes can gain.

The full run was done on 12-23 (section 6.2). It keeps about K+1 threads busy on the HAProxy side, plus the K clients. An accepted session stays on the accepting
thread, so two may share one; the script prints the busiest threads so that this is visible.

**The demonstration of the feature** is the same test between two real nodes:

| Test | HAProxy pair | Alcyon, 1 lane | Alcyon, 8 lanes |
|---|---|---|---|
| Ceiling for one pair, one table | to measure | to measure | goal: at least 4 times 1 lane |
| Teaching a 10M-entry table at reload | to measure | to measure | goal: at least 4 times 1 lane |
| Sync delay with both nodes at 90% CPU | to measure | to measure | stays bounded |
| Updates lost after the load stops | 0 | 0 | 0 |

The factor of 4 is a proposal, to be revised after the first run.

### 6.2 HAProxy 3.6-dev1, measured 12-23 at 02:50

32 threads, 1M entries per peer, 3 runs each, nothing else running but one local model. Totals over all peers, in
thousands per second [measured]:

| Peers | Insert | Update | Resync to one peer |
|---|---|---|---|
| 1 | 1096-1242 | 2079-2123 | 3089-3227 |
| 2 | 990, 1801, 1843 | 1773, 3402, 3669 | 3155-4559 |
| 4 | 888-1043 | 1697-1949 | 2670-3069 |
| 8 | 1238-1389 | 2038-2206 | 3292-3477 |

- **More peers add busy threads, not throughput.** With 8 peers, nine threads are at work and the total is that of one.
- Two peers sometimes reach nearly double, sometimes nothing extra. I did not find out why.
- The table grows with the number of peers (1M to 8M entries), so part of the loss may be cache misses, not locks.
- The time stops at the last acknowledgement. HAProxy acknowledges an update before it is in its update list (6.3), so
  the insert and update figures leave out some work still to be done. The resync figures for 1 peer, and for 2 peers in
  the two fast runs, cover only part of the table for the same reason.

### 6.3 A HAProxy race: a resync just after a burst is incomplete

`resync-race.py` in the benchmark directory inserts and updates N entries over one session, then asks for a full resync.

| Entries | Threads | Entries in the table | Sent before "resync finished" | In the next 8 s | Second resync |
|---|---|---|---|---|---|
| 1,000,000 | 32 | 1,000,000 | 670,750 | 0 | 1,000,000 |
| 200,000 | 32 | 200,000 | 137,850 | 0 | 200,000 |
| 200,000 | 4 | 200,000 | 200,000 | 0 | 200,000 |

With a pause of 3 s before the request, the first resync is complete too [measured].

**Cause [read, inferred]:** changed entries wait in `pend_updts` until one tasklet (`stktable_add_pend_updates`) puts them
in the update list. A resync walks only that list, and says "finished" at its end without looking at the queue. The
entries added later were learned from a peer, so they are not sent as local updates either.

**For our design:** a resync must cover every entry that was acknowledged before it was asked for. That is a test for
P2 onwards. For HAProxy it is a report to write, with a patch.

## 7. Slices

Sizes follow the October scale (S/M/L). No durations: I have no measured basis for them.

| # | Slice | Red-first test | Check against the oracle | Main risk | Needs | Size |
|---|---|---|---|---|---|---|
| P0 | **Sharded table**: rebase `shelf/t661-step2`, run its missing 16- and 64-thread timings | Its test that an update of one key must not block another key; it failed on the old table | `show table` and eviction behaviour unchanged | 1,126 commits of drift; request-path cost | - | L |
| P1 | **`server ... shard` refused** outside `peers` | A config using it must fail to load, or warn (decision 5) | `haproxy -c` on the same file | Breaks a config that loads today | - | S |
| P2 | **Message codec** in a new `alcyon-peers` crate | October's captured messages decode and re-encode byte for byte | Fresh 3.6-dev1 captures, since the ack bug is fixed | Hostile lengths; needs a fuzz target | - | M |
| P3 | **Sync state per shard**: dirty list, sequences, applying a remote update, session ids mapped to shards | `loom`: a change racing with a send is never lost | None, internal | Lost updates; request-path budget | P0 | M |
| P4 | **Sessions**: `peers` section, `localpeer`, `-L`, handshake, collisions, heartbeat, resync, live updates, `show peers` | HAProxy's `show table` must show a key tracked on Alcyon, and the reverse | Real pair in both directions, restart of either side, frozen peer | Largest slice; split it at resync if needed | P2, P3 | L |
| P5 | **Reload** through the local peer | After a reload the new process has the old counters | HAProxy old to Alcyon new, and the reverse | Old process must always exit | P4 | M |
| P6 | **Lanes** between Alcyon nodes | Two nodes set to 4 lanes show 4 sessions and equal tables | Alcyon with lanes against stock HAProxy: exactly one session, nothing lost | Old data after a reconnect | P4 | M |
| P7 | **Lanes for reload and full resync** | Killing one lane mid-lesson must not end as "up to date" | Mixed cluster of two Alcyon and one HAProxy | Declaring completion too early | P5, P6 | M |
| P8 | **Exit**: reg-tests, 3-node topology, benchmark table, soak, documentation | Peers reg-tests pass once `-arg` is passed on | Same scripts on both products | Needs quiet machine time | P7 | M |
| P9 | *Conditional:* parallel apply for a stock HAProxy sender (design A) | One busy HAProxy sender, several applying threads | HAProxy as sender | Ack ordering | P8 numbers | M |

- **The parser keeps refusing `peers` until P4 merges** (rule 5). P2 and P3 are tested as libraries until then.
- **P1, P2 and the oracle benchmark can start at once.** They do not depend on P0.
- P0, P3 and P4 each need instructions per request before and after, with peers off and on (rule 8).

**Expensive to reverse, so settle them before P3:** per-shard sequences, ids that belong to the session, progress stored
per peer/table/shard, and entries that are found by slot and generation. **Cheap to change later:** the lane count, the
negotiation text, a list or rings for dirty marks, and the shard count.

## 8. Decisions

Made on 12-23, as recommended, for the initial support. They are looked at again now that tables synchronise with
HAProxy both ways.

| # | Question | Decision | If the other way |
|---|---|---|---|
| 1 | Take T661 step 2 off the shelf? | **Yes**, as the first slice, without the Arctic part | Peers would work, but every update still meets one table lock, and parallelism shows little |
| 2 | Lanes as a committed part of M3, not "only if a lag is measured"? | **Yes** | M3 ends at parity with HAProxy, without parallel peers |
| 3 | Lanes on by default? | **Off at first** (`tune.alcyon.peers-lanes 1`), automatic after a soak | On from the start: visible gain without tuning, but more connections and less experience |
| 4 | Parallel receive from stock HAProxy (P9)? | **Later, if P8 shows a need** | Mixed clusters gain earlier, for the most ordering-sensitive code |
| 5 | `server ... shard` outside `peers`, now ignored | **Refuse** | A warning keeps such configs loading, but bends rule 5 |
| 6 | `shards` inside `peers`? | **Refuse in M3**, add later; per-shard state makes it easier | Included now: P4 grows, useful only for clusters that split tables across nodes |
| 7 | TLS between peers? | **After M3**, refused by name until then | Included now: P4 grows; two reg-tests need it |
| 8 | Reload when the old process never became fully up to date | **Always teach the new process** | HAProxy's rule: the old process exits without teaching and local counters can be lost |

## 9. The October design, checked

**Still holds**

- One session per pair; a second one closes the first. [measured again]
- Message format, table naming (`/t`) and define layout for the messages I exchanged. [measured again]
- The session is placed on the least-loaded thread; `shards` splits keys across peers. [read again]
- Alcyon's single table lock and the refused keywords; `server ... shard` is still accepted and ignored, with a warning. [read again]

**Outdated**

- **The ack byte-order bug (its section 4.5) is fixed** in 3.5-dev10 (CHANGELOG line 914). Incremental updates are now
  acknowledged correctly [measured], so its burst capture no longer matches the oracle.
- **"A sender ignores acks outside its window" is not what 3.6-dev1 does.** It stores any ack (`peers.c:2336`). [read]
- **A process started on its own no longer waits 5 s for a local peer** (`peers.c:3724-3725`). [read]
- **New rule since 3.5.0:** a reloaded process sends no live updates until its resync is finished (`peers.c:2871-2881`).
  Alcyon must do the same, or it overwrites other nodes' counters. [read]
- `clear table` and `set table` now exist in Alcyon, and `-arg` is now parsed by the test runner, though not passed on.
- "HAProxy did not lag, so several connections are not needed" is replaced by operators' experience and section 6.
- `docs/research/multithreaded-peers.md` says the whole section runs on one thread. Only the sync task does. Its plan
  for several connections did not consider that HAProxy closes the second one.

**Not checked**

- The October throughput figures on 3.6-dev1 (the script is ready), and its reload traces.
- Timed updates, rate counters, array types and `server_key` on the wire; protocol 2.0 fallback.
- Whether Alcyon's TLS can serve peer connections today.
- `docs/research/http2-peers-research.md` and `stick-table-aggregator.md`: only the headings were read.

## 10. What was run

Two kinds of small run against the oracle on loopback, both ended by PID:

- `wireprobe.sh` in the benchmark directory: one HAProxy with 4 threads and a scripted peer sending a few messages.
- `peerflood.py` with 2,000 entries per peer, and 1 or 2 peers.

Later the same night: the full benchmark (6.2) and `resync-race.py` (6.3). Nothing was written to a git tree.

## 11. As built (P0 to P4)

- **Threads.** A section has one accepting thread, and each remote peer one thread of its own, which owns the session,
  its buffers and its progress. No worker runs peers code; a worker wakes a peer's thread only when that thread sleeps.
  Several peers are therefore served in parallel, on any number of cores; one pair still has one connection until P6.
- **Positions are 64 bits per shard.** The tree orders the low 32 bits. An entry about to leave that window is given a
  new position, and is sent once more.
- **Changes are gathered for 1 ms.** An entry that changes a thousand times in between is sent once. The wait is not cut
  short by the peer: HAProxy acknowledges each message, and a wait that ended there sent the changes one by one.
- **A thread that was woken gathers too.** The rule that tracks an entry and the request counted in it are two changes,
  microseconds apart. Sent one by one they are the same count twice, and the second undoes what the peer counted in
  between: the protocol is last-writer-wins, and 13 of 40 runs of two nodes lost a request that way.
- **An entry changes, for its expiry and for the peers, only by what the table stores**, as in HAProxy: a counter the
  table lacks, or the end of a connection without `conn_cur`, neither keeps it longer nor sends it.
- **The key of a string table without `len` has 31 characters**, as in HAProxy; with another size HAProxy ignores the
  table.
- **Reload (P5).** The local peer is one more `Peer` of the section, after the remote ones. In a process that stops, its
  thread connects to the section's own address and teaches without being asked, until the lesson is confirmed. It tries
  again every 500 ms for 5 s after a session that ran, and gives up at once when nobody listens. The workers leave
  when their connections are done and every section has handed over (`peers::handed_over`, asked for in `engine.rs`);
  `hard-stop-after` still ends all of it. A process with a connected new one leaves within 0.1 s of the confirmation.
- **A lesson that ends with "partial"** from the old process sends the new one to the other peers. A lesson that breaks
  off leaves it waiting for the old one, 5 s more.
- **No thread polls for the stop any more**: an eventfd per section wakes the one that accepts, a wake-up the others.

User instructions per request (`tools/measure/insreq.sh`, one thread, 50 connections):

| Table | Alcyon, no peers | Alcyon, peer connected | HAProxy, no peers | HAProxy, peer connected |
|---|---|---|---|---|
| one key | 31029-31044 | 31329-31387 | 33842 | 35208 |
| 100k random keys | 33843-34918 | 36056-36726 | 34626-34893 | 34630-34694 |
| a new random key each time | 35033-35241 | 36820-38231 | 35164-35169 | 35318-35375 |

The two figures are the lows of two runs; one run differs from the next by up to 2000. These count the process as a whole, the peer's thread included. They say nothing about throughput with many cores: that
is the benchmark of 6.1, in P8.

With random keys a connected peer cost Alcyon 3 to 9% and HAProxy up to 1%. More than half of the peer thread's share was
visiting shards, three times for each that had a change, under its lock. Since then the changes of a shard are read
together and a shard with nothing new is passed without its lock (`StickTable::changes`): lows of 34762 before and
33640 after, against 33385 to 33431 with no peer; three runs each, which spread over 5%.

**The limit of one connection**, without the socket, on one core with an address as key, a request counter, its rate and
`conn_cur`: 0.9 us to send an update and 0.7 us to receive one with 100k entries, 0.9 and 1.4 us with 1M (most of it cache
misses in the table). A peer has one thread for both ways: about 1.1M updates per second one way, 0.6M each way. That is
what lanes multiply.

## 12. Measured: lanes against HAProxy

2026-12-23, 19:51 to 20:00, commit 9d919702 (release-perf) and HAProxy 3.6-dev1, both nodes of a pair on this
machine (64 CPUs, loopback), nothing else running. Scripts: `tools/measure/peers/teach.py` and `live.py`.

**Teaching a table of 3M entries**, thousands per second, three runs:

| HAProxy | 1 lane | 2 | 4 | 8 |
|---|---|---|---|---|
| 649, 731, 741 | 822, 825, 829 | 1541, 1582, 1616 | 2650, 2659, 2661 | 3790, 3892, 4018 |

8 lanes teach 4.7 times as fast as 1 (the goal of 6.1 was 4) and 5.5 times as fast as HAProxy.

**Every request inserts a key**, as many requests as the node takes, 3 runs of 3 s:

| | Requests per second | Behind when the load stops | Until it has caught up |
|---|---|---|---|
| HAProxy | 486-496k | 0-65k keys | up to 0.12 s |
| Alcyon, 1 lane | 527-572k | 140-230k keys | 0.3-0.5 s |
| Alcyon, 2, 4 or 8 lanes | 520-564k | 0 | - |

No key was missing afterwards in any run. So one lane falls behind at this rate, further than HAProxy does, and
two are enough. With HAProxy at the other end there is one session, and what holds for 1 lane holds there.

**CPU of the sending node**, us per request:

| Requests per second | | No other node | 1 lane | 8 lanes |
|---|---|---|---|---|
| 1,000 | Alcyon | 85 | 80-85 | 112-117 |
| 1,000 | HAProxy | 86 | 104 | |
| 20,000 | Alcyon | 28.7-30.3 | 29.2-30.2 | 34.0 |
| 20,000 | HAProxy | 40 | 45.5 | |

At low rates 8 lanes cost a third more CPU than 1 in that build: a change woke every lane of a peer. Since a7737b24 it
wakes only the lane that sends it. A single new key reaches the other node as fast as before: median 1.8 ms and at
most 2.9 ms in 1,000 with 8 lanes (before: 1.9 and 3.1).

**Repeated on 2026-12-26**, 05:32 to 05:39, on the quiet machine: eb4ed170 (before that change) and main fe19faed
(both release-perf), HAProxy 3.6-dev1, all in turn. Every request inserts a key, 3 runs of 3 s at full load:

| | Requests per second | Behind when the load stops | Until it has caught up |
|---|---|---|---|
| HAProxy | 468-498k | 0-111k keys | up to 0.21 s |
| Alcyon eb4ed170, 1 lane | 555-556k | 186-232k keys | 0.4-0.5 s |
| Alcyon fe19faed, 1 lane | 522-588k | 0 | - |
| Alcyon fe19faed, 2 lanes | 558-588k | 0 | - |
| Alcyon fe19faed, 8 lanes | 541-565k | 0 | - |

No key was missing in any run. One lane keeps up now. Between the two builds the receiving node also learned to take
updates in 40% less time (T683), so which of the changes did it was not measured apart.

CPU of the sending node, us per request, 3 runs of 4 s (the CPU clock counts in steps of 2.5 us at 1,000/s and of
0.13 us at 20,000/s):

| Requests per second | | No other node | 1 lane | 8 lanes, eb4ed170 | 8 lanes, fe19faed |
|---|---|---|---|---|---|
| 1,000 | Alcyon | 58-80 | 65-78 | 83-98 | 93 |
| 1,000 | HAProxy | 73-75 | 90-93 | | |
| 20,000 | Alcyon | 26.6-27.6 | 26.9-28.6 | 29.3-31.9 | 29.2-31.2 |
| 20,000 | HAProxy | 36.5-38.1 | 42.1-43.0 | | |

The sending node shows no clear difference between the two builds with 8 lanes; the receiving node takes 3.4-3.8 us
per request instead of 4.9-5.0 at 20,000/s. So live updates need one lane only, which also costs the least. What more
lanes are for is teaching a large table (above; not repeated on 12-26).
