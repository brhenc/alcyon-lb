# Robustness: what was run, when, and what is missing

The exit criterion of R1 (`docs/milestones.md`): each of its eight items with the last run's date,
command and result. Written 2026-12-23. **R1 is not met**: no item meets its target in full, and
items 1 and 6 are the furthest from it. Runs are in `data/verification_runs.csv`, defects in
`data/findings.csv` (readable as `data/findings.md`).

| # | Item | Last run | Result | Missing |
|---|---|---|---|---|
| 1 | Fuzzing | 2026-10-11, c56ed27 | 1 crash found (VV-3, fixed), last round clean | the 24 h per target: the longest run is 60 min, and the code is ten weeks newer |
| 2 | Differential testing | 2026-12-23, 5ef21971 | 32,778 cases, 12 differences of one class (VV-35, fixed) | a run after the fix; HTTP/2 and HTTP/3 |
| 3 | Hostile clients | 2026-12-23, 5ef21971 | 32 scenarios, all recover | memory at 40,000 slow bodies is 2 to 4 times HAProxy's; HTTP/3 |
| 4 | Hostile backends | 2026-12-23, 5ef21971 | part of the same 32 scenarios and of the test suite | a list that ties each named case to its test |
| 5 | Resource exhaustion | with every gate; `-m` by hand 2026-12-23 | file descriptors, `maxconn` and queues tested; VV-36 fixed | VV-37 open (abort under a small `-m`); disk full for logs has no test |
| 6 | Soak | running since 2026-12-21 | clean at 56 h | the 72 h run with 1% hostile clients and a reload every 10 min has never been done as written |
| 7 | Panic audit | T238, T447 | a panic ends one stream, not the process | T621 and T622 open; the list of reachable panics is not complete |
| 8 | Concurrency | with every gate | race, reload and shared-pool tests pass; `tools/loom.sh` when a modelled file changes and before a release | seven `loom` models (stick table changes and slots, server address, server key); the pool, the mailbox and the buffer queue are only read and tested; ThreadSanitizer was run by hand (T751) |

## 1. Fuzzing

22 targets in `fuzz/libfuzzer/fuzz_targets`. Five sessions of 40 to 60 minutes on 2026-10-10 and
2026-10-11. `check_reply` crashed once after about 20 minutes (VV-3, fixed). Targets added since
have had no recorded session. No long campaigns run on the development machine by decision; the
plan is OSS-Fuzz (T620).

## 2. Differential testing against HAProxy

`tools/difffuzz_soak.sh`, 60 minutes, 2026-12-23 04:01, against HAProxy 3.6-dev1: seeds 20810000 to
20810062, 32,778 cases. All 12 differences were chunk extensions outside the grammar of RFC 9112,
which HAProxy refuses and Alcyon accepted and dropped. Fixed in eca6a808.

## 3 and 4. Hostile clients and backends

`tools/battery/run.sh BINARY 60`, 2026-12-23 02:51, against HAProxy 3.6-dev1 on the same virtual
machine: every scenario, 60 s each. Both proxies recover from all of them. Where they differed:

- many HTTP/2 streams: 302 bad answers from Alcyon, 2,562 from HAProxy;
- range requests: p99 6.5 ms against 0.7 ms;
- after the keep-alive flood (`hoic_h1_ka`): 3.1 s to recover against 0 s.

Network fuzzing with up to 40,000 connections last ran on 2026-10-18 (4a35bf97): slow heads, slow
bodies, slow readers. No crash. With 40,000 slow bodies Alcyon held 320 to 580 MB where HAProxy held
about 150 MB, but in that test HAProxy also left about 77,000 connection attempts unaccepted and
Alcyon nearly none, so the two did not hold the same number of connections. Alcyon used about four
times the CPU in the configuration without a request timeout. Not repeated since.

Open and related: VV-31 (a burst of new HTTP/3 connections at one thread loses some), VV-30 (HTTP/3
requests lost across reloads).

## 5. Resource exhaustion

Tests in `crates/alcyon-rt/tests/it`: `fd_limits`, `fd_hygiene`, `connect_retry_fd_release`,
`global_maxconn`, `bind_maxconn`, `server_maxconn_workers`, `log_stdout_full_pipe`, `memmax`.

`-m`, measured by hand on 2026-12-23: 16 threads were refused below 3072 MB although 11 MB were in
use (VV-36, fixed: 64 MB is enough to start). Under a small `-m`, 10,000 HTTP/2 streams still abort
the process (VV-37, open); HAProxy answers nothing in the same budget but stays up. Without `-m`
this does not happen.

## 6. Soak

| Run | Length | Traffic | Result |
|---|---|---|---|
| 2026-11-01, 131d1fd1 | 7.9 h | HTTP/1, /2, /3 and TLS, 847.9 million requests | no failure, memory 25.7 to 28.8 MB |
| since 2026-12-21 13:28, d1c36ce0 | 1 week, ends 12-28 | topology 5, beside HAProxy | at 56 h: 40.5 million requests; memory +2.7% (HAProxy +34.6%); 32 failed client calls and 3 answers 502 (HAProxy 34 and 2); no restart |
| 2026-12-23 to 12-24, a7737b24 | 10 h | three peers, two Alcyon (`tune.alcyon.peers-lanes 4`) and one HAProxy, one restarted at a time | clean: 1,346 cycles of about 288,000 entries compared, none missing; a different value only right after a restart (659 cycles). Memory flat from the first hour: 305, 284 and 167 MB |

The one-week soak still needs its final result here.

## 7. Panic audit

Policy: a panic while a stream is processed ends that stream with a log line and the worker goes on
(T447, test `panic_contained`). Elsewhere it ends the process, so that a supervisor restarts it
(T238). T622 widens the first part; T621 adds the lints that would find the remaining places.

## 8. Concurrency

`reload`, `reload_under_load`, `reload_robustness`, `h3_reload`, `txn_variables_race`,
`idle_pool_shared`, `cli_changes_all_workers` run in every gate.

## Open findings

Low: GT-2, a test that now and then fails under load (`fd_hygiene`). The ledger is
`data/findings.csv`.
