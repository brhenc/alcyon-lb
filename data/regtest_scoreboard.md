# Reg-Test Scoreboard

Generated 2026-11-26 on main `aaa48971` (built `release-perf` from `agy/t654` `12948f8a`, zero Rust/Cargo diff vs `aaa48971`), against the reg-tests of HAProxy 3.5-dev11 (`ce79f339c`, `~/reference/haproxy/reg-tests`, 424 `.vtc` files) using `harness/vtc_runner.py` at `12948f8a`.

- **Alcyon (`aaa48971`, `release-perf`)**: **195 of 268 in-scope tests that ran pass (72.8%).** 73 fail, 90 are skipped (`89` `feature cmd`, `1` no-assertions `ssl/wrong_ctx_storage.vtc`), and 66 are out of scope (`65` from `data/regtests.json`, `1` runner `OUT_OF_SCOPE` on `quic/ssl_crt-list_curves.vtc`).
- **Oracle (HAProxy `3.5-dev11-ce79f339c`, `/var/tmp/qwen-next-eval/oracle/haproxy`, sha256 `d3bf2ce6...` identical to `~/reference/haproxy/haproxy`)**: **320 of 350 tests that ran pass (91.4% raw, `--no-triage`)**, 30 fail, 74 are skipped (`73` `feature cmd`, `1` no-assertions `cache/early_hints_ratio.vtc`). Applying `data/regtests.json` triage reclassifies 18 of the 30 Oracle failures as `OUT_OF_SCOPE` (320 / 332 in-scope run = 96.4%, 12 fail).
- **Oracle split of Alcyon's 73 failures**: **65 pass on the oracle** (genuine Alcyon gaps or declined features), **7 fail on the oracle** (runner/host/OpenSSL-3-policy/`#REGTEST_TYPE=broken`), and **1 skips on the oracle** (`quic/retry_wildcard.vtc`, oracle built without native QUIC).

Previous run, 2026-11-21 on main `9198f414` (same 424-file dev11 suite, pre-T640 Step 2 / pre-T654 runner): 181 of 261 passing (69.3%), 80 fail, 94 skip, 69 out of scope. Net change on Alcyon: **+14 passing** (`7` `FAIL -> PASS`, `4` `SKIP -> PASS`, `3` `OUT_OF_SCOPE -> PASS`).

## Commands & artifacts

```sh
taskset -c 0-11 nice -n 10 env -u RUSTFLAGS -u LLVM_PROFILE_FILE -u ALCYON_INSTRUMENTED \
  CARGO_TARGET_DIR=/var/tmp/t654-target cargo build --profile release-perf --bin alcyon -j 12

taskset -c 0-11 nice -n 10 python3 harness/vtc_runner.py \
  --binary /var/tmp/t654-target/release-perf/alcyon \
  --json ~/ibex-targets/rt-aaa48971.json ~/reference/haproxy/reg-tests/

taskset -c 0-11 nice -n 10 python3 harness/vtc_runner.py --no-triage \
  --binary /var/tmp/qwen-next-eval/oracle/haproxy \
  --json ~/ibex-targets/rt-oracle-dev11.json ~/reference/haproxy/reg-tests/
```

Per-test results (outside the repository): `~/ibex-targets/rt-aaa48971.json` (179.2s) and `~/ibex-targets/rt-oracle-dev11.json` (249.6s).

## T654 §1 & §2 target verification (9/9 Oracle PASS)

All 7 HTTP/2 frame-engine tests (§1) and both §2 tests now pass on the HAProxy 3.5-dev11 oracle under `harness/vtc_runner.py`:

| Test | Section | Oracle | Alcyon (`aaa48971`) |
|---|---|---|---|
| `http-messaging/h2_1xx_clen_to_h1.vtc` | §1 | PASS | **PASS** (was FAIL on `9198f414`) |
| `http-messaging/connect_aborted_inflight.vtc` | §1 | PASS | FAIL (`c1` H2 stream 1 received `RST_STREAM (NO_ERROR)`) |
| `http-messaging/truncated_response.vtc` | §1 | PASS | FAIL (`recv 40010: connection closed after 32768 byte(s)`) |
| `http-messaging/http_1xx_responses.vtc` | §1 | PASS | FAIL (load: unknown http-request action `early-hint`) |
| `http-messaging/http_hardening_h2.vtc` | §1 | PASS | FAIL (load: unknown keyword `http-hardening`) |
| `http-messaging/http_hardening_trailers.vtc` | §1 | PASS | FAIL (load: unknown keyword `http-hardening`) |
| `sample_fetches/h2_stream_state.vtc` | §1 | PASS | FAIL (load: unknown fetch method `fs.id`) |
| `spoe/switching_rules.vtc` | §2 | PASS | FAIL (load: `'filter'` not supported, out of scope) |
| `http-rules/set_vars_from_map.vtc` | §2 | PASS | FAIL (load: unknown tcp-request session action `set-vars-from-map`) |

## By area

Columns show Alcyon's triaged counts (`Pass`, `Fail`, `Skip`, `Out of scope`), plus the Oracle split of Alcyon's `Fail` column (`Ora P` = genuine Alcyon gap, `Ora F/S` = runner/host/policy/feature gap).

| Area | Pass | Fail | Ora P (of Fail) | Ora F/S (of Fail) | Skip | Out of scope |
|---|---|---|---|---|---|---|
| ssl | 2 | 24 | 21 | 3 | 27 | 0 |
| http-messaging | 21 | 11 | 10 | 1 | 4 | 10 |
| server | 3 | 9 | 8 | 1 | 0 | 2 |
| filters | 0 | 5 | 5 | 0 | 13 | 0 |
| http-rules | 26 | 3 | 3 | 0 | 1 | 2 |
| checks | 21 | 3 | 3 | 0 | 1 | 2 |
| proxy | 5 | 3 | 3 | 0 | 0 | 0 |
| sample_fetches | 20 | 2 | 2 | 0 | 0 | 0 |
| log | 13 | 2 | 2 | 0 | 0 | 0 |
| cli | 3 | 2 | 2 | 0 | 0 | 0 |
| jwt | 0 | 2 | 2 | 0 | 2 | 0 |
| connection | 13 | 1 | 1 | 0 | 1 | 6 |
| balance | 4 | 1 | 0 | 1 | 0 | 0 |
| quic | 2 | 1 | 0 | 1 | 10 | 20 |
| startup | 2 | 1 | 0 | 1 | 0 | 0 |
| stats | 2 | 1 | 1 | 0 | 0 | 0 |
| spoe | 1 | 1 | 1 | 0 | 0 | 0 |
| compression | 0 | 1 | 1 | 0 | 11 | 0 |
| converter | 30 | 0 | 0 | 0 | 0 | 0 |
| http-errorfiles | 6 | 0 | 0 | 0 | 0 | 0 |
| stick-table | 5 | 0 | 0 | 0 | 0 | 0 |
| stream | 4 | 0 | 0 | 0 | 0 | 0 |
| tcp-rules | 4 | 0 | 0 | 0 | 0 | 0 |
| http-cookies | 2 | 0 | 0 | 0 | 0 | 0 |
| protobuf | 2 | 0 | 0 | 0 | 0 | 0 |
| webstats | 2 | 0 | 0 | 0 | 0 | 0 |
| http-capture | 1 | 0 | 0 | 0 | 0 | 0 |
| mcli | 1 | 0 | 0 | 0 | 0 | 2 |
| cache | 0 | 0 | 0 | 0 | 0 | 14 |
| contrib | 0 | 0 | 0 | 0 | 1 | 0 |
| decompression | 0 | 0 | 0 | 0 | 5 | 0 |
| lua | 0 | 0 | 0 | 0 | 11 | 0 |
| mailers | 0 | 0 | 0 | 0 | 1 | 0 |
| peers | 0 | 0 | 0 | 0 | 0 | 4 |
| qmux | 0 | 0 | 0 | 0 | 2 | 0 |
| resolvers | 0 | 0 | 0 | 0 | 0 | 1 |
| seamless-reload | 0 | 0 | 0 | 0 | 0 | 1 |
| stickiness | 0 | 0 | 0 | 0 | 0 | 2 |
| **Total** | **195** | **73** | **65** | **8** | **90** | **66** |

## By `#REGTEST_TYPE` tag and skip reason

| `#REGTEST_TYPE` | Total | Alcyon P / F / S / OOS | Oracle P / F / S (`--no-triage`) |
|---|---|---|---|
| `default` (untagged) | 269 | 161 / 39 / 34 / 35 | 226 / 12 / 31 |
| `devel` | 74 | 6 / 21 / 30 / 17 | 48 / 4 / 22 |
| `slow` | 44 | 20 / 4 / 12 / 8 | 28 / 9 / 7 |
| `bug` | 31 | 8 / 6 / 14 / 3 | 18 / 1 / 12 |
| `broken` | 6 | 0 / 3 / 0 / 3 | 0 / 4 / 2 |

Alcyon's 90 `SKIP`s break down into: OpenSSL / `!LibreSSL` / SSL version gates (45), `LUA` (28), `ZLIB`/`SLZ` compression (10), `LINUX_SPLICE` (3), `TPROXY` (1), `PROMEX` (1), `PCRE` (1), and zero-assertion test `ssl/wrong_ctx_storage.vtc` (1).

## Why the 65 Alcyon-only failures fail (Oracle PASS)

**42 are refused at config load or `-conf-OK` / `-conf-BAD`:**

| Missing keyword / feature | Count | Tests |
|---|---|---|
| TLS `strict-sni` (`bind` / `ssl-default-bind-options`) | 8 | `add_ssl_crt-list`, `del_ssl_crt-list`, `new_del_ssl_cafile`, `new_del_ssl_crlfile`, `set_ssl_bug_2265`, `set_ssl_cert`, `ssl_server_samples`, `ssl_simple_crt-list` |
| TLS other (`crt-store`, `ssl-load-extra-del-ext`, server `ciphers`, `curve2name`) | 4 | `crt_store`, `set_ssl_cert_noext`, `ssl_crt-list_ciphers`, `curve2name` |
| `unix@` address prefix (`ssl/`) | 2 | `ssl_generate_certificate`, `verifyhost_san` |
| Filters (`filter`, `filter-config`, `filter-api`), SPOE (out of scope in `docs/differences.md`, still `UNTRIAGED` in `data/regtests.json`) | 7 | `compression/filter-before-options`, `filters/{config-mode,defaults-inheritance,defaults,legacy-implicit-order,legacy-mode}`, `spoe/switching_rules` |
| 3.5-dev / new keywords (`http-hardening`, `early-hint`, `wait-for-body ... no-fail`, `set-vars-from-map`, `jwt.allow_none_alg`, `default-path`) | 9 | `http_hardening_{h1,h2,profiles,trailers}`, `http_1xx_responses`, `http_wait_for_body_no_fail`, `set_vars_from_map`, `jws_verify`, `jwt_verify_ecdsa_sig_len` |
| Fetches (`fs.id`, `term_events`) | 2 | `sample_fetches/h2_stream_state`, `log/txn_state` |
| Server / check keywords (`from`, `init-state`, `pool-conn-name`, `addr` with port, `http-check connect default`) | 5 | `server/from_keyword`, `server/server_settings`, `connection/http_reuse_conn_hash`, `checks/tls_health_checks`, `ssl/ssl_sni_auto` |
| Other config keywords (`external-check`, `healthcheck` section, `log backend@`, `thread-groups` > 1, `stats-file`) | 5 | `checks/extcheck`, `checks/healthcheck-section`, `log/log_backend`, `proxy/rate_limit_sessions_tgroups`, `stats/stats-file` |

**4 fail at startup in the TLS certificate / CRL loader (rustls):** `ssl/dynamic_server_ssl.vtc`, `ssl/set_ssl_cafile.vtc`, `ssl/ssl_default_server.vtc` (`UnsupportedCertVersion`), and `ssl/set_ssl_crlfile.vtc` (CRL `ParseError`).

**19 fail at run time:**

| Kind | Count | Tests |
|---|---|---|
| Missing CLI commands (`add server`, `add backend`, `get acl`, `show ssl ca-file`, `show ssl ocsp-response`, `show ssl sni`, `show env`) | 7 | `proxy/cli_add_backend`, `server/cli_add_ssl_server`, `server/cli_delete_dynamic_server`, `http-rules/cli_acl_map`, `cli/show_commands`, `ssl/show_ssl_ocspresponse`, `ssl/show_ssl_sni_filter` |
| CLI output / behavior mismatch | 3 | `cli/runtime_settings` (`show stat` line), `server/cli_add_track_server` (error text), `server/cli_set_ssl` (`show servers state` columns) |
| CLI purge commands (shell assertion fails) | 3 | `proxy/cli_purge_backend`, `server/cli_purge_server`, `server/cli_purge_all_servers` |
| HTTP/1 & H2 messaging | 4 | `http-messaging/connect_aborted_inflight` (`RST_STREAM NO_ERROR`), `http-messaging/truncated_response` (closed after 32768 of 40010 bytes), `http-messaging/httpclose` (`504` vs `200`, `option http-pretend-keepalive` ignored), `http-messaging/http_no_delay` (`tt=0`) |
| Other runtime assertions | 2 | `http-rules/converters_ipmask_concat_strcmp_field_word` (`504` vs `200`), `sample_fetches/conn_addresses` (`x-dstconn` `0` vs `1`) |

## The 8 Alcyon failures that also fail or skip on the oracle

| Test | Oracle | Alcyon | Reason |
|---|---|---|---|
| `balance/balance-hash-maxqueue.vtc` | FAIL (15s timeout) | FAIL (load: `hash-preserve-affinity maxqueue`) | Runner / `#REGTEST_TYPE=broken` (port-hash sensitivity) |
| `http-messaging/h1_big_chunk_size_line.vtc` | FAIL (`PH--` vs `PR-- <BADREQ>`) | FAIL (`CH--` vs `PR-- <BADREQ>`) | Runner close/drain timing vs `tune.bufsize 1024` |
| `server/cli_add_check_server.vtc` | FAIL (`Layer7 check passed` after `-break`) | FAIL (no `add server`) | VTest fd-leak assumption on `server s2 -break`; Alcyon also lacks `add server` |
| `ssl/set_ssl_server_cert.vtc` | FAIL (TLS handshake) | FAIL (load: unknown fetch `ssl_c_sha1`) | System OpenSSL 3 crypto policy vs SHA-1 test cert |
| `ssl/ssl_client_auth.vtc` | FAIL (502 / `tlsv1 alert decrypt error`) | FAIL (startup: `UnsupportedCertVersion`) | System OpenSSL 3 crypto policy vs SHA-1 test cert |
| `ssl/ssl_dh.vtc` | FAIL (`#REGTEST_TYPE=broken`) | FAIL (load: `unix@` not implemented) | Upstream `#REGTEST_TYPE=broken`; Alcyon also refuses `unix@` |
| `startup/automatic_maxconn.vtc` | FAIL (`Maxconn: 524258` vs `29000\|28000`) | FAIL (`Maxconn: 524259`) | Upstream `#REGTEST_TYPE=broken` (`-m` without `thread-groups 1` on multi-core host) |
| `quic/retry_wildcard.vtc` | SKIP (`!feature(QUIC)`) | FAIL (`Name: Alcyon` vs `Name: HAProxy`) | Oracle built without native QUIC; Alcyon answers `Name: Alcyon` in `show info` |

## Notes

- **4 tests pass on Alcyon and fail on the oracle** under the runner: `checks/4be_1srv_smtpchk_httpchk_layer47errors.vtc`, `mcli/mcli_show_info.vtc` (`@1 show info`), and `sample_fetches/ssl_client_hello{,_ext}.vtc` (returned `-` under OpenSSL/runner interaction).
- **12 `OUT_OF_SCOPE` tests pass on Alcyon (`unexpected_pass`)**: `balance/balance-uri-path-only`, `checks/http-check`, `connection/tcp_md5_signature`, `http-cookies/h2_cookie_concat`, `http-messaging/h1_to_h1`, `http-messaging/truncated`, `mcli/mcli_show_info`, `protobuf/nested_and_flat`, `quic/h3_unknown_length_req`, `quic/retry`, `server/cli_set_fqdn`, `spoe/wrong_init`.
- **14 improvements since `9198f414` (181 -> 195 pass)**: 7 `FAIL -> PASS` (`checks/1be_40srv_odd_health_checks`, `http-messaging/{h1_ws_1xx_101_same_read,h2_1xx_clen_to_h1,http_abortonclose}`, `proxy/cli_del_backend`, `sample_fetches/tcpinfo_{counters,rtt}`), 4 `SKIP -> PASS` (`checks/agent-check`, `mcli/mcli_show_info`, `server/cli_{delete_server,set_fqdn}`), and 3 `OUT_OF_SCOPE -> PASS` (`balance/balance-uri-path-only`, `http-cookies/h2_cookie_concat`, `http-messaging/truncated`).
