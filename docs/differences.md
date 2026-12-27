# Where Alcyon differs from HAProxy

What an operator can see: HAProxy 3.5-dev8-885761-29 does one thing, Alcyon does another or
refuses. Each entry says what to do instead.

## `userlist`: hashed passwords (`user <u> password <hash>`)

HAProxy hands the hash to glibc `crypt(3)`. Alcyon has no `crypt(3)` (it needs `unsafe` or a C
library) and verifies the formats it can in safe Rust, with the `alcyon-crypt` crate.

| format | prefix | HAProxy (glibc) | Alcyon |
|---|---|---|---|
| MD5-crypt | `$1$` | verifies | verifies |
| SHA-256-crypt | `$5$` (`rounds=1000..999999999`) | verifies | verifies |
| SHA-512-crypt | `$6$` (`rounds=1000..999999999`) | verifies | verifies |
| bcrypt | `$2a$`, `$2b$`, `$2y$` (cost 04..31) | verifies | verifies |
| bcrypt, buggy 2x variant | `$2x$` | verifies | refused at load, names the format |
| yescrypt | `$y$` | verifies (warns it takes ~25 ms) | refused at load, names the format |
| DES, BSDi extended DES | `ab...`, `_...` | verifies | refused at load, names the format |
| SunMD5, sha1crypt, NT-hash | `$md5$`, `$sha1$`, `$3$` | verifies | refused at load, names the format |
| anything glibc refuses (unknown id, malformed salt, rounds out of range, ...) | | alert "not supported by crypt(3)" | the same alert |

Refused at load, the message is
`the encrypted password used for user 'u' is in the yescrypt ($y$) format, which Alcyon cannot verify
(it verifies $1$, $5$, $6$, $2a$, $2b$ and $2y$); rehash it with one of those or use 'insecure-password'.`
Rehash with `mkpasswd -m sha-512` (or `openssl passwd -6`), `mkpasswd -m bcrypt` or
`htpasswd -B`.

Same as HAProxy:

- the hash is recomputed on every request that carries an `Authorization: Basic` header for a
  user of the list; nothing is cached (HAProxy has no `tune.*` setting for it either), so the
  cost of the algorithm is paid per request, on the worker that serves it;
- at load, a hash that takes 10 ms or more to verify is warned about with HAProxy's text;
- a well formed setting whose hash part is cut short loads and never matches;
- the password is read as a C string (it ends at a NUL).

Measured here (release build, `secret`, one core): `$1$` 0.15 ms, `$5$` 0.5 ms, `$6$` default
5000 rounds 1.8 ms, `$6$rounds=100000` 35 ms, bcrypt cost 5 2 ms, cost 10 64 ms, cost 12 256 ms
(glibc `crypt`, process start included: 52 ms, 63 ms, 249 ms for the same three). A cost-12 bcrypt user blocks a
worker for a quarter of a second per request, in both; choose `$6$` with default rounds or
bcrypt at cost 5 to 8 for a hash on the request path.

Known gap against glibc: the characters allowed in a `$1$`/`$5$`/`$6$` salt were measured on a
sample (`:`, space and non-ASCII bytes are refused by glibc, printable ASCII else is accepted);
Alcyon applies that rule and has not been compared on every byte. The 900 verdicts of
`crates/alcyon-crypt/tests/vectors.txt` (salts, rounds, password lengths, malformed settings) agree
with glibc.

## Regular expressions

HAProxy compiles every regular expression with PCRE2 (or the C library's POSIX regex).
Alcyon is memory-safe Rust and links no C regex library, by decision (T154, 2026-10-04):
`pcre2` and its C bindings are out. Alcyon compiles a pattern with the `regex` crate first and,
only when `regex` refuses it, with the pure-Rust `fancy-regex` crate (crate `alcyon-regex`,
type `UserRegex`). An ordinary pattern keeps `regex`'s guarantee of matching in time linear in
the input and costs what it did before; a pattern with a PCRE-only feature is slower and can
backtrack. This covers every place a configuration regex is used: ACL `-m reg` and the `*_reg`
fetches, `replace-header`, `replace-value`, `replace-path`, `replace-pathq`, `replace-uri`,
`map_reg`, `map_regm`, `regsub`, `http-check expect rstring`/`rstatus`, `reqrep`-style rewrites.

### What works (`fancy-regex`)

Look-ahead and look-behind (`(?=..)`, `(?!..)`, `(?<=..)`, `(?<!..)`), back-references (`\1`,
`\k<name>`, `(?P=name)`, `\g1`), atomic groups (`(?>..)`), possessive quantifiers (`a++`,
`a*+`, `a?+`, `a{1,2}+`), named groups (`(?<n>..)`, `(?P<n>..)`), inline flags (`(?i)`,
`(?s)`, `(?m)`, `(?x)`), conditionals (`(?(1)a|b)`), `\K`, `\G`, `\Z`, `\h`, `\R`, `\N`.
Each of the first group was measured on HAProxy and is a test in
`crates/alcyon-rt/tests/it/pcre_regex.rs`, in an ACL, in `replace-header` and in `regsub`.

### What is refused at load

A pattern with a PCRE feature `fancy-regex` lacks is refused when the configuration is read
(`alcyon -c` fails; HAProxy accepts all of these), with a message that names the feature:

```
bad regular expression <(?R)>: PCRE feature not supported by Alcyon: recursion and subroutine calls (see docs/differences.md)
```

- recursion and subroutine calls: `(?R)`, `(?1)`, `(?-1)`, `(?+1)`, `(?&name)`, `(?P>name)`, `\g<n>`, `\g'n'` (and `\gN`, which `fancy-regex` would compile as a call, not a back-reference),
- callouts `(?C)`,
- the conditions `(?(R)..)`, `(?(R1)..)`, `(?(R&name)..)`, `(?(VERSION>=10)..)`, and a condition on a
  bare group name `(?(name)..)` (write `(?(<name>)..)`): `fancy-regex` would read each as "this
  text matches here", not as PCRE2's test (T277),
- branch reset groups `(?|..)`,
- `\X` (extended grapheme cluster),
- `\Q..\E` literal quoting,
- the other escapes `fancy-regex` does not parse, refused with its own "unrecognized escape
  sequence": `\g{n}`, `\cX`, `\o{..}`, an octal `\012`, the `(?J)` flag and `(*VERB)` start-of-pattern
  options such as `(*UTF8)`.

Some Unicode properties (`\p{..}` scripts and categories) are those of the `regex` crate's
tables, not PCRE2's; a name PCRE2 knows and `regex` does not is refused as a syntax error.

An ACL pattern is now checked at load too, in `acl` lines and in inline `{ ... }` terms
(before T154 an inline ACL with a bad regex loaded and never matched).

A conditional on a group the pattern does not have, `(?(2))` with no group 2 or `(?(0)..)`, is
refused as PCRE2 refuses it ("reference to non-existent subpattern"): `fancy-regex` 0.19.2
compiles it and then panics at the first match, which aborted Alcyon before T277. So are the
keys of a `map_reg`/`map_regm` file, at load, and `add map`/`add acl` on the CLI.

### Unnamed groups in ACL, `map_reg` and health-check regexes

HAProxy compiles the regex of an ACL (`-m reg`, `*_reg`, pattern files, `add acl`), of
`map_reg` (file and `add map`) and of `http-check expect rstring`/`rstatus` and `tcp-check
expect rstring` with PCRE2_NO_AUTO_CAPTURE: only a named group captures and has a number. Alcyon
does the same (T274 J2): `(a)\1`, `((a))\2`, `(a)(?<n>b)\2` and `(a)(?(1)b|c)` are refused
with `reference to non-existent subpattern`, `(?<n>a)\1` is a reference to `n`, and
`(a)(?<n>b)\1` refers to `n` too. `map_regm`, `replace-header`, `replace-value`,
`replace-path`, `replace-uri` and `regsub` number every group, as in HAProxy. The refusal
carries PCRE2's `erroffset` on the CLI (`add acl`, `add map`): just past the `\N`, or at the
inner `(` of `(?(N)`.

At load, every regex refusal is worded `bad regular expression <re>: <why>` where HAProxy
says `regex '<re>' is invalid (error=<why>, erroffset=<n>)`, and carries no offset (T287).

### Regexes PCRE2 refuses

Alcyon refuses, with PCRE2's text and `erroffset` (CLI), a quantifier after a quantifier
(`a**`, `a{2}{3}`; `a*+`, `a*?` stay valid) or after an anchor or option setting (`^*`,
`\b+`, `(?i)*`), `{n,m}` out of order or above 65535, an unknown POSIX class
(`[[:foo:]]`), a collating element (`[[.a.]]`) and a group name used twice (T287). Remaining
differences, measured on HAProxy 3.5-dev8-885761-29:

* PCRE2 refuses an unbounded look-behind (`(?<=a*)b`, "length of lookbehind assertion is
  not limited"); Alcyon runs it.
* PCRE2 accepts a quantified look-ahead (`(?=a)+`, `(?!a){2}`) and `(?J)` duplicate names;
  `fancy-regex` refuses both.

### Map value types

A `map_<in>_int` or `map_<in>_ip` converter checks its file's values at load (`unable to
parse '<v>' at line <n> of file '<f>'.`), and `add map`, `set map` and a payload line check
the value (`unable to parse '<v>'.`) as HAProxy does (T287).

### The CLI command line

Every command line is cut into words as `cli_parse_request` does: `\\` is a backslash, a
backslash before another character (a blank included) is dropped and the character kept,
there is no quoting. `set var` needs `experimental-mode on` (T287). Payload lines of `add map
<<` are taken as written.

### The backtrack limit

A `fancy-regex` match runs under a limit of 1,000,000 backtracking steps
(`alcyon_regex::BACKTRACK_LIMIT`). A match that exceeds it is a non-match, silently: nothing is
logged per request. This is HAProxy's outcome, measured with `^/(a+)+(?=$)` against
`/aaaa...ab` (28, 48, 100 and 3000 `a`): PCRE2 gives up and the ACL does not match. Alcyon
answers in about 15 ms in a debug build, whatever the length. The limit bounds the cost of a
hostile request, not the answer a legitimate pattern gets: a pattern that needs more than a
million steps on a real header is a pattern to rewrite.

The plain pattern `^/(a+)+$`, with no PCRE-only feature, is not backtracking at all on Alcyon
(it runs in `regex`, linear time) and gives the answer PCRE2 gives.

## `use_backend` and `use-server` with a log-format name

No difference any more. `use_backend %[req.hdr(x)]` (a backend name built per request) works
as in HAProxy: the rule is skipped when the built name is no backend, and the name is not
checked at load (measured 11-28 against 3.5-dev11: `b1`, `b2`, an unknown name and no header
pick the same backends on both). `use-server` with a log-format server name is implemented (the name is built per request and
looked up by name): it picks a server that is found and up, skips the rule when the server is down
or in maintenance, and breaks out of the rules — leaving the backend's load balancer to run —
when the name renders to the empty string or names no server.

## Out of Milestone 1 scope: refused at load (T164)

These are refused by the parser with `'<keyword>' is not supported by Alcyon (out of scope, see
docs/differences.md)`, so a configuration that relies on one fails to load instead of running
without it. HAProxy accepts them (when built with the feature).

| family | refused keywords |
|---|---|
| Lua | `lua-load`, `lua-load-per-thread`, `lua-prepend-path`, `tune.lua.*`, `http-request` / `http-response` actions `lua.<name>`, `tcp-request ... lua.<name>` ("lua actions require Lua support"), `lua.<name>` fetches and converters in `%[...]`, `use-service` as a section keyword and `tcp-request content use-service` (`http-request use-service prometheus-exporter` works, see below) |
| SPOE and filters | `filter compression`, and any `filter` line other than `filter spoe` in a frontend and `filter bwlim-in` / `filter bwlim-out` in per-stream mode (`default-limit` / `default-period` / `min-size`, with `set-bandwidth-limit`, its `limit` and `period` a value or a sample expression, in `http-request`, `http-response` and `tcp-request content`; the pace is HAProxy's, T701); the bwlim shared mode (`key` / `table` / `limit`), `filter-config bwlim-*` and `set-bandwidth-limit` in `tcp-response content` are refused. Two differences: several limits of one direction apply in the order their rules ran, not the filters' (each byte still passes all of them), and the statistics page is a reply of the proxy itself, which no limit holds. `filter spoe` is supported (C0388) for the `on-frontend-http-request` event only: SPOP connections (`mode spop` backends), `spoe-agent` / `spoe-message` / `spoe-group` config files, and AGENT-ACK `set-var` / `unset-var` writes as `<scope>.<var-prefix>.<name>`. `send-spoe-group` (C0389) is supported in `tcp-request content`, `http-request` and `http-response`: the group's messages go out over the engine's connection and ACK actions are applied as above, with the engine and group checked at load in the rule's own frontend, as HAProxy does (a backend or listen rule finds no engine, since only a frontend holds `filter spoe`). An engine id that two frontends define is refused for `send-spoe-group` (HAProxy keeps each rule on its own frontend's agent; Alcyon resolves the engine by name at run time). Other SPOE events (`on-client-session`, `on-switching-rules`, TCP/HTTP backend and response events), `send-spoe-group` in `tcp-response content`, `send-spoe`, and `filter spoe` in backend/listen sections are refused by name. When an agent's `timeout processing` is unset, HAProxy waits indefinitely; Alcyon bounds the wait to 30s so a dead agent cannot stall a worker thread. |
| Compression | `compression algo/type/offload/...` |
| Peers | in a `peers` section: `socks4`, `accept-netscaler-cip` and any address other than `<ip>:<port>` (see "`peers` sections" below); on a `stick-table`: `nopurge`, `recv-only`, `write-to`, `brates-factor` |
| Cache | `cache` sections, `http-request cache-use`, `http-response cache-store` |
| FastCGI | `fcgi-app` sections, `use-fcgi-app`; `server ... proto fcgi` is refused too |
| OpenSSL-only | `ssl-engine`, `ssl-mode-async`, `ssl-propquery`, `ssl-provider`, `ssl-provider-path`, `tune.ssl.async` |

Not refused, on purpose:

- QUIC / HTTP/3 (`quic4@`, `quic6@`, `proto quic`, `alpn h3`): Alcyon has a QUIC listener
  (`alcyon-quic`, exercised by `crates/alcyon-config/tests/it/quic_bind.rs`); it is experimental.
  The reference HAProxy binary here is built without QUIC and refuses these.
- `resolvers` sections: parsed and checked as HAProxy does (T483), and a server whose address is a
  name and that has `resolvers` (or inherits it from `default-server`) is re-resolved at run time
  as HAProxy does it (T484): one query every `timeout resolve` whatever the TTL, retries, the
  `hold` timers, `MAINT (resolution)`, the address swaps and their log lines, `resolve-prefer`,
  `resolve-net`, `resolve-opts allow-dup-ip|prevent-dup-ip`, a layer-4 check timeout asking for a
  resolution. Families are HAProxy's default `dns-accept-family auto` (AAAA only while the host
  has an IPv6 route, re-probed every 30 s). Differences: every section runs on worker 0 (with the
  health checks; HAProxy spreads them over threads); a forged or malformed reply never ends a
  resolution early (the honest answer is still taken); only a layer-4 timeout of a check, not a
  refused connect, triggers a resolution. `server-template <prefix> <n|lo-hi> <name>[:port]` expands to servers `<prefix><n>` that share one resolution (T486); `from none` is accepted, `from be:`/`from srv:` are refused, and a parameter error names `server <slot>` where HAProxy says `server-template <px>/<prefix>`. An SRV name (`_...`, T487) is
  queried as SRV: its records fill the slots in HAProxy's key order (target, port, weight
  `(w + 255) / 256` unless `resolve-opts ignore-weight`, the address from an additional record or
  else an A/AAAA resolution per target), `hold obsolete` removes a record that is gone, and
  `show servers state` reports `srv_fqdn`, `srv_port` and `srvrecord`. Not measured against the
  oracle: a truncated SRV answer over UDP (`allow_truncated_srv`). `dns-accept-family ipv4|ipv6|auto[,...]`, `parse-resolv-conf` (the `nameserver` lines of
  `/etc/resolv.conf` where it stands, HAProxy's warnings), `set server <b>/<s> fqdn` and
  `http-request` / `tcp-request content` `do-resolve` are built (T489). `do-resolve`: a hit in
  the worker's cache costs no lock and no allocation; a miss asks worker 0 (which owns the
  sections) through the mailbox and the stream waits; a server resolution of the same name
  younger than `hold valid` answers it, as in HAProxy. The cache is per worker (HAProxy's is the
  resolution itself, shared), bounded by the Alcyon-only `tune.resolvers.cache-size` (default
  1024 entries, about 290 KB a worker, allocated by the first `do-resolve` a worker runs); a
  stream waits at most 30 s for an answer worker 0 never sent. `tcp-request content
  do-resolve` waits only within the `inspect-delay` (as HAProxy, which asks nothing without
  one) and runs the rules before it again while it waits. `set server fqdn` on a server written
  as an address takes the default `resolve-*` options; its `srv_admin_state` shows 64 once the
  section takes the new name (HAProxy: at the next answer). Still refused: the address
  prefixes `mptcp@`, `unix@`, `abns@`, `quic4@`... on a `nameserver`. TCP is done (T488): a
  truncated UDP answer is asked again over TCP to the same nameserver at once (one connection per
  nameserver, opened by the first query, four queries in flight, closed after 5 s idle); `tcp@`,
  `tcp4@`, `tcp6@`, `stream+` send everything over TCP; `udp@`, `udp4@`, `udp6@`, `dgram+` are UDP
  without fallback. The queries of a TCP connection are numbered 1, 2, 3 as in HAProxy (T489). A
  TCP port nobody listens on is not a `snd_error` (measured: the queries count `sent`, the
  resolution times out), as in HAProxy. As in HAProxy, Alcyon creates an implicit `default`
  section from `/etc/resolv.conf` when no section is named `default` (C0241; not in the `-W`
  master, and dropped silently when the file cannot be read or has no usable `nameserver`
  line), so `show resolvers` (T485) ends with its block even for a configuration with no
  `resolvers` section at all: `Resolvers section default` / ` nameserver 127.0.0.53:` and the
  sixteen counters at 0 (the first `nameserver` of `/etc/resolv.conf`; `show stat domain
  resolvers` has the row `127.0.0.53,default,0,...`). The counters are the
  sixteen of `show resolvers` per nameserver, bumped where `resolv_process_responses` bumps them,
  also readable as `haproxy_resolver_<counter>{resolver=,nameserver=}` (the name `send_error` for
  `snd_error`; scrape with `scope=resolver`; the reference binary here has no exporter, so the
  names come from `resolvers.c:104`). `cname` and `timeout` stay 0 (HAProxy never bumps them
  either), `tcp_fallback` counts the TCP queries sent after a truncated UDP answer (T488). Not done: `show stat domain resolvers` (typed rows) and
  `show resolvers` in `help`.
- A name on a `server` line is resolved by libc while the configuration loads, as HAProxy does
  (`localhost` is the first answer of `getaddrinfo`, `::1` on most hosts, no longer `127.0.0.1`),
  and `init-addr last|libc|none|<ip>` is applied in order; `last` (and so the default
  `last,libc`) is the `srv_addr` of the server's line in its server-state file (T490), read while
  the configuration loads. When the load then fails on an address, HAProxy has already printed
  the state file's own messages ("Can't open ...") and Alcyon has not; when it does not fail, Alcyon
  prints the `init-addr` notices before them, HAProxy after. A server that starts without an address (`init-addr none`)
  shows `srv_admin_state 32`; after `disable server` HAProxy shows 33 and Alcyon still 32 (Alcyon keeps
  one admin state per server, not HAProxy's flags), and in both it stays in `MAINT (resolution)`.
  `-dr` appends `none`, as in HAProxy.

## Logs and `show stat` (T165)

Same as HAProxy (measured, 3.5-dev8-885761-29): `option httplog`, `httpslog`, `tcplog` and the default format (`mode http`: one `Connect from` line per request; `mode tcp`: one per connection) byte for byte except timings; a datagram or line ends with one line feed that `len` counts; `show stat` frontend, backend and server rows for `status scur stot bin bout dreq ereq econ eresp wretr wredis weight act bck chkfail chkdown lastchg downtime qcur rate rate_max hrsp_* req_tot lbtot cli_abrt srv_abrt lastsess qtime ctime rtime ttime *_max mode`.

Different, and what to do instead:

- `%[status]` in the format of a `log-profile` gives the status; HAProxy 3.6-dev1 gives `-` at the close, when the response is gone. `%ST` is the same on both.
- `%[status]` in a `log-format` gives the status of an answer the proxy made itself (`return`, `deny`, `tarpit`, `redirect`); HAProxy gives `-`, as the response is gone by then. Kept on purpose. For a server's answer both give the status; `%ST` and `%[txn.status]` give it on both for all of these.

| what | HAProxy | Alcyon |
|---|---|---|
| `fc_err` (in `option httpslog`) | the connection error code (48 for a client that reset) | always `0` |
| `ssl_c_err`, `ssl_c_ca_err`, `ssl_fc_err` | the verify error and the last TLS error | `0` on a TLS connection, no sample otherwise |
| `show stat` `h1_*`, `h2_*`, `ssl_*`, `connect`, `reuse`, `req_rate` windows, `agg_*`, `reqbin`.. | filled | empty (not counted) |
| `show stat` `srv_icur`, `idle_conn_cur`, `safe_conn_cur`, `used_conn_cur`, `need_conn_est`, `priv_idle_cur`; `show servers conn` | the server's connection lists | the same, of Alcyon's pools; what differs is in [Connection gauges of a server](#connection-gauges-of-a-server-t667) |
| `smax` of a server or backend | the peak when a stream started | the peak seen when a stream ended (the same for a request that overlaps another, never above it) |
| `show info` `CumConns`, `CumReq` | count the CLI connection too | do not |
| `log` to a unix datagram socket | works | works (`unix@/path`, `/path`, `unix@@abstract`); not compared with HAProxy, whose `sendmsg()` to a socket bound in the test failed with ENOENT |
| a client that closes during the TLS handshake | session gone at once | counted in `scur` until its timeout (found, not fixed) |

## `%U` of an HTTP/2 upload whose END_STREAM comes alone (T682)

`HAProxy` (3.6-dev1) counts one byte more in `%U` when the frame that ends the request comes by
itself after the body (its HTX end-of-trailers or empty data block): 69 for 68 here. The body the
server gets, the status, the termination state and the timings are the same.

## TLS handshake failures: what is not matched (T272B)

Measured on HAProxy 3.5-dev8-885761-29; pinned in `crates/alcyon-rt/tests/tls_handshake_log.rs`.

- Frontend `smax` after probes that fail the handshake: HAProxy reports 1 to 6 for the same
  sequential probes, run after run, so it is not a concurrency maximum there (it looks like a
  sum over threads). Alcyon reports the real maximum of concurrent sessions: 1 at most, since a
  failed handshake never makes a session.
- `strict-sni` and `default-crt` are implemented as the oracle does (alert 112 + `callback failed`
  for an unknown SNI, the `default-crt` certificate as the fallback, the `both 'default-crt' and
  'strict-sni'` warning). One difference remains: `ssl_fc_sni` returns the SNI as the client sent
  it (HAProxy) or lowercased (Alcyon, rustls normalizes it).
- Whether a client that leaves mid-handshake is `Connection closed during SSL handshake` or a
  bare `SSL handshake failure` depends in HAProxy on whether the FIN came with the bytes or
  alone. Alcyon follows the same rule (a whole handshake record read, then a FIN in a read of its
  own, not queued behind the data at `MSG_PEEK` time) and so can differ from HAProxy on a
  race between the two.

## Replacing a certificate at runtime (`set ssl cert` / `commit ssl cert`, T685)

A commit on a certificate that binds use reaches every one of them, HTTP/3 binds included, as in
HAProxy: the next handshakes get the new certificate and are chosen by its names; open connections
go on. What differs:

- The payload is a certificate with its key in one PEM. The names HAProxy takes for one part of
  an entry (`set ssl cert <file>.key`, `.ocsp`, `.sctl`, `.issuer`) are not known.
- A crypto provider swap (`set ssl crypto-provider`) keeps what was committed.

## `crt-list`: what is different (T685)

`crt-list` on a `bind` line, its filters, the options in brackets, and `show`, `add` and
`del ssl crt-list` work as on HAProxy. What differs:

- **Options refused by name**, at load and at runtime: `client-sigalgs`,
  `ktls`, `npn`, `sigalgs`, `ocsp-update`, the file keywords of a `crt-store`
  line (`ocsp`, `issuer`, `key`, `sctl`, `alias`), and a version below TLS 1.2. HAProxy accepts them.
- On a QUIC `bind` (`quic4@`, `quic6@`) a line with options is refused; lines without them work.
- A certificate named through a `crt-store` (`@store/name`) is listed under the path of its file.

## `tune.alcyon.reported-version <x.y.z[-text]>`: an Alcyon-only global keyword (T685)

The version `show info` and `show version` give, instead of Alcyon's own. Off by default. Tools
that ask HAProxy for its version need it: the Data Plane API adds a server at runtime only from
HAProxy 2.6 on, and takes Alcyon's own number for an older one. It then reloads for each change,
or refuses the ones that have no reload to fall back to. It changes nothing else.

## `tune.alcyon.reported-name <name>`: an Alcyon-only global keyword (T702)

The `Name:` `show info` gives, in every format, instead of `Alcyon`. Off by default. One word of
at most 64 bytes without control characters. For tools, and HAProxy reg-tests, that expect
`Name: HAProxy`; `harness/vtc_runner.py` sets it for such a test and says so. It changes nothing
else.

## Commands the Data Plane API and the ingress controller ask for (T685)

- `acme status` is an empty table: Alcyon has no ACME client.
- `show profiling status` says `off`. The other forms of `show profiling` say that Alcyon has no
  profiler.
- HAProxy's ingress controller up to 3.4.4 writes `master-worker` in the configuration. HAProxy
  3.5 and later refuse that word, and so does Alcyon: a controller that still writes it can run
  neither. Everything else it writes and asks for works.

## Going to the background: `daemon`, `-D` and the pidfile (T685)

The answers, the exit codes and when the pidfile appears are HAProxy's. HAProxy reads the
configuration and forks; a program with threads cannot do that safely, so Alcyon starts itself
again and waits until that process is ready. So the configuration is read twice, and a
`ssl-passphrase-cmd` can run twice. If a file changes between the two readings, the second one
counts, and its errors are reported like those of the first.

## Replacing CA files and CRLs at runtime (`ssl ca-file`, `ssl crl-file`, T655 C2)

`new`, `set`, `add` (CA files only), `commit`, `abort`, `del` and `show` work as in HAProxy, with its
answers. A commit reaches every bind, `crt-list` line, server, server added at run time and health
check that names the file; open connections go on. As in HAProxy, a CA file that only `server`
lines name can be deleted, a CRL file that a line names cannot. What differs:

- **A commit that cannot work fails and changes nothing**: a CA file without a certificate, or a CRL
  file without a list, that a verifying line needs, and a list webpki does not read (X.509 v1).
  HAProxy commits the first two and then refuses every peer; it takes v1 lists.
- **Sessions end with the commit.** A client whose certificate a new CRL revokes gets a full
  handshake and is refused. HAProxy resumes its session until that expires. On a bind with
  `tls-ticket-keys` a ticket is good only for the same CA and CRL content, in other processes too.
- Servers with `ca-file` and without `crt` get the new files as well. HAProxy leaves them on the old
  ones. (Neither shows a dot for them.)
- Certificates in a `crl-file` and lists in a `ca-file` are not used for verification.
- `@system-ca` is listed and cannot be changed.

## An IP address as the SNI to a server is not sent (T538)

In `mode http` the automatic SNI of an `ssl` server is the Host header without its port
(`req.hdr(host),field(1,:)`); for Host `127.0.0.1:8080` that is `127.0.0.1`. HAProxy (OpenSSL)
sends it in the ClientHello, which RFC 6066 does not allow; rustls sends no SNI for an address,
so the server sees none (`ssl_fc_sni` empty) and picks its default certificate. The connection
is still keyed by `127.0.0.1` for reuse, as HAProxy keys it (a Host `127.0.0.2` does not share
it). Measured on HAProxy 3.5-dev8-885761-29; pinned in `crates/alcyon-rt/tests/it/server_tls.rs`
(`a_tls_connection_whose_sni_is_an_ip_address_*`).

## CONNECT over HTTP/2 (T692)

A plain CONNECT over HTTP/2 goes to an HTTP/1.1 server as `CONNECT <:authority> HTTP/1.1`, as in
HAProxy: no body, the client's DATA held until the server answers, a tunnel after a 2xx answer, and
the data dropped after any other. Measured on 3.6-dev1; what differs:

- a `host` field that is not the `:authority` is refused (`RST_STREAM` PROTOCOL_ERROR), for a CONNECT
  as for any request; HAProxy sends the server the authority in its place.

## HTTP/2 to servers: one stream per connection (T540)

`server ... proto h2` (h2c, and h2 over `ssl` whatever ALPN selects) and `ssl alpn h2` /
`alpn h2,http/1.1` (h2 when the server selects it) speak HTTP/2 through
`alcyon_proto::h2_srv::H2SrvCodec`, one stream at a time per server connection, which is
HAProxy's behaviour under the default `http-reuse safe` (a client's first request opens a
connection: 26 connections for 26 client sessions, T533 A.3 row 6). Measured on HAProxy
3.5-dev8-885761-29; pinned in `crates/alcyon-rt/tests/it/server_h2.rs`. Where it differs:

- Under `aggressive` / `always` HAProxy multiplexes concurrent requests as streams of one
  connection (A.3 row 7: 20 concurrent requests on 1 connection); Alcyon opens one connection
  per concurrent request (sequential requests share one, as HAProxy's).
- A refused stream (REFUSED_STREAM, a GOAWAY whose last id is below the stream) under `retry-on
  all-retryable-errors`: HAProxy retries it on the same connection while it lives (measured: 3
  retries on one connection, then 502 `SH--`); Alcyon retries on a new connection each time (its
  L7 retry closes the server connection). With `retry-on empty-response` both retry once on a
  new connection; without, both answer 502 `SH--`. `retry-on refused-stream` does not exist in
  dev8 (refused there too).
- A GOAWAY whose last id is below the stream in progress: HAProxy waits for `timeout server` (504
  `sH--`); Alcyon ends the stream at once (502 `SH--`, retryable as above).
- An HTTP check request without a Host (`option httpchk GET /`) goes without `:authority`, as
  HAProxy's: a server that requires one (nghttpd) refuses it, `SOCKERR` in both.
- `bytes_in_cnt` and `bytes_out_cnt` of a stick table count the bytes of an HTTP/1 message as they
  are on the wire. HAProxy counts 11 more for each message (measured, 3.6-dev1; its internal form
  is probably what it counts).
- `%B` of an h2 response follows HAProxy's HTX count (no reason phrase; the `transfer-encoding:
  chunked` written for a response without a length counts 25 bytes less), measured equal for
  bodies of 2, 19, 1000 and 40000 bytes.

## Tunnels to HTTP/2 servers (T548)

A CONNECT goes to an h2 server as a CONNECT, a WebSocket or another `Upgrade` as an extended CONNECT
(RFC 8441) once the server's SETTINGS allow it (502 `SH` if they do not), from HTTP/1.1 and HTTP/2
clients, and each side ends on its own, as in HAProxy. Measured on 3.6-dev1; pinned in
`crates/alcyon-rt/tests/it/h2_server_tunnels.rs`. What differs:

- a server with `proto h1` and a TLS `alpn` that selects `h2` is spoken to in HTTP/2; HAProxy speaks
  HTTP/1.1 to it all the same and answers 502;
- `:scheme` is `https` for an HTTP/2 client's request whatever it sent, as for any request to an h2
  server; HAProxy passes the client's;
- `timeout tunnel` and a reset by the client close the server connection; HAProxy ends or resets the
  stream. An HTTP/2 client is reset with CANCEL on that timeout; HAProxy ends the stream, then
  resets it with NO_ERROR;
- a 200 with END_STREAM to an upgrade opens a tunnel whose client side goes on; HAProxy ends it;
- a 201 or 204 to an HTTP/2 client's extended CONNECT is relayed; HAProxy resets the stream
  (INTERNAL_ERROR);
- a `content-length` in the 200 that opens an upgrade is not in the client's 101; HAProxy keeps it;
- `%B` of the 502 for an upgrade asked for in HTTP/1.0 is 0, not 65, and `%U` of a request answered
  101 before its end counts the body bytes read by then.

## `tune.maxaccept`: the default is no limit (T295)

`tune.maxaccept <n>` is accepted and applied: one listener wakeup accepts at most `n`
connections in a row (`-1`: no limit; `0` or a non-number: the default, as `atol` gives
HAProxy). HAProxy's default is `MAX_ACCEPT`, 4, after which its thread goes on to its other
work and the connections left in the backlog wait for the next poll. Alcyon's default is no
limit: its listener is polled level-triggered and an accept loop drains the backlog it finds,
which is what every measurement so far was made with. Set `tune.maxaccept 4` to get
HAProxy's behaviour.

## HTTP/1 header names keep their case; `tune.alcyon.h1-lowercase-headers on|off` (X5, decision D-E)

HAProxy writes the name of every header it forwards on HTTP/1 in lower case, in both directions:
the names it received and the ones a rule added. Alcyon writes each name in the case it came in
(or the case the rule wrote it in). This is deliberate and is the default: lowercasing breaks
software that matches header names by case, and some setups cannot work with it at all, for
example ad serving that aggregates and serves responses from many different origin servers.

Measured on 11-26 (HAProxy 3.5-dev11, Alcyon aaa48971), `frontend` with
`http-request set-header X-Added-Req yes` and `http-response set-header X-Added-Resp yes`, the
client sending `X-Client-Mixed`, the server answering `X-Backend-Mixed`:

| where | HAProxy | Alcyon (default) | Alcyon, `tune.alcyon.h1-lowercase-headers on` |
|---|---|---|---|
| the server receives | `x-client-mixed`, `x-added-req` | `X-Client-Mixed`, `X-Added-Req` | `x-client-mixed`, `x-added-req` |
| the client receives | `x-backend-mixed`, `x-added-resp` | `X-Backend-Mixed`, `X-Added-Resp` | `x-backend-mixed`, `x-added-resp` |

- `tune.alcyon.h1-lowercase-headers on` (global, Alcyon-only; HAProxy refuses it as unknown)
  writes every forwarded HTTP/1 header name in lower case, as HAProxy does. It is off when unset
  and is meant only for a setup that depends on HAProxy's lower-case names.
- `h1-case-adjust`, `h1-case-adjust-file` and `option h1-case-adjust-bogus-client|server` work as
  in HAProxy and are applied on top of either mode: a name in the table is written in the
  table's case (`h1_format_htx_hdr`, `crates/alcyon-proto/src/h1_encode.rs`).
- Header values are not affected; only names.
- Tests that compare HTTP/1 heads with HAProxy compare header names case-insensitively, or set
  `tune.alcyon.h1-lowercase-headers on`.

## Chunked bodies: chunks are not merged (T302)

Like HAProxy, Alcyon forwards a chunked body (either way) with each chunk-size line rewritten:
the extension and blanks dropped, the size in upper-case hex without leading zeros (`0005;a=b`
goes out as `5`, `a` as `A`). HAProxy also merges the chunks it holds in its buffer at once
into one (`A` and `3` received in one read go out as `D`); Alcyon keeps the chunks as received.
Which chunks HAProxy merges depends on how the bytes arrive, and the payload is the same.

## Slow clients (slowloris) and timeouts (T349)

Measured live on 2026-10-17 (main e517536b vs HAProxy 3.5-dev8, timeouts of 1-3 s, raw-socket
clients; scripts in T349). Open items are tracked in `tasks/T349-slow-client-defences.md`.

**The same on both:**
- HTTP/1: `timeout http-request` (408 and close, counted from the first byte of each
  request), the fall-back to `timeout client` when it is unset, and `timeout http-keep-alive`.
- `http-request tarpit` with `timeout tarpit` and `deny_status`.
- `tcp-request connection reject`.
- `http-request wait-for-body` and `option http-buffer-request`: same timing.
- Global and frontend `maxconn`.
- Stick-table per-source limits (`track-sc0 src` with `sc_conn_cur`, `sc_conn_rate`,
  `sc_http_req_rate`, `sc_http_err_rate`, `src_conn_cur`).
- `timeout queue`, `tune.h2.fe.max-concurrent-streams`, `option http-ignore-probes` and
  `option dontlognull`.
- A slow reader is cut by `timeout client`.

**A request body sent slowly is not cut by `timeout http-request` on either proxy.** That
timeout ends with the request head. To close a client that trickles its body, use
`http-request wait-for-body time <t>` or `option http-buffer-request` (both work in Alcyon, as
in HAProxy).

| | HAProxy | Alcyon | what to do |
|---|---|---|---|
| `maxconnrate`, `maxsessrate`, `maxsslrate` (global) | accepted; the listeners stop when the per-second rate is reached | implemented (T349): see the `maxcomprate` section below |
| `timeout client-fin`, `timeout server-fin` in `mode http` | accepted | **refused at load** (they work in `mode tcp`) | remove them; half-closed clients wait for `timeout client` (T349) |
| `tcp-request inspect-delay` + `tcp-request content accept if { req.proto_http }` (or `req.len`, `req.payload`) when the first segment is short | waits for more data up to the inspect delay | implemented (C0236): a fetch that may still change is a MISS until the delay expires; `req.proto_http` parses a complete buffered head in TCP mode | — |
| A content `reject` after the inspect delay | FIN after the inspect delay | FIN at the inspect delay (C0236) | — |
| `tcp-response content` in `mode http`: when a rule that needs no response decides (`reject`, `close`) | as soon as the server connection is made | when the response head has come, with the same verdict; a server that never answers gives a 504 (T760) | — |
| Upload that stalls behind a server's whole response (HTTP/1) | logged `cL--` at `timeout client`, the connection closed at the end of a second one | logged the same, closed at the end of the first (VV-9) | none needed |
| A client's FIN while the server has not answered | `timeout server` goes on from where it was | it starts again (the end comes up to the time already waited later) | none needed |
| HTTP/1 text, a part of the preface's length, on a `proto h2` bind | no answer, closed at the end of the timeout | closed at once (VV-5) | none needed |
| TLS handshake that stalls | `timeout client` only | also `timeout http-request` (stricter) | none needed |
| `timeout client-hs` on a QUIC bind | applies to the QUIC handshake (`quic_conn.c`) | not implemented (out of scope): QUIC handshakes are not timed by `timeout client-hs` | none needed |

## Request-head violations that dev11 refuses and its `http-hardening` can accept

HAProxy 3.5-dev11 refuses an absolute `http://` / `https://` target with an empty host
(`GET http:///x`, `http://:8080/`, `https://@/x`; `4aa4c3d27`), a CONNECT target with no host
(`CONNECT :443`) and `Content-Length` lines that differ (a 400 answer now; dev8 closed with
nothing written). Alcyon refuses all three the same way, with the same bytes and log line
(`<BADREQ>`, `PR--`), and adds the `Host` header HAProxy adds to an absolute-form or CONNECT
request that has none. As on dev11, `option accept-unsafe-violations-in-http-request` lets the empty host through (forwarded as
received). What differs: dev11's `http-hardening` setting and its per-violation list
(`empty-authority-host` and the rest) do not exist in Alcyon, so there is no way to accept the
empty host alone. Pinned in
`crates/alcyon-rt/tests/it/h1_authority.rs` and `content_length_early_reject.rs`.

## `http-hardening`: where each row is enforced (HARDENING36)

The 3.6 `http-hardening` table (19 rows, the `trusted`, `untrusted` and `basic-web` profiles,
`bind`/`server`/`default-server ... http-hardening <profile>|auto`, `show`/`set http-hardening`)
parses and shows as HAProxy 3.6 does, and `auto` classifies a bind's client by source address
with HAProxy's `is_ip_untrusted` table. Enforcement:

- **Which profile**: as HAProxy. A `bind` without one takes `untrusted` for a client whose
  address (after a PROXY header or `set-src`) is not local, `trusted` otherwise; a `server`
  without one takes `trusted` (T690). So an HTTP/1 client from the Internet loses its
  `x_y: ...` headers without a word in the configuration, as on HAProxy 3.6.
- **HTTP/1**: every row, on requests (the bind's profile) and responses (the serving server's),
  on the head and on the trailers of a chunked body, whichever read they come in (T691). A
  refused trailer section is never forwarded: 400 or 502 while nothing of the message has
  gone, the message cut short after that.
- **HTTP/2 and HTTP/3** requests, and the responses of a `proto h2` server: every row that
  applies there (T691). A refused request is `RST_STREAM` PROTOCOL_ERROR on HTTP/2 (400 for
  `reject-lowercase-method`), `H3_MESSAGE_ERROR` or `H3_REQUEST_REJECTED` on HTTP/3. The
  `relay` path of HTTP/3 (`tune.alcyon.h3-path relay`) applies none, nor do the health checks
  of a `proto h2` server.
- A request trailer value that is not UTF-8 is refused on HTTP/2 and HTTP/3, whatever the
  profile (HAProxy forwards the bytes).
- `fs.hdng.found`, `fs.hdng.fixed`, `bs.hdng.found`, `bs.hdng.fixed` and `hdng_rej_name` are
  refused at load (`unknown fetch method`), and `add server ... http-hardening` is refused.

## `http-request normalize-uri` (T358, T359)

All eight normalizers give HAProxy's answers on the paths measured (`path-strip-dot` and
`path-strip-dotdot`, with and without `full`, on 1451 paths since T359g, 2026-10-17). Each takes
only its own option, with HAProxy's message for any other word. An unknown normalizer is
refused, as HAProxy does. Alcyon does not yet require `expose-experimental-directives` for
`normalize-uri` (HAProxy 3.5 does).

## `listen()` backlog: the `bind` option `maxconn` (T360)

The backlog of a bind follows HAProxy's `listener_backlog()`: the bind's `backlog`, else the
proxy's `backlog` (frontend, listen or defaults), else the bind's `maxconn` (the `bind ... maxconn`
keyword, between the proxy's `backlog` and its `maxconn`), else the proxy's `maxconn` (the global
one when the proxy sets none), else 1024, capped by `net.core.somaxconn`. `bind ... maxconn N` is
the listener's concurrent-connection cap (`0` is unlimited); a listener at its cap stops accepting
until an active connection on that bind closes, without pausing the other binds of the same
frontend. A socket handed over by a reload keeps the backlog it was bound with, as in HAProxy.

## `tune.alcyon.zero-buffers on|off`: an Alcyon-only global keyword (T437 5b)

When a buffer goes back to its pool (or is freed), Alcyon overwrites the bytes that were written to
it (up to a per-buffer high-water mark, not the whole 16 KB) with zeros, so the plaintext of one
connection is not what the next one is handed, and a core dump or a memory-disclosure bug finds
less. The overwrite is a `zeroize` write the compiler may not remove. Default **off** (since S1,
2026-10-24: Alcyon's per-request safety extras stay off while it is compared with HAProxy; `on`
costs ~840 instructions per request on a rules benchmark). HAProxy has no such setting (its pools
keep stale bytes; `-dM` poisoning is a debug option) and refuses the keyword as unknown. It takes
exactly `on` or `off`; anything else, or a missing argument, is a configuration error. Limits:
bytes written through `Buf::writable()` and never committed are not tracked, and buffers owned by
rustls itself are not Alcyon's to overwrite. The TLS record buffers (plaintext and ciphertext,
`rx_raw`/`tx_raw` included) are not covered by this setting: they have their own
`tune.alcyon.ssl-zero-buffers` (default on, below).

## `tune.alcyon.ssl-zero-buffers on|on-free|off`: an Alcyon-only global keyword (S2)

When a TLS connection ends, Alcyon overwrites the whole capacity of its TLS record buffers (the
ciphertext read from and written to the socket, and the plaintext decrypted from it) with zeros,
so session data does not stay in freed memory. Default **on** (user decision 2026-10-24: TLS keys
and plaintext are a real target); `off` leaves them as HAProxy does. The plain I/O buffers
follow `tune.alcyon.zero-buffers` (default off) instead. HAProxy 3.5-dev8 refuses the keyword as
unknown. It takes exactly `on`, `on-free` or `off`; anything else, or a missing argument, is a
configuration error. Limits: key material inside rustls/ring is not covered (`tradeoff.md` 6.27).

`on-free` (T553) keeps everything above except one wipe: the pooled TLS send buffer (`tls_tx`,
ciphertext already on the wire) is no longer zeroed each time a response has been written and the
buffer goes back to its pool, but when the pool really frees it (trim, memory budget, thread exit,
stop). In between, a thread's idle chunk carries the previous connection's ciphertext until the
next one overwrites it. Only ciphertext, never read past its length by safe Rust; visible in a core
dump or through a memory-disclosure defect. It saves about 1 instruction per 18 bytes of response
(`tradeoff.md` 6.32). The default stays `on`.

## `tune.alcyon.h3-path relay|mux`: an Alcyon-only global keyword (T509, temporary)

Which path an HTTP/3 request stream takes into the stream engine while the h3 mux is being
brought in (`docs/design/h3-engine-2026-10-26.md`, slices H3a to H5): `mux` (the default since
T536) makes each QUIC connection an owner session whose request streams are children served
through the same bridge as HTTP/2 streams; `relay` is the HTTP/1 relay over a socket pair.
Unset, the environment variable `ALCYON_H3_PATH` (`mux` or `relay`) decides, then `mux`, so the
h3 tests run on either path. HAProxy refuses the keyword as unknown. It takes exactly `relay` or `mux`. The keyword is
deleted with the relay (slice H5).

## `tune.alcyon.quic-ack-frequency on|off` and two parameters: Alcyon-only global keywords (Q0)

`on` (default `off`) makes the server send an ACK_FREQUENCY frame (draft-ietf-quic-ack-frequency) to
a QUIC peer that advertises `min_ack_delay`, asking it to acknowledge less often so fewer ACK-only
datagrams arrive. `tune.alcyon.quic-ack-frequency-threshold <n>` (0 to 255, default 2) is how many
ack-eliciting packets the peer may receive before it acknowledges at once;
`tune.alcyon.quic-ack-frequency-max-delay <time>` (1ms to 16383ms, default 25ms) is how long it may
delay an acknowledgement. A value out of range is refused at parse time. It only asks the peer: a
hostile client can ignore it, so it is not ACK-flood protection by itself. Off, nothing is sent,
as HAProxy 3.5-dev10, which does not send ACK_FREQUENCY; HAProxy refuses all three keywords as unknown.

## An HTTP/3 client may change its address; `tune.alcyon.quic-migration on|off` (T687)

HAProxy 3.5-dev11 announces `disable_active_migration` and drops, without a word, every datagram of a
connection that comes from another address: after a NAT rebinding or a change of network the client waits
for its idle timeout. Alcyon follows the client (RFC 9000 section 9): the new address is asked to prove
itself (PATH_CHALLENGE), gets at most three times what it sent until then, and the connection returns to
the old address if it does not. This is the fused transport, the default one. With
`tune.alcyon.quic-transport quinn` only the setting was added; there `off` also drops what comes from
another address, and moving clients were not tested.

- **`tune.alcyon.quic-migration on`** (the default). `off` announces `disable_active_migration` and
  gives the client no spare connection IDs. A client that changes address all the same, as one behind a
  NAT does without knowing, is still followed.
- **`src`, `src_port` and the log** have the new address for the requests that begin after the move. A
  request that runs keeps the address it began with. Requests that arrive before the new address has
  proved itself wait for that, about a round trip, so that no rule sees an address that may be forged.
- **Rules.** `http-request` rules and ACLs on `src` see the new address with the next request. When the IP
  address changes, not only the port, the `tcp-request connection` and `tcp-request session` rules are
  evaluated again, and a client they reject is closed with `H3_NO_ERROR`: moving is no way past them.
  What they track is tracked for the new address from then on (`conn_cnt` counts it, `conn_cur` moves),
  also for a request that is still running.
- **Several threads.** The kernel gives a new address to any thread. That one passes the datagrams on
  to the connection's own thread, for as long as the client stays at that address.
- **Reload.** A client that does not move stays with the old process until its connection ends. One that
  moves then reaches the new process, which does not know the connection and answers nothing: no reset. The
  connection ends at the client's idle timeout, or when the old process stops, and the client connects
  again. This is so with and without `-x`.

## QUIC peers that ignore ACK_FREQUENCY: `alcyon_fc_quic_ack_*`, `show quic alcyon-acks`, `QuicAck*` (T569)

Alcyon extensions; HAProxy 3.5-dev10 has no equivalent (it sends no ACK_FREQUENCY, and neither its
`quic_*` stats nor its fetches count a peer's ACK-only packets). Per QUIC connection, the vendored
quinn-proto counts (`AckStats`, vendor change 8) the ack-eliciting 1-RTT packets sent, the 1-RTT
packets received with an ACK frame and nothing ack-eliciting ("ACK-only"), and, once the peer has
acknowledged an ACK_FREQUENCY frame (`tune.alcyon.quic-ack-frequency on` and a peer that advertises
`min_ack_delay`), the "excess": ACK-only packets that acknowledge at most the threshold's number of
new ack-eliciting packets, all sent after that frame, sooner than the requested `max_ack_delay`
(less 1 ms) after the first of them was sent, with no gap (a packet missing or acknowledged late,
which draft-ietf-quic-ack-frequency 6.2 lets the peer acknowledge at once) and none of them an
IMMEDIATE_ACK packet. Each of those would have let a compliant peer acknowledge; an ACK-only packet
none explains is one it should not have sent. The bar is lenient: ECN-CE marks (which also allow an
immediate ACK) are not seen, and are not needed as Alcyon sends no ECN. A peer that never acknowledged
an ACK_FREQUENCY frame is never judged: its excess has no value.

- Fetches, on an HTTP/3 stream (mux path; no sample elsewhere, the relay path included), as the
  stream's request head found them: `alcyon_fc_quic_ack_eliciting_sent`, `alcyon_fc_quic_ack_only_rcvd`,
  `alcyon_fc_quic_ack_ratio` (ACK-only received per 1000 ack-eliciting sent; no sample before one is
  sent), `alcyon_fc_quic_ack_excess` (no sample for a peer that is not judged). For example
  `http-request deny if { alcyon_fc_quic_ack_excess gt 100 }`, or `track-sc0` and a `gpc` on it.
- `show quic alcyon-acks [all|clo]`: the one-line head, then `ack_elic_sent ack_only_rcvd ratio_pm
  ackf_thr ackf_excess` per connection (`-` for a peer that is not judged).
- `show info`, with `tune.alcyon.quic-ack-frequency on` only (as the zero-on-free lines, not in
  `typed`/`json`): `QuicAckElicitingSent`, `QuicAckOnlyRcvd`, `QuicAckFreqExcess`, summed over
  the connections that ended (a live one's are in `show quic alcyon-acks`).

No setting closes a connection on these counts: a rule does it (`http-request deny`/`reject`).

## A QUIC connection a rule rejects is closed with `H3_NO_ERROR`, not transport `NO_ERROR` (T511)

`tcp-request connection reject` and `tcp-request session reject` on a QUIC bind (mux path)
close the connection with an application CONNECTION_CLOSE, code `H3_NO_ERROR` (0x100).
HAProxy 3.5-dev7 sends a transport CONNECTION_CLOSE with `NO_ERROR` (0x0). quinn-proto gives an
application no transport-level close; both tell the client the connection ended without an
error, and nothing is served either way. (With `tune.alcyon.h3-path relay` a session rule resets
the request stream with `H3_REQUEST_CANCELLED`, a 502 before T523: gone with the relay, slice H5.)

## HTTP/3 under the mux: interim responses, trailers and CONNECT (T520)

Measured on HAProxy 3.5-dev7 with QUIC (aioquic client) and, for h2, 3.5-dev8 (curl):

- **Interim responses (`100`, `103`) to an h3 client.** HAProxy 3.5-dev7 sends the interim
  HEADERS **with the FIN**, which ends the stream: the final response never arrives (`103`
  from the server, then `200`; `expect: 100-continue`). When the server's `103` and `200` come
  in one segment it aborts (`BUG_ON htx.c:391`, SIGILL). Both are an HAProxy 3.5-dev regression
  fixed upstream by 76454cbbf (in 3.5-dev8; 3.0/3.2 unaffected): a QUIC oracle from current master
  forwards `103` then `200` as Alcyon does. Alcyon (mux path) follows RFC 9114 4.1:
  an interim HEADERS without FIN, then the final response; both in one segment are forwarded.
  The relay path (the default until slice H5) drops interim responses and response trailers.
  `%B` of such a request: HAProxy counts the interim head (`B=119` for a 103 with one `link`
  field and a 2-byte `200`), Alcyon does not (`B=51`), on h2 and h3.
- **Interim responses to an h2 client** are forwarded as HAProxy does (they were dropped before).
- **Response trailers to an h3 client** (mux path): a chunked response's trailer section is one
  HEADERS frame after the DATA, with the FIN, as HAProxy; `%B` counts the trailer names and
  values as HAProxy. With `option http-drop-response-trailers` the data ends with the FIN as on
  HAProxy, but `%B` is smaller by the dropped fields (HAProxy counts them: they are in its HTX
  message when dropped; Alcyon cuts them from the buffer first). **Response trailers to an h2
  client are still not sent** (HAProxy sends them; known since T381).
- **CONNECT** under the mux is reset with `H3_REQUEST_REJECTED` (0x10b), extended CONNECT and a
  `te` other than `trailers` with `H3_MESSAGE_ERROR` (0x10e), the connection staying usable, as
  HAProxy. The relay answers a CONNECT with a 400 and no reset.

## The HTTP/3 relay has no TLS session for the `ssl_fc*` fetches (T686, until H5)

On an HTTP/3 connection `ssl_fc`, the other `ssl_fc*` fetches and the `ssl_f_*` ones answer as in
HAProxy 3.5-dev11. With `tune.alcyon.h3-path relay` they do not: `ssl_fc` is 0 and the others give no
sample, so do not use `redirect ... unless { ssl_fc }` with it.

## The HTTP/3 relay has no connection timers (T521, until H5)

HAProxy 3.5-dev7 ends an HTTP/3 connection with a GOAWAY and `CONNECTION_CLOSE H3_NO_ERROR` at
`timeout http-request` from its start (no request yet) or from a partial head's stream start, and
at `timeout http-keep-alive` (else `http-request`) from the end of its last stream
(`qcc_refresh_timeout`). The mux path does the same (`h3_mux_drain.rs`). On the relay path (the
default) only quinn's 30 s transport idle timeout ends a connection that sends nothing or a
partial head (RV-16). Gone with the relay, slice H5.

## `tune.alcyon.zero-spares on|off`: an Alcyon-only global keyword (S1)

The header rules, samples and formats reuse per-thread spare strings and header lists (`show
pools` `spare_str`, `spare_list`, `scratch_str`, `scratch_bytes`). With `on`, a string's used
bytes (each string's, for a list) are overwritten with zeros when it is given back to its pool,
whether the pool keeps it or frees it, so an earlier request's cookie or `Authorization` value is
not left in memory. Default **off**: the wipe costs ~1k instructions per request on a rules
benchmark, and HAProxy wipes nothing either. HAProxy refuses the keyword as unknown. It takes
exactly `on` or `off`; anything else, or a missing argument, is a configuration error.

## `tune.alcyon.counters shared|per-thread`: an Alcyon-only global keyword (T582)

Who writes the counters a stream adds to (`hrsp_*`, `req_tot`, `stot`, `lbtot`,
`connect`, `reuse`, `bin`, `bout`, the aborts and errors, the timing sums, `lastsess`, the
session rate), for every frontend, backend and server. `shared` (default) is one set of relaxed
atomics written by every thread, as HAProxy's with one thread group. `per-thread` gives each
thread its own row per object, written without a locked instruction, and `show stat`, `show
info`, the stats page and the Prometheus exporter sum the rows: the totals read the same as
with `shared`. Two figures are not computed the same way when several threads serve one
object: `rate_max` of a backend or server is the sum of the threads' peaks (an upper bound
when the peaks were not simultaneous, exact with one thread, as `MaxConnRate`), and
`qtime`/`ctime`/`rtime`/`ttime` are the mean of the threads' running averages (each over the
thread's own requests, HAProxy's per-thread-group rule; exact with one thread). The rows are
made when each thread starts, (2 x proxies + servers + 2) x 208 bytes per thread (10,000
servers at 64 threads: ~128 MB); the start prints the size (`[NOTICE] tune.alcyon.counters
per-thread: ...`), `show pools` lists them as pool `counters`, and a thread that cannot have
them stops the start. `clear counters` works as with `shared`. `per-tgroup` is refused: Alcyon
runs one thread group, so it would be `shared` under another name. Read at start: a reload
applies a change. HAProxy refuses the keyword as unknown. Design:
`docs/design/per-thread-counters-2026-11-02.md`.

## `tune.alcyon.zero-on-free off|soft|hard`: an Alcyon-only global keyword (T459)

What the process's allocator does with every heap block that is freed (rustls and ring state,
Alcyon's own objects, std's): `off` (default) frees it as it is; `hard` overwrites it with zeros,
then frees it (the old block of a reallocation too); `soft` puts it on the freeing thread's
quarantine and wipes and frees it when the thread is idle, within bounds (at most 4 x
`tune.memory.hot-size` bytes per thread, at most ~100 ms, emptied by `pool_gc` and a refused
allocation; `tradeoff.md` 6.29). With `soft` or `hard`, `show info` ends with Alcyon-only lines
`ZeroOnFree`, `ZeroOnFreeBytes`, `ZeroOnFreeBlocks`, `ZeroOnFreeOldest_ms`, `ZeroOnFreeQueued`,
`ZeroOnFreeWiped`, `ZeroOnFreeForced`, `ZeroOnFreeExpired` (`typed` and `json` leave them out);
with `off` it is HAProxy's list. Pooled objects are not freed and follow their pools' settings
(`zero-buffers`, `zero-spares`, `ssl-zero-buffers`); the stack is not covered.

HAProxy 3.5-dev8 has no such setting and refuses the keyword as unknown. Its nearest options are
the `-dM` debugging forms (measured with `-dMhelp`): `-dM[<byte>]` fills objects with a byte on
*allocation* (`poison`, default byte `0x50`), `-dMintegrity` fills an object put in a thread cache
with a changing pattern and checks it on reuse, `-dMuaf` gives every pool object its own pages and
unmaps them on free, and `fail`, `no-merge`, `cold-first`, `no-global`, `no-cache`, `caller`,
`tag`, `backup` (and their `no-`/opposite forms) change caching and checks. They are debugging
aids for pool objects, not a wipe of freed memory, and `malloc`'d memory outside the pools is not
touched by any of them; OpenSSL wipes its own key material (`OPENSSL_cleanse`). Alcyon accepts
`-dMfail` and `-dMno-fail` only (S5) and refuses the other `-dM` forms. The keyword takes exactly
`off`, `soft` or `hard`; anything else, or a missing argument, is a configuration error.

## `tune.alcyon.crypto-provider ring|ring-alcyon`, `set ssl crypto-provider` and `show ssl crypto-provider`: Alcyon-only (T460)

The rustls crypto provider every TCP TLS configuration is built on: binds, server lines and
their health checks, TLS 1.2 and 1.3; and since T461 every QUIC bind, log-forward TLS bind and
ring TLS server, which are on rustls 0.24 too. `ring` (the default) is upstream ring through
`rustls-ring`; `ring-alcyon` is the vendored ring fork that wipes key material when it is freed
(`vendor/ringalcyon`, built with its `zeroize` feature on; what it wipes: `vendor/ringalcyon/ZEROIZE.md`,
`tradeoff.md` 6.27). Exactly one argument, `ring` or `ring-alcyon`; anything else is a configuration
error. HAProxy refuses the keyword as unknown.

The TLS binds of a `log-forward` section and the TLS servers of a `ring` section run on it too
since T461 (they were on rustls 0.23, and T460 refused `ring-alcyon` with them): every TLS user of
the process is on rustls 0.24 and the chosen provider, and nothing refuses `ring-alcyon`. Their
handshakes count in `show ssl crypto-provider`, and a swap reaches their new connections.

QUIC (T461): the handshake, the packet and header protection keys, and what quinn-proto took from
vanilla ring directly (the stateless reset tokens' HMAC, the address validation tokens' HKDF and
AES-256-GCM, the Retry integrity tag) all run on the chosen provider. A QUIC bind's TLS is the
same configuration as a TCP bind's of the same line, TLS 1.3 only, with its session tickets.

`show ssl crypto-provider` (CLI, admin level) prints the provider new handshakes use and the
handshakes completed on each provider since start, front and back, QUIC included:

    current ring
    provider ring handshakes 12
    provider ring-alcyon handshakes 0

`set ssl crypto-provider ring|ring-alcyon` (CLI, admin level) changes the provider at run time, for
the handshakes that start after it. Every TLS configuration (each `bind ... ssl`, each `server ...
ssl` and its checks) is built again on the new provider, with the CA and CRL files as the process has
them (a content committed on the CLI is kept); only once all of them are built is the new provider published, so a file that no longer
loads leaves everything as it was and the answer says `Crypto provider unchanged ('ring'): <the
error>`. A connection already open keeps the session and the provider it started with, and so does
the server connection of its session. A configuration keeps both builds once it has them: swapping
back reuses the configurations of startup. Session tickets and session IDs belong to one build (the
ticket keys come from the provider), so a client resuming a session from before the swap gets a
full handshake, not a failure. A QUIC connection takes its bind's build for the provider current
when its first Initial packet arrives, and keeps it. The endpoint's stateless reset and token keys
are its own random bytes, computed on the current provider: HMAC, HKDF and AES-GCM give the same
bytes on either, so a token or reset issued before a swap still verifies after it. The swap
lasts as long as the process: a reload starts the new process on the configured provider, and so
does a restart. HAProxy has no such command (switching
SSL libraries there means a new binary).

HAProxy's `ssl-provider`, `ssl-provider-path` and `ssl-propquery` load OpenSSL 3 providers
(additively, `configuration.txt` "ssl-provider"), which is not this: they stay refused as
OpenSSL-only (table above).

## `alcyon.watchdog-warn-only`: an Alcyon-only global keyword (T361)

HAProxy's watchdog warns about a thread that has stopped processing traffic and, once it has been stuck for a
second, aborts the process (exit status 134); no HAProxy keyword turns the abort off. Alcyon does the same by
default. `alcyon.watchdog-warn-only` (global, no argument; HAProxy refuses it as an unknown keyword) keeps the
warnings and `BlockedTrafficWarnings` and never aborts, for an operator who prefers a slow process to a restart.
The `alcyon.` prefix keeps it from clashing with a future HAProxy keyword.

## `tune.memory.hot-size`: the buffer floor is an Alcyon extension (S1, S2)

`tune.memory.hot-size <bytes>` (default 524288) parses as HAProxy parses it (`mem_parse_global_hot_size`:
one argument, `atol`, strictly positive) and bounds what each thread keeps in its pools together,
with HAProxy's rule: past 3/4 of it a pool evicts down while it holds more than its share, past
the whole of it the largest pools are evicted across (`pool_put_to_cache`,
`pool_evict_from_local_caches`). Two differences. **Floors**: each Alcyon pool declares a per-thread
floor that eviction never goes under, and floor objects do not count against `hot-size`; the three
buffer pools (`buffer`, `small_buffer`, `large_buffer`) have a floor of 64 per thread
(`crates/alcyon-rt/src/buf.rs`), where HAProxy's `minavail` is 2. The reason is measured:
at HAProxy's default, with 50 keep-alive connections of 16 KiB buffers on a thread, the budget
holds fewer buffers than the connections need and HAProxy mallocs about 0.5 buffer per request;
Alcyon with the floor makes none (`docs/design/memory-2026-10-24.md` 1.3, 3.3). Only `pool_gc`
(SIGQUIT, SIGTTOU, SIGUSR1, the stop path, a refused allocation) goes below a floor. **Eviction
order**: one object at a time, newest first, largest pool first across pools; HAProxy evicts
clusters of 8 oldest first from a per-thread LRU (`tradeoff.md` 6.28). `show pools` counts can lag
a busy thread by up to 10 ms (`tradeoff.md` 6.28).

## `tune.buffers.limit`, `tune.fail-alloc` and `-dMfail` / `-dMno-fail` (S5)

`tune.buffers.limit <n>` (parsed as HAProxy: one argument, `atoi`, not negative; 1 and 2 become 3,
0 is no limit) caps the standard buffers the process holds at once, cached ones included. A
stream refused its request buffer or the buffer for its server's response waits for one, as on
HAProxy (S6, `docs/design/memory-q3-2026-10-25.md`), in a per-thread queue by class (responses
under way before new connections, each queue first come first served) and is woken when a
buffer is given back on its thread; `timeout client` while waiting answers `408`, logged `cR--`,
as HAProxy. Differences that remain:

- `tune.buffers.reserve <n>` (S6b) makes `n` emergency buffers per thread at start and raises
  the limit by `nbthread` x `n`, as HAProxy; a take the pool refuses may have one by its class
  (`left * 3 >= q * n`: a local reply down to the last, a client's first buffer only while the
  reserve is full), and a buffer given back refills the reserve first. The default is HAProxy's
  4, but Alcyon makes the reserve only when `tune.buffers.limit` is set (without a limit its pool
  refuses only when memory is short, where the stream fails as in S5; HAProxy makes the 4 per
  thread always). At start HAProxy also fills the pool to its `minavail` (3): `limit 3` shows 7
  allocated from the start on HAProxy, 4 on Alcyon; both reach 7. Alcyon gates only the emergency take on the
  reserve; HAProxy also refuses a pool take of queues 1-3 while its reserve is not full enough.
- A thread's cache does not keep free buffers while another thread's streams wait: they go to
  the pool's shelf and the waiting thread is woken (S6b; HAProxy wakes waiters on the freeing
  thread only, and its caches keep theirs).
- The local reply and the TLS receive buffer wait like the others (S6b; HAProxy's TLS reads into
  OpenSSL's own memory, so its handshake needs no buffer at all). An HTTP/2 connection's and
  stream's buffers still fail as before the queue: 500 `IR--`/`IH--`, or a close.
- Each queue is served in order; HAProxy's own order was not (fast GETs answered 5, 4, 2, 1,
  0, 3 in one run), an artefact of retrying every woken waiter in one pass.
- Alcyon's CLI does not wait for a buffer; HAProxy's answers nothing while they are exhausted.
- HAProxy 3.5-dev8 hit `BUG_ON` `stconn.c:1027` (`tick_is_expired(task->expire, now_ms)`, in
  `sc_notify`) in 2 of 3 runs of a waiter that left with the CLI polling; Alcyon has no such path.

`tune.fail-alloc <0..100>` refuses that percentage of pool allocations at random, and, as on
HAProxy, counts only under `-dMfail` (`-dMfail` alone is a rate of 1). Alcyon honours exactly the
`-dM` forms `fail` and `no-fail` (comma-separated lists of only these are accepted); every other
form (`-dM`, `-dM<byte>`, `integrity`, `uaf`, `no-merge`, `cold-first`, ...) is refused at start
with `... -dM (memory pool debugging) is not supported, except -dMfail and -dMno-fail` and exit 1,
because Alcyon's pools are not malloc-per-object chunks to poison, tag or unmap
(`crates/alcyon-rt/src/bin/alcyon.rs`). Measured on 3.5-dev8 (400 requests, rate 5): a request gets
`200`, `500` with `IR--` or `IC--`, or a closed connection; Alcyon gives the same three (`IH--`
where HAProxy's refusal is of its server connection, `IC--`).

## `-m <megs>`: a connection budget and an rlimit, as on HAProxy

HAProxy's `-m` sets `RLIMIT_DATA` to `<megs>` MiB (soft and hard, `/proc/<pid>/limits`;
measured on 3.5-dev8, T453), shows the value as `Memmax_MB` / `Memmax_bytes` and sizes
`maxconn` from it (`STREAM_MAX_COST + 2 * tune.bufsize` per connection, 97% of the budget,
TLS costs when a `bind` or `server` uses `ssl`; a configured `maxconn` that leaves no room for
TLS is refused, exit 1). Past the limit its pools fail allocations and the streams that needed
them, and the process goes on. Alcyon does the same sizing and reporting and, since T465b, sets `RLIMIT_DATA` the same way.
Past the limit its buffers, sessions, timers and idle lists fail one stream or connection;
an allocation that is still infallible (rustls, h2, std) aborts the process (tradeoff.md 6.23,
6.25). Under `-m` the session arenas are presized for the budget rather than 65536 slots, each worker
for its share (`budget / nbthread`).
Differences left: Alcyon's per-connection cost is a constant calibrated on
HAProxy's results (`sizeof(struct stream)` has no Alcyon counterpart), `maxsslconn` and
`tune.ssl.cachesize` are not configurable, so `MaxSslConns` stays 0 and the
`Automatically setting global.maxconn ...` notice is not printed.

A budget too small for the threads themselves (T508) differs: HAProxy serves at every `-m` from 1
to 8 (its `VmData` is already 43 MB), but Alcyon's worker and watchdog threads each need a stack
under `RLIMIT_DATA`. When one cannot be created, Alcyon refuses the start with an
`[ALERT] ... Failed to create thread N` or `Failed to start the watchdog thread` line and exit 1,
instead of a panic or running without lockup detection. Measured here: `-m 1` and `-m 2`
refuse (worker), `-m 3` refuses (watchdog), `-m 4` and up serve (`nbthread 1`).
More threads need more: measured on 2026-12-23 (debug build), the smallest `-m` that starts, of
4, 8, 16, 32, 64, 96, 128, 192, 256 and up, is 16 for 4 threads, 64 for 16, 96 for 32 and 192 for
64. HAProxy 3.6-dev1 starts at all of them, but at `-m 96` with 16 threads it answered none of
10,000 HTTP/2 requests. Under such a load Alcyon can abort (the infallible allocations above): it
did with 4 threads at `-m 96`, and did not with 16 threads at `-m 512`.

## `tune.memory.prealloc on|off`: an Alcyon-only global keyword (T468)

HAProxy 3.5-dev8 refuses it as unknown (`did you mean 'prealloc-fd' maybe ?`), and nothing in
HAProxy pre-fills a pool: pools grow on demand and keep what `tune.memory.hot-size` allows
(`-dM` options are debugging aids; `prealloc-fd` pre-touches the fd table). Alcyon grows and keeps
too (design Q1); `tune.memory.prealloc on` (default off) instead sizes, at start, from `maxconn`:

- the standard `buffer` pool: `2 * maxconn` buffers in the process (a request and a response
  buffer per connection, as `-m` counts one), the smaller `tune.buffers.limit` when one is set.
  Each worker thread makes its share, `ceil(total / nbthread)`, at start; they are floor objects
  (no `hot-size` eviction, kept by `pool_gc`). The total is the pool's limit: after start it
  never grows, and a stream that needs a buffer past it fails as under `tune.buffers.limit`;
- the `session` arena: `ceil(maxconn / nbthread)` slots per worker, made at start and never
  compacted. Past them it still grows (fallibly): HTTP/2 streams take session slots and `maxconn`
  does not bound them.

`show pools` shows the pre-sized `allocated` right after start. It is refused at load (exit 1,
under `-c` too) without an explicit global `maxconn` or `-m` (`'tune.memory.prealloc' needs an
explicit global 'maxconn' or '-m' to size the pools.`), and when the configured `maxconn` needs
more than `-m` (`maxconn * (2 * tune.bufsize + one session slot)`). Not sized by it: small and
large buffers, spare strings and lists, variables, log lines, check runs, stats rows, the applet
and task arenas. The share is per thread and the limit per process: a thread that has used its
share takes no buffer while the others hold theirs, so with `nbthread` above 1 a stream can fail
before `maxconn` connections when the connections are unevenly spread.

## `ssl_fc_ja4`: an Alcyon-only fetch (T344)

`ssl_fc_ja4` returns the JA4 TLS client fingerprint (`t13d1516h2_8daaf6152771_e5627efa2ab1`),
built from the whole captured ClientHello: GREASE-free sorted cipher and extension lists,
the offered ALPN, and a truncated SHA-256. **HAProxy has no such fetch**: `haproxy -c` refuses
a configuration that uses it (`unknown fetch method 'ssl_fc_ja4'`), so such a configuration
does not run on HAProxy. It gives a sample only when the ClientHello capture exists, that is
`tune.ssl.capture-buffer-size` is above 0 (its value does not matter; 0 or unset gives no
sample, as for the other capture fetches). Only JA4 is implemented, not JA4S/JA4H/JA4X/JA4T or
QUIC (`q`) fingerprints. The JA4 specification is by FoxIO; JA4 (TLS client fingerprinting only)
is under the BSD 3-Clause licence in `LICENSE-JA4` of <https://github.com/FoxIO-LLC/ja4>:
"Copyright (c) 2026 FoxIO. All rights reserved", redistribution with the notice permitted, the
name of FoxIO not to be used to endorse. Alcyon implements the specification text and uses FoxIO's
published test vectors (`crates/alcyon-sample/testdata/ja4_vectors.txt`); no FoxIO code is copied.
Where FoxIO's tools and the specification text differ, the default is the tools; see
`alcyon.ja4-compat` below.

### `alcyon.ja4-compat foxio|spec` (Alcyon-only global keyword; HAProxy refuses it as unknown)

Where FoxIO's published tools and the JA4 specification text disagree, `ssl_fc_ja4` follows the
tools by default (`foxio`), because the fingerprint databases operators compare against are
produced by those tools. `alcyon.ja4-compat spec` follows the specification text. Any other value
is refused at load. The two differences:

* A non-alphanumeric end of the first ALPN value. `foxio`: the character itself, or `9` for a
  byte of 0x80 or more (`0xBA 0xAD` gives `99`; FoxIO's published vector for
  `tls-non-ascii-alpn.pcapng`). `spec`: the first and last hex digit of the value (`bd`; `/x`
  gives `28`).
* No extension to list but signature algorithms present (no real ClientHello: the algorithms
  come in an extension). `foxio`: the third part hashes `_` and the algorithms. `spec`: twelve
  zeros. Only a unit test reaches it.

Of the 72 published vectors in `crates/alcyon-sample/testdata/ja4_vectors.txt` (all FoxIO's values,
all given by `foxio`), only `tls-non-ascii-alpn.pcapng` gives a different string under `spec`.

## `http-request use-service prometheus-exporter` (T368)

Served: `http-request use-service prometheus-exporter [if|unless <cond>]` in a frontend, listen or
backend, as HAProxy's PROMEX does (the shipped reference binary is built without PROMEX; the
oracle here was the same source built with `USE_PROMEX=1`). Any other service name is refused
with HAProxy's message (`'<name>' unknown service name.`). The reply, the families, their types
and label keys, and the query parameters `scope=` (`global`, `frontend`, `backend`, `server`,
`listener`, `resolvers`, `*`, empty), `no-maint`, `desc-labels` and `metrics=a,-b` follow
`addons/promex/service-prometheus.c`; a bad query is its 400.

The numbers come from the CLI's sources: the `haproxy_process_*` families are `show info`
(pools, `Memmax`, connections, `PoolFailed`), the frontend, backend and server families are
`show stat` rows, so a value here is the value there. `Tasks` and `Run_queue` are those of the last
pass of the engine loop (a request rule cannot reach the scheduler).

Left out, because Alcyon does not count them (printing 0 would pass a default for a measurement):

| families | why |
|---|---|
| `haproxy_{frontend,backend,server}_{req,res}_bytes_{in,out}_total` | bytes by direction are not tracked |
| `haproxy_{backend,server}_last_session_seconds` | `lastsess` is not tracked |
| `haproxy_resolver_*` | present once a `resolvers` section is configured (T485); the implicit `default` section (C0241) is built like any other, so its rows appear too |
| `haproxy_frontend_intercepted_requests_total`, `haproxy_{frontend,backend}_http_cache_hint_hits_total` | not tracked |
| `haproxy_backend_agg_server_status`, `_agg_server_check_status`, `_agg_check_status`, `haproxy_server_check_status`, `haproxy_server_agent_*` | per-state check/agent aggregates; Alcyon has no agent checks |

Not done: `extra-counters` is accepted and adds nothing (Alcyon has no stats-module counters: `h1`,
`h2`, `ssl`, ...), and `tcp-request content use-service` stays refused (HAProxy refuses it too,
with another message). With several workers, check columns are those of the worker that answers
the scrape (the same as `show stat`).

A scrape allocates nothing (T369, `tasks/T369-prometheus-scrape-without-allocations.md`): it is
produced a chunk at a time into the session's response buffer, resuming from a cursor, as HAProxy's
applet does, so memory is one buffer whatever the number of servers; `crates/alcyon-rt/tests/promex.rs`
pins 0 allocations including the first scrape. Differences: `http-after-response` rules do not
apply to the reply; a `metrics=` value over 512 bytes decoded, or more than 8 of them, is a 400;
every sample of a family costs a regeneration of the object's `show stat` row, so a scrape of
thousands of servers takes CPU (a few ms per 16 KiB chunk, release build). `scope=global` alone is
the cheap memory-only scrape.

## `abns@` stats sockets across a `-sf` reload (T354, T370)

An abstract name cannot be shared, so a `-sf` successor whose bind finds one in use sends
`SIGTTOU` and the old process lets go of it (`Paused frontend GLOBAL.`); if the successor then
fails to start it sends `SIGTTIN` and the old process binds the name back once (`Resumed frontend
GLOBAL.`). A name something else holds at that moment is reported with HAProxy's two lines
(`Resuming listener: protocol abns_stream: cannot bind UNIX socket (already in use) [abns@NAME].`,
`Some proxies refused to resume, ...`) and tried again on the next `SIGTTIN`, as on HAProxy; neither
polls for it. Two differences:

* HAProxy sends `SIGTTIN` and only then closes its sockets (`src/haproxy.c:2115-2116`), so the old
  process's one bind can race the successor's exit (0 losses in 30 on an idle host; the Alcyon
  equivalent lost 1 in 3 under the gate's load). Alcyon joins its workers, so every socket it bound
  is closed, before it signals.
* `SIGTTOU` pauses every listener on both since T456 (`Paused frontend fe.` for each proxy,
  once a process; TCP frontends and TCP stats sockets refuse connections until `SIGTTIN`). Two
  gaps: QUIC listeners are not paused (HAProxy connects the UDP socket to itself, and its
  connections have sockets of their own; an Alcyon QUIC connection lives on the listening socket,
  which that would cut off), and a listener whose sockets `_getsocks` has handed to a successor
  is only no longer polled, as HAProxy does for an inherited socket.
  A unix socket file is renamed over by the successor on both and is lost to the old process if
  the successor then fails (`Connection refused`, measured on both).

## `dump_all_vars`: variables are listed sorted by name (T364 S4)

`dump_all_vars` prints each variable by its stored type, as HAProxy does (string quoted and escaped, `bin`
as upper-case hex, integer bare, `true`/`false`, address as text, method quoted), and CLI `get var`
prints the stored type name. Within one scope Alcyon lists the variables sorted by name; HAProxy walks its
hash tree, so its order differs between processes (it is seeded per process). A rule must not depend on
the order in either.

## `show quic`: the one-line form, with `-` where quinn-proto has no value (T524)

`show quic [oneline] [all|clo|be]` prints HAProxy's header and one line per connection with its
column widths (measured on 3.5-dev7 with QUIC; `show quic help` is byte for byte HAProxy's, as are the
messages for a bad argument, a bad level and a bad pointer). Differences:

* `in_flight`, `infl_p` and both CIDs print `-`: quinn-proto keeps the bytes and packets in flight and
  the connection IDs private, and a made-up number is worse than none. `lost_p`, the state
  (`HDSHK`, `ESTAB`, `CLOSE`; quinn-proto cannot tell `CLOSE` from `DRAIN`) and both addresses are real.
* The first column is the first eight bytes of the first Initial's destination CID, not a pointer; the
  `[NN]` is the worker (HAProxy's thread), the order is per worker.
* `stream`, `full`, a level list (`tp,sock,pktns,cc,mux`) and a `0x...` connection filter are refused
  with a message naming them. `be` lists nothing (Alcyon has no QUIC to servers). `clo` and `all` show the
  connections quinn-proto still holds closing, which are removed sooner than HAProxy's.
* `show info` has no QUIC field on HAProxy 3.5-dev7 (the field list is identical with and without a
  `quic4@` bind), so Alcyon has none either; the connection counters QUIC feeds are T504's.

## `tune.quic.*` and the QUIC bind keywords (T525)

Implemented, each measured on the QUIC oracle (HAProxy 3.5-dev7-e6f616-55) and tested in
`crates/alcyon-rt/tests/it/quic_knobs.rs` (both h3 paths) and `crates/alcyon-config/tests/it/quic_tune.rs`:
`tune.quic.fe.sec.retry-threshold` (T492), `tune.quic.fe.max-idle-timeout` (transport parameter and
idle close), `tune.quic.fe.stream.max-concurrent` (`initial_max_streams_bidi`),
`tune.quic.fe.stream.max-total` (credit is the smaller of the two; the last allowed request is
answered with a GOAWAY ahead of its response, and the connection is closed with `H3_NO_ERROR` once
that many request streams are done), `tune.quic.listen` (`off`: no UDP socket for
a `quic4@`/`quic6@` bind, its frontend's other binds are served, no message as on HAProxy), and the
bind keyword `quic-force-retry`.

Gaps in what is implemented: a client that opens stream `max-total + 1` while earlier ones are
still in flight gets the credit quinn-proto extends as streams end (HAProxy stops extending at the
total); on the `mux` path that stream is refused with `H3_REQUEST_REJECTED`, and it never cuts an
allowed one short.
`max-concurrent` above 100 still queues at 100 on the `mux` path (`mux_h3::MAX_CONCURRENT`).
The `quic_enabled` fetch still answers `false` whatever `tune.quic.listen` says.

Packets of no connection are answered as HAProxy answers them (T759, fused transport): a Version
Negotiation, a stateless reset (at most `tune.quic.sec.stateless-reset-rate` a second). Only version 1
is spoken and offered; HAProxy also speaks draft 29 and version 2 (RFC 9369). A stateless reset
answers 1-RTT packets only.

Refused at load, the message `'<keyword>' is not supported by Alcyon.` (global) or the bind keyword
refusal (bind): Alcyon has nothing for them to tune (quinn-proto's congestion controller, pacing, GSO
and socket-per-connection are not exposed).

| keyword | HAProxy | why refused |
|---|---|---|
| `tune.quic.fe.cc.cubic-min-losses`, `.cc.hystart`, `.cc.max-frame-loss`, `.cc.max-win-size`, `.cc.reorder-ratio` | congestion-control tuning | quinn-proto's controllers take none of these |
| `tune.quic.fe.sec.glitches-threshold` | close a connection that glitches too much | no QUIC glitch counter |
| `tune.quic.fe.sock-per-conn` | a UDP socket per connection | one socket per bind and worker |
| `tune.quic.fe.stream.data-ratio`, `tune.quic.fe.stream.rxbuf` | stream window sizing | the windows come from `tune.bufsize` (T504) |
| `tune.quic.fe.tx.pacing`, `tune.quic.fe.tx.udp-gso` | pacing, GSO | not switchable |
| `tune.quic.mem.tx-max`, `tune.quic.zero-copy-fwd-send` | memory cap, zero copy | not implemented |
| `tune.quic.be.*` (`cc.*`, `max-idle-timeout`, `sec.glitches-threshold`, `stream.data-ratio`, `stream.max-concurrent`, `stream.rxbuf`, `tx.pacing`, `tx.udp-gso`) | QUIC to servers | no QUIC backend (T461) |
| bind `quic-cc-algo`, `quic-socket` | congestion algorithm, socket mode | refused as before |

## TLS 1.3 early data: `allow-0rtt` (C0357, T686)

`allow-0rtt` works on a TCP `bind ... ssl` as in HAProxy: the same limit (`tune.bufsize` less
`tune.maxrewrite`), the request goes to the server before the handshake is over with
`Early-Data: 1`, the response waits for the client's `Finished`, and `ssl_fc_has_early`,
`ssl_fc_early_rcvd` and the empty `ssl_c_*` fetches agree. What differs:

* **A first flight is accepted once.** HAProxy turns OpenSSL's replay protection off: the same
  bytes sent twice are two requests at the server. Alcyon takes early data only with a session it
  holds in memory and forgets at its first use, so a copy is refused and served, if at all, only
  after a full handshake. Hence such a bind issues no stateless tickets, its sessions do not
  survive a reload or reach another process, and `allow-0rtt` is refused with `tls-tickets`,
  `tls-ticket-keys` or `tune.ssl.cachesize 0`.
* **HTTP/2 and `mode tcp` get early data when the handshake is over**: accepted, but no round
  trip is saved, and neither fetch calls it pending. In HTTP/1 the client must offer ALPN for the
  request to go early, as in HAProxy.
* **`http-request wait-for-handshake` resumes** when the `Finished` comes later than the request.
  HAProxy 3.5-dev holds such a request until `timeout client` (measured). A client that never
  finishes gets the 408 of `timeout client`.
* `tune.bufsize` above 34 kB does not raise the limit past 33792 bytes.
* `allow-0rtt` on a `server` line stays refused.

On a QUIC bind (HTTP/3) it works as in HAProxy 3.5-dev11 too. A client that shows an address token
of an earlier connection, or that answers a Retry, has its request served before its `Finished`,
marked `Early-Data: 1`; without one the request waits for the end of the handshake and is an
ordinary one. What differs, besides the single use above:

* **0-RTT packets that arrive before the `ClientHello` are kept** (at most 32 an endpoint, 2 s) and
  served early. HAProxy drops them, and the client sends them again after the handshake.
* It needs the default transport: with `tune.alcyon.quic-transport quinn` or
  `tune.alcyon.h3-path relay` the keyword is refused at load.
* A client that never finishes its handshake loses the connection after `timeout client`; its
  request held by `wait-for-handshake` never runs.

## `del backend` answers one line (T637, decision D3)

HAProxy 3.5-dev8, and dev10 as well, prints the leftover notices of earlier CLI commands before
its own answer. An example is "Server nb/a is going DOWN for maintenance. ..." followed by
"Backend deleted.". `cli_parse_delete_backend` answers with `cli_umsg` and never calls
`usermsgs_clr` (proxy.c:5511-5545). Alcyon treats this as an upstream defect and answers
"Backend deleted." alone. The probes are in `docs/design/runtime-server-set-2026-11-16.md`,
appendix A.3.

`del backend` (T637 S6a) runs `be_check_for_deletion`'s refusals in HAProxy's order, except
"Only TCP or HTTP proxies can be removed at runtime.": HAProxy 3.5 has no other backend mode
that loads (`mode health` is refused at load, `mode log` is refused by Alcyon), so there is no
backend that would get that answer. A second `del server`, `add server`, or `del backend` issued
while one is in flight waits for it, as in HAProxy, where a change runs with the other threads
isolated.

## `add server` dynamic keywords (T637 S5b / S5d)

`add server <be>/<srv> <addr>[:<port>] [params...]` accepts the subset of HAProxy's `add server`
keywords (`dynamic_ok`) that Alcyon implements (63 keywords: `addr`, `agent-addr`, `agent-check`,
`agent-inter`, `agent-port`, `agent-send`, `alpn`, `backup`, `ca-file`, `check`, `check-alpn`,
`check-proto`, `check-send-proxy`, `check-sni`, `check-ssl`, `check-via-socks4`, `cookie`,
`crl-file`, `crt`, `disabled`, `downinter`, `error-limit`, `fall`, `fastinter`, `force-tlsv12`,
`force-tlsv13`, `id`, `inter`, `maxconn`, `maxqueue`, `no-backup`, `no-check-sni-auto`,
`no-send-proxy`, `no-send-proxy-v2`, `no-sni-auto`, `no-ssl-reuse`, `no-sslv3`, `no-tfo`,
`no-tlsv10`, `no-tlsv11`, `no-tlsv12`, `no-tlsv13`, `observe`, `on-error`, `pool-low-conn`,
`pool-max-conn`, `pool-purge-delay`, `port`, `proto`, `proxy-v2-options`, `rise`, `send-proxy`,
`send-proxy-v2`, `set-proxy-v2-tlv-fmt`, `sni`, `ssl`, `ssl-max-ver`, `ssl-min-ver`, `tfo`,
`track`, `verify`, `verifyhost`, `weight`), and refuses every other HAProxy `add server` keyword
rather than parsing and silently dropping it:

* `from` takes the settings of a `default-server` line, named or not, of any backend, or `none`. It
  refuses `from srv:<a server>` (the line of a server is not kept), a setting an added server cannot
  have on Alcyon (`minconn`, `max-reuse`, `slowstart`, `non-stick`, `redir`, `on-marked-down`,
  `on-marked-up`, `init-state`, ...), each by its name, and a named `default-server` in a `defaults` section does not
  load.
* **Refused (not implemented or no rustls equivalent)**: `allow-0rtt`, `check-pool-conn-name`,
  `check-reuse-pool`, `client-sigalgs`, `force-sslv3`,
  `force-tlsv10`, `force-tlsv11`, `guid`, `hash-key`, `healthcheck`, `http-hardening`,
  `idle-ping`, `init-state`, `ktls`, `minconn`, `no-pha`, `no-renegotiate`, `no-tls-tickets`,
  `npn`, `on-marked-down`, `on-marked-up`, `pha`, `pool-conn-name`, `renegotiate`,
  `send-proxy-v2-ssl`, `send-proxy-v2-ssl-cn`, `shard`, `sigalgs`, `slowstart`, `source`,
  `strict-maxconn`, `tls-tickets`, `usesrc`.
* **Non-dynamic server options** (not in HAProxy's `add server help`, e.g. `socks4`, `resolvers`,
  `enabled`, `tcp-md5sig`, `init-addr`, `resolve-*`, `namespace`, `non-stick`, `redir`, `cc`,
  `tcp-ut`, `log-*`, `max-reuse`, `stick`, `no-check*`, `no-ssl`, `sni-auto`, `ssl-reuse`,
  `no-agent-check`) are refused with `'<kw>' option is not accepted for dynamic server`.

## `maxcomprate` and `set rate-limit http-compression`: refused, no HTTP compression

HAProxy limits the process's compression speed with `global maxcomprate <n>` (in kB/s,
`global.compr_lim`, src/global-t.h) and at run time with `set rate-limit http-compression
global <n>`. Alcyon does not implement HTTP compression -- the proxy `compression` keyword is
itself refused at load -- so there is no rate to limit, and neither is kept in a value nothing
reads:

| | HAProxy | Alcyon |
|---|---|---|
| `global maxcomprate <n>` | caps the process at n kB/s compressed | refused at load: `'maxcomprate' is not supported: Alcyon does not implement HTTP compression.` |
| `set rate-limit http-compression global <n>` | sets `global.compr_lim` at run time | refused: "Alcyon does not implement HTTP compression; 'http-compression' cannot be rate-limited." -- nothing is stored |

The support list a bare `set rate-limit` answers is byte-exact against the oracle's, which still
names `http-compression`; `show info`'s `CompressBpsRateLim` line reads `0` on both.

The sibling limits are enforced: `maxconnrate`, `maxsessrate` and `maxsslrate` at load, and
`set rate-limit connections|sessions|ssl-sessions global` at run time, stop the listeners when
the per-second per-process rate is reached (src/listener.c `limit_global`; the connections wait
in the kernel backlog, nothing is refused); `0` lifts a limit. Measured in
`crates/alcyon-rt/tests/it/rate_limit.rs`. As with HAProxy, the check lives only in the TCP
accept path: a `quic4@`/`quic6@` bind is neither stopped by the limits nor counted against
them (the oracle checks and counts `cps_lim`/`sps_lim`/`ssl_lim` only in src/listener.c).

## `ssl-default-{bind,server}-options`: some words are refused (T655 T0)

Taken are the version words (`ssl-min-ver`, `ssl-max-ver`, `force-tlsvN`, `no-tlsvN`), and for binds
`strict-sni`, `no-strict-sni`, `prefer-client-ciphers` and `tls-tickets` too; any other word is
refused naming it. The oracle accepts all of them.

## Choosing cipher suites and groups (T732; changed by the user 2026-12-26, tradeoff 6.38)

`ciphers`, `ciphersuites`, `curves` and `ecdhe` on `bind` and crt-list lines, `ciphers`,
`ciphersuites` and `curves` on `server` lines (`add server` too), and
`ssl-default-{bind,server}-{ciphers,ciphersuites,curves}` work as in HAProxy: a crt-list line goes
before its bind, a bind or server before the default, `curves` before `ecdhe`, and a default counts
for the lines below it. `ciphers` is an OpenSSL cipher string (aliases, `!`, `-`, `+`, `@STRENGTH`),
and gives Alcyon's suites the order OpenSSL gives them. What differs:

- They choose among what Alcyon has: for TLS 1.2 ECDHE with AES-GCM or ChaCha20-Poly1305, the three
  usual TLS 1.3 suites, and X25519, P-256 and P-384. Anything else a list names is dropped with a
  warning naming it (`add server`, which has no place for one, refuses the line). A list with nothing
  left is refused, where HAProxy serves it with, say, P-521 or `AES128-SHA`.
- Refused, because Alcyon could not do what they ask exactly: `@SECLEVEL=3` and above, `SUITEB...`,
  `PROFILE=...`, and in `curves` the `*`, `-`, `/` and `DEFAULT` of OpenSSL 3.5. `@SECLEVEL=0` to `2`
  are taken: Alcyon's suites and keys always meet level 2, so a lower one does not allow more.
- In TLS 1.2 the group is the first of the client's list that the bind takes, not the first of the
  bind's (rustls). In TLS 1.3 both take the bind's first among the key shares the client sent.
- Without any of these, Alcyon's order puts AES-128 before AES-256, OpenSSL's the other way round.
- `sigalgs`, `client-sigalgs` and their defaults stay refused.
- A crt-list line on a QUIC bind takes no options, these included.

## An idle process: what still wakes it (T659)

HAProxy 3.5-dev11 makes no context switch while idle (nbthread 1, 4 and 16, with a stats socket,
with a `check inter 2s` server: 0 in 10 s). Alcyon used to make about 23 a second per thread: a
poller timeout capped at 100 ms, a watchdog tick every 100 ms and a 20 ms nap in the thread that
supervises the workers. A worker now sleeps in `epoll_wait` until its next timer (no timeout when it
has none), the watchdog monitor parks while every worker sleeps in its poller, and the supervising
thread sleeps until a signal arrives or a worker ends. What is left, each with its rate:

* a pass that worked (an event, a task) is followed by one wakeup within 12 ms, which publishes the
  thread's pool counts for `show pools` (`engine.rs` `idle_poll_cap`); once per burst, not per second;
* the heap trim's timer, every 100 ms for 600 ms after a burst of fresh buffers (`hk::BUF_TRIM`);
* `tune.alcyon.zero-on-free`, once set: every worker wakes every 100 ms to free its quarantine;
* a stopping process: every worker wakes every 100 ms (sessions, `hard-stop-after`);
* under `-W`/`-Ws` the worker polls for its master every second (HAProxy: an event on a pipe), and the
  master process still naps 20 ms in its loop (`bin/alcyon/master.rs`);
* while a reload is in progress, the old process looks at its child every 20 ms;
* a server queue with waiters: every 2 ms (`QueueWait`), as before.

## Bind client certificate verification: webpki vs OpenSSL `X509_V_ERR` (T655 C1a, C1b)

`bind ... ssl verify none|optional|required ca-file <file> [ca-verify-file <file>] [crl-file <file>]
[crt-ignore-err <all|list>] [ca-ignore-err <all|list>] [no-ca-names]` validates client certificate
chains and CRLs exclusively with `rustls-webpki` (`crates/alcyon-tls/src/client_verify.rs`),
keeping the result as OpenSSL `X509_V_ERR_*` codes for `ssl_c_verify`, `ssl_c_err` and
`ssl_c_ca_err`. Because webpki enforces a stricter RFC 5280 profile (X.509 v3 certificates and
v2 CRLs) and defines fewer, coarser error variants than OpenSSL, six operator-visible differences
apply:

* **QUIC binds:** `verify optional`, `verify required`, `ca-verify-file`, `crl-file`,
  `crt-ignore-err` and `ca-ignore-err` are refused at load on `quic4@`/`quic6@` binds
  (`'<kw>' is not supported on QUIC binds yet`); `verify none` and `no-ca-names` (which require no
  verifier) stay accepted.
* **X.509 v1 client certificates:** HAProxy (OpenSSL) accepts X.509 v1 client certificates
  (such as `reg-tests/ssl/certs/client1.pem`); Alcyon refuses them because `rustls-webpki`
  validates X.509 v3 certificates only (`UnsupportedCertVersion`), recording
  `X509_V_ERR_UNSPECIFIED` (1) and sending TLS alert 46 (`certificate_unknown`). Even under
  `crt-ignore-err all`, where `UnsupportedCertVersion` (1) is ignored during
  `VerifyClientIdentity` (`ssl_c_err = 1`), the handshake still fails at `CertificateVerify` with
  alert 46 because `rustls24::crypto::verify_tls1{2,3}_signature` parses the leaf via
  `rustls-webpki`. Issue X.509 v3 client certificates instead.
* **X.509 v1 CRLs:** HAProxy (OpenSSL) accepts v1 CRLs, while `rustls-webpki`
  (`OwnedCertRevocationList::from_der`) requires RFC 5280 v2 CRLs (`UnsupportedCrlVersion`).
  Issue v2 CRLs (e.g. with `crlnumber` enabled in OpenSSL).
* **A CRL for every issuer up to the configured CA:** with an intermediate CA in `ca-file`, HAProxy
  also wants the list of the root that issued the intermediate and refuses the client without it;
  Alcyon stops at the CA it was given.
* **Resumed sessions with `crt-ignore-err` / `ca-ignore-err`:** HAProxy does not resume the session
  of a certificate that did not verify. Alcyon resumes it and verifies the certificate again, so
  `ssl_c_verify`, `ssl_c_err` and `ssl_c_ca_err` are those of a full handshake. A bind with either
  keyword takes no early data (`allow-0rtt` loads and has no effect there).
* **Built-in intermediate distrust list:** `rustls-webpki` 0.104 (`PathBuilder`) rejects any
  chain through the intermediates on its built-in distrust list (eMudhra
  `EM{DV,EV,OV}TLSCAG3{B,C}`), even when the chain ends at a configured CA. HAProxy (OpenSSL) has
  no such list and accepts such a chain if it reaches a configured CA.
* **Not-yet-valid and expired-CRL alerts:** for a certificate with `notBefore` in the future
  (`X509_V_ERR_CERT_NOT_YET_VALID` = 9), rustls sends TLS alert 45 (`certificate_expired`, per
  RFC 8446 §6.2) where OpenSSL sends alert 42 (`bad_certificate`). For an expired CRL
  (`X509_V_ERR_CRL_HAS_EXPIRED` = 12), rustls sends alert 48 (`unknown_ca`) where OpenSSL sends
  alert 45 (`certificate_expired`).
* **Non-relaxable errors under `crt-ignore-err` / `ca-ignore-err`:** `BindClientVerifier` never
  returns `Ok` unless `rustls-webpki` verified a chain to a configured trust anchor on some pass
  or every untrusted-issuer code OpenSSL raises for the chain's shape (`18` self-signed leaf,
  `20` + `21` missing leaf issuer, `19` self-signed intermediate, or `20` missing intermediate
  issuer) is ignored at its OpenSSL depth. Consequently, an ignored error that webpki cannot look
  past (such as disjoint expired leaf and intermediate validity windows, or a trusted certificate
  with `notBefore > notAfter` or invalid signature) fails with alert 48 (`unknown_ca`) unless the
  corresponding untrusted-issuer codes are also ignored (stricter than HAProxy, never more
  permissive).
* **A forged chain that copies a trusted CA's name** (the client signs its leaf with its own key
  under the subject of a CA in `ca-file`, optionally sending that self-made CA): webpki finds the
  trusted CA by name, the signature check fails, and rustls sends alert 51 (`decrypt_error`)
  where OpenSSL sends 48 (`unknown_ca`). Alcyon never accepts such a chain where HAProxy refuses
  it (measured 2026-11-24 over eight ignore lists). Under `crt-ignore-err all ca-ignore-err all`
  both accept, but `ssl_c_verify` can differ: 78 where OpenSSL reports 19 for the leaf sent with
  its self-made CA, and 21 where OpenSSL reports 10 for an expired leaf sent alone. With
  `crt-ignore-err 18,19,20,21` or `ca-ignore-err 19,20` (or `all`), HAProxy accepts some of
  these chains and Alcyon refuses them.
* **webpki → `X509_V_ERR` mapping table:** webpki variants with an exact OpenSSL twin map to
  that code; coarser webpki errors map to the closest OpenSSL code below. Where webpki does not
  expose chain depth (signature, name-constraint, or unknown-future errors), errors default to
  `ssl_c_err` (leaf); validity, `UnknownIssuer`, EKU, intermediate parse errors, and inherently
  CA/CRL errors distinguish `ssl_c_err` (depth 0) from `ssl_c_ca_err` (depth > 0).

| `webpki::Error` | OpenSSL `X509_V_ERR` | Code | Notes |
|---|---|---:|---|
| `CertNotValidYet` | `X509_V_ERR_CERT_NOT_YET_VALID` | 9 | exact twin |
| `CertExpired` | `X509_V_ERR_CERT_HAS_EXPIRED` | 10 | exact twin |
| `InvalidCertValidity` | `X509_V_ERR_CERT_NOT_YET_VALID` / `CERT_HAS_EXPIRED` | 9 / 10 | compares `now` against `notBefore` (9) then `notAfter` (10) as OpenSSL does; fallback `14` if unparseable |
| `CertRevoked` | `X509_V_ERR_CERT_REVOKED` | 23 | exact twin |
| `CrlExpired` | `X509_V_ERR_CRL_HAS_EXPIRED` | 12 | exact twin |
| `UnknownRevocationStatus` | `X509_V_ERR_UNABLE_TO_GET_CRL` | 3 | exact twin |
| `InvalidCrlSignatureForPublicKey` | `X509_V_ERR_CRL_SIGNATURE_FAILURE` | 8 | exact twin |
| `IssuerNotCrlSigner` | `X509_V_ERR_KEYUSAGE_NO_CRL_SIGN` | 35 | exact twin |
| `InvalidSignatureForPublicKey` | `X509_V_ERR_CERT_SIGNATURE_FAILURE` | 7 | exact twin |
| `UnknownIssuer` | `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` / `SELF_SIGNED_CERT_IN_CHAIN` / `UNABLE_TO_GET_ISSUER_CERT_LOCALLY` (+ `UNABLE_TO_VERIFY_LEAF_SIGNATURE`) | 18 / 19 / 20 (+ 21) | exact twin (refined from leaf/chain subject vs issuer; missing leaf issuer requires 20 and 21) |
| `RequiredEkuNotFound` | `X509_V_ERR_INVALID_PURPOSE` | 26 | exact twin |
| `EmptyEkuExtension`, `CaUsedAsEndEntity` | `X509_V_ERR_INVALID_PURPOSE` | 26 | coarse (no dedicated OpenSSL code) |
| `EndEntityUsedAsCa` | `X509_V_ERR_INVALID_CA` | 79 | exact twin |
| `PathLenConstraintViolated` | `X509_V_ERR_PATH_LENGTH_EXCEEDED` | 25 | exact twin |
| `MaximumPathDepthExceeded` | `X509_V_ERR_CERT_CHAIN_TOO_LONG` | 22 | exact twin |
| `MaximumPathBuildCallsExceeded`, `MaximumSignatureChecksExceeded` | `X509_V_ERR_CERT_CHAIN_TOO_LONG` | 22 | coarse (webpki DoS budget; no OpenSSL twin) |
| `NameConstraintViolation` | `X509_V_ERR_PERMITTED_VIOLATION` | 47 | coarse (webpki merges permitted=47 and excluded=48) |
| `InvalidNetworkMaskConstraint`, `MalformedNameConstraint` | `X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX` | 52 | coarse |
| `UnsupportedCriticalExtension` | `X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION` | 34 | exact twin |
| `SignatureAlgorithmMismatch` | `X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH` | 77 | exact twin |
| `UnsupportedSignatureAlgorithm`, `UnsupportedCrlSignatureAlgorithm` | `X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM` | 76 | exact twin |
| `UnsupportedSignatureAlgorithmForPublicKey`, `UnsupportedCrlSignatureAlgorithmForPublicKey` | `X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY` | 78 | near twin |
| `ExtensionValueInvalid`, `MalformedExtensions` | `X509_V_ERR_INVALID_EXTENSION` | 41 | exact/near twin |
| `CertNotValidForName` | `X509_V_ERR_HOSTNAME_MISMATCH` | 62 | exact twin |
| `MalformedDnsIdentifier`, `UnsupportedNameType` | `X509_V_ERR_UNSUPPORTED_NAME_SYNTAX` | 53 | coarse |
| `BadDerTime` | `X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD` | 13 | coarse (OpenSSL splits 13/14) |
| `UnsupportedDeltaCrl`, `UnsupportedRevocationReason` | `X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE` | 45 | coarse (CRL) |
| `UnsupportedIndirectCrl`, `UnsupportedRevocationReasonsPartitioning`, `UnsupportedCrlIssuingDistributionPoint` | `X509_V_ERR_DIFFERENT_CRL_SCOPE` | 44 | coarse (CRL) |
| `UnsupportedCertVersion`, `BadDer`, `TrailingData`, `InvalidSerialNumber`, `InvalidCrlNumber`, `UnsupportedCrlVersion`, `MaximumNameConstraintComparisonsExceeded`, other | `X509_V_ERR_UNSPECIFIED` | 1 | coarse (no OpenSSL twin; v1 certs land here) |

## UNIX domain socket `bind` listeners (T655 U1)

`frontend` and `listen` sections accept `bind unix@<path>`, bare `bind /<path>`,
`bind stream+unix@<path>` and `bind stream+/<path>` (with `${VAR}` expansion) in `mode http`
and `mode tcp`, plaintext and `ssl`, under any `nbthread`, including `-sf` and `-x -sf` reload.

What stays refused at load (compared to HAProxy 3.5-dev11):

* **Abstract and datagram UNIX addresses on `bind`:** `abns@`, `abnsz@`, `uxdg@`, `unix@@`,
  empty `unix@`, and `quic+unix@` / `quic+/` (QUIC over UNIX). Note that HAProxy parses
  `unix@@foo` as a relative path `@foo`; Alcyon refuses it explicitly.
* **UNIX socket ownership and permission keywords on `bind`:** `mode`, `uid`, `gid`, `user`
  and `group` are refused at load (`stats socket` still accepts `mode`). Fresh UNIX bind
  sockets take the process `umask` (`0777 & ~umask`).
* **UNIX `server` addresses:** `server s unix@<path>` and `server s /<path>` remain refused
  until T655 U2.

## `bind ... thread <set> shards <n>|by-thread|by-group`

Both do what they do in HAProxy, with its messages: which threads take a line's connections, and on
how many listening sockets (compared with HAProxy 3.6-dev1 on 176 combinations), and
`tune.listener.default-shards by-process|by-group|by-thread` for all lines. What differs:

- **Without any of them, a TCP `bind` has one socket per thread.** HAProxy opens one per thread group.
  `tune.listener.default-shards by-group` gives its layout.
- **The thread that accepts a connection keeps it.** HAProxy passes connections on to the least loaded
  thread of the socket (`tune.listener.multi-queue`), so with few sockets for many threads its load is
  spread more evenly. With a socket per thread the kernel spreads connections in both.
- **A QUIC `bind` has a socket for each of its threads**, whatever `shards` says; a smaller number on
  the line gives a warning.
- **A reload with `-x` keeps every listening socket** of an address that is still served. When the new
  configuration has fewer shards, HAProxy closes the others, and the connections waiting in them are
  reset.
- `thread` and `shards` on a `stats socket` and in a `log-forward` section are refused (each of these is
  served by one thread); in a `peers` section they have no effect and
  give a warning.

## `server ... shard <n>`: refused outside a `peers` section

HAProxy accepts the keyword on any `server` line and reads it in a `peers` section only, where it
splits the keys of the tables over the peers, as in Alcyon. Elsewhere it changes nothing in HAProxy;
Alcyon's `server` and `default-server` refuse it. Remove it there.

## `mailers` sections and `email-alert`: accepted, and ignored (no Lua mailer)

HAProxy 3.5 dropped the built-in mail sender. A `mailers` section and a proxy's
`email-alert` lines still load, but unless Lua mailers are loaded (`examples/lua/mailers.lua`)
HAProxy sends nothing and says so with a warning at startup. Alcyon has no Lua, so it does the
same thing: the `mailers` section and the `email-alert` keywords are parsed and checked with
HAProxy's exact messages, but no mail is ever sent.

What Alcyon does (all verified against HAProxy 3.5-dev11, `crates/alcyon-rt/tests/it/mailers_email_alert.rs`):

- a `mailers` section is accepted; `mailer <name> <addr>[:<port>]` and `timeout mail <time>` are
  parsed; an unknown keyword in the section, a `mailer` missing its address, a `timeout mail`
  missing its time, a missing section name, and a duplicated section name are all refused at
  load with HAProxy's message;
- `email-alert mailers <name>` (an unknown mailers section is refused with
  `Proxy '<name>': unable to find mailers '<mailers>'.`), `email-alert from`, `email-alert to`,
  `email-alert myhostname` and `email-alert level` (a bad level is refused with
  `unknown log level '<level>' after 'level'`) are accepted in `defaults`, `listen`, `frontend`
  and `backend`;
- an `email-alert` that is not complete (missing `from`, `mailers` or `to`) loads but is
  ignored, with HAProxy's warning
  `'email-alert' will be ignored for <backend> '...' (... requires each of ...)`.
- a `mailers` section that no complete `email-alert` references is dropped with HAProxy's
  warning `Removing incomplete section 'mailers <name>'.`
- a `mailers` section that at least one complete `email-alert` references is **not** dropped;
  instead, when the process starts (not under `-c`), Alcyon prints
  `mailers '<name>' is referenced on at least one proxy but Lua mailers are not configured so
  the setting will be ignored. Use 'examples/lua/mailers.lua' file for basic mailers support.`
  (the same warning HAProxy prints).

## `ssl-load-extra-files`: `.sctl` and `.ocsp` files are not loaded

HAProxy looks for `<crt>.sctl` (a Signed Certificate Timestamp list it sends in the handshake)
and `<crt>.ocsp` (an OCSP response it staples, with `<crt>.issuer` to check it) next to each
`crt`, unless `ssl-load-extra-files` leaves them out. Alcyon sends no SCT list and staples no
OCSP response. It accepts the keyword values `sctl`, `ocsp` and `issuer`, and when such a file is
present, it loads the certificate without it and warns:

    [WARNING]  (<pid>) : '<crt>.ocsp' is present but not loaded: Alcyon does not send OCSP responses.

(`.sctl` the same, "Signed Certificate Timestamp lists"). The file name follows
`ssl-load-extra-del-ext` as the `.key` lookup does. A file HAProxy cannot parse is an error
there (`.sctl`) or a warning (`.ocsp`); Alcyon does not read it at all. To silence the warning,
remove the file or list only what is used (`ssl-load-extra-files key`).

## Stricter than HAProxy on TLS keys and tokens (kept for now, to be revisited)

Four places refuse what HAProxy accepts. The user kept them on 2026-12-23 and may change them later;
the details are in the sections named.

| What | HAProxy | Alcyon | Section |
|---|---|---|---|
| `ssl_fc_session_key`, `ssl_fc_client_random` | answered always | refused at load without `tune.ssl.keylog on` (the most doubtful of the four) | `tune.ssl.keylog` |
| the cost of an encrypted private key | no limit on PBKDF2 iterations, scrypt within 32 MiB | at most 10,000,000 iterations, scrypt `N * r * p` at most 2^24 within 32 MiB | Passphrase-protected private keys |
| `set ssl crypto-provider` (Alcyon only) with an encrypted key on disk | no such command | refused, the provider is unchanged | Passphrase-protected private keys |
| JWE decryption with RSA or P-521 | supported | refused, or no sample for a key known only at run time | JWE decryption |

## `do-ocsp-request`: the responder is not asked (C0385)

HAProxy asks the OCSP responder named in the client's certificate and sets the `status-var` to
`good`, `revoked` or `unknown`. **Alcyon does not contact it: such a certificate always gets
`unknown` with reason 8, even when it is revoked**, so a rule that denies on `revoked` denies
nobody. Alcyon warns about this at load. To refuse what was not checked, deny unless the status
is `good`. No client certificate, or one that names no responder, gives `inapplicable`, as in
HAProxy.

## Passphrase-protected private keys and `ssl-passphrase-cmd` (C0370, C0360)

The keyword works as in HAProxy: the command gets the file as its first argument, what it prints is
the passphrase byte for byte, and it runs once per passphrase, at load. What differs:

- **Nothing is decrypted at runtime.** For an encrypted key given to `set ssl cert`, HAProxy tries
  to run the command (which its fork protection prevents, without `insecure-fork-wanted`: `could not
  fork`) and then holds the certificate without its key. Alcyon would have to run it from a thread that serves traffic, and to keep the passphrases, which
  it wipes once the configuration is loaded. `set ssl cert` refuses such a payload
  (`passphrase-protected private keys can only be loaded with the configuration`), `add server ...
  crt` finds no key, and `set ssl crypto-provider`, which reads the certificate files again, leaves
  the provider unchanged when one holds an encrypted key: set `tune.alcyon.crypto-provider` and
  reload instead.
- **Two keys with different passphrases load.** HAProxy (3.5-dev11, 3.6-dev1) spins for ever on the
  second: it tries the cached passphrase, then reads on from where that left the file instead of
  from its start, and never gets to the command.
- **Schemes.** PBES2 (PBKDF2 or scrypt; AES-CBC or DES-EDE3-CBC) and the legacy `DEK-Info` format
  with the same ciphers. PBES1 (`openssl pkcs8 -v1`), which OpenSSL still reads, is refused with
  `cannot decrypt the private key in '<file>': unsupported scheme PBE-SHA1-3DES.` before the command
  is run. `openssl pkcs8 -topk8 -v2 aes-256-cbc` converts such a key.
- **The cost a file may ask for is limited**: 10,000,000 PBKDF2 iterations (OpenSSL: no limit, 2048
  by default) and a scrypt `N * r * p` of 2^24 (OpenSSL: no limit) within 32 MiB (OpenSSL's limit
  too). Over it the key is refused with the reason.
- **A command killed by a signal has failed** (`external tool error (137)` for `SIGKILL`); HAProxy
  uses what it had printed.

## `tune.ssl.maxrecord`: the record size is a fixed cap, and not exact on TLS 1.2

HAProxy starts a connection with small records and grows them up to `tune.ssl.maxrecord` once the
connection streams (with `tune.ssl.hard-maxrecord` as the hard cap). Alcyon has no streaming
stage: `tune.ssl.maxrecord` (and `tune.ssl.hard-maxrecord`) caps every record from the first one.
The cap is set through the record size on the wire, which is exact for TLS 1.3. On TLS 1.2 the
plaintext of a record can be 2 bytes under the limit (AES-GCM, whose records carry an explicit
nonce) or 1 byte over it (ChaCha20-Poly1305). A limit of 1 to 9 gives records of 10 bytes, the
smallest rustls makes.

## `tune.ssl.keylog`: the front connection only

`tune.ssl.keylog on` gives the seven `ssl_fc_*_secret*` fetches the front connection's TLS 1.3
secrets, as HAProxy does; off, the default, they load and give no sample. These secrets decrypt
the connection: whoever can read the log or header they are written to can read its traffic.

- `ssl_fc_client_early_traffic_secret` and `ssl_fc_early_exporter_secret` never give a sample:
  the early secrets are not kept, also with `allow-0rtt`.
- An HTTP/3 connection gives them too (T686), but not with `tune.alcyon.h3-path relay`.
- The `ssl_bc_*` fetches of the same names (towards the server) are refused.
- **`ssl_fc_session_key` and `ssl_fc_client_random` are refused at load without
  `tune.ssl.keylog on`**, where HAProxy answers them. The session key decrypts the connection,
  so it takes the operator's explicit setting; the random comes to Alcyon with the key log only.
- `ssl_fc_session_key` gives no sample on TLS 1.3, where HAProxy gives 48 bytes that are not in
  a key log and decrypt nothing by themselves. `HAPROXY_KEYLOG_FC_LOG_FMT` works as a
  `log-format` on TLS 1.2 and 1.3; its first line has no key on TLS 1.3.
- `ssl_fc_session_id`, `ssl_fc_unique_id` and `ssl_fc_server_random` are refused: rustls does
  not give them to the application.

## `stats-file`: only some counters are preloaded (STATSFILE-LOAD, until C0197)

HAProxy preloads every generic counter column its `dump stats-file` writes (about 40 per
row: `dreq`, `ereq`, `eresp`, `wretr`, `wredis`, `srv_abrt`, `comp_*`, `conn_tot`, `intercepted`,
`dcon`, `dses`, `wrew`, `connect`, `reuse`, `cache_*`, `eint`, `h1/h2/h3sess`, `h1/h2/h3req`,
`req_other`, `reqbin`/`reqbout`/`resbin`/`resbout` and others). Its `bin`/`bout` come from
`reqbin`/`resbin`, and a frontend's `req_tot` is `h1req + h2req + h3req + req_other`.

Alcyon preloads `stot`, `bin`, `bout`, `hrsp_*`, `lbtot`, `econ` and `cli_abrt`. The other
columns are skipped without a warning and start at 0. Case C0197-STATSFILE-COLS wires them.

## `balance random`: a full server is not drawn (T704)

A backend without a `balance` line draws one server at random by weight, as HAProxy since 3.3;
`balance random` draws two different ones and takes the less loaded. When the server drawn is at its
`maxconn`, HAProxy queues the request although another server may be free; Alcyon draws only among
the servers with a free slot, and queues when there is none.

## `option allbackups` is refused with `balance source` and `balance uri` (ALLBKRR)

With `option allbackups` (in the backend, or inherited from `defaults`), HAProxy balances over
all usable backups when no active server is usable, using the backend's algorithm and the
backups' weights. Alcyon does this for `roundrobin`, `static-rr`, `leastconn`, `first` and
`random` (which is also what a backend without a `balance` line uses). With `source` or `uri` the
configuration is refused at load with "'option allbackups' on proxy '<name>' is only implemented
for 'balance roundrobin', 'static-rr', 'leastconn', 'first' and 'random' in Alcyon", because the
option would be accepted and traffic would still go to the first backup only.

## JWE decryption (`jwt_decrypt_secret`, `jwt_decrypt_jwk`, `jwt_decrypt_cert`): no RSA, no P-521 (C0351-C0353)

A token (RFC 7516, Compact Serialization) is decrypted with these algorithms, as on HAProxy:

- `alg`: `dir`, `A128KW`, `A192KW`, `A256KW`, `A128GCMKW`, `A192GCMKW`, `A256GCMKW`, `ECDH-ES`,
  `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`;
- `enc`: `A128GCM`, `A192GCM`, `A256GCM`, `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`.

What HAProxy decrypts and Alcyon does not:

- **RSA** (`RSA-OAEP`, `RSA-OAEP-256`, and `RSA1_5`, which HAProxy has disabled by default). A
  proxy that decrypts whatever a client sends is the case where a private-key operation whose time
  depends on its input gives the plain text away (Marvin, RUSTSEC-2023-0071, for the `rsa`
  crate), and Alcyon has no constant-time RSA decryption to use instead. A literal `RSA` JWK is
  refused at load: `RSA keys are not implemented by Alcyon (only 'oct' and 'EC' keys are)`. So is a
  literal certificate with an RSA key: `unusable certificate <name> (RSA private keys are not
  implemented by Alcyon, only EC ones on P-256 and P-384 are)`.
- **P-521** keys: the vendored ring has P-256 and P-384 only (as for `ES512` in
  `jwt_verify_cert`). A literal one is refused at load: `the EC curve P-521 is not implemented by
  Alcyon (only P-256 and P-384 are)`, and for a certificate `its private key is not an EC one on
  P-256 or P-384, the only ones implemented by Alcyon`.

A key that comes from a variable, and the algorithm a token names, are only known at request time:
there, an RSA or P-521 one gives no sample, as any token that cannot be decrypted does. The same goes
for `jwt.decrypt_alg_list` (global): it takes the RSA names, and they still decrypt nothing.

A CBC token whose IV is longer than 16 bytes is refused; HAProxy uses the first 16.

`jwt_decrypt_cert` takes the name of a `crt-store` entry loaded with `jwt on`:

- **`jwt off` means off.** On HAProxy 3.6-dev1 a certificate loaded with `jwt off` is accepted by
  the converter, as with `jwt on` (measured with `-c`). Alcyon refuses the converter: `unusable
  certificate <name> (missing private key or "jwt" option not set to "on")`.
- HAProxy reads the configuration in order, and a `crt-store` that comes after the rule is unknown
  to it. Alcyon finds the certificate wherever it is.
- The option is read on a `crt-store` `load` line only, not in a `crt-list`.

## `peers` sections: what is not there, and what is done differently (T681)

Tables are exchanged with HAProxy (checked against 3.6-dev1) and with Alcyon, both ways: at the
start, live, and after either side restarts. The protocol is HAProxy's, 2.1 and 2.0.

Refused at load, by name: `socks4`, `accept-netscaler-cip`, a range of ports for `source`,
what no `bind` or `server` line of Alcyon has (`namespace`, `interface` after `source`, `shards`, `thread`,
`expose-fd`, `idle-ping`, `label`, `level`, `severity-output` on a `bind`), and unix or other addresses than
`<ip>:<port>`.

- **Options without effect** load with a warning that says so. In HAProxy they do nothing on a peer either,
  mostly silently: on a server `weight`, `maxconn`, `backup`, `disabled`, `inter`, `cookie` and the like, on a
  `bind` `name`, `id`, `nice`, `mode` and the like. `maxconn` on a `bind` is one of them in Alcyon only.
- **`log`** is checked and loads with a warning: nothing is logged there. HAProxy accepts it silently, and
  sent nothing to it for a refused hello, a session taken over, a peer that left and a stop.
- **`accept-proxy`**: a PROXY header that arrives in several pieces is waited for. HAProxy resets it.
- **TLS** is that of a proxy's `bind` and `server` lines, with what this document says of those: the
  certificates, `verify`, `ca-file`, client certificates, versions and the global defaults. A constant
  `sni` is sent and checked; one that reads a request finds none. On a reload the old process connects
  to the section's own address as the line of the local peer says: with `ssl` on `bind` that line needs `ssl`
  too, and both programs warn when only one has it. With `accept-proxy` the old process sends a PROXY
  header first (`PROXY UNKNOWN`), and the tables survive. HAProxy sends none: its new process
  refuses the connection, and a HAProxy without other peers loses its tables on such a reload.
- **Reload.** The process that takes over (`-sf`, `-st`, or a reload through the master) is taught by the
  one it replaces, as in HAProxy, and either of the two may be HAProxy. An old process that does not know
  everything itself says so, and the new one then asks the other peers too; HAProxy's teaches nothing
  in that case.
- **Lanes** (Alcyon only, off by default). With `tune.alcyon.peers-lanes <n>` (1 to 32) in `global`, two
  Alcyon that both have it share the tables over up to `n` connections at once, each with a thread at both
  ends; the smaller number counts. The same goes for a reload. The hello says so after the process ids, where
  HAProxy does not look: with HAProxy, or an Alcyon without the setting, there is one session as ever.
  When one connection breaks all are made anew, and when the further ones cannot be made (a firewall that
  counts them) the next session does without. `show peers` tells `lanes=<n>` and adds the counters up.
- **`resolvers` on a remote peer** (Alcyon only; T684). HAProxy looks the name of a peer up once, at the
  start, and ignores `resolvers` and `init-addr` with a warning: a pod that comes back with another address is
  lost until a reload. In Alcyon `resolvers <id>` on a remote `peer` or `server` line whose address is a name,
  or on the section's `default-server`, has the resolvers section look it up all the time, as for a server
  (A and AAAA, every `timeout resolve`; `resolve-prefer`, `resolve-net`, `resolve-opts allow-dup-ip` and `hold
  obsolete` as there; two peers with one name get two of its addresses). Without `resolvers`, with an IP
  address, or on the local peer everything is as in HAProxy, the warning too.
  - *At the start* `init-addr` counts, by default `libc,none`: a name that nobody has yet is waited for, with a
    notice. `init-addr libc` alone refuses to start, as for a server. `last` finds nothing, and says so.
  - *Another address*: a session that Alcyon had opened to the one before ends, all lanes of it, and the next
    one is opened at once, whatever was left of the 5 seconds between two tries. A session never ends by itself
    while both sides live, so it would stay with the wrong process for good; what was sent and not confirmed is
    sent again. A session that the peer opened stays: a new pod may connect sooner than the DNS names it, and
    where a connection comes from may not be where the peer listens.
  - *No answer, `REFUSED`, `SERVFAIL`, an empty answer*: nothing changes, and the last address is tried
    for as long as that lasts; `hold timeout`, `refused` and `other` do not matter for a peer. *No such name* for
    longer than `hold nx`, or no address left for this peer: the session goes on, but no new one is
    opened until there is an address. `show peers` shows `addr=-:<port>` and `reconnect=<NEVER>`.
  - The resolvers use no search domains (nor do HAProxy's), libc does: write the full name
    (`haproxy-0.haproxy.default.svc.cluster.local`), or it is found at the start and lost after `hold nx`. Two
    processes at work under one name take the session from each other, as in HAProxy.
  - An SRV name is refused (it is for `peer-template`), and so is an unknown resolvers section. Each change is
    said on stderr.
- **`peer-template <max> <SRV name> resolvers <id> [options of a server line]`** (Alcyon only; T684). The SRV
  records of a name are the remote peers, so all processes have one configuration, and peers come and go with
  the records. HAProxy knows neither this nor `server-template` in a `peers` section ("unknown keyword").
  Once in a section, and only with a `bind` line; `<max>` is 1 to 64. Design:
  `docs/design/peers-from-dns-2026-12-23.md`.
  - *Names*: a peer has the first label of its record's target as its name (the pod's name in a StatefulSet), in
    lower case, and the record's port. The local name takes no part, and a `peer` or `server` line wins over a record of
    the same name: a stock HAProxy takes part by such a line.
  - *Out of the records is not gone*: a session goes on until it ends by itself, and is then not opened again.
    With no answer or an error everything stays as it is; "no such name" for `hold nx` empties the list.
  - *More peers than `<max>`*: the rest waits, with a message on stderr, until a peer that is out of the records has
    no session any more.
  - *TLS*: with `verify required` the certificate is checked against the target of the record, unless the line
    has `sni` or `verifyhost`. Without `ssl` and `verify required` there is a warning: whoever controls the DNS
    answers then gets the tables.
  - *At the start* a process waits up to 5 seconds from the first answer, or 30 without one, for a peer to
    learn from.
  - `shard` is refused. In Kubernetes the service needs `publishNotReadyAddresses: true`.
- **A peer that refuses is tried again.** After most refusals (`300`, `501` to `504`) HAProxy does not
  connect again by itself. Alcyon does, every 5 seconds: a peer whose configuration is fixed joins
  without a restart of the others.
- **A silent peer is dropped** after 5 to 10 seconds without a message, also while there are
  updates to send to it.
- **`shards` below 1** is refused. HAProxy refuses 0, but loads a negative number and then ignores
  every `shard`, with a warning. A `shard` that is 0 or not a number shares nothing out, in both; Alcyon says so
  with a warning.
- **`show peers`** has HAProxy's words without its addresses, flags and task counts, and adds `resync=`
  and `teach_state=`. `show peers dict` is accepted and does not show the dictionary, the server keys named in the session.
- **`server_key` of two servers with one address** (`srvkey addr`): both find the first of them, which is the
  first in the configuration in Alcyon and the first that took the address in HAProxy. When that one gets
  another address, HAProxy 3.6-dev1 does not find the one that is left, and goes by the id; Alcyon finds it.
- **The last value sent wins**, as the protocol has it: two nodes that count one key at the same moment, or
  a node that counts while another one teaches it, keep the value that arrives last. So a node that starts
  again under load and is taught by a node other than the one that counts may keep an older value until the key
  changes again: 779 of 273,000 keys in one run of three HAProxy at 20,000 requests per second, about 1,200 of
  284,000 with Alcyon (`tools/measure/peers/soak.py`).
- **An older copy does not shorten an entry's life.** The entry keeps the later of the two expiries. HAProxy
  shows the earlier one in `show table`, but finds the entry until the time it was first due.
- Keys of `type string` that are not UTF-8 are learned with the invalid bytes replaced. Keys of `type
  integer` are 32 bits wide in the protocol: two that differ above that are one key for the others.

## Connection gauges of a server (T667)

`srv_icur`, `idle_conn_cur`, `safe_conn_cur`, `used_conn_cur`, `need_conn_est` and `priv_idle_cur`
(`show stat`, the Prometheus exporter), and `used_cur`, `used_max`, `need_est`, `idle_sess`,
`unsafe_nb`, `safe_nb`, `idle_cur` and `idle_per_thr` (`show servers conn`), count what HAProxy's
count, measured on 3.6-dev1. They differ where Alcyon keeps its connections in another way:

- A connection that waits up to 100 ms on its session for the client's next request, before it
  goes to the pool, is counted as idle (safe or not), as HAProxy has it in its list by then.
- An HTTP/2 server connection carries one stream at a time in Alcyon: three concurrent requests
  are 3 in `used_conn_cur`, 1 in HAProxy under `http-reuse aggressive` or `always`.
- `used_conn_cur` is 0 for a TCP backend and under `http-reuse never`, as in HAProxy;
  `need_conn_est` is then 0 too, where HAProxy says 1 after the first connection.
- A request that waits to retry a refused connection is in `used_conn_cur`; not in HAProxy.
- The peak in use is noted when a connection is released, not when it is taken: after one of
  three clients aborts, `need_conn_est` may say 2 where HAProxy says 3. Health checks are not in it.
- Connections held by sessions are published every 10 ms, so a gauge may be some 20 ms old.

## Threads, thread groups and CPUs (T736)

`nbthread`, `thread-groups`, `thread-group`, `max-threads-per-group`, `thread-hard-limit`, `cpu-map`,
`cpu-policy`, `cpu-affinity`, `cpu-set`, `numa-cpu-mapping` and the option `-dc` do what they do in
HAProxy 3.6-dev1, down to which CPUs each thread is bound to: compared on 32 machine layouts with
about 240 configurations each. As in HAProxy, **threads are bound to CPUs by default** (`cpu-policy
performance`, one thread group per L3 cache), and `cpu-policy none` turns that off. For
`bind ... thread` and `shards` see their own section.

What is different, on purpose:

- **A container with a CPU quota.** HAProxy starts one thread for every CPU it sees, 64 threads for
  two CPUs' worth of time. Without `nbthread`, Alcyon starts as many threads as the quota is worth and
  binds none of them; otherwise every container of a host would take the same first CPUs.
- **`cpu-affinity per-thread`** gives each thread its own CPU, as documented. HAProxy 3.6-dev1 puts all
  the threads of a group on the group's first CPU.
- **`cpu-policy first-usable-node`** respects `cpu-affinity`. HAProxy 3.6-dev1 ignores it, loses a CPU
  with `per-thread` and stops with `per-ccx`.
- **Threads that may use every online CPU** are left as the system started them. HAProxy 3.6-dev1 lists
  the online CPUs for them, so its threads stay off a CPU that is switched on later.
- **`threads-per-core 1` with `cpu-affinity per-ccx`** spreads a group's threads over all its caches.
  HAProxy 3.6-dev1 puts them all on the first one.
- **CPUs without an L3 next to CPUs with one** are left out of the groups made per cache. HAProxy
  3.6-dev1 counts them in and starts more threads than it has CPUs for.
- **A second `thread-group` line for the same group** replaces the first one entirely. HAProxy 3.6-dev1
  drops the earlier threads starting one too low.

The thread groups only decide where threads run: Alcyon shares nothing per group.

## Server connections that belong to one client (T763, T764)

Under `http-reuse never`, and once a server has answered 401 or 407 with an NTLM or Negotiate
challenge, a server connection serves its client only, as in HAProxy: the client's session keeps one
or more for every server it has used, `max-session-srv-conns` idle ones at most (default 5), and they
end with it. HTTP/2 and HTTP/3 clients too.

## FreeBSD, OpenBSD and macOS (T737, T767)

A keyword the system has nothing behind is refused at load, where HAProxy ignores or refuses it
(`parser/platform.rs`):

- All three: `abns@`, `abnsz@`, `tcp-ut`, `tcp-md5sig`, `tcp-ss`, `interface`, server `tfo`,
  `tune.notsent-lowat.*`.
- OpenBSD also: bind `tfo`, `defer-accept`, `cc`, `v4v6` (no IPv6 socket there takes IPv4
  connections; HAProxy accepts the word and listens on IPv6 only), server `cc`, and the counts and
  times of `clitcpka-*` and `srvtcpka-*`.
- macOS also: bind `tfo`, `defer-accept`, `cc`, `transparent`, server `cc`, and the actions
  `set-fc-mark`, `set-bc-mark`, `set-mark` (as HAProxy, which has no socket mark there).

As HAProxy there: a UNIX socket path has 93 bytes at most (97 on Linux); `silent-drop` lowers the
TTL; `is_local` is 0; a client that resets its connection before it is accepted leaves no log line.

Alcyon only:

- OpenBSD and macOS spread the TCP connections by one shared listener that every thread polls, as HAProxy
  does. FreeBSD gives each thread its own socket in an `SO_REUSEPORT_LB` group.
- OpenBSD and macOS do not spread datagrams over sockets: Alcyon hands a QUIC connection to a thread by a
  keyed hash. The quinn mode of QUIC runs on one worker there.
- macOS: a hard limit on open files above `kern.maxfilesperproc` counts as that value when
  `maxconn` is computed.
- No `MSG_MORE`: `filter bwlim-*` and split heads may leave in more, smaller segments.
- Under a data limit (`ulimit -d`) too low for the configuration the start aborts; on Linux it is
  refused with a message.

## `option redispatch`: requests waiting for a server that goes away

A request assigned to a server (cookie, `use-server`, a hash) that waits for its `maxconn` leaves the
queue when the server is put in maintenance, or, with `option redispatch` and without `option persist`,
in drain. Both proxies do this; what they do next differs with `option redispatch`:

| | without `option redispatch` | with it |
|---|---|---|
| HAProxy 3.6-dev1 | another server | the same server at once, past its `maxconn` |
| Alcyon | another server | another server |

HAProxy's documentation of `option redispatch` describes what Alcyon does.

## `http-request early-hint` before a `return` of nearly a buffer

Kept on purpose: the client gets the answer the configuration asks for.

HAProxy builds the final answer in the buffer the `103` still occupies, and answers 500 when it no
longer fits; Alcyon sends the answer. Measured with a hint of about 200 bytes and the default
`tune.bufsize`, the same over HTTP/1.1 and HTTP/2: up to 15,700 bytes of body both answer 200; at
16,000, 16,100 and 16,229 HAProxy answers 500 and Alcyon 200. Without the hint both answer 200 to all
of them.
