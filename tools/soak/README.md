# M1 soak kit

Runs Alcyon and HAProxy side by side for days, under the same configuration and the same light
load, and reports memory growth, file descriptors, deaths and error counts for each.

- `proxy.cfg`: one configuration for both proxies. It has three node.js servers behind a
  roundrobin backend and a cookie backend, with HTTP checks. `soak.sh` fills in the ports and
  the stats socket.
- `app.js`: the node.js server. `load.js`: the client load (about 150-200 req/s per proxy, with
  1 request in 10 on a fresh connection, and a sticky client that counts server moves).
- `sample.py`: samples RSS, fds, threads and `show stat`/`show info` every `SAMPLE_S` seconds.
- `soak.sh start | stop | status`: starts both sets. Every `CYCLE_S` seconds it restarts one node
  in both sets at the same moment.
- `report.py run`: summarises the samples. RSS growth after a one-hour warm-up over 5% is
  flagged.

Setup: copy this directory to the soak host, put the Alcyon binary at `bin/alcyon` (or set
`ALCYON_BIN`), and set `HAPROXY_BIN` if the oracle is not at `~/reference/haproxy/haproxy`.
It needs `node` and `python3`. Run state goes to `run/` (or `$RUN`).

    ./soak.sh start
    ./soak.sh status && python3 report.py run
    ./soak.sh stop

A soak in progress is never restarted to pick up new code. Start a new run instead.
