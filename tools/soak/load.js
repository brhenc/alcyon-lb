// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// Soak load: light, constant. Usage: node load.js URL CLIENTS DELAY_MS OUTFILE [sticky]
// CLIENTS loops, DELAY_MS between requests each; 1 request in 10 on a fresh connection.
// Every 30 s appends one JSON line: counts per status (ERR = connect/reset/timeout), latency
// p50/p99/max in ms. "sticky": each client keeps the SRV cookie and counts server moves.
const http = require('http');
const fs = require('fs');
const [url, nc, delay, outf, mode] = [process.argv[2], +process.argv[3], +process.argv[4], process.argv[5], process.argv[6]];
const agent = new http.Agent({ keepAlive: true, maxSockets: nc });
let codes = {}, lat = [], moved = 0;
function flush() {
  lat.sort((a, b) => a - b);
  const q = (p) => lat.length ? lat[Math.min(lat.length - 1, Math.floor(p * lat.length))] : null;
  fs.appendFileSync(outf, JSON.stringify({ t: Date.now(), codes, p50: q(0.5), p99: q(0.99),
    max: lat.length ? lat[lat.length - 1] : null, moved }) + '\n');
  codes = {}; lat = []; moved = 0;
}
setInterval(flush, 30000);
process.on('SIGTERM', () => { flush(); process.exit(0); });
let seq = 0;
function client(state) {
  const t0 = Date.now();
  const fresh = (seq++ % 10) === 0;
  const headers = {};
  if (state.cookie) headers.cookie = state.cookie;
  const path = (seq % 4) ? '/' : '/item/' + (seq % 1000) + '?q=' + seq;
  const req = http.get(url + path.slice(1), { agent: fresh ? false : agent, timeout: 5000, headers }, (res) => {
    res.resume();
    res.on('end', () => {
      codes[res.statusCode] = (codes[res.statusCode] || 0) + 1;
      lat.push(Date.now() - t0);
      if (mode === 'sticky') {
        const sc = res.headers['set-cookie'];
        if (sc) state.cookie = sc[0].split(';')[0];
        const srv = res.headers['x-srv'];
        if (state.srv && srv && srv !== state.srv) moved++;
        if (srv) state.srv = srv;
      }
      setTimeout(() => client(state), delay);
    });
  });
  req.on('timeout', () => req.destroy(new Error('timeout')));
  req.once('error', () => { codes.ERR = (codes.ERR || 0) + 1; setTimeout(() => client(state), delay); });
}
for (let i = 0; i < nc; i++) client({});
