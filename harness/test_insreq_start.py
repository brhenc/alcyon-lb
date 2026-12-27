#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
"""insreq.sh when the proxy cannot take its port: another program took it between the moment the
script chose it and the proxy's bind. It used to count a dead process (0 instructions).

Run:  python3 -m unittest harness/test_insreq_start.py
"""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LISTEN = ("import socket,sys,time;s=socket.socket();s.setsockopt(1,2,1);"
          "s.bind(('127.0.0.1',int(sys.argv[1])));s.listen();time.sleep(30)")


@unittest.skipUnless(shutil.which("perf") and shutil.which("ss"), "needs perf and ss")
class InsreqStart(unittest.TestCase):
    def run_it(self, failures):
        """Runs one round against a proxy that dies `failures` times before it listens."""
        with tempfile.TemporaryDirectory() as d:
            def script(name, text):
                p = os.path.join(d, name)
                with open(p, "w") as f:
                    f.write("#!/bin/bash\n" + text)
                os.chmod(p, 0o755)
                return p
            bench = script("bench", f'[ "$1" = backend ] && exec python3 -c "{LISTEN}" "$2"\nexit 0\n')
            proxy = script("proxy", f'echo x >> {d}/starts\n[ $(wc -l < {d}/starts) -gt {failures} ] || '
                                    f'{{ echo "cannot bind"; exit 1; }}\nexec python3 -c "{LISTEN}" $(cat "$2")\n')
            body = os.path.join(d, "s.body")
            with open(body, "w") as f:
                f.write("@FE@\n")
            cpu = str(min(os.sched_getaffinity(0)))
            env = dict(os.environ, MEASURE_BENCH=bench, ALCYON_MEASURE_SLOT="test", ALCYON_MEASURE_CPUS=f"{cpu},{cpu},{cpu}")
            r = subprocess.run([os.path.join(ROOT, "tools/measure/insreq.sh"), "t", proxy, body, "mb50", "10", "1",
                                os.path.join(d, "out")], env=env, capture_output=True, text=True, timeout=60)
            with open(os.path.join(d, "starts")) as f:
                return r, len(f.readlines())

    def test_a_proxy_that_lost_its_port_is_started_again(self):
        r, starts = self.run_it(1)
        self.assertEqual((r.returncode, starts), (0, 2), r.stdout + r.stderr)
        self.assertIn("t done", r.stdout)

    def test_a_proxy_that_never_starts_is_an_error(self):
        r, _ = self.run_it(99)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("the proxy did not start", r.stderr)
        self.assertIn("cannot bind", r.stderr)
        self.assertNotIn("round 1", r.stdout)


if __name__ == "__main__":
    unittest.main()
