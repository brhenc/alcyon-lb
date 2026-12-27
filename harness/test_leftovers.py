# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""harness/leftovers.py (T765): a planted leftover proxy makes the check fail."""
import io
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import covercheck  # noqa: E402
import leftovers  # noqa: E402
import ports  # noqa: E402
import suite  # noqa: E402

# A process that looks like a proxy to `ps`: argv[0] `haproxy`, its configuration after `-f`.
# `$1` is that configuration; `$2`, when given, is what the shell runs meanwhile.
FAKE = 'exec -a haproxy bash -c "${2:-sleep 60}; :" haproxy -f "$1"'


class Planted(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(prefix="leftover-")
        self.groups: list[int] = []

    def tearDown(self):
        # Only the process groups this test started.
        for g in self.groups:
            try:
                os.killpg(g, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.dir.cleanup()

    def config(self, text: str) -> str:
        path = os.path.join(self.dir.name, f"{len(self.groups)}.cfg")
        with open(path, "w") as f:
            f.write(text)
        return path

    def plant(self, config: str, orphan: bool = True, script: str = "") -> int:
        """The pid of a fake proxy; an orphan's starter has exited, as a killed test binary's."""
        start = f"bash -c '{FAKE}' _ \"$1\" \"$2\" >/dev/null 2>&1 & echo $!"
        if not orphan:
            start += "; wait"
        p = subprocess.Popen(["bash", "-c", start, "_", config, script], stdout=subprocess.PIPE,
                             start_new_session=True, text=True)
        self.groups.append(p.pid)
        pid = int(p.stdout.readline())
        p.stdout.close()
        if orphan:
            p.wait()
        else:
            self.addCleanup(p.wait)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if f.read().startswith(b"haproxy\0"):
                    return pid
            time.sleep(0.01)
        self.fail("the fake proxy did not start")

    def found(self) -> dict[int, str]:
        return dict(leftovers.find())

    def checking(self, port: int) -> str:
        return self.config(f"backend b\n  server s1 127.0.0.1:{port} check\n")

    def test_an_orphan_that_health_checks_a_test_port_fails_the_check(self):
        port = ports.reserve_port()
        pid = self.plant(self.checking(port))
        self.assertIn(pid, self.found())
        self.assertIn(str(port), self.found()[pid])
        self.assertEqual(leftovers.main(), 1)
        os.kill(pid, 0)  # listed, not killed

    def test_a_proxy_whose_starter_still_runs_is_not_listed(self):
        pid = self.plant(self.checking(ports.reserve_port()), orphan=False)
        self.assertNotIn(pid, self.found())

    def test_an_orphan_that_dials_nothing_on_its_own_is_not_listed(self):
        a, b = ports.reserve_port(), ports.reserve_port()
        pid = self.plant(self.config(f"listen l\n  bind 127.0.0.1:{a}\n  server s 127.0.0.1:{b}\n"))
        self.assertNotIn(pid, self.found())

    def test_an_orphan_that_checks_outside_the_test_ports_is_not_listed(self):
        pid = self.plant(self.checking(1))
        self.assertNotIn(pid, self.found())

    def test_an_orphan_with_a_connection_to_a_test_port_is_listed(self):
        port = ports.reserve_port()
        with socket.create_server(("127.0.0.1", port)):
            pid = self.plant(self.config("\n"), script=f"exec 3<>/dev/tcp/127.0.0.1/{port}; sleep 60")
            deadline = time.monotonic() + 5
            while pid not in self.found() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIn(pid, self.found())

    def test_an_orphan_whose_configuration_is_gone_and_listens_on_a_test_port_is_listed(self):
        port = ports.reserve_port()
        ready = os.path.join(self.dir.name, "ready")
        server = os.path.join(self.dir.name, "listen.py")
        with open(server, "w") as f:
            f.write("import socket, sys, time\n"
                    "s = socket.create_server(('127.0.0.1', int(sys.argv[1])))\n"
                    "open(sys.argv[2], 'w').close()\n"
                    "time.sleep(60)\n")
        config = os.path.join(self.dir.name, "removed.cfg")
        pid = self.plant(config, script=f"{sys.executable} -I {server} {port} {ready}")
        deadline = time.monotonic() + 5
        while not os.path.exists(ready) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIn(pid, self.found())


class Gated(unittest.TestCase):
    """The suite stage and covercheck look before they run a test."""

    LEFT = [(1, "pid 1: the leftover")]

    def refused(self, main, argv, *never):
        out = io.StringIO()
        patches = [mock.patch.object(leftovers, "find", return_value=self.LEFT), mock.patch.object(sys, "argv", argv)]
        patches += [mock.patch.object(module, name, side_effect=AssertionError(f"{name} ran")) for module, name in never]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with redirect_stdout(out):
            self.assertEqual(main(), 1)
        self.assertIn("the leftover", out.getvalue())

    def test_the_suite_does_not_start_beside_a_leftover(self):
        self.refused(suite.main, ["suite.py"], (suite, "instrument"), (suite, "run"))

    def test_covercheck_does_not_start_beside_a_leftover(self):
        with mock.patch.object(covercheck, "changed_lines", return_value={"crates/x/src/lib.rs": {1}}), \
                mock.patch.object(covercheck, "default_base", return_value="0" * 40):
            self.refused(covercheck.main, ["covercheck.py"], (covercheck, "covered"))


if __name__ == "__main__":
    unittest.main()
