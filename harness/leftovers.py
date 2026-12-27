#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""Proxies an earlier test run left behind that would disturb this one (T765).

A test binary that is killed (timeout, covercheck stopped) runs no `Drop`, and its alcyon
goes on health-checking a port that a later test is given. The gate's suite stage and
covercheck run this first. It only lists and fails; it never stops a process.

A process is listed only when all of this holds, so that a developer's own proxy, or an old
one that does nothing, blocks no gate:

* it is `alcyon` or `haproxy`, and ours;
* whoever started it is gone (its parent is init or systemd);
* it looks like a test's: its configuration or working directory is under a temporary
  directory, or its executable is a cargo build;
* and it reaches into the ports tests are given (`ports.WINDOWS`): its configuration dials one
  by itself (a health or agent check, a nameserver, a peer), or it has a connection open to
  one, or its configuration can no longer be read and it listens on one. A listener whose
  configuration dials nothing is harmless: the reservation skips a port in use.

Usage:  python3 harness/leftovers.py        # exit 1 and list them, if any
"""
from __future__ import annotations

import glob
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ports  # noqa: E402

PROXIES = ("alcyon", "haproxy")
ESTABLISHED, SYN_SENT, LISTEN, UDP_UNCONNECTED = "01", "02", "0A", "07"
LOOPBACK = re.compile(r"(?:127\.\d+\.\d+\.\d+|::1\]?|\blocalhost)\b")
ADDRESS_PORT = re.compile(r"(?:127\.\d+\.\d+\.\d+|\[::1\]|::1|\blocalhost):(\d+)")


def _read(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return b""


def _link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def _stat(pid: int) -> list[str]:
    """The fields of /proc/PID/stat after the command name: state, ppid, ..."""
    return _read(f"/proc/{pid}/stat").decode(errors="replace").rpartition(")")[2].split()


def dialled(config: str) -> set[int]:
    """The loopback ports `config` makes a proxy connect to with no client asking."""
    lines = [line.split("#")[0].strip() for line in config.splitlines()]
    checks = any({"check", "agent-check"} & set(line.split()) for line in lines)
    found: set[int] = set()
    for line in lines:
        word = line.split(maxsplit=1)[0] if line else ""
        if word in ("nameserver", "peer") or (checks and word in ("server", "default-server")):
            found.update(int(p) for p in ADDRESS_PORT.findall(line))
            if LOOPBACK.search(line):
                found.update(int(p) for p in re.findall(r"\b(?:port|agent-port)\s+(\d+)", line))
    return found


def _configs(argv: list[str], cwd: str) -> tuple[list[str], str, bool]:
    """The `-f` paths, their text, and whether every one could be read."""
    paths = [os.path.join(cwd, argv[i + 1]) for i, a in enumerate(argv[:-1]) if a == "-f"]
    text, complete = "", bool(paths)
    for path in paths:
        files = sorted(glob.glob(os.path.join(path, "*.cfg"))) if os.path.isdir(path) else [path]
        for name in files:
            if os.path.isfile(name):
                text += _read(name).decode(errors="replace") + "\n"
            else:
                complete = False
    return paths, text, complete


def _sockets() -> dict[str, tuple[str, int, int]]:
    """inode -> (state, local port, remote port) of every TCP and UDP socket."""
    table = {}
    for name in ("tcp", "tcp6", "udp", "udp6"):
        for line in _read(f"/proc/net/{name}").decode().splitlines()[1:]:
            f = line.split()
            table[f[9]] = (f[3], int(f[1].rpartition(":")[2], 16), int(f[2].rpartition(":")[2], 16))
    return table


def _sockets_of(pid: int, table: dict) -> list[tuple[str, int, int]]:
    found = []
    for fd in glob.glob(f"/proc/{pid}/fd/*"):
        m = re.fullmatch(r"socket:\[(\d+)\]", _link(fd))
        if m and m.group(1) in table:
            found.append(table[m.group(1)])
    return found


def find() -> list[tuple[int, str]]:
    """`(pid, description)` of every leftover that would disturb a test run."""
    table = _sockets()
    processes = {int(p): _stat(int(p)) for p in os.listdir("/proc") if p.isdigit()}
    children: dict[int, list[int]] = {}
    for pid, stat in processes.items():
        if stat:
            children.setdefault(int(stat[1]), []).append(pid)
    temporary = tuple({os.path.realpath(d) + os.sep for d in ("/tmp", "/var/tmp", tempfile.gettempdir())})
    uptime = float(_read("/proc/uptime").split()[0])
    found = []
    for pid, stat in sorted(processes.items()):
        argv = [a.decode(errors="replace") for a in _read(f"/proc/{pid}/cmdline").split(b"\0")][:-1]
        if not stat or not argv or os.path.basename(argv[0]) not in PROXIES:
            continue
        try:
            if os.stat(f"/proc/{pid}").st_uid != os.getuid():
                continue
        except OSError:
            continue
        parent = int(stat[1])
        if parent != 1 and _read(f"/proc/{parent}/comm").strip() not in (b"systemd", b"init"):
            continue
        cwd = _link(f"/proc/{pid}/cwd").removesuffix(" (deleted)")
        paths, text, complete = _configs(argv, cwd)
        exe = _link(f"/proc/{pid}/exe")
        if not (any(os.path.realpath(p).startswith(temporary) for p in [*paths, cwd])
                or re.search(r"/(debug|release|release-perf)/", exe)):
            continue
        # Itself and what it forked: a master's workers hold the sockets.
        tree, todo = [], [pid]
        while todo:
            tree.append(todo.pop())
            todo += children.get(tree[-1], [])
        sockets = [s for p in tree for s in _sockets_of(p, table)]
        listening = {local for state, local, _ in sockets if state in (LISTEN, UDP_UNCONNECTED)}
        reasons = [f"its configuration dials port {p}" for p in sorted(dialled(text)) if ports.in_window(p)]
        reasons += [f"connected to port {remote}" for state, local, remote in sockets
                    if state in (ESTABLISHED, SYN_SENT) and local not in listening and ports.in_window(remote)]
        if not complete:
            reasons += [f"configuration gone, listens on port {p}" for p in sorted(listening) if ports.in_window(p)]
        if reasons:
            age = int(uptime - int(stat[19]) / os.sysconf("SC_CLK_TCK"))
            found.append((pid, f"pid {pid}, {age} s old: {' '.join(argv)}  [{'; '.join(reasons[:3])}]"))
    return found


def main() -> int:
    found = find()
    if not found:
        return 0
    print("leftovers: proxies an earlier run left behind would disturb this one (T765).")
    print("Look at each, and stop by its pid the ones that are yours:")
    for _, line in found:
        print("  " + line)
    return 1


if __name__ == "__main__":
    sys.exit(main())
