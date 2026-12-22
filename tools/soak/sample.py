#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
"""Soak sampler. Usage: sample.py RUNDIR [INTERVAL_S]
Every interval, per proxy (RUNDIR/<name>.pid, RUNDIR/<name>.sock): RSS, HWM, threads, fds,
selected `show info` fields and `show stat` counters. One JSON line to RUNDIR/samples.jsonl."""
import json, os, socket, sys, time

RUN = sys.argv[1]
IVL = float(sys.argv[2]) if len(sys.argv) > 2 else 60
PROXIES = ("alcyon", "haproxy")
INFO = ("Uptime_sec", "CurrConns", "CumConns", "CumReq", "Pool_Alloc_MB", "Pool_Used_MB",
        "Pool_Failed", "Tasks", "Run_queue", "Idle_pct", "Stopping", "Jobs", "Unstoppable Jobs")
STAT = ("scur", "stot", "ereq", "econ", "eresp", "wretr", "wredis", "status", "chkfail",
        "chkdown", "hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other",
        "cli_abrt", "srv_abrt", "dreq", "dresp", "rate")

def cli(sock, cmd):
    try:
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sock)
        s.sendall(cmd.encode() + b"\n"); out = b""
        while True:
            b = s.recv(65536)
            if not b: break
            out += b
        s.close(); return out.decode(errors="replace")
    except OSError as e:
        return None

def proc(pid):
    d = {}
    try:
        for line in open(f"/proc/{pid}/status"):
            k, _, v = line.partition(":")
            if k in ("VmRSS", "VmHWM", "VmSize"): d[k] = int(v.split()[0])
            elif k == "Threads": d[k] = int(v)
        d["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None
    return d

while True:
    rec = {"t": int(time.time())}
    for name in PROXIES:
        try: pid = int(open(f"{RUN}/{name}.pid").read())
        except (OSError, ValueError): continue
        p = proc(pid); r = {"pid": pid, "alive": p is not None}
        if p: r.update(p)
        sock = f"{RUN}/{name}.sock"
        info = cli(sock, "show info")
        if info is None: r["cli"] = "down"
        else:
            for line in info.splitlines():
                k, _, v = line.partition(": ")
                if k in INFO:
                    try: r[k] = float(v) if "." in v else int(v)
                    except ValueError: r[k] = v
        st = cli(sock, "show stat")
        if st:
            lines = st.splitlines(); hdr = lines[0].lstrip("# ").split(",")
            rows = {}
            for l in lines[1:]:
                f = l.split(",")
                if len(f) < len(hdr): continue
                row = dict(zip(hdr, f))
                rows[row["pxname"] + "/" + row["svname"]] = {k: row[k] for k in STAT if row.get(k, "") != ""}
            r["stat"] = rows
        rec[name] = r
    with open(f"{RUN}/samples.jsonl", "a") as f: f.write(json.dumps(rec) + "\n")
    time.sleep(IVL)
