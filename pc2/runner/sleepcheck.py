"""Find host sleep intervals (pmset log) and flag experiment units that overlap them.

A host sleep freezes the emulators and the runner mid-trial, so any trial / overhead iteration /
survival checkpoint overlapping a sleep interval is invalid and must be re-run.

  python -m pc2.runner.sleepcheck intervals            # print sleep intervals (today)
  python -m pc2.runner.sleepcheck trials runs/main1 [--move]   # flag (and set aside) trials
"""
from __future__ import annotations

import datetime as dt
import glob
import json
import os
import re
import shutil
import subprocess
import sys

_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}) (Sleep|Wake|DarkWake)\s+")


def intervals(since: str | None = None) -> list:
    out = subprocess.run(["pmset", "-g", "log"], capture_output=True, text=True).stdout
    ev = []
    for line in out.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        t = dt.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S %z").timestamp()
        kind = m.group(2)
        rest = line[len(m.group(0)):].lstrip()
        if kind == "Wake" and not rest.startswith(("Wake from", "DarkWake to FullWake")):
            continue  # "Wake Requests", "WakeDetails", ... are not wakes
        if kind == "Sleep" and "Entering DarkWake" in line:
            continue  # going back to dark wake = still asleep for our purposes
        if kind == "DarkWake":
            continue  # ~2 s maintenance windows; user processes (emulators, runner) stay frozen
        ev.append((t, kind))
    ev.sort()
    iv, start = [], None
    for t, k in ev:
        if k == "Sleep" and start is None:
            start = t
        elif k == "Wake" and start is not None:  # only a FULL wake ends a sleep period
            iv.append((start, t))
            start = None
    if start is not None:
        iv.append((start, dt.datetime.now().timestamp()))
    if since:
        s = dt.datetime.fromisoformat(since).timestamp()
        iv = [x for x in iv if x[1] >= s]
    return iv


def overlaps(a0, a1, iv, margin=2.0):
    return [x for x in iv if x[0] < a1 + margin and x[1] > a0 - margin]


def trial_span(tdir):
    try:
        a = json.load(open(os.path.join(tdir, "anchor_pre.json")))
        t0 = a["host_wall_ns"] / 1e9 - 30  # include app-state prep before the anchor
    except Exception:  # noqa: BLE001
        return None
    st = os.path.join(tdir, "status.json")
    t1 = os.path.getmtime(st) if os.path.exists(st) else t0 + 3600
    return t0, t1


def check_trials(run_dir, move=False):
    iv = intervals()
    bad = []
    for st in sorted(glob.glob(os.path.join(run_dir, "pc*", "status.json"))):
        tdir = os.path.dirname(st)
        if ".attempt" in tdir:
            continue
        sp = trial_span(tdir)
        if sp and overlaps(*sp, iv):
            bad.append(os.path.basename(tdir))
    if move and bad:
        dest = run_dir.rstrip("/") + "_sleep_invalid"
        os.makedirs(dest, exist_ok=True)
        for t in bad:
            shutil.move(os.path.join(run_dir, t), os.path.join(dest, t))
    return bad


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "intervals"
    if cmd == "intervals":
        today = dt.date.today().isoformat()
        for a, b in intervals(today + "T00:00:00"):
            print(dt.datetime.fromtimestamp(a).strftime("%H:%M:%S"), "->",
                  dt.datetime.fromtimestamp(b).strftime("%H:%M:%S"), f"{b - a:7.0f}s")
    elif cmd == "trials":
        bad = check_trials(sys.argv[2], move="--move" in sys.argv)
        print(f"{len(bad)} trials overlap a host sleep:", " ".join(bad))
