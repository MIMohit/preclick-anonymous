"""Interaction witness (scorer only): proves the receiver UI was NOT touched in a window.

Three independent sources, all written to witness.json:
  1. getevent -lt (kernel evdev): every event a physical/emulator input device produced.
     Timestamps are the input_event times (CLOCK_MONOTONIC). Framework-injected input
     (`adb shell input`, uiautomator, monkey) does NOT pass through evdev, hence (2).
  2. InputDispatcher RecentQueue (`dumpsys input`), polled every poll_s (>= 2 s): Key/Motion
     events incl. injected ones (policyFlags), eventTime = CLOCK_MONOTONIC ns. The queue holds
     only the 10 most recent entries, so a long gesture can push its first events out between
     polls; at least the tail of any gesture is still captured.
  3. Focus/activity changes: logcat events buffer (input_focus, wm_set_resumed_activity,
     wm_on_resume_called, wm_focus*) streamed with device REALTIME epoch timestamps (usec),
     plus a `dumpsys window` mCurrentFocus poll (REALTIME taken in the same shell call).
A MONOTONIC->REALTIME anchor (/proc/timer_list "now at", date +%s%N in one shell call) is
taken at start and stop, so (1) and (2) can be put on REALTIME.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time

from pc2.common.device import ADB, Device

GETEVENT_RE = re.compile(r"^\[\s*(\d+)\.(\d+)\]\s+(/dev/input/\S+):\s+(\S+)\s+(\S+)\s+(\S+)")
RQ_RE = re.compile(r"(KeyEvent|MotionEvent)\((.*?)\), policyFlags=(0x[0-9a-f]+)")
LOGCAT_RE = re.compile(r"^\s*(\d+)\.(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\w)\s+([^:]+?)\s*:\s(.*)$")
FOCUS_TAGS = ("input_focus", "wm_set_resumed_activity", "wm_on_resume_called", "wm_focus",
              "wm_resume_activity", "wm_task_moved_to_front", "wm_restart_activity")
POLICY_FLAG_INJECTED = 0x01000000  # POLICY_FLAG_INJECTED
POLICY_FLAG_TRUSTED = 0x02000000


def mono_anchor(dev: Device) -> dict:
    out = dev.sh("a=$(date +%s%N); m=$(grep -m1 'now at' /proc/timer_list); b=$(date +%s%N); "
                 "echo $a; echo $m; echo $b").splitlines()
    try:
        a, b = int(out[0]), int(out[2])
        mono = int(re.search(r"now at (\d+) nsecs", out[1]).group(1))
        return {"realtime_ns": (a + b) // 2, "mono_ns": mono, "skew_bound_ns": b - a,
                "offset_ns": (a + b) // 2 - mono}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e), "raw": out}


class Witness:
    def __init__(self, dev: Device, poll_s: float = 2.0):
        self.dev = dev
        self.poll_s = max(2.0, poll_s)
        self._procs = []
        self._stop = threading.Event()
        self._thread = None
        self.focus_polls: list = []
        self.rq_events: dict = {}
        self.rq_errors = 0

    def _popen(self, cmd: str, path: str):
        f = open(path, "w")
        p = subprocess.Popen([ADB, "-s", self.dev.serial, "shell", cmd], stdout=f,
                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self._procs.append((p, f))
        return p

    def _poll_rq(self):
        try:
            out = self.dev.sh("dumpsys input | sed -n '/RecentQueue:/,/PendingEvent:/p'", timeout=30)
        except Exception:  # noqa: BLE001
            self.rq_errors += 1
            return
        for m in RQ_RE.finditer(out):
            body = m.group(2)
            et = re.search(r"eventTime=(\d+)", body)
            if not et:
                continue
            fields = dict(kv.split("=", 1) for kv in re.findall(r"(\w+=[^,]+)", body))
            pf = int(m.group(3), 16)
            key = (m.group(1), et.group(1), fields.get("action"), fields.get("keyCode"),
                   fields.get("deviceId"))
            self.rq_events[key] = {"type": m.group(1), "event_time_mono_ns": int(et.group(1)),
                                   "action": fields.get("action"), "source": fields.get("source"),
                                   "keyCode": fields.get("keyCode"), "deviceId": fields.get("deviceId"),
                                   "policyFlags": m.group(3),
                                   "injected": bool(pf & POLICY_FLAG_INJECTED)}

    def _poll_focus(self):
        try:
            out = self.dev.sh("date +%s%N; dumpsys window | grep -m1 mCurrentFocus", timeout=30)
            lines = out.strip().splitlines()
            self.focus_polls.append({"realtime_ns": int(lines[0]),
                                     "focus": lines[1].strip() if len(lines) > 1 else None})
        except Exception:  # noqa: BLE001
            pass

    def _loop(self):
        while not self._stop.wait(self.poll_s):
            self._poll_rq()
            self._poll_focus()

    def start(self, trial_dir: str):
        self.trial_dir = trial_dir
        self.wdir = os.path.join(trial_dir, ".witness")
        os.makedirs(self.wdir, exist_ok=True)
        self.anchor_start = mono_anchor(self.dev)
        self.t_start_realtime_ns = self.anchor_start.get("realtime_ns") or self.dev.realtime_ns_now()
        self._popen("getevent -lt", os.path.join(self.wdir, "getevent.txt"))
        since = f"{self.t_start_realtime_ns // 10**9}.{(self.t_start_realtime_ns // 10**6) % 1000:03d}"
        self._popen(f"logcat -b events,system -v epoch -v usec -v uid -T {since}",
                    os.path.join(self.wdir, "logcat_focus.txt"))
        self._poll_rq()
        self.rq_baseline = set(self.rq_events)
        self._poll_focus()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        time.sleep(0.5)  # let getevent enumerate devices before the window opens
        return self

    def stop(self) -> dict:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=60)
        self._poll_rq()
        self._poll_focus()
        self.t_stop_realtime_ns = self.dev.realtime_ns_now()
        self.anchor_stop = mono_anchor(self.dev)
        for p, f in self._procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
            f.close()
        self.dev.sh("pkill -x getevent")  # adb shell may leave the device-side child behind
        res = self._parse()
        with open(os.path.join(self.trial_dir, "witness.json"), "w") as f:
            json.dump(res, f, indent=1)
        return res

    def _parse(self) -> dict:
        ge_events, ge_devices = [], []
        with open(os.path.join(self.wdir, "getevent.txt"), errors="replace") as f:
            for line in f:
                m = GETEVENT_RE.match(line)
                if m:
                    ge_events.append({"t_mono_ns": int(m.group(1)) * 10**9 + int(m.group(2).ljust(9, "0")[:9]),
                                      "device": m.group(3), "type": m.group(4), "code": m.group(5),
                                      "value": m.group(6)})
                elif line.startswith("add device"):
                    ge_devices.append(line.strip())
        focus = []
        with open(os.path.join(self.wdir, "logcat_focus.txt"), errors="replace") as f:
            for line in f:
                m = LOGCAT_RE.match(line)
                if not m:
                    continue
                tag, msg = m.group(7).strip(), m.group(8)
                if tag in FOCUS_TAGS or (tag == "ActivityTaskManager" and
                                         ("START" in msg or "Displayed" in msg)):
                    t = int(m.group(1)) * 10**9 + int(m.group(2).ljust(9, "0")[:9])
                    if t >= self.t_start_realtime_ns:
                        focus.append({"realtime_ns": t, "tag": tag, "msg": msg[:300]})
        off_a = self.anchor_start.get("offset_ns")
        t0, t1 = self.t_start_realtime_ns, self.t_stop_realtime_ns
        rq = []
        for k, ev in self.rq_events.items():
            if k in self.rq_baseline:
                continue
            if off_a is not None:
                ev["realtime_ns"] = ev["event_time_mono_ns"] + off_a
            rq.append(ev)
        rq.sort(key=lambda e: e["event_time_mono_ns"])
        if off_a is not None:
            for e in ge_events:
                e["realtime_ns"] = e["t_mono_ns"] + off_a
        in_window_rq = [e for e in rq if e.get("realtime_ns") is None or t0 <= e["realtime_ns"] <= t1]
        changes = []
        last = None
        for p in self.focus_polls:
            if p["focus"] != last:
                changes.append(p)
                last = p["focus"]
        return {
            "t_start_realtime_ns": t0, "t_stop_realtime_ns": t1,
            "mono_anchor_start": self.anchor_start, "mono_anchor_stop": self.anchor_stop,
            "getevent": {"n_events": len(ge_events), "devices": ge_devices, "events": ge_events[:5000]},
            "input_dispatcher": {"n_events": len(in_window_rq), "events": rq[:2000],
                                 "poll_s": self.poll_s, "poll_errors": self.rq_errors},
            "focus_logcat": focus,
            "focus_polls": changes,
            "input_events_total": len(ge_events) + len(in_window_rq),
            "clean": len(ge_events) == 0 and len(in_window_rq) == 0,
        }


def input_events_between(witness: dict, t0_realtime_ns: int, t1_realtime_ns: int) -> list:
    """All witnessed input events (evdev + dispatcher) in [t0, t1] REALTIME."""
    out = [e for e in witness["getevent"]["events"]
           if e.get("realtime_ns") is not None and t0_realtime_ns <= e["realtime_ns"] <= t1_realtime_ns]
    out += [e for e in witness["input_dispatcher"]["events"]
            if e.get("realtime_ns") is not None and t0_realtime_ns <= e["realtime_ns"] <= t1_realtime_ns]
    return out
