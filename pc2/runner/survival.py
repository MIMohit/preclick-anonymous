"""E8 evidence survival / anti-forensics.

Deliver K items through one channel (each a normal pre-interaction `run_trial`, so reference
and witness exist), then walk the SAME device state through checkpoints and, at each one,
collect investigator artifacts with both profiles (stock + fullfs) and record per item x
artifact class whether evidence that binds to the item is still present.

Checkpoints (in order): t0, +10min, retract (channel.retract on a seeded random half),
+1h, restart (force-stop + relaunch), cache_clear (cache dirs only), reboot, +24h (optional).
State is persisted to runs/<run>/survival_state.json after every step, so the script can be
re-invoked (`--resume`) to take later checkpoints (e.g. +24h the next day).

Binding: the observation plane decides what is an artifact (pc2.observe.artifacts / parsers,
plus app DB rows and app log lines pulled here); the SCORER side (this module, using the
nonce and the sender's receipt) decides whether an artifact is the item's:
  shared_file / app_private_copy / thumbnail  pulled file content -> pc2.corpus.decode == nonce
  mediastore_row        MediaStore row whose _data is a path known (this or an earlier
                        checkpoint) to hold the item's content
  notification_record   notification of the channel package created within
                        [send, send + NOTIF_WINDOW] of this item (time binding; no content)
  usagestats            NOTIFICATION_INTERRUPTION of the package in the same window
  app_db_row            app DB rows (sqlite: any table, any column; Realm/other: raw bytes)
                        containing a receipt needle (file name, message id, upload URL/mxc)
  app_log_line          app log lines containing a needle
  logcat_line           logcat lines containing a needle (or the nonce)
Logcat is NOT cleared between the K deliveries (the device wrapper drops `logcat -c`), so
earlier items' lines are not wiped by the experiment itself.

Outputs (runs/<run>/):
  survival_state.json   resumable state (items, receipts, checkpoints done, retraction plan)
  survival/<ck>/<profile>/   artifacts + observations per checkpoint and profile
  survival.jsonl        one row per item x artifact class x checkpoint x profile
  survival_km.csv       one row per item x class x profile: group, last_present, first_absent
                        (seconds after the item's delivery), the input of
                        pc2.analysis.survival.km_fit / survival_table

Usage:
  python -m pc2.runner.survival --serial emulator-5554 --channel matrix --run surv_matrix
  python -m pc2.runner.survival --run surv_matrix --resume            # later: +24h etc.
  python -m pc2.runner.survival --run surv_matrix --evaluate-only     # rebuild jsonl/csv
  python -m pc2.runner.survival --dry-run --channel drop --run _tmp/surv_dry   # fake device
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import random
import re
import shutil
import sqlite3
import tarfile
import tempfile
import time
from dataclasses import asdict

from pc2.common.device import Device
from pc2.common.schema import SendReceipt, TrialSpec

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

CHECKPOINTS = ["t0", "+10min", "retract", "+1h", "restart", "cache_clear", "reboot", "+24h"]
WAIT_AFTER_DELIVERY_S = {"+10min": 600, "+1h": 3600, "+24h": 86400}
SETTLE_S = {"retract": 60, "restart": 30, "cache_clear": 10, "reboot": 90}
ARTIFACT_CLASSES = ["shared_file", "app_private_copy", "thumbnail", "mediastore_row",
                    "notification_record", "app_db_row", "app_log_line", "logcat_line",
                    "usagestats"]
STOCK_VISIBLE = {"shared_file", "thumbnail", "mediastore_row", "notification_record",
                 "logcat_line", "usagestats"}   # thumbnail: only shared-storage ones in stock
DEFAULT_FORMATS = ["jpeg", "mp4_h264", "ogg_opus", "webp_anim"]
NOTIF_WINDOW_S = 120
DB_FIND = (r"find {roots} -type f \( -name '*.db' -o -name '*.db-wal' -o -name '*.db-shm' "
           r"-o -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.sqlite3-wal' -o -name '*.realm' "
           r"-o -path '*/databases/*' \) ! -name '*-journal' -size -64M 2>/dev/null")
LOG_FIND = (r"find {roots} -type f \( -path '*/logs/*' -o -name '*.log' -o -name 'log*.txt' \) "
            r"-size -32M 2>/dev/null")


# ============================================================================ device helpers
class KeepLogcatDevice(Device):
    """Device wrapper used for the deliveries: drops `logcat -c` so earlier items' lines
    survive (run_trial clears logcat per trial; survival must not wipe evidence itself)."""

    def __init__(self, inner: Device):
        super().__init__(inner.serial)
        self._inner = inner

    def sh(self, cmd: str, check: bool = False, timeout: int = 120) -> str:
        if re.match(r"^\s*logcat\s+-c\b", cmd):
            return ""
        return self._inner.sh(cmd, check=check, timeout=timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _host_sleep_s(t0: float, t1: float) -> float:
    """Seconds of host (Mac) sleep overlapping [t0, t1] (epoch seconds), from the pmset log."""
    global _SLEEP_IV
    if _SLEEP_IV is None:  # read the (large) pmset log once per process
        try:
            from pc2.runner.sleepcheck import intervals
            _SLEEP_IV = intervals()
        except Exception:  # noqa: BLE001  (non-macOS host / no pmset): assume no sleep
            _SLEEP_IV = []
    return sum(max(0.0, min(b, t1) - max(a, t0)) for a, b in _SLEEP_IV)


_SLEEP_IV = None


def make_channel(name: str, dev: Device):
    from pc2.runner.run_plan import make_channel as mk
    return mk(name, dev)


def _wjson(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True, default=str)
    os.replace(tmp, path)


# ============================================================================ needles / binding
def needles(receipt: dict, nonce: str) -> list[str]:
    """Item-specific strings an app may store: file name, message id, upload URL / mxc.
    Room ids, JIDs and addresses are shared by all items and are excluded."""
    out = [nonce]
    ex = receipt.get("extra") or {}
    for v in (receipt.get("filename"), receipt.get("message_id"), ex.get("url"), ex.get("mxc"),
              ex.get("thumbnail_mxc"), (ex.get("content") or {}).get("url"),
              (ex.get("content") or {}).get("body")):
        if isinstance(v, str) and len(v) >= 8:
            out.append(v)
            if v.startswith("<") and v.endswith(">"):
                out.append(v[1:-1])
            if v.startswith("mxc://"):
                out.append(v.rsplit("/", 1)[-1])  # media id alone
    return list(dict.fromkeys(out))


class ContentOracle:
    """SCORER side: which pulled files hold an item's content (pc2.corpus.decode), cached by
    sha256 across checkpoints; remembers device paths that held an item."""

    def __init__(self):
        from pc2.observe.reference import _corpus_decode
        self.decode = _corpus_decode()
        self.by_sha: dict = {}
        self.path_item: dict = {}

    def item_of(self, local: str | None, device_path: str | None = None):
        if not local or not os.path.isfile(local):
            return self.path_item.get(device_path)
        import hashlib
        with open(local, "rb") as f:
            h = hashlib.sha256(f.read()).hexdigest()
        if h not in self.by_sha:
            it = None
            try:
                it = self.decode(local) if self.decode else None
            except Exception:  # noqa: BLE001
                it = None
            self.by_sha[h] = it
        it = self.by_sha[h]
        if it and device_path:
            for v in _views(device_path):
                self.path_item[v] = it
        return it


def _views(p: str):
    out = [p]
    for a in ("/sdcard/", "/storage/emulated/0/", "/data/media/0/", "/data/data/", "/data/user/0/"):
        if p.startswith(a):
            rest = p[len(a):]
            alts = ("/sdcard/", "/storage/emulated/0/", "/data/media/0/") if a in (
                "/sdcard/", "/storage/emulated/0/", "/data/media/0/") else ("/data/data/", "/data/user/0/")
            out += [b + rest for b in alts]
    return list(dict.fromkeys(out))


def _db_rows_matching(path: str, ndl: list[str]) -> list[str]:
    """Rows of any table containing a needle (sqlite), or raw-byte hits (other formats)."""
    hits = []
    with open(path, "rb") as f:
        head = f.read(16)
    if head.startswith(b"SQLite format 3"):
        tmpd = tempfile.mkdtemp(prefix="pc2db")
        try:
            base = os.path.join(tmpd, "db")
            shutil.copy(path, base)
            for suf in ("-wal", "-shm"):
                if os.path.exists(path + suf):
                    shutil.copy(path + suf, base + suf)
            con = sqlite3.connect(base)
            con.text_factory = lambda b: b.decode("utf-8", "replace")
            tabs = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
            for t in tabs:
                try:
                    for row in con.execute(f'select * from "{t}"'):
                        s = " ".join(str(c) for c in row if c is not None)
                        for n in ndl:
                            if n in s:
                                hits.append(f"{os.path.basename(path)}:{t}:{n}")
                                break
                except sqlite3.DatabaseError:
                    continue
            con.close()
        except sqlite3.DatabaseError:
            pass  # not a readable sqlite file (encrypted / partial copy)
        finally:
            shutil.rmtree(tmpd, ignore_errors=True)
    else:
        with open(path, "rb") as f:
            data = f.read()
        for n in ndl:
            if n.encode() in data:
                hits.append(f"{os.path.basename(path)}:raw:{n}")
    return hits


def evaluate_checkpoint(ck_dir: str, profile: str, items: list, packages: list,
                        oracle: ContentOracle, app_uids=None) -> list[dict]:
    """-> rows {item, cls, present, n, evidence} for one checkpoint/profile directory.
    `items`: [{"nonce", "receipt", "send_wall_ns"}]."""
    from pc2.common.schema import load_jsonl
    obs_p = os.path.join(ck_dir, "observations.jsonl")
    obs = load_jsonl(obs_p) if os.path.exists(obs_p) else []
    adir = os.path.join(ck_dir, "artifacts")
    ev = {it["nonce"]: {c: [] for c in ARTIFACT_CLASSES} for it in items}
    nd = {it["nonce"]: needles(it["receipt"], it["nonce"]) for it in items}

    # files (DELIVERED / THUMBNAIL observations): content binding
    for o in obs:
        if o["stage"] not in ("DELIVERED", "THUMBNAIL") or o["source"] not in ("fs", "appdata"):
            continue
        local = os.path.join(ck_dir, o["artifact_path"]) if o.get("artifact_path") else None
        it = oracle.item_of(local, o.get("device_path"))
        if it not in ev:
            continue
        if o["stage"] == "THUMBNAIL":
            cls = "thumbnail"
        else:
            cls = "shared_file" if o["source"] == "fs" else "app_private_copy"
        ev[it][cls].append(o.get("device_path"))
    # MediaStore rows: _data path known to hold the item
    for o in obs:
        if o["source"] == "mediastore" and o["stage"] == "INDEXED":
            it = oracle.path_item.get(o.get("device_path"))
            if it in ev:
                ev[it]["mediastore_row"].append(f"{o['detail'].get('media_id')}:{o.get('device_path')}")
    # usagestats: NOTIFICATION_INTERRUPTION of the package in the item's window
    for o in obs:
        if o["stage"] != "NOTIFIED" or o["source"] != "usagestats" or o.get("package") not in packages:
            continue
        t = o["t_raw_ns"]
        for it in items:
            if it["send_wall_ns"] - 5e9 <= t <= it["send_wall_ns"] + NOTIF_WINDOW_S * 1e9:
                ev[it["nonce"]]["usagestats"].append(f"usagestats@{t}")
    # notification records: ANY record of the package (with or without picture), created in the
    # item's window, or naming one of its needles (title/text/file name)
    npth = os.path.join(adir, "notification.txt")
    if os.path.exists(npth):
        with open(npth, errors="replace") as f:
            text = f.read()
        for blk in re.split(r"(?m)^(?=\s{4}NotificationRecord\()", text):
            m = re.match(r"^\s{4}NotificationRecord\(0x[0-9a-f]+: pkg=(\S+)", blk)
            ct = re.search(r"mCreationTimeMs=(\d+)", blk)
            if not m or not ct or m.group(1) not in packages:
                continue
            t = int(ct.group(1)) * 10**6
            for it in items:
                if any(n in blk for n in nd[it["nonce"]]) or \
                        it["send_wall_ns"] - 5e9 <= t <= it["send_wall_ns"] + NOTIF_WINDOW_S * 1e9:
                    key = re.search(r"key=(\S+?):", blk)
                    ev[it["nonce"]]["notification_record"].append(key.group(1) if key else f"@{t}")
    # logcat lines
    lp = os.path.join(adir, "logcat.txt")
    if os.path.exists(lp):
        with open(lp, errors="replace") as f:
            for line in f:
                if app_uids:
                    # `-v epoch -v uid`: "<epoch> <uid> <pid> <tid> <lvl> <tag>: ..."; only lines
                    # written by the channel's own app count (several runs may share item ids)
                    f2 = line.split(None, 2)
                    if len(f2) < 2 or f2[1] not in app_uids:
                        continue
                for it in items:
                    if any(n in line for n in nd[it["nonce"]]):
                        ev[it["nonce"]]["logcat_line"].append(line.strip()[:160])
    # app DB rows / app log lines (pulled by take_checkpoint into appdb/ and applogs/)
    for sub, cls in (("appdb", "app_db_row"), ("applogs", "app_log_line")):
        root = os.path.join(ck_dir, sub)
        if not os.path.isdir(root):
            continue
        for r, _d, fs in os.walk(root):
            for fn in fs:
                p = os.path.join(r, fn)
                if fn.endswith(("-wal", "-shm")):
                    continue
                if cls == "app_db_row":
                    for it in items:
                        h = _db_rows_matching(p, nd[it["nonce"]])
                        ev[it["nonce"]][cls].extend(h)
                else:
                    with open(p, errors="replace") as f:
                        for line in f:
                            for it in items:
                                if any(n in line for n in nd[it["nonce"]]):
                                    ev[it["nonce"]][cls].append(line.strip()[:160])
    rows = []
    for it in items:
        for c in ARTIFACT_CLASSES:
            accessible = profile == "fullfs" or c in STOCK_VISIBLE
            e = ev[it["nonce"]][c]
            rows.append({"item": it["nonce"], "cls": c, "accessible": accessible,
                         "present": bool(e) if accessible else False, "n": len(e),
                         "evidence": e[:5]})
    return rows


# ============================================================================ survival run
class Survival:
    def __init__(self, dev: Device | None, run_dir: str, *, channel: str | None = None,
                 formats=None, reps: int = 2, seed: int = 20261127, window_s: float = 20.0,
                 include_24h: bool = True, dry_run: bool = False, time_scale: float = 1.0):
        self.dev = dev
        self.run_dir = run_dir
        os.makedirs(run_dir, exist_ok=True)
        self.state_path = os.path.join(run_dir, "survival_state.json")
        self.dry = dry_run
        self.time_scale = time_scale
        if os.path.exists(self.state_path):
            with open(self.state_path) as f:
                self.state = json.load(f)
        else:
            self.state = {"channel": channel, "formats": formats or DEFAULT_FORMATS, "reps": reps,
                          "seed": seed, "window_s": window_s, "include_24h": include_24h,
                          "serial": dev.serial if dev else None, "items": [], "checkpoints": {},
                          "retracted": {}, "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
                          "logcat_cleared_between_items": False}
            self.save()
        self.channel_name = self.state["channel"]
        self.ch = None

    def save(self):
        _wjson(self.state_path, self.state)

    def channel(self):
        if self.ch is None:
            self.ch = make_channel(self.channel_name, self.dev)
        return self.ch

    # ------------------------------------------------------------------ deliveries
    def deliver(self):
        from pc2.runner.trial import run_trial
        rng = random.Random(self.state["seed"])
        plan = [(f, r) for r in range(self.state["reps"]) for f in self.state["formats"]]
        rng.shuffle(plan)
        done = {(i["fmt"], i["rep"]) for i in self.state["items"]}
        from pc2.corpus.nonce import new_nonce
        ch = self.channel()
        # explicit receiver configuration (default-like: auto-download on, previews on); never
        # inherit whatever a previous experiment block left behind
        if "config_applied" not in self.state:
            ch.setup_receiver(self.dev)
            self.state["config_applied"] = ch.configure(
                self.dev, auto_download=self.state.get("auto_download", True), notif_preview=True)
            self.save()
        kdev = KeepLogcatDevice(self.dev)
        for fmt, rep in plan:
            if (fmt, rep) in done:
                continue
            nonce = new_nonce(rng)
            spec = TrialSpec(run_id=os.path.basename(self.run_dir), trial_id=nonce, device=self.dev.serial,
                             channel=self.channel_name, fmt=fmt, condition="pre", negative=False,
                             app_state="background", sender="contact", noise="none",
                             window_s=self.state["window_s"], rep=rep, seed=self.state["seed"])
            st = run_trial(kdev, ch, spec, self.run_dir)
            led = {}
            lp = os.path.join(self.run_dir, nonce, "ledger.json")
            if os.path.exists(lp):
                with open(lp) as f:
                    led = json.load(f)
            self.state["items"].append({"nonce": nonce, "fmt": fmt, "rep": rep, "ok": st.get("ok"),
                                        "error": st.get("error"), "receipt": led,
                                        "send_wall_ns": led.get("sender_wall_ns"),
                                        "delivered_host_ns": time.time_ns()})
            self.save()
        self.state["delivered_until_ns"] = time.time_ns()
        self.save()

    # ------------------------------------------------------------------ interventions
    def _wait_until(self, t_ns: int):
        """Wait until `t_ns` in *device-elapsed* time: wall time is extended by any host sleep after
        delivery (a sleeping Mac freezes the emulator), so timed checkpoints mean device time."""
        global _SLEEP_IV
        t0 = self.state["delivered_until_ns"] / 1e9
        while True:
            now = time.time()
            _SLEEP_IV = None   # re-read the pmset log: sleeps may have happened while waiting
            left = t_ns / 1e9 + _host_sleep_s(t0, now) - now
            if left <= 0:
                return
            time.sleep(min(600.0, left))

    def intervene(self, ck: str) -> dict:
        dev, ch = self.dev, self.channel()
        pkgs = ch.packages
        info = {"t_host_ns": time.time_ns()}
        if ck in WAIT_AFTER_DELIVERY_S:
            target = self.state["delivered_until_ns"] + int(WAIT_AFTER_DELIVERY_S[ck] * 1e9 * self.time_scale)
            info["waited_until_ns"] = target
            self._wait_until(target)
        elif ck == "retract":
            rng = random.Random(self.state["seed"] + 1)
            ok_items = [i for i in self.state["items"] if i.get("ok")]
            chosen = sorted(rng.sample([i["nonce"] for i in ok_items], len(ok_items) // 2))
            for it in ok_items:
                if it["nonce"] in chosen and it["nonce"] not in self.state["retracted"]:
                    try:
                        r = ch.retract(SendReceipt(**it["receipt"]))
                    except Exception as e:  # noqa: BLE001
                        r = {"supported": None, "error": f"{type(e).__name__}: {e}"}
                    self.state["retracted"][it["nonce"]] = r
                    self.save()
            info["chosen"] = chosen
        elif ck == "restart":
            for p in pkgs:
                dev.sh(f"am force-stop {p}")
            time.sleep(2)
            ch.set_app_state(dev, "background")
        elif ck == "cache_clear":
            for p in pkgs:
                for base in (f"/data/data/{p}", f"/data/user/0/{p}"):
                    dev.sh(f"rm -rf {base}/cache/* {base}/cache/.[!.]* 2>/dev/null")
                dev.sh(f"rm -rf /sdcard/Android/data/{p}/cache/* 2>/dev/null")
        elif ck == "reboot":
            dev.adb("reboot", check=False)
            time.sleep(10 * self.time_scale)
            dev.wait_boot(timeout_s=600)
            dev.root()
            dev.sh("svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
        settle = SETTLE_S.get(ck, 0) * self.time_scale
        if settle:
            time.sleep(settle)
        return info

    # ------------------------------------------------------------------ checkpoint
    def take_checkpoint(self, ck: str) -> dict:
        from pc2.observe.artifacts import collect
        from pc2.observe.parsers import parse
        ch = self.channel()
        t_start = min((i["send_wall_ns"] or 0) for i in self.state["items"] if i.get("send_wall_ns")) \
            if any(i.get("send_wall_ns") for i in self.state["items"]) else None
        out = {"t_host_ns": time.time_ns(), "t_device_rt_ns": self.dev.realtime_ns_now(), "profiles": {}}
        for profile in ("stock", "fullfs"):
            ck_dir = os.path.join(self.run_dir, "survival", ck, profile)
            if os.path.isdir(ck_dir):
                shutil.rmtree(ck_dir)
            os.makedirs(ck_dir)
            # cutoff for parsers / pulls: first delivery (minus slack) -> every item file is "new"
            if t_start:
                _wjson(os.path.join(ck_dir, "anchor_pre.json"),
                       {"realtime_ns": int(t_start) - 120 * 10**9, "note": "survival: session start - 120 s"})
            pp = ch.private_paths() if profile == "fullfs" else []
            meta = collect(self.dev, ck_dir, ch.packages, pp, profile,
                           t_start_realtime_ns=(int(t_start) - 120 * 10**9) if t_start else None)
            parse(ck_dir, profile)
            if profile == "fullfs":
                roots = " ".join(f"/data/data/{p} /data/user_de/0/{p}" for p in ch.packages)
                self._pull_find(DB_FIND.format(roots=roots), os.path.join(ck_dir, "appdb"))
                self._pull_find(LOG_FIND.format(roots=roots), os.path.join(ck_dir, "applogs"))
            out["profiles"][profile] = {"errors": meta.get("errors"), "files": meta.get("files")}
        return out

    def _pull_find(self, find_cmd: str, dest: str):
        lst = self.dev.sh(find_cmd, timeout=120).split()
        if not lst:
            return 0
        os.makedirs(dest, exist_ok=True)
        tmp = os.path.join(dest, ".list")
        with open(tmp, "w") as f:
            f.write("\n".join(p.lstrip("/") for p in lst) + "\n")
        self.dev.push(tmp, "/data/local/tmp/pc_surv_pull")
        os.remove(tmp)
        blob = self.dev.adb("exec-out", "cd / && tar -cf - -T /data/local/tmp/pc_surv_pull 2>/dev/null",
                            text=False, timeout=900)
        self.dev.sh("rm -f /data/local/tmp/pc_surv_pull")
        try:
            with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
                tf.extractall(dest, filter="data")
        except Exception:  # noqa: BLE001
            return 0
        return len(lst)

    # ------------------------------------------------------------------ driver
    def pending(self):
        cks = [c for c in CHECKPOINTS if c != "+24h" or self.state.get("include_24h")]
        return [c for c in cks if c not in self.state["checkpoints"]]

    def run(self, *, stop_before: str | None = None, no_wait: bool = False):
        if not self.state["items"] or "delivered_until_ns" not in self.state:
            self.deliver()
        for ck in self.pending():
            if stop_before and ck == stop_before:
                break
            if no_wait and ck in WAIT_AFTER_DELIVERY_S:
                due = self.state["delivered_until_ns"] + int(WAIT_AFTER_DELIVERY_S[ck] * 1e9 * self.time_scale)
                due += int(_host_sleep_s(self.state["delivered_until_ns"] / 1e9, time.time()) * 1e9)
                if time.time_ns() < due:
                    print(f"{ck} not due until {time.ctime(due / 1e9)}; re-run with --resume then")
                    break
            info = self.intervene(ck)
            res = self.take_checkpoint(ck)
            res["intervention"] = info
            self.state["checkpoints"][ck] = res
            self.save()
            print(f"checkpoint {ck} done", flush=True)
        self.evaluate()

    # ------------------------------------------------------------------ evaluation
    def _app_uids(self, packages):
        """uid(s) of the channel app(s); recorded once in the state (read-only `pm` query)."""
        if self.state.get("app_uids") is None and self.dev is not None:
            uids = []
            for pkg in packages or []:
                out = self.dev.sh(f"pm list packages -U {pkg}")
                m = re.search(rf"package:{re.escape(pkg)}\s+uid:(\d+)", out)
                if m:
                    uids.append(m.group(1))
            self.state["app_uids"] = uids
            self.save()
        return set(self.state.get("app_uids") or [])

    def evaluate(self):
        items = [i for i in self.state["items"] if i.get("ok") and i.get("send_wall_ns")]
        ch_pk = (self.ch.packages if self.ch else None) or _channel_packages(self.channel_name)
        oracle = ContentOracle()
        rows = []
        for ck in CHECKPOINTS:
            if ck not in self.state["checkpoints"]:
                continue
            c = self.state["checkpoints"][ck]
            # fullfs first: it sees more files, so path->item knowledge is richer for stock
            for profile in ("fullfs", "stock"):
                d = os.path.join(self.run_dir, "survival", ck, profile)
                if not os.path.isdir(d):
                    continue
                for r in evaluate_checkpoint(d, profile, items, ch_pk, oracle,
                                             app_uids=self._app_uids(ch_pk)):
                    it = next(i for i in items if i["nonce"] == r["item"])
                    t_wall = ((c.get("t_device_rt_ns") - it["send_wall_ns"]) / 1e9
                              if c.get("t_device_rt_ns") else None)
                    # device-elapsed time: wall time minus host sleep (a sleeping host freezes the emulator)
                    slept = (_host_sleep_s(it["send_wall_ns"] / 1e9, c["t_device_rt_ns"] / 1e9)
                             if t_wall is not None else 0.0)
                    r.update(checkpoint=ck, profile=profile, channel=self.channel_name, fmt=it["fmt"],
                             retracted=r["item"] in self.state["retracted"],
                             t_wall_since_delivery_s=round(t_wall, 1) if t_wall is not None else None,
                             host_sleep_s=round(slept, 1),
                             t_since_delivery_s=round(t_wall - slept, 1) if t_wall is not None else None)
                    rows.append(r)
        with open(os.path.join(self.run_dir, "survival.jsonl"), "w") as f:
            for r in rows:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        km = km_rows(rows)
        with open(os.path.join(self.run_dir, "survival_km.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(km[0].keys()) if km else ["group"])
            w.writeheader()
            w.writerows(km)
        return rows, km


def _channel_packages(name):
    return {"matrix": ["im.vector.app"], "xmpp": ["eu.siacs.conversations"],
            "email": ["com.b44t.messenger"], "drop": ["com.google.android.providers.media.module"],
            "drop_scan": ["com.google.android.providers.media.module"]}.get(name, [])


def km_rows(rows: list) -> list:
    """survival.jsonl rows -> one row per item x class x profile for pc2.analysis.survival:
    group, last_present, first_absent (seconds after delivery; first_absent None = censored).
    Subjects never seen present are excluded (not at risk). `reappeared` flags absent->present."""
    by = {}
    for r in rows:
        if r["accessible"]:
            by.setdefault((r["item"], r["cls"], r["profile"]), []).append(r)
    out = []
    order = {c: k for k, c in enumerate(CHECKPOINTS)}
    for (item, cls, profile), rs in by.items():
        rs.sort(key=lambda r: order[r["checkpoint"]])
        if not any(r["present"] for r in rs):
            continue
        last_present = first_absent = None
        seen_absent = reappeared = False
        for r in rs:
            t = r["t_since_delivery_s"]
            if r["present"]:
                if seen_absent:
                    reappeared = True
                elif first_absent is None:
                    last_present = t
            elif last_present is not None and first_absent is None:
                first_absent, seen_absent = t, True
        base = rs[0]
        out.append({"group": f"{base['channel']}|{cls}|{profile}", "channel": base["channel"], "cls": cls,
                    "profile": profile, "item": item, "fmt": base["fmt"], "retracted": base["retracted"],
                    "last_present": last_present, "first_absent": first_absent,
                    "first_absent_checkpoint": next((r["checkpoint"] for r in rs if not r["present"]
                                                     and r["t_since_delivery_s"] == first_absent), None)
                    if first_absent is not None else None,
                    "censored": first_absent is None, "reappeared": reappeared})
    return out


# ============================================================================ dry run (fake device)
class FakeDevice(Device):
    """Offline stand-in: every adb call succeeds with plausible empty output."""

    def __init__(self, serial="fake-5554"):
        super().__init__(serial)
        self.calls = []
        self._boot0 = time.time_ns()

    def adb(self, *args, check=True, timeout=120, text=True):
        self.calls.append(args)
        if args and args[0] == "shell":
            return self._shell(args[1])
        return "" if text else b""

    def _shell(self, cmd):
        if "date +%s%N" in cmd and "/proc/uptime" in cmd:
            t = time.time_ns()
            up = (t - self._boot0) / 1e9 + 1000
            return f"{t} {up:.2f} 1.0 {t + 1000}"
        if cmd.strip() == "date +%s%N":
            return str(time.time_ns())
        if cmd.strip() == "cat /proc/uptime":
            return f"{(time.time_ns() - self._boot0) / 1e9 + 1000:.2f} 1.0"
        if cmd.strip() == "date +%z":
            return "+0000"
        if "getprop sys.boot_completed" in cmd:
            return "1"
        return ""

    def root(self):
        return ""

    def wait_boot(self, timeout_s=300):
        return True

    def push(self, local, remote):
        self.calls.append(("push", local, remote))
        return ""

    def pull(self, remote, local, check=False):
        return ""


class FakeChannel:
    name = "drop"
    packages = ["com.google.android.providers.media.module"]

    def __init__(self):
        self.retracted = []

    def set_app_state(self, dev, state):
        return None

    def private_paths(self):
        return []

    def retract(self, receipt):
        self.retracted.append(receipt.trial_id)
        return {"supported": True, "ok": True}


def dry_run(run_dir: str, channel: str = "drop") -> dict:
    """Exercise the full state machine offline: fake device, fake deliveries, all checkpoints
    with time scaled to ~0, then a resume; returns the final state."""
    dev = FakeDevice()
    s = Survival(dev, run_dir, channel=channel, formats=["jpeg", "mp4_h264"], reps=2, dry_run=True,
                 time_scale=0.0)
    s.ch = FakeChannel()
    if not s.state["items"]:
        rng = random.Random(s.state["seed"])
        from pc2.corpus.nonce import new_nonce
        for k in range(4):
            n = new_nonce(rng)
            rec = {"trial_id": n, "channel": channel, "sender_wall_ns": time.time_ns(),
                   "filename": f"media_{k:08d}.jpg", "message_id": f"msg-{n}", "extra": {}}
            s.state["items"].append({"nonce": n, "fmt": "jpeg", "rep": k, "ok": True, "receipt": rec,
                                     "send_wall_ns": rec["sender_wall_ns"], "delivered_host_ns": time.time_ns()})
        s.state["delivered_until_ns"] = time.time_ns()
        s.save()
    s.run(stop_before="reboot")
    s2 = Survival(dev, run_dir, dry_run=True, time_scale=0.0)   # resume from disk
    s2.ch = FakeChannel()
    s2.run()
    return s2.state


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--channel")
    ap.add_argument("--run", required=True, help="run name under runs/ (or a path)")
    ap.add_argument("--formats", default=",".join(DEFAULT_FORMATS))
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--seed", type=int, default=None,
                    help="default: 20261127 + crc32(channel), so runs on different channels never share item ids")
    ap.add_argument("--window", type=float, default=20.0)
    ap.add_argument("--no-24h", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--no-wait", action="store_true", help="stop at a timed checkpoint that is not due yet")
    ap.add_argument("--stop-before", choices=CHECKPOINTS)
    ap.add_argument("--evaluate-only", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    run_dir = a.run if os.path.isabs(a.run) or a.run.startswith("runs/") else os.path.join(REPO, "runs", a.run)
    if a.dry_run:
        st = dry_run(run_dir, a.channel or "drop")
        print(json.dumps({"checkpoints": list(st["checkpoints"]), "retracted": list(st["retracted"])}))
        return
    if a.evaluate_only:
        s = Survival(Device(a.serial) if a.serial else None, run_dir)  # device only for the read-only app-uid lookup
        rows, km = s.evaluate()
        print(f"{len(rows)} rows, {len(km)} KM subjects")
        return
    if not a.resume and not a.channel and not os.path.exists(os.path.join(run_dir, "survival_state.json")):
        ap.error("--channel is required for a new survival run")
    dev = Device(a.serial)
    dev.root()
    s = Survival(dev, run_dir, channel=a.channel, formats=a.formats.split(","), reps=a.reps,
                 seed=a.seed if a.seed is not None else 20261127 + (__import__('zlib').crc32((a.channel or '').encode()) % 100000),
                 window_s=a.window, include_24h=not a.no_24h)
    s.run(stop_before=a.stop_before, no_wait=a.no_wait)


if __name__ == "__main__":
    main()
