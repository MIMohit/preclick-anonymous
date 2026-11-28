"""E9 instrumentation overhead: interleaved, randomised A/B of the reference tracer.

Arms: off = probes registered but every preclick event DISABLED (disabled uprobes install no
breakpoint, the openat kprobe is not armed), on = all preclick events enabled in the
preclick_ref instance (the configuration of a normal trial, minus Perfetto, which is a
separate session and is measured in pc2/observe/overhead.py). Probes are registered ONCE, so
the toggle itself does not perturb the device (low load).

Workloads (each iteration uses a FRESH corpus file with its own nonce):
  jpeg   push to /sdcard/Pictures, MEDIA_SCANNER_SCAN_FILE, poll MediaStore until the row exists
         (scan latency), then MediaProvider thumbnail (`content read .../thumbnail`, ImageDecoder)
  mp4    same, then thumbnail = MediaMetadataRetriever frame extraction (mediaserver
         FrameDecoder, media.extractor, Codec2 AVC in media.swcodec)
Timing is on the device (date +%s%N), so adb latency is excluded. The scan latency includes
`content query` polling (~0.3-0.5 s granularity, identical in both arms).

Behaviour check ("instrumentation must not change behaviour"), per iteration and arm, from the
investigator plane only (the off arm has no reference):
  INDEXED    MediaStore row appeared        METADATA  row has width/height (> 0)
  THUMBNAIL  thumbnail returned and pc2.corpus.decode(thumbnail) == the iteration's nonce
  DECODER_INIT (mp4)  logcat `CCodec: allocate(...)` during the iteration
Rates are compared between arms with Fisher's exact test; latency differences (on - off) are
reported as the median difference with a percentile bootstrap 95 % CI (10 000 resamples).

Order: for each of n pairs, the workload order and the arm order are shuffled (seeded); one
pause of `pause_s` between iterations.

Output (runs/<run>/overhead/): iterations.csv (one row per iteration), overhead.json (summary).
Usage:
  python -m pc2.runner.overhead --serial emulator-5554 --run e9_overhead [--n 30]
  python -m pc2.runner.overhead --dry-run --run _tmp/e9_dry --n 6
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
import shutil
import time

import numpy as np

from pc2.common.device import Device

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
WORKLOADS = {"jpeg": ("images", "Pictures"), "mp4": ("video", "Movies")}
FMT = {"jpeg": "jpeg", "mp4": "mp4_h264"}
STAGES = ("INDEXED", "METADATA", "THUMBNAIL", "DECODER_INIT")

ITER_SH = r"""
f={dev_path}; real={real}
logcat -c
a=$(date +%s%N)
am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://$f >/dev/null
i=0; row=""
while [ $i -lt 60 ]; do
  row=$(content query --uri content://media/external/{coll}/media --projection _id:width:height --where "_data='$real'")
  case "$row" in *_id=*) break;; esac
  sleep 0.2; i=$((i+1))
done
b=$(date +%s%N)
id=$(echo "$row" | sed -n 's/.*_id=\([0-9]*\).*/\1/p' | head -1)
rm -f /data/local/tmp/pc_ovh_th.jpg
if [ -n "$id" ]; then content read --uri content://media/external/{coll}/media/$id/thumbnail > /data/local/tmp/pc_ovh_th.jpg 2>/dev/null; fi
c=$(date +%s%N)
echo "RES scan_ns=$((b-a)) thumb_ns=$((c-b)) id=${{id:-NA}} thumb_bytes=$(stat -c %s /data/local/tmp/pc_ovh_th.jpg 2>/dev/null || echo 0)"
echo "ROW $row"
echo "CCODEC $(logcat -d -s CCodec 2>/dev/null | grep -c 'allocate(')"
"""


# ============================================================================ statistics
def bootstrap_median_diff(on, off, n_boot: int = 10000, seed: int = 0):
    on, off = np.asarray(on, float), np.asarray(off, float)
    on, off = on[~np.isnan(on)], off[~np.isnan(off)]
    if len(on) == 0 or len(off) == 0:
        return {"median_diff": None, "ci_lo": None, "ci_hi": None, "n_on": len(on), "n_off": len(off)}
    rng = np.random.default_rng(seed)
    d = float(np.median(on) - np.median(off))
    bs = np.median(rng.choice(on, (n_boot, len(on))), axis=1) - np.median(rng.choice(off, (n_boot, len(off))), axis=1)
    lo, hi = np.percentile(bs, [2.5, 97.5])
    return {"median_diff": d, "ci_lo": float(lo), "ci_hi": float(hi), "n_on": int(len(on)), "n_off": int(len(off)),
            "median_on": float(np.median(on)), "median_off": float(np.median(off)),
            "rel_diff": d / float(np.median(off)) if np.median(off) else None}


def fisher(a_yes, a_n, b_yes, b_n):
    from scipy.stats import fisher_exact
    if a_n == 0 or b_n == 0:
        return None
    return float(fisher_exact([[a_yes, a_n - a_yes], [b_yes, b_n - b_yes]])[1])


def summarize(rows: list) -> dict:
    out = {"latency": {}, "outcomes": {}}
    for w in WORKLOADS:
        for metric in ("scan_ms", "thumb_ms"):
            on = [r[metric] for r in rows if r["workload"] == w and r["arm"] == "on" and r[metric] is not None]
            off = [r[metric] for r in rows if r["workload"] == w and r["arm"] == "off" and r[metric] is not None]
            out["latency"][f"{w}.{metric}"] = bootstrap_median_diff(on, off)
        for st in STAGES:
            if st == "DECODER_INIT" and w != "mp4":
                continue
            res = {}
            for arm in ("off", "on"):
                rs = [r for r in rows if r["workload"] == w and r["arm"] == arm]
                res[arm] = {"yes": sum(bool(r[st]) for r in rs), "n": len(rs)}
            res["fisher_p"] = fisher(res["on"]["yes"], res["on"]["n"], res["off"]["yes"], res["off"]["n"])
            res["differs"] = res["on"]["yes"] * res["off"]["n"] != res["off"]["yes"] * res["on"]["n"]
            out["outcomes"][f"{w}.{st}"] = res
    out["behaviour_changed"] = any(v["fisher_p"] is not None and v["fisher_p"] < 0.05
                                   for v in out["outcomes"].values())
    return out


# ============================================================================ tracer toggle
class TracerToggle:
    """Register the reference probes once; switch all preclick events on/off per iteration."""

    def __init__(self, dev: Device):
        self.dev = dev
        self.i = None

    def setup(self):
        from pc2.observe import reference as R
        doc = R.load_probes(self.dev)
        probes = [p for p in doc["probes"] if p["resolved"]]
        self.dev.sh(R._teardown_script().replace("\n", "; "))
        tmp = os.path.join(REPO, "runs", "_tmp", ".ovh_setup.sh")
        os.makedirs(os.path.dirname(tmp), exist_ok=True)
        with open(tmp, "w") as f:
            f.write(R._setup_script(probes, 4096, True))
        self.dev.push(tmp, "/data/local/tmp/pc_ovh_setup.sh")
        out = self.dev.sh("sh /data/local/tmp/pc_ovh_setup.sh; rm -f /data/local/tmp/pc_ovh_setup.sh", timeout=300)
        self.i = f"{R.TRACEFS}/instances/{R.INSTANCE}"
        self.groups = (R.UGROUP, R.KGROUP)
        self.registered = sum(1 for l in out.splitlines() if l.startswith("OK "))
        self.set(False)
        return self.registered

    def set(self, on: bool):
        v = 1 if on else 0
        cmds = [f"echo {v} > {self.i}/events/{g}/enable" for g in self.groups]
        cmds += [f"echo {v} > {self.i}/events/sched/sched_process_exec/enable", f"echo {v} > {self.i}/tracing_on"]
        self.dev.sh("; ".join(cmds) + " 2>/dev/null")

    def drain(self) -> dict:
        """Count and clear what the instance recorded since the last drain."""
        out = self.dev.sh(f"grep -v '^#' {self.i}/trace | awk '{{for(i=1;i<=NF;i++) if ($i ~ /:$/ && $(i-1) ~ /^[0-9]+\\.[0-9]+:$/) {{print $i; break}}}}' "
                          f"| sort | uniq -c; echo > {self.i}/trace")
        counts = {}
        for line in out.splitlines():
            p = line.split()
            if len(p) == 2 and p[0].isdigit():
                counts[p[1].rstrip(":")] = int(p[0])
        return counts

    def teardown(self):
        from pc2.observe import reference as R
        return self.dev.sh(R._teardown_script().replace("\n", "; "))


# ============================================================================ one iteration
def run_iteration(dev: Device, workload: str, arm: str, work: str, tog: TracerToggle | None, seed_rng) -> dict:
    from pc2.corpus.nonce import new_nonce
    from pc2.observe.testmedia import corpus_generate
    coll, bucket = WORKLOADS[workload]
    nonce = new_nonce(seed_rng)
    local = corpus_generate(nonce, FMT[workload], os.path.join(work, "media"))
    name = f"pcovh_{os.path.basename(local)}"
    dev_path = f"/sdcard/{bucket}/{name}"
    real = f"/storage/emulated/0/{bucket}/{name}"
    dev.push(local, dev_path)
    if tog:
        tog.set(arm == "on")
    out = dev.sh(ITER_SH.format(dev_path=dev_path, real=real, coll=coll), timeout=180)
    counts = tog.drain() if tog else {}
    if tog:
        tog.set(False)
    m = re.search(r"RES scan_ns=(\d+) thumb_ns=(\d+) id=(\S+) thumb_bytes=(\d+)", out)
    row = re.search(r"ROW (.*)", out)
    cc = re.search(r"CCODEC (\d+)", out)
    rid = m.group(3) if m and m.group(3) != "NA" else None
    w_h = re.search(r"width=(\d+), height=(\d+)", row.group(1)) if row else None
    thumb_ok = False
    thumb_local = os.path.join(work, "thumbs", f"{nonce}.jpg")
    if m and int(m.group(4)) > 0:
        os.makedirs(os.path.dirname(thumb_local), exist_ok=True)
        dev.pull("/data/local/tmp/pc_ovh_th.jpg", thumb_local)
        try:
            from pc2.corpus.decode import decode
            thumb_ok = os.path.exists(thumb_local) and decode(thumb_local) == nonce
        except Exception:  # noqa: BLE001
            thumb_ok = False
    # clean up: file, MediaProvider thumbnail, row
    dev.sh(f"rm -f {dev_path} /storage/emulated/0/{bucket}/.thumbnails/{rid}.jpg /data/local/tmp/pc_ovh_th.jpg; "
           f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://{dev_path} >/dev/null")
    return {"workload": workload, "arm": arm, "nonce": nonce,
            "scan_ms": int(m.group(1)) / 1e6 if m else None, "thumb_ms": int(m.group(2)) / 1e6 if m else None,
            "media_id": rid, "thumb_bytes": int(m.group(4)) if m else 0,
            "INDEXED": rid is not None, "METADATA": bool(w_h and int(w_h.group(1)) > 0 and int(w_h.group(2)) > 0),
            "THUMBNAIL": thumb_ok, "DECODER_INIT": bool(cc and int(cc.group(1)) > 0) if workload == "mp4" else None,
            "ref_event_counts": counts, "t_host_ns": time.time_ns()}


def run(dev: Device, run_dir: str, n: int = 30, seed: int = 20261128, pause_s: float = 1.0,
        workloads=("jpeg", "mp4"), toggle: bool = True) -> dict:
    out_dir = os.path.join(run_dir, "overhead")
    os.makedirs(out_dir, exist_ok=True)
    rng = random.Random(seed)
    tog = TracerToggle(dev) if toggle else None
    registered = tog.setup() if tog else 0
    rows = []
    csv_path = os.path.join(out_dir, "iterations.csv")
    try:
        # one warm-up per workload (JIT, codec service), discarded
        for w in workloads:
            run_iteration(dev, w, "off", out_dir, tog, rng)
        for i in range(n):
            ws = list(workloads)
            rng.shuffle(ws)
            for w in ws:
                arms = ["off", "on"]
                rng.shuffle(arms)
                for arm in arms:
                    for _try in range(4):  # host-sleep guard: an iteration spanning a sleep is void
                        w0, m0 = time.time(), time.monotonic()
                        r = run_iteration(dev, w, arm, out_dir, tog, rng)
                        r["host_sleep_s"] = round((time.time() - w0) - (time.monotonic() - m0), 2)
                        if r["host_sleep_s"] <= 1.0:
                            break
                        print(f"iteration {w}/{arm} spanned a host sleep ({r['host_sleep_s']}s); repeating",
                              flush=True)
                    r["pair"] = i
                    rows.append(r)
                    time.sleep(pause_s)
            _write_csv(csv_path, rows)
    finally:
        if tog:
            tog.teardown()
    summ = summarize(rows)
    summ.update(n_pairs=n, seed=seed, probes_registered=registered, workloads=list(workloads),
                note="off = probes registered, events disabled; on = all preclick events enabled; no Perfetto")
    with open(os.path.join(out_dir, "overhead.json"), "w") as f:
        json.dump(summ, f, indent=1)
    return summ


def _write_csv(path, rows):
    keys = ["pair", "workload", "arm", "nonce", "scan_ms", "thumb_ms", "media_id", "thumb_bytes",
            "INDEXED", "METADATA", "THUMBNAIL", "DECODER_INIT", "ref_event_counts", "t_host_ns"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow({k: (json.dumps(r[k]) if isinstance(r.get(k), dict) else r.get(k)) for k in keys})


# ============================================================================ dry run
class FakeOverheadDevice(Device):
    """Offline stand-in: returns synthetic but well-formed iteration output (NOT a result)."""

    def __init__(self, seed=0):
        super().__init__("fake-ovh")
        self.rng = random.Random(seed)
        self.enabled = False

    def sh(self, cmd, check=False, timeout=120):
        if "events/preclick/enable" in cmd:
            self.enabled = cmd.strip().startswith("echo 1")
            return ""
        if "RES scan_ns" in cmd:
            base = 900e6 if "images" in cmd else 1200e6
            j = self.rng.gauss(0, 60e6) + (20e6 if self.enabled else 0)
            return (f"RES scan_ns={int(base + j)} thumb_ns={int(base / 3 + j)} id=1000000{self.rng.randint(100, 999)} "
                    f"thumb_bytes=0\nROW Row: 0 _id=1, width=640, height=480\nCCODEC {1 if 'video' in cmd else 0}\n")
        if "uniq -c" in cmd:
            return "  12 openat:\n   3 jpeg_read_header:\n" if self.enabled else ""
        if "sh /data/local/tmp/pc_ovh_setup.sh" in cmd:
            return "OK __openat\nOK jpeg_read_header\n"
        return ""

    def push(self, local, remote):
        return ""

    def pull(self, remote, local, check=False):
        return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--run", required=True)
    ap.add_argument("--n", type=int, default=30, help="pairs per workload (= iterations per arm)")
    ap.add_argument("--seed", type=int, default=20261128)
    ap.add_argument("--pause", type=float, default=1.0)
    ap.add_argument("--workloads", default="jpeg,mp4")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    run_dir = a.run if os.path.isabs(a.run) or a.run.startswith("runs/") else os.path.join(REPO, "runs", a.run)
    if a.dry_run:
        import pc2.runner.overhead as me
        dev = FakeOverheadDevice()
        me.TracerToggle.setup = lambda self: (setattr(self, "i", "/fake"), setattr(self, "groups", ("preclick", "preclick_k")), 2)[-1]
        me.TracerToggle.teardown = lambda self: ""
        s = run(dev, run_dir, n=a.n, seed=a.seed, pause_s=0.0, workloads=tuple(a.workloads.split(",")))
        print("DRY RUN (synthetic device output, not a result)")
    else:
        dev = Device(a.serial)
        dev.root()
        s = run(dev, run_dir, n=a.n, seed=a.seed, pause_s=a.pause, workloads=tuple(a.workloads.split(",")))
    for k, v in s["latency"].items():
        print(f"{k:16s} median on-off = {v['median_diff']} ms  CI [{v['ci_lo']}, {v['ci_hi']}]  n={v['n_on']}/{v['n_off']}")
    for k, v in s["outcomes"].items():
        print(f"{k:22s} off {v['off']['yes']}/{v['off']['n']}  on {v['on']['yes']}/{v['on']['n']}  p={v['fisher_p']}")
    print("behaviour_changed:", s["behaviour_changed"])


if __name__ == "__main__":
    main()
