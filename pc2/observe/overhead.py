"""Reference-tracer overhead: time N MediaProvider thumbnail generations with the tracer off
vs on. Each iteration deletes the cached thumbnail so MediaProvider really re-decodes:
image -> ImageDecoder/Skia in MediaProvider; video -> MediaMetadataRetriever -> mediaserver
FrameDecoder -> media.extractor + mediaswcodec (Codec2 AVC). Timing is done on the device
(date +%s%N around `content read .../thumbnail`, which includes app_process startup of the
`content` tool, so the absolute numbers are dominated by that and the delta is what matters).

python -m pc2.observe.overhead [--n 8] [--serial emulator-5554]
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time

from pc2.common.device import Device

from .reference import ReferenceTracer
from .testmedia import corpus_generate, new_nonce

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def _setup_media(dev: Device, work: str) -> dict:
    out = {}
    for fmt, coll, thumbdir in (("jpeg", "images", "Pictures"), ("mp4_h264", "video", "Movies")):
        n = new_nonce()
        p = corpus_generate(n, fmt, work)
        dest = f"/sdcard/Download/ovh_{os.path.basename(p)}"
        dev.push(p, dest)
        dev.sh(f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://{dest}")
        time.sleep(3)
        real = dest.replace("/sdcard/", "/storage/emulated/0/")
        q = dev.sh(f"content query --uri content://media/external/{coll}/media --projection _id "
                   f"--where \"_data='{real}'\"")
        rid = q.split("_id=")[1].split()[0].strip(",") if "_id=" in q else None
        out[fmt] = {"nonce": n, "device_path": dest, "id": rid,
                    "uri": f"content://media/external/{coll}/media/{rid}/thumbnail",
                    "thumb": f"/storage/emulated/0/{thumbdir}/.thumbnails/{rid}.jpg"}
    return out


def _time_once(dev: Device, m: dict) -> int | None:
    out = dev.sh(f"rm -f {m['thumb']}; sync; a=$(date +%s%N); content read --uri {m['uri']} > /dev/null; "
                 f"b=$(date +%s%N); echo $((b-a))", timeout=120)
    try:
        return int(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


def _series(dev, media, n, pause_s=1.0):
    res = {k: [] for k in media}
    for _ in range(n):
        for k, m in media.items():
            v = _time_once(dev, m)
            if v:
                res[k].append(v)
            time.sleep(pause_s)
    return res


def _stats(xs):
    if not xs:
        return None
    return {"n": len(xs), "median_ms": statistics.median(xs) / 1e6, "mean_ms": statistics.mean(xs) / 1e6,
            "stdev_ms": (statistics.stdev(xs) / 1e6) if len(xs) > 1 else 0.0,
            "min_ms": min(xs) / 1e6, "max_ms": max(xs) / 1e6}


def run(serial: str = "emulator-5554", n: int = 8, out_dir: str | None = None) -> dict:
    dev = Device(serial)
    dev.root()
    out_dir = out_dir or os.path.join(REPO, "runs", "_validation", "overhead")
    os.makedirs(out_dir, exist_ok=True)
    media = _setup_media(dev, os.path.join(out_dir, "media"))
    for m in media.values():  # warm-up (JIT, page cache, codec service)
        _time_once(dev, m)
    report = {"n": n, "media": media, "conditions": {}}
    order = [("off", None), ("uprobes_kprobe", False), ("uprobes_kprobe_perfetto", True), ("off_again", None)]
    for name, perf in order:
        tracer = None
        if perf is not None:
            tracer = ReferenceTracer(dev, perfetto=perf).start(os.path.join(out_dir, name))
        raw = _series(dev, media, n)
        n_events = None
        if tracer:
            ev = tracer.stop()
            n_events = {"uprobe": sum(e.kind == "uprobe" for e in ev), "open": sum(e.kind == "open" for e in ev),
                        "slice": sum(e.kind == "slice" for e in ev)}
        report["conditions"][name] = {k: _stats(v) for k, v in raw.items()}
        report["conditions"][name]["ref_events"] = n_events
        report["conditions"][name]["raw_ns"] = raw
    base = {}
    for k in media:
        offs = [report["conditions"][c][k]["median_ms"] for c in ("off", "off_again")
                if report["conditions"][c][k]]
        base[k] = statistics.mean(offs) if offs else None
    report["delta_median_ms"] = {
        c: {k: (report["conditions"][c][k]["median_ms"] - base[k]) if base[k] and report["conditions"][c][k] else None
            for k in media} for c in ("uprobes_kprobe", "uprobes_kprobe_perfetto")}
    report["delta_median_pct"] = {
        c: {k: (100 * v / base[k]) if v is not None and base[k] else None for k, v in d.items()}
        for c, d in report["delta_median_ms"].items()}
    for m in media.values():
        dev.sh(f"rm -f {m['device_path']} {m['thumb']}")
        dev.sh(f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://{m['device_path']}")
    with open(os.path.join(out_dir, "overhead.json"), "w") as f:
        json.dump(report, f, indent=1)
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--n", type=int, default=8)
    a = ap.parse_args()
    r = run(a.serial, a.n)
    for c, d in r["conditions"].items():
        print(c, {k: (round(v["median_ms"], 1) if isinstance(v, dict) and v and "median_ms" in v else v)
                  for k, v in d.items() if k != "raw_ns"})
    print("delta median ms:", json.dumps(r["delta_median_ms"]))
    print("delta median %:", json.dumps(r["delta_median_pct"]))
    sys.exit(0)
