"""Rebuild reference/ref_events.jsonl offline (no device) from a trial's saved raw data.

Inputs per trial (reference/): trace_raw.txt (+ trace_raw_ns.txt when present), ps_snapshots.jsonl,
probes_used.json, perfetto.pftrace, files/ (pulled opened files). Trials recorded before
trace_raw_ns.txt existed recover their ns timestamps from the previous ref_events.jsonl
(same parse -> same row index -> same ref_id); otherwise the µs text timestamps are used.
The previous ref_events.jsonl is kept once as ref_events.v1.jsonl.

python -m pc2.observe.reparse runs/<run_id> [--window 5] [--quiet]
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import shutil

from pc2.common.schema import STAGES

from . import probecat
from .reference import (build_events, finish_reference, parse_trace, perfetto_slices,
                        write_reference)


def _load_jsonl(p):
    out = []
    if os.path.exists(p):
        with open(p) as f:
            out = [json.loads(l) for l in f if l.strip()]
    return out


def trial_dirs(root: str) -> list:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        if os.path.basename(dirpath) == "reference" and "trace_raw.txt" in filenames:
            out.append(os.path.dirname(dirpath))
            dirnames[:] = []
    return sorted(out)


def reparse_trial(trial_dir: str, window_s: float = 5.0) -> list:
    ref_dir = os.path.join(trial_dir, "reference")
    with open(os.path.join(ref_dir, "trace_raw.txt"), errors="replace") as f:
        fmt = f.read()
    raw = None
    rp = os.path.join(ref_dir, "trace_raw_ns.txt")
    if os.path.exists(rp):
        with open(rp, errors="replace") as f:
            raw = f.read()
    pu = {}
    pj = os.path.join(ref_dir, "probes_used.json")
    if os.path.exists(pj):
        with open(pj) as f:
            pu = json.load(f)
    meta = dict(pu.get("meta", {}))
    probes = pu.get("probes", [])
    cur = {n: probecat.STAGE_OVERRIDE.get(n, st) for n, _l, _r, st, _note in probecat.CATALOGUE}
    for p in probes:  # apply the CURRENT stage semantics to probes recorded under older ones
        if p.get("name") in cur and cur[p["name"]] != p.get("stage"):
            p["stage_recorded"] = p.get("stage")
            p["stage"] = cur[p["name"]]
    old_path = os.path.join(ref_dir, "ref_events.jsonl")
    v1 = os.path.join(ref_dir, "ref_events.v1.jsonl")
    if os.path.exists(old_path) and not os.path.exists(v1):
        shutil.copy(old_path, v1)
    old = _load_jsonl(v1 if os.path.exists(v1) else old_path)

    rows, pinfo = parse_trace(fmt, raw)
    if raw is None and old:  # recover ns timestamps by row index
        ns = {}
        for e in old:
            rid = e.get("ref_id", "")
            if rid[:1] in "kxur" and rid[1:].isdigit() and (e.get("detail") or {}).get("t_res_ns") == 1:
                ns[int(rid[1:])] = e["t_boot_ns"]
        rec = 0
        for n, r in enumerate(rows):
            if n in ns and abs(ns[n] - r["ts"]) <= 1000:
                r["ts"], r["res"] = ns[n], 1
                rec += 1
        pinfo["ns_recovered_from_v1"] = rec
    meta["parse"] = pinfo

    pf = os.path.join(ref_dir, "perfetto.pftrace")
    pinfo_pf = dict(meta.get("perfetto") or {})
    slices = perfetto_slices(pf, pinfo_pf) if os.path.exists(pf) else []
    if not slices and old:  # fall back to slices stored in v1
        slices = [{"ts": e["t_boot_ns"], "dur": (e.get("detail") or {}).get("dur_ns", 0), "name": e.get("probe"),
                   "tid": e.get("tid"), "pid": e.get("pid"), "pname": e.get("comm")}
                  for e in old if e.get("kind") == "slice"]
        pinfo_pf["slices_from_v1"] = len(slices)
    meta["perfetto"] = pinfo_pf
    snaps = _load_jsonl(os.path.join(ref_dir, "ps_snapshots.jsonl"))
    events = build_events(rows, slices, snaps, probes)
    meta["post_hoc"] = {k: v for k, v in (meta.get("post_hoc") or {}).items()
                        if k in ("candidates", "pulled", "tar_error")}
    meta["reparsed"] = True
    finish_reference(events, ref_dir, trial_dir, int(window_s * 1e9), meta)
    write_reference(ref_dir, events, meta, probes)
    return events


def _trial_items(trial_dir: str):
    item = None
    sp = os.path.join(trial_dir, "spec.json")
    if not os.path.exists(sp) and trial_dir.endswith(("_thumb", "_open")):
        base = trial_dir.rsplit("_", 1)[0]
        sp = base + "_pre/spec.json" if not base.endswith("_pre") else base + "/spec.json"
    if os.path.exists(sp):
        with open(sp) as f:
            item = json.load(f).get("trial_id")
    if item is None:  # validation open trial: nonce only in the pulled media name? use ledger
        lp = os.path.join(trial_dir, "ledger.json")
        if os.path.exists(lp):
            with open(lp) as f:
                item = json.load(f).get("trial_id")
    decoys = []
    np_ = os.path.join(trial_dir, "noise.json")
    if os.path.exists(np_):
        with open(np_) as f:
            decoys = [d["nonce"] for d in json.load(f).get("decoys", []) if "nonce" in d]
    return item, decoys


def summarize(trial_dir: str, events) -> dict:
    item, decoys = _trial_items(trial_dir)
    per = collections.defaultdict(set)
    for e in events:
        if e.item:
            for s in (e.detail.get("stages") or ([e.stage] if e.stage else [])):
                per[e.item].add(s)
    order = lambda ss: [s for s in STAGES if s in ss]
    return {"trial": os.path.basename(trial_dir), "item": item, "item_stages": order(per.get(item, set())),
            "decoys": {d: order(per.get(d, set())) for d in decoys},
            "other_items": {k: order(v) for k, v in per.items() if k != item and k not in decoys}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--window", type=float, default=5.0)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    out = []
    for t in trial_dirs(a.root):
        ev = reparse_trial(t, a.window)
        s = summarize(t, ev)
        out.append(s)
        if not a.quiet:
            print(f"{os.path.relpath(t, a.root):<28} item={s['item']} stages={s['item_stages']}")
            for d, st in s["decoys"].items():
                print(f"{'':<28} decoy={d} stages={st}")
            if s["other_items"]:
                print(f"{'':<28} other items: {s['other_items']}")
    with open(os.path.join(a.root, "reparse_summary.json"), "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
