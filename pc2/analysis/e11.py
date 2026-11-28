"""E11 analysis: accuracy of the reference plane's via_provider attribution for SystemUI.

Truth per SystemUI parser event (only format-specific probes carry truth):
  family == picture format  -> the posted picture (X in single/compete, plain decoy Z in decoy)
  family == png             -> an icon (never an item; pictures are JPEG/WebP/HEIF)
Bindings: `final` = reference output (after the per-burst media-kind check);
          `timing` = binding of the timing step alone (final, or the item a kind check rejected).
Trial level (what the paper's SystemUI rows count): a trial "binds X" if any SystemUI staged
event is bound to X; a false binding is any SystemUI staged event bound to Y (or, in decoy and
read_only, to any item).

python -m pc2.analysis.e11 runs/e11_provider/main  -> prints and writes e11_summary.json
"""
from __future__ import annotations

import collections
import json
import os
import sys

from pc2.observe.reference import event_family
from pc2.common.schema import RefEvent  # noqa: F401  (schema reference)

KIND = {"jpeg": "jpeg", "webp": "webp", "heif": "heif"}


class _E:  # minimal object for event_family
    def __init__(self, d):
        self.kind, self.probe = d["kind"], d.get("probe")


def wilson(k, n, z=1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (round(c - h, 3), round(c + h, 3))


def analyse(root):
    ev_stats = collections.defaultdict(collections.Counter)
    trials = []
    for d in sorted(os.listdir(root)):
        vj = os.path.join(root, d, "val.json")
        rj = os.path.join(root, d, "reference", "ref_events.jsonl")
        if not (os.path.exists(vj) and os.path.exists(rj)):
            continue
        s = json.load(open(vj))
        if s.get("error"):
            continue
        x, y = s.get("x"), s.get("y")
        cond, fmt = s["cond"], s["fmt"]
        evs = [json.loads(l) for l in open(rj)]
        sysui = [e for e in evs if e["kind"] in ("uprobe", "slice") and e.get("stage") and
                 "systemui" in ((e["detail"].get("process_name") or "") + (e.get("comm") or "")).lower()]
        t = {"dir": d, "cond": cond, "fmt": fmt, "offset_s": s["offset_s"], "n_sysui": len(sysui),
             "pic_events": 0, "final_x": False, "final_y": False, "final_other": False,
             "timing_x": False, "timing_y": False}
        for e in sysui:
            fam = event_family(_E(e))
            item = e.get("item")
            timing_item = item or e["detail"].get("rejected_item")
            if item == x and x:
                t["final_x"] = True
            elif item and item == y:
                t["final_y"] = True
            elif item:
                t["final_other"] = True
            if timing_item == x and x:
                t["timing_x"] = True
            elif timing_item and timing_item == y:
                t["timing_y"] = True
            if not fam or len(fam) != 1:
                continue
            (f,) = fam
            pic_kind = KIND[fmt] if cond != "decoy" or fmt != "heif" else "jpeg"  # plain decoy Z: HEIF saved as JPEG
            if f == pic_kind:
                truth = "X" if cond in ("single", "compete") else "Z"
                t["pic_events"] += 1
            elif f == "png":
                truth = "icon"
            else:
                truth = "other"
            for mode, b in (("final", item), ("timing", timing_item)):
                lab = "none" if not b else ("X" if b == x and x else "Y" if b == y and y else "other")
                ev_stats[(cond, truth, mode)][lab] += 1
        trials.append(t)

    out = {"n_trials": len(trials), "by_cond": {}, "events": {}}
    for cond in ("single", "compete", "decoy", "read_only"):
        T = [t for t in trials if t["cond"] == cond]
        r = {"n": len(T), "with_picture_decode": sum(t["pic_events"] > 0 for t in T)}
        if cond in ("single", "compete"):
            P = [t for t in T if t["pic_events"] > 0]
            r["final_binds_X"] = [sum(t["final_x"] for t in P), len(P), wilson(sum(t["final_x"] for t in P), len(P))]
            r["timing_binds_X"] = [sum(t["timing_x"] for t in P), len(P)]
        r["final_binds_Y_or_other"] = [sum(t["final_y"] or t["final_other"] for t in T), len(T),
                                       wilson(sum(t["final_y"] or t["final_other"] for t in T), len(T))]
        r["timing_binds_Y"] = [sum(t["timing_y"] for t in T), len(T)]
        if cond in ("compete", "decoy"):
            r["by_offset"] = {}
            for off in sorted({t["offset_s"] for t in T}):
                O = [t for t in T if t["offset_s"] == off]
                r["by_offset"][str(off)] = {"n": len(O), "final_Y": sum(t["final_y"] for t in O),
                                            "timing_Y": sum(t["timing_y"] for t in O),
                                            "final_X": sum(t["final_x"] for t in O)}
        out["by_cond"][cond] = r
    for k, c in sorted(ev_stats.items()):
        out["events"]["|".join(k)] = dict(c)
    # pooled trial-level precision of SystemUI bindings: correct X bindings vs any wrong binding
    corr = sum(t["final_x"] for t in trials)
    wrong = sum(t["final_y"] or t["final_other"] for t in trials)
    out["trial_precision"] = [corr, corr + wrong, wilson(corr, corr + wrong)]
    out["trials"] = trials
    return out


def main():
    root = sys.argv[1]
    out = analyse(root)
    with open(os.path.join(root, "e11_summary.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != "trials"}, indent=1))


if __name__ == "__main__":
    main()
