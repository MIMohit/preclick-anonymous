"""Practitioner-tool baseline: ALEAPP vs PreClick, scored against the same kernel reference.

For every trial that ran on the extracted device, three detectors are scored per stage:
  preclick_fullfs  : PreClick detector on the per-trial full-file-system artifacts
  preclick_stock   : PreClick detector on the per-trial stock-acquisition subset
  aleapp           : ALEAPP run once on an end-of-run full-file-system extraction; each trial gets
                     the ALEAPP events inside its own window, bound by time (ALEAPP output carries no
                     content that could be fingerprinted), then the same detector/scorer.
Caveat reported with the numbers: ALEAPP sees the END-OF-RUN device state (a late acquisition);
shared-storage deliveries were purged between trials (harness H1), app-private copies persist.

  python -m pc2.analysis.baseline_compare runs/main1 \
      --aleapp runs/main1/extraction/rx1_end_fullfs_aleapp/observations_aleapp.jsonl \
      --device emulator-5554 --out results/baseline_rx1
"""
from __future__ import annotations

import argparse
import copy
import json
import os

import pandas as pd

from pc2.analysis.evaluate import evaluate, summarize
from pc2.analysis.load import find_trials, load_trial, unavailable_stages
from pc2.common.schema import Observation, load_jsonl

WINDOW_SLACK_NS = 5_000_000_000


def _aleapp_for_trial(rows, trial):
    a0 = trial["anchor_pre"]["realtime_ns"] - WINDOW_SLACK_NS
    post = trial.get("anchor_post") or trial["anchor_pre"]
    a1 = post["realtime_ns"]
    return [r for r in rows if r.clock_domain == "REALTIME" and a0 <= r.t_raw_ns <= a1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--aleapp", required=True)
    ap.add_argument("--device", required=True)
    ap.add_argument("--channels", default="")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    chans = set(filter(None, a.channels.split(",")))
    aleapp_rows = load_jsonl(a.aleapp, Observation)

    trials = []
    for d in find_trials(a.run_dir):
        st = os.path.join(d, "status.json")
        if not (os.path.exists(st) and json.load(open(st)).get("ok")):
            continue
        tr = load_trial(d)
        if tr["spec"].device != a.device or (chans and tr["spec"].channel not in chans):
            continue
        trials.append(tr)
    if not trials:
        raise SystemExit("no trials for that device/channels")
    unavailable, _ = unavailable_stages(trials)

    results, per_trial_aleapp = {}, []
    # PreClick (stored detections from pc2.runner.reprocess)
    results["preclick_fullfs"] = evaluate(trials, use_stored=True, unavailable=unavailable,
                                          label="preclick_fullfs")
    stock = []
    for tr in trials:
        t2 = copy.copy(tr)
        p = os.path.join(tr["dir"], "detected_stock.jsonl")
        from pc2.common.schema import DetectedEvent
        t2["detected"] = load_jsonl(p, DetectedEvent) if os.path.exists(p) else []
        stock.append(t2)
    results["preclick_stock"] = evaluate(stock, use_stored=True, unavailable=unavailable,
                                         label="preclick_stock")
    # ALEAPP
    al = []
    for tr in trials:
        t2 = copy.copy(tr)
        t2["observations"] = _aleapp_for_trial(aleapp_rows, tr)
        t2["detected"] = None
        per_trial_aleapp.append(dict(trial_id=tr["spec"].trial_id, channel=tr["spec"].channel,
                                     n_aleapp_rows=len(t2["observations"]),
                                     stages=sorted({o.stage for o in t2["observations"]})))
        al.append(t2)
    results["aleapp"] = evaluate(al, cfg={"binding": "time"}, unavailable=unavailable, label="aleapp")

    rows = []
    for name, (units, trials_df, ts) in results.items():
        keys = ("tp", "fp", "fn", "tn", "precision", "recall", "specificity")
        o = summarize(units, trials_df, ts)
        rows.append(dict(system=name, stage="ALL", **{k: o.get(k) for k in keys},
                         ts_median_ms=o.get("ts_median_ms")))
        for _, r in summarize(units, by="stage").iterrows():
            rows.append(dict(system=name, stage=r["stage"], **{k: r.get(k) for k in keys}))
        units.to_csv(os.path.join(a.out, f"units_{name}.csv"), index=False)
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(a.out, "baseline_comparison.csv"), index=False)
    pd.DataFrame(per_trial_aleapp).to_csv(os.path.join(a.out, "aleapp_rows_per_trial.csv"), index=False)
    meta = dict(n_trials=len(trials), device=a.device, aleapp_rows_total=len(aleapp_rows),
                unavailable_stages=sorted(unavailable),
                note="ALEAPP sees the end-of-run device state; PreClick collected per trial.")
    json.dump(meta, open(os.path.join(a.out, "meta.json"), "w"), indent=1)
    with pd.option_context("display.width", 160, "display.max_rows", 200):
        print(json.dumps(meta))
        print(df.to_string(index=False))


if __name__ == "__main__":
    main()
