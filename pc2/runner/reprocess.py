"""Reprocess every completed trial of a run with the CURRENT code, offline (no device).

Per trial whose status.json says ok:
  1. reference : pc2.observe.reparse.reparse_trial  -> reference/ref_events.jsonl
                 (first run keeps reference/ref_events.v1.jsonl)
  2. observations: pc2.observe.parsers.parse(trial, "fullfs") -> observations.jsonl
                   and parse(trial, "stock")                  -> observations_stock.jsonl
                 (first run keeps observations.v1.jsonl / observations_stock.v1.jsonl)
  3. detection : pc2.correlate.detect with the default configuration
                 -> detected.jsonl (fullfs) and detected_stock.jsonl (stock)

Trials without status.json or with ok != true are skipped and listed. Writes
<run>/reprocess_summary.json (code version, counts, skipped trials, per-trial errors).

python -m pc2.runner.reprocess runs/<run_id> [--skip-reference] [--skip-detect] [--only TRIAL ...]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import time
import traceback


def completed_trials(run_dir: str):
    """(ok_trials, skipped[(trial, reason)]) among run_dir/<trial>/spec.json directories."""
    ok, skipped = [], []
    for name in sorted(os.listdir(run_dir)):
        td = os.path.join(run_dir, name)
        if not os.path.isfile(os.path.join(td, "spec.json")):
            continue
        sp = os.path.join(td, "status.json")
        if not os.path.exists(sp):
            skipped.append((name, "no status.json"))
            continue
        try:
            with open(sp) as f:
                st = json.load(f)
        except Exception as e:  # noqa: BLE001
            skipped.append((name, f"unreadable status.json: {e}"))
            continue
        if st.get("ok") is not True:
            skipped.append((name, f"status ok={st.get('ok')!r} {str(st.get('error') or '')[:80]}"))
            continue
        ok.append(td)
    return ok, skipped


def _backup(path: str):
    if os.path.exists(path):
        v1 = path[:-len(".jsonl")] + ".v1.jsonl"
        if not os.path.exists(v1):
            shutil.copy(path, v1)


def reprocess_trial(td: str, *, reference=True, detect=True, window_s=5.0) -> dict:
    from pc2.common.schema import dump_jsonl
    from pc2.observe.parsers import parse
    out = {"trial": os.path.basename(td)}
    if reference and os.path.exists(os.path.join(td, "reference", "trace_raw.txt")):
        from pc2.observe.reparse import reparse_trial
        out["n_ref"] = len(reparse_trial(td, window_s))
    for prof, name in (("fullfs", "observations.jsonl"), ("stock", "observations_stock.jsonl")):
        _backup(os.path.join(td, name))
    # parse() always writes observations.jsonl; write both views explicitly afterwards
    obs_stock = parse(td, "stock")
    obs_full = parse(td, "fullfs")
    dump_jsonl(os.path.join(td, "observations_stock.jsonl"), obs_stock)
    dump_jsonl(os.path.join(td, "observations.jsonl"), obs_full)
    out.update(n_obs_full=len(obs_full), n_obs_stock=len(obs_stock))
    if detect:
        from pc2.correlate.detect import detect as run_detect
        from pc2.correlate.detect import load_detector_inputs
        _obs, pre, post = load_detector_inputs(td)
        ev = run_detect(obs_full, pre, post, base_dir=td)
        dump_jsonl(os.path.join(td, "detected.jsonl"), ev)
        ev_s = run_detect(obs_stock, pre, post, base_dir=td)
        dump_jsonl(os.path.join(td, "detected_stock.jsonl"), ev_s)
        out.update(n_det=len(ev), n_det_stock=len(ev_s))
    return out


def _git_rev():
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                              cwd=os.path.dirname(os.path.abspath(__file__))).stdout.strip() or None
    except Exception:  # noqa: BLE001
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pc2.runner.reprocess")
    ap.add_argument("run_dir")
    ap.add_argument("--skip-reference", action="store_true", help="do not rebuild reference/ref_events.jsonl")
    ap.add_argument("--skip-detect", action="store_true")
    ap.add_argument("--only", nargs="*", help="restrict to these trial ids")
    ap.add_argument("--window", type=float, default=5.0)
    a = ap.parse_args(argv)
    trials, skipped = completed_trials(a.run_dir)
    if a.only:
        trials = [t for t in trials if os.path.basename(t) in set(a.only)]
    rows, errors = [], {}
    t0 = time.time()
    for td in trials:
        try:
            r = reprocess_trial(td, reference=not a.skip_reference, detect=not a.skip_detect,
                                window_s=a.window)
            rows.append(r)
            print(f"{r['trial']:<14} " + " ".join(f"{k}={v}" for k, v in r.items() if k != "trial"), flush=True)
        except Exception as e:  # noqa: BLE001
            errors[os.path.basename(td)] = f"{type(e).__name__}: {e}"
            print(f"{os.path.basename(td):<14} ERROR {e}", flush=True)
            traceback.print_exc()
    for name, why in skipped:
        print(f"{name:<14} SKIPPED ({why})")
    summ = {"run_dir": a.run_dir, "git_rev": _git_rev(), "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "duration_s": round(time.time() - t0, 1), "n_processed": len(rows), "n_errors": len(errors),
            "skipped": dict(skipped), "errors": errors, "trials": rows,
            "steps": {"reference": not a.skip_reference, "observations": True, "detect": not a.skip_detect}}
    with open(os.path.join(a.run_dir, "reprocess_summary.json"), "w") as f:
        json.dump(summ, f, indent=1)
    print(f"processed {len(rows)}, skipped {len(skipped)}, errors {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
