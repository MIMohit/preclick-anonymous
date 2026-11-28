"""python -m pc2.analysis.cli runs/<run_id> --out results/<run_id> [--tol-ms 2000]

Runs the detector (default config) + scorer over every trial, writes tidy CSVs, summary JSON,
ablation tables and figures. Refuses SYNTHETIC fixture runs unless --allow-synthetic (tests).
"""
from __future__ import annotations

import argparse
import json
import os

from . import evaluate as ev
from . import figures
from .load import load_run
from .stats import factor_effects


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pc2.analysis.cli")
    ap.add_argument("run_dir")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tol-ms", type=float, default=2000)
    ap.add_argument("--group", default="trial_id", help="CV grouping: trial_id or fmt")
    ap.add_argument("--no-ablations", action="store_true")
    ap.add_argument("--allow-synthetic", action="store_true")
    a = ap.parse_args(argv)
    trials = load_run(a.run_dir, allow_synthetic=a.allow_synthetic)
    if not trials:
        raise SystemExit(f"no trials under {a.run_dir}")
    synth = any(t["synthetic"] for t in trials)
    tol = int(a.tol_ms * 1e6)
    os.makedirs(a.out, exist_ok=True)
    from .load import unavailable_stages
    unavail, how = unavailable_stages(trials)
    units, tdf, ts = ev.evaluate(trials, tol_ns=tol, unavailable=unavail)
    units.to_csv(os.path.join(a.out, "units.csv"), index=False)
    tdf.to_csv(os.path.join(a.out, "trials.csv"), index=False)
    ts.to_csv(os.path.join(a.out, "ts_errors.csv"), index=False)
    summ = dict(synthetic=synth, n_trials=len(trials), overall=ev.summarize(units, tdf, ts),
                unavailable_stages=sorted(unavail), reference_unavailable=sorted(unavail),
                unavailable_rule=how,
                out_of_ref_window=units[units["outcome"] == "out_of_ref_window"].groupby("stage").size().to_dict(),
                unavailable_coverage=ev.coverage_unavailable(units),
                per_stage=ev.summarize(units, by="stage").to_dict("records"),
                parsed_direct_vs_inferred=ev.parsed_split(units),
                presence_only_tp=(units[units["presence_only"].fillna(False).astype(bool)]
                                  .groupby("stage").size().to_dict()
                                  if "presence_only" in units.columns else {}))
    fe = factor_effects(units[units["role"] == "trial"], outcome="y", group="fmt")
    summ["factor_effects"] = dict(method=fe["method"], note=fe["note"],
                                  table=None if fe["table"] is None else fe["table"].to_dict("records"))
    figures.heatmap(ev.attack_surface(tdf), os.path.join(a.out, "fig_attack_surface.pdf"), synth)
    if not a.no_ablations:
        groups = [getattr(t["spec"], a.group) if a.group != "trial_id" else t["spec"].trial_id for t in trials]
        abl = ev.all_ablations(trials, groups, tol)
        abl.to_csv(os.path.join(a.out, "ablations.csv"), index=False)
        sw = ev.tolerance_sweep(trials)
        sw.to_csv(os.path.join(a.out, "tolerance_sweep.csv"), index=False)
        figures.ablation_bars(abl, os.path.join(a.out, "fig_ablations.pdf"), synthetic=synth)
        figures.tolerance_curve(sw, os.path.join(a.out, "fig_tolerance.pdf"), synthetic=synth)
        from pc2.correlate.calibrate import cross_validate
        cv = cross_validate(trials, groups, tol_ns=tol)
        summ["calibration"] = {k: cv[k] for k in ("n", "brier", "ece", "base_rate", "folds")}
        summ["calibration"]["baseline_count"] = {k: cv["baseline_count"][k] for k in ("brier", "ece")}
        figures.reliability_diagram({"calibrated (NB)": cv["bins"], "count rule": cv["baseline_count"]["bins"]},
                                    os.path.join(a.out, "fig_reliability.pdf"), synthetic=synth)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summ, f, indent=1, default=str)
    print(json.dumps(summ["overall"], default=str, indent=1))


if __name__ == "__main__":
    main()
