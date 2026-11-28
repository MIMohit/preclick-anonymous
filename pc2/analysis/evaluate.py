"""Run detector+scorer over many trials and produce tidy pandas frames; ablations.

Frames
  units  : one row per (trial, item, stage) evaluation unit with spec factors and outcome
  trials : one row per trial (overall counts/metrics, timestamp error, attribution, pre/post)
  ts     : one row per matched TP with its signed timestamp error and clock domain
"""
from __future__ import annotations

from dataclasses import asdict

import numpy as np
import pandas as pd

from pc2.common.schema import DETECTOR_SOURCES
from pc2.correlate import detect, score
from pc2.correlate.calibrate import fit_reliabilities
from pc2.correlate.score import prf

from .load import decoy_times, decoys_of, ledger_main, ref_window, unavailable_stages
from .stats import wilson

FACTORS = ("channel", "fmt", "condition", "negative", "app_state", "auto_download",
           "notif_preview", "sender", "as_document", "noise")
DEFAULT_CFG = dict(sources=None, binding="fingerprint", confidence="count", clock="multi",
                   contradictions="surface", infer_parsed=True)
ALL_SOURCES = ("logcat", "mediastore", "fs", "appdata", "notification", "usagestats")


def run_detector(trial, cfg=None, reliabilities=None, use_stored=False):
    cfg = {**DEFAULT_CFG, **(cfg or {})}
    if use_stored and trial.get("detected") is not None:
        return trial["detected"]
    return detect(trial["observations"], trial["anchor_pre"], trial.get("anchor_post"),
                  base_dir=trial["base_dir"], reliabilities=reliabilities, **cfg)


def score_trial(trial, detected, tol_ns=2_000_000_000, unavailable=(), k_res=1.0):
    return score(detected, trial["ref_events"], ledger_main(trial), trial["witness"], trial["spec"],
                 tol_ns, decoys_of(trial), anchors=(trial["anchor_pre"], trial.get("anchor_post")),
                 unavailable_stages=unavailable, k_res=k_res, ref_window=ref_window(trial),
                 item_times=decoy_times(trial))


def evaluate(trials, cfg=None, tol_ns=2_000_000_000, reliabilities=None, use_stored=False,
             label=None, unavailable=None, k_res=1.0):
    """unavailable: stages excluded from P/R/F1 (None = decide via load.unavailable_stages)."""
    if unavailable is None:
        unavailable, _how = unavailable_stages(trials)
    U, T, E = [], [], []
    for tr in trials:
        spec = asdict(tr["spec"])
        fac = {k: spec.get(k) for k in FACTORS}
        det = run_detector(tr, cfg, reliabilities, use_stored)
        sc = score_trial(tr, det, tol_ns, unavailable, k_res)
        for u in sc["units"]:
            U.append(dict(run_id=spec["run_id"], trial_id=spec["trial_id"], rep=spec["rep"], **fac, **u,
                          y=int(u["outcome"] == "tp") if u["truth"] is True else None))
        o = sc["overall"]
        T.append(dict(run_id=spec["run_id"], trial_id=spec["trial_id"], **fac, **o,
                      n_unbound=sc["n_unbound"], foreign=sc["foreign"], abstained=sc["abstained"],
                      ts_median_ns=sc["timestamp_error"]["median_ns"],
                      ts_p95_ns=sc["timestamp_error"]["p95_ns"],
                      attrib_n=sc["attribution"]["n"], attrib_correct=sc["attribution"]["correct"],
                      prepost_n=sc["prepost"]["n"], prepost_correct=sc["prepost"]["correct"],
                      ref_pre_stages=sc["ref_pre_stages"], det_pre_stages=sc["det_pre_stages"],
                      synthetic=tr.get("synthetic", False)))
        for s, dom, err in sc["ts_errors"]:
            E.append(dict(trial_id=spec["trial_id"], stage=s, clock_domain=dom, err_ns=err, **fac))
    units, trials_df, ts = pd.DataFrame(U), pd.DataFrame(T), pd.DataFrame(E)
    if label is not None:
        for df in (units, trials_df, ts):
            df["config"] = label
    return units, trials_df, ts


def summarize(units, trials_df=None, ts=None, by=None):
    """Micro-averaged P/R/F1/specificity with Wilson CIs, optionally grouped."""
    def one(g):
        g = g[~g["outcome"].isin(["unavailable", "out_of_ref_window"])]
        c = g["outcome"].value_counts()
        tm = int(c.get("time_miss", 0))
        tp, fp, fn, tn = int(c.get("tp", 0)), int(c.get("fp", 0)) + tm, int(c.get("fn", 0)) + tm, int(c.get("tn", 0))
        r = prf(tp, fp, fn, tn)
        r["precision_ci"] = wilson(tp, tp + fp)
        r["recall_ci"] = wilson(tp, tp + fn)
        r["specificity_ci"] = wilson(tn, tn + fp)
        r["n_units"] = len(g)
        return pd.Series(r)
    if by:
        units = units[~units["outcome"].isin(["unavailable", "out_of_ref_window"])]
        keys = [by] if isinstance(by, str) else list(by)
        return units.groupby(keys, dropna=False)[[c for c in units.columns if c not in keys]].apply(one).reset_index()
    out = one(units).to_dict()
    if trials_df is not None and len(trials_df):
        out["attribution_accuracy"] = _ratio(trials_df["attrib_correct"].sum(), trials_df["attrib_n"].sum())
        out["prepost_accuracy"] = _ratio(trials_df["prepost_correct"].sum(), trials_df["prepost_n"].sum())
        out["unbound"] = int(trials_df["n_unbound"].sum())
        out["abstained"] = int(trials_df["abstained"].sum())
    if ts is not None and len(ts):
        a = ts["err_ns"].abs()
        out["ts_median_ms"] = float(a.median() / 1e6)
        out["ts_p95_ms"] = float(np.percentile(a, 95) / 1e6)
    else:
        out["ts_median_ms"] = out["ts_p95_ms"] = None
    return out


def parsed_split(units):
    """PARSED outcomes split by evidence: direct (an investigator trace of the parse itself)
    vs inferred (detect._infer_parsed from MediaStore METADATA or DECODED). FN units (truth, no
    detection) are reported once; time_miss counts as FP, as in summarize()."""
    u = units[(units["stage"] == "PARSED") & ~units["outcome"].isin(["unavailable", "out_of_ref_window"])]
    if not len(u):
        return {}
    inf = u["inferred"] if "inferred" in u.columns else pd.Series([None] * len(u), index=u.index)
    det = u["detected"].astype(bool)
    out = {}
    for name, mask in (("direct", det & (inf != True)), ("inferred", det & (inf == True))):  # noqa: E712
        g = u[mask]
        c = g["outcome"].value_counts()
        tm = int(c.get("time_miss", 0))
        tp, fp = int(c.get("tp", 0)), int(c.get("fp", 0)) + tm
        pres = int(g["presence_only"].fillna(False).astype(bool).sum()) if "presence_only" in g.columns else 0
        out[name] = dict(detected=int(len(g)), tp=tp, fp=fp, time_miss=tm, tp_presence=pres,
                         precision=_ratio(tp, tp + fp))
    truth = u[u["truth"] == True]  # noqa: E712
    out["truth_units"] = int(len(truth))
    out["fn_undetected"] = int((truth["outcome"] == "fn").sum())
    for name in ("direct", "inferred"):
        out[name]["recall_share"] = _ratio(out[name]["tp"], len(truth))
    return out


def coverage_unavailable(units):
    """Descriptive detector coverage of reference-unavailable stages (no P/R)."""
    u = units[units["outcome"] == "unavailable"]
    if not len(u):
        return {}
    g = u.groupby(["stage", "role"])["detected"].agg(["sum", "size"]).reset_index()
    return {f"{r.stage}/{r.role}": dict(detected=int(r["sum"]), units=int(r["size"]),
                                        rate=float(r["sum"]) / r["size"]) for _, r in g.iterrows()}


def _ratio(a, b):
    return None if not b else float(a) / float(b)


# ----------------------------------------------------------------------------- ablations
def _row(name, value, units, trials_df, ts):
    s = summarize(units, trials_df, ts)
    return dict(ablation=name, setting=value, **{k: s.get(k) for k in (
        "precision", "recall", "f1", "specificity", "precision_ci", "recall_ci", "specificity_ci",
        "tp", "fp", "fn", "tn", "ts_median_ms", "ts_p95_ms", "attribution_accuracy",
        "prepost_accuracy", "unbound", "abstained")})


def ablate_sources(trials, base=None, tol_ns=2_000_000_000, sources=ALL_SOURCES):
    base = {**DEFAULT_CFG, **(base or {})}
    rows = [_row("sources", "all", *evaluate(trials, {**base, "sources": None}, tol_ns))]
    for s in sources:
        rest = [x for x in sources if x != s]
        rows.append(_row("sources_leave_one_out", f"-{s}", *evaluate(trials, {**base, "sources": rest}, tol_ns)))
        rows.append(_row("sources_single", f"+{s}", *evaluate(trials, {**base, "sources": [s]}, tol_ns)))
    return pd.DataFrame(rows)


def ablate_param(trials, param, values, base=None, tol_ns=2_000_000_000):
    base = {**DEFAULT_CFG, **(base or {})}
    return pd.DataFrame([_row(param, v, *evaluate(trials, {**base, param: v}, tol_ns)) for v in values])


def tolerance_sweep(trials, tols_ns=None, base=None):
    tols_ns = tols_ns or [int(x * 1e6) for x in (50, 100, 200, 500, 1000, 2000, 5000, 10000)]
    base = {**DEFAULT_CFG, **(base or {})}
    dets = [run_detector(tr, base) for tr in trials]
    rows = []
    for tol in tols_ns:
        stored = [dict(tr, detected=d) for tr, d in zip(trials, dets)]
        u, t, e = evaluate(stored, base, tol, use_stored=True)
        rows.append(_row("tolerance", tol / 1e6, u, t, e))
    return pd.DataFrame(rows).rename(columns={"setting": "tol_ms"})


def ablate_confidence(trials, groups, base=None, tol_ns=2_000_000_000, n_splits=5, threshold=0.5):
    """count / best_single / calibrated, with reliabilities fit on training folds only."""
    from sklearn.model_selection import GroupKFold
    base = {**DEFAULT_CFG, **(base or {})}
    rows = [_row("confidence", "count", *evaluate(trials, {**base, "confidence": "count"}, tol_ns))]
    groups = np.asarray(groups)
    k = min(n_splits, len(set(groups.tolist())))
    for mode in ("best_single", "calibrated"):
        parts = []
        for tr_idx, te_idx in GroupKFold(n_splits=k).split(np.zeros(len(trials)), groups=groups):
            rel = fit_reliabilities([trials[i] for i in tr_idx],
                                    cfg={kk: base[kk] for kk in ("binding", "clock", "sources")},
                                    tol_ns=tol_ns)
            parts.append(evaluate([trials[i] for i in te_idx], {**base, "confidence": mode}, tol_ns,
                                  reliabilities=rel))
        u, t, e = (pd.concat([p[i] for p in parts if len(p[i])] or [parts[0][i]], ignore_index=True)
                   for i in range(3))
        rows.append(_row("confidence", mode, u, t, e))
    return pd.DataFrame(rows)


def all_ablations(trials, groups, tol_ns=2_000_000_000):
    return pd.concat([
        ablate_sources(trials, tol_ns=tol_ns),
        ablate_param(trials, "binding", ["fingerprint", "phash", "time", "name"], tol_ns=tol_ns),
        ablate_param(trials, "clock", ["multi", "single", "none"], tol_ns=tol_ns),
        ablate_param(trials, "contradictions", ["surface", "majority", "drop"], tol_ns=tol_ns),
        ablate_param(trials, "infer_parsed", [True, False], tol_ns=tol_ns),
        ablate_confidence(trials, groups, tol_ns=tol_ns),
    ], ignore_index=True)


# processing depth used for the attack-surface heatmap (NOTIFIED is shallow: no media parsing)
DEPTH = ("DELIVERED", "NOTIFIED", "INDEXED", "METADATA", "PARSED", "DECODER_INIT", "DECODED",
         "THUMBNAIL")


def attack_surface(trials_df, ref=True):
    """channel x fmt -> deepest pre-interaction stage (index into DEPTH, -1 = none),
    taking the most common deepest stage across trials of that cell (negatives excluded)."""
    col = "ref_pre_stages" if ref else "det_pre_stages"
    df = trials_df[~trials_df["negative"].astype(bool)].copy()
    order = {s: i for i, s in enumerate(DEPTH)}

    def deepest(stages):
        return max((order[s] for s in stages), default=-1)
    df["depth"] = df[col].apply(deepest)
    g = df.groupby(["channel", "fmt"])["depth"].agg(lambda x: int(pd.Series(x).mode().max()))
    return g.unstack("fmt")


__all__ = ["evaluate", "summarize", "parsed_split", "ablate_sources", "ablate_param", "tolerance_sweep",
           "ablate_confidence", "all_ablations", "attack_surface", "FACTORS", "DETECTOR_SOURCES"]
