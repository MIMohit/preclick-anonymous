"""Learn per-(source family, stage) reliabilities and evaluate calibration without leakage.

Model: each candidate (item, stage) group produced by the detector is a binary prediction
"this processing event really happened (per the reference, within tol)". For every stage we
estimate, with Laplace smoothing alpha,
    prior  = P(true group)
    tpr_f  = P(family f reported | true),  fpr_f = P(family f reported | false)
    prec_f = P(true | family f reported)
naive_bayes : log-odds = logit(prior) + sum_f present log(tpr/fpr) + sum_f absent log((1-tpr)/(1-fpr))
noisy_or    : p = 1 - prod_{f present} (1 - prec_f)
Stages with < min_n training candidates use the pooled ("global") estimates.

Training labels need the reference, so callers pass already-loaded trial dicts (see
pc2.analysis.load.load_trial); this module never opens reference/ledger/witness files.
Evaluation: GroupKFold over trials (or formats) so no item contributes to both its own
training and test fold. Reports Brier score, ECE and reliability-diagram bins.
"""
from __future__ import annotations

from collections import defaultdict

import numpy as np

from pc2.common.schema import STAGES

from .detect import _p_calibrated, detect
from .score import match_events

DEFAULT_CFG = dict(binding="fingerprint", clock="multi", contradictions="majority", sources=None)


def candidates(trial: dict, cfg=None, tol_ns=2_000_000_000):
    """trial: dict(observations, anchor_pre, anchor_post, ref_events, base_dir). Returns a list
    of dicts(stage, fams, y) for bound candidate groups."""
    cfg = {**DEFAULT_CFG, **(cfg or {})}
    ev = detect(trial["observations"], trial["anchor_pre"], trial.get("anchor_post"),
                confidence="count", base_dir=trial.get("base_dir"), **cfg)
    ys = match_events(ev, trial["ref_events"], tol_ns)
    return [dict(stage=e.stage, fams=frozenset(e.detail["families"]), y=bool(y))
            for e, y in zip(ev, ys) if y is not None]


def _fit_counts(rows, fams_all, alpha):
    n = len(rows)
    nt = sum(r["y"] for r in rows)
    nf = n - nt
    lik, prec = {}, {}
    for f in fams_all:
        ct = sum(1 for r in rows if r["y"] and f in r["fams"])
        cf = sum(1 for r in rows if not r["y"] and f in r["fams"])
        lik[f] = ((ct + alpha) / (nt + 2 * alpha), (cf + alpha) / (nf + 2 * alpha))
        prec[f] = (ct + alpha) / (ct + cf + 2 * alpha)
    return dict(n=n, n_true=nt, prior=(nt + alpha) / (n + 2 * alpha), lik=lik, precision=prec)


def fit_from_candidates(rows, model="naive_bayes", alpha=1.0, min_n=20):
    fams_all = sorted({f for r in rows for f in r["fams"]})
    rel = dict(model=model, alpha=alpha, families=fams_all, stages={},
               **{"global": _fit_counts(rows, fams_all, alpha) if rows else None})
    by = defaultdict(list)
    for r in rows:
        by[r["stage"]].append(r)
    for s in STAGES:
        if len(by[s]) >= min_n:
            rel["stages"][s] = _fit_counts(by[s], fams_all, alpha)
    return rel


def fit_reliabilities(train_trials, cfg=None, model="naive_bayes", alpha=1.0, min_n=20,
                      tol_ns=2_000_000_000):
    rows = [c for t in train_trials for c in candidates(t, cfg, tol_ns)]
    return fit_from_candidates(rows, model, alpha, min_n)


calibrate = fit_reliabilities  # CONTRACTS name


def predict(rel, rows):
    return np.array([_p_calibrated(set(r["fams"]), r["stage"], rel) for r in rows], float)


# ----------------------------------------------------------------------------- metrics
def brier(p, y):
    p, y = np.asarray(p, float), np.asarray(y, float)
    return None if len(p) == 0 else float(np.mean((p - y) ** 2))


def reliability_bins(p, y, n_bins=10):
    p, y = np.asarray(p, float), np.asarray(y, float)
    edges = np.linspace(0, 1, n_bins + 1)
    idx = np.clip(np.digitize(p, edges[1:-1]), 0, n_bins - 1)
    out = []
    for b in range(n_bins):
        m = idx == b
        out.append(dict(lo=float(edges[b]), hi=float(edges[b + 1]), n=int(m.sum()),
                        mean_p=float(p[m].mean()) if m.any() else None,
                        frac_true=float(y[m].mean()) if m.any() else None))
    return out


def ece(p, y, n_bins=10):
    if len(p) == 0:
        return None
    bins = reliability_bins(p, y, n_bins)
    n = len(p)
    return float(sum(b["n"] / n * abs(b["mean_p"] - b["frac_true"]) for b in bins if b["n"]))


def cross_validate(trials, groups, n_splits=5, cfg=None, model="naive_bayes", alpha=1.0,
                   min_n=20, tol_ns=2_000_000_000, n_bins=10):
    """Grouped K-fold calibration evaluation. `groups[i]` is the group key of trials[i]
    (trial id, or format for leave-format-out). Returns out-of-fold predictions and metrics,
    with the count-rule confidence n/(n+1) as a baseline."""
    from sklearn.model_selection import GroupKFold
    cand = [candidates(t, cfg, tol_ns) for t in trials]
    groups = np.asarray(groups)
    k = min(n_splits, len(set(groups.tolist())))
    if k < 2:
        raise ValueError("need >= 2 groups for grouped cross-validation")
    P, Y, B, S = [], [], [], []
    for tr, te in GroupKFold(n_splits=k).split(np.zeros(len(trials)), groups=groups):
        rel = fit_from_candidates([c for i in tr for c in cand[i]], model, alpha, min_n)
        test = [c for i in te for c in cand[i]]
        if not test:
            continue
        P.extend(predict(rel, test))
        Y.extend(c["y"] for c in test)
        B.extend(len(c["fams"]) / (len(c["fams"]) + 1) for c in test)
        S.extend(c["stage"] for c in test)
    P, Y, B = np.array(P), np.array(Y, float), np.array(B)
    return dict(n=len(P), model=model, folds=k, p=P.tolist(), y=Y.tolist(), stage=S,
                brier=brier(P, Y), ece=ece(P, Y, n_bins), bins=reliability_bins(P, Y, n_bins),
                baseline_count=dict(brier=brier(B, Y), ece=ece(B, Y, n_bins),
                                    bins=reliability_bins(B, Y, n_bins)),
                base_rate=float(Y.mean()) if len(Y) else None)
