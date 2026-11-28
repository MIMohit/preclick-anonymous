"""Artifact persistence across checkpoints (Kaplan-Meier, lifelines).

Input rows (one per artifact): group, last_present (last checkpoint, e.g. seconds after
delivery, at which the artifact was seen), first_absent (first checkpoint at which it was gone;
NaN/None if still present at the last checkpoint observed -> right-censored at last_present).
Checkpoints are discrete, so the disappearance time is only known to lie in
(last_present, first_absent]; we use the conventional discrete-time KM with the event placed at
first_absent (the checkpoint at which absence is first observable). `interval=True` instead
fits lifelines' Turnbull (interval-censored) estimator.
"""
from __future__ import annotations

import numpy as np
import pandas as pd


def km_fit(df, label=None, interval=False):
    from lifelines import KaplanMeierFitter
    lo = df["last_present"].astype(float).values
    hi = df["first_absent"].astype(float).values
    ev = ~np.isnan(hi)
    if np.any(hi[ev] <= lo[ev]):
        raise ValueError("first_absent must be later than last_present")
    kmf = KaplanMeierFitter(label=label)
    if interval and ev.any():
        kmf.fit_interval_censoring(lo, np.where(ev, hi, np.inf), label=label)
    else:
        kmf.fit(np.where(ev, hi, lo), event_observed=ev, label=label)
    return kmf


def km_by_group(df, group_col="group", **kw):
    return {g: km_fit(sub, label=str(g), **kw) for g, sub in df.groupby(group_col)}


def survival_table(df, group_col="group", times=None):
    """Survival probability at checkpoint times per group, with 95% CI, n and censoring."""
    times = times if times is not None else sorted(set(df["last_present"]) |
                                                   set(df["first_absent"].dropna()))
    rows = []
    for g, k in km_by_group(df, group_col).items():
        sub = df[df[group_col] == g]
        ci = k.confidence_interval_survival_function_
        for t in times:
            rows.append(dict(group=g, t=float(t), survival=float(k.survival_function_at_times(t).iloc[0]),
                             ci_lo=float(ci.iloc[:, 0].asof(t)) if t >= ci.index.min() else 1.0,
                             ci_hi=float(ci.iloc[:, 1].asof(t)) if t >= ci.index.min() else 1.0,
                             n=len(sub), n_censored=int(sub["first_absent"].isna().sum()),
                             median=float(k.median_survival_time_)))
    return pd.DataFrame(rows)
