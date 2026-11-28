"""Statistics: Wilson CIs, cluster bootstrap, factor-effect models with separation handling.

Decision rule for factor effects (`factor_effects`):
 1. If the outcome is constant within every configuration cell (deterministic measurement:
    replications agree), no sampling model is justified -> method="descriptive": per-cell
    rates with Wilson CIs, no p-values.
 2. Otherwise fit a GEE logistic model (Binomial, exchangeable working correlation, clusters =
    `group`), with robust (sandwich) SEs.
 3. If there is complete/quasi-complete separation (a factor level with all-0/all-1 outcomes,
    non-convergence, or |coef| > 10), fall back to Firth-penalised logistic regression
    (Jeffreys prior), with Wald CIs from the penalised information and, if requested, cluster
    bootstrap CIs. Holm correction across terms in every case.
"""
from __future__ import annotations

import math
import warnings

import numpy as np
import pandas as pd
from scipy import stats as sps


def wilson(k, n, alpha=0.05):
    """Wilson score interval; None when n == 0 (undefined, never 0)."""
    if not n:
        return None
    z = sps.norm.ppf(1 - alpha / 2)
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def bootstrap_ci(df, stat, group_col, n_boot=2000, alpha=0.05, seed=0):
    """Cluster (group) bootstrap percentile CI for stat(df) -> float|None."""
    point = stat(df)
    if point is None:
        return dict(point=None, lo=None, hi=None, n_boot=0)
    rng = np.random.default_rng(seed)
    groups = df[group_col].unique()
    idx = {g: np.flatnonzero(df[group_col].values == g) for g in groups}
    vals = []
    for _ in range(n_boot):
        pick = rng.choice(groups, size=len(groups), replace=True)
        v = stat(df.iloc[np.concatenate([idx[g] for g in pick])])
        if v is not None and not (isinstance(v, float) and math.isnan(v)):
            vals.append(v)
    if not vals:
        return dict(point=point, lo=None, hi=None, n_boot=0)
    lo, hi = np.percentile(vals, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return dict(point=float(point), lo=float(lo), hi=float(hi), n_boot=len(vals))


def deterministic(df, outcome, cell_cols):
    """True if the outcome never varies within a configuration cell that has >= 2 rows."""
    g = df.groupby(list(cell_cols), dropna=False)[outcome].agg(["nunique", "size"])
    rep = g[g["size"] >= 2]
    return bool(len(rep)) and bool((rep["nunique"] <= 1).all()), int(len(rep))


def firth_logit(X, y, max_iter=100, tol=1e-8):
    """Firth (1993) bias-reduced logistic regression. X includes the intercept column."""
    X, y = np.asarray(X, float), np.asarray(y, float)
    b = np.zeros(X.shape[1])
    for _ in range(max_iter):
        eta = np.clip(X @ b, -30, 30)
        p = 1 / (1 + np.exp(-eta))
        W = p * (1 - p)
        XtWX = X.T @ (X * W[:, None])
        try:
            inv = np.linalg.inv(XtWX)
        except np.linalg.LinAlgError:
            inv = np.linalg.pinv(XtWX)
        h = np.einsum("ij,jk,ik->i", X * np.sqrt(W)[:, None], inv, X * np.sqrt(W)[:, None])
        U = X.T @ (y - p + h * (0.5 - p))
        step = inv @ U
        b = b + step
        if np.max(np.abs(step)) < tol:
            break
    eta = np.clip(X @ b, -30, 30)
    p = 1 / (1 + np.exp(-eta))
    cov = np.linalg.pinv(X.T @ (X * (p * (1 - p))[:, None]))
    return b, np.sqrt(np.clip(np.diag(cov), 0, None))


def _holm(p):
    from statsmodels.stats.multitest import multipletests
    p = np.asarray(p, float)
    ok = ~np.isnan(p)
    out = np.full_like(p, np.nan)
    if ok.any():
        out[ok] = multipletests(p[ok], method="holm")[1]
    return out


def _table(terms, coef, se):
    z = coef / np.where(se > 0, se, np.nan)
    pv = 2 * sps.norm.sf(np.abs(z))
    t = pd.DataFrame(dict(term=terms, coef=coef, se=se, odds_ratio=np.exp(coef),
                          ci_lo=np.exp(coef - 1.96 * se), ci_hi=np.exp(coef + 1.96 * se), p=pv))
    t["p_holm"] = _holm(t["p"].values)
    return t


def factor_effects(df, outcome="y", factors=("channel", "fmt", "app_state", "auto_download",
                                             "sender", "noise"),
                   group="fmt", cell_cols=None, force=None):
    """Model P(outcome=1) ~ factors. Returns dict(method, table, note, ...)."""
    import statsmodels.api as sm
    import statsmodels.formula.api as smf
    d = df.dropna(subset=[outcome]).copy()
    d[outcome] = d[outcome].astype(int)
    facs = [f for f in factors if f in d and d[f].nunique(dropna=True) > 1]
    if not len(d) or not facs:
        return dict(method="none", table=None, note="no outcome variation or no varying factors")
    for f in facs:
        d[f] = d[f].astype(str)
    cell_cols = list(cell_cols or facs)
    import patsy
    _y, _X = patsy.dmatrices(f"{outcome} ~ " + " + ".join(f"C({f})" for f in facs), d,
                             return_type="dataframe")
    if force is None and (np.linalg.matrix_rank(_X.values) < _X.shape[1] or len(d) < 5 * _X.shape[1]):
        force = "descriptive"
        insufficient = True
    else:
        insufficient = False
    det, n_rep_cells = deterministic(d, outcome, cell_cols)
    if (det and force is None) or force == "descriptive":
        tab = d.groupby(cell_cols)[outcome].agg(["sum", "size"]).reset_index()
        tab["rate"] = tab["sum"] / tab["size"]
        tab["ci"] = [wilson(k, n) for k, n in zip(tab["sum"], tab["size"])]
        note = ("design rank-deficient or < 5 rows per parameter: too little data for a model; "
                "reporting exact per-cell rates" if insufficient else
                "outcome constant within every replicated configuration cell: "
                "deterministic; reporting exact per-cell rates, no inferential test")
        return dict(method="descriptive", table=tab, n_replicated_cells=n_rep_cells, note=note)
    if d[outcome].nunique() < 2:
        return dict(method="none", table=None, note="outcome constant overall")
    formula = f"{outcome} ~ " + " + ".join(f"C({f})" for f in facs)
    sep = any(d.groupby(f)[outcome].nunique().min() < 2 for f in facs)
    note = []
    if force in (None, "gee") and not (sep and force is None):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                grp = d[group].astype(str) if group in d else np.arange(len(d))
                m = smf.gee(formula, groups=grp, data=d, family=sm.families.Binomial(),
                            cov_struct=sm.cov_struct.Exchangeable()).fit()
            coef, se = m.params.values, m.bse.values
            if np.all(np.isfinite(se)) and np.max(np.abs(coef)) < 10:
                return dict(method="gee", table=_table(list(m.params.index), coef, se),
                            formula=formula, group=group, n=len(d), note="GEE logistic, exchangeable, robust SE")
            note.append("GEE unstable (|coef|>10 or non-finite SE)")
        except Exception as e:  # pragma: no cover
            note.append(f"GEE failed: {e}")
    else:
        note.append("separation detected (a factor level has a constant outcome)")
    import patsy
    y, X = patsy.dmatrices(formula, d, return_type="dataframe")
    b, se = firth_logit(X.values, y.values.ravel())
    return dict(method="firth", table=_table(list(X.columns), b, se), formula=formula, n=len(d),
                note="; ".join(note + ["Firth-penalised logistic (Wald CIs, no clustering)"]))
