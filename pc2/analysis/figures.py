"""Publication figures (vector PDF, Okabe-Ito colour-blind-safe palette, ACM widths).

Every figure drawn from synthetic fixture data is stamped "SYNTHETIC TEST DATA - NOT RESULTS".
"""
from __future__ import annotations

import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from .evaluate import DEPTH  # noqa: E402

SINGLE_COL = 3.33
DOUBLE_COL = 7.0
OKABE_ITO = ["#0072B2", "#E69F00", "#009E73", "#D55E00", "#CC79A7", "#56B4E9", "#F0E442", "#000000"]

plt.rcParams.update({
    "font.size": 7, "axes.titlesize": 7, "axes.labelsize": 7, "legend.fontsize": 6,
    "xtick.labelsize": 6, "ytick.labelsize": 6, "pdf.fonttype": 42, "ps.fonttype": 42,
    "axes.spines.top": False, "axes.spines.right": False, "axes.prop_cycle":
        matplotlib.cycler(color=OKABE_ITO), "figure.dpi": 150, "savefig.bbox": "tight",
})


def _finish(fig, path, synthetic):
    if synthetic:
        fig.text(0.5, 0.5, "SYNTHETIC TEST DATA - NOT RESULTS", ha="center", va="center",
                 rotation=25, fontsize=14, color="red", alpha=0.35)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path


def heatmap(depth_df, path, synthetic=False, title="Deepest pre-interaction stage"):
    """depth_df: channel x fmt table of DEPTH indices (-1 = none)."""
    from matplotlib.colors import BoundaryNorm, ListedColormap
    labels = ["none"] + list(DEPTH)
    cmap = ListedColormap(["#f0f0f0"] + list(plt.get_cmap("cividis")(np.linspace(0.05, 0.95, len(DEPTH)))))
    norm = BoundaryNorm(np.arange(-1.5, len(DEPTH) + 0.5), cmap.N)
    v = depth_df.values.astype(float)
    fig, ax = plt.subplots(figsize=(DOUBLE_COL if v.shape[1] > 6 else SINGLE_COL, 0.35 * v.shape[0] + 1))
    im = ax.imshow(np.nan_to_num(v, nan=-1), cmap=cmap, norm=norm, aspect="auto")
    ax.set_xticks(range(v.shape[1]), depth_df.columns, rotation=40, ha="right")
    ax.set_yticks(range(v.shape[0]), depth_df.index)
    for i in range(v.shape[0]):
        for j in range(v.shape[1]):
            if not np.isnan(v[i, j]):
                ax.text(j, i, labels[int(v[i, j]) + 1][:6], ha="center", va="center", fontsize=5,
                        color="black" if (v[i, j] >= 4 or v[i, j] < 0) else "white")
    cb = fig.colorbar(im, ax=ax, ticks=range(-1, len(DEPTH)))
    cb.ax.set_yticklabels(labels)
    ax.set_title(title)
    return _finish(fig, path, synthetic)


def ablation_bars(abl, path, metric="f1", synthetic=False):
    """abl: DataFrame from evaluate.all_ablations (columns ablation, setting, metric)."""
    groups = list(dict.fromkeys(abl["ablation"]))
    fig, axes = plt.subplots(1, len(groups), figsize=(DOUBLE_COL, 1.8), sharey=True, squeeze=False)
    for ax, g, c in zip(axes[0], groups, OKABE_ITO * 3):
        sub = abl[abl["ablation"] == g]
        vals = [np.nan if x is None else x for x in sub[metric]]
        ax.bar(range(len(sub)), vals, color=c)
        ci_col = f"{metric}_ci"
        if ci_col in sub:
            for i, ci in enumerate(sub[ci_col]):
                if ci is not None and not (isinstance(ci, float) and np.isnan(ci)):
                    ax.plot([i, i], ci, color="black", lw=0.8)
        ax.set_xticks(range(len(sub)), [str(s) for s in sub["setting"]], rotation=60, ha="right")
        ax.set_title(g.replace("_", " "))
        ax.set_ylim(0, 1.05)
    axes[0][0].set_ylabel(metric)
    return _finish(fig, path, synthetic)


def tolerance_curve(sweep, path, synthetic=False):
    fig, ax = plt.subplots(figsize=(SINGLE_COL, 2.0))
    for m, c in zip(("precision", "recall", "f1"), OKABE_ITO):
        y = [np.nan if v is None else v for v in sweep[m]]
        ax.plot(sweep["tol_ms"], y, marker="o", ms=2.5, label=m, color=c)
    ax.set_xscale("log")
    ax.set_xlabel("matching tolerance (ms)")
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False)
    return _finish(fig, path, synthetic)


def reliability_diagram(bins_by_model, path, synthetic=False):
    """bins_by_model: {name: reliability_bins list}."""
    fig, ax = plt.subplots(figsize=(SINGLE_COL, SINGLE_COL * 0.8))
    ax.plot([0, 1], [0, 1], ls="--", color="grey", lw=0.8)
    for (name, bins), c in zip(bins_by_model.items(), OKABE_ITO):
        xs = [b["mean_p"] for b in bins if b["n"]]
        ys = [b["frac_true"] for b in bins if b["n"]]
        ax.plot(xs, ys, marker="o", ms=3, label=name, color=c)
    ax.set_xlabel("predicted confidence")
    ax.set_ylabel("observed frequency")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.legend(frameon=False)
    return _finish(fig, path, synthetic)


def km_curves(fits, path, synthetic=False, xlabel="time since delivery (s)"):
    fig, ax = plt.subplots(figsize=(SINGLE_COL, 2.0))
    for (name, k), c in zip(fits.items(), OKABE_ITO):
        sf = k.survival_function_
        ax.step(sf.index, sf.iloc[:, 0], where="post", label=str(name), color=c)
    ax.set_xlabel(xlabel)
    ax.set_ylabel("P(artifact present)")
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False)
    return _finish(fig, path, synthetic)
