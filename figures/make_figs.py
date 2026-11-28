#!/usr/bin/env python3
"""Publication figures for the PreClick v2 paper (ACM sigconf).

    python figures/make_figs.py [--png /tmp/preclick_figs]

Reads only results/final/{data,tables,cache} (written by pc2/analysis/final.py) and writes
vector PDFs into figures/. Style: figures4papers house style (sans-serif, top/right
spines off, frameless legends, blue/green/red/neutral palette) scaled to print size
(7-9 pt, single column 3.33 in, full width 7.0 in), with hatching / marker shapes wherever
colour carries meaning so the figures survive greyscale printing.
"""
from __future__ import annotations

import argparse
import glob
import math
import os
import pickle
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.colors import BoundaryNorm, ListedColormap, LinearSegmentedColormap  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch, Rectangle  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
FINAL = os.path.join(REPO, "results", "final")
sys.path.insert(0, REPO)
from pc2.analysis.stats import wilson  # noqa: E402

SINGLE, DOUBLE = 3.33, 7.0

# figures4papers palette (references/api.md) + greys
PAL = {
    "blue_main": "#0F4D92", "blue_secondary": "#3775BA",
    "green_1": "#DDF3DE", "green_2": "#AADCA9", "green_3": "#8BCF8B",
    "red_1": "#F6CFCB", "red_2": "#E9A6A1", "red_strong": "#B64342",
    "neutral": "#CFCECE", "grey_mid": "#767676", "grey_dark": "#4D4D4D", "ink": "#272727",
    "teal": "#42949E", "violet": "#9A4D8E", "highlight": "#FFD700",
}

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Arial", "Helvetica", "DejaVu Sans"],
    "font.size": 8, "axes.labelsize": 8, "axes.titlesize": 8,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.linewidth": 0.6, "xtick.major.width": 0.6, "ytick.major.width": 0.6,
    "xtick.major.size": 2.5, "ytick.major.size": 2.5,
    "lines.linewidth": 1.1, "hatch.linewidth": 0.5,
    "legend.frameon": False, "legend.handlelength": 1.4, "legend.borderaxespad": 0.2,
    "pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "none",
    "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
    "axes.unicode_minus": False,
})

CHAN_LABEL = {"matrix": "Element", "xmpp": "Conversations", "email": "Delta Chat",
              "drop": "drop", "drop_scan": "drop+scan"}
CHAN_LONG = {"matrix": "Matrix / Element", "xmpp": "XMPP / Conversations", "email": "Email / Delta Chat",
             "drop": "drop (no scan)", "drop_scan": "drop + media scan"}
FMT_LABEL = {"jpeg": "JPEG", "png": "PNG", "webp": "WebP", "heif": "HEIF", "gif_anim": "GIF anim.",
             "webp_anim": "WebP anim.", "mp4_h264": "MP4 H.264", "webm_vp9": "WebM VP9", "mp3": "MP3",
             "ogg_opus": "Ogg Opus", "jpeg_large": "JPEG (large)", "mp4_large": "MP4 (large)"}
FMT_ORDER = ["jpeg", "png", "webp", "heif", "gif_anim", "webp_anim", "mp4_h264", "webm_vp9", "mp3", "ogg_opus"]
DEPTH = ["DELIVERED", "INDEXED", "METADATA", "PARSED", "DECODER_INIT", "DECODED"]   # THUMBNAIL separate
STAGE_SHORT = {"DELIVERED": "DELIVERED", "INDEXED": "INDEXED", "METADATA": "METADATA", "PARSED": "PARSED",
               "DECODER_INIT": "DEC. INIT", "DECODED": "DECODED", "THUMBNAIL": "THUMBNAIL"}

OUT = HERE
PNG_DIR = None


def fit(fig, pad=0.02):
    """Shrink the canvas until the tight bounding box equals the size requested at creation, so the
    PDF is exactly single-column (3.33 in) / full width (7.0 in) and fonts print at their nominal size."""
    tw, th = fig.get_size_inches()
    for _ in range(6):
        fig.canvas.draw()
        bb = fig.get_tightbbox(fig.canvas.get_renderer())
        w, h = fig.get_size_inches()
        dw, dh = bb.width + 2 * pad - tw, bb.height + 2 * pad - th
        if abs(dw) < 0.005 and abs(dh) < 0.005:
            break
        fig.set_size_inches(w - dw, h - dh)


def save(fig, name):
    fit(fig)
    p = os.path.join(OUT, name)
    fig.savefig(p)
    if PNG_DIR:
        os.makedirs(PNG_DIR, exist_ok=True)
        fig.savefig(os.path.join(PNG_DIR, name.replace(".pdf", ".png")), dpi=300)
    plt.close(fig)
    print("wrote", os.path.relpath(p, REPO))


def trials():
    t = pd.read_csv(os.path.join(FINAL, "data", "attack_surface_trials.csv"))
    for c in ("negative", "calibration", "auto_download"):
        t[c] = t[c].astype(str).str.lower().eq("true")
    for c in [c for c in t.columns if c.startswith(("pre_", "post_"))]:
        t[c] = t[c].astype(str).str.lower().eq("true")
    return t


def pre_base(t):
    """main1, non-negative, condition=pre (as final.py section A)."""
    return t[(t["run"] == "main1") & ~t["negative"] & (t["condition"] == "pre")]


# ============================================================================ 1. surface
# ============================================================================ 0. architecture
def fig_architecture():
    """Figure 1: system architecture on an explicit 4-column grid (all coordinates in inches)."""
    from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
    W, H = DOUBLE, 2.55
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.axis("off")

    # column x-extents and shared box geometry
    C1, C2, C3, C4 = (0.10, 1.50), (2.05, 3.25), (3.65, 5.62), (5.97, 6.95)
    TITLE, BODY = 7.2, 6.2

    def box(x0, x1, yc, h, title, body, fc="white", ec=PAL["ink"], bold=False):
        b = FancyBboxPatch((x0, yc - h / 2), x1 - x0, h, boxstyle="round,pad=0,rounding_size=0.05",
                           fc=fc, ec=ec, lw=0.7, zorder=3)
        ax.add_patch(b)
        if body:
            ax.text((x0 + x1) / 2, yc + h / 2 - 0.07, title, ha="center", va="top", fontsize=TITLE,
                    fontweight="bold" if bold else "normal", color=PAL["ink"], zorder=4)
            ax.text((x0 + x1) / 2, yc + h / 2 - 0.25, body, ha="center", va="top", fontsize=BODY,
                    color=PAL["grey_dark"], linespacing=1.25, zorder=4)
        else:
            ax.text((x0 + x1) / 2, yc, title, ha="center", va="center", fontsize=TITLE, zorder=4)
        return dict(l=x0, r=x1, t=yc + h / 2, b=yc - h / 2, y=yc, x=(x0 + x1) / 2)

    def plane(x0, x1, y0, y1, label, fc):
        ax.add_patch(FancyBboxPatch((x0, y0), x1 - x0, y1 - y0, boxstyle="round,pad=0,rounding_size=0.07",
                                    fc=fc, ec=PAL["grey_mid"], lw=0.7, ls=(0, (4, 2.5)), zorder=1))
        ax.text(x0 + 0.06, y1 + 0.035, label, ha="left", va="bottom", fontsize=BODY + 0.3,
                style="italic", color=PAL["grey_dark"])
        return dict(l=x0, r=x1, t=y1, b=y0, y=(y0 + y1) / 2)

    def arrow(p, q, label=None, lpos=0.5, loff=(0, 0.05), lha="center", color=PAL["ink"]):
        ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=7, lw=0.8, color=color,
                                     shrinkA=0, shrinkB=0, zorder=2))
        if label:
            x = p[0] + (q[0] - p[0]) * lpos + loff[0]
            y = p[1] + (q[1] - p[1]) * lpos + loff[1]
            ax.text(x, y, label, ha=lha, va="bottom", fontsize=BODY, style="italic", color=PAL["grey_dark"])

    pad = 0.07
    ys = [1.95, 1.22, 0.49]           # three rows shared by all columns
    hb = 0.56                         # standard box height

    # control plane
    plane(C1[0] - pad, C1[1] + pad, ys[2] - hb / 2 - pad, ys[0] + hb / 2 + pad, "Control plane", "#F4F4F4")
    corpus = box(*C1, ys[0], hb, "Corpus generator", "nonce → visual, acoustic,\nmetadata fingerprint")
    sender = box(*C1, ys[1], hb, "Sender automation", "Matrix / XMPP / SMTP,\nfactors, decoys")
    server = box(*C1, ys[2], hb, "Self-hosted servers", "Synapse, Prosody,\nGreenMail (loopback)")
    arrow((corpus["x"], corpus["b"]), (sender["x"], sender["t"]))
    arrow((sender["x"], sender["b"]), (server["x"], server["t"]))

    # receiver spans all rows
    rx_top, rx_bot = ys[0] + hb / 2 + pad, ys[2] - hb / 2 - pad
    rx = box(*C2, (rx_top + rx_bot) / 2, rx_top - rx_bot, "", "", fc="#ECECEC")
    ax.text(rx["x"], rx["y"] + 0.42, "Untouched receiver", ha="center", va="center", fontsize=TITLE,
            fontweight="bold", zorder=4)
    ax.text(rx["x"], rx["y"] + 0.24, "Android 15 / 16", ha="center", va="center", fontsize=TITLE, zorder=4)
    ax.text(rx["x"], rx["y"] - 0.30, "messenger client\nSystemUI,\nMediaProvider,\nmedia.extractor,\nmediaserver,"
            "\nmedia.swcodec", ha="center", va="center", fontsize=BODY, color=PAL["grey_dark"],
            linespacing=1.3, zorder=4)
    arrow((server["r"] + pad, server["y"]), (rx["l"], server["y"]), "real\ndelivery", loff=(0, 0.04))
    ax.plot([server["r"], server["r"] + pad], [server["y"]] * 2, color=PAL["ink"], lw=0.8, zorder=2)

    # reference plane (rows 0-1) and investigator plane (row 2)
    rp = plane(C3[0] - pad, C3[1] + pad, ys[1] + 0.10 - 0.2 - pad, ys[0] + hb / 2 + pad,
               "Reference plane (scorer-only)", "#EAF1F8")
    ktrace = box(*C3, ys[0], hb, "Kernel trace (ftrace, boot clock)",
                 "openat kprobe, 98 parser uprobes,\natrace slices, process + security snapshot")
    witness = box(*C3, ys[1] + 0.10, 0.40, "Interaction witness", "getevent + input dispatcher $\\Rightarrow\\ T_{\\mathrm{int}}$")
    ip = plane(C3[0] - pad, C3[1] + pad, ys[2] - hb / 2 - pad, ys[2] + hb / 2 + pad,
               "Investigator plane", "#EDF6EE")
    arts = box(*C3, ys[2], hb, "Investigator artifacts",
               "stock: logcat, MediaStore, shared FS,\nnotifications, usage stats; full FS: + app data")
    for b in (ktrace, witness, arts):
        arrow((rx["r"], b["y"]), (b["l"] - pad, b["y"]))
        ax.plot([b["l"] - pad, b["l"]], [b["y"]] * 2, color=PAL["ink"], lw=0.8, zorder=2)

    # detector and scorer
    scorer = box(*C4, rp["y"], 0.74, "Offline scorer", "per (item, stage) unit:\nTP/FP/FN/TN, pre/post,\nattribution, timing",
                 fc="#ECECEC")
    det = box(*C4, ys[2], hb, "Blind detector", "binding, clock mapping,\nevidence fusion", fc="#ECECEC")
    arrow((rp["r"], scorer["y"]), (scorer["l"], scorer["y"]))
    arrow((ip["r"], det["y"]), (det["l"], det["y"]))
    arrow((det["x"], det["t"]), (scorer["x"], scorer["b"]), "events", loff=(0.05, -0.03), lha="left")
    ax.text(det["x"], det["b"] - 0.05, "never reads reference,\nledger or nonce", ha="center", va="top",
            fontsize=BODY, style="italic", color=PAL["red_strong"], linespacing=1.2)

    save(fig, "fig_architecture.pdf")


def fig_surface(t):
    base = pre_base(t)
    base = base[base["experiment"].isin(["E1", "E2"])].copy()
    base["row"] = base["channel"]
    base.loc[(base["channel"] == "xmpp") & ~base["auto_download"], "row"] = "xmpp_off"
    rows = ["matrix", "xmpp", "xmpp_off", "email", "drop", "drop_scan"]
    row_lab = {"matrix": "Element (Matrix)", "xmpp": "Conversations (XMPP)",
               "xmpp_off": "Conversations, auto-dl off", "email": "Delta Chat (email)",
               "drop": "file drop, no scan", "drop_scan": "file drop + media scan"}
    fmts = [f for f in FMT_ORDER if f in set(base["fmt"])]
    R, C = len(rows), len(fmts)
    val = np.full((R, C), -1.0)
    ann, thumb, cells = {}, {}, []
    for i, r in enumerate(rows):
        for j, f in enumerate(fmts):
            g = base[(base["row"] == r) & (base["fmt"] == f)]
            n = len(g)
            d = np.full(n, -1)
            for k, s in enumerate(DEPTH):
                d = np.where(g[f"pre_{s}"].values, k, d)
            mx = int(d.max()) if n else -1
            kk = int((d >= mx).sum()) if mx >= 0 else 0
            kparse = int((d >= DEPTH.index("PARSED")).sum())
            th = int(g["pre_THUMBNAIL"].sum())
            val[i, j] = mx
            ann[i, j] = (kk, n)
            thumb[i, j] = th
            cells.append(dict(row=r, fmt=f, n=n, deepest=DEPTH[mx] if mx >= 0 else "none", k_deepest=kk,
                              k_parsed_or_deeper=kparse, k_thumbnail=th))
    pd.DataFrame(cells).to_csv(os.path.join(OUT, "fig_surface_cells.csv"), index=False)

    # sequential, colour-blind-safe and monotone in lightness: white -> light grey for "none"/DELIVERED,
    # then the palette blues for parse stages
    colors = ["#FFFFFF", "#E6E6E6", PAL["green_2"], PAL["green_3"], "#8FB8E0", PAL["blue_secondary"],
              PAL["blue_main"]]
    labels = ["none"] + [STAGE_SHORT[s] for s in DEPTH]
    cmap = ListedColormap(colors)
    norm = BoundaryNorm(np.arange(-1.5, len(DEPTH) + 0.5), cmap.N)
    fig, ax = plt.subplots(figsize=(DOUBLE, 2.15))
    im = ax.imshow(val, cmap=cmap, norm=norm, aspect="auto")
    for i in range(R):
        for j in range(C):
            ax.add_patch(Rectangle((j - .5, i - .5), 1, 1, fill=False, ec="#BBBBBB", lw=0.4))
            kk, n = ann[i, j]
            dark = val[i, j] >= DEPTH.index("DECODER_INIT")
            txt = f"{kk}/{n}" if val[i, j] >= 0 else f"0/{n}"
            ax.text(j, i, txt, ha="center", va="center", fontsize=7,
                    color="white" if dark else PAL["ink"])
            if thumb[i, j]:
                ax.plot(j + 0.36, i - 0.28, marker="v", ms=3.2, color=PAL["highlight"] if dark else PAL["ink"],
                        mec=PAL["ink"], mew=0.4)
    ax.set_xticks(range(C), [FMT_LABEL[f] for f in fmts])
    ax.set_yticks(range(R), [row_lab[r] for r in rows])
    ax.tick_params(length=0)
    ax.spines[:].set_visible(False)
    ax.axhline(3.5, color=PAL["ink"], lw=0.8)    # messengers | drop
    ax.axvline(5.5, color="#888888", lw=0.6, ls=(0, (2, 1.5)))   # images | video/audio
    cb = fig.colorbar(im, ax=ax, ticks=range(-1, len(DEPTH)), fraction=0.035, pad=0.012, aspect=18)
    cb.ax.set_yticklabels(labels, fontsize=6.5)
    cb.ax.tick_params(length=0)
    cb.outline.set_linewidth(0.4)
    cb.ax.set_title("deepest\nstage", fontsize=6.5, loc="left")
    th = Line2D([], [], marker="v", ls="", ms=3.5, color=PAL["ink"], label="THUMBNAIL also generated")
    ax.legend(handles=[th], loc="upper left", bbox_to_anchor=(0.0, -0.13), ncol=1, fontsize=6.5,
              handletextpad=0.3)
    save(fig, "fig_surface.pdf")
    return pd.DataFrame(cells)


# ============================================================================ 2. who parses
PROC = {
    "com.android.systemui": ("SystemUI", "platform"),
    "eu.siacs.conversations": ("Conversations", "app"),
    "com.google.android.providers.media.module": ("MediaProvider", "mediaprovider"),
    "media.extractor": ("media.extractor", "platform"),
    "mediaserver": ("mediaserver", "platform"),
    "com.google.android.apps.photos": ("Google Photos", "other"),
    "media.swcodec": ("media.swcodec", "platform"),
    "com.google.android.apps.photos:mediametadataservice": ("Photos metadata svc", "other"),
    "com.b44t.messenger": ("Delta Chat", "app"),
    "im.vector.app": ("Element", "app"),
}
GROUP_STYLE = {
    "app": dict(fc=PAL["blue_main"], hatch="", label="receiving messenger app"),
    "platform": dict(fc=PAL["red_strong"], hatch="////", label="platform / system process"),
    "mediaprovider": dict(fc=PAL["teal"], hatch="....", label="MediaProvider"),
    "other": dict(fc=PAL["neutral"], hatch="xxxx", label="other installed app"),
}


def fig_who_parses():
    w = pd.read_csv(os.path.join(FINAL, "data", "who_parses_full.csv"))
    w = w[w["process"].isin(PROC)].copy()
    w["label"] = w["process"].map(lambda p: PROC[p][0])
    w["group"] = w["process"].map(lambda p: PROC[p][1])
    w = w.sort_values(["n_trials_parsing", "label"], ascending=[True, False])
    fig, ax = plt.subplots(figsize=(SINGLE, 2.0))
    y = np.arange(len(w))
    for yi, r in zip(y, w.itertuples()):
        st = GROUP_STYLE[r.group]
        ax.barh(yi, r.n_trials_parsing, height=0.66, color=st["fc"], hatch=st["hatch"],
                edgecolor=PAL["ink"] if r.group != "app" else PAL["blue_main"], lw=0.5)
        tag = f"{r.n_trials_parsing}  {r.selinux_domain}"
        col, fw = PAL["ink"], "normal"
        if r.seccomp == "disabled":
            tag += ", seccomp OFF"
            col, fw = PAL["red_strong"], "bold"
        if r.n_trials_parsing == 0:
            tag = "0  (stored only)"
        ax.text(r.n_trials_parsing + 1.0, yi, tag, va="center", fontsize=6.5, color=col, fontweight=fw)
    ax.set_yticks(y, w["label"])
    ax.set_xlabel("trials with a pre-interaction parse or decode of the item")
    ax.set_xlim(0, 90)
    ax.set_xticks([0, 10, 20, 30, 40, 50])
    ax.spines["bottom"].set_bounds(0, 50)
    ax.spines["left"].set_visible(False)
    ax.tick_params(axis="y", length=0)
    hs = [Patch(fc=s["fc"], hatch=s["hatch"], ec=PAL["ink"], lw=0.5, label=s["label"])
          for s in GROUP_STYLE.values()]
    ax.legend(handles=hs, loc="lower left", bbox_to_anchor=(-0.42, 1.0), ncol=2, fontsize=6.5,
              handlelength=1.6, handleheight=1.0, borderaxespad=0.1, columnspacing=0.8)
    save(fig, "fig_who_parses.pdf")
    return w


# ============================================================================ 3. factors
def fig_factors(t):
    e1 = pre_base(t)
    e1 = e1[e1["experiment"] == "E1"]
    chans = ["matrix", "xmpp", "email"]
    facs = [("sender", "sender", [("contact", "contact"), ("stranger", "stranger")]),
            ("app_state", "app state", [("background", "background"), ("stopped", "stopped")]),
            ("auto_download", "auto-download", [(True, "on"), (False, "off")])]
    outs = ["DELIVERED", "PARSED"]
    rows = []
    fig, axes = plt.subplots(2, 3, figsize=(DOUBLE, 2.45), sharey=True,
                             gridspec_kw=dict(width_ratios=[3, 3, 1.25], wspace=0.08, hspace=0.18))
    styles = [dict(marker="o", mfc=PAL["blue_main"], mec=PAL["blue_main"], color=PAL["blue_main"]),
              dict(marker="s", mfc="white", mec=PAL["red_strong"], color=PAL["red_strong"])]
    for ri, o in enumerate(outs):
        for ci, (fac, flab, levels) in enumerate(facs):
            ax = axes[ri, ci]
            cs = [c for c in chans if e1[e1["channel"] == c][fac].nunique() > 1]
            for li, (lvl, llab) in enumerate(levels):
                xs, ps, lo, hi = [], [], [], []
                for xi, c in enumerate(cs):
                    g = e1[(e1["channel"] == c) & (e1[fac] == lvl)]
                    k, n = int(g[f"pre_{o}"].sum()), len(g)
                    a, b = wilson(k, n)
                    xs.append(xi + (li - 0.5) * 0.28)
                    ps.append(k / n)
                    lo.append(k / n - a)
                    hi.append(b - k / n)
                    rows.append(dict(outcome=o, factor=fac, level=llab, channel=c, k=k, n=n, rate=k / n,
                                     ci_lo=a, ci_hi=b))
                ax.errorbar(xs, ps, yerr=[lo, hi], ls="", ms=4, capsize=1.6, elinewidth=0.8, capthick=0.8,
                            mew=0.9, label=llab, **styles[li])
            ax.set_xticks(range(len(cs)), [CHAN_LABEL[c] for c in cs] if ri == 1 else [""] * len(cs))
            ax.set_xlim(-0.55, len(cs) - 0.45)
            ax.set_ylim(-0.05, 1.08)
            ax.set_yticks([0, 0.5, 1], ["0", "50", "100"])
            ax.grid(axis="y", color="#E5E5E5", lw=0.5)
            ax.set_axisbelow(True)
            if ri == 0:
                ax.legend(title=flab, title_fontsize=7, loc="upper left" if ci < 2 else "upper right",
                          ncol=1, handletextpad=0.2, borderaxespad=0.0, fontsize=6.5,
                          bbox_to_anchor=(0.0, 1.0) if ci < 2 else (1.0, 1.0))
            if ci == 0:
                ax.set_ylabel(f"{o}\npre-interaction (%)")
            if ci > 0:
                ax.tick_params(axis="y", length=0)
    save(fig, "fig_factors.pdf")
    return pd.DataFrame(rows)


# ============================================================================ 4. detector
def _ci(s):
    s = str(s).replace("np.float64(", "").replace(")", "").replace("(", "")
    a, b = [float(x) for x in s.split(",")]
    return a, b


def fig_detector():
    d = pd.read_csv(os.path.join(FINAL, "data", "per_stage_all.csv"))
    d = d[d["set"].isin(["held-out/fullfs", "held-out/stock"]) & (d["stage"] != "NOTIFIED")]
    stages = DEPTH + ["THUMBNAIL"]
    fig, axes = plt.subplots(1, 2, figsize=(SINGLE, 2.25), sharey=True, gridspec_kw=dict(wspace=0.1))
    sty = {"held-out/fullfs": dict(marker="o", mfc=PAL["blue_main"], mec=PAL["blue_main"], color=PAL["blue_main"],
                                   label="full file system"),
           "held-out/stock": dict(marker="D", mfc="white", mec=PAL["red_strong"], color=PAL["red_strong"],
                                  label="stock acquisition")}
    ylab = []
    for si, s in enumerate(stages):
        f = d[(d["set"] == "held-out/fullfs") & (d["stage"] == s)].iloc[0]
        ylab.append(f"{STAGE_SHORT[s]} ({int(f.tp + f.fn)})")
    for ai, (m, mlab) in enumerate([("precision", "precision"), ("recall", "recall")]):
        ax = axes[ai]
        for k, (setn, st) in enumerate(sty.items()):
            for si, s in enumerate(stages):
                r = d[(d["set"] == setn) & (d["stage"] == s)].iloc[0]
                a, b = _ci(r[f"{m}_ci"])
                p = float(r[m])
                if m == "precision" and r.tp + r.fp == 0:
                    continue
                yy = si + (k - 0.5) * 0.3
                ax.errorbar(p, yy, xerr=[[max(p - a, 0)], [max(b - p, 0)]], ls="", ms=3.4, capsize=1.3, elinewidth=0.8,
                            mew=0.9, **{kk: vv for kk, vv in st.items() if kk != "label"})
        ax.set_xlim(-0.03, 1.03)
        ax.set_xticks([0, 0.5, 1], ["0", "0.5", "1"])
        ax.set_xlabel(mlab)
        ax.grid(axis="x", color="#E5E5E5", lw=0.5)
        ax.set_axisbelow(True)
        ax.tick_params(axis="y", length=0)
    axes[0].set_yticks(range(len(stages)), ylab)
    axes[0].invert_yaxis()
    hs = [Line2D([], [], ls="", ms=3.6, **{**st}) for st in sty.values()]
    axes[0].legend(handles=hs, loc="upper left", bbox_to_anchor=(-0.02, 1.0), fontsize=6.5,
                   handletextpad=0.3, borderaxespad=0.1)
    save(fig, "fig_detector.pdf")
    return d


# ============================================================================ 5. ablation
def fig_ablation():
    a = pd.read_csv(os.path.join(FINAL, "tables", "C9_ablations.csv"))
    a["f1n"] = 2 * a["tp"] / (2 * a["tp"] + a["fp"] + a["fn"])
    full = float(a[(a.ablation == "sources") & (a.setting == "all")]["f1n"].iloc[0])
    src_name = {"-fs": "file system", "-mediastore": "MediaStore", "-appdata": "app data",
                "-notification": "notifications", "-logcat": "logcat", "-usagestats": "usagestats"}
    groups = [
        ("leave one source out", [("sources_leave_one_out", k, f"without {v}") for k, v in src_name.items()]),
        ("item binding", [("binding", "phash", "perceptual hash"), ("binding", "time", "time only"),
                          ("binding", "name", "file name only")]),
        ("clock model", [("clock", "single", "single clock"), ("clock", "none", "no clock alignment")]),
        ("other", [("infer_parsed", "False", "no PARSED inference"),
                   ("confidence", "calibrated", "calibrated confidence"),
                   ("contradictions", "majority", "majority vote")]),
    ]
    items = []
    for gname, lst in groups:
        for ab, st, lab in lst:
            r = a[(a.ablation == ab) & (a.setting.astype(str) == st)].iloc[0]
            items.append(dict(group=gname, label=lab, f1=r.f1n, d=r.f1n - full, tp=int(r.tp)))
    it = pd.DataFrame(items)
    gcol = {"leave one source out": (PAL["blue_main"], ""), "item binding": (PAL["red_strong"], "////"),
            "clock model": (PAL["teal"], "...."), "other": (PAL["neutral"], "xxxx")}
    fig, ax = plt.subplots(figsize=(SINGLE, 1.85))
    y, yl, ypos = 0, [], []
    prev = None
    for r in it.itertuples():
        if r.group != prev:
            y += 0.35 if prev is not None else 0
            ax.text(-1.0, y - 0.05, r.group, ha="left", va="center", fontsize=6.5, style="italic",
                    color=PAL["grey_dark"])
            y += 0.85
        c, h = gcol[r.group]
        ax.barh(y, r.d, height=0.7, color=c, hatch=h, edgecolor=PAL["ink"] if h else c, lw=0.5)
        txt = f"{r.d:+.3f}".replace("-", "\u2212") if abs(r.d) >= 0.0005 else "\u00b10.000"
        if r.tp == 0:
            txt += " (F1 = 0, no TP)"
        if r.d < -0.4:
            ax.text(r.d + 0.05, y, txt, ha="left", va="center", fontsize=6.5,
                    color="white" if not h else PAL["ink"],
                    bbox=None if not h else dict(fc="white", ec=PAL["grey_mid"], lw=0.4, pad=0.8, boxstyle="round,pad=0.15"))
        else:
            ax.text(min(r.d, 0) - 0.015, y, txt, ha="right", va="center", fontsize=6.5)
        ypos.append(y)
        yl.append(r.label)
        prev = r.group
        y += 1
    ax.set_yticks(ypos, yl)
    ax.yaxis.tick_right()
    ax.tick_params(axis="y", length=0, pad=2)
    ax.spines["left"].set_visible(False)
    ax.axvline(0, color=PAL["ink"], lw=0.7)
    ax.set_xlim(-1.0, 0.0)
    ax.set_ylim(y - 0.4, -0.6)
    ax.set_xticks([-0.9, -0.6, -0.3, 0], ["\u22120.9", "\u22120.6", "\u22120.3", "0"])
    ax.set_xlabel(f"\u0394F1 vs. full detector (F1 = {full:.2f})")
    save(fig, "fig_ablation.pdf")
    it["full_f1"] = full
    return it


# ============================================================================ 6. calibration
def fig_calibration():
    cp = sorted(glob.glob(os.path.join(FINAL, "cache", "ablations_*.pkl")))[-1]
    _, _, cv = pickle.load(open(cp, "rb"))
    c = pd.read_csv(os.path.join(FINAL, "tables", "C11_calibration.csv"))
    c = c[c.grouping == "trial"].iloc[0]
    tr = cv["trial"]
    models = [("naive Bayes", tr["bins"], c.brier_calibrated, c.ece_calibrated,
               dict(marker="o", color=PAL["blue_main"], mfc=PAL["blue_main"], ls="-")),
              ("count rule n/(n+1)", tr["baseline_count"]["bins"], c.brier_count, c.ece_count,
               dict(marker="s", color=PAL["red_strong"], mfc="white", ls="--"))]
    fig, ax = plt.subplots(figsize=(SINGLE, 1.8))
    ax.plot([0, 1], [0, 1], color=PAL["grey_mid"], lw=0.6, ls=":", zorder=0, label="perfect calibration")
    rows = []
    for name, bins, br, ece, st in models:
        bb = [b for b in bins if b["n"]]
        xs = [b["mean_p"] for b in bb]
        ys = [b["frac_true"] for b in bb]
        ns = np.array([b["n"] for b in bb])
        ax.plot(xs, ys, lw=1.0, color=st["color"], ls=st["ls"], zorder=2,
                label=f"{name}  (Brier {br:.3f}, ECE {ece:.3f})")
        ax.scatter(xs, ys, s=6 + 40 * np.sqrt(ns / ns.max()), marker=st["marker"], facecolor=st["mfc"],
                   edgecolor=st["color"], lw=0.8, zorder=3)
        for b in bb:
            rows.append(dict(model=name, lo=b["lo"], hi=b["hi"], n=b["n"], mean_p=b["mean_p"],
                             frac_true=b["frac_true"]))
    ax.axhline(tr["base_rate"], color=PAL["neutral"], lw=0.6, ls="-", zorder=0)
    ax.text(0.01, tr["base_rate"] - 0.055, f"base rate {tr['base_rate']:.2f}", fontsize=6.5, color=PAL["grey_mid"])
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("predicted confidence (bin mean)")
    ax.set_ylabel("observed fraction true")
    ax.set_aspect("auto")
    ax.legend(loc="lower right", bbox_to_anchor=(1.0, 0.13), fontsize=6.5, handlelength=2.0)
    ax.text(0.99, 0.02, f"n = {tr['n']} candidate events, 5-fold CV\nmarker area grows with events per bin",
            ha="right", va="bottom", fontsize=6.5, color=PAL["grey_dark"], transform=ax.transAxes)
    save(fig, "fig_calibration.pdf")
    return pd.DataFrame(rows), tr


# ============================================================================ 7. timing
def fig_timing():
    e = pd.read_csv(os.path.join(FINAL, "data", "ts_errors_all_sets.csv"))
    e = e[e["config"] == "held-out/fullfs"].copy()
    e["abs_ms"] = e["err_ns"].abs() / 1e6
    doms = [("FS", "file-system mtime (FS)", dict(color=PAL["blue_main"], ls="-")),
            ("REALTIME", "wall clock (REALTIME)", dict(color=PAL["red_strong"], ls="--"))]
    others = sorted(set(e["clock_domain"]) - {d for d, _, _ in doms})
    fig, ax = plt.subplots(figsize=(SINGLE, 1.5))
    rows = []
    for d, lab, st in doms:
        x = np.sort(np.maximum(e[e.clock_domain == d]["abs_ms"].values, 1e-2))
        y = np.arange(1, len(x) + 1) / len(x)
        med = float(np.median(e[e.clock_domain == d]["abs_ms"]))
        p95 = float(np.percentile(e[e.clock_domain == d]["abs_ms"], 95))
        ax.step(x, y, where="post", lw=1.2, label=f"{lab}, n={len(x)}", **st)
        ax.plot([med], [0.5], marker="o" if d == "FS" else "s", ms=3.5, color=st["color"],
                mfc="white" if d != "FS" else st["color"])
        ax.annotate(f"median {med:.1f} ms", (med, 0.5), xytext=(-5, 5) if d == "FS" else (6, 0),
                    textcoords="offset points", fontsize=6.5, color=st["color"], va="bottom" if d == "FS" else "center",
                    ha="right" if d == "FS" else "left")
        rows.append(dict(clock=d, n=len(x), median_ms=med, p95_ms=p95, n_trials=e[e.clock_domain == d].trial_id.nunique()))
    ax.axhline(0.5, color="#DDDDDD", lw=0.5, zorder=0)
    ax.set_xscale("log")
    ax.set_xlim(0.1, 3000)
    ax.set_xticks([0.1, 1, 10, 100, 1000], ["0.1", "1", "10", "100", "1000"])
    ax.set_ylim(0, 1.01)
    ax.set_xlabel("|timestamp error| (ms)")
    ax.set_ylabel("cumulative fraction")
    ax.legend(loc="upper left", fontsize=6.5)
    save(fig, "fig_timing.pdf")
    return pd.DataFrame(rows), others


# ============================================================================ 8. survival
def fig_survival():
    d = pd.read_csv(os.path.join(FINAL, "tables", "D5_E8_presence_by_checkpoint.csv"))
    cps = ["t0", "+10min", "retract", "+1h", "restart", "cache_clear", "reboot", "+24h"]
    cp_lab = ["t0", "+10 min", "retract", "+1 h", "app\nrestart", "cache\nclear", "reboot", "+24 h"]
    chans = [("matrix", "Element (Matrix)"), ("xmpp", "Conversations (XMPP)"), ("email", "Delta Chat (email)"),
             ("xmpp (autooff)", "Conversations, auto-download off")]
    cls_lab = {"app_private_copy": "app-private file copy", "app_db_row": "app database row",
               "app_log_line": "app log line", "logcat_line": "logcat line",
               "notification_record": "notification record", "usagestats": "usagestats event",
               "mediastore_row": "MediaStore row", "shared_file": "shared-storage file", "thumbnail": "thumbnail"}

    def kn(s):
        k, n = str(s).split("/")
        return int(k), int(n)
    full = d[d.profile == "fullfs"]
    present = full[cps].apply(lambda col: col.map(lambda s: kn(s)[0])).sum(axis=1)
    keep_cls = [c for c in cls_lab if (present[full.cls == c] > 0).any()]
    never = [c for c in cls_lab if c not in keep_cls]
    cmap = LinearSegmentedColormap.from_list("surv", ["#FFFFFF", "#C9DCEF", PAL["blue_secondary"], PAL["blue_main"]])
    fig, axes = plt.subplots(2, 2, figsize=(DOUBLE, 2.1), sharex=True, sharey=True,
                             gridspec_kw=dict(wspace=0.05, hspace=0.32))
    rows = []
    for ax, (ch, title) in zip(axes.flat, chans):
        M = np.zeros((len(keep_cls), len(cps)))
        K = np.zeros_like(M, dtype=int)
        S = np.zeros_like(M, dtype=int)
        N = 8
        for i, c in enumerate(keep_cls):
            rf = d[(d.channel == ch) & (d.profile == "fullfs") & (d.cls == c)].iloc[0]
            rs = d[(d.channel == ch) & (d.profile == "stock") & (d.cls == c)].iloc[0]
            for j, cp in enumerate(cps):
                k, n = kn(rf[cp])
                ks, _ = kn(rs[cp])
                M[i, j], K[i, j], S[i, j], N = k / n, k, ks, n
                rows.append(dict(channel=ch, cls=c, checkpoint=cp, k_fullfs=k, k_stock=ks, n=n))
        ax.imshow(M, cmap=cmap, vmin=0, vmax=1, aspect="auto")
        for i in range(len(keep_cls)):
            for j in range(len(cps)):
                ax.add_patch(Rectangle((j - .5, i - .5), 1, 1, fill=False, ec="#C8C8C8", lw=0.4))
                ax.text(j, i, f"{K[i, j]}", ha="center", va="center", fontsize=6.5,
                        color="white" if M[i, j] > 0.6 else PAL["ink"])
                if S[i, j] > 0:
                    ax.plot(j + 0.33, i - 0.26, marker="o", ms=2.2, color=PAL["highlight"], mec=PAL["ink"], mew=0.4)
        iu = keep_cls.index("usagestats")
        ax.add_patch(Rectangle((len(cps) - 1.5, iu - .5), 1, 1, fill=False, hatch="/////",
                               ec=PAL["red_strong"], lw=0.8))
        ax.set_title(f"{title}  (n = {N})", fontsize=7.5, loc="left", pad=2)
        ax.set_xticks(range(len(cps)), cp_lab, fontsize=6.5)
        ax.set_yticks(range(len(keep_cls)), [cls_lab[c] for c in keep_cls])
        ax.tick_params(length=0)
        ax.spines[:].set_visible(False)
    hs = [Patch(fc="#FFFFFF", ec="#AAAAAA", lw=0.4, label="0 of n present"),
          Patch(fc=PAL["blue_main"], label="all n present (full file system)"),
          Line2D([], [], marker="o", ls="", ms=3, color=PAL["highlight"], mec=PAL["ink"], mew=0.4,
                 label="also visible to stock acquisition"),
          Patch(fc="white", hatch="/////", ec=PAL["red_strong"], lw=0.8,
                label="outside dumpsys 24 h window (records remain on disk)")]
    fig.legend(handles=hs, loc="upper center", bbox_to_anchor=(0.55, 0.005), ncol=4, fontsize=6.5,
               handlelength=1.5, columnspacing=1.0)
    save(fig, "fig_survival.pdf")
    return pd.DataFrame(rows), never


# ============================================================================ 9. size threshold
def fig_size_threshold(t):
    m = t[(t["run"] == "main1") & (t["experiment"] == "E7")].copy()
    m["kib"] = pd.to_numeric(m["size"], errors="coerce") / 1024
    rows = [("email", True, "Delta Chat, auto-dl on"), ("email", False, "Delta Chat, 160 KiB limit"),
            ("xmpp", True, "Conversations, auto-dl on"), ("xmpp", False, "Conversations, auto-dl off")]
    fig, ax = plt.subplots(figsize=(SINGLE, 1.5))
    out = []
    for yi, (ch, ad, lab) in enumerate(rows):
        g = m[(m.channel == ch) & (m.auto_download == ad)]
        for r in g.itertuples():
            deliv, parsed = bool(r.pre_DELIVERED), bool(r.pre_PARSED)
            if parsed:
                st = dict(marker="D", mfc=PAL["red_strong"], mec=PAL["red_strong"])
            elif deliv:
                st = dict(marker="o", mfc=PAL["blue_main"], mec=PAL["blue_main"])
            else:
                st = dict(marker="o", mfc="white", mec=PAL["grey_mid"])
            jit = {"jpeg": -0.18, "mp4_h264": -0.06, "jpeg_large": 0.06, "mp4_large": 0.18}.get(r.fmt, 0)
            ax.plot(r.kib, yi + jit, ls="", ms=3.6, mew=0.8, alpha=0.95, **st)
            out.append(dict(channel=ch, auto_download=ad, fmt=r.fmt, kib=r.kib, delivered=deliv, parsed=parsed))
    ax.axvline(160, ymin=0.0, ymax=1, color=PAL["ink"], lw=0.7, ls=(0, (3, 2)))
    ax.text(150, 0.5, "Delta Chat\n160 KiB limit", fontsize=6.5, va="center", ha="right")
    ax.add_patch(Rectangle((160, 0.62), 1400, 0.76, fc=PAL["highlight"], alpha=0.25, ec="none", zorder=0))
    ax.set_yticks(range(len(rows)), [r[2] for r in rows])
    ax.set_ylim(-0.5, 3.7)
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.set_xlim(12, 1600)
    ax.set_xticks([20, 50, 100, 200, 500, 1000], ["20", "50", "100", "200", "500", "1000"])
    ax.set_xlabel("attachment size (KiB)")
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    hs = [Line2D([], [], marker="o", ls="", ms=3.6, mfc="white", mec=PAL["grey_mid"], label="not delivered"),
          Line2D([], [], marker="o", ls="", ms=3.6, mfc=PAL["blue_main"], mec=PAL["blue_main"], label="delivered"),
          Line2D([], [], marker="D", ls="", ms=3.6, mfc=PAL["red_strong"], mec=PAL["red_strong"],
                 label="delivered + parsed")]
    ax.legend(handles=hs, loc="lower center", bbox_to_anchor=(0.4, 1.0), ncol=3, fontsize=6.5,
              handletextpad=0.2, columnspacing=0.8)
    save(fig, "fig_size_threshold.pdf")
    return pd.DataFrame(out)


def main():
    global PNG_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--png", default=None, help="also write PNG previews to this directory")
    ap.add_argument("--only", default=None)
    a = ap.parse_args()
    PNG_DIR = a.png
    t = trials()
    todo = {
        "architecture": fig_architecture, "surface": lambda: fig_surface(t), "who": fig_who_parses, "factors": lambda: fig_factors(t),
        "detector": fig_detector, "ablation": fig_ablation, "calibration": fig_calibration,
        "timing": fig_timing, "survival": fig_survival, "size": lambda: fig_size_threshold(t),
    }
    res = {}
    for k, f in todo.items():
        if a.only and k not in a.only.split(","):
            continue
        res[k] = f()
    return res


if __name__ == "__main__":
    main()
