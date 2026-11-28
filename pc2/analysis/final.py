"""Final analysis for the PreClick v2 paper.

    python -m pc2.analysis.final --out results/final [--no-ablations] [--force]

Reads (never writes) runs/main1 (Android 15, E1-E7), runs/a16 (Android 16, E10),
runs/e9_overhead (E9), runs/surv_* (E8) and the ALEAPP extractions; writes CSV tables,
LaTeX booktabs tables (tables/*.tex), vector PDF figures (figs/*.pdf), FINDINGS.md and
PAPER_NUMBERS.md under --out. Every number in the Markdown files is computed here from the data.

Sections
  A  attack surface from the REFERENCE plane (trial item only; pre = before the witnessed
     interaction T_int, or the whole window for condition=pre)
  B  E7 size threshold, E6 content-type confusion, E3 interaction delta, E10 cross-build
  C  detector / forensic reconstruction (all trials and held-out = minus CALIBRATION_SET)
  D  E9 overhead, E8 evidence survival, ALEAPP baseline
Expensive steps (ablations, tolerance sweep, calibration CV, ALEAPP comparison) are cached
under <out>/cache keyed by a fingerprint of the input files and the detector code.
"""
from __future__ import annotations

import argparse
import warnings as _warnings
import copy
import datetime as dt
import glob
import hashlib
import json
import os
import pickle
import re
import subprocess
import sys
from collections import Counter, defaultdict

import numpy as np
import pandas as pd

from pc2.common.schema import STAGES, DetectedEvent, Observation, RefEvent, load_jsonl
from pc2.correlate.score import ref_stages, t_int_boot
from pc2.observe.security import uid_class

from . import evaluate as ev
from . import figures
from .load import load_trial, unavailable_stages
from .stats import factor_effects, wilson

_warnings.simplefilter("ignore", FutureWarning)
_warnings.filterwarnings("ignore", module="matplotlib")

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUNS = os.path.join(REPO, "runs")
H1_CUTOFF = dt.datetime(2026, 11, 25, 16, 20)          # local time, PLAN_AMENDMENTS H1
REF_DEPTH = ("DELIVERED", "INDEXED", "METADATA", "PARSED", "DECODER_INIT", "DECODED", "THUMBNAIL")
REF_STAGES = [s for s in STAGES if s != "NOTIFIED"]     # NOTIFIED is reference-unavailable
PARSE_STAGES = {"PARSED", "METADATA", "DECODER_INIT", "DECODED", "THUMBNAIL"}
APP_PKG = {"matrix": "im.vector.app", "xmpp": "eu.siacs.conversations", "email": "com.b44t.messenger"}
APP_NAME = {"matrix": "Element 1.6.62", "xmpp": "Conversations 2.21.4", "email": "Delta Chat 2.69.0",
            "drop": "shared-storage drop", "drop_scan": "drop + media scan"}
CHAN_ORDER = ["matrix", "xmpp", "email", "drop", "drop_scan"]
FMT_ORDER = ["jpeg", "png", "webp", "heif", "avif", "gif_anim", "webp_anim", "tgs", "mp4_h264",
             "webm_vp9", "mp3", "ogg_opus", "m4a_aac", "pdf", "jpeg_large", "mp4_large"]
SECCOMP = {0: "disabled", 1: "strict", 2: "filter"}


# ============================================================================ utilities
def _json(p, default=None):
    try:
        with open(p) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def ci_str(ci, pct=True):
    if ci is None or (isinstance(ci, float) and np.isnan(ci)):
        return "--"
    lo, hi = ci
    return f"[{100 * lo:.0f}, {100 * hi:.0f}]" if pct else f"[{lo:.2f}, {hi:.2f}]"


def rate_str(k, n, ci=True):
    if not n:
        return "-- (n=0)"
    s = f"{k}/{n} ({100 * k / n:.0f}%)"
    return s + (" " + ci_str(wilson(k, n)) if ci else "")


def f3(x, d=2):
    if x is None or (isinstance(x, float) and np.isnan(x)):
        return "--"
    return f"{x:.{d}f}"


def domain_of(label):
    if not label:
        return None
    parts = str(label).split(":")
    return parts[2] if len(parts) > 2 else label


def fingerprint(paths, extra=""):
    h = hashlib.sha1(extra.encode())
    for p in sorted(paths):
        try:
            st = os.stat(p)
            h.update(f"{p}:{st.st_size}:{int(st.st_mtime)}".encode())
        except FileNotFoundError:
            h.update(f"{p}:missing".encode())
    return h.hexdigest()[:16]


def code_hash(mods=("correlate",)):
    h = hashlib.sha1()
    for m in mods:
        for p in sorted(glob.glob(os.path.join(REPO, "pc2", m, "*.py"))):
            h.update(open(p, "rb").read())
    return h.hexdigest()[:12]


# ---------------------------------------------------------------------------- LaTeX
def _tex_esc(s):
    s = str(s)
    for a, b in (("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"), ("_", r"\_"), ("#", r"\#"),
                 ("$", r"\$"), ("{", r"\{"), ("}", r"\}"), ("~", r"\textasciitilde{}"), ("^", r"\^{}"),
                 ("→", r"$\rightarrow$"), ("≥", r"$\geq$"), ("≤", r"$\leq$"), ("±", r"$\pm$"),
                 ("×", r"$\times$"), ("–", "--"), ("Δ", r"$\Delta$")):
        s = s.replace(a, b)
    return s


STAGE_ABBR = {"DELIVERED": "DELIV", "INDEXED": "IDX", "METADATA": "META", "PARSED": "PARSE",
              "DECODER_INIT": "DINIT", "DECODED": "DEC", "THUMBNAIL": "THUMB", "NOTIFIED": "NOTIF"}
PKG_ABBR = (("com.google.android.", "c.g.a."), ("com.android.", "c.a."), ("eu.siacs.", "e.s."))


def _abbrev(v):
    v = str(v)
    for a, b in PKG_ABBR:
        v = v.replace(a, b)
    if "," in v:
        for a, b in STAGE_ABBR.items():
            v = v.replace(a, b)
        v = re.sub(r",(?=\S)", ", ", v)          # allow line breaks in p{} columns
    return v


def write_table(df, name, out, caption, wide=False, note=None, colfmt=None, index=False, abbrev=True):
    """CSV + booktabs .tex (table for one column, table* for two)."""
    os.makedirs(os.path.join(out, "tables"), exist_ok=True)
    df.to_csv(os.path.join(out, "tables", f"{name}.csv"), index=index)
    d = df.reset_index() if index else df
    cols = list(d.columns)
    if colfmt is None:
        colfmt = "".join("r" if pd.api.types.is_numeric_dtype(d[c]) else "l" for c in cols)
    env = "table*" if wide else "table"
    lines = ["% generated by pc2.analysis.final -- do not edit; needs \\usepackage{booktabs,adjustbox}",
             f"\\begin{{{env}}}[t]", "\\centering",
             "\\footnotesize", "\\setlength{\\tabcolsep}{3pt}",
             f"\\caption{{{_tex_esc(caption)}}}", f"\\label{{tab:{name}}}",
             "\\begin{adjustbox}{max width=\\linewidth}",
             f"\\begin{{tabular}}{{{colfmt}}}", "\\toprule",
             " & ".join(_tex_esc(c) for c in cols) + " \\\\", "\\midrule"]
    for _, r in d.iterrows():
        cells = []
        for c in cols:
            v = r[c]
            if isinstance(v, float):
                v = "--" if np.isnan(v) else (f"{v:.2f}" if abs(v) < 100 else f"{v:.0f}")
            elif v is None:
                v = "--"
            elif abbrev and isinstance(v, str):
                v = _abbrev(v)
            cells.append(_tex_esc(v))
        lines.append(" & ".join(cells) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{adjustbox}"]
    if abbrev:
        note = ((note + " ") if note else "") + ("Abbreviations: c.g.a. = com.google.android, c.a. = com.android, "
                                                 "e.s. = eu.siacs; stage lists use DELIV, IDX, META, PARSE, DINIT "
                                                 "(decoder init), DEC, THUMB.")
    if note:
        lines.append(f"\\par\\vspace{{2pt}}\\parbox{{\\linewidth}}{{\\scriptsize {_tex_esc(note)}}}")
    lines.append(f"\\end{{{env}}}")
    with open(os.path.join(out, "tables", f"{name}.tex"), "w") as f:
        f.write("\n".join(lines) + "\n")
    return f"tables/{name}.tex"


# ---------------------------------------------------------------------------- findings
class Findings:
    def __init__(self):
        self.rows = []

    def add(self, section, text, source, key=False, tag=None):
        self.rows.append(dict(section=section, text=text, source=source, key=key, tag=tag))

    def write(self, out, meta):
        secs = list(dict.fromkeys(r["section"] for r in self.rows))
        L = ["# PreClick v2 -- final findings", "",
             f"Generated {meta['generated']} by `python -m pc2.analysis.final` (git {meta['git']}).",
             f"Inputs: {meta['inputs']}", "",
             "Every number below is computed from the data; CIs are 95% Wilson score intervals unless "
             "stated otherwise; n is the number of trials (or units) in the denominator. "
             "`[src: ...]` points to the table/figure under this directory.", ""]
        for w in meta.get("warnings", []):
            L.append(f"> WARNING: {w}")
        if meta.get("warnings"):
            L.append("")
        i = 0
        for s in secs:
            L += [f"## {s}", ""]
            for r in self.rows:
                if r["section"] == s:
                    i += 1
                    L.append(f"{i}. {r['text']} [src: {r['source']}]")
            L.append("")
        with open(os.path.join(out, "FINDINGS.md"), "w") as f:
            f.write("\n".join(L))
        k = [r for r in self.rows if r["key"]]
        P = ["# PreClick v2 -- paper numbers", "",
             f"The {len(k)} headline numbers for abstract / introduction / contributions "
             f"(generated {meta['generated']}; full list with context in FINDINGS.md).", ""]
        for j, r in enumerate(k, 1):
            P.append(f"{j}. {r['text']}  \n   source: `{r['source']}`")
        if meta.get("warnings"):
            P += ["", "Caveats:"] + [f"- {w}" for w in meta["warnings"]]
        with open(os.path.join(out, "PAPER_NUMBERS.md"), "w") as f:
            f.write("\n".join(P) + "\n")


# ============================================================================ loading
def plan_of(run_dir):
    p = os.path.join(run_dir, "plan.jsonl")
    if not os.path.exists(p):
        return {}
    return {d["trial_id"]: d for d in load_jsonl(p)}


def ok_trial_dirs(run_dir):
    out, skipped = [], []
    for name in sorted(os.listdir(run_dir)):
        td = os.path.join(run_dir, name)
        if not os.path.isfile(os.path.join(td, "spec.json")) or "attempt" in name:
            continue
        st = _json(os.path.join(td, "status.json"))
        if not st or st.get("ok") is not True:
            skipped.append(name)
            continue
        out.append(td)
    return out, skipped


def _ps_map(td):
    """pid -> {name,label,seccomp,uid} merged over the trial's ps snapshots (latest wins)."""
    p = os.path.join(td, "reference", "ps_snapshots.jsonl")
    m = {}
    if not os.path.exists(p):
        return m
    with open(p) as f:
        for line in f:
            if line.strip():
                for pid, info in (json.loads(line).get("procs") or {}).items():
                    m[int(pid)] = info
    return m


def load_trials(run_dir, label):
    plan = plan_of(run_dir)
    calib = set()
    cp = os.path.join(run_dir, "CALIBRATION_SET.txt")
    if os.path.exists(cp):
        calib = {l.strip() for l in open(cp) if l.strip()}
    dirs, skipped = ok_trial_dirs(run_dir)
    trials = []
    for td in dirs:
        tr = load_trial(td)
        tid = tr["spec"].trial_id
        tr["run"] = label
        tr["experiment"] = (plan.get(tid) or {}).get("experiment") or tr["spec_dict"].get("experiment")
        tr["calibration"] = tid in calib
        mt = os.path.getmtime(os.path.join(td, "status.json"))
        tr["completed"] = dt.datetime.fromtimestamp(mt)
        for nm, key, cls in (("observations_stock.jsonl", "observations_stock", Observation),
                             ("detected_stock.jsonl", "detected_stock", DetectedEvent)):
            p = os.path.join(td, nm)
            tr[key] = load_jsonl(p, cls) if os.path.exists(p) else None
        trials.append(tr)
    return trials, skipped, calib


def input_files(trials):
    fs = []
    for t in trials:
        for nm in ("reference/ref_events.jsonl", "observations.jsonl", "observations_stock.jsonl",
                   "detected.jsonl", "detected_stock.jsonl", "status.json"):
            fs.append(os.path.join(t["dir"], nm))
    return fs


# ============================================================================ A. attack surface
def role_of(proc, channel):
    p = str(proc or "")
    pkg = APP_PKG.get(channel)
    if pkg and (p == pkg or p.startswith(pkg + ":")):
        return "receiving app"
    if p == "com.android.systemui":
        return "SystemUI"
    if "providers.media" in p:
        return "MediaProvider"
    if p in ("media.extractor", "mediaextractor") or p.endswith("/mediaextractor"):
        return "media.extractor"
    if p in ("media.swcodec",) or p.endswith("/mediaswcodec"):
        return "media.swcodec"
    if p == "mediaserver" or p.endswith("/mediaserver"):
        return "mediaserver"
    if "hardware.media.c2" in p:
        return "codec HAL"
    if p == "adbd":
        return "adbd (harness delivery)"
    if p == "system_server":
        return "system_server"
    if any(p == q or p.startswith(q + ":") for q in APP_PKG.values()):
        return "other messenger"
    return "other app"


BLAST = {
    ("receiving app", "untrusted_app"):
        "receiving app's sandbox: its private data incl. message DB, attachments and account keys; "
        "network; the app's runtime permissions",
    ("SystemUI", "platform_app"):
        "platform-signed SystemUI (platform_app): privileged platform permissions, all apps' "
        "notification contents, status bar / lock-screen UI",
    ("MediaProvider", "mediaprovider_app"):
        "MediaProvider (mediaprovider_app): all shared-storage media and the MediaStore DB",
    ("media.extractor", "mediaextractor"):
        "media.extractor sandbox (mediaextractor, seccomp filter): only file descriptors handed in; "
        "no network, no storage access of its own",
    ("media.swcodec", "mediaswcodec"):
        "software-codec sandbox (mediaswcodec, seccomp filter): codec buffers only",
    ("mediaserver", "mediaserver"):
        "mediaserver (media framework service, system uid): media binder services, fds handed in",
    ("system_server", "system_server"):
        "system_server: the whole Android framework (highest-privilege userspace target)",
}


def blast_radius(role, domain, uidc):
    if (role, domain) in BLAST:
        return BLAST[(role, domain)]
    if role == "adbd (harness delivery)":
        return "test harness (adb push), not an attack path"
    if domain in ("untrusted_app", "untrusted_app_32", "untrusted_app_all"):
        return "that app's sandbox (untrusted_app): its private data and permissions"
    if domain in ("priv_app", "gmscore_app"):
        return f"privileged preinstalled app ({domain}): its data and privileged permissions"
    if uidc in ("isolated", "app_zygote_isolated"):
        return "isolated process: no app data, no network"
    return f"{domain or '?'} domain ({uidc})"


def attack_surface_rows(trials):
    """One row per (trial, stage, phase, process) for the trial's own item (reference plane)."""
    rows, reach = [], []
    for tr in trials:
        sp = tr["spec"]
        base = dict(run=tr["run"], trial_id=sp.trial_id, experiment=tr["experiment"], channel=sp.channel,
                    fmt=sp.fmt, app_state=sp.app_state, sender=sp.sender, auto_download=sp.auto_download,
                    condition=sp.condition, declared_mime=sp.declared_mime, negative=sp.negative,
                    noise=sp.noise, calibration=tr["calibration"])
        try:
            tint = t_int_boot(tr["witness"], (tr["anchor_pre"], tr.get("anchor_post")))
        except ValueError:
            tint = None
        mine = [r for r in tr["ref_events"] if r.item == sp.trial_id and ref_stages(r)]
        need_ps = any(not (r.detail or {}).get("process_name") or (r.detail or {}).get("seccomp") is None
                      for r in mine)
        ps = _ps_map(tr["dir"]) if need_ps else {}
        agg = {}
        pre_st, post_st = set(), set()
        for r in mine:
            d = r.detail or {}
            pi = ps.get(r.pid, {})
            proc = d.get("process_name") or pi.get("name") or r.comm
            uid = r.uid if r.uid is not None else pi.get("uid")
            label = r.selinux or pi.get("label")
            sec = d.get("seccomp", pi.get("seccomp"))
            phase = "pre" if (tint is None or r.t_boot_ns < tint) else "post"
            for s in ref_stages(r):
                (pre_st if phase == "pre" else post_st).add(s)
                k = (s, phase, proc)
                a = agg.setdefault(k, dict(uid=uid, label=label, seccomp=sec, n=0, probes=Counter(),
                                           t_first=r.t_boot_ns))
                a["n"] += 1
                a["probes"][r.probe or r.kind] += 1
                a["t_first"] = min(a["t_first"], r.t_boot_ns)
        for (s, phase, proc), a in agg.items():
            uc = uid_class(a["uid"])
            dom = domain_of(a["label"])
            role = role_of(proc, sp.channel)
            rows.append(dict(base, stage=s, phase=phase, process=proc, role=role, uid=a["uid"], uid_class=uc,
                             selinux_domain=dom,
                             seccomp=SECCOMP.get(a["seccomp"], a["seccomp"]) if a["seccomp"] is not None else None,
                             isolated=uc in ("isolated", "app_zygote_isolated", "sdk_sandbox"),
                             n_events=a["n"], probes=";".join(f"{p}" for p, _ in a["probes"].most_common(8)),
                             t_first_boot_ns=a["t_first"]))
        depth = max((REF_DEPTH.index(s) for s in pre_st if s in REF_DEPTH), default=-1)
        reach.append(dict(base, t_int_boot_ns=tint, has_tint=tint is not None,
                          witnessed=bool((tr["witness"].get("interaction") or {}).get("witnessed")),
                          size=((tr.get("ledger") or {}).get("extra") or {}).get("size")
                          if isinstance(tr.get("ledger"), dict) else None,
                          deepest_pre=REF_DEPTH[depth] if depth >= 0 else "none", depth_pre=depth,
                          n_ref_events=len(tr["ref_events"]), n_item_events=len(mine),
                          **{f"pre_{s}": s in pre_st for s in REF_STAGES},
                          **{f"post_{s}": (s in post_st) for s in REF_STAGES},
                          **{f"added_{s}": (s in post_st and s not in pre_st) for s in REF_STAGES},
                          pre_processes=";".join(sorted({r["process"] for r in rows
                                                         if r["trial_id"] == sp.trial_id and r["phase"] == "pre"}))))
    return pd.DataFrame(rows), pd.DataFrame(reach)


def heatmap_ref(cells, path, title):
    """cells: DataFrame index=row label, columns=fmt, values=(median_depth, k, n, max_depth)."""
    import matplotlib.pyplot as plt
    from matplotlib.colors import BoundaryNorm, ListedColormap
    labels = ["none"] + list(REF_DEPTH)
    short = {"none": "none", "DELIVERED": "DELIV", "INDEXED": "INDEX", "METADATA": "META",
             "PARSED": "PARSE", "DECODER_INIT": "DEC.INIT", "DECODED": "DECODE", "THUMBNAIL": "THUMB"}
    cmap = ListedColormap(["#f0f0f0"] + list(plt.get_cmap("cividis")(np.linspace(0.05, 0.95, len(REF_DEPTH)))))
    norm = BoundaryNorm(np.arange(-1.5, len(REF_DEPTH) + 0.5), cmap.N)
    R, C = cells.shape
    v = np.full((R, C), np.nan)
    for i in range(R):
        for j in range(C):
            c = cells.iat[i, j]
            if isinstance(c, tuple):
                v[i, j] = c[0]
    fig, ax = plt.subplots(figsize=(figures.DOUBLE_COL, 0.42 * R + 1.1))
    im = ax.imshow(np.where(np.isnan(v), -1, v), cmap=cmap, norm=norm, aspect="auto")
    ax.set_xticks(range(C), list(cells.columns), rotation=35, ha="right")
    ax.set_yticks(range(R), list(cells.index))
    for i in range(R):
        for j in range(C):
            c = cells.iat[i, j]
            if not isinstance(c, tuple):
                ax.text(j, i, "n/a", ha="center", va="center", fontsize=4.5, color="#888888")
                continue
            med, k, n, mx = c
            txt = f"{short[labels[int(med) + 1]]}\n{k}/{n}"
            ax.text(j, i, txt, ha="center", va="center", fontsize=4.6,
                    color="black" if (med >= 4 or med < 0) else "white")
    cb = fig.colorbar(im, ax=ax, ticks=range(-1, len(REF_DEPTH)), fraction=0.03, pad=0.01)
    cb.ax.set_yticklabels(labels)
    ax.set_title(title)
    ax.spines[:].set_visible(False)
    return figures._finish(fig, path, False)


def section_A(ap, reach, out, F):
    os.makedirs(os.path.join(out, "data"), exist_ok=True)
    ap.to_csv(os.path.join(out, "data", "attack_surface_processes.csv"), index=False)
    reach.to_csv(os.path.join(out, "data", "attack_surface_trials.csv"), index=False)
    m1 = reach[(reach["run"] == "main1") & ~reach["negative"].astype(bool)]
    pre = m1[m1["condition"] == "pre"]

    # ---- (1) heatmap: E1 (+E2 drop) pre trials; xmpp split by auto-download
    base = pre[pre["experiment"].isin(["E1", "E2"])].copy()
    base["row"] = base["channel"]
    base.loc[(base["channel"] == "xmpp") & ~base["auto_download"].astype(bool), "row"] = "xmpp (auto-dl off)"
    rows_order = [r for r in ["matrix", "xmpp", "xmpp (auto-dl off)", "email", "drop", "drop_scan"]
                  if r in set(base["row"])]
    fmts = [f for f in FMT_ORDER if f in set(base["fmt"])]
    cells = pd.DataFrame(index=rows_order, columns=fmts, dtype=object)
    hm_rows = []
    for r in rows_order:
        for f in fmts:
            g = base[(base["row"] == r) & (base["fmt"] == f)]
            if not len(g):
                cells.at[r, f] = None
                continue
            depths = sorted(g["depth_pre"].tolist())
            med = max(d for d in depths if (np.array(depths) >= d).mean() >= 0.5)
            mx = int(max(depths))
            k = int((g["depth_pre"] >= mx).sum())
            cells.at[r, f] = (mx, k, len(g), mx)    # colour = deepest stage reached in any trial
            hm_rows.append(dict(row=r, fmt=f, n=len(g), majority_deepest=(["none"] + list(REF_DEPTH))[med + 1],
                                k_at_least=k, max_deepest=(["none"] + list(REF_DEPTH))[max(depths) + 1],
                                **{f"rate_{s}": float(g[f"pre_{s}"].mean()) for s in REF_DEPTH}))
    hm = pd.DataFrame(hm_rows)
    hm.to_csv(os.path.join(out, "data", "heatmap_cells.csv"), index=False)
    for r in rows_order:
        g = hm[hm["row"] == r]
        by = defaultdict(list)
        for x in g.itertuples():
            by[x.max_deepest].append(f"{x.fmt} {x.k_at_least}/{x.n}" if x.max_deepest != "none" else x.fmt)
        F.add("A. Attack surface (reference plane)",
              f"Heatmap row {r} (E1/E2 pre-condition trials; deepest pre-interaction stage reached in any trial, "
              f"k/n trials reaching it): " +
              "; ".join(f"{st}: {', '.join(v)}" for st, v in sorted(by.items(),
                        key=lambda kv: -(["none"] + list(REF_DEPTH)).index(kv[0]))) + ".",
              "figs/fig_attack_surface_heatmap.pdf; data/heatmap_cells.csv")
    heatmap_ref(cells, os.path.join(out, "figs", "fig_attack_surface_heatmap.pdf"),
                "Deepest pre-interaction stage reached in any trial (reference plane); k/n trials reaching it")

    # stage reach rates per channel (all pre-condition E1/E2 trials)
    rr = []
    for r in rows_order:
        g = base[base["row"] == r]
        row = {"channel": r, "n": len(g)}
        for s in REF_DEPTH:
            k = int(g[f"pre_{s}"].sum())
            row[s] = rate_str(k, len(g), ci=False)
            row[f"_{s}_k"] = k
        rr.append(row)
    rrd = pd.DataFrame(rr)
    write_table(rrd[["channel", "n"] + list(REF_DEPTH)], "A0_stage_reach_by_channel", out,
                "Pre-interaction stage reach per channel (reference plane; E1 and E2 trials, condition=pre). "
                "k/n trials in which the trial item reached the stage before any interaction.", wide=True)
    _fig_stage_reach(rrd, rows_order, os.path.join(out, "figs", "fig_stage_reach.pdf"))
    for _, r in rrd.iterrows():
        n = r["n"]
        F.add("A. Attack surface (reference plane)",
              f"{r['channel']}: before any interaction the item was DELIVERED in {rate_str(r['_DELIVERED_k'], n)}, "
              f"PARSED in {rate_str(r['_PARSED_k'], n)} and DECODED in {rate_str(r['_DECODED_k'], n)} of "
              f"E1/E2 pre-condition trials (THUMBNAIL {rate_str(r['_THUMBNAIL_k'], n)}).",
              "tables/A0_stage_reach_by_channel.tex; figs/fig_stage_reach.pdf")
    zero = hm[hm["max_deepest"] == "none"]
    if len(zero):
        F.add("A. Attack surface (reference plane)",
              "Cells with NO pre-interaction reference event for the trial item in any trial: " +
              ", ".join(f"{a}/{b} (n={n})" for a, b, n in zip(zero["row"], zero["fmt"], zero["n"])) + ".",
              "data/heatmap_cells.csv; figs/fig_attack_surface_heatmap.pdf")

    # ---- (2) who parses attacker bytes
    ape = ap[(ap["run"] == "main1") & ~ap["negative"].astype(bool) & (ap["phase"] == "pre") &
             (ap["condition"] == "pre")]
    who = []
    for (role, proc), g in ape.groupby(["role", "process"]):
        stages = [s for s in REF_STAGES if s in set(g["stage"])]
        dom = g["selinux_domain"].mode().iat[0] if g["selinux_domain"].notna().any() else None
        uidc = g["uid_class"].mode().iat[0]
        sec = g["seccomp"].mode().iat[0] if g["seccomp"].notna().any() else None
        parses = g[g["stage"].isin(PARSE_STAGES)]
        n_tr = parses["trial_id"].nunique()
        chans = sorted(set(parses["channel"]) or set(g["channel"]), key=lambda c: CHAN_ORDER.index(c)
                       if c in CHAN_ORDER else 99)
        fm = sorted(set(parses["fmt"]) or set(g["fmt"]))
        who.append(dict(process=proc, role=role, selinux_domain=dom, uid_class=uidc,
                        uids=",".join(str(int(u)) for u in sorted(set(g["uid"].dropna()))),
                        seccomp=sec, isolated=bool(g["isolated"].any()),
                        stages=",".join(stages), parses=bool(len(parses)), n_trials_parsing=n_tr,
                        n_trials_any=g["trial_id"].nunique(),
                        channels=",".join(chans), formats=",".join(fm),
                        top_probes=";".join(Counter(";".join(parses["probes"]).split(";")).keys()
                                            if len(parses) else [])[:120],
                        blast_radius=blast_radius(role, dom, uidc)))
    who = pd.DataFrame(who).sort_values(["parses", "n_trials_parsing", "n_trials_any"], ascending=False)
    who.to_csv(os.path.join(out, "data", "who_parses_full.csv"), index=False)
    wt = who[["process", "selinux_domain", "uid_class", "seccomp", "isolated", "stages", "n_trials_parsing",
              "channels", "blast_radius"]].rename(columns={"selinux_domain": "domain", "uid_class": "uid",
                                                           "n_trials_parsing": "n parse"})
    wt["isolated"] = wt["isolated"].map({True: "yes", False: "no"})
    write_table(wt, "A1_who_parses", out,
                "Who processes attacker bytes before interaction (reference plane, main1 condition=pre). "
                "n parse = trials in which the process ran a parse/decode stage on the trial item. "
                "Blast radius is described from the measured SELinux domain / uid class / seccomp mode.",
                wide=True, colfmt="lllllllrlp{5.2cm}")
    for _, r in who[who["parses"]].iterrows():
        F.add("A. Attack surface (reference plane)",
              f"{r['process']} ({r['role']}; SELinux {r['selinux_domain']}, uid class {r['uid_class']} "
              f"[{r['uids']}], seccomp {r['seccomp']}, isolated={r['isolated']}) ran stages {r['stages']} on the "
              f"attacker item before interaction in {r['n_trials_parsing']} trials (channels {r['channels']}; "
              f"formats {r['formats']}). Blast radius: {r['blast_radius']}.",
              "tables/A1_who_parses.tex; data/who_parses_full.csv",
              key=r["role"] in ("SystemUI", "MediaProvider"))
    no_iso = not who["isolated"].any()
    F.add("A. Attack surface (reference plane)",
          ("No pre-interaction parse of an attacker item ran in an isolated process (uid class isolated / "
           "app_zygote / sdk_sandbox)." if no_iso else
           "Isolated processes that parsed attacker items: " +
           ", ".join(who[who["isolated"]]["process"])) +
          f" Distinct processes that parsed/decoded attacker items pre-interaction: {int(who['parses'].sum())}.",
          "tables/A1_who_parses.tex", key=True)

    # per channel x role summary (which roles parse on which channel)
    cr = []
    ape12 = ape[ape["stage"].isin(PARSE_STAGES) & ape["experiment"].isin(["E1", "E2"])]
    for (ch, role), g in ape12.groupby(["channel", "role"]):
        ntr = pre[(pre["channel"] == ch) & pre["experiment"].isin(["E1", "E2"])]["trial_id"].nunique()
        k = g["trial_id"].nunique()
        cr.append(dict(channel=ch, role=role, stages=",".join(s for s in REF_STAGES if s in set(g["stage"])),
                       formats=",".join(sorted(set(g["fmt"]))), trials=rate_str(k, ntr), k=k, n=ntr))
    cr = pd.DataFrame(cr)
    if len(cr):
        cr["_o"] = cr["channel"].map(lambda c: CHAN_ORDER.index(c) if c in CHAN_ORDER else 99)
        cr = cr.sort_values(["_o", "k"], ascending=[True, False]).drop(columns="_o")
        write_table(cr[["channel", "role", "stages", "trials", "formats"]], "A2_parsing_roles_by_channel", out,
                    "Process roles that parse/decode the attacker item before interaction, per channel "
                    "(E1/E2 trials, reference plane).", wide=True, colfmt="lllrp{6cm}")
        for _, r in cr.iterrows():
            if r["role"] in ("SystemUI", "receiving app", "MediaProvider", "media.extractor", "mediaserver",
                             "media.swcodec"):
                F.add("A. Attack surface (reference plane)",
                      f"{r['channel']}: {r['role']} parsed/decoded the item pre-interaction in {rate_str(r['k'], r['n'])} "
                      f"E1/E2 trials (stages {r['stages']}; formats {r['formats']}).",
                      "tables/A2_parsing_roles_by_channel.tex")

    # ---- (3) factor table (E1 messenger factorial)
    e1 = pre[pre["experiment"] == "E1"].copy()
    from pc2.corpus import FORMATS
    e1["category"] = e1["fmt"].map(lambda f: FORMATS.get(f, {}).get("category", "?"))
    outs = ["DELIVERED", "PARSED", "DECODED"]
    frows = []
    for ch in [c for c in CHAN_ORDER if c in set(e1["channel"])] + ["all"]:
        g0 = e1 if ch == "all" else e1[e1["channel"] == ch]
        for fac in ("app_state", "sender", "auto_download", "category"):
            if g0[fac].nunique() < 2:
                continue
            for lvl, g in g0.groupby(fac):
                row = dict(channel=ch, factor=fac, level=str(lvl), n=len(g))
                for o in outs:
                    k = int(g[f"pre_{o}"].sum())
                    row[o] = f"{100 * k / len(g):.0f}% {ci_str(wilson(k, len(g)))}"
                    row[f"_{o}_k"] = k
                frows.append(row)
    fr = pd.DataFrame(frows)
    write_table(fr[["channel", "factor", "level", "n"] + outs], "A3_factor_rates", out,
                "Pre-interaction DELIVERED / PARSED / DECODED rates by factor level (E1 factorial, reference "
                "plane), with 95% Wilson CIs. email and matrix have a single auto-download level.", wide=True)
    models = []
    for ch in [c for c in ("matrix", "xmpp", "email") if c in set(e1["channel"])]:
        g = e1[e1["channel"] == ch].copy()
        for o in outs:
            g["y"] = g[f"pre_{o}"].astype(int)
            res = factor_effects(g, outcome="y", factors=("fmt", "app_state", "sender", "auto_download"),
                                 group="fmt")
            tab = res.get("table")
            if res["method"] in ("gee", "firth") and tab is not None:
                for _, t in tab.iterrows():
                    if t["term"] == "Intercept":
                        continue
                    models.append(dict(channel=ch, outcome=o, method=res["method"], term=t["term"],
                                       odds_ratio=t["odds_ratio"], ci_lo=t["ci_lo"], ci_hi=t["ci_hi"],
                                       p=t["p"], p_holm=t["p_holm"], note=res["note"]))
            else:
                models.append(dict(channel=ch, outcome=o, method=res["method"], term=None, odds_ratio=None,
                                   ci_lo=None, ci_hi=None, p=None, p_holm=None, note=res["note"]))
    md = pd.DataFrame(models)
    md.to_csv(os.path.join(out, "tables", "A3_factor_models.csv"), index=False)
    sig = md[(md["p_holm"].notna()) & (md["p_holm"] < 0.05) & ~md["term"].fillna("").str.contains("fmt")]
    meth = md.groupby(["channel", "outcome"])["method"].first().to_dict()
    F.add("A. Attack surface (reference plane)",
          "Factor models (per channel, outcome ~ fmt + app_state + sender [+ auto_download], GEE clustered by "
          "format, Firth on separation, Holm-adjusted): methods used " +
          ", ".join(f"{c}/{o}={m}" for (c, o), m in meth.items()) +
          ". Non-format terms with Holm p<0.05: " +
          ("; ".join(f"{r.channel}/{r.outcome} {r.term} OR={r.odds_ratio:.2g} [{r.ci_lo:.2g}, {r.ci_hi:.2g}] "
                     f"p_Holm={r.p_holm:.3g}" for r in sig.itertuples()) if len(sig) else "none") + ".",
          "tables/A3_factor_models.csv")
    for _, r in fr[(fr["channel"] != "all")].iterrows():
        if r["factor"] in ("app_state", "sender", "auto_download"):
            F.add("A. Attack surface (reference plane)",
                  f"{r['channel']}, {r['factor']}={r['level']} (n={r['n']}): pre-interaction DELIVERED "
                  f"{rate_str(r['_DELIVERED_k'], r['n'])}, PARSED {rate_str(r['_PARSED_k'], r['n'])}, "
                  f"DECODED {rate_str(r['_DECODED_k'], r['n'])}.", "tables/A3_factor_rates.tex")
    for fac, lvl in (("sender", "stranger"), ("app_state", "stopped"), ("sender", "contact"),
                     ("app_state", "background")):
        sub = fr[(fr["factor"] == fac) & (fr["level"] == lvl) & (fr["channel"] != "all")]
        if len(sub):
            F.add("A. Attack surface (reference plane)",
                  f"{fac}={lvl} (E1): pre-interaction DELIVERED / PARSED per channel: " +
                  "; ".join(f"{r['channel']} {rate_str(r['_DELIVERED_k'], r['n'], False)} / "
                            f"{rate_str(r['_PARSED_k'], r['n'], False)}"
                            for _, r in sub.iterrows()) + ".", "tables/A3_factor_rates.tex",
                  key=lvl in ("stranger", "stopped"))
    # headline: who parses in messenger trials
    msg = pre[pre["channel"].isin(list(APP_PKG)) & pre["experiment"].isin(["E1"])]
    msg_parsed = msg[msg["pre_PARSED"]]
    apm_ = ape[ape["stage"].isin(PARSE_STAGES) & ape["trial_id"].isin(msg_parsed["trial_id"])]
    roles_by_trial = apm_.groupby("trial_id")["role"].agg(set)
    n_p = len(msg_parsed)
    n_out = int(sum(any(r != "receiving app" for r in v) for v in roles_by_trial))
    n_sysui = int(sum("SystemUI" in v for v in roles_by_trial))
    n_only_out = int(sum(all(r != "receiving app" for r in v) for v in roles_by_trial))
    F.add("A. Attack surface (reference plane)",
          f"Messenger E1 trials (matrix/xmpp/email, all factor levels): attacker media was parsed before any "
          f"interaction in {rate_str(n_p, len(msg))}. In {rate_str(n_out, n_p)} of those a process OTHER than "
          f"the receiving app parsed it (SystemUI in {rate_str(n_sysui, n_p)}); in {rate_str(n_only_out, n_p)} "
          f"ONLY processes outside the receiving app parsed it.",
          "data/attack_surface_processes.csv; tables/A1_who_parses.tex", key=True)
    dflt = msg[(msg["app_state"] == "background") & (msg["sender"] == "contact") & msg["auto_download"].astype(bool)]
    for ch, g in dflt.groupby("channel"):
        F.add("A. Attack surface (reference plane)",
              f"Default-like configuration (E1, contact, background, auto-download on) {ch}: pre-interaction "
              f"DELIVERED {rate_str(int(g['pre_DELIVERED'].sum()), len(g))}, PARSED "
              f"{rate_str(int(g['pre_PARSED'].sum()), len(g))}, DECODED {rate_str(int(g['pre_DECODED'].sum()), len(g))}; "
              f"formats parsed: {','.join(sorted(set(g[g['pre_PARSED']]['fmt']))) or 'none'}.",
              "data/attack_surface_trials.csv", key=True)
    return dict(heat=hm, who=who, rates=rrd)


def _fig_stage_reach(rrd, rows_order, path):
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(figures.DOUBLE_COL, 1.9))
    w = 0.8 / len(REF_DEPTH)
    for j, (s, c) in enumerate(zip(REF_DEPTH, figures.OKABE_ITO)):
        ks = rrd[f"_{s}_k"].values
        ns = rrd["n"].values
        y = ks / np.maximum(ns, 1)
        ci = [wilson(k, n) or (0, 0) for k, n in zip(ks, ns)]
        x = np.arange(len(rrd)) + (j - len(REF_DEPTH) / 2 + 0.5) * w
        ax.bar(x, y, w, color=c, label=s)
        ax.errorbar(x, y, yerr=[np.clip(y - np.array([a for a, _ in ci]), 0, None),
                                np.clip(np.array([b for _, b in ci]) - y, 0, None)],
                    fmt="none", ecolor="black", lw=0.5)
    ax.set_xticks(range(len(rrd)), rrd["channel"])
    ax.set_ylabel("fraction of trials (pre-interaction)")
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, ncol=7, loc="upper center", bbox_to_anchor=(0.5, 1.22))
    figures._finish(fig, path, False)


# ============================================================================ B. experiments
def section_B(ap, reach, out, F):
    m1 = reach[reach["run"] == "main1"]
    apm = ap[ap["run"] == "main1"]

    def procs(tids, stages=PARSE_STAGES, phase="pre"):
        g = apm[apm["trial_id"].isin(tids) & apm["stage"].isin(stages) & (apm["phase"] == phase)]
        c = g.groupby("process")["trial_id"].nunique().sort_values(ascending=False)
        return "; ".join(f"{p} ({n})" for p, n in c.items()) or "none"

    # ---- E7
    e7 = m1[m1["experiment"] == "E7"]
    rows = []
    for (ch, f, ad), g in e7.groupby(["channel", "fmt", "auto_download"]):
        n = len(g)
        rows.append(dict(channel=ch, fmt=f, auto_dl="on" if ad else "off",
                         size_kb=f"{np.nanmedian(pd.to_numeric(g['size'], errors='coerce')) / 1024:.0f}"
                         if g["size"].notna().any() else "--", n=n,
                         DELIVERED=rate_str(int(g["pre_DELIVERED"].sum()), n, False),
                         PARSED=rate_str(int(g["pre_PARSED"].sum()), n, False),
                         DECODED=rate_str(int(g["pre_DECODED"].sum()), n, False),
                         THUMBNAIL=rate_str(int(g["pre_THUMBNAIL"].sum()), n, False),
                         processes=procs(g["trial_id"]),
                         _k=[int(g[f"pre_{s}"].sum()) for s in ("DELIVERED", "PARSED", "DECODED")]))
    e7t = pd.DataFrame(rows)
    if len(e7t):
        write_table(e7t.drop(columns="_k"), "B1_E7_size_threshold", out,
                    "E7: file size x auto-download setting -> pre-interaction delivery and processing "
                    "(reference plane; k/n trials). Processes: trials in which each process parsed/decoded.",
                    wide=True, colfmt="lllrrllllp{4.2cm}")
        for _, r in e7t.iterrows():
            F.add("B. E7 size threshold",
                  f"E7 {r['channel']} {r['fmt']} ({r['size_kb']} KiB), auto-download {r['auto_dl']}: pre-interaction "
                  f"DELIVERED {r['DELIVERED']}, PARSED {r['PARSED']}, DECODED {r['DECODED']}; parsers: {r['processes']}.",
                  "tables/B1_E7_size_threshold.tex",
                  key=False)
        em = e7[(e7["channel"] == "email") & ~e7["auto_download"].astype(bool)].copy()
        em["size_n"] = pd.to_numeric(em["size"], errors="coerce")
        big = em[em["size_n"] > 163840]
        if len(big):
            F.add("B. E7 size threshold",
                  f"email (Delta Chat) with the smallest download limit (160 KiB = 163840 B, the 'auto-download off' "
                  f"level): {int(big['pre_DELIVERED'].sum())}/{len(big)} trials with files ABOVE the limit "
                  f"({big['size_n'].min() / 1024:.0f}-{big['size_n'].max() / 1024:.0f} KiB) were still fully delivered "
                  "before interaction (reference DELIVERED = content-verified copy written by the app).",
                  "tables/B1_E7_size_threshold.tex; data/attack_surface_processes.csv", key=True)
    # ---- E6
    e6 = m1[m1["experiment"] == "E6"]
    e1b = m1[(m1["experiment"] == "E1") & (m1["condition"] == "pre") & m1["auto_download"].astype(bool) &
             (m1["sender"] == "contact") & (m1["app_state"] == "background")]
    rows = []
    for (ch, f, dm), g in e6.groupby(["channel", "fmt", "declared_mime"]):
        n = len(g)
        gp = apm[apm["trial_id"].isin(g["trial_id"]) & apm["stage"].isin(PARSE_STAGES) & (apm["phase"] == "pre")]
        parsers = "; ".join(sorted({f"{r.process}: {r.probes.split(';')[0]}" for r in gp.itertuples()}))[:200]
        b = e1b[(e1b["channel"] == ch) & (e1b["fmt"] == f)]
        rows.append(dict(channel=ch, real=f, declared=dm, n=n,
                         DELIVERED=rate_str(int(g["pre_DELIVERED"].sum()), n, False),
                         PARSED=rate_str(int(g["pre_PARSED"].sum()), n, False),
                         DECODED=rate_str(int(g["pre_DECODED"].sum()), n, False),
                         processes=procs(g["trial_id"]), parsers=parsers or "none",
                         baseline=f"{procs(b['trial_id'])} (n={len(b)})"))
    e6t = pd.DataFrame(rows)
    if len(e6t):
        e6t.to_csv(os.path.join(out, "data", "E6_confusion_full.csv"), index=False)
        write_table(e6t.drop(columns=["parsers"]), "B2_E6_content_type_confusion", out,
                    "E6: declared MIME type vs real content -> which processes parsed/decoded the item before "
                    "interaction (reference plane). Baseline: same channel/format, correct type (E1 background, "
                    "contact, auto-download on).", wide=True, colfmt="llllrlllp{3.4cm}p{3.4cm}")
        for _, r in e6t.iterrows():
            F.add("B. E6 content-type confusion",
                  f"E6 {r['channel']}: real {r['real']} declared {r['declared']} (n={r['n']}): pre-interaction "
                  f"DELIVERED {r['DELIVERED']}, PARSED {r['PARSED']}, DECODED {r['DECODED']}; processes {r['processes']}; "
                  f"probes {r['parsers']}. Correctly-typed baseline: {r['baseline']}.",
                  "tables/B2_E6_content_type_confusion.tex; data/E6_confusion_full.csv")
    # ---- E3
    e3 = m1[m1["experiment"] == "E3"]
    rows = []
    for (ch, f), g in e3.groupby(["channel", "fmt"]):
        n = len(g)
        added = [s for s in REF_STAGES if g[f"added_{s}"].any()]
        rows.append(dict(channel=ch, fmt=f, n=n, with_T_int=int(g["has_tint"].sum()),
                         pre=",".join(s for s in REF_STAGES if g[f"pre_{s}"].any()) or "none",
                         added_by_open=",".join(f"{s} ({int(g[f'added_{s}'].sum())})" for s in added) or "none",
                         post_processes=procs(g["trial_id"], phase="post")))
    e3t = pd.DataFrame(rows)
    if len(e3t):
        write_table(e3t, "B3_E3_interaction_delta", out,
                    "E3: stages added by the explicit open (reference events after the witnessed interaction "
                    "T_int that did not occur before it; count of trials in parentheses).", wide=True,
                    colfmt="llrrllp{4.5cm}")
        for ch, g in e3.groupby("channel"):
            n = len(g)
            add = {s: int(g[f"added_{s}"].sum()) for s in REF_STAGES}
            prr = {s: int(g[f"pre_{s}"].sum()) for s in ("DELIVERED", "PARSED", "DECODED")}
            F.add("B. E3 interaction delta",
                  f"E3 {ch} (n={n}, T_int witnessed in {int(g['witnessed'].sum())}): before the open, DELIVERED "
                  f"{rate_str(prr['DELIVERED'], n)}, PARSED {rate_str(prr['PARSED'], n)}, DECODED "
                  f"{rate_str(prr['DECODED'], n)}; the open ADDED " +
                  ", ".join(f"{s} in {rate_str(k, n, False)}" for s, k in add.items() if k) + ".",
                  "tables/B3_E3_interaction_delta.tex", key=False)
    # ---- E10 cross-build
    from scipy.stats import fisher_exact
    a15 = reach[(reach["run"] == "main1") & (reach["experiment"] == "E2")]
    a16 = reach[(reach["run"] == "a16") & (reach["experiment"] == "E2")]
    rows = []
    for ch in ("drop", "drop_scan"):
        for f in [x for x in FMT_ORDER if x in set(a15["fmt"]) | set(a16["fmt"])]:
            g15 = a15[(a15["channel"] == ch) & (a15["fmt"] == f)]
            g16 = a16[(a16["channel"] == ch) & (a16["fmt"] == f)]
            if not len(g15) and not len(g16):
                continue
            row = dict(channel=ch, fmt=f, n15=len(g15), n16=len(g16))
            diffs = []
            for s in REF_DEPTH:
                k15, k16 = int(g15[f"pre_{s}"].sum()), int(g16[f"pre_{s}"].sum())
                row[s] = f"{k15}/{len(g15)} | {k16}/{len(g16)}"
                if len(g15) and len(g16) and (k15 / len(g15) != k16 / len(g16)):
                    p = fisher_exact([[k15, len(g15) - k15], [k16, len(g16) - k16]])[1]
                    diffs.append(f"{s}{'*' if p < 0.05 else ''}")
            p15 = set(ap[(ap["run"] == "main1") & ap["trial_id"].isin(g15["trial_id"]) &
                         ap["stage"].isin(PARSE_STAGES)]["process"])
            p16 = set(ap[(ap["run"] == "a16") & ap["trial_id"].isin(g16["trial_id"]) &
                         ap["stage"].isin(PARSE_STAGES)]["process"])
            row["processes_A15"] = ",".join(sorted(p15)) or "none"
            row["processes_A16"] = ",".join(sorted(p16)) or "none"
            pd_ = (p15 ^ p16)
            row["differs"] = ", ".join(diffs + ([f"proc:{','.join(sorted(pd_))}"] if pd_ else [])) or "no"
            rows.append(row)
    e10 = pd.DataFrame(rows)
    if len(e10):
        e10.to_csv(os.path.join(out, "data", "E10_cross_build_full.csv"), index=False)
        write_table(e10.drop(columns=["processes_A15", "processes_A16"]), "B4_E10_cross_build", out,
                    "E10: Android 15 vs Android 16 on the identical shared-storage baseline (E2). Cells: k/n "
                    "trials reaching the stage on A15 | A16. differs: stages whose rates differ "
                    "(* Fisher exact p<0.05) and processes seen on only one build.", wide=True)
        nd = e10[e10["differs"] != "no"]
        F.add("B. E10 cross-build (Android 15 vs 16)",
              f"E10: {len(e10)} channel x format cells compared (A15 n={len(a15)}, A16 n={len(a16)} trials); "
              f"{len(nd)} cells differ in a stage rate or the parsing-process set" +
              (": " + "; ".join(f"{r.channel}/{r.fmt}: {r.differs}" for r in nd.itertuples()) if len(nd) else "") + ".",
              "tables/B4_E10_cross_build.tex; data/E10_cross_build_full.csv", key=True)
        for ch in ("drop", "drop_scan"):
            for s in ("INDEXED", "PARSED", "DECODED", "THUMBNAIL"):
                g15, g16 = a15[a15["channel"] == ch], a16[a16["channel"] == ch]
                F.add("B. E10 cross-build (Android 15 vs 16)",
                      f"{ch} {s}: Android 15 {rate_str(int(g15[f'pre_{s}'].sum()), len(g15))} vs Android 16 "
                      f"{rate_str(int(g16[f'pre_{s}'].sum()), len(g16))}.", "tables/B4_E10_cross_build.tex")
    # ---- E10b cross-build, messenger channels: main1 E1 (background, auto-download on) vs a16m
    b15 = reach[(reach["run"] == "main1") & (reach["experiment"] == "E1")]
    if "app_state" in b15.columns:
        b15 = b15[(b15["app_state"] == "background") & (b15["auto_download"] == True)]  # noqa: E712
    b16 = reach[(reach["run"] == "a16m") & (reach["experiment"] == "E1")]
    rows = []
    for ch in ("matrix", "xmpp", "email"):
        for snd in ("contact", "stranger"):
            g15 = b15[(b15["channel"] == ch) & (b15["sender"] == snd)] if "sender" in b15 else b15.iloc[0:0]
            g16 = b16[(b16["channel"] == ch) & (b16["sender"] == snd)] if "sender" in b16 else b16.iloc[0:0]
            if not len(g15) or not len(g16):
                continue
            row = dict(channel=ch, sender=snd, n15=len(g15), n16=len(g16))
            diffs = []
            for s in REF_DEPTH:
                k15, k16 = int(g15[f"pre_{s}"].sum()), int(g16[f"pre_{s}"].sum())
                row[s] = f"{k15}/{len(g15)} | {k16}/{len(g16)}"
                if k15 / len(g15) != k16 / len(g16):
                    p = fisher_exact([[k15, len(g15) - k15], [k16, len(g16) - k16]])[1]
                    diffs.append(f"{s}{'*' if p < 0.05 else ''}")
            p15 = set(ap[(ap["run"] == "main1") & ap["trial_id"].isin(g15["trial_id"]) &
                         ap["stage"].isin(PARSE_STAGES)]["process"])
            p16 = set(ap[(ap["run"] == "a16m") & ap["trial_id"].isin(g16["trial_id"]) &
                         ap["stage"].isin(PARSE_STAGES)]["process"])
            row["processes_A15"] = ",".join(sorted(p15)) or "none"
            row["processes_A16"] = ",".join(sorted(p16)) or "none"
            row["differs"] = ", ".join(diffs + ([f"proc:{','.join(sorted(p15 ^ p16))}"] if p15 ^ p16 else [])) or "no"
            rows.append(row)
    e10b = pd.DataFrame(rows)
    if len(e10b):
        e10b.to_csv(os.path.join(out, "data", "E10b_cross_build_messengers_full.csv"), index=False)
        write_table(e10b.drop(columns=["processes_A15", "processes_A16"]), "B5_E10b_cross_build_messengers", out,
                    "E10b: Android 15 vs Android 16, messenger channels, identical E1 cells (background, "
                    "auto-download on). Cells: k/n trials reaching the stage before interaction on A15 | A16 "
                    "(A16 receiver account rx2). differs: rate differences (* Fisher p<0.05) and parsing processes "
                    "seen on one build only.", wide=True)
        for r in e10b.itertuples():
            F.add("B. E10b cross-build, messengers (Android 15 vs 16)",
                  f"{r.channel}/{r.sender} (n {r.n15} | {r.n16}): DELIVERED {r.DELIVERED}, PARSED {r.PARSED}, "
                  f"DECODED {r.DECODED}; differs: {r.differs}.", "tables/B5_E10b_cross_build_messengers.tex",
                  key=(r.differs != "no"))
    return dict(e7=e7t, e6=e6t, e3=e3t, e10=e10, e10b=e10b)


# ============================================================================ C. detector
def with_stock(trials):
    out = []
    for t in trials:
        if t.get("detected_stock") is None:
            continue                      # no stock-profile detection for this trial (not reprocessed)
        t2 = copy.copy(t)
        t2["observations"] = t.get("observations_stock") or []
        t2["detected"] = t.get("detected_stock") or []
        out.append(t2)
    return out


def _stage_table(units, label):
    s = ev.summarize(units, by="stage")
    rows = []
    for _, r in s.iterrows():
        rows.append(dict(set=label, stage=r["stage"], tp=int(r["tp"]), fp=int(r["fp"]), fn=int(r["fn"]),
                         tn=int(r["tn"]), precision=r["precision"], precision_ci=r["precision_ci"],
                         recall=r["recall"], recall_ci=r["recall_ci"], f1=r["f1"],
                         specificity=r["specificity"], specificity_ci=r["specificity_ci"]))
    return rows


def _fmt_metric(v, ci):
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return "--"
    return f"{v:.2f} {ci_str(ci, pct=False)}"


def section_C(trials_m1, trials_a16, calib, out, F, warnings_c, do_ablations=True, force=False):
    unavail, how = unavailable_stages(trials_m1)
    held = [t for t in trials_m1 if not t["calibration"]]
    sets = {
        "all/fullfs": trials_m1, "held-out/fullfs": held,
        "all/stock": with_stock(trials_m1), "held-out/stock": with_stock(held),
    }
    if trials_a16:
        sets["A16/fullfs"] = trials_a16
        sets["A16/stock"] = with_stock(trials_a16)
    for k in list(sets):
        if k.endswith("/stock"):
            ref = k.replace("/stock", "/fullfs")
            miss = len(sets[ref]) - len(sets[k])
            if miss:
                warnings_c.append(f"{k}: {miss} of {len(sets[ref])} trials have no detected_stock.jsonl "
                                  "(excluded from the stock evaluation)")
            if not sets[k]:
                del sets[k]
    res = {k: ev.evaluate(v, use_stored=True, unavailable=unavail, label=k) for k, v in sets.items()}
    os.makedirs(os.path.join(out, "data"), exist_ok=True)
    pd.concat([r[0] for r in res.values()]).to_csv(os.path.join(out, "data", "units_all_sets.csv"), index=False)
    pd.concat([r[1] for r in res.values()]).to_csv(os.path.join(out, "data", "trials_all_sets.csv"), index=False)
    pd.concat([r[2] for r in res.values()]).to_csv(os.path.join(out, "data", "ts_errors_all_sets.csv"), index=False)

    # ---- overall table
    rows = []
    summ = {}
    for k, (u, t, e) in res.items():
        s = ev.summarize(u, t, e)
        summ[k] = s
        an, ac = int(t["attrib_n"].sum()), int(t["attrib_correct"].sum())
        pn, pc = int(t["prepost_n"].sum()), int(t["prepost_correct"].sum())
        rows.append(dict(set=k, trials=len(t), P=_fmt_metric(s["precision"], s["precision_ci"]),
                         R=_fmt_metric(s["recall"], s["recall_ci"]), F1=f3(s["f1"]),
                         spec=_fmt_metric(s["specificity"], s["specificity_ci"]),
                         attribution=f"{ac}/{an} ({f3(ac / an if an else None)})",
                         prepost=f"{pc}/{pn} ({f3(pc / pn if pn else None)})",
                         ts_med_ms=f3(s["ts_median_ms"], 1), ts_p95_ms=f3(s["ts_p95_ms"], 0),
                         unbound=s["unbound"]))
    ov = pd.DataFrame(rows)
    write_table(ov, "C1_detector_overall", out,
                "Detector accuracy against the kernel reference (micro-averaged over (item, stage) units, "
                f"2 s tolerance; NOTIFIED excluded as reference-unavailable). held-out excludes the {len(calib)} "
                "calibration trials. stock = stock-acquisition profile, fullfs = full file system. "
                "attribution / prepost: correct/n matched TPs.", wide=True)
    for k in sets:
        s = summ[k]
        u, t, _ = res[k]
        an, ac = int(t["attrib_n"].sum()), int(t["attrib_correct"].sum())
        F.add("C. Detector / forensic reconstruction",
              f"{k} (n={len(t)} trials, {s['n_units']} scored units): precision {f3(s['precision'])} "
              f"{ci_str(s['precision_ci'], False)}, recall {f3(s['recall'])} {ci_str(s['recall_ci'], False)}, "
              f"F1 {f3(s['f1'])}, specificity {f3(s['specificity'])} {ci_str(s['specificity_ci'], False)}; "
              f"attribution {ac}/{an}; median |timestamp error| {f3(s['ts_median_ms'], 1)} ms (p95 "
              f"{f3(s['ts_p95_ms'], 0)} ms).", "tables/C1_detector_overall.tex",
              key=k in ("held-out/fullfs", "held-out/stock"))

    # ---- per stage
    st = []
    for k in ("held-out/fullfs", "held-out/stock", "all/fullfs", "all/stock"):
        if k in res:
            st += _stage_table(res[k][0], k)
    std = pd.DataFrame(st)
    std.to_csv(os.path.join(out, "data", "per_stage_all.csv"), index=False)
    for k in ("held-out", "all"):
        a = std[std["set"] == f"{k}/fullfs"].set_index("stage")
        b = std[std["set"] == f"{k}/stock"].set_index("stage")
        rows = []
        for sg in [s for s in STAGES if s in a.index]:
            r1, r2 = a.loc[sg], b.loc[sg] if sg in b.index else None
            rows.append(dict(stage=sg, **{"TP/FP/FN/TN": f"{r1.tp}/{r1.fp}/{r1.fn}/{r1.tn}"},
                             P=_fmt_metric(r1.precision, r1.precision_ci), R=_fmt_metric(r1.recall, r1.recall_ci),
                             F1=f3(r1.f1), spec=_fmt_metric(r1.specificity, r1.specificity_ci),
                             **{"P stock": _fmt_metric(r2.precision, r2.precision_ci) if r2 is not None else "--",
                                "R stock": _fmt_metric(r2.recall, r2.recall_ci) if r2 is not None else "--"}))
        write_table(pd.DataFrame(rows), f"C2_per_stage_{k.replace('-', '')}", out,
                    f"Per-stage detector accuracy ({k} trials; fullfs, with stock-profile P/R). 95% Wilson CIs.",
                    wide=True)
    ho = std[std["set"] == "held-out/fullfs"]
    for r in ho.itertuples():
        F.add("C. Detector / forensic reconstruction",
              f"held-out fullfs {r.stage}: P {_fmt_metric(r.precision, r.precision_ci)}, "
              f"R {_fmt_metric(r.recall, r.recall_ci)} (TP {r.tp}, FP {r.fp}, FN {r.fn}, TN {r.tn}).",
              "tables/C2_per_stage_heldout.tex", key=r.stage in ("PARSED", "DECODED"))
    # unavailable coverage (NOTIFIED)
    cov = ev.coverage_unavailable(res["all/fullfs"][0])
    if cov:
        F.add("C. Detector / forensic reconstruction",
              f"Reference-unavailable stages ({how}): {sorted(unavail)}; detector coverage (descriptive, no P/R): " +
              "; ".join(f"{k} detected {v['detected']}/{v['units']}" for k, v in cov.items()) + ".",
              "data/units_all_sets.csv")

    # ---- direct vs inferred PARSED
    rows = []
    for k in ("held-out/fullfs", "held-out/stock", "all/fullfs", "all/stock"):
        if k not in res:
            continue
        ps = ev.parsed_split(res[k][0])
        for m in ("direct", "inferred"):
            if m in ps:
                d = ps[m]
                rows.append(dict(set=k, evidence=m, detected=d["detected"], tp=d["tp"], fp=d["fp"],
                                 time_miss=d["time_miss"], precision=f3(d["precision"]),
                                 recall_share=f3(d["recall_share"]), truth_units=ps["truth_units"],
                                 fn_undetected=ps["fn_undetected"]))
    pdi = pd.DataFrame(rows)
    write_table(pdi, "C3_parsed_direct_vs_inferred", out,
                "PARSED: direct investigator evidence vs detector inference (from MediaStore METADATA or DECODED). "
                "recall_share = TP / reference PARSED units.", wide=True)
    for r in pdi[pdi["set"] == "held-out/fullfs"].itertuples():
        F.add("C. Detector / forensic reconstruction",
              f"held-out fullfs PARSED, {r.evidence}: {r.detected} detections, {r.tp} TP, {r.fp} FP "
              f"(precision {r.precision}), share of the {r.truth_units} reference PARSED units recovered "
              f"{r.recall_share}; {r.fn_undetected} reference PARSED units had no detection.",
              "tables/C3_parsed_direct_vs_inferred.tex", key=r.evidence == "inferred")

    # ---- timestamp error per clock domain (cluster bootstrap CI of the median)
    from .stats import bootstrap_ci
    rows = []
    for k in ("held-out/fullfs", "all/fullfs", "held-out/stock"):
        if k not in res:
            continue
        e = res[k][2]
        if not len(e):
            continue
        e = e.assign(abs_ms=e["err_ns"].abs() / 1e6, signed_ms=e["err_ns"] / 1e6)
        for dom, g in e.groupby(e["clock_domain"].fillna("?")):
            b = bootstrap_ci(g, lambda d: float(d["abs_ms"].median()) if len(d) else None, "trial_id",
                             n_boot=1000)
            rows.append(dict(set=k, clock_domain=dom, n=len(g), trials=g["trial_id"].nunique(),
                             median_abs_ms=f3(b["point"], 1), ci=f"[{f3(b['lo'], 1)}, {f3(b['hi'], 1)}]",
                             p95_abs_ms=f3(float(np.percentile(g["abs_ms"], 95)), 0),
                             median_signed_ms=f3(float(g["signed_ms"].median()), 1),
                             stages=",".join(sorted(set(g["stage"])))))
    tsd = pd.DataFrame(rows)
    write_table(tsd, "C4_timestamp_error_by_clock", out,
                "Absolute timestamp error of matched detections vs the kernel reference per clock domain "
                "(median with 1000-sample trial-cluster bootstrap 95% CI).", wide=True)
    for r in tsd[tsd["set"] == "held-out/fullfs"].itertuples():
        F.add("C. Detector / forensic reconstruction",
              f"Timestamp error, {r.clock_domain} clock (held-out fullfs, n={r.n} matched events in {r.trials} "
              f"trials): median |error| {r.median_abs_ms} ms {r.ci}, p95 {r.p95_abs_ms} ms, median signed "
              f"{r.median_signed_ms} ms.", "tables/C4_timestamp_error_by_clock.tex",
              key=r.clock_domain in ("REALTIME", "FS"))
    _fig_ts(res["held-out/fullfs"][2], os.path.join(out, "figs", "fig_ts_error_by_clock.pdf"))

    # ---- pre/post discrimination (open trials) & attribution by stage
    rows = []
    for k in ("held-out/fullfs", "all/fullfs", "all/stock"):
        if k not in res:
            continue
        u, t, _ = res[k]
        o = t[t["condition"] == "open"]
        pn, pc = int(o["prepost_n"].sum()), int(o["prepost_correct"].sum())
        an, ac = int(t["attrib_n"].sum()), int(t["attrib_correct"].sum())
        rows.append(dict(set=k, open_trials=len(o), prepost=rate_str(pc, pn), attribution=rate_str(ac, an)))
        F.add("C. Detector / forensic reconstruction",
              f"{k}: pre/post-interaction classification of matched detections in E3 open trials correct in "
              f"{rate_str(pc, pn)}; process attribution correct in {rate_str(ac, an)} of matched detections that "
              f"name a process.", "tables/C5_prepost_attribution.tex", key=k == "held-out/fullfs")
    write_table(pd.DataFrame(rows), "C5_prepost_attribution", out,
                "Pre/post-interaction discrimination (E3 open trials) and process attribution of matched detections.")

    # ---- E5 noise
    u_all, t_all, e_all = res["all/fullfs"]
    exp = {t["spec"].trial_id: t["experiment"] for t in trials_m1}
    u_all = u_all.assign(experiment=u_all["trial_id"].map(exp))
    e5 = u_all[u_all["experiment"] == "E5"]
    cells = set(zip(e5["channel"], e5["fmt"]))
    low = u_all[(u_all["experiment"] == "E1") & (u_all["app_state"] == "background") &
                (u_all["sender"] == "contact") & (u_all["auto_download"] == True) &  # noqa: E712
                pd.Series([c in cells for c in zip(u_all["channel"], u_all["fmt"])], index=u_all.index)]
    rows = []
    for name, g in (("high noise (E5)", e5), ("low noise (E1, same cells)", low)):
        if not len(g):
            continue
        s = ev.summarize(g)
        dec = g[g["role"] == "decoy"]
        sd = ev.summarize(dec) if len(dec) else {}
        rows.append(dict(condition=name, trials=g["trial_id"].nunique(), units=int(s["n_units"]),
                         P=_fmt_metric(s["precision"], s["precision_ci"]), R=_fmt_metric(s["recall"], s["recall_ci"]),
                         F1=f3(s["f1"]), decoy_units=len(dec), decoy_P=f3(sd.get("precision")),
                         decoy_R=f3(sd.get("recall"))))
        F.add("C. Detector / forensic reconstruction",
              f"{name}: {g['trial_id'].nunique()} trials, P {_fmt_metric(s['precision'], s['precision_ci'])}, "
              f"R {_fmt_metric(s['recall'], s['recall_ci'])}, F1 {f3(s['f1'])}; decoy units {len(dec)}.",
              "tables/C6_noise.tex", key=False)
    if rows:
        write_table(pd.DataFrame(rows), "C6_noise", out,
                    "E5 high-noise contention vs low-noise trials of the same channel x format cells (all trials, fullfs).",
                    wide=True)

    # ---- negatives (false alarms)
    rows = []
    for k in ("all/fullfs", "all/stock", "A16/fullfs", "A16/stock"):
        if k not in res:
            continue
        u, t, _ = res[k]
        neg = u[u["negative"].astype(bool)]
        if not len(neg):
            continue
        tri = neg[neg["role"] == "trial"]
        ntr = neg["trial_id"].nunique()
        fa_tr = tri[tri["outcome"] == "fp"]["trial_id"].nunique()
        any_fp = neg[neg["outcome"].isin(["fp", "time_miss"])]["trial_id"].nunique()
        tn = int((tri["outcome"] == "tn").sum())
        fp = int((tri["outcome"] == "fp").sum())
        nt = t[t["negative"].astype(bool)]
        rows.append(dict(set=k, negative_trials=ntr, trial_item_false_alarm=rate_str(fa_tr, ntr),
                         trial_units_spec=_fmt_metric(tn / (tn + fp) if tn + fp else None, wilson(tn, tn + fp)),
                         any_fp_incl_decoys=rate_str(any_fp, ntr), unbound_detections=int(nt["n_unbound"].sum())))
        F.add("C. Detector / forensic reconstruction",
              f"Negatives {k} (nothing sent, n={ntr} trials): false alarm for the (never-sent) trial item in "
              f"{rate_str(fa_tr, ntr)} trials; trials with any FP unit incl. decoys {rate_str(any_fp, ntr)}; "
              f"{int(nt['n_unbound'].sum())} unbound detections.", "tables/C7_negatives.tex",
              key=k == "all/fullfs")
    if rows:
        write_table(pd.DataFrame(rows), "C7_negatives", out,
                    "Negative trials (E4; nothing sent): false-alarm rates. Trial-item units can only be FP or TN.",
                    wide=True)

    # ---- trial-order covariate (H1)
    comp = {t["spec"].trial_id: t["completed"] for t in trials_m1}
    u_all = u_all.assign(period=u_all["trial_id"].map(lambda x: "before_H1" if comp[x] < H1_CUTOFF else "after_H1"))
    rows = []
    for (per, sg), g in u_all.groupby(["period", "stage"]):
        s = ev.summarize(g)
        if s["n_units"] == 0 or sg == "NOTIFIED":
            continue
        rows.append(dict(period=per, stage=sg, trials=g["trial_id"].nunique(),
                         P=_fmt_metric(s["precision"], s["precision_ci"]), R=_fmt_metric(s["recall"], s["recall_ci"])))
    for per, g in u_all.groupby("period"):
        s = ev.summarize(g)
        rows.append(dict(period=per, stage="ALL", trials=g["trial_id"].nunique(),
                         P=_fmt_metric(s["precision"], s["precision_ci"]), R=_fmt_metric(s["recall"], s["recall_ci"])))
        F.add("C. Detector / forensic reconstruction",
              f"Trial-order covariate: trials completed {per.replace('_', ' ')} (16:20, status.json mtime; "
              f"n={g['trial_id'].nunique()}): P {_fmt_metric(s['precision'], s['precision_ci'])}, "
              f"R {_fmt_metric(s['recall'], s['recall_ci'])}.", "tables/C8_trial_order.tex")
    write_table(pd.DataFrame(rows), "C8_trial_order", out,
                "Trial-order covariate (harness fix H1 at 16:20): detector P/R for trials completed before vs after.",
                wide=False)
    yy = u_all[(u_all["role"] == "trial") & u_all["y"].notna()].copy()
    fe = factor_effects(yy, outcome="y", factors=("channel", "stage", "period"), group="trial_id")
    if fe.get("table") is not None and fe["method"] in ("gee", "firth"):
        tb = fe["table"]
        r = tb[tb["term"].str.contains("period")]
        txt = "; ".join(f"{x.term}: OR {x.odds_ratio:.2f} [{x.ci_lo:.2f}, {x.ci_hi:.2f}], p_Holm {x.p_holm:.3g}"
                        for x in r.itertuples())
        tb.to_csv(os.path.join(out, "tables", "C8_trial_order_model.csv"), index=False)
    else:
        txt = f"model not fitted ({fe['method']}: {fe['note']})"
    F.add("C. Detector / forensic reconstruction",
          f"Recall model y ~ channel + stage + period (trial-item units with reference truth, {fe['method']}, "
          f"clustered by trial): {txt}.", "tables/C8_trial_order_model.csv")

    # ---- ablations / tolerance / calibration (cached)
    abl = sw = cv = None
    if do_ablations:
        fp_ = fingerprint(input_files(trials_m1), code_hash())
        cdir = os.path.join(out, "cache")
        os.makedirs(cdir, exist_ok=True)
        cp = os.path.join(cdir, f"ablations_{fp_}.pkl")
        if os.path.exists(cp) and not force:
            abl, sw, cv = pickle.load(open(cp, "rb"))
        else:
            print("[final] running ablations / tolerance sweep / calibration CV (slow) ...", flush=True)
            groups = [t["spec"].trial_id for t in trials_m1]
            tol = 2_000_000_000
            abl = ev.all_ablations(trials_m1, groups, tol)
            sw = ev.tolerance_sweep(trials_m1)
            from pc2.correlate.calibrate import cross_validate
            cvr = cross_validate(trials_m1, groups, tol_ns=tol)
            cvf = cross_validate(trials_m1, [t["spec"].fmt for t in trials_m1], tol_ns=tol)
            cv = dict(trial=cvr, fmt=cvf)
            pickle.dump((abl, sw, cv), open(cp, "wb"))
        abl.to_csv(os.path.join(out, "tables", "C9_ablations.csv"), index=False)
        sw.to_csv(os.path.join(out, "tables", "C10_tolerance_sweep.csv"), index=False)
        at = abl.copy()
        at["P"] = [_fmt_metric(p, c) for p, c in zip(at["precision"], at["precision_ci"])]
        at["R"] = [_fmt_metric(p, c) for p, c in zip(at["recall"], at["recall_ci"])]
        at["F1"] = at["f1"].map(f3)
        write_table(at[["ablation", "setting", "P", "R", "F1", "tp", "fp", "fn"]], "C9_ablations", out,
                    "Ablations (all main1 trials, fullfs, 2 s tolerance). Confidence modes use 5-fold "
                    "trial-grouped CV for the reliabilities.", wide=True)
        stt = sw[["tol_ms", "precision", "recall", "f1", "tp", "fp", "fn"]].copy()
        write_table(stt, "C10_tolerance_sweep", out, "Matching-tolerance sweep (all main1 trials, fullfs).")
        figures.ablation_bars(abl, os.path.join(out, "figs", "fig_ablations.pdf"))
        figures.tolerance_curve(sw, os.path.join(out, "figs", "fig_tolerance.pdf"))
        base = abl[(abl["ablation"] == "sources") & (abl["setting"] == "all")].iloc[0]
        loo = abl[abl["ablation"] == "sources_leave_one_out"].copy()
        loo["dF1"] = loo["f1"].astype(float) - float(base["f1"])
        worst = loo.sort_values("dF1").iloc[0]
        F.add("C. Detector / forensic reconstruction",
              f"Source ablation (all trials): full detector F1 {f3(base['f1'])}; removing {worst['setting'][1:]} costs "
              f"the most (F1 {f3(worst['f1'])}, delta {worst['dF1']:+.3f}); leave-one-out deltas: " +
              ", ".join(f"{r.setting} {r.dF1:+.3f}" for r in loo.itertuples()) + ".",
              "tables/C9_ablations.tex; figs/fig_ablations.pdf", key=True)
        for name in ("binding", "clock", "contradictions", "infer_parsed", "confidence"):
            g = abl[abl["ablation"] == name]
            F.add("C. Detector / forensic reconstruction",
                  f"Ablation {name}: " + ", ".join(f"{r.setting}: P {f3(r.precision)} R {f3(r.recall)} F1 {f3(r.f1)}"
                                                   for r in g.itertuples()) + ".", "tables/C9_ablations.tex")
        F.add("C. Detector / forensic reconstruction",
              "Tolerance sweep F1: " + ", ".join(f"{r.tol_ms:g} ms {f3(r.f1)}" for r in sw.itertuples()) + ".",
              "tables/C10_tolerance_sweep.tex; figs/fig_tolerance.pdf")
        crow = []
        for gname, c in cv.items():
            crow.append(dict(grouping=gname, n=c["n"], folds=c["folds"], base_rate=f3(c["base_rate"]),
                             brier_calibrated=f3(c["brier"], 3), ece_calibrated=f3(c["ece"], 3),
                             brier_count=f3(c["baseline_count"]["brier"], 3),
                             ece_count=f3(c["baseline_count"]["ece"], 3)))
            F.add("C. Detector / forensic reconstruction",
                  f"Calibration ({gname}-grouped {c['folds']}-fold CV, n={c['n']} candidate events, base rate "
                  f"{f3(c['base_rate'])}): naive-Bayes reliabilities Brier {f3(c['brier'], 3)} / ECE {f3(c['ece'], 3)} "
                  f"vs count rule n/(n+1) Brier {f3(c['baseline_count']['brier'], 3)} / ECE "
                  f"{f3(c['baseline_count']['ece'], 3)}.", "tables/C11_calibration.tex; figs/fig_reliability.pdf",
                  key=gname == "trial")
        write_table(pd.DataFrame(crow), "C11_calibration", out,
                    "Confidence calibration: out-of-fold Brier score and ECE (10 bins), calibrated vs count rule.")
        figures.reliability_diagram({"calibrated (NB)": cv["trial"]["bins"],
                                     "count rule": cv["trial"]["baseline_count"]["bins"]},
                                    os.path.join(out, "figs", "fig_reliability.pdf"))
    _fig_per_stage(std, os.path.join(out, "figs", "fig_per_stage.pdf"))
    return dict(summ=summ, per_stage=std, parsed=pdi, ts=tsd, unavail=unavail, abl=abl, sw=sw, cv=cv)


def _fig_ts(e, path):
    import matplotlib.pyplot as plt
    if not len(e):
        return
    e = e.assign(abs_ms=e["err_ns"].abs() / 1e6)
    doms = [d for d in ("REALTIME", "FS", "BOOTTIME", "MONOTONIC") if d in set(e["clock_domain"])]
    doms += [d for d in sorted(set(e["clock_domain"].dropna())) if d not in doms]
    fig, ax = plt.subplots(figsize=(figures.SINGLE_COL, 1.8))
    data = [np.maximum(e[e["clock_domain"] == d]["abs_ms"].values, 1e-3) for d in doms]
    ax.boxplot(data, orientation="horizontal", whis=(5, 95), showfliers=False, widths=0.5)
    ax.set_yticks(range(1, len(doms) + 1), [f"{d} (n={len(x)})" for d, x in zip(doms, data)])
    ax.set_xscale("log")
    ax.set_xlabel("|timestamp error| (ms), whiskers 5-95%")
    figures._finish(fig, path, False)


def _fig_per_stage(std, path):
    import matplotlib.pyplot as plt
    sub = std[std["set"].isin(["held-out/fullfs", "held-out/stock"])]
    stages = [s for s in STAGES if s in set(sub["stage"])]
    fig, axes = plt.subplots(1, 2, figsize=(figures.DOUBLE_COL, 1.8), sharey=True)
    for ax, m in zip(axes, ("precision", "recall")):
        for j, (k, c) in enumerate(zip(("held-out/fullfs", "held-out/stock"), figures.OKABE_ITO)):
            g = sub[sub["set"] == k].set_index("stage").reindex(stages)
            y = g[m].astype(float).values
            ci = g[f"{m}_ci"].values
            x = np.arange(len(stages)) + (j - 0.5) * 0.38
            ax.bar(x, np.nan_to_num(y), 0.38, color=c, label=k.split("/")[1])
            for xi, yi, cc in zip(x, y, ci):
                if isinstance(cc, (tuple, list)) and not np.isnan(yi):
                    ax.plot([xi, xi], cc, color="black", lw=0.6)
        ax.set_xticks(range(len(stages)), stages, rotation=35, ha="right")
        ax.set_title(m)
        ax.set_ylim(0, 1.05)
    axes[0].legend(frameon=False)
    figures._finish(fig, path, False)


# ============================================================================ D. E9, E8, baseline
def section_D(out, F, warnings, force=False):
    # ---- E9
    ov = _json(os.path.join(RUNS, "e9_overhead", "overhead", "overhead.json"))
    if ov:
        rows = []
        for k, v in ov.get("latency", {}).items():
            rows.append(dict(metric=k, n_on=v["n_on"], n_off=v["n_off"], median_off_ms=round(v["median_off"], 1),
                             median_on_ms=round(v["median_on"], 1), diff_ms=round(v["median_diff"], 1),
                             ci95_ms=f"[{v['ci_lo']:.1f}, {v['ci_hi']:.1f}]", rel_diff=f"{100 * v['rel_diff']:+.1f}%"))
        write_table(pd.DataFrame(rows), "D1_E9_overhead", out,
                    f"E9 instrumentation overhead: {ov.get('n_pairs')} paired iterations, "
                    f"{ov.get('probes_registered')} probes registered; off = probes registered, events disabled; "
                    "on = all PreClick events enabled (no Perfetto). Median difference with 95% CI.")
        orow = [dict(outcome=k, off=f"{v['off']['yes']}/{v['off']['n']}", on=f"{v['on']['yes']}/{v['on']['n']}",
                     fisher_p=v["fisher_p"]) for k, v in ov.get("outcomes", {}).items()]
        pd.DataFrame(orow).to_csv(os.path.join(out, "tables", "D1_E9_outcomes.csv"), index=False)
        for r in rows:
            F.add("D. E9 overhead",
                  f"E9 {r['metric']}: median {r['median_off_ms']} ms (events off) vs {r['median_on_ms']} ms (on), "
                  f"difference {r['diff_ms']} ms, 95% CI {r['ci95_ms']} ({r['rel_diff']}), n={r['n_on']} pairs.",
                  "tables/D1_E9_overhead.tex", key=r["metric"] == "jpeg.scan_ms")
        F.add("D. E9 overhead",
              f"E9 behaviour change (stage outcomes on vs off, Fisher exact): "
              f"{'none' if not ov.get('behaviour_changed') else 'CHANGED'}; " +
              ", ".join(f"{o['outcome']} {o['on']} vs {o['off']}" for o in orow) + ".",
              "tables/D1_E9_outcomes.csv", key=True)
    else:
        warnings.append("E9 overhead.json not found")

    # ---- E8 survival
    from pc2.runner.survival import CHECKPOINTS, km_rows
    from .survival import km_fit, survival_table
    surv_all, pres_all, state_rows = [], [], []
    for sd in sorted(glob.glob(os.path.join(RUNS, "surv_*"))):
        name = os.path.basename(sd)
        st = _json(os.path.join(sd, "survival_state.json"), {})
        done = list((st.get("checkpoints") or {}).keys())
        planned = [c for c in CHECKPOINTS if c != "+24h" or st.get("include_24h")]
        pending = [c for c in planned if c not in done]
        state_rows.append(dict(run=name, channel=st.get("channel"), items=len(st.get("items") or []),
                               done=",".join(c for c in CHECKPOINTS if c in done), pending=",".join(pending) or "none"))
        jl = os.path.join(sd, "survival.jsonl")
        kmc = os.path.join(sd, "survival_km.csv")
        # an extra-condition run (surv_<channel>_<cond>) is its own group, never pooled with the
        # main run of that channel
        suffix = name[len(f"surv_{st.get('channel')}"):].lstrip("_") if st.get("channel") else ""
        if os.path.exists(jl):
            rows = load_jsonl(jl)
            if suffix:
                rows = [dict(r, channel=f"{r.get('channel')} ({suffix})") for r in rows]
            pres_all += [dict(r, run=name) for r in rows]
            km = pd.DataFrame(km_rows(rows))
        elif os.path.exists(kmc):
            km = pd.read_csv(kmc)
        else:
            warnings.append(f"E8 {name}: no survival.jsonl / survival_km.csv yet (checkpoints done: "
                            f"{','.join(done) or 'none'}; still running?) -- not included")
            continue
        if len(km):
            km["run"] = name
            surv_all.append(km)
        if pending:
            warnings.append(f"E8 {name}: pending checkpoints {', '.join(pending)} (re-run this script after them)")
    write_table(pd.DataFrame(state_rows), "D2_E8_status", out, "E8 survival runs: checkpoints done / pending.")
    if surv_all:
        km = pd.concat(surv_all, ignore_index=True)
        km.to_csv(os.path.join(out, "data", "E8_km_subjects.csv"), index=False)
        km["first_absent"] = pd.to_numeric(km["first_absent"], errors="coerce")
        km["last_present"] = pd.to_numeric(km["last_present"], errors="coerce")
        rows = []
        for (ch, cls, prof), g in km.groupby(["channel", "cls", "profile"]):
            for retr, gg in [("all", g)] + [(f"retracted={b}", g[g["retracted"].astype(str) == str(b)])
                                            for b in (True, False)]:
                if not len(gg):
                    continue
                k = km_fit(gg, label=f"{ch}|{cls}|{prof}|{retr}")
                tmax = float(np.nanmax(np.r_[gg["last_present"].values, gg["first_absent"].values]))
                rows.append(dict(channel=ch, artifact=cls, profile=prof, subset=retr, n=len(gg),
                                 lost=int(gg["first_absent"].notna().sum()),
                                 censored=int(gg["first_absent"].isna().sum()),
                                 median_s=("not reached" if not np.isfinite(float(k.median_survival_time_))
                                           else f3(float(k.median_survival_time_), 0)),
                                 S_end=f3(float(k.survival_function_at_times(tmax).iloc[0])),
                                 t_end_h=f3(tmax / 3600, 1),
                                 reappeared=int(gg.get("reappeared", pd.Series(dtype=bool)).astype(str).eq("True").sum())))
        kt = pd.DataFrame(rows)
        kt.to_csv(os.path.join(out, "tables", "D3_E8_km_full.csv"), index=False)
        write_table(kt[kt["subset"] == "all"].drop(columns="subset"), "D3_E8_km", out,
                    "E8 evidence survival (Kaplan-Meier over items ever seen present; time since delivery). "
                    "lost = items whose artifact disappeared; S_end = survival at the last observed checkpoint.",
                    wide=True)
        # retraction effect via log-rank
        from lifelines.statistics import logrank_test
        rr = []
        for (ch, cls, prof), g in km.groupby(["channel", "cls", "profile"]):
            a = g[g["retracted"].astype(str) == "True"]
            b = g[g["retracted"].astype(str) == "False"]
            if len(a) and len(b):
                ta = np.where(a["first_absent"].notna(), a["first_absent"], a["last_present"])
                tb = np.where(b["first_absent"].notna(), b["first_absent"], b["last_present"])
                try:
                    p = logrank_test(ta, tb, a["first_absent"].notna(), b["first_absent"].notna()).p_value
                except Exception:  # noqa: BLE001
                    p = np.nan
                rr.append(dict(channel=ch, artifact=cls, profile=prof,
                               lost_retracted=f"{int(a['first_absent'].notna().sum())}/{len(a)}",
                               lost_not_retracted=f"{int(b['first_absent'].notna().sum())}/{len(b)}", logrank_p=p))
        rrt = pd.DataFrame(rr)
        if len(rrt):
            write_table(rrt, "D4_E8_retraction", out,
                        "E8: effect of sender retraction (delete-for-everyone / redaction) on artifact loss; "
                        "log-rank test (small n, descriptive).", wide=True)
        for r in kt[(kt["subset"] == "all") & (kt["profile"] == "fullfs")].itertuples():
            F.add("D. E8 evidence survival",
                  f"{r.channel} {r.artifact} (fullfs, n={r.n} items): lost in {r.lost}, censored {r.censored}; "
                  f"KM median {r.median_s} s; survival at last checkpoint ({r.t_end_h} h) {r.S_end}.",
                  "tables/D3_E8_km.tex; figs/fig_E8_km_<channel>.pdf")
        for r in rrt.itertuples() if len(rrt) else []:
            F.add("D. E8 evidence survival",
                  f"Retraction, {r.channel} {r.artifact} ({r.profile}): lost {r.lost_retracted} retracted vs "
                  f"{r.lost_not_retracted} not retracted (log-rank p={f3(r.logrank_p, 3)}).", "tables/D4_E8_retraction.tex",
                  key=False)
        for ch, g in km[km["profile"] == "fullfs"].groupby("channel"):
            fits = {}
            for cls, gg in g.groupby("cls"):
                if len(gg) >= 2:
                    fits[cls] = km_fit(gg, label=cls)
            if fits:
                figures.km_curves(fits, os.path.join(out, "figs", f"fig_E8_km_{ch}.pdf"))
    if pres_all:
        p = pd.DataFrame(pres_all)
        ever = p.groupby(["channel", "profile", "cls"])["present"].any().reset_index()
        for (ch, prof), g in ever.groupby(["channel", "profile"]):
            never = sorted(g[~g["present"]]["cls"])
            if never:
                F.add("D. E8 evidence survival",
                      f"{ch} ({prof}): artifact classes never observed for any item at any checkpoint: "
                      f"{', '.join(never)}.", "tables/D5_E8_presence_by_checkpoint.tex")
        tab = (p.groupby(["channel", "profile", "cls", "checkpoint"])["present"].agg(["sum", "size"]).reset_index())
        tab["checkpoint"] = pd.Categorical(tab["checkpoint"], CHECKPOINTS, ordered=True)
        tab = tab.sort_values(["channel", "profile", "cls", "checkpoint"])
        wide = tab.assign(v=tab["sum"].astype(int).astype(str) + "/" + tab["size"].astype(str)) \
            .pivot_table(index=["channel", "profile", "cls"], columns="checkpoint", values="v", aggfunc="first",
                         observed=True).reset_index()
        wide.columns = [str(c) for c in wide.columns]
        write_table(wide.fillna("--"), "D5_E8_presence_by_checkpoint", out,
                    "E8: items with evidence present per artifact class at each checkpoint (k/n items).", wide=True)

    # ---- ALEAPP baseline
    bl = []
    for rx, dev in (("rx1", "emulator-5554"), ("rx3", "emulator-5558")):
        al = os.path.join(RUNS, "main1", "extraction", f"{rx}_end_fullfs_aleapp", "observations_aleapp.jsonl")
        if not os.path.exists(al):
            warnings.append(f"ALEAPP baseline {rx}: no extraction at {os.path.relpath(al, REPO)} (not run)")
            continue
        bo = os.path.join(out, f"baseline_{rx}")
        trial_dirs, _ = ok_trial_dirs(os.path.join(RUNS, "main1"))
        fp_ = fingerprint([al] + input_files([dict(dir=d) for d in trial_dirs]), code_hash(("correlate", "analysis")))
        stamp = os.path.join(bo, ".fingerprint")
        if force or not os.path.exists(stamp) or open(stamp).read().strip() != fp_:
            print(f"[final] ALEAPP baseline {rx} ...", flush=True)
            r = subprocess.run([sys.executable, "-m", "pc2.analysis.baseline_compare", os.path.join(RUNS, "main1"),
                                "--aleapp", al, "--device", dev, "--out", bo], cwd=REPO,
                               capture_output=True, text=True)
            if r.returncode != 0:
                warnings.append(f"ALEAPP baseline {rx} failed: {r.stderr.strip()[-300:]}")
                continue
            open(stamp, "w").write(fp_)
        df = pd.read_csv(os.path.join(bo, "baseline_comparison.csv"))
        meta = _json(os.path.join(bo, "meta.json"), {})
        df.insert(0, "receiver", rx)
        bl.append((rx, df, meta))
    if bl:
        allb = pd.concat([d for _, d, _ in bl], ignore_index=True)
        allb.to_csv(os.path.join(out, "tables", "D6_baseline_full.csv"), index=False)
        t = allb.copy()
        for c in ("precision", "recall", "specificity"):
            t[c] = t[c].map(f3)
        piv = t[t["stage"] != "NOTIFIED"][["receiver", "stage", "system", "tp", "fp", "fn", "precision", "recall"]]
        write_table(piv, "D6_baseline_aleapp", out,
                    "Practitioner-tool baseline: ALEAPP (end-of-run full-file-system extraction, events bound by "
                    "time) vs PreClick (per-trial collection), same kernel reference and scorer.", wide=True)
        for rx, df, meta in bl:
            pr = pd.read_csv(os.path.join(out, f"baseline_{rx}", "aleapp_rows_per_trial.csv"))
            import ast
            stg = Counter(s for x in pr["stages"] for s in ast.literal_eval(x))
            F.add("D. ALEAPP baseline",
                  f"{rx}: ALEAPP output fell inside {int((pr['n_aleapp_rows'] > 0).sum())}/{len(pr)} trial windows; "
                  f"stages it yielded there: {dict(stg) or 'none'} (NOTIFIED is reference-unavailable, so it is not "
                  "scored).", f"baseline_{rx}/aleapp_rows_per_trial.csv", key=False)
            a = df[(df["stage"] == "ALL")].set_index("system")
            F.add("D. ALEAPP baseline",
                  f"{rx} ({meta.get('n_trials')} trials, {meta.get('aleapp_rows_total')} ALEAPP rows): recall "
                  + ", ".join(f"{s} {f3(a.loc[s, 'recall'])} (P {f3(a.loc[s, 'precision'])})" for s in a.index) +
                  ". ALEAPP saw the end-of-run state; PreClick collected per trial.",
                  "tables/D6_baseline_aleapp.tex", key=True)
            for sg in ("PARSED", "DECODED", "THUMBNAIL", "INDEXED"):
                s = df[(df["stage"] == sg)].set_index("system")
                if len(s):
                    F.add("D. ALEAPP baseline",
                          f"{rx} {sg}: " + ", ".join(f"{k} TP {int(s.loc[k, 'tp'])}/FN {int(s.loc[k, 'fn'])}"
                                                     for k in s.index) + ".", "tables/D6_baseline_aleapp.tex")


# ============================================================================ sanity / interim
def sanity(trials, ap, reach, F, warnings):
    m1 = reach[(reach["run"] == "main1") & ~reach["negative"].astype(bool)]
    z = m1[m1["n_ref_events"] == 0]
    if len(z):
        warnings.append(f"{len(z)} non-negative trials have 0 reference events at all: "
                        + ", ".join(z["trial_id"].head(10)))
    for (ch, f), g in m1.groupby(["channel", "fmt"]):
        if g["n_item_events"].sum() == 0:
            warnings.append(f"{ch}/{f}: 0 reference events bound to the trial item in all {len(g)} trials "
                            f"(experiments {','.join(sorted(set(g['experiment'])))})")
    neg = reach[reach["negative"].astype(bool)]
    if (neg["n_item_events"] > 0).any():
        warnings.append(f"{int((neg['n_item_events'] > 0).sum())} NEGATIVE trials have reference events bound to "
                        "their (never-sent) nonce")
    n_tint = m1[(m1["condition"] == "open") & ~m1["has_tint"]]
    if len(n_tint):
        warnings.append(f"{len(n_tint)} open trials have no T_int (treated as whole-window pre)")


def compare_interim(reach, out, F, warnings):
    """Contrast reference-plane deepest stage with the latest interim snapshot (scorer's ref_pre_stages)."""
    for snap in ("main1_snapshot2", "main1_snapshot1", "main1_interim"):
        p = os.path.join(REPO, "results", snap, "trials.csv")
        if os.path.exists(p):
            break
    else:
        return
    old = pd.read_csv(p)
    if "ref_pre_stages" not in old:
        return
    import ast
    old["old_stages"] = old["ref_pre_stages"].map(lambda s: set(ast.literal_eval(s)) if isinstance(s, str) else set())
    m = reach.merge(old[["trial_id", "old_stages"]], on="trial_id")
    rows = []
    for s in ("DELIVERED", "PARSED", "DECODED", "THUMBNAIL"):
        o = m["old_stages"].map(lambda x: s in x)
        n = m[f"pre_{s}"]
        rows.append(dict(stage=s, trials=len(m), interim=int(o.sum()), final=int(n.sum()),
                         gained=int((n & ~o).sum()), lost=int((o & ~n).sum())))
    d = pd.DataFrame(rows)
    d.to_csv(os.path.join(out, "data", f"interim_vs_final_{snap}.csv"), index=False)
    F.add("Z. Consistency with interim results",
          f"Against {snap} ({len(m)} common trials), reference pre-interaction stage reach changed: " +
          "; ".join(f"{r.stage} {r.interim}->{r.final} (+{r.gained}/-{r.lost})" for r in d.itertuples()) +
          " (differences reflect the final reference reprocessing).", f"data/interim_vs_final_{snap}.csv")


# ============================================================================ main
def main(argv=None):
    ap_ = argparse.ArgumentParser(prog="pc2.analysis.final")
    ap_.add_argument("--out", default="results/final")
    ap_.add_argument("--no-ablations", action="store_true")
    ap_.add_argument("--force", action="store_true", help="ignore caches")
    ap_.add_argument("--skip-reprocess-check", action="store_true")
    a = ap_.parse_args(argv)
    out = a.out if os.path.isabs(a.out) else os.path.join(REPO, a.out)
    for sub in ("tables", "figs", "data", "cache"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)
    warnings = []
    log = os.path.join(RUNS, "_svc", "job_reprocess.log")
    if not a.skip_reprocess_check and os.path.exists(log):
        txt = open(log).read()
        if "JOB_FINISHED" not in txt:
            warnings.append("reprocess job has NOT finished (no JOB_FINISHED in runs/_svc/job_reprocess.log): "
                            "numbers are PRELIMINARY")
        elif "JOB_FINISHED 0" not in txt:
            warnings.append("reprocess job finished with a non-zero exit status: " +
                            [l for l in txt.splitlines() if "JOB_FINISHED" in l][-1])
    F = Findings()
    print("[final] loading trials ...", flush=True)
    m1, sk1, calib = load_trials(os.path.join(RUNS, "main1"), "main1")
    a16, sk16, _ = (load_trials(os.path.join(RUNS, "a16"), "a16") if os.path.isdir(os.path.join(RUNS, "a16"))
                    else ([], [], set()))
    a16m, _sk16m, _ = (load_trials(os.path.join(RUNS, "a16m"), "a16m")
                       if os.path.isdir(os.path.join(RUNS, "a16m")) else ([], [], set()))
    a16 = a16 + a16m  # all Android 16 trials (E10 baseline + E10b messengers, receiver rx2)
    exp_counts = Counter(t["experiment"] for t in m1)
    F.add("0. Data", f"main1 (Android 15): {len(m1)} completed trials ({', '.join(f'{k} {v}' for k, v in sorted(exp_counts.items()))}); "
          f"{len(sk1)} trial dirs without ok status excluded; held-out = {sum(not t['calibration'] for t in m1)} "
          f"trials ({sum(t['calibration'] for t in m1)} calibration trials removed). a16 (Android 16): {len(a16)} trials.",
          "data/attack_surface_trials.csv", key=True)
    print("[final] attack surface ...", flush=True)
    ap, reach = attack_surface_rows(m1 + a16)
    sanity(m1 + a16, ap, reach, F, warnings)
    section_A(ap, reach, out, F)
    section_B(ap, reach, out, F)
    print("[final] detector evaluation ...", flush=True)
    section_C(m1, a16, calib, out, F, warnings, do_ablations=not a.no_ablations, force=a.force)
    print("[final] E9 / E8 / baseline ...", flush=True)
    section_D(out, F, warnings, force=a.force)
    compare_interim(reach[reach["run"] == "main1"], out, F, warnings)
    git = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO, capture_output=True, text=True).stdout.strip()
    rp = _json(os.path.join(RUNS, "main1", "reprocess_summary.json"), {})
    meta = dict(generated=dt.datetime.now().strftime("%Y-%m-%d %H:%M"), git=git,
                inputs=f"runs/main1 ({len(m1)} trials; reprocess {rp.get('at')}, git {rp.get('git_rev')}, "
                       f"errors {rp.get('n_errors')}), runs/a16 ({len(a16)}), runs/e9_overhead, runs/surv_*, ALEAPP",
                warnings=warnings)
    F.write(out, meta)
    json.dump(dict(meta, n_findings=len(F.rows)), open(os.path.join(out, "meta.json"), "w"), indent=1, default=str)
    print(f"[final] wrote {len(F.rows)} findings to {out}; warnings:")
    for w in warnings:
        print("  -", w)


if __name__ == "__main__":
    main()
