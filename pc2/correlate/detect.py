"""Blind detector: investigator-visible observations -> DetectedEvent rows.

Inputs are ONLY Observation rows (parsed from artifacts/), the pulled artifact files they point
to, and the two clock anchors. No reference, ledger, witness, trial nonce or negative flag.
Pre/post-interaction labels are NOT assigned here (the detector does not know T_int); the
scorer derives them from the emitted BOOTTIME times.
"""
from __future__ import annotations

import json
import math
import os
from collections import Counter, defaultdict
from dataclasses import asdict

from pc2.common.schema import STAGES, DetectedEvent, Observation

from .binding import Binder
from .clock import ClockMapper

CONFIDENCE_MODES = ("count", "calibrated", "best_single")
CONTRADICTION_MODES = ("surface", "majority", "drop")

# Sources that are NOT independent of each other collapse into one evidence family.
SOURCE_FAMILY = {"fs": "fs", "fs_shared": "fs", "fs_private": "fs", "logcat": "logcat",
                 "mediastore": "mediastore", "appdata": "appdata", "notification": "notification",
                 "usagestats": "usagestats"}

# Stage pairs (a, b) where b cannot precede a for the same item (conservative partial order).
STAGE_ORDER = (("DELIVERED", "INDEXED"), ("PARSED", "DECODER_INIT"), ("DECODER_INIT", "DECODED"),
               ("PARSED", "DECODED"))
ORDER_SLACK_NS = 50_000_000
UNBOUND_GAP_NS = 2_000_000_000


def family(src: str) -> str:
    return SOURCE_FAMILY.get(src, src)


def _src_selected(src, sources):
    if sources is None:
        return True
    return src in sources or family(src) in sources or \
        (src.startswith("fs") and ("fs" in sources))


def _as_obs(o):
    return o if isinstance(o, Observation) else Observation(**o)


# ----------------------------------------------------------------------------- confidence
def _p_calibrated(fams, stage, rel):
    """Naive-Bayes posterior that a candidate (item, stage) group is a true event, given which
    source families reported it. rel: output of calibrate.fit_reliabilities."""
    model = rel.get("model", "naive_bayes")
    st = rel.get("stages", {}).get(stage) or rel.get("global")
    if st is None:
        return None
    if model == "noisy_or":
        prod = 1.0
        for f in fams:
            prec = st["precision"].get(f)
            if prec is not None:
                prod *= 1 - prec
        return 1 - prod
    lo = math.log(st["prior"] / (1 - st["prior"]))
    for f, (tpr, fpr) in st["lik"].items():
        if f in fams:
            lo += math.log(tpr / fpr)
        else:
            lo += math.log((1 - tpr) / (1 - fpr))
    return 1 / (1 + math.exp(-max(-50, min(50, lo))))


def _p_best_single(fams, stage, rel):
    if not rel:
        return 0.5
    st = rel.get("stages", {}).get(stage) or rel.get("global") or {}
    precs = [st.get("precision", {}).get(f) for f in fams]
    precs = [p for p in precs if p is not None]
    return max(precs) if precs else 0.5


# ----------------------------------------------------------------------------- core
def detect(observations, anchor_pre, anchor_post=None, *, sources=None, binding="fingerprint",
           confidence="count", clock="multi", contradictions="surface", reliabilities=None,
           threshold=0.5, base_dir=None, binder_kwargs=None, infer_parsed=True) -> list[DetectedEvent]:
    """Group bound observations by (item, stage) and emit one DetectedEvent per group.

    observations : iterable of Observation (or dicts)
    sources      : iterable of source names/families to use (None = all) - source ablation
    binding      : fingerprint | phash | time | name
    confidence   : count | calibrated | best_single
    clock        : multi | single | none
    contradictions: surface | majority | drop
    reliabilities: from calibrate.fit_reliabilities (needed for calibrated/best_single)
    base_dir     : directory that relative Observation.artifact_path values are relative to
    infer_parsed : add INFERRED PARSED events (see _infer_parsed); an ablation dimension
    """
    if confidence not in CONFIDENCE_MODES:
        raise ValueError(confidence)
    if contradictions not in CONTRADICTION_MODES:
        raise ValueError(contradictions)
    if confidence == "calibrated" and not reliabilities:
        raise ValueError("confidence='calibrated' needs reliabilities (see calibrate.py)")
    obs = [_as_obs(o) for o in observations]
    obs = [o for o in obs if o.stage in STAGES and _src_selected(o.source, sources)]
    cm = ClockMapper(anchor_pre, anchor_post, clock)
    tb = [_obs_time(o, cm) for o in obs]
    binder = Binder(binding, base_dir=base_dir, **(binder_kwargs or {}))
    bound = binder.bind(obs, [x[0] for x in tb])

    groups = defaultdict(list)
    unbound = defaultdict(list)
    skew = max([a.skew_bound_ns for a in (cm.pre, cm.post) if a is not None] or [0])
    for o, (t, u, note), (item, meth) in zip(obs, tb, bound):
        rec = dict(o=o, t=t, u=u, method=meth, skew=skew, time_note=note,
                   tu=bool((o.detail or {}).get("time_unknown")))
        (groups[(item, o.stage)] if item else unbound[o.stage]).append(rec)

    events = [_make_event(item, stage, recs, confidence, reliabilities, threshold)
              for (item, stage), recs in groups.items()]
    for stage, recs in unbound.items():
        recs.sort(key=lambda r: r["t"])
        cluster = [recs[0]]
        for r in recs[1:]:
            if r["t"] - cluster[-1]["t"] > UNBOUND_GAP_NS:
                events.append(_make_event(None, stage, cluster, confidence, reliabilities, threshold))
                cluster = []
            cluster.append(r)
        events.append(_make_event(None, stage, cluster, confidence, reliabilities, threshold))

    events = _contradictions(events, groups, contradictions)
    if infer_parsed:
        events += _infer_parsed(events)
    events.sort(key=lambda e: (e.t_boot_ns, e.stage, e.item or ""))
    return events


QUANT_MIN_NS = 1_000_000          # timestamps this coarse are floored: use interval midpoint
_FS_TIME_FIELDS = ("btime_ns", "crtime_ns", "ctime_ns", "mtime_ns")  # preference order


def _obs_time(o, cm):
    """(t_boot, uncertainty, note) for one observation.

    * Floored coarse timestamps (MediaStore date_added: 1 s; FS: ms) are moved to the middle
      of their quantisation interval, which removes the systematic -res/2 bias.
    * DELIVERED from FS: mtime is copied from the source by many transfers (adb push -a, apps
      setting the server timestamp), so it reflects when the content was MADE, not when it
      arrived (pilot1: mtime 6-18 s before arrival, sometimes still inside the window). The
      arrival on this filesystem is the inode birth time, else ctime (set when the inode is
      created/written). Use the first of btime > ctime > mtime that lies inside the
      observation window [anchor_pre, anchor_post]; fall back to the raw value.
    """
    raw, res, note = int(o.t_raw_ns), int(o.t_res_ns or 0), None
    d = o.detail or {}
    if o.clock_domain == "FS" and o.stage == "DELIVERED" and cm.pre is not None and cm.mode != "none":
        lo = cm.pre.realtime_ns - cm.pre.skew_bound_ns
        hi = (cm.post.realtime_ns + cm.post.skew_bound_ns) if cm.post is not None else float("inf")
        for k in _FS_TIME_FIELDS:
            if d.get(k) and lo <= int(d[k]) <= hi:
                if int(d[k]) != raw:
                    note, raw = "fs_arrival:" + k, int(d[k])
                break
    t, u = cm.to_boot(o.clock_domain, raw, res)
    if res >= QUANT_MIN_NS:
        t, u = t + res // 2, u - res + res // 2
    return t, u, note


_SHARED_PREFIXES = ("/storage/", "/sdcard/", "/mnt/user/", "/data/media/")


def _fuse_owner_uid(o):
    """True if o.uid is just the owner of a shared-storage file. On Android 11+ every file
    under /storage/emulated is owned by the MediaProvider FUSE daemon, so the uid says nothing
    about which app wrote or read it (main1 audit: 73 DELIVERED 'attribution errors' compared
    MediaProvider's uid with the adbd/app writer)."""
    return o.source in ("fs", "fs_shared", "fs_private", "mediastore") and \
        bool(o.device_path) and o.device_path.startswith(_SHARED_PREFIXES)


def _make_event(item, stage, recs, confidence, rel, threshold):
    fams = sorted({family(r["o"].source) for r in recs})
    srcs = tuple(sorted({r["o"].source for r in recs}))
    # Event time = earliest observation (after quantisation centring). Log lines and derived
    # rows are written after the processing they report, so later reports are consequences;
    # picking the "most precise" source would prefer a lagging logcat line over a
    # contemporaneous coarse MediaStore timestamp (pilot1 pcym9ye4wq INDEXED).
    # Observations without a usable time (detail.time_unknown; t_raw is only a lower bound) never
    # set the event time while a timed observation exists; an event built only from them is
    # flagged time_unknown and scored on presence alone.
    timed = [r for r in recs if not r["tu"]]
    first = min(timed or recs, key=lambda r: (r["t"], r["u"]))
    if confidence == "count":
        n = len(fams)
        p = n / (n + 1.0)
        label = "CORROBORATED" if n >= 2 else "INFERRED"
    elif confidence == "calibrated":
        p = _p_calibrated(set(fams), stage, rel)
        if p is None:
            p, label = 0.0, "UNKNOWN"
        else:
            label = "UNKNOWN" if p < threshold else ("CORROBORATED" if len(fams) >= 2 else "INFERRED")
    else:  # best_single: trust only the most reliable single family
        p = _p_best_single(fams, stage, rel)
        label = "INFERRED" if p >= threshold else "UNKNOWN"
    pk = Counter(r["o"].package for r in recs if r["o"].package)
    pr = Counter(r["o"].process for r in recs if r["o"].process)
    detail = dict(obs_ids=[r["o"].obs_id for r in recs], n_obs=len(recs), families=fams,
                  clock_domain=first["o"].clock_domain, time_source=first["o"].source,
                  unc_ns=int(first["u"]), t_res_ns=int(first["o"].t_res_ns or 0),
                  skew_ns=int(first["skew"]), time_note=first.get("time_note"),
                  bind_methods=sorted({r["method"] for r in recs if r["method"]}),
                  packages=dict(pk), processes=dict(pr),
                  uids=sorted({r["o"].uid for r in recs if r["o"].uid is not None
                               and not _fuse_owner_uid(r["o"])}),
                  contradiction=None)
    if not timed:
        detail["time_unknown"] = True
    if len(timed) < len(recs):
        detail["n_time_unknown"] = len(recs) - len(timed)
    if item is None and len(recs) > 1:
        detail["span_ns"] = int(max(r["t"] for r in recs) - min(r["t"] for r in recs))
    return DetectedEvent(item=item, stage=stage, t_boot_ns=int(first["t"]), sources=srcs, p=float(p),
                         label=label, pre_interaction=None,
                         process=pr.most_common(1)[0][0] if pr else None,
                         package=pk.most_common(1)[0][0] if pk else None, detail=detail)


def _contradictions(events, groups, mode):
    by_item = defaultdict(dict)
    for e in events:
        if e.item:
            by_item[e.item][e.stage] = e
    flagged = {}
    # (1) attribution conflict: >1 distinct package claims the same (item, stage)
    for e in events:
        if e.item and len(e.detail["packages"]) > 1:
            pk = e.detail["packages"]
            top = sorted(pk.values(), reverse=True)
            if mode == "majority" and top[0] > top[1]:
                e.detail["contradiction_resolved"] = "attribution_majority"
                continue
            flagged.setdefault(id(e), (e, []))[1].append("attribution:" + ",".join(sorted(pk)))
    # (2) stage-ordering violation beyond the combined timing uncertainty
    for item, st in by_item.items():
        for a, b in STAGE_ORDER:
            ea, eb = st.get(a), st.get(b)
            if ea is None or eb is None or ea.detail.get("time_unknown") or eb.detail.get("time_unknown"):
                continue
            slack = ea.detail["unc_ns"] + eb.detail["unc_ns"] + ORDER_SLACK_NS
            if eb.t_boot_ns + slack < ea.t_boot_ns:
                why = f"order:{b}<{a}"
                if mode == "majority":
                    ea.detail.setdefault("order_warnings", []).append(why)
                    eb.detail.setdefault("order_warnings", []).append(why)
                    continue
                for e in (ea, eb):
                    flagged.setdefault(id(e), (e, []))[1].append(why)
    if mode == "drop":
        drop = set(flagged)
        return [e for e in events if id(e) not in drop]
    for e, why in flagged.values():
        e.detail["contradiction"] = why
        if mode == "surface":
            e.detail["label_before_contradiction"] = e.label
            e.label = "UNKNOWN"
    return events


# ----------------------------------------------------------------------------- PARSED inference
POSITIVE_LABELS = ("CORROBORATED", "INFERRED")


def _infer_parsed(events):
    """PARSED has no direct investigator trace on this build (Skia/extractors are silent on
    success). Decided rule (D1): for an item, parsing the container is implied by
      * metadata_mediastore : a MediaStore METADATA event (the row has width/height/duration,
                              which the scanner can only get by parsing the container), or
      * decoded             : a DECODED event (decoding requires parsing first).
    Emits one PARSED event per item that has no direct PARSED event, at the earliest supporting
    event's time, sources=("inferred",), label INFERRED (never CORROBORATED), detail.inferred
    and detail.inference_rules naming the rule(s). Only positive (non-abstaining) supporting
    events count. A direct PARSED event, when present, is kept and annotated instead."""
    by_item = defaultdict(dict)
    for e in events:
        if e.item:
            by_item[e.item][e.stage] = e
    out = []
    for item, st in by_item.items():
        sup = []
        m = st.get("METADATA")
        if m is not None and "mediastore" in m.sources and m.label in POSITIVE_LABELS:
            sup.append(("metadata_mediastore", m))
        d = st.get("DECODED")
        if d is not None and d.label in POSITIVE_LABELS:
            sup.append(("decoded", d))
        if not sup:
            continue
        if "PARSED" in st:
            st["PARSED"].detail["inference_also"] = [r for r, _ in sup]
            continue
        timed = [(r, e) for r, e in sup if not e.detail.get("time_unknown")]
        rule, first = min(timed or sup, key=lambda x: x[1].t_boot_ns)
        detail = dict(inferred=True, inference_rules=[r for r, _ in sup], time_rule=rule,
                      supporting=[{"stage": e.stage, "t_boot_ns": e.t_boot_ns, "sources": list(e.sources)}
                                  for _, e in sup],
                      families=["inferred"], obs_ids=[o for _, e in sup for o in e.detail.get("obs_ids", [])],
                      n_obs=0, clock_domain=first.detail.get("clock_domain"),
                      time_source="inferred:" + first.stage, unc_ns=first.detail.get("unc_ns", 0),
                      t_res_ns=first.detail.get("t_res_ns", 0), skew_ns=first.detail.get("skew_ns", 0),
                      time_note=None, bind_methods=sorted({b for _, e in sup for b in e.detail.get("bind_methods", [])}),
                      packages={}, processes={}, uids=[], contradiction=None)
        if not timed:
            detail["time_unknown"] = True
        out.append(DetectedEvent(item=item, stage="PARSED", t_boot_ns=int(first.t_boot_ns),
                                 sources=("inferred",), p=float(min(0.5, max(e.p for _, e in sup))),
                                 label="INFERRED", pre_interaction=None, process=first.process,
                                 package=first.package, detail=detail))
    return out


# ----------------------------------------------------------------------------- trial helper
DETECTOR_INPUTS = ("observations.jsonl", "anchor_pre.json", "anchor_post.json")


def load_detector_inputs(trial_dir):
    """Read exactly the detector's permitted inputs from a trial dir."""
    from pc2.common.schema import load_jsonl
    obs = load_jsonl(os.path.join(trial_dir, "observations.jsonl"), Observation)
    with open(os.path.join(trial_dir, "anchor_pre.json")) as f:
        pre = json.load(f)
    post = None
    pp = os.path.join(trial_dir, "anchor_post.json")
    if os.path.exists(pp):
        with open(pp) as f:
            post = json.load(f)
    return obs, pre, post


def detect_trial(trial_dir, write=True, out_name="detected.jsonl", **kw):
    obs, pre, post = load_detector_inputs(trial_dir)
    kw.setdefault("base_dir", trial_dir)
    ev = detect(obs, pre, post, **kw)
    if write:
        from pc2.common.schema import dump_jsonl
        dump_jsonl(os.path.join(trial_dir, out_name), ev)
    return ev


def event_to_dict(e):
    return asdict(e)
