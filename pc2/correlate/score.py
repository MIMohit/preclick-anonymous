"""Score detector output against the kernel-trace reference (scorer side).

This module receives already-loaded reference/ledger/witness data from its caller
(pc2.analysis.load); it never opens those files itself, so pc2.correlate stays isolated.

Evaluation unit: (item, stage) for item in {trial nonce} U decoys, stage in STAGES.
  truth  = the reference has >= 1 RefEvent with that item and stage
  pos    = the detector emitted a non-abstaining event (label in positive_labels) for it
  TP     = truth & pos & |t_det - t_ref| <= tol_ns      (tol_ns=None: timing not required)
  FP     = pos & not truth;  plus "time misses" (truth & pos but outside tol) count as FP and FN
  FN     = truth & not (TP)
  TN     = not truth & not pos      (negative trials: the trial nonce was never sent)
Presence-only: a detection flagged detail.time_unknown (its evidence has no usable time) is
matched on (item, stage) alone; such TPs are counted in per_stage[s]["tp_presence"] and flagged
presence_only in units, and are excluded from timestamp error and pre/post accuracy.
Abstentions (label UNKNOWN), unbound detections (item None) and detections of items outside
the evaluated set ("foreign") are reported separately. Undefined ratios are None, never 0.
"""
from __future__ import annotations

from collections import defaultdict

import numpy as np

from pc2.common.schema import STAGES, DetectedEvent, RefEvent

POSITIVE = ("CORROBORATED", "INFERRED")
EARLY_PUSH_SLACK_NS = 500_000_000


def _get(x, k, default=None):
    return x.get(k, default) if isinstance(x, dict) else getattr(x, k, default)


def _as_det(e):
    return e if isinstance(e, DetectedEvent) else DetectedEvent(**e)


def _as_ref(r):
    return r if isinstance(r, RefEvent) else RefEvent(**r)


def _time_unknown(e) -> bool:
    """A detection whose evidence carries no usable time (Observation.detail.time_unknown, e.g. a
    MediaStore re-index). It is matched on presence only: it can be a TP or FP, but never a
    time miss, a timestamp error sample, or a pre/post classification."""
    return bool((e.detail or {}).get("time_unknown"))


def ratio(a, b):
    return None if not b else a / b


def prf(tp, fp, fn, tn=None):
    p, r = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = None if p is None or r is None or (p + r) == 0 else 2 * p * r / (p + r)
    out = dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1)
    if tn is not None:
        out.update(tn=tn, specificity=ratio(tn, tn + fp),
                   accuracy=ratio(tp + tn, tp + tn + fp + fn))
    return out


def t_int_boot(witness, anchors=None):
    """Interaction time in BOOTTIME from a witness dict (None if no interaction).
    Accepted keys: t_int_boot_ns (preferred), or t_int_realtime_ns (top level or inside
    'interaction'), converted with the trial anchors."""
    if not witness:
        return None
    for d in (witness, witness.get("interaction") or {}, witness.get("record") or {}):
        if d.get("t_int_boot_ns") is not None:
            return int(d["t_int_boot_ns"])
    rt = None
    for d in (witness, witness.get("interaction") or {}, witness.get("record") or {}):
        if d.get("t_int_realtime_ns") is not None:
            rt = int(d["t_int_realtime_ns"])
            break
    if rt is None:
        return None
    if not anchors:
        raise ValueError("witness has only REALTIME T_int; pass anchors=(pre, post)")
    from .clock import ClockMapper
    return ClockMapper(anchors[0], anchors[1] if len(anchors) > 1 else None, "multi").realtime_to_boot(rt)


def _comm_match(proc, comm):
    if not proc or not comm:
        return False
    proc, comm = str(proc), str(comm)
    return proc == comm or proc[-15:] == comm or proc[:15] == comm or proc.endswith("/" + comm) \
        or comm in proc.split(":")[0].split("/")


def attribution_ok(det, refs):
    uids = set(det.detail.get("uids") or [])
    for r in refs:
        if r.uid is not None and r.uid in uids:
            return True
        if _comm_match(det.process, r.comm):
            return True
        # uprobe comm is the THREAD name (e.g. SystemUI's "NotifInflation"); the process name
        # from the ps snapshot identifies the process
        pn = (r.detail or {}).get("process_name")
        if pn and (det.process == pn or det.package == pn):
            return True
        if det.package and (det.package == (r.detail or {}).get("package") or _comm_match(det.package, r.comm)):
            return True
    return False


def ref_stages(r):
    """All stages a reference event evidences: RefEvent.stage plus detail['stages']."""
    st = set((r.detail or {}).get("stages") or [])
    if r.stage:
        st.add(r.stage)
    return st


def tol_eff(e, tol_ns, k_res=1.0):
    """Effective matching tolerance for a detection: never tighter than the resolution of the
    source that timed it plus the anchor skew (a 1 s MediaStore date_added cannot be matched
    at 50 ms)."""
    if tol_ns is None:
        return None
    d = e.detail or {}
    return max(int(tol_ns), int(k_res * int(d.get("t_res_ns") or 0) + int(d.get("skew_ns") or 0)))


def match_events(detected, ref_events, tol_ns=None, k_res=1.0):
    """Per detected event: True if a reference event with the same (item, stage) lies within
    tol_ns, False otherwise, None if unbound. Used for calibration labels."""
    ref = defaultdict(list)
    for r in map(_as_ref, ref_events):
        if r.item:
            for s in ref_stages(r):
                ref[(r.item, s)].append(r.t_boot_ns)
    out = []
    for e in map(_as_det, detected):
        if e.item is None:
            out.append(None)
            continue
        ts = ref.get((e.item, e.stage), [])
        tol = tol_eff(e, tol_ns, k_res)
        out.append(bool(ts) and (tol is None or _time_unknown(e) or
                                 min(abs(e.t_boot_ns - t) for t in ts) <= tol))
    return out


def score(detected, ref_events, ledger, witness, spec, tol_ns=2_000_000_000, decoy_nonces=None,
          *, anchors=None, positive_labels=POSITIVE, unavailable_stages=(), k_res=1.0,
          ref_window=None, item_times=None) -> dict:
    """unavailable_stages: stages the reference cannot observe (e.g. NOTIFIED). Their units get
    outcome "unavailable", are excluded from TP/FP/FN/TN and P/R/F1, and are reported only
    descriptively (detector coverage). k_res: tol_eff = max(tol_ns, k_res*t_res + skew)."""
    """ref_window: (t_start_boot, t_stop_boot) during which the reference plane was recording.
    The reference cannot confirm or refute anything outside it, so (i) a decoy whose delivery
    (item_times[item], BOOTTIME) is after t_stop, and (ii) a unit with no reference truth
    whose detections all lie outside the window (beyond tol_eff) are excluded with outcome
    "out_of_ref_window" instead of being scored FP/TN (main1 audit: 8 DELIVERED, 7 INDEXED,
    9 METADATA FPs were decoys pushed after the reference had stopped)."""
    unavailable_stages = set(unavailable_stages or ())
    item_times = item_times or {}
    det = [_as_det(e) for e in detected]
    refs = [_as_ref(r) for r in ref_events]
    trial_item = _get(spec, "trial_id")
    negative = bool(_get(spec, "negative", False))
    if decoy_nonces is None:
        ex = (_get(ledger, "extra") or {}) if ledger else {}
        decoy_nonces = list(ex.get("decoys", []))
    items = [trial_item] + [d for d in decoy_nonces if d != trial_item]

    ref_by = defaultdict(list)
    for r in refs:
        if r.item:
            for st in ref_stages(r):
                ref_by[(r.item, st)].append(r)
    det_by = defaultdict(list)
    abst_by = defaultdict(list)
    foreign = []
    unbound = defaultdict(int)
    for e in det:
        if e.item is None:
            unbound[e.stage] += 1
            continue
        if e.item not in items:
            foreign.append(e)
            continue
        (det_by if e.label in positive_labels else abst_by)[(e.item, e.stage)].append(e)

    tint = t_int_boot(witness, anchors)
    per_stage = {s: dict(tp=0, fp=0, fn=0, tn=0, time_miss=0, tp_presence=0, abstain_true=0, abstain_false=0)
                 for s in STAGES}
    per_role = {"trial": dict(tp=0, fp=0, fn=0, tn=0), "decoy": dict(tp=0, fp=0, fn=0, tn=0)}
    coverage = {s: dict(units=0, detected=0) for s in sorted(unavailable_stages)}
    out_window = defaultdict(int)
    ts_err = []       # (stage, clock_domain, signed error ns)
    attrib = []       # (stage, ok)
    prepost = []      # (stage, det_pre, ref_pre)
    units = []        # per-unit rows for statistics
    for item in items:
        role = "trial" if item == trial_item else "decoy"
        for s in STAGES:
            rr = ref_by.get((item, s), [])
            dd = det_by.get((item, s), [])
            truth, pos = bool(rr), bool(dd)
            c = per_stage[s]
            outcome = None
            if s in unavailable_stages:
                coverage[s]["units"] += 1
                coverage[s]["detected"] += int(pos)
                units.append(dict(item=item, role=role, stage=s, truth=None, detected=pos,
                                  outcome="unavailable", ref_pre=None,
                                  p=max((e.p for e in dd), default=None)))
                continue
            if ref_window is not None:
                w0, w1 = ref_window
                late_item = (not truth) and role == "decoy" and item_times.get(item) is not None \
                    and item_times[item] > w1
                # a decoy whose push completed before (or right at) the reference start: its
                # create-open precedes the first traced line (main1 pc740luiv1 pcz1lugrzy, pushed
                # 0.106 s before t_start; noise starts before the tracer). Only DELIVERED is
                # affected; the scan that follows is inside the window.
                early_deliv = (not truth) and role == "decoy" and s == "DELIVERED" and \
                    item_times.get(item) is not None and item_times[item] < w0 + EARLY_PUSH_SLACK_NS
                late_item = late_item or early_deliv
                outside = (not truth) and pos and all(
                    not _time_unknown(e) and (
                        e.t_boot_ns > w1 + (tol_eff(e, tol_ns, k_res) or 0) or
                        e.t_boot_ns < w0 - (tol_eff(e, tol_ns, k_res) or 0)) for e in dd)
                if late_item or outside:
                    out_window[s] += 1
                    units.append(dict(item=item, role=role, stage=s, truth=None, detected=pos,
                                      outcome="out_of_ref_window", ref_pre=None,
                                      p=max((e.p for e in dd), default=None)))
                    continue
            presence_only = False
            timed = [e for e in dd if not _time_unknown(e)]
            if truth and pos:
                best = min(((abs(e.t_boot_ns - r.t_boot_ns) - (tol_eff(e, tol_ns, k_res) or 0), e, r)
                            for e in timed for r in rr), key=lambda x: x[0]) if timed else None
                if best is not None and (tol_ns is None or best[0] <= 0):
                    outcome = "tp"
                    _, e, r = best
                    ts_err.append((s, e.detail.get("clock_domain"), int(e.t_boot_ns - r.t_boot_ns)))
                    if e.process or e.package or e.detail.get("uids"):
                        attrib.append((s, attribution_ok(e, rr)))
                    if tint is not None:
                        rfirst = min(x.t_boot_ns for x in rr)
                        prepost.append((s, e.t_boot_ns < tint, rfirst < tint))
                elif len(timed) < len(dd):
                    # only a detection without a usable time (e.g. a MediaStore re-index, whose
                    # time no artifact records) supports the unit: presence-only match, kept out
                    # of the timestamp-error and pre/post statistics
                    outcome, presence_only = "tp", True
                    c["tp_presence"] += 1
                else:
                    outcome = "time_miss"
                    c["time_miss"] += 1
            elif truth:
                outcome = "fn"
            elif pos:
                outcome = "fp"
            else:
                outcome = "tn"
            if outcome == "time_miss":
                c["fp"] += 1
                c["fn"] += 1
                per_role[role]["fp"] += 1
                per_role[role]["fn"] += 1
            else:
                c[outcome] += 1
                per_role[role][outcome] += 1
            if (item, s) in abst_by and not pos:
                c["abstain_true" if truth else "abstain_false"] += 1
            ref_pre = None
            if truth:
                ref_pre = True if tint is None else min(x.t_boot_ns for x in rr) < tint
            units.append(dict(item=item, role=role, stage=s, truth=truth, detected=pos,
                              outcome=outcome, ref_pre=ref_pre,
                              p=max((e.p for e in dd), default=None), presence_only=presence_only,
                              inferred=(all(bool((e.detail or {}).get("inferred")) for e in dd)
                                        if dd else None)))

    tot = {k: sum(v[k] for v in per_stage.values()) for k in ("tp", "fp", "fn", "tn")}
    errs_by_dom = defaultdict(list)
    for _s, dom, err in ts_err:
        errs_by_dom[dom or "?"].append(abs(err))
    ts_summary = {dom: dict(n=len(v), median_ns=float(np.median(v)), p95_ns=float(np.percentile(v, 95)))
                  for dom, v in errs_by_dom.items()}
    allerr = [abs(e) for _, _, e in ts_err]

    def deepest(stages):
        st = [s for s in STAGES if s in stages]
        return st

    ref_pre_stages = deepest({u["stage"] for u in units if u["item"] == trial_item and u["truth"]
                              and u["ref_pre"]})
    det_pre_stages = deepest({e.stage for e in det if e.item == trial_item and e.label in positive_labels
                              and (tint is None or (not _time_unknown(e) and e.t_boot_ns < tint))})
    return dict(
        trial_id=trial_item, negative=negative, tol_ns=tol_ns, t_int_boot_ns=tint,
        overall=prf(tot["tp"], tot["fp"], tot["fn"], tot["tn"]),
        per_stage={s: {**prf(v["tp"], v["fp"], v["fn"], v["tn"]), "time_miss": v["time_miss"],
                       "tp_presence": v["tp_presence"],
                       "abstain_true": v["abstain_true"], "abstain_false": v["abstain_false"]}
                   for s, v in per_stage.items() if s not in unavailable_stages},
        unavailable_stages=sorted(unavailable_stages),
        out_of_ref_window=dict(out_window), ref_window=ref_window,
        unavailable_coverage={s: {**v, "rate": ratio(v["detected"], v["units"])} for s, v in coverage.items()},
        per_role={k: prf(v["tp"], v["fp"], v["fn"], v["tn"]) for k, v in per_role.items()},
        unbound=dict(unbound), n_unbound=sum(unbound.values()),
        foreign=len(foreign),
        abstained=sum(len(v) for v in abst_by.values()),
        timestamp_error=dict(n=len(allerr),
                             median_ns=float(np.median(allerr)) if allerr else None,
                             p95_ns=float(np.percentile(allerr, 95)) if allerr else None,
                             by_domain=ts_summary),
        ts_errors=ts_err,
        attribution=dict(n=len(attrib), correct=sum(ok for _, ok in attrib),
                         accuracy=ratio(sum(ok for _, ok in attrib), len(attrib))),
        prepost=dict(n=len(prepost), correct=sum(a == b for _, a, b in prepost),
                     accuracy=ratio(sum(a == b for _, a, b in prepost), len(prepost)),
                     rows=prepost),
        ref_pre_stages=ref_pre_stages, det_pre_stages=det_pre_stages,
        units=units,
    )
