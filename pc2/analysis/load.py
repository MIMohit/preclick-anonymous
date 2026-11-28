"""Load trial directories (scorer side: may read reference/, ledger.json, witness.json).

Synthetic fixture runs (marker file SYNTHETIC or run_id starting with SYNTHETIC_) are refused
unless allow_synthetic=True, so test data can never leak into reported results.
"""
from __future__ import annotations

import glob
import json
import os

from pc2.common.schema import DetectedEvent, Observation, RefEvent, TrialSpec, load_jsonl


class SyntheticDataError(RuntimeError):
    pass


def is_synthetic(trial_dir, spec=None) -> bool:
    if os.path.exists(os.path.join(trial_dir, "SYNTHETIC")) or \
            os.path.exists(os.path.join(os.path.dirname(trial_dir.rstrip("/")), "SYNTHETIC")):
        return True
    rid = (spec or {}).get("run_id", "") if isinstance(spec, dict) else getattr(spec, "run_id", "")
    return str(rid).startswith("SYNTHETIC")


def _json(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path) as f:
        return json.load(f)


def find_trials(run_dir) -> list[str]:
    return sorted(os.path.dirname(p) for p in glob.glob(os.path.join(run_dir, "**", "spec.json"),
                                                        recursive=True))


def load_trial(trial_dir, allow_synthetic=False, detected_name="detected.jsonl") -> dict:
    spec_d = _json(os.path.join(trial_dir, "spec.json"))
    if spec_d is None:
        raise FileNotFoundError(f"{trial_dir}/spec.json")
    synth = is_synthetic(trial_dir, spec_d)
    if synth and not allow_synthetic:
        raise SyntheticDataError(f"{trial_dir} is a SYNTHETIC test fixture; refusing to load "
                                 "as data (pass allow_synthetic=True in tests only)")
    known = set(TrialSpec.__dataclass_fields__)
    spec = TrialSpec(**{k: v for k, v in spec_d.items() if k in known})
    ref_p = os.path.join(trial_dir, "reference", "ref_events.jsonl")
    obs_p = os.path.join(trial_dir, "observations.jsonl")
    det_p = os.path.join(trial_dir, detected_name)
    return dict(
        dir=trial_dir, base_dir=trial_dir, synthetic=synth, spec=spec, spec_dict=spec_d,
        anchor_pre=_json(os.path.join(trial_dir, "anchor_pre.json")),
        anchor_post=_json(os.path.join(trial_dir, "anchor_post.json")),
        ledger=_json(os.path.join(trial_dir, "ledger.json"), {}),
        witness=_json(os.path.join(trial_dir, "witness.json"), {}),
        ref_events=load_jsonl(ref_p, RefEvent) if os.path.exists(ref_p) else [],
        observations=load_jsonl(obs_p, Observation) if os.path.exists(obs_p) else [],
        detected=load_jsonl(det_p, DetectedEvent) if os.path.exists(det_p) else None,
        ref_meta=_reference_meta(trial_dir) or {},
    )


def load_run(run_dir, allow_synthetic=False) -> list[dict]:
    return [load_trial(d, allow_synthetic) for d in find_trials(run_dir)]


def decoys_of(trial) -> list[str]:
    led = trial.get("ledger") or {}
    if isinstance(led, list):
        out = []
        for r in led:
            if r.get("trial_id") != trial["spec"].trial_id:
                out.append(r.get("trial_id"))
            out += (r.get("extra") or {}).get("decoys", [])
        return sorted(set(out))
    return list((led.get("extra") or {}).get("decoys", []))


def ledger_main(trial):
    led = trial.get("ledger") or {}
    if isinstance(led, list):
        return next((r for r in led if r.get("trial_id") == trial["spec"].trial_id), {})
    return led


def _reference_meta(trial_dir):
    ref = os.path.join(trial_dir, "reference")
    for p in [os.path.join(ref, "meta.json"), os.path.join(ref, "reference_meta.json")] + \
            sorted(glob.glob(os.path.join(ref, "meta", "*.json"))):
        d = _json(p)
        if isinstance(d, dict):
            return d
    return None


def unavailable_stages(trials) -> tuple[set, str]:
    """Stages the reference cannot observe for this set of trials, and how that was decided.

    1. reference meta (reference/meta.json or reference/meta/*.json) keys
       'unavailable_stages' / 'reference_unavailable' (list) or 'stage_availability' ({stage: bool}), union over trials;
    2. otherwise: stages for which NO reference event (RefEvent.stage or detail['stages'])
       exists anywhere in the run.
    """
    from pc2.common.schema import STAGES
    from pc2.correlate.score import ref_stages
    out, found = set(), False
    for t in trials:
        m = _reference_meta(t["dir"])
        if not m:
            continue
        found = True
        out |= set(m.get("unavailable_stages") or m.get("reference_unavailable") or [])
        out |= {s for s, ok in (m.get("stage_availability") or {}).items() if not ok}
    if found:
        return out, "reference_meta"
    seen = set()
    for t in trials:
        for r in t["ref_events"]:
            seen |= ref_stages(r)
    return {s for s in STAGES if s not in seen}, "inferred_no_reference_events_in_run"


def ref_window(trial):
    """(t_start_boot_ns, t_stop_boot_ns) of the reference recording, or None."""
    m = trial.get("ref_meta") or {}
    if m.get("t_start_boot_ns") is None or m.get("t_stop_boot_ns") is None:
        return None
    return int(m["t_start_boot_ns"]), int(m["t_stop_boot_ns"])


def decoy_times(trial):
    """Decoy nonce -> delivery time in BOOTTIME (from the ledger's decoy push records)."""
    from pc2.correlate.clock import ClockMapper
    led = ledger_main(trial)
    recs = (led.get("extra") or {}).get("decoy_records") or []
    if not recs or trial.get("anchor_pre") is None:
        return {}
    cm = ClockMapper(trial["anchor_pre"], trial.get("anchor_post"), "multi")
    return {r["nonce"]: cm.realtime_to_boot(int(r["push_realtime_ns"]))
            for r in recs if r.get("push_realtime_ns") and r.get("nonce")}
