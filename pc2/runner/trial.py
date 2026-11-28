"""Run ONE PreClick v2 trial end to end (control plane).

Order of operations (receiver UI is touched only before the anchor and in the explicit
`open` phase after the pre-interaction window):

  0. app-state preparation via the channel (UI allowed)           [before t_start]
  1. clear logcat, anchor_pre, start noise, reference tracer, witness
  2. send the fingerprinted item (or nothing, for negative trials)
  3. pre-interaction window: wait, touch nothing
  4. (condition == "open") explicit interaction through the channel UI, then a short wait
  5. stop witness / tracer / noise; collect investigator artifacts; parse observations
  6. anchor_post; write ledger.json (scorer only) and witness.json (scorer only)

The detector later reads only artifacts/, observations*.jsonl and anchor_*.json.
"""
from __future__ import annotations

import json
import os
import time
import traceback
from dataclasses import asdict

from pc2.common.device import Device
from pc2.common.schema import SendReceipt, TrialSpec, dump_jsonl

OPEN_WAIT_S = 10.0


def _wjson(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, sort_keys=True, default=str)


def _boot_from_realtime(t_rt, pre, post):
    """Interpolate REALTIME->BOOTTIME offset between two anchors."""
    if t_rt is None:
        return None
    if post is None or post.realtime_ns == pre.realtime_ns:
        return t_rt - pre.offset_ns
    frac = (t_rt - pre.realtime_ns) / (post.realtime_ns - pre.realtime_ns)
    off = pre.offset_ns + frac * (post.offset_ns - pre.offset_ns)
    return int(t_rt - off)


def run_trial(dev: Device, channel, spec: TrialSpec, run_dir: str, *,
              tracer_kw: dict | None = None, collect_kw: dict | None = None) -> dict:
    from pc2.corpus import generate
    from pc2.observe.artifacts import collect
    from pc2.observe.noise import NoiseGenerator
    from pc2.observe.parsers import parse
    from pc2.observe.reference import ReferenceTracer
    from pc2.observe.witness import Witness

    tdir = os.path.join(run_dir, spec.trial_id)
    if os.path.isdir(tdir):  # a previous failed/interrupted attempt: keep it, but out of the way
        k = 1
        while os.path.exists(f"{tdir}.attempt{k}"):
            k += 1
        os.rename(tdir, f"{tdir}.attempt{k}")
    os.makedirs(tdir, exist_ok=True)
    _wjson(os.path.join(tdir, "spec.json"), asdict(spec))
    status = {"trial_id": spec.trial_id, "ok": False, "phases": {}}
    t0 = time.time()
    # host-sleep guard: macOS monotonic time stops during sleep, wall time does not
    mono0 = time.monotonic()

    def phase(name):
        status["phases"][name] = round(time.time() - t0, 2)

    noise = tracer = witness = None
    noise_obj = None
    receipt = None
    interaction = None
    try:
        # 0. app state (UI allowed here, before the window starts)
        channel.set_app_state(dev, spec.app_state)
        phase("app_state")

        media_path = None
        if not spec.negative:
            media_dir = os.path.join(tdir, ".media")
            os.makedirs(media_dir, exist_ok=True)
            media_path = generate(spec.trial_id, spec.fmt, media_dir)

        # 1. start planes
        dev.sh("logcat -c -b all")
        pre = dev.anchor()
        _wjson(os.path.join(tdir, "anchor_pre.json"), pre.to_dict())
        if spec.noise != "none":
            # fresh decoys on every attempt (a re-run must not re-push files whose stale
            # MediaStore rows still exist); the seed is recorded for provenance
            noise_seed = (spec.seed ^ time.time_ns()) & 0x7FFFFFFF
            status["noise_seed"] = noise_seed
            noise = NoiseGenerator(dev, spec.noise, seed=noise_seed, exclude_nonces=[spec.trial_id])
            noise.start(tdir)
        tracer = ReferenceTracer(dev, **(tracer_kw or {}))
        tracer.start(tdir)
        witness = Witness(dev)
        witness.start(tdir)
        t_start_rt = dev.realtime_ns_now()
        phase("planes_started")

        # 2. deliver
        if spec.negative:
            receipt = SendReceipt(trial_id=spec.trial_id, channel=spec.channel,
                                  sender_wall_ns=time.time_ns(), extra={"negative": True})
        else:
            receipt = channel.send(media_path, trial_id=spec.trial_id, sender=spec.sender,
                                   as_document=spec.as_document, declared_mime=spec.declared_mime)
        phase("sent")

        # 3. pre-interaction window (nothing touches the receiver)
        time.sleep(spec.window_s)
        phase("window_done")

        # 4. explicit interaction
        if spec.condition == "open" and not spec.negative:
            interaction = channel.open_item(dev, receipt)
            time.sleep(OPEN_WAIT_S)
            phase("opened")

        # 5. stop planes
        wit = witness.stop(); witness = None
        ref_events = tracer.stop(); tracer = None
        decoys = noise.stop() if noise else []
        noise_obj = noise
        noise = None
        phase("planes_stopped")

        collect(dev, tdir, packages=channel.packages, private_paths=channel.private_paths(),
                profile="fullfs", t_start_realtime_ns=t_start_rt, **(collect_kw or {}))
        obs_full = parse(tdir, profile="fullfs")
        obs_stock = parse(tdir, profile="stock")
        dump_jsonl(os.path.join(tdir, "observations_stock.jsonl"), obs_stock)
        # parse() writes observations.jsonl itself; rewrite to be sure it is the fullfs view
        dump_jsonl(os.path.join(tdir, "observations.jsonl"), obs_full)
        phase("collected")

        post = dev.anchor()
        _wjson(os.path.join(tdir, "anchor_post.json"), post.to_dict())

        # between-trial hygiene (after evidence collection): remove decoys and shared-storage
        # deliveries so later trials start from the same library state
        if noise_obj is not None:
            try:
                noise_obj.cleanup_device()
            except Exception as e:  # noqa: BLE001
                status["cleanup_error"] = f"noise: {e}"
        if receipt is not None and hasattr(channel, "cleanup_after_trial"):
            try:
                channel.cleanup_after_trial(receipt)
            except Exception as e:  # noqa: BLE001
                status["cleanup_error"] = f"channel: {e}"

        # 6. scorer-only files
        led = asdict(receipt)
        dec_list = decoys if isinstance(decoys, list) else decoys.get("decoys", [])
        led.setdefault("extra", {})["decoys"] = [d.get("nonce") if isinstance(d, dict) else d
                                                for d in dec_list]
        led["extra"]["decoy_records"] = dec_list
        _wjson(os.path.join(tdir, "ledger.json"), led)
        if interaction is not None:
            ia = asdict(interaction)
            ia["t_int_boot_ns"] = _boot_from_realtime(interaction.t_int_realtime_ns, pre, post)
            wit["interaction"] = ia
        else:
            wit["interaction"] = None
        _wjson(os.path.join(tdir, "witness.json"), wit)

        status.update(ok=True, n_ref=len(ref_events), n_obs_full=len(obs_full),
                      n_obs_stock=len(obs_stock), n_decoys=len(led["extra"]["decoys"]),
                      interaction=(interaction.witnessed if interaction else None))
    except Exception as e:  # noqa: BLE001
        status["error"] = f"{type(e).__name__}: {e}"
        status["traceback"] = traceback.format_exc()
    finally:
        for obj, fn in ((witness, "stop"), (tracer, "stop"), (noise, "stop")):
            if obj is not None:
                try:
                    getattr(obj, fn)()
                except Exception:  # noqa: BLE001
                    pass
        status["duration_s"] = round(time.time() - t0, 1)
        slept = (time.time() - t0) - (time.monotonic() - mono0)
        status["host_sleep_s"] = round(slept, 1)
        if slept > 5.0 and status.get("ok"):
            status["ok"] = False
            status["error"] = f"host slept {slept:.0f}s during the trial (invalid; re-run)"
        _wjson(os.path.join(tdir, "status.json"), status)
    return status
