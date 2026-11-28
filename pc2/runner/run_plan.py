"""Resumable batch runner: executes a saved plan on one device.

  python -m pc2.runner.run_plan --plan runs/<run_id>/plan.jsonl --device emulator-5554 \
      [--channels matrix,xmpp] [--experiments E1,E4] [--limit N]

Trials with a successful status.json are skipped, so the runner can be stopped and restarted
at any time. `configure()` is re-applied whenever the (channel, auto_download, notif_preview)
block changes. Progress goes to runs/<run_id>/progress.log.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from dataclasses import replace

from pc2.common.device import Device
from pc2.runner.plan import load
from pc2.runner.trial import run_trial


def make_channel(name: str, dev: Device):
    if name in ("drop", "drop_scan"):
        from pc2.channels.drop import DropChannel
        return DropChannel(dev, scan=(name == "drop_scan"))
    if name == "matrix":
        from pc2.channels.matrix import MatrixChannel
        return MatrixChannel()
    if name == "xmpp":
        from pc2.channels.xmpp import XmppChannel
        return XmppChannel()
    if name == "email":
        from pc2.channels.email import EmailChannel
        return EmailChannel()
    raise ValueError(name)


def done(run_dir, tid):
    p = os.path.join(run_dir, tid, "status.json")
    if not os.path.exists(p):
        return False
    try:
        return json.load(open(p)).get("ok", False)
    except Exception:  # noqa: BLE001
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True)
    ap.add_argument("--device", default="emulator-5554")
    ap.add_argument("--channels", default="")
    ap.add_argument("--experiments", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--max-retries", type=int, default=1)
    a = ap.parse_args()

    run_dir = os.path.dirname(os.path.abspath(a.plan))
    dev = Device(a.device)
    specs = load(a.plan)
    chans = set(filter(None, a.channels.split(",")))
    exps = set(filter(None, a.experiments.split(",")))
    todo = [(e, s) for e, s in specs
            if (not chans or s.channel in chans) and (not exps or e in exps)
            and not done(run_dir, s.trial_id)]
    if a.limit:
        todo = todo[:a.limit]
    log = open(os.path.join(run_dir, "progress.log"), "a", buffering=1)
    log.write(f"# start {time.strftime('%F %T')} device={a.device} todo={len(todo)}\n")
    with open(os.path.join(run_dir, f"device_{a.device}.json"), "w") as f:
        json.dump(dev.props(), f, indent=1)

    channels: dict = {}
    cur_block = None
    for i, (exp, spec) in enumerate(todo, 1):
        spec = replace(spec, device=a.device)
        ch = channels.get(spec.channel)
        if ch is None:
            ch = channels[spec.channel] = make_channel(spec.channel, dev)
            ch.setup_receiver(dev)
        block = (spec.channel, spec.auto_download, spec.notif_preview)
        if block != cur_block:
            applied = ch.configure(dev, auto_download=spec.auto_download,
                                   notif_preview=spec.notif_preview)
            log.write(f"# configure {block} -> {applied}\n")
            cur_block = block
        for attempt in range(a.max_retries + 1):
            st = run_trial(dev, ch, spec, run_dir)
            if st.get("ok"):
                break
            log.write(f"  retry {spec.trial_id}: {st.get('error')}\n")
            time.sleep(5)
        log.write(f"{i}/{len(todo)} {exp} {spec.channel} {spec.fmt} {spec.app_state} "
                  f"{spec.sender} auto={spec.auto_download} cond={spec.condition} "
                  f"neg={spec.negative} -> ok={st.get('ok')} {st.get('duration_s')}s "
                  f"ref={st.get('n_ref')} obs={st.get('n_obs_full')}\n")
    log.write(f"# end {time.strftime('%F %T')}\n")


if __name__ == "__main__":
    main()
