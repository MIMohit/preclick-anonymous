"""Live validation of the observe stack on emulator-5554 (sequential, low load).

For each of jpeg, png, mp4_h264, mp3:
  phase "pre":   tracer + witness running; drop channel pushes the file and requests a scan;
                 nothing touches the UI; window_s seconds; then artifacts + parsers.
  phase "thumb": a fresh trial dir; tracer running; MediaProvider is asked for the item's
                 thumbnail (`content read .../thumbnail`, what a gallery's loadThumbnail does);
                 then artifacts + parsers (THUMBNAIL fs observation expected).
Optionally (--open) one VIEW intent on the JPEG's content URI (explicit interaction) to see
which app process decodes it.

python -m pc2.observe.test_live [--window 12] [--open] [--formats jpeg,png,mp4_h264,mp3]
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import time
from dataclasses import asdict

from pc2.common.device import Device
from pc2.common.schema import dump_jsonl
from pc2.channels.drop import DropChannel

from . import artifacts, parsers, security
from .reference import ReferenceTracer
from .testmedia import corpus_generate, new_nonce
from .witness import Witness

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STAGE_ORDER = ("DELIVERED", "INDEXED", "METADATA", "PARSED", "DECODER_INIT", "DECODED", "THUMBNAIL", "NOTIFIED")
COLL = {"jpeg": "images", "png": "images", "webp": "images", "mp4_h264": "video", "mp3": "audio"}


def _write(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=1, default=str)


def _ref_summary(events, item):
    by_stage_proc = collections.Counter()
    probes = collections.Counter()
    for e in events:
        if e.stage is None or e.kind == "open":
            continue
        mine = e.item == item
        key = (e.stage, e.kind, e.detail.get("process_name") or e.comm, e.selinux,
               "item" if mine else ("other" if e.item else "unattributed"))
        by_stage_proc[key] += 1
        if e.kind == "uprobe":
            probes[(e.probe, "item" if mine else "other")] += 1
    opens = collections.Counter((e.detail.get("process_name") or e.comm, e.selinux) for e in events
                                if e.kind == "open" and e.item == item)
    return {"stage_process": [list(k) + [v] for k, v in sorted(by_stage_proc.items(), key=str)],
            "probes": [list(k) + [v] for k, v in sorted(probes.items(), key=str)],
            "item_opens_by_process": [list(k) + [v] for k, v in sorted(opens.items(), key=str)]}


def _obs_summary(obs, item):
    c = collections.Counter((o.stage, o.source, "hint=item" if o.item_hint == item else
                             ("hint=other" if o.item_hint else "no_hint")) for o in obs)
    return [list(k) + [v] for k, v in sorted(c.items(), key=lambda kv: (STAGE_ORDER.index(kv[0][0]), kv[0][1:]))]


def _collect(dev, tdir, chan, profile="fullfs"):
    meta = artifacts.collect(dev, tdir, chan.packages, chan.private_paths(), profile)
    obs = parsers.parse(tdir, profile)
    return meta, obs


def run_one(dev, root, fmt, window_s, chan):
    nonce = new_nonce()
    tdir = os.path.join(root, f"{fmt}_pre")
    os.makedirs(tdir, exist_ok=True)
    media = corpus_generate(nonce, fmt, os.path.join(tdir, "media"))
    _write(os.path.join(tdir, "spec.json"), {"trial_id": nonce, "fmt": fmt, "channel": "drop",
                                             "condition": "pre", "window_s": window_s})
    _write(os.path.join(tdir, "anchor_pre.json"), dev.anchor().to_dict())
    tracer = ReferenceTracer(dev).start(tdir)
    wit = Witness(dev).start(tdir)
    receipt = chan.send(media, trial_id=nonce)
    _write(os.path.join(tdir, "ledger.json"), asdict(receipt))
    time.sleep(window_s)
    w = wit.stop()
    ev = tracer.stop()
    ctx = security.from_ref_events(dev, ev)
    _write(os.path.join(tdir, "reference", "security.json"), ctx)
    meta, obs = _collect(dev, tdir, chan)
    _write(os.path.join(tdir, "anchor_post.json"), dev.anchor().to_dict())
    pre = {"trial_dir": os.path.relpath(tdir, REPO), "nonce": nonce, "fmt": fmt,
           "device_path": receipt.extra["device_path"],
           "witness": {"getevent_events": w["getevent"]["n_events"],
                       "dispatcher_events": w["input_dispatcher"]["n_events"], "clean": w["clean"],
                       "focus_changes": len(w["focus_logcat"])},
           "tracer_meta": {k: tracer.meta.get(k) for k in ("parse", "buffer_overrun", "perfetto", "post_hoc", "teardown")},
           "ref": _ref_summary(ev, nonce), "obs": _obs_summary(obs, nonce),
           "security": {str(k): {kk: v.get(kk) for kk in ("name", "uid", "uid_class", "selinux", "seccomp", "exe", "parser_libs")}
                        for k, v in ctx.items()},
           "probes_fired": sorted({e.probe for e in ev if e.kind == "uprobe"})}

    # ---------------------------------------------------------------- thumbnail phase
    tdir2 = os.path.join(root, f"{fmt}_thumb")
    os.makedirs(tdir2, exist_ok=True)
    uri = chan.media_uri(receipt.extra["device_path"])
    _write(os.path.join(tdir2, "anchor_pre.json"), dev.anchor().to_dict())
    tracer2 = ReferenceTracer(dev).start(tdir2)
    out = ""
    if uri:
        out = dev.sh(f"content read --uri {uri}/thumbnail | wc -c", timeout=120)
    time.sleep(4)
    ev2 = tracer2.stop()
    ctx2 = security.from_ref_events(dev, ev2)
    _write(os.path.join(tdir2, "reference", "security.json"), ctx2)
    meta2, obs2 = _collect(dev, tdir2, chan)
    thumb = {"trial_dir": os.path.relpath(tdir2, REPO), "uri": uri, "thumb_bytes": out.strip(),
             "ref": _ref_summary(ev2, nonce), "obs": _obs_summary(obs2, nonce),
             "thumb_obs": [{"device_path": o.device_path, "artifact_path": o.artifact_path,
                            "media_id": o.detail.get("media_id")} for o in obs2 if o.stage == "THUMBNAIL"],
             "security": {str(k): {kk: v.get(kk) for kk in ("name", "uid", "uid_class", "selinux", "seccomp", "exe", "parser_libs")}
                          for k, v in ctx2.items()},
             "probes_fired": sorted({e.probe for e in ev2 if e.kind == "uprobe"})}
    # content-bind the MediaProvider thumbnail back to the item with pc2.corpus (detector-realistic)
    try:
        from pc2.corpus.decode import decode
        for t in thumb["thumb_obs"]:
            if t["artifact_path"]:
                t["corpus_decode"] = decode(os.path.join(tdir2, t["artifact_path"]))
    except Exception as e:  # noqa: BLE001
        thumb["decode_error"] = str(e)
    return {"pre": pre, "thumb": thumb, "probes_doc": tracer.probes_used}


def run_open(dev, root, chan, fmt="jpeg", window_s=8):
    nonce = new_nonce()
    tdir = os.path.join(root, f"{fmt}_open")
    os.makedirs(tdir, exist_ok=True)
    media = corpus_generate(nonce, fmt, os.path.join(tdir, "media"))
    receipt = chan.send(media, trial_id=nonce)
    time.sleep(4)
    _write(os.path.join(tdir, "anchor_pre.json"), dev.anchor().to_dict())
    tracer = ReferenceTracer(dev).start(tdir)
    wit = Witness(dev).start(tdir)
    rec = chan.open_item(dev, receipt)
    time.sleep(window_s)
    w = wit.stop()
    ev = tracer.stop()
    ctx = security.from_ref_events(dev, ev)
    _write(os.path.join(tdir, "reference", "security.json"), ctx)
    dev.sh("input keyevent KEYCODE_HOME")
    return {"trial_dir": os.path.relpath(tdir, REPO), "nonce": nonce, "interaction": asdict(rec),
            "witness_focus": [f["msg"][:160] for f in w["focus_logcat"]][:10],
            "witness_input_events": w["input_events_total"],
            "ref": _ref_summary(ev, nonce),
            "security": {str(k): {kk: v.get(kk) for kk in ("name", "uid", "uid_class", "selinux", "seccomp", "exe", "parser_libs")}
                         for k, v in ctx.items()},
            "probes_fired": sorted({e.probe for e in ev if e.kind == "uprobe"})}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--window", type=float, default=12.0)
    ap.add_argument("--formats", default="jpeg,png,mp4_h264,mp3")
    ap.add_argument("--open", action="store_true")
    a = ap.parse_args()
    dev = Device(a.serial)
    dev.root()
    root = os.path.join(REPO, "runs", "_validation", time.strftime("live_%Y%m%d_%H%M%S"))
    os.makedirs(root, exist_ok=True)
    chan = DropChannel(dev, scan=True)
    results = {"device": dev.props(), "trials": {}}
    probes_doc = None
    fired_all = collections.Counter()
    for fmt in a.formats.split(","):
        print(f"=== {fmt}", flush=True)
        r = run_one(dev, root, fmt, a.window, chan)
        probes_doc = r.pop("probes_doc")
        results["trials"][fmt] = r
        for ph in ("pre", "thumb"):
            for p in r[ph]["probes_fired"]:
                fired_all[p] += 1
        _write(os.path.join(root, "summary.json"), results)
    if a.open:
        print("=== open (VIEW intent)", flush=True)
        results["open"] = run_open(dev, root, chan)
        for p in results["open"]["probes_fired"]:
            fired_all[p] += 1
    results["probe_coverage"] = [
        {"name": p["name"], "lib": p["lib"], "symbol": p["demangled"], "stage": p["stage"],
         "resolved": p["resolved"], "registered": p.get("registered"), "fired_trials": fired_all.get(p["name"], 0)}
        for p in probes_doc]
    _write(os.path.join(root, "summary.json"), results)

    # ---------------------------------------------------------------- print
    pc = results["probe_coverage"]
    print(f"\nprobes: resolved {sum(p['resolved'] for p in pc)}/{len(pc)}, registered "
          f"{sum(bool(p['registered']) for p in pc)}, fired {sum(p['fired_trials'] > 0 for p in pc)}")
    for fmt, r in results["trials"].items():
        for ph in ("pre", "thumb"):
            x = r[ph]
            print(f"\n--- {fmt} [{ph}] nonce={r['pre']['nonce']} dir={x['trial_dir']}")
            if ph == "pre":
                print("  witness:", x["witness"])
            print("  ref events (stage, kind, process, selinux, attribution, count):")
            for row in x["ref"]["stage_process"]:
                print("   ", row)
            print("  observations (stage, source, hint, count):")
            for row in x["obs"]:
                print("   ", row)
            if ph == "thumb":
                print("  thumbnail artifacts:", x["thumb_obs"])
    if "open" in results:
        print("\n--- open:", json.dumps(results["open"]["interaction"])[:300])
        for row in results["open"]["ref"]["stage_process"]:
            print("   ", row)
    clean = all(r["pre"]["witness"]["getevent_events"] == 0 for r in results["trials"].values())
    print(f"\ngetevent captured zero input events in every pre window: {clean}")
    print(f"summary: {os.path.relpath(os.path.join(root, 'summary.json'), REPO)}")


if __name__ == "__main__":
    main()
