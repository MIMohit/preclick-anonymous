"""E11: validation of the reference plane's timing-based `via_provider` attribution rule.

The SystemUI rows of the paper rest on one rule (reference.attribute): an app's parser hit is
bound to the item that a BINDER thread of another process read-opened <= 1 s earlier. Here the
ground truth is known by construction. The shell posts a notification whose large icon
(picture) is a MediaStore content URI (so SystemUI fetches it through MediaProvider's binder thread,
the same path as a messenger's FileProvider), at a time we control, and in some conditions the shell
also reads a *different* item through MediaProvider at a controlled offset.

Conditions (one notification tag, so each post replaces the previous one):
  single     post picture X                                   truth: SystemUI decode burst = X
  compete    post picture X, read item Y at offset d          truth: X (Y read is a distractor)
  decoy      post picture Z (no fingerprint), read item Y     truth: not an item (binding = false positive)
  read_only  read item Y, no notification                     truth: no SystemUI picture decode

Every decode burst in SystemUI (same tid, gaps <= 10 ms; as in reference.attribute) is labelled by
its format-specific probe (JPEG / WebP / HEIF / PNG); the picture's format is chosen per trial and
never used for icons, so a burst containing the picture's format family is the picture.

Also answers whether SystemUI's notification-image decode is a platform property: the poster is the
shell, not a messenger.

python -m pc2.observe.validate_provider --serial emulator-5554 --reps 6
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shlex
import time

from pc2.common.device import Device
from pc2.channels.drop import DropChannel, purge_shared

from .reference import ReferenceTracer, event_family
from .testmedia import corpus_generate, new_nonce

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TAG = "pcval"
KIND = {"jpeg": "jpeg", "webp": "webp", "png": "png", "heif": "heif"}


def _plain_image(path: str, fmt: str, seed: int):
    """A picture with no fingerprint (decoy Z)."""
    from PIL import Image, ImageDraw
    rnd = random.Random(seed)
    img = Image.new("RGB", (640, 480), tuple(rnd.randrange(256) for _ in range(3)))
    d = ImageDraw.Draw(img)
    for _ in range(12):
        x, y = rnd.randrange(600), rnd.randrange(440)
        d.ellipse([x, y, x + 40, y + 40], fill=tuple(rnd.randrange(256) for _ in range(3)))
    if fmt == "heif":
        fmt = "jpeg"
    img.save(path, {"jpeg": "JPEG", "webp": "WEBP", "png": "PNG"}[fmt])
    return path


def _push(dev, chan, local, nonce):
    r = chan.send(local, trial_id=nonce)
    dp = r.extra["device_path"]
    uri = None
    for _ in range(10):
        uri = chan.media_uri(dp)
        if uri:
            break
        time.sleep(1)
    return dp, uri


def _bursts(events):
    """SystemUI uprobe/slice events grouped as reference.attribute groups app bursts."""
    sysui = sorted((e for e in events if e.kind in ("uprobe", "slice") and e.stage and
                    "systemui" in ((e.detail.get("process_name") or "") + (e.comm or "")).lower()),
                   key=lambda e: e.t_boot_ns)
    out, last = [], {}
    for e in sysui:
        k = (e.pid, e.tid)
        c = last.get(k)
        if c is None or e.t_boot_ns - c[0] > 10_000_000:
            c = [e.t_boot_ns, []]
            last[k] = c
            out.append(c[1])
        c[0] = e.t_boot_ns
        c[1].append(e)
    return out


def _families(burst):
    fams = set()
    for e in burst:
        f = event_family(e)
        if f and len(f) == 1:
            fams |= f
    return fams


def run_trial(dev, chan, root, cond, fmt, offset_s, idx):
    nx, ny = new_nonce(), new_nonce()
    tdir = os.path.join(root, f"{idx:03d}_{cond}_{fmt}")
    mdir = os.path.join(tdir, "media")
    os.makedirs(mdir, exist_ok=True)
    spec = {"cond": cond, "fmt": fmt, "offset_s": offset_s, "x": None, "y": None, "z": None}
    paths = []
    x_uri = y_uri = z_uri = None
    if cond in ("single", "compete"):
        lx = corpus_generate(nx, fmt, mdir)
        dpx, x_uri = _push(dev, chan, lx, nx)
        paths.append(dpx)
        spec["x"] = nx
    if cond in ("compete", "decoy", "read_only"):
        ly = corpus_generate(ny, fmt, mdir)  # distractor in the SAME format: kind check cannot help
        dpy, y_uri = _push(dev, chan, ly, ny)
        paths.append(dpy)
        spec["y"] = ny
    if cond == "decoy":
        zl = os.path.join(tdir, "decoy_plain." + ("jpg" if fmt in ("jpeg", "heif") else fmt))
        _plain_image(zl, fmt, idx)
        dpz, z_uri = _push(dev, chan, zl, "plain")
        paths.append(dpz)
        spec["z"] = "plain"
    spec.update(x_uri=x_uri, y_uri=y_uri, z_uri=z_uri)
    if (cond in ("single", "compete") and not x_uri) or (y_uri is None and cond != "single") or \
            (cond == "decoy" and not z_uri):
        spec["error"] = "no MediaStore uri"
        return spec
    time.sleep(4)  # let the scan finish outside the window

    pic = x_uri if cond in ("single", "compete") else z_uri
    post = (f"su shell cmd notification post -I {pic} -t PreClickVal {TAG} msg{idx}"
            if pic else "true")
    read = f"content read --uri {y_uri} > /dev/null" if y_uri else "true"
    # one device-side script: timestamps from the device's boot clock, offsets relative to the post
    a = max(0.0, -offset_s) if y_uri and pic else 0.0
    b = max(0.0, offset_s) if y_uri and pic else 0.0
    script = (f"T0=$(cat /proc/uptime); "
              f"(sleep {1 + a:.2f}; echo POST $(cut -d' ' -f1 /proc/uptime); {post} >/dev/null) & "
              f"(sleep {1 + b:.2f}; echo READ $(cut -d' ' -f1 /proc/uptime); {read}) & wait")
    tracer = ReferenceTracer(dev).start(tdir)
    t_sh0 = dev.boot_ns_now()
    out = dev.sh(script, timeout=60)
    time.sleep(4)
    ev = tracer.stop()
    spec["shell_out"] = out.strip().splitlines()
    spec["t_sh0_boot_ns"] = t_sh0

    bursts = []
    for b_ in _bursts(ev):
        fams = _families(b_)
        items = sorted({e.item for e in b_ if e.item})
        modes = sorted({e.detail.get("attribution") for e in b_ if e.detail.get("attribution")})
        if KIND[fmt] in fams:
            truth = "X" if cond in ("single", "compete") else ("Z" if cond == "decoy" else "?")
        elif fams:
            truth = "other:" + "+".join(sorted(fams))
        else:
            truth = "generic"
        bursts.append({"t_boot_ns": b_[0].t_boot_ns, "n": len(b_), "families": sorted(fams),
                       "probes": sorted({e.probe for e in b_})[:12], "truth": truth,
                       "bound_items": items, "modes": modes,
                       "bound_to": ["X" if i == nx and spec["x"] else "Y" if i == ny and spec["y"]
                                    else "other" for i in items],
                       "dt_from_open_ms": sorted({round(e.detail.get("dt_from_open_ns", 0) / 1e6, 1)
                                                  for e in b_ if e.item})[:5]})
    spec["bursts"] = bursts
    # provider reads of items (binder threads, other process): the rule's candidates
    spec["binder_item_reads"] = [{"item": "X" if e.item == nx else "Y" if e.item == ny else "other",
                                  "by": e.detail.get("process_name") or e.comm, "comm": e.comm,
                                  "t_boot_ns": e.t_boot_ns}
                                 for e in ev if e.kind == "open" and e.item and (e.comm or "").startswith("binder")]
    with open(os.path.join(tdir, "val.json"), "w") as f:
        json.dump(spec, f, indent=1, default=str)
    for p in paths:
        purge_shared(dev, p)
    return spec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--reps", type=int, default=6)
    ap.add_argument("--formats", default="jpeg,webp,heif")
    ap.add_argument("--conds", default="single,compete,decoy,read_only")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    dev = Device(a.serial)
    dev.root()
    root = a.out or os.path.join(REPO, "runs", "e11_provider", time.strftime("%Y%m%d_%H%M%S"))
    os.makedirs(root, exist_ok=True)
    chan = DropChannel(dev, scan=True)
    plan = []
    offsets = [-0.8, -0.3, 0.0, 0.2, 0.3, 0.4, 0.8]
    for r in range(a.reps):
        for fmt in a.formats.split(","):
            for cond in a.conds.split(","):
                off = offsets[(r + len(plan)) % len(offsets)] if cond in ("compete", "decoy") else 0.0
                plan.append((cond, fmt, off))
    random.Random(11).shuffle(plan)
    with open(os.path.join(root, "plan.json"), "w") as f:
        json.dump({"plan": plan, "device": dev.props()}, f, indent=1, default=str)
    done = {d.split("_")[0] for d in os.listdir(root) if d[:3].isdigit()
            and os.path.exists(os.path.join(root, d, "val.json"))}
    for i, (cond, fmt, off) in enumerate(plan):
        if f"{i:03d}" in done:
            continue
        t = time.time()
        try:
            s = run_trial(dev, chan, root, cond, fmt, off, i)
        except Exception as e:  # noqa: BLE001
            s = {"error": repr(e)}
        print(f"[{i + 1}/{len(plan)}] {cond} {fmt} off={off} {time.time() - t:.0f}s "
              f"bursts={[(b['truth'], b['bound_to']) for b in s.get('bursts', [])]} {s.get('error', '')}",
              flush=True)


if __name__ == "__main__":
    main()
