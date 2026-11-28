"""Experiment design for PreClick v2.

Blocks are groups of trials sharing receiver configuration (channel + auto_download +
notif_preview), so `configure()` runs once per block. Order within a block is randomized
with a recorded seed.

Experiments
  E1 surface     : channels x formats x {background, stopped} x {contact, stranger} x auto {on, off}
  E2 baseline    : shared-storage drop x formats x scan {on, off}
  E3 interaction : channels x formats, condition=open (explicit interaction after the window)
  E4 negatives   : no-send trials per channel/setting block (true negatives)
  E5 contention  : high-noise subset (attribution under concurrency)
  E6 confusion   : declared type != content (benign, well-formed files)
"""
from __future__ import annotations

import json
import random
from dataclasses import asdict, replace

from pc2.common.schema import TrialSpec
from pc2.corpus import new_nonce

CHANNELS = ("matrix", "xmpp", "email")
FORMATS = ("jpeg", "png", "webp", "heif", "gif_anim", "webp_anim", "mp4_h264", "webm_vp9",
           "ogg_opus", "mp3")
EXTRA_FORMATS = ("tgs", "pdf", "m4a_aac", "avif")
# Channels whose receiver app has no media auto-download setting get a single level
# (Element: no such setting exists; see pc2/channels/MATRIX.md).
AUTO_LEVELS = {"matrix": (True,),
               # Delta Chat has no "never" (min limit 160 KiB): small-file auto=off trials are
               # uninformative; the size threshold is measured by E7 instead (amendment A1).
               "email": (True,)}
THRESHOLD_CHANNELS = ("xmpp", "email")
THRESHOLD_FORMATS = ("jpeg", "jpeg_large", "mp4_h264", "mp4_large")
CONFUSION = (("webp", "image/jpeg"), ("heif", "image/jpeg"), ("png", "application/octet-stream"),
             ("mp4_h264", "image/gif"))


def build(run_id: str, *, channels=CHANNELS, formats=FORMATS, reps=2, seed=20261125,
          neg_frac=0.15, window_s=20.0, include=("E1", "E2", "E3", "E4", "E5", "E6", "E7")) -> list:
    rng = random.Random(seed)
    specs: list = []

    def mk(**kw):
        base = dict(run_id=run_id, trial_id=new_nonce(rng), device="", fmt="none",
                    condition="pre", window_s=window_s, noise="low", seed=rng.randrange(1 << 30))
        base.update(kw)
        s = TrialSpec(**base)
        s.__dict__["experiment"] = kw.get("experiment")  # informational
        return s

    def T(exp, **kw):
        d = mk(**kw)
        specs.append((exp, d))

    for ch in channels:
        for auto in AUTO_LEVELS.get(ch, (True, False)):
            block = []
            if "E1" in include:
                for fmt in formats:
                    for st in ("background", "stopped"):
                        for snd in ("contact", "stranger"):
                            for r in range(reps):
                                block.append(("E1", dict(channel=ch, fmt=fmt, app_state=st,
                                                         sender=snd, auto_download=auto, rep=r)))
            if "E3" in include and auto:
                for fmt in formats:
                    for r in range(reps):
                        block.append(("E3", dict(channel=ch, fmt=fmt, app_state="background",
                                                 sender="contact", auto_download=True,
                                                 condition="open", rep=r)))
            if "E5" in include and auto:
                for fmt in ("jpeg", "mp4_h264", "ogg_opus", "webp_anim"):
                    for r in range(3):
                        block.append(("E5", dict(channel=ch, fmt=fmt, app_state="background",
                                                 sender="contact", auto_download=True,
                                                 noise="high", rep=r)))
            if "E6" in include and auto:
                for fmt, mime in CONFUSION:
                    for r in range(reps):
                        block.append(("E6", dict(channel=ch, fmt=fmt, app_state="background",
                                                 sender="contact", auto_download=True,
                                                 declared_mime=mime, rep=r)))
            if "E4" in include:
                n_neg = max(2, round(neg_frac * len(block)))
                for r in range(n_neg):
                    block.append(("E4", dict(channel=ch, negative=True, app_state="background",
                                             sender="contact", auto_download=auto, rep=r)))
            rng.shuffle(block)
            for exp, kw in block:
                T(exp, **kw)
        # E7: auto-download size threshold, one block per setting level (amendment A1)
        if "E7" in include and ch in THRESHOLD_CHANNELS:
            for a in (True, False):
                b7 = [("E7", dict(channel=ch, fmt=fmt, app_state="background", sender="contact",
                                  auto_download=a, rep=r))
                      for fmt in THRESHOLD_FORMATS for r in range(3)]
                rng.shuffle(b7)
                for exp, kw in b7:
                    T(exp, **kw)

    if "E2" in include:
        block = []
        for fmt in formats:
            for scan in (True, False):
                for r in range(reps + 1):
                    block.append(("E2", dict(channel="drop_scan" if scan else "drop",
                                             fmt=fmt, app_state="background", rep=r)))
        for r in range(4):
            block.append(("E4", dict(channel="drop_scan", negative=True, rep=r)))
        rng.shuffle(block)
        for exp, kw in block:
            T(exp, **kw)
    return specs


def save(specs, path):
    with open(path, "w", encoding="utf-8") as f:
        for exp, s in specs:
            d = asdict(s)
            d["experiment"] = exp
            f.write(json.dumps(d, sort_keys=True) + "\n")


def load(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            exp = d.pop("experiment", None)
            out.append((exp, TrialSpec(**d)))
    return out


if __name__ == "__main__":
    import collections
    import sys
    sp = build(sys.argv[1] if len(sys.argv) > 1 else "plan_preview")
    c = collections.Counter(e for e, _ in sp)
    print(len(sp), dict(c))
    print("by channel:", dict(collections.Counter(s.channel for _, s in sp)))
