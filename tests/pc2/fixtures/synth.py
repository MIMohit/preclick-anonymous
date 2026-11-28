"""SYNTHETIC TEST FIXTURES. NOT MEASUREMENTS. NEVER REPORT AS RESULTS.

Builds fake trial directories that follow the CONTRACTS run layout so detect / score /
calibrate / analysis can be unit-tested without devices. Every run dir carries a SYNTHETIC
marker file and a run_id starting with "SYNTHETIC_"; pc2.analysis.load refuses such runs unless
allow_synthetic=True is passed explicitly.

    .venv/bin/python -m tests.pc2.fixtures.synth --out tests/pc2/fixtures/SYNTHETIC_run --n 24

The process model is invented (stage probabilities, source reliabilities, delays) purely to
exercise code paths: true positives, misses, spurious source reports, decoys delivered close
in time, unrelated-app noise, negative trials, clock drift, coarse FS timestamps, and an
explicit interaction for "open" trials.
"""
from __future__ import annotations

import argparse
import json
import os
import random
from dataclasses import asdict

from PIL import Image

from pc2.common.schema import STAGES, Observation, RefEvent, SendReceipt, TrialSpec, dump_jsonl
from pc2.corpus import FORMATS, generate, load_images, new_nonce

MARKER = "SYNTHETIC TEST FIXTURE - NOT MEASUREMENT DATA - NEVER REPORT AS RESULTS\n"
S = 1_000_000_000
MS = 1_000_000

CHANNELS = {"matrix": ("im.vector.app", 10150), "xmpp": ("eu.siacs.conversations", 10151),
            "email": ("com.fsck.k9", 10152)}
MEDIAPROV = ("com.android.providers.media.module", 10050)
SYSUI = ("com.android.systemui", 10040)
FMTS = ["jpeg", "png", "webp", "gif_anim", "mp3", "jpeg", "png", "mp4_h264"]

# invented per-stage occurrence probabilities (by channel) and source reliabilities
P_STAGE = {"DELIVERED": 1.0, "NOTIFIED": 0.9, "INDEXED": 0.5, "METADATA": 0.6, "PARSED": 0.7,
           "DECODER_INIT": 0.4, "DECODED": 0.6, "THUMBNAIL": 0.7}
SRC_FOR = {  # stage -> [(source, P(report | true), clock domain, resolution)]
    "DELIVERED": [("fs_private", 0.95, "FS", 1 * MS), ("logcat", 0.5, "REALTIME", 1 * MS)],
    "NOTIFIED": [("notification", 0.9, "REALTIME", 1 * MS), ("usagestats", 0.5, "REALTIME", 1 * MS)],
    "INDEXED": [("mediastore", 0.9, "FS", 1 * S), ("fs_shared", 0.8, "FS", 1 * MS)],
    "METADATA": [("mediastore", 0.6, "FS", 1 * S), ("logcat", 0.4, "REALTIME", 1 * MS)],
    "PARSED": [("logcat", 0.6, "REALTIME", 1 * MS), ("appdata", 0.4, "FS", 1 * MS)],
    "DECODER_INIT": [("logcat", 0.7, "REALTIME", 1 * MS)],
    "DECODED": [("logcat", 0.5, "REALTIME", 1 * MS), ("appdata", 0.3, "FS", 1 * MS)],
    "THUMBNAIL": [("fs_private", 0.8, "FS", 1 * MS), ("mediastore", 0.3, "FS", 1 * S)],
}
DELAY = {"DELIVERED": 0.0, "NOTIFIED": 0.3, "INDEXED": 1.2, "METADATA": 1.4, "PARSED": 0.6,
         "DECODER_INIT": 0.8, "DECODED": 1.0, "THUMBNAIL": 1.6}
P_SPURIOUS = 0.06   # per (item, stage-not-occurred, source): false report


class _Trial:
    def __init__(self, rng, root, run_id, k, spec):
        self.rng, self.k, self.spec = rng, k, spec
        self.dir = os.path.join(root, run_id, spec.trial_id)
        os.makedirs(os.path.join(self.dir, "artifacts", "pulled"), exist_ok=True)
        os.makedirs(os.path.join(self.dir, "reference"), exist_ok=True)
        self.obs, self.refs = [], []
        self.boot0 = (3600 + 97 * k) * S
        self.off0 = 1_790_000_000 * S + rng.randrange(0, 10 ** 9)
        self.drift = rng.choice([0, 5 * MS, 40 * MS, -25 * MS])  # offset change over the trial
        self.span = int((spec.window_s + 15) * S)

    def off(self, boot):
        f = (boot - self.boot0) / self.span
        return self.off0 + int(f * self.drift)

    def raw(self, boot, domain, res):
        if domain == "BOOTTIME":
            t = boot
        else:
            t = boot + self.off(boot)
        return (t // res) * res if res > 1 else t

    def add_obs(self, src, stage, boot, domain, res, **kw):
        self.obs.append(Observation(obs_id=f"o{len(self.obs):04d}", source=src, stage=stage,
                                    clock_domain=domain, t_raw_ns=self.raw(boot, domain, res),
                                    t_res_ns=res, **kw))

    def add_ref(self, stage, boot, item, comm, uid, path=None, pkg=None):
        self.refs.append(RefEvent(ref_id=f"r{len(self.refs):04d}", kind="uprobe", stage=stage,
                                  t_boot_ns=boot, pid=1000 + len(self.refs), comm=comm[-15:], uid=uid,
                                  item=item, path=path, detail={"package": pkg}))


def _thumb(src_path, out_path):
    ims = load_images(src_path, max_frames=1)
    if not ims:
        return False
    im = ims[0].convert("RGB")
    w, h = im.size
    m = min(w, h)
    im = im.crop(((w - m) // 2, (h - m) // 2, (w - m) // 2 + m, (h - m) // 2 + m)).resize((96, 96))
    im.save(out_path, "JPEG", quality=70)
    return True


def _deliver(tr: _Trial, item, fmt, t_d, pkg, uid, t_int, filename=None):
    """Simulate one delivered item: reference events + investigator observations."""
    rng = tr.rng
    spec = tr.spec
    pull = os.path.join(tr.dir, "artifacts", "pulled", pkg)
    path = generate(item, fmt, pull, filename)
    rel = os.path.relpath(path, tr.dir)
    dev_path = f"/data/data/{pkg}/files/media/{os.path.basename(path)}"
    hint = item if (filename and item in filename) else None
    cat = FORMATS[fmt]["category"]
    for stage in STAGES:
        p = P_STAGE[stage]
        if stage in ("THUMBNAIL", "DECODED", "DECODER_INIT") and cat == "audio":
            p = 0.0 if stage == "THUMBNAIL" else p * 0.5
        if stage == "NOTIFIED" and not spec.notif_preview:
            p *= 0.5
        if spec.app_state == "stopped" and stage not in ("DELIVERED", "NOTIFIED"):
            p *= 0.3
        happened = rng.random() < p
        t = t_d + int(DELAY[stage] * S) + rng.randrange(0, 300 * MS)
        if spec.condition == "open" and t_int is not None and stage in ("DECODED", "THUMBNAIL") \
                and not happened:
            happened, t = True, t_int + rng.randrange(100 * MS, 900 * MS)  # post-interaction
        actor = MEDIAPROV if stage in ("INDEXED", "METADATA") else SYSUI if stage == "NOTIFIED" else (pkg, uid)
        art = None
        if happened:
            tr.add_ref(stage, t, item, actor[0], actor[1], dev_path, actor[0])
        for src, rel_p, dom, res in SRC_FOR[stage]:
            reported = rng.random() < (rel_p if happened else P_SPURIOUS)
            if not reported:
                continue
            ts = t + rng.randrange(-30 * MS, 80 * MS) if happened else t_d + rng.randrange(0, 8 * S)
            kw = dict(package=actor[0], uid=actor[1], process=actor[0])
            if src in ("fs_private", "fs_shared", "mediastore") and stage in ("DELIVERED", "INDEXED"):
                kw.update(artifact_path=rel, device_path=dev_path, item_hint=hint)
            elif stage == "THUMBNAIL" and src == "fs_private":
                if art is None:
                    art = os.path.join(tr.dir, "artifacts", "pulled", "thumbs",
                                       f"thumb_{tr.rng.randrange(16 ** 8):08x}.jpg")
                    os.makedirs(os.path.dirname(art), exist_ok=True)
                    if not _thumb(path, art):
                        art = None
                if art:
                    kw.update(artifact_path=os.path.relpath(art, tr.dir),
                              device_path=f"/data/data/{pkg}/cache/{os.path.basename(art)}")
            elif src == "logcat":
                kw.update(device_path=dev_path if rng.random() < 0.3 else None, item_hint=hint)
            tr.add_obs(src, stage, ts, dom, res, **kw)
    return path


def _noise(tr: _Trial, level):
    n = {"none": 0, "low": 4, "high": 14}[level]
    rng = tr.rng
    for _ in range(n):
        stage = rng.choice(STAGES)
        src, _, dom, res = rng.choice(SRC_FOR[stage])
        t = tr.boot0 + rng.randrange(1 * S, int(tr.spec.window_s * S))
        pkg = rng.choice(["com.google.android.gm", "com.android.chrome", "com.example.gallery"])
        tr.add_obs(src, stage, t, dom, res, package=pkg, process=pkg, uid=10300,
                   device_path=f"/sdcard/Pictures/IMG_{rng.randrange(10 ** 6):06d}.jpg")


def build(root, n=24, seed=1234, run_id="SYNTHETIC_fixture"):
    rng = random.Random(seed)
    os.makedirs(os.path.join(root, run_id), exist_ok=True)
    with open(os.path.join(root, run_id, "SYNTHETIC"), "w") as f:
        f.write(MARKER)
    with open(os.path.join(root, "README.txt"), "w") as f:
        f.write(MARKER + "Generated by tests/pc2/fixtures/synth.py\n")
    dirs = []
    chans = list(CHANNELS)
    for k in range(n):
        ch = chans[k % len(chans)]
        fmt = FMTS[k % len(FMTS)]
        negative = (k % 6 == 5)
        spec = TrialSpec(run_id=run_id, trial_id=new_nonce(rng), device="SYNTHETIC", channel=ch,
                         fmt=fmt, condition="open" if k % 3 == 1 else "pre", negative=negative,
                         app_state=["background", "foreground", "stopped"][k % 3],
                         auto_download=(k % 4 != 3), notif_preview=(k % 5 != 4),
                         sender=["contact", "stranger"][k % 2],
                         noise=["none", "low", "high"][(k // 3) % 3], window_s=20.0, rep=k // 8,
                         seed=seed)
        tr = _Trial(rng, root, run_id, k, spec)
        pkg, uid = CHANNELS[ch]
        t_d = tr.boot0 + 2 * S + rng.randrange(0, S)
        t_int = t_d + int(spec.window_s * S) if spec.condition == "open" else None
        fname = f"{spec.trial_id}{FORMATS[fmt]['ext']}" if ch == "email" else None
        if not negative:
            _deliver(tr, spec.trial_id, fmt, t_d, pkg, uid, t_int, fname)
        decoys = []
        if k % 2 == 0:
            dn = new_nonce(rng)
            gap = rng.choice([0.4, 3.0, 6.0])  # 0.4 s: ambiguous for time-only binding
            _deliver(tr, dn, rng.choice(["jpeg", "png"]), t_d + int(gap * S), pkg, uid, t_int)
            decoys.append(dn)
        _noise(tr, spec.noise)
        rng.shuffle(tr.obs)
        a_pre = dict(realtime_ns=tr.boot0 + tr.off(tr.boot0), boot_ns=tr.boot0,
                     skew_bound_ns=12 * MS, host_wall_ns=0)
        bp = tr.boot0 + tr.span
        a_post = dict(realtime_ns=bp + tr.off(bp), boot_ns=bp, skew_bound_ns=11 * MS, host_wall_ns=0)
        d = tr.dir
        with open(os.path.join(d, "spec.json"), "w") as f:
            f.write(spec.to_json())
        for nm, a in (("anchor_pre.json", a_pre), ("anchor_post.json", a_post)):
            with open(os.path.join(d, nm), "w") as f:
                json.dump(a, f)
        led = SendReceipt(trial_id=spec.trial_id, channel=ch,
                          sender_wall_ns=(t_d + tr.off(t_d)) if not negative else 0,
                          filename=fname, extra={"decoys": decoys, "synthetic": True,
                                                 "sent": not negative})
        with open(os.path.join(d, "ledger.json"), "w") as f:
            json.dump(asdict(led), f)
        wit = {"synthetic": True, "interaction": None if t_int is None else
               {"t_int_realtime_ns": t_int + tr.off(t_int), "t_int_boot_ns": t_int,
                "method": "notification_tap", "witnessed": True}}
        with open(os.path.join(d, "witness.json"), "w") as f:
            json.dump(wit, f)
        dump_jsonl(os.path.join(d, "reference", "ref_events.jsonl"), tr.refs)
        dump_jsonl(os.path.join(d, "observations.jsonl"), tr.obs)
        with open(os.path.join(d, "SYNTHETIC"), "w") as f:
            f.write(MARKER)
        dirs.append(d)
    return dirs


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "SYNTHETIC_run"))
    ap.add_argument("--n", type=int, default=24)
    ap.add_argument("--seed", type=int, default=1234)
    a = ap.parse_args()
    print("\n".join(build(a.out, a.n, a.seed)))
