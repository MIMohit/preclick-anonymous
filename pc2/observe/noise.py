"""Background media noise on the receiver (contention for the detector, true negatives for
the scorer).

NoiseGenerator(dev, rate="low"|"high").start(trial_dir) / .stop() -> list of decoys.
A host thread draws inter-arrival times from an exponential distribution (Poisson process)
and, at each arrival, pushes a pre-generated decoy (fresh nonce, different from the trial's)
into DCIM/Camera or Download and requests a MediaProvider scan. Decoy files are generated
with pc2.corpus when importable, otherwise with testmedia (filename nonce only).
The decoy ledger (nonce, fmt, device path, device REALTIME of push) is written to
trial_dir/noise.json and is SCORER ONLY.
"""
from __future__ import annotations

import json
import os
import random
import threading
import time

from pc2.common.device import Device, q

from .testmedia import corpus_generate, new_nonce

RATES = {"none": 0.0, "low": 1 / 20.0, "high": 1 / 5.0}   # events per second
DECOY_FMTS = ("jpeg", "png", "mp4_h264", "mp3")
DEST = ("/sdcard/DCIM/Camera", "/sdcard/Download", "/sdcard/Pictures")


class NoiseGenerator:
    def __init__(self, dev: Device, rate: str = "low", *, seed: int | None = None,
                 fmts=DECOY_FMTS, exclude_nonces=(), cache_dir: str | None = None, pool: int = 6):
        self.dev = dev
        self.rate_name = rate
        self.lam = RATES[rate] if isinstance(rate, str) else float(rate)
        self.rng = random.Random(seed)
        self.fmts = fmts
        self.exclude = set(exclude_nonces)
        self.cache_dir = cache_dir
        self.pool_n = pool
        self.decoys: list = []
        self._stop = threading.Event()
        self._thread = None

    def _make(self, out_dir):
        while True:
            n = new_nonce(self.rng)
            if n not in self.exclude:
                break
        fmt = self.rng.choice(self.fmts)
        # keep the generator's own file name so decoys are named exactly like trial items
        # (pc2.corpus names carry no nonce; renaming would make decoys distinguishable)
        return n, fmt, corpus_generate(n, fmt, out_dir)

    def start(self, trial_dir: str):
        self.trial_dir = trial_dir
        self.work = self.cache_dir or os.path.join(trial_dir, ".noise")
        os.makedirs(self.work, exist_ok=True)
        self.dev.sh("mkdir -p /sdcard/DCIM/Camera")
        if self.lam <= 0:
            return self
        # pre-generate so that the push loop does not do heavy host work mid-trial
        self.pool = [self._make(self.work) for _ in range(self.pool_n)]
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while True:
            wait = self.rng.expovariate(self.lam)
            if self._stop.wait(wait):
                return
            if not self.pool:
                self.pool = [self._make(self.work) for _ in range(2)]
            n, fmt, local = self.pool.pop(0)
            dest = f"{self.rng.choice(DEST)}/{os.path.basename(local)}"
            try:
                self.dev.push(local, dest)
                t = self.dev.realtime_ns_now()
                self.dev.sh(f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d {q('file://' + dest)}")
                self.decoys.append({"nonce": n, "fmt": fmt, "device_path": dest, "push_realtime_ns": t})
            except Exception as e:  # noqa: BLE001
                self.decoys.append({"nonce": n, "fmt": fmt, "device_path": dest, "error": str(e)})

    def stop(self) -> list:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=120)
        with open(os.path.join(self.trial_dir, "noise.json"), "w") as f:
            json.dump({"rate": self.rate_name, "lambda_per_s": self.lam, "decoys": self.decoys}, f, indent=1)
        return self.decoys

    def cleanup_device(self):
        """Remove decoys from the device (between trials)."""
        for d in self.decoys:
            from pc2.channels.drop import purge_shared
            purge_shared(self.dev, d['device_path'])
