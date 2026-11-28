"""Map Observation timestamps into CLOCK_BOOTTIME with an explicit uncertainty.

Anchors (pc2.common.device.ClockAnchor) pair REALTIME and BOOTTIME sampled in one device shell
call. offset = REALTIME - BOOTTIME changes when the wall clock is stepped/slewed (NTP, manual
change) or across suspend. Modes:
  multi  : offset linearly interpolated (in REALTIME) between the pre and post anchors; outside
           the bracket the nearest anchor is used. Uncertainty = interpolated skew bound +
           source resolution (+ half the pre/post offset change when outside the bracket).
  single : pre anchor only (no drift model). Uncertainty = pre skew bound + resolution.
  none   : ablation; raw timestamps are treated as BOOTTIME regardless of domain.
MONOTONIC is treated as BOOTTIME (they differ only by time spent suspended; receivers are kept
awake during trials); its uncertainty adds the pre/post (BOOT - REALTIME) span difference as a
conservative bound on unobserved suspend.
"""
from __future__ import annotations

from dataclasses import dataclass

CLOCK_MODES = ("multi", "single", "none")


@dataclass(frozen=True)
class Anchor:
    realtime_ns: int
    boot_ns: int
    skew_bound_ns: int = 0

    @property
    def offset_ns(self):
        return self.realtime_ns - self.boot_ns


def as_anchor(a) -> Anchor | None:
    if a is None:
        return None
    if isinstance(a, Anchor):
        return a
    if isinstance(a, dict):
        return Anchor(int(a["realtime_ns"]), int(a["boot_ns"]), int(a.get("skew_bound_ns", 0)))
    return Anchor(int(a.realtime_ns), int(a.boot_ns), int(getattr(a, "skew_bound_ns", 0)))


class ClockMapper:
    def __init__(self, anchor_pre, anchor_post=None, mode: str = "multi"):
        if mode not in CLOCK_MODES:
            raise ValueError(mode)
        self.pre = as_anchor(anchor_pre)
        self.post = as_anchor(anchor_post)
        self.mode = mode
        if mode != "none" and self.pre is None:
            raise ValueError("clock mode %r needs a pre anchor" % mode)

    def offset_at_realtime(self, rt_ns: int) -> tuple[int, int]:
        """(offset, uncertainty) of REALTIME-BOOTTIME at wall time rt_ns."""
        pre, post = self.pre, self.post
        if self.mode == "single" or post is None or post.realtime_ns == pre.realtime_ns:
            return pre.offset_ns, pre.skew_bound_ns
        span = post.realtime_ns - pre.realtime_ns
        f = (rt_ns - pre.realtime_ns) / span
        doff = post.offset_ns - pre.offset_ns
        if f <= 0:
            return pre.offset_ns, pre.skew_bound_ns + abs(doff) // 2 * (f < -0.05)
        if f >= 1:
            return post.offset_ns, post.skew_bound_ns + abs(doff) // 2 * (f > 1.05)
        d = rt_ns - pre.realtime_ns  # exact integer interpolation (ns values exceed float precision)
        off = pre.offset_ns + (d * doff + span // 2) // span
        unc = pre.skew_bound_ns + (d * (post.skew_bound_ns - pre.skew_bound_ns) + span // 2) // span
        return int(off), int(unc)

    def to_boot(self, domain: str, t_raw_ns: int, t_res_ns: int = 0) -> tuple[int, int]:
        """Return (t_boot_ns, uncertainty_ns)."""
        t_raw_ns, t_res_ns = int(t_raw_ns), int(t_res_ns or 0)
        if self.mode == "none" or domain == "BOOTTIME":
            return t_raw_ns, t_res_ns
        if domain == "MONOTONIC":
            extra = 0
            if self.post is not None and self.mode == "multi":
                extra = abs(self.post.offset_ns - self.pre.offset_ns)
            return t_raw_ns, t_res_ns + extra
        if domain in ("REALTIME", "FS"):
            off, unc = self.offset_at_realtime(t_raw_ns)
            return t_raw_ns - off, unc + t_res_ns
        raise ValueError(f"unknown clock domain {domain!r}")

    def realtime_to_boot(self, rt_ns: int) -> int:
        return self.to_boot("REALTIME", rt_ns)[0]
