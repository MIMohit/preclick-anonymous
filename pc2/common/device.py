"""Thin ADB device wrapper shared by every PreClick v2 component.

All components talk to a device ONLY through this class so that serial selection,
root, and clock anchoring are consistent across parallel workers.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import time
from dataclasses import dataclass, asdict

ADB = os.environ.get("PC2_ADB", os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"))


class AdbError(RuntimeError):
    pass


@dataclass(frozen=True)
class ClockAnchor:
    """REALTIME and BOOTTIME sampled inside ONE device-side shell invocation.

    realtime_ns : CLOCK_REALTIME (date +%s%N)
    boot_ns     : CLOCK_BOOTTIME from /proc/uptime (10 ms resolution)
    skew_bound_ns: upper bound on the sampling gap between the two reads
    """
    realtime_ns: int
    boot_ns: int
    skew_bound_ns: int
    host_wall_ns: int

    @property
    def offset_ns(self) -> int:  # REALTIME - BOOTTIME
        return self.realtime_ns - self.boot_ns

    def to_dict(self):
        return asdict(self)


class Device:
    def __init__(self, serial: str):
        self.serial = serial

    # ------------------------------------------------------------------ raw adb
    def adb(self, *args: str, check: bool = True, timeout: int = 120, text: bool = True):
        cmd = [ADB, "-s", self.serial, *args]
        p = subprocess.run(cmd, capture_output=True, text=text, timeout=timeout)
        if check and p.returncode != 0:
            err = p.stderr if text else p.stderr.decode(errors="replace")
            raise AdbError(f"{' '.join(args)} -> {err.strip()}")
        return p.stdout

    def sh(self, cmd: str, check: bool = False, timeout: int = 120) -> str:
        return self.adb("shell", cmd, check=check, timeout=timeout)

    def su(self, cmd: str, check: bool = False, timeout: int = 120) -> str:
        """Run as root (device is userdebug + `adb root`)."""
        return self.sh(cmd, check=check, timeout=timeout)

    def push(self, local: str, remote: str):
        return self.adb("push", local, remote, timeout=300)

    def pull(self, remote: str, local: str, check: bool = False):
        os.makedirs(os.path.dirname(local) or ".", exist_ok=True)
        return self.adb("pull", "-a", remote, local, check=check, timeout=300)

    def install(self, apk: str, grant: bool = True):
        args = ["install", "-r"] + (["-g"] if grant else []) + [apk]
        return self.adb(*args, timeout=600)

    # ------------------------------------------------------------------ state
    def wait_boot(self, timeout_s: int = 300):
        t0 = time.time()
        self.adb("wait-for-device", timeout=timeout_s)
        while time.time() - t0 < timeout_s:
            if self.sh("getprop sys.boot_completed").strip() == "1":
                return True
            time.sleep(2)
        raise AdbError("boot timeout")

    def root(self):
        out = self.adb("root", check=False)
        time.sleep(2)
        self.adb("wait-for-device")
        return out

    def props(self) -> dict:
        keys = ["ro.product.model", "ro.build.fingerprint", "ro.build.version.release",
                "ro.build.version.sdk", "ro.build.type", "ro.build.version.security_patch",
                "ro.product.cpu.abi"]
        out = {k: self.sh(f"getprop {k}").strip() for k in keys}
        out["kernel"] = self.sh("uname -r").strip()
        out["selinux"] = self.sh("getenforce").strip()
        return out

    # ------------------------------------------------------------------ clocks
    def anchor(self, samples: int = 5) -> ClockAnchor:
        """Take several single-call anchors; keep the one with the smallest bracket."""
        best = None
        for _ in range(samples):
            host0 = time.time_ns()
            out = self.sh("a=$(date +%s%N); u=$(cat /proc/uptime); b=$(date +%s%N); echo $a $u $b").split()
            host1 = time.time_ns()
            try:
                a, up, _idle, b = int(out[0]), float(out[1]), out[2], int(out[3])
            except (IndexError, ValueError):
                continue
            mid_rt = (a + b) // 2
            cand = ClockAnchor(realtime_ns=mid_rt, boot_ns=int(round(up * 1e9)),
                               skew_bound_ns=(b - a) + 10_000_000,  # + /proc/uptime resolution
                               host_wall_ns=(host0 + host1) // 2)
            if best is None or cand.skew_bound_ns < best.skew_bound_ns:
                best = cand
        if best is None:
            raise AdbError("could not take clock anchor")
        return best

    def boot_ns_now(self) -> int:
        return int(round(float(self.sh("cat /proc/uptime").split()[0]) * 1e9))

    def realtime_ns_now(self) -> int:
        return int(self.sh("date +%s%N").strip())


def q(s: str) -> str:
    return shlex.quote(s)
