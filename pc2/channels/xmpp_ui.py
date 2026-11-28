"""Small uiautomator-dump UI helper + device tweaks shared by the xmpp and email channels.

Everything goes through pc2.common.device.Device (adb shell `uiautomator dump`, `input tap`,
`input text`). Used only in setup_receiver / configure / set_app_state / open_item.
"""
from __future__ import annotations

import os
import re
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as ET

from pc2.common.device import Device, q

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
APK_DIR = os.path.join(ROOT, "runs", "_apks")
_IN_ANR = False
HOSTS_LINE = "10.0.2.2 pc2.test share.pc2.test mail.pc2.test"


class UI:
    def __init__(self, dev: Device):
        self.dev = dev

    def dump(self) -> ET.Element:
        for _ in range(5):
            try:
                out = self.dev.sh("rm -f /data/local/tmp/pc2_ui.xml; uiautomator dump "
                                  "/data/local/tmp/pc2_ui.xml >/dev/null 2>&1;"
                                  " cat /data/local/tmp/pc2_ui.xml", timeout=150)
            except subprocess.TimeoutExpired:      # slow, CPU-capped emulator
                dismiss_anr(self.dev)
                continue
            i = out.find("<?xml")
            if i >= 0:
                try:
                    return ET.fromstring(out[i:].strip())
                except ET.ParseError:
                    pass
            time.sleep(1)
        raise RuntimeError("uiautomator dump failed")

    @staticmethod
    def bounds(n) -> tuple:
        return tuple(map(int, re.findall(r"\d+", n.get("bounds"))))

    @classmethod
    def center(cls, n) -> tuple:
        x1, y1, x2, y2 = cls.bounds(n)
        return (x1 + x2) // 2, (y1 + y2) // 2

    def find(self, root=None, *, text=None, text_re=None, rid=None, desc=None, desc_re=None,
             cls=None, pkg=None):
        root = root if root is not None else self.dump()
        res = []
        for n in root.iter("node"):
            t, r, d = n.get("text", ""), n.get("resource-id", ""), n.get("content-desc", "")
            if text is not None and t != text:
                continue
            if text_re is not None and not re.search(text_re, t, re.I):
                continue
            if rid is not None and not r.endswith(rid):
                continue
            if desc is not None and d != desc:
                continue
            if desc_re is not None and not re.search(desc_re, d, re.I):
                continue
            if cls is not None and n.get("class") != cls:
                continue
            if pkg is not None and n.get("package") != pkg:
                continue
            res.append(n)
        return res

    def tap_xy(self, x, y):
        self.dev.sh(f"input tap {x} {y}")

    def tap(self, node):
        self.tap_xy(*self.center(node))

    def tap_first(self, root=None, **kw) -> bool:
        ns = self.find(root, **kw)
        if ns:
            self.tap(ns[0])
            return True
        return False

    def wait(self, timeout=20, interval=1.0, **kw):
        t0 = time.time()
        while time.time() - t0 < timeout:
            root = self.dump()
            ns = self.find(root, **kw)
            if ns:
                return ns[0], root
            time.sleep(interval)
        return None, None

    def wait_any(self, matchers: dict, timeout=20, interval=1.0):
        """matchers: name -> find-kwargs. Returns (name, node, root) of the first that appears."""
        t0 = time.time()
        while time.time() - t0 < timeout:
            root = self.dump()
            for name, kw in matchers.items():
                ns = self.find(root, **kw)
                if ns:
                    return name, ns[0], root
            time.sleep(interval)
        return None, None, None

    def set_text(self, node, s: str):
        """Focus a field, clear it, and type ascii text."""
        self.tap(node)
        time.sleep(0.4)
        self.dev.sh("input keyevent KEYCODE_MOVE_END")
        self.dev.sh("input keyevent " + " ".join(["KEYCODE_DEL"] * (len(node.get("text", "")) + 4)))
        self.dev.sh("input text " + q(s.replace(" ", "%s")))
        time.sleep(0.3)

    def key(self, k: str):
        self.dev.sh(f"input keyevent {k}")

    def texts(self, root=None) -> list:
        root = root if root is not None else self.dump()
        return [n.get("text") or n.get("content-desc") for n in root.iter("node")
                if (n.get("text") or n.get("content-desc"))]

    def focus(self) -> str:
        out = self.dev.sh("dumpsys window | grep -E 'mCurrentFocus'")
        return out.strip().splitlines()[0].strip() if out.strip() else ""

    def resumed(self) -> str:
        out = self.dev.sh("dumpsys activity activities | grep -E 'topResumedActivity|ResumedActivity' | head -1")
        return out.strip()


# ----------------------------------------------------------------------------- device tweaks
def ensure_hosts(dev: Device) -> bool:
    """Bind-mount a hosts file that resolves pc2.test names to 10.0.2.2. Idempotent; must be
    re-applied after every emulator reboot (the bind mount is not persistent)."""
    cur = dev.sh("cat /system/etc/hosts")
    if "share.pc2.test" in cur:
        return True
    dev.sh("mkdir -p /data/local/tmp/pc2 && printf '127.0.0.1       localhost\\n::1             "
           f"ip6-localhost\\n{HOSTS_LINE}\\n' > /data/local/tmp/pc2/hosts && "
           "chmod 644 /data/local/tmp/pc2/hosts && "
           "chcon u:object_r:system_file:s0 /data/local/tmp/pc2/hosts && "
           "mount -o bind /data/local/tmp/pc2/hosts /system/etc/hosts")
    return "share.pc2.test" in dev.sh("cat /system/etc/hosts")


def ensure_apk(dev: Device, pkg: str, apk_name: str, url: str) -> str:
    """Install the cached F-Droid APK if the package is missing. Returns installed versionName."""
    if f"package:{pkg}" not in dev.sh(f"pm list packages {pkg}").split():
        path = os.path.join(APK_DIR, apk_name)
        if not os.path.exists(path):
            os.makedirs(APK_DIR, exist_ok=True)
            urllib.request.urlretrieve(url, path + ".part")
            os.replace(path + ".part", path)
        dev.install(path, grant=True)
    m = re.search(r"versionName=(\S+)", dev.sh(f"dumpsys package {pkg} | grep versionName"))
    return m.group(1) if m else ""


def grant_basics(dev: Device, pkg: str):
    dev.sh(f"pm grant {pkg} android.permission.POST_NOTIFICATIONS")
    dev.sh(f"appops set {pkg} POST_NOTIFICATION allow")


def set_lockscreen_preview(dev: Device, on: bool) -> dict:
    """OS-level notification preview (redaction of private notification content on the lock
    screen). Neither app has its own per-message preview switch in the versions used."""
    v = "1" if on else "0"
    dev.sh(f"settings put secure lock_screen_allow_private_notifications {v}")
    dev.sh(f"settings put secure lock_screen_show_notifications 1")
    return {"lock_screen_allow_private_notifications":
            dev.sh("settings get secure lock_screen_allow_private_notifications").strip()}


def realtime_ns(dev: Device) -> int:
    return int(dev.sh("date +%s%N").strip())


def dismiss_anr(dev: Device) -> bool:
    """On the CPU-capped emulator apps sometimes trigger an ANR dialog; press "Wait"."""
    global _IN_ANR
    try:
        if _IN_ANR or "Not Responding" not in dev.sh("dumpsys window | grep mCurrentFocus",
                                                       timeout=60):
            return False
    except subprocess.TimeoutExpired:
        return False
    _IN_ANR = True
    try:
        ui = UI(dev)
        ok = ui.tap_first(rid="android:id/aerr_wait") or ui.tap_first(text_re="^Wait$")
        time.sleep(1)
        return ok
    except Exception:  # noqa: BLE001
        return False
    finally:
        _IN_ANR = False


def launch(dev: Device, pkg: str, wait_s: float = 3.0) -> str:
    """Start the app's launcher activity with `am start` (the base class uses `monkey`, which
    aborts on this AVD with "SYS_KEYS has no physical keys", exit -5, and launches nothing)."""
    out = dev.sh("cmd package resolve-activity --brief -a android.intent.action.MAIN "
                 f"-c android.intent.category.LAUNCHER {pkg}")
    comp = [ln.strip() for ln in out.splitlines() if "/" in ln]
    if comp:
        dev.sh(f"am start -n {comp[-1]}")
    else:
        dev.sh(f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1")
    time.sleep(wait_s)
    dismiss_anr(dev)
    return comp[-1] if comp else ""


def app_state(dev: Device, pkg: str, state: str):
    if state == "stopped":
        dev.sh(f"am force-stop {pkg}")
    elif state == "foreground":
        launch(dev, pkg)
    elif state == "background":
        launch(dev, pkg)
        dev.sh("input keyevent KEYCODE_HOME")
        time.sleep(1)
    else:
        raise ValueError(state)
