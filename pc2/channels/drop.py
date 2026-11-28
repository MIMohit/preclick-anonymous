"""Baseline channel "drop": the file simply appears in shared storage (v1 behaviour).

adb push into /sdcard/<dest_dir>/ and, optionally, ask MediaProvider to scan it. This is the
shared-storage baseline condition and the test vehicle for the observe stack. There is no
receiver app, so open_item opens the file in the default viewer via its MediaStore content
URI (an explicit interaction, only used in "open" trials).
"""
from __future__ import annotations

import hashlib
import os
import time

from pc2.common.device import Device, q
from pc2.common.schema import InteractionRecord, SendReceipt
from pc2.channels.base import Channel

MP_PKG = "com.google.android.providers.media.module"


def purge_shared(dev: Device, device_path: str) -> None:
    """Remove a shared-storage file AND its MediaStore row (root), so the path can be reused
    without a stale row (a rescan of a missing file alone is not reliable)."""
    real = device_path.replace("/sdcard/", "/storage/emulated/0/")
    dev.sh(f"rm -f {q(device_path)} {q(real)}")
    where = "_data='" + real.replace("'", "''") + "'"
    dev.sh(f"content delete --uri content://media/external/file --where {q(where)}")


class DropChannel(Channel):
    name = "drop"
    packages = [MP_PKG]

    def __init__(self, dev: Device, *, dest_dir: str | None = None, scan: bool = True):
        self.dev = dev
        self.dest_dir = dest_dir
        self.scan = scan

    def setup_receiver(self, dev: Device) -> None:
        dev.root()

    def configure(self, dev: Device, *, auto_download: bool = True, notif_preview: bool = True) -> dict:
        return {"auto_download": None, "notif_preview": None, "scan": self.scan,
                "note": "drop has no receiver app; settings not applicable"}

    def set_app_state(self, dev: Device, state: str) -> None:
        return None  # no app

    def _dest(self, path: str) -> str:
        if self.dest_dir:
            return self.dest_dir
        ext = os.path.splitext(path)[1].lower()
        return "/sdcard/Pictures" if ext in (".jpg", ".jpeg", ".png", ".webp", ".gif", ".heic", ".avif") \
            else "/sdcard/Download"

    def send(self, path: str, *, trial_id: str, sender: str = "contact", as_document: bool = False,
             declared_mime: str | None = None) -> SendReceipt:
        with open(path, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        dest = f"{self._dest(path)}/{os.path.basename(path)}"
        purge_shared(self.dev, dest)  # a stale same-named file/row from an earlier attempt
        wall0 = time.time_ns()
        self.dev.push(path, dest)
        rt_push = self.dev.realtime_ns_now()
        extra = {"device_path": dest, "push_done_realtime_ns": rt_push, "scan": self.scan}
        if self.scan:
            out = self.dev.sh(f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE "
                              f"-d {q('file://' + dest)}")
            extra["scan_requested_realtime_ns"] = self.dev.realtime_ns_now()
            extra["scan_result"] = out.strip().splitlines()[-1:] if out.strip() else []
        return SendReceipt(trial_id=trial_id, channel=self.name, sender_wall_ns=wall0,
                           filename=os.path.basename(path), sha256=sha, extra=extra)

    def cleanup_after_trial(self, receipt: SendReceipt) -> None:
        p = receipt.extra.get("device_path")
        if p:
            purge_shared(self.dev, p)

    def retract(self, receipt: SendReceipt) -> dict:
        p = receipt.extra.get("device_path")
        if p:
            self.dev.sh(f"rm -f {q(p)}")
            self.dev.sh(f"am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d {q('file://' + p)}")
        return {"supported": True, "deleted": p}

    def media_uri(self, device_path: str) -> str | None:
        real = device_path.replace("/sdcard/", "/storage/emulated/0/")
        out = self.dev.sh(f"content query --uri content://media/external/file --projection _id:media_type "
                          f"--where \"_data='{real}'\"")
        if "_id=" not in out:
            return None
        rid = out.split("_id=")[1].split(",")[0].strip()
        mt = out.split("media_type=")[1].split()[0].strip(",") if "media_type=" in out else "0"
        coll = {"1": "images", "2": "audio", "3": "video"}.get(mt, "file")
        return f"content://media/external/{coll}/media/{rid}" if coll != "file" else \
            f"content://media/external/file/{rid}"

    def open_item(self, dev: Device, receipt: SendReceipt) -> InteractionRecord:
        uri = self.media_uri(receipt.extra.get("device_path", ""))
        if not uri:
            return InteractionRecord(t_int_realtime_ns=None, method="view_intent", witnessed=False,
                                     detail={"error": "no MediaStore row"})
        t = dev.realtime_ns_now()
        out = dev.sh(f"am start -W -a android.intent.action.VIEW -d {q(uri)} "
                     f"--grant-read-uri-permission")
        time.sleep(2)
        focus = dev.sh("dumpsys window | grep -m1 mCurrentFocus").strip()
        return InteractionRecord(t_int_realtime_ns=t, method="view_intent",
                                 witnessed="Status: ok" in out or "Activity:" in out,
                                 detail={"uri": uri, "am": out.strip()[-400:], "focus_after": focus})

    def private_paths(self) -> list:
        return [f"/data/user/0/{MP_PKG}", f"/data/user_de/0/{MP_PKG}"]
