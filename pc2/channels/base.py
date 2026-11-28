"""Channel interface: a real delivery path from a sender to the receiver app."""
from __future__ import annotations

import abc
import time

from pc2.common.device import Device
from pc2.common.schema import InteractionRecord, SendReceipt


class Channel(abc.ABC):
    name: str = "base"
    packages: list = []

    @abc.abstractmethod
    def setup_receiver(self, dev: Device) -> None: ...

    @abc.abstractmethod
    def configure(self, dev: Device, *, auto_download: bool = True,
                  notif_preview: bool = True) -> dict: ...

    def set_app_state(self, dev: Device, state: str) -> None:
        pkg = self.packages[0]
        if state == "stopped":
            dev.sh(f"am force-stop {pkg}")
        elif state == "foreground":
            dev.sh(f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1")
            time.sleep(3)
        elif state == "background":
            dev.sh(f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1")
            time.sleep(3)
            dev.sh("input keyevent KEYCODE_HOME")
            time.sleep(1)
        else:
            raise ValueError(state)

    @abc.abstractmethod
    def send(self, path: str, *, trial_id: str, sender: str = "contact",
             as_document: bool = False, declared_mime: str | None = None) -> SendReceipt: ...

    def retract(self, receipt: SendReceipt) -> dict:
        return {"supported": False}

    def open_item(self, dev: Device, receipt: SendReceipt) -> InteractionRecord:
        return InteractionRecord(t_int_realtime_ns=None, method="unsupported", witnessed=False)

    def private_paths(self) -> list:
        return [f"/data/data/{p}" for p in self.packages] + \
               [f"/sdcard/Android/data/{p}" for p in self.packages] + \
               [f"/sdcard/Android/media/{p}" for p in self.packages]
