"""PreClick v2 shared data model.

Two strictly separated vocabularies:
  * Observation   — produced from INVESTIGATOR-VISIBLE artifacts (detector input).
  * RefEvent      — produced from the KERNEL/TRACE reference plane (scorer input only).
The detector (pc2.correlate.detect) may import Observation but must never import or read
anything from pc2.observe.reference or a trial's reference/ directory. tests/pc2 enforces it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Optional

# Stages derived from AOSP media paths (collapsed from v1's S0-S10; see paper §3).
STAGES = ("DELIVERED", "INDEXED", "METADATA", "PARSED", "DECODER_INIT", "DECODED",
          "THUMBNAIL", "NOTIFIED")

CLOCK_DOMAINS = ("REALTIME", "BOOTTIME", "MONOTONIC", "FS")

# Investigator-visible evidence sources.
DETECTOR_SOURCES = ("logcat", "mediastore", "fs", "appdata", "notification", "usagestats")
# Access profiles: what a stock-device examiner can get vs a full-file-system extraction.
PROFILE_SOURCES = {
    "stock": ("logcat", "mediastore", "fs_shared", "notification", "usagestats"),
    "fullfs": ("logcat", "mediastore", "fs_shared", "fs_private", "appdata",
               "notification", "usagestats"),
}


@dataclass
class TrialSpec:
    run_id: str
    trial_id: str            # also the content nonce embedded in the media
    device: str              # adb serial
    channel: str             # e.g. "matrix", "xmpp", "email", "drop"
    fmt: str                 # corpus format key, e.g. "jpeg", "mp4_h264", "opus"
    condition: str           # "pre" (no interaction) or "open" (explicit interaction after window)
    negative: bool = False   # True => nothing is sent (true-negative trial)
    app_state: str = "background"   # foreground | background | stopped
    auto_download: bool = True
    notif_preview: bool = True
    sender: str = "contact"  # contact | stranger
    as_document: bool = False
    declared_mime: Optional[str] = None   # content-type confusion trials
    noise: str = "low"       # none | low | high
    window_s: float = 20.0   # pre-interaction observation window
    rep: int = 0
    seed: int = 0

    def to_json(self):
        return json.dumps(asdict(self), sort_keys=True)


@dataclass
class SendReceipt:
    trial_id: str
    channel: str
    sender_wall_ns: int                  # host wall clock at send
    message_id: Optional[str] = None
    server_ts_ms: Optional[int] = None
    filename: Optional[str] = None
    sha256: Optional[str] = None
    extra: dict = field(default_factory=dict)


@dataclass
class InteractionRecord:
    t_int_realtime_ns: Optional[int]     # device REALTIME of the explicit interaction
    method: str                          # e.g. "notification_tap", "open_chat_tap_media"
    witnessed: bool                      # confirmed by activity/focus change
    detail: dict = field(default_factory=dict)


@dataclass
class Observation:
    """One investigator-visible signal. Produced by pc2.observe.parsers from artifacts/."""
    obs_id: str
    source: str                          # one of DETECTOR_SOURCES
    stage: str                           # one of STAGES
    clock_domain: str                    # one of CLOCK_DOMAINS
    t_raw_ns: int                        # timestamp in its own domain (ns)
    t_res_ns: int = 0                    # timestamp resolution / uncertainty of the source
    artifact_path: Optional[str] = None  # local path of a pulled artifact (for content binding)
    device_path: Optional[str] = None
    item_hint: Optional[str] = None      # nonce if the artifact itself names it (filename etc.)
    process: Optional[str] = None
    pid: Optional[int] = None
    uid: Optional[int] = None
    package: Optional[str] = None
    detail: dict = field(default_factory=dict)


@dataclass
class RefEvent:
    """One reference-plane event (kernel ftrace/uprobe/kprobe or Perfetto slice)."""
    ref_id: str
    kind: str                            # "open" | "uprobe" | "slice" | "exec"
    stage: Optional[str]                 # mapped stage (None if not stage-bearing)
    t_boot_ns: int
    pid: int
    tid: Optional[int] = None
    comm: Optional[str] = None
    uid: Optional[int] = None
    selinux: Optional[str] = None
    probe: Optional[str] = None          # e.g. "libjpeg:jpeg_read_header"
    path: Optional[str] = None           # for opens
    item: Optional[str] = None           # nonce resolved by post-hoc content fingerprinting
    detail: dict = field(default_factory=dict)


@dataclass
class DetectedEvent:
    item: Optional[str]
    stage: str
    t_boot_ns: int
    sources: tuple
    p: float                             # calibrated (or count-derived) confidence in [0,1]
    label: str                           # CORROBORATED | INFERRED | UNKNOWN
    pre_interaction: Optional[bool] = None
    process: Optional[str] = None
    package: Optional[str] = None
    detail: dict = field(default_factory=dict)


def dump_jsonl(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(asdict(r) if hasattr(r, "__dataclass_fields__") else r,
                               sort_keys=True, default=str) + "\n")


def load_jsonl(path, cls=None):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                d = json.loads(line)
                out.append(cls(**d) if cls else d)
    return out
