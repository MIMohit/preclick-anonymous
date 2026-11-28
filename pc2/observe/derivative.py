"""Media kind sniffing and copy-vs-derivative classification (shared by both planes).

A file bound to an item is a THUMBNAIL (derivative) only if it is a downscaled / re-encoded
derivative: smaller pixel dimensions than the original, a different media kind than the
original (e.g. a JPEG frame of an MP4), or, when no original is available to compare with,
a path in a known thumbnail dir. A byte-identical or same-dimension copy is a copy of the
delivered item (DELIVERED to that app's storage). Per-app path heuristics: APP_RULES.
"""
from __future__ import annotations

import hashlib
import os
import re

IMAGE_KINDS = {"jpeg", "png", "gif", "webp", "heif", "bmp"}

# Strong thumbnail locations (derivatives by construction).
THUMB_PATH_RE = re.compile(
    r"/\.thumbnails/|/thumbnails?/|/\.Thumbs/|/image_manager_disk_cache/|/glide[^/]*/|"
    r"/thumbs?/|thumb[^/]*\.(jpe?g|png|webp|tmp)$|/preview[s]?/", re.I)
# Per-app heuristics: (package regex, path regex, verdict, note)
APP_RULES = [
    (r"^im\.vector\.app$", r"/cache/downloads/[^/]+/F/[0-9a-f]+/", "copy",
     "Element: full original download (cache/downloads/<session>/F/<md5>/<filename>)"),
    (r"^im\.vector\.app$", r"/cache/image_manager_disk_cache/", "derivative",
     "Element: Glide disk cache (resized; also avatars, which do not bind to an item)"),
    (r"^im\.vector\.app$", r"/files/ShortcutInfoCompatSaver_share_targets/", "app_ui",
     "Element: share-target shortcut icons (room avatars), never media items"),
    (r".*", r"/\.thumbnails/", "derivative", "MediaProvider thumbnails <_id>.jpg"),
]


def sniff_kind(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            h = f.read(32)
    except OSError:
        return None
    if h.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if h.startswith(b"\x89PNG"):
        return "png"
    if h.startswith(b"GIF8"):
        return "gif"
    if h[:4] == b"RIFF" and h[8:12] == b"WEBP":
        return "webp"
    if h[:4] == b"RIFF" and h[8:12] == b"WAVE":
        return "wav"
    if h[4:8] == b"ftyp":
        brand = h[8:12]
        return "heif" if brand in (b"heic", b"heix", b"mif1", b"msf1", b"avif", b"avis", b"hevc") else "mp4"
    if h.startswith(b"OggS"):
        return "ogg"
    if h.startswith(b"\x1aE\xdf\xa3"):
        return "webm"
    if h.startswith(b"fLaC"):
        return "flac"
    if h.startswith(b"ID3") or h[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "mp3"
    if h[:2] in (b"\xff\xf1", b"\xff\xf9"):
        return "aac"
    if h.startswith(b"%PDF"):
        return "pdf"
    if h.startswith(b"BM"):
        return "bmp"
    if h[:2] == b"\x1f\x8b":
        return "tgs"
    return None


def image_dims(path: str):
    try:
        from PIL import Image
        with Image.open(path) as im:
            return im.size
    except Exception:  # noqa: BLE001
        return None


def sha256(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def app_rule(device_path: str):
    m = re.search(r"/(?:data/data|data/user/\d+|Android/(?:data|media))/([^/]+)/", device_path or "")
    pkg = m.group(1) if m else ""
    for prx, rx, verdict, note in APP_RULES:
        if re.search(prx, pkg) and re.search(rx, device_path or ""):
            return verdict, note
    return None


def classify(local: str, device_path: str, originals=()) -> tuple[str, str]:
    """-> (verdict, reason); verdict in copy | derivative | app_ui | unknown.
    originals: local paths of the original item file(s) (scorer side: the trial's own media;
    parser side: same-content peers found among the pulled artifacts)."""
    rule = app_rule(device_path)
    if rule and rule[0] == "app_ui":
        return "app_ui", rule[1]
    kind = sniff_kind(local)
    sh = sha256(local)
    origs = [o for o in originals if o and os.path.abspath(o) != os.path.abspath(local) and os.path.exists(o)]
    for o in origs:
        if sha256(o) == sh:
            return "copy", "byte-identical to original"
    for o in origs:
        ok = sniff_kind(o)
        if ok and kind and ok != kind and not (ok in IMAGE_KINDS and kind in IMAGE_KINDS):
            return "derivative", f"kind {kind} derived from {ok}"
        if kind in IMAGE_KINDS and ok in IMAGE_KINDS:
            a, b = image_dims(local), image_dims(o)
            if a and b:
                if a[0] * a[1] < b[0] * b[1]:
                    return "derivative", f"downscaled {a[0]}x{a[1]} < {b[0]}x{b[1]}"
                return "copy", f"same-or-larger dimensions {a[0]}x{a[1]} vs {b[0]}x{b[1]}"
    if rule:
        return rule[0], rule[1]
    if THUMB_PATH_RE.search(device_path or ""):
        return "derivative", "thumbnail path"
    return "unknown", "no original to compare and no path rule"
