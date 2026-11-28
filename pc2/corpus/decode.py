"""Nonce recovery from corpus files and from derived artifacts (thumbnails, re-encodes, frames)."""
from __future__ import annotations

import gzip
import io
import json
import os
import re
import subprocess

import numpy as np
from PIL import Image

from . import acoustic
from .formats import META_PREFIX, render_lottie  # noqa: F401  (registers HEIF opener)
from .nonce import NONCE_RE, is_nonce
from .visual import decode_image

_META_RE = re.compile(re.escape(META_PREFIX).encode() + rb"(pc[0-9a-z]{8})(?![0-9a-z])")
_META_RE16 = re.compile("".join(re.escape(c) + r"\x00" for c in META_PREFIX).encode()
                        + rb"((?:[0-9a-z]\x00){10})")
_META_RE16BE = re.compile("".join(r"\x00" + re.escape(c) for c in META_PREFIX).encode()
                          + rb"((?:\x00[0-9a-z]){10})")
MAX_SCAN = 64 << 20

_IMG_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".heic", ".heif", ".avif", ".bmp",
            ".tif", ".tiff"}
_VID_EXT = {".mp4", ".webm", ".mkv", ".3gp", ".mov", ".m4v", ".ts"}
_AUD_EXT = {".mp3", ".ogg", ".opus", ".oga", ".m4a", ".aac", ".wav", ".amr", ".flac"}


def _head(path, n=16):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def _read(path):
    with open(path, "rb") as f:
        data = f.read(MAX_SCAN)
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except Exception:
            pass
    return data


def _scan(data: bytes):
    m = _META_RE.search(data)
    if m:
        return m.group(1).decode()
    for rx, sl in ((_META_RE16, slice(0, None, 2)), (_META_RE16BE, slice(1, None, 2))):
        m = rx.search(data)
        if m:
            s = m.group(1)[sl].decode()
            if is_nonce(s):
                return s
    return None


def decode_meta(path: str) -> str | None:
    """Metadata-only recovery (EXIF/XMP/tEXt/comments/ID3/Vorbis/MP4 atoms/PDF Info/Lottie nm)."""
    if not os.path.isfile(path):
        return None
    try:
        data = _read(path)
    except OSError:
        return None
    res = _scan(data)
    if res:
        return res
    # structured fallbacks: Pillow info dicts (e.g. compressed iTXt/zTXt)
    try:
        with Image.open(path) as im:
            for k, v in (im.info or {}).items():
                if isinstance(v, (bytes, str)):
                    b = v.encode("utf-8", "ignore") if isinstance(v, str) else v
                    res = _scan(b)
                    if res:
                        return res
    except Exception:
        pass
    if data[:1] == b"{":
        try:
            doc = json.loads(data)
            for s in [doc.get("nm", "")] + [ly.get("nm", "") for ly in doc.get("layers", [])]:
                res = _scan(str(s).encode())
                if res:
                    return res
        except Exception:
            pass
    return None


# ----------------------------------------------------------------------------- frames
def _probe(path):
    try:
        p = subprocess.run(["ffprobe", "-v", "error", "-show_entries",
                            "format=duration:stream=codec_type", "-of", "json", path],
                           capture_output=True, text=True, timeout=60)
        return json.loads(p.stdout or "{}")
    except Exception:
        return {}


def extract_frames(path: str, n: int = 3) -> list[Image.Image]:
    """Extract up to n frames spread over the clip with ffmpeg (video or animated image)."""
    info = _probe(path)
    if not any(s.get("codec_type") == "video" for s in info.get("streams", [])):
        return []
    try:
        dur = float(info.get("format", {}).get("duration") or 0)
    except ValueError:
        dur = 0.0
    times = [dur * f for f in np.linspace(0.15, 0.85, n)] if dur > 0.2 else [0.0]
    out = []
    for t in times:
        p = subprocess.run(["ffmpeg", "-v", "error", "-ss", f"{t:.3f}", "-i", path, "-frames:v", "1",
                            "-f", "image2pipe", "-vcodec", "png", "-"], capture_output=True, timeout=120)
        if p.returncode == 0 and p.stdout:
            try:
                out.append(Image.open(io.BytesIO(p.stdout)).convert("RGB"))
            except Exception:
                pass
    return out


def _pdf_images(data: bytes) -> list[Image.Image]:
    out = []
    for m in re.finditer(rb"/DCTDecode.*?stream\r?\n", data, re.S):
        start = m.end()
        end = data.find(b"endstream", start)
        if end > start:
            try:
                out.append(Image.open(io.BytesIO(data[start:end])).convert("RGB"))
            except Exception:
                pass
    return out


def load_images(path: str, max_frames: int = 4) -> list[Image.Image]:
    """Best-effort rasterisation of a file into images for visual decoding / phash."""
    head = _head(path)
    if head[:2] == b"\x1f\x8b" or path.lower().endswith((".tgs", ".json")):
        try:
            doc = json.loads(_read(path))
            if isinstance(doc, dict) and "layers" in doc:
                return [render_lottie(doc)]
        except Exception:
            pass
    if head[:5] == b"%PDF-":
        try:
            return _pdf_images(_read(path))
        except OSError:
            return []
    ext = os.path.splitext(path)[1].lower()
    imgs = []
    if ext not in _VID_EXT and ext not in _AUD_EXT:
        try:
            with Image.open(path) as im:
                nf = getattr(im, "n_frames", 1)
                idx = sorted(set(np.linspace(0, nf - 1, min(nf, max_frames)).astype(int)))
                for i in idx:
                    im.seek(int(i))
                    fr = im.convert("RGBA") if im.mode in ("RGBA", "LA", "P", "PA") else im.convert("RGB")
                    imgs.append(fr.copy())
        except Exception:
            imgs = []
    if not imgs and ext not in _IMG_EXT:
        imgs = extract_frames(path, n=3)
    return imgs


def decode_visual(path: str) -> str | None:
    for im in load_images(path):
        res = decode_image(im)
        if res:
            return res
    return None


def decode_audio(path: str) -> str | None:
    ext = os.path.splitext(path)[1].lower()
    if ext in _IMG_EXT or _head(path, 5) == b"%PDF-":
        return None
    sr = 16000
    try:
        p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vn", "-ac", "1", "-ar", str(sr),
                            "-f", "f32le", "-"], capture_output=True, timeout=300)
    except Exception:
        return None
    if p.returncode != 0 or not p.stdout:
        return None
    x = np.frombuffer(p.stdout, dtype="<f4")
    return acoustic.demod(x, sr)


def decode(path: str) -> str | None:
    """Recover the nonce from a corpus file or any derived artifact: metadata, visual, audio."""
    if not path or not os.path.isfile(path) or os.path.getsize(path) == 0:
        return None
    return decode_meta(path) or decode_visual(path) or decode_audio(path)


def decode_all(path: str) -> dict:
    """Per-channel results (for robustness reporting and binding diagnostics)."""
    return {"meta": decode_meta(path), "visual": decode_visual(path), "audio": decode_audio(path)}


def phash(path: str) -> str | None:
    """Perceptual hash (imagehash pHash, 64-bit hex) of the first rasterisable frame."""
    import imagehash
    imgs = load_images(path, max_frames=1)
    if not imgs:
        return None
    im = imgs[0]
    if im.mode == "RGBA":
        bg = Image.new("RGBA", im.size, (255, 255, 255, 255))
        im = Image.alpha_composite(bg, im)
    return str(imagehash.phash(im.convert("RGB")))


def phash_distance(a: str, b: str) -> int:
    import imagehash
    return imagehash.hex_to_hash(a) - imagehash.hex_to_hash(b)


__all__ = ["decode", "decode_meta", "decode_visual", "decode_audio", "decode_all", "phash",
           "phash_distance", "extract_frames", "load_images", "NONCE_RE"]
