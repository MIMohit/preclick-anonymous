"""Fallback benign media generator used ONLY when pc2.corpus is not importable.

Each file carries the nonce in its filename and (where the format has metadata) in a
metadata field, so reference-plane post-hoc resolution can fall back to the regex
`pc[0-9a-z]{8}` over filename/content. The visual nonce encoding is pc2.corpus's job.
"""
from __future__ import annotations

import os
import random
import string
import subprocess

NONCE_RE = r"pc[0-9a-z]{8}"

FMT_EXT = {"jpeg": ".jpg", "png": ".png", "mp4_h264": ".mp4", "mp3": ".mp3",
           "webp": ".webp", "gif": ".gif", "opus": ".ogg"}


def new_nonce(rng: random.Random | None = None) -> str:
    r = rng or random.SystemRandom()
    return "pc" + "".join(r.choice(string.digits + string.ascii_lowercase) for _ in range(8))


def _image(nonce: str, path: str, fmt: str):
    from PIL import Image, ImageDraw, PngImagePlugin
    rnd = random.Random(nonce)
    img = Image.new("RGB", (640, 480), tuple(rnd.randrange(256) for _ in range(3)))
    d = ImageDraw.Draw(img)
    for i, ch in enumerate(nonce):  # coarse block code, purely cosmetic in the fallback
        v = int(ch, 36)
        d.rectangle([i * 64, 160, i * 64 + 60, 320], fill=(v * 7 % 256, v * 13 % 256, v * 29 % 256))
    d.text((10, 10), nonce, fill=(255, 255, 255))
    if fmt == "jpeg":
        exif = Image.Exif()
        exif[0x010E] = f"preclick {nonce}"  # ImageDescription
        img.save(path, "JPEG", quality=90, exif=exif.tobytes(), comment=nonce.encode())
    elif fmt == "png":
        meta = PngImagePlugin.PngInfo()
        meta.add_text("Description", f"preclick {nonce}")
        img.save(path, "PNG", pnginfo=meta)
    elif fmt == "webp":
        img.save(path, "WEBP", quality=85)
    elif fmt == "gif":
        img.convert("P").save(path, "GIF", comment=nonce.encode())


def _ffmpeg(args):
    subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", *args],
                   check=True, timeout=120)


def generate(nonce: str, fmt: str, out_dir: str, filename: str | None = None) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, filename or f"IMG_{nonce}{FMT_EXT[fmt]}")
    if fmt in ("jpeg", "png", "webp", "gif"):
        _image(nonce, path, fmt)
    elif fmt == "mp4_h264":
        _ffmpeg(["-f", "lavfi", "-i", "testsrc2=size=320x240:rate=15:duration=2",
                 "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                 "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "baseline",
                 "-c:a", "aac", "-shortest", "-movflags", "+faststart",
                 "-metadata", f"title=preclick {nonce}", "-metadata", f"comment={nonce}", path])
    elif fmt == "mp3":
        _ffmpeg(["-f", "lavfi", "-i", "sine=frequency=523:duration=3", "-c:a", "libmp3lame",
                 "-b:a", "96k", "-id3v2_version", "3", "-metadata", f"title=preclick {nonce}",
                 "-metadata", f"comment={nonce}", path])
    elif fmt == "opus":
        _ffmpeg(["-f", "lavfi", "-i", "sine=frequency=330:duration=3", "-c:a", "libopus",
                 "-metadata", f"title=preclick {nonce}", path])
    else:
        raise ValueError(fmt)
    return path


def corpus_generate(nonce: str, fmt: str, out_dir: str, filename: str | None = None) -> str:
    """Prefer pc2.corpus.generate; fall back to this module."""
    for mod in ("pc2.corpus", "pc2.corpus.formats"):
        try:
            m = __import__(mod, fromlist=["generate"])
            fn = getattr(m, "generate", None)
            if callable(fn):
                return fn(nonce, fmt, out_dir, filename)
        except Exception:  # noqa: BLE001 - corpus under construction: fall back
            continue
    return generate(nonce, fmt, out_dir, filename)
