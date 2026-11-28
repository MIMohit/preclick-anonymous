"""Format registry and generators for the fingerprinted benign corpus."""
from __future__ import annotations

import gzip
import json
import os
import subprocess
import tempfile
import wave
import zlib

import numpy as np
import piexif
from PIL import Image, ImageDraw
from PIL.PngImagePlugin import PngInfo

from . import acoustic
from .nonce import encode_bits, is_nonce, nonce_seed
from .visual import CODE_FRAC, GRID, QUIET_UNITS, UNITS, render_frame

try:
    import pillow_heif
    pillow_heif.register_heif_opener()
    HAVE_HEIF = True
except Exception:  # pragma: no cover
    HAVE_HEIF = False

try:
    from PIL import features as _feat
    HAVE_AVIF = bool(_feat.check("avif"))
except Exception:  # pragma: no cover
    HAVE_AVIF = False

META_PREFIX = "preclick:"
DESCRIPTION = "PreClick benign research test media (no exploit content)"

FORMATS: dict[str, dict] = {
    "jpeg":      dict(ext=".jpg",  mime="image/jpeg",       category="image"),
    "png":       dict(ext=".png",  mime="image/png",        category="image"),
    "webp":      dict(ext=".webp", mime="image/webp",       category="image"),
    "heif":      dict(ext=".heic", mime="image/heic",       category="image"),
    "avif":      dict(ext=".avif", mime="image/avif",       category="image"),
    "gif_anim":  dict(ext=".gif",  mime="image/gif",        category="animated"),
    "webp_anim": dict(ext=".webp", mime="image/webp",       category="sticker"),
    "tgs":       dict(ext=".tgs",  mime="application/x-tgsticker", category="sticker"),
    "mp4_h264":  dict(ext=".mp4",  mime="video/mp4",        category="video"),
    "webm_vp9":  dict(ext=".webm", mime="video/webm",       category="video"),
    "mp3":       dict(ext=".mp3",  mime="audio/mpeg",       category="audio"),
    "ogg_opus":  dict(ext=".ogg",  mime="audio/ogg",        category="audio"),
    "m4a_aac":   dict(ext=".m4a",  mime="audio/mp4",        category="audio"),
    "pdf":       dict(ext=".pdf",  mime="application/pdf",  category="document"),
    # camera-sized variants (>= 1 MB) for auto-download size-threshold experiments
    "jpeg_large": dict(ext=".jpg", mime="image/jpeg",       category="image"),
    "mp4_large":  dict(ext=".mp4", mime="video/mp4",        category="video"),
}
if not HAVE_HEIF:
    FORMATS.pop("heif")
if not HAVE_AVIF:
    FORMATS.pop("avif")

# which nonce channels each format carries
for _k, _v in FORMATS.items():
    _v["visual"] = _v["category"] in ("image", "animated", "video", "sticker", "document")
    _v["audio"] = _v["category"] in ("audio", "video")
    _v["meta"] = True


def tag(nonce):
    return META_PREFIX + nonce


def xmp_packet(nonce) -> bytes:
    return ('<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
            'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f'<dc:identifier>{tag(nonce)}</dc:identifier>'
            f'<dc:description>{DESCRIPTION}</dc:description>'
            '</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>').encode("utf-8")


def exif_bytes(nonce) -> bytes:
    zeroth = {piexif.ImageIFD.ImageDescription: tag(nonce).encode(),
              piexif.ImageIFD.Software: b"PreClick corpus v2"}
    exif = {piexif.ExifIFD.UserComment: b"ASCII\x00\x00\x00" + tag(nonce).encode()}
    return piexif.dump({"0th": zeroth, "Exif": exif, "GPS": {}, "1st": {}, "thumbnail": None})


def _rng(nonce, fmt):
    return np.random.default_rng(nonce_seed(nonce) ^ zlib.crc32(fmt.encode()))


def _dims(rng, lo, hi, even=False):
    aw, ah = [(4, 3), (3, 4), (16, 9), (9, 16), (1, 1), (3, 2), (2, 3)][int(rng.integers(0, 7))]
    long_side = int(rng.integers(lo, hi + 1))
    if aw >= ah:
        w, h = long_side, round(long_side * ah / aw)
    else:
        h, w = long_side, round(long_side * aw / ah)
    if even:
        w, h = w - w % 2, h - h % 2
    return w, h


def _run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, **kw)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed: {p.stderr[-800:]!r}")
    return p


def _write_wav(path, x, sr):
    pcm = (np.clip(x, -1, 1) * 32767).astype("<i2")
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(sr)
        w.writeframes(pcm.tobytes())


# ----------------------------------------------------------------------------- images
def _gen_still(nonce, fmt, path):
    rng = _rng(nonce, fmt)
    w, h = _dims(rng, 480, 1024)
    im = render_frame(nonce, w, h)
    if fmt == "jpeg":
        im.save(path, "JPEG", quality=int(rng.integers(80, 95)), exif=exif_bytes(nonce),
                xmp=xmp_packet(nonce), comment=tag(nonce).encode())
    elif fmt == "png":
        info = PngInfo()
        info.add_text("Comment", tag(nonce))
        info.add_text("Description", DESCRIPTION)
        info.add_itxt("XML:com.adobe.xmp", xmp_packet(nonce).decode("utf-8"))
        im.save(path, "PNG", pnginfo=info, optimize=False)
    elif fmt == "webp":
        im.save(path, "WEBP", quality=int(rng.integers(75, 92)), exif=exif_bytes(nonce),
                xmp=xmp_packet(nonce))
    elif fmt == "heif":
        im.save(path, "HEIF", quality=int(rng.integers(70, 90)), exif=exif_bytes(nonce),
                xmp=xmp_packet(nonce))
    elif fmt == "avif":
        im.save(path, "AVIF", quality=int(rng.integers(60, 85)), exif=exif_bytes(nonce),
                xmp=xmp_packet(nonce))
    else:
        raise ValueError(fmt)


def _gen_gif(nonce, fmt, path):
    rng = _rng(nonce, fmt)
    w, h = _dims(rng, 200, 360)
    n = int(rng.integers(4, 9))
    frames = [render_frame(nonce, w, h, t=i / n).quantize(64, dither=Image.Dither.NONE)
              for i in range(n)]
    frames[0].save(path, "GIF", save_all=True, append_images=frames[1:],
                   duration=int(rng.integers(60, 140)), loop=0, comment=tag(nonce).encode(),
                   optimize=False, disposal=1)


def _gen_webp_anim(nonce, fmt, path):
    rng = _rng(nonce, fmt)
    w = h = 512  # sticker convention
    n = int(rng.integers(4, 10))
    frames = []
    for i in range(n):
        im = render_frame(nonce, w, h, t=i / n).convert("RGBA")
        a = Image.new("L", (w, h), 0)
        ImageDraw.Draw(a).rounded_rectangle([8, 8, w - 9, h - 9], radius=64, fill=255)
        im.putalpha(a)
        frames.append(im)
    frames[0].save(path, "WEBP", save_all=True, append_images=frames[1:],
                   duration=int(rng.integers(50, 100)), loop=0, quality=80,
                   exif=exif_bytes(nonce), xmp=xmp_packet(nonce))


# ----------------------------------------------------------------------------- lottie (tgs)
def _lt_rect(x, y, w, h):
    return {"ty": "rc", "d": 1, "s": {"a": 0, "k": [w, h]}, "p": {"a": 0, "k": [x + w / 2, y + h / 2]},
            "r": {"a": 0, "k": 0}, "nm": "r"}


def _lt_fill(rgb):
    return {"ty": "fl", "c": {"a": 0, "k": [rgb[0] / 255, rgb[1] / 255, rgb[2] / 255, 1]},
            "o": {"a": 0, "k": 100}, "r": 1, "nm": "f"}


def _lt_tr():
    return {"ty": "tr", "p": {"a": 0, "k": [0, 0]}, "a": {"a": 0, "k": [0, 0]},
            "s": {"a": 0, "k": [100, 100]}, "r": {"a": 0, "k": 0}, "o": {"a": 0, "k": 100}}


def _lt_group(shapes, rgb, nm):
    return {"ty": "gr", "nm": nm, "it": list(shapes) + [_lt_fill(rgb), _lt_tr()]}


def _lt_layer(ind, nm, shapes, op, ks=None):
    ks = ks or {"o": {"a": 0, "k": 100}, "r": {"a": 0, "k": 0}, "p": {"a": 0, "k": [0, 0, 0]},
                "a": {"a": 0, "k": [0, 0, 0]}, "s": {"a": 0, "k": [100, 100, 100]}}
    return {"ddd": 0, "ind": ind, "ty": 4, "nm": nm, "sr": 1, "ks": ks, "ao": 0,
            "shapes": shapes, "ip": 0, "op": op, "st": 0, "bm": 0}


def lottie_doc(nonce, rng=None):
    rng = rng if rng is not None else _rng(nonce, "tgs")
    W = H = 512
    op = int(rng.integers(60, 180))
    L = CODE_FRAC * W
    u = L / UNITS
    x0 = y0 = (W - L) / 2
    q = QUIET_UNITS * u
    black = [_lt_rect(x0, y0, L, u), _lt_rect(x0, y0 + L - u, L, u),
             _lt_rect(x0, y0, u, L), _lt_rect(x0 + L - u, y0, u, L)]
    for k, b in enumerate(encode_bits(nonce)):
        if b:
            r, c = divmod(k, GRID)
            black.append(_lt_rect(x0 + (c + 1) * u, y0 + (r + 1) * u, u, u))
    code_layer = _lt_layer(1, tag(nonce), [
        _lt_group(black, (0, 0, 0), "cells"),
        _lt_group([_lt_rect(x0 - q, y0 - q, L + 2 * q, L + 2 * q)], (255, 255, 255), "card"),
    ], op)
    col = [int(v) for v in rng.integers(40, 220, 3)]
    bg = {"ty": "el", "d": 1, "s": {"a": 0, "k": [W * 1.1, H * 1.1]}, "p": {"a": 0, "k": [W / 2, H / 2]},
          "nm": "e"}
    spin = {"o": {"a": 0, "k": 100},
            "r": {"a": 1, "k": [{"t": 0, "s": [0], "i": {"x": [0.5], "y": [0.5]},
                                 "o": {"x": [0.5], "y": [0.5]}}, {"t": op, "s": [360]}]},
            "p": {"a": 0, "k": [W / 2, H / 2, 0]}, "a": {"a": 0, "k": [W / 2, H / 2, 0]},
            "s": {"a": 0, "k": [100, 100, 100]}}
    bg_layer = _lt_layer(2, "background", [_lt_group([bg], col, "bg")], op, ks=spin)
    return {"tgs": 1, "v": "5.5.2", "fr": 60, "ip": 0, "op": op, "w": W, "h": H,
            "nm": tag(nonce), "ddd": 0, "assets": [], "layers": [code_layer, bg_layer],
            "meta": {"g": "PreClick corpus v2", "d": DESCRIPTION}}


def _gen_tgs(nonce, fmt, path):
    doc = lottie_doc(nonce)
    with gzip.open(path, "wb", compresslevel=9) as f:
        f.write(json.dumps(doc, separators=(",", ":")).encode())


def _kval(v):
    k = v.get("k")
    if v.get("a") and isinstance(k, list) and k and isinstance(k[0], dict):
        return k[0].get("s")
    return k


def render_lottie(doc, size=None) -> Image.Image:
    """Minimal static rasteriser for the shapes our generator emits (rect/ellipse groups).

    Used to decode the visual channel of a .tgs file itself (apps render it with rlottie; the
    derived thumbnails are decoded as ordinary images)."""
    W, H = int(doc.get("w", 512)), int(doc.get("h", 512))
    im = Image.new("RGB", (W, H), (255, 255, 255))
    d = ImageDraw.Draw(im)
    for layer in reversed(doc.get("layers", [])):
        for grp in reversed(layer.get("shapes", [])):
            items = grp.get("it", [grp]) if grp.get("ty") == "gr" else [grp]
            fill = next((i for i in items if i.get("ty") == "fl"), None)
            if fill is None:
                continue
            c = _kval(fill["c"])
            rgb = tuple(int(round(255 * float(x))) for x in c[:3])
            for it in items:
                if it.get("ty") not in ("rc", "el"):
                    continue
                (sw, sh), (px, py) = _kval(it["s"]), _kval(it["p"])
                box = [px - sw / 2, py - sh / 2, px + sw / 2 - 1, py + sh / 2 - 1]
                (d.rectangle if it["ty"] == "rc" else d.ellipse)(box, fill=rgb)
    if size:
        im = im.resize(size, Image.LANCZOS)
    return im


# ----------------------------------------------------------------------------- video
def _gen_video(nonce, fmt, path):
    rng = _rng(nonce, fmt)
    w, h = _dims(rng, 320, 640, even=True)
    fps = int(rng.choice([24, 25, 30]))
    dur = float(np.round(rng.uniform(acoustic.min_duration(), 4.0), 2))
    n = int(dur * fps)
    sr = 48000
    with tempfile.TemporaryDirectory() as td:
        wav = os.path.join(td, "a.wav")
        _write_wav(wav, acoustic.synth(nonce, dur, sr), sr)
        if fmt == "mp4_h264":
            venc = ["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p",
                    "-profile:v", "main", "-c:a", "aac", "-b:a", "96k", "-movflags", "+faststart"]
        else:
            venc = ["-c:v", "libvpx-vp9", "-b:v", "0", "-crf", "36", "-deadline", "realtime",
                    "-cpu-used", "8", "-pix_fmt", "yuv420p", "-c:a", "libopus", "-b:a", "64k"]
        cmd = ["ffmpeg", "-y", "-loglevel", "error",
               "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{w}x{h}", "-r", str(fps), "-i", "-",
               "-i", wav, "-shortest", "-threads", "2", *venc,
               "-metadata", f"title={tag(nonce)}", "-metadata", f"comment={tag(nonce)}",
               "-metadata", f"description={DESCRIPTION}", path]
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for i in range(n):
                p.stdin.write(render_frame(nonce, w, h, t=i / max(n, 1)).tobytes())
            p.stdin.close()
        except BrokenPipeError:
            pass
        err = p.stderr.read()
        if p.wait() != 0:
            raise RuntimeError(f"ffmpeg video failed: {err[-800:]!r}")


# ----------------------------------------------------------------------------- audio
def _gen_audio(nonce, fmt, path):
    rng = _rng(nonce, fmt)
    dur = float(np.round(rng.uniform(3.5, 7.0), 2))
    sr = 48000 if fmt != "mp3" else 44100
    with tempfile.TemporaryDirectory() as td:
        wav = os.path.join(td, "a.wav")
        _write_wav(wav, acoustic.synth(nonce, dur, sr), sr)
        meta = ["-metadata", f"title={tag(nonce)}", "-metadata", f"comment={tag(nonce)}"]
        if fmt == "mp3":
            _run(["ffmpeg", "-y", "-loglevel", "error", "-i", wav, "-c:a", "libmp3lame",
                  "-b:a", f"{int(rng.choice([96, 128, 160]))}k", "-id3v2_version", "3", *meta, path])
            from mutagen.id3 import COMM, ID3, TIT2, TXXX
            t = ID3(path)
            t.add(TIT2(encoding=3, text=tag(nonce)))
            t.add(TXXX(encoding=3, desc="preclick", text=tag(nonce)))
            t.add(COMM(encoding=3, lang="eng", desc="", text=tag(nonce)))
            t.save(path, v2_version=3)
        elif fmt == "ogg_opus":
            _run(["ffmpeg", "-y", "-loglevel", "error", "-i", wav, "-c:a", "libopus", "-b:a", "24k",
                  "-ac", "1", "-application", "voip", *meta, path])
        elif fmt == "m4a_aac":
            _run(["ffmpeg", "-y", "-loglevel", "error", "-i", wav, "-c:a", "aac", "-b:a", "96k",
                  *meta, path])
            from mutagen.mp4 import MP4
            m = MP4(path)
            m["\xa9cmt"] = [tag(nonce)]
            m["\xa9nam"] = [tag(nonce)]
            m.save()
        else:
            raise ValueError(fmt)


# ----------------------------------------------------------------------------- pdf
def _gen_pdf(nonce, fmt, path):
    rng = _rng(nonce, fmt)
    w, h = 850, 1100
    page = Image.new("RGB", (w, h), (255, 255, 255))
    d = ImageDraw.Draw(page)
    d.text((60, 50), "PreClick benign test document", fill=(0, 0, 0))
    for i in range(int(rng.integers(3, 8))):
        d.line([(60, 90 + 16 * i), (60 + int(rng.integers(300, 700)), 90 + 16 * i)], fill=(80, 80, 80), width=3)
    side = 760
    code = render_frame(nonce, side, side)
    page.paste(code, ((w - side) // 2, 260))
    page.save(path, "PDF", resolution=100.0, title=tag(nonce), subject=tag(nonce),
              keywords=tag(nonce), author="PreClick corpus v2", creator="PreClick corpus v2",
              quality=90)


def _gen_jpeg_large(nonce, fmt, path):
    """Camera-sized JPEG (~3000 px, ~1-2 MB): upscale the fingerprinted JPEG, add mild
    sensor-like noise, and keep its EXIF/XMP metadata."""
    import numpy as np
    base = path + ".base.jpg"
    _gen_still(nonce, "jpeg", base)
    im = Image.open(base)
    exif = im.info.get("exif")
    xmp = im.info.get("xmp")
    scale = 3000 / max(im.size)
    big = im.convert("RGB").resize((int(im.width * scale), int(im.height * scale)), Image.LANCZOS)
    arr = np.asarray(big).astype(np.int16)
    noise = _rng(nonce, fmt).integers(-6, 7, size=arr.shape, dtype=np.int16)
    big = Image.fromarray(np.clip(arr + noise, 0, 255).astype(np.uint8))
    kw = dict(quality=93)
    if exif:
        kw["exif"] = exif
    if xmp:
        kw["xmp"] = xmp
    big.save(path, "JPEG", **kw)
    os.remove(base)


def _gen_mp4_large(nonce, fmt, path):
    """720p high-bitrate MP4 (~1.5-3 MB) re-encoded from the fingerprinted MP4, metadata kept."""
    base = path + ".base.mp4"
    _gen_video(nonce, "mp4_h264", base)
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-threads", "2", "-i", base, "-map_metadata", "0",
                    "-vf", "scale=1280:720:flags=neighbor", "-c:v", "libx264", "-b:v", "5M",
                    "-maxrate", "5M", "-bufsize", "10M", "-pix_fmt", "yuv420p",
                    "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart", path], check=True)
    os.remove(base)


_GEN = {"jpeg_large": _gen_jpeg_large, "mp4_large": _gen_mp4_large, "jpeg": _gen_still, "png": _gen_still, "webp": _gen_still, "heif": _gen_still,
        "avif": _gen_still, "gif_anim": _gen_gif, "webp_anim": _gen_webp_anim, "tgs": _gen_tgs,
        "mp4_h264": _gen_video, "webm_vp9": _gen_video, "mp3": _gen_audio,
        "ogg_opus": _gen_audio, "m4a_aac": _gen_audio, "pdf": _gen_pdf}


def generate(nonce: str, fmt: str, out_dir: str, filename: str | None = None) -> str:
    """Write a benign, well-formed `fmt` file carrying `nonce`; return its path.

    Default filename is nonce-free (``media_<hash>.<ext>``) so that name-based binding is an
    explicit choice, not an accident; pass `filename` to override."""
    if not is_nonce(nonce):
        raise ValueError(f"bad nonce {nonce!r} (expected pc[0-9a-z]{{8}})")
    if fmt not in FORMATS:
        raise ValueError(f"unknown/unsupported format {fmt!r}; have {sorted(FORMATS)}")
    os.makedirs(out_dir, exist_ok=True)
    if filename is None:
        filename = f"media_{zlib.crc32((nonce + fmt).encode()):08x}{FORMATS[fmt]['ext']}"
    path = os.path.join(out_dir, filename)
    _GEN[fmt](nonce, fmt, path)
    return path
