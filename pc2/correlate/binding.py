"""Bind investigator-visible observations to media items.

Modes (the binding ablation):
  fingerprint : decode the pulled artifact's content (pc2.corpus.decode: metadata, visual block
                code, acoustic code). Upper bound: assumes an embedded content fingerprint.
  phash       : investigator-realistic. Identities come only from the received ATTACHMENT files
                (DELIVERED-stage artifacts, i.e. what an examiner recovers from the app's media
                store). Derived artifacts (thumbnails, caches, re-encodes) are linked to an
                attachment by perceptual-hash distance, or by sharing a nonce-free file stem /
                message id. The attachment's identity key is resolved with pc2.corpus.decode on
                the ORIGINAL attachment only, as a stand-in for "the examiner knows which
                received file this is"; derived artifacts are never content-decoded.
  time        : attachment identities as in phash; every other observation goes to the
                nearest delivery in time (no content, no names).
  name        : Observation.item_hint only (nonce present in a filename / content URI).
For fingerprint and phash, content-less observations (logcat, notification, usagestats rows)
fall back to time proximity (`fallback=True`), abstaining when two deliveries are ambiguous.
"""
from __future__ import annotations

import os
import re
import subprocess
from collections import defaultdict

from pc2.corpus import decode as _decode
from pc2.corpus import load_images, phash_distance
from pc2.corpus.nonce import is_nonce

BINDING_MODES = ("fingerprint", "phash", "time", "name")
_FORBIDDEN_NAMES = {"ledger.json", "witness.json"}

# Packages that legitimately act on another app's media (media stack, system UI). Time-based
# binding never attaches an observation from some OTHER third-party app to an item.
SYSTEM_PREFIXES = ("com.android.", "android.", "com.google.android.providers.", "media.",
                   "com.google.android.documentsui", "com.google.android.apps.photos")

_cache: dict = {}


def _safe_path(p, base_dir):
    if not p:
        return None
    if not os.path.isabs(p) and base_dir:
        p = os.path.join(base_dir, p)
    parts = os.path.normpath(p).split(os.sep)
    if "reference" in parts or os.path.basename(p) in _FORBIDDEN_NAMES:
        raise PermissionError(f"detector may not read scorer-only file {p}")
    return p if os.path.isfile(p) else None


def _cached(fn, path):
    st = os.stat(path)
    key = (fn.__name__, os.path.abspath(path), st.st_mtime_ns, st.st_size)
    if key not in _cache:
        try:
            _cache[key] = fn(path)
        except Exception:
            _cache[key] = None
    return _cache[key]


def _phashes(path):
    """pHashes of the first frame, full and centre-square-cropped (thumbnails are often
    centre-cropped, which moves a full-frame pHash far away)."""
    import imagehash
    from PIL import Image
    ims = load_images(path, max_frames=1)
    if not ims:
        return None
    im = ims[0]
    if im.mode == "RGBA":
        im = Image.alpha_composite(Image.new("RGBA", im.size, (255, 255, 255, 255)), im)
    im = im.convert("RGB")
    w, h = im.size
    m = min(w, h)
    sq = im.crop(((w - m) // 2, (h - m) // 2, (w - m) // 2 + m, (h - m) // 2 + m))
    return (str(imagehash.phash(im)), str(imagehash.phash(sq)))


# --------------------------------------------------------------------------- codecs
_CODEC_RE = re.compile(r"(?:c2\.[a-z0-9_]+|OMX\.[A-Za-z0-9_]+)\.([a-z0-9]+)\.decoder", re.I)
_CODEC_ALIASES = {"h264": "avc", "avc": "avc", "hevc": "hevc", "h265": "hevc", "vp8": "vp8",
                  "vp9": "vp9", "av1": "av1", "av01": "av1", "mpeg4": "mpeg4", "h263": "h263",
                  "aac": "aac", "mp3": "mp3", "opus": "opus", "vorbis": "vorbis", "flac": "flac",
                  "amrnb": "amrnb", "amr_nb": "amrnb", "amrwb": "amrwb", "amr_wb": "amrwb",
                  "raw": "raw", "g711": "g711", "mjpeg": "mjpeg", "png": "image", "gif": "image",
                  "webp": "image", "bmp": "image"}
_IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}
_HW_CODECS = {".heic": {"hevc"}, ".heif": {"hevc"}, ".avif": {"av1"}}


def obs_codec(o):
    """Codec family named by a codec-allocation observation (None if not a codec row)."""
    d = o.detail or {}
    for txt in (d.get("component"), d.get("msg")):
        if txt:
            m = _CODEC_RE.search(str(txt))
            if m:
                return _CODEC_ALIASES.get(m.group(1).lower(), m.group(1).lower())
    return None


def content_codecs(path):
    """Codec families a media file needs (Skia-decoded still/animated images need none)."""
    ext = os.path.splitext(path)[1].lower()
    with open(path, "rb") as f:
        head = f.read(32)
    if ext in _HW_CODECS:
        return set(_HW_CODECS[ext])
    if b"ftypheic" in head or b"ftypheix" in head or b"ftypmif1" in head:
        return {"hevc"}
    if b"ftypavif" in head:
        return {"av1"}
    if ext in _IMAGE_EXT or head[:3] == b"\xff\xd8\xff" or head[:8] == b"\x89PNG\r\n\x1a\n" \
            or head[:4] == b"GIF8" or (head[:4] == b"RIFF" and head[8:12] == b"WEBP"):
        return set()
    try:
        p = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "stream=codec_name,codec_type",
                            "-of", "csv=p=0", path], capture_output=True, text=True, timeout=60)
    except Exception:
        return None
    if p.returncode != 0:
        return None
    fams = set()
    for line in p.stdout.splitlines():
        name = line.split(",")[0].strip().lower()
        if name and name not in ("mjpeg", "png"):  # cover art is not decoded by a c2 codec
            fams.add(_CODEC_ALIASES.get(name, name))
    return fams


def codec_compatible(codec, fams):
    return codec in fams


def norm_device_path(p):
    p = os.path.normpath(p)
    for a in ("/sdcard/", "/storage/self/primary/", "/data/media/0/", "/mnt/user/0/emulated/0/"):
        if p.startswith(a):
            return "/storage/emulated/0/" + p[len(a):]
    return p


def _stem(p):
    b = os.path.basename(p or "")
    for _ in range(3):
        b, ext = os.path.splitext(b)
        if not ext:
            break
    return b.lower()


class Binder:
    def __init__(self, mode="fingerprint", base_dir=None, fallback=True,
                 window_ns=30_000_000_000, ambiguity_ns=1_000_000_000, phash_max=12):
        if mode not in BINDING_MODES:
            raise ValueError(mode)
        self.mode, self.base_dir, self.fallback = mode, base_dir, fallback
        self.window_ns, self.ambiguity_ns, self.phash_max = window_ns, ambiguity_ns, phash_max

    # ------------------------------------------------------------------ primary
    def _fingerprint(self, o):
        p = _safe_path(o.artifact_path, self.base_dir)
        return _cached(_decode, p) if p else None

    def _attachments(self, obs):
        att = []
        for i, o in enumerate(obs):
            if o.stage != "DELIVERED":
                continue
            p = _safe_path(o.artifact_path, self.base_dir)
            if p is None:
                continue
            item = _cached(_decode, p)
            if item:
                att.append(dict(idx=i, item=item, path=p, ph=_cached(_phashes, p), stem=_stem(p),
                                mid=(o.detail or {}).get("message_id")))
        return att

    def _phash_bind(self, o, att):
        p = _safe_path(o.artifact_path, self.base_dir)
        mid = (o.detail or {}).get("message_id")
        if mid:
            hits = {a["item"] for a in att if a["mid"] == mid}
            if len(hits) == 1:
                return hits.pop(), "message_id"
        stem = _stem(o.artifact_path or o.device_path)
        if stem:
            hits = {a["item"] for a in att if a["stem"] and (a["stem"] in stem or stem in a["stem"])
                    and len(min(a["stem"], stem, key=len)) >= 6}
            if len(hits) == 1:
                return hits.pop(), "name_stem"
        if p is not None:
            ph = _cached(_phashes, p)
            if ph:
                d = sorted((min(phash_distance(x, y) for x in ph for y in a["ph"]), a["item"])
                           for a in att if a["ph"])
                if d and d[0][0] <= self.phash_max and (len(d) == 1 or d[1][0] - d[0][0] >= 4
                                                         or d[1][1] == d[0][1]):
                    return d[0][1], "phash"
        return None, None

    # ------------------------------------------------------------------ time
    def _time_bind(self, t, deliveries, pkg=None, item_pkgs=None, codec=None, item_codecs=None,
                   stage=None):
        """deliveries: list of (t_boot, item). Nearest preceding delivery within window, else
        nearest following; abstain if a competing delivery is within ambiguity_ns.
        Eligibility filters (main1 audit):
          * an observation attributed to a third-party package only binds to items already
            linked to that package (decoys dropped into shared storage by another actor never
            receive Element/Conversations rows);
          * a codec observation (c2.*.<codec>.decoder) only binds to items whose content uses
            that codec family (the notification ringtone's vorbis decoder is not a decode of a
            webp)."""
        if pkg and item_pkgs is not None and not pkg.startswith(SYSTEM_PREFIXES):
            deliveries = [(td, it) for td, it in deliveries if pkg in item_pkgs.get(it, ())]
        if codec and item_codecs is not None:
            deliveries = [(td, it) for td, it in deliveries
                          if it not in item_codecs or codec_compatible(codec, item_codecs[it])]
        prev = [(t - td, it) for td, it in deliveries if 0 <= t - td <= self.window_ns]
        # Content processing cannot precede the item's arrival: only DELIVERED/NOTIFIED rows
        # may bind forward (to a delivery up to 5 s later, e.g. a notification posted before
        # the download completes); others only to a delivery within the timing slack (main1
        # pc9vh7h9ta: a chat-history video thumbnail at T_int was bound to a decoy pushed
        # 4.7 s later).
        fwd = self.ambiguity_ns * 5 if stage in (None, "DELIVERED", "NOTIFIED") else self.ambiguity_ns
        cand = sorted(prev) if prev else sorted((td - t, it) for td, it in deliveries
                                                if 0 < td - t <= fwd)
        if not cand:
            return None
        if len(cand) > 1 and cand[1][1] != cand[0][1] and cand[1][0] - cand[0][0] < self.ambiguity_ns:
            return None
        return cand[0][1]

    def _item_codecs(self, obs, out):
        """item -> set of codec families its content needs (from bound content files)."""
        res = {}
        for (it, m), o in zip(out, obs):
            if not it or m not in ("fingerprint", "attachment", "phash", "join"):
                continue
            p = _safe_path(o.artifact_path, self.base_dir)
            if p is None:
                continue
            fam = _cached(content_codecs, p)
            if fam is not None:
                res.setdefault(it, set()).update(fam)
        return res

    # ------------------------------------------------------------------ joins
    @staticmethod
    def _keys(o):
        d = o.detail or {}
        ks = []
        if o.device_path:
            ks.append(("path", norm_device_path(o.device_path)))
        if d.get("media_id") not in (None, ""):
            ks.append(("media_id", str(d["media_id"])))
        if d.get("inode") not in (None, "") and o.device_path:
            ks.append(("inode", str(d["inode"])))
        return ks

    def _join(self, obs, out):
        """Propagate an item across observations that name the same on-device object: the
        same file path (e.g. a MediaStore row's _data and the pulled file), MediaStore id
        (MediaStore row <-> PickerSync logcat line) or inode. Iterated to a fixed point;
        keys claimed by >1 item are ambiguous and not propagated."""
        out = list(out)
        for _ in range(3):
            key_items = defaultdict(set)
            for (it, _m), o in zip(out, obs):
                if it:
                    for k in self._keys(o):
                        key_items[k].add(it)
            changed = False
            for i, o in enumerate(obs):
                if out[i][0] is not None:
                    continue
                hits = set()
                for k in self._keys(o):
                    if len(key_items.get(k, ())) == 1:
                        hits |= key_items[k]
                if len(hits) == 1:
                    out[i] = (hits.pop(), "join")
                    changed = True
            if not changed:
                break
        return out

    # ------------------------------------------------------------------ main
    def bind(self, obs, t_boot):
        """obs: list[Observation]; t_boot: parallel list of BOOTTIME ns. Returns a list of
        (item | None, method | None)."""
        out = [(None, None)] * len(obs)
        if self.mode == "name":
            return [((o.item_hint, "name") if is_nonce(o.item_hint) else (None, None)) for o in obs]
        if self.mode == "fingerprint":
            out = [((it, "fingerprint") if (it := self._fingerprint(o)) else (None, None)) for o in obs]
        else:
            att = self._attachments(obs)
            for a in att:
                out[a["idx"]] = (a["item"], "attachment")
            if self.mode == "phash":
                for i, o in enumerate(obs):
                    if out[i][0] is None and (o.artifact_path or o.device_path):
                        out[i] = self._phash_bind(o, att)
        if self.mode in ("fingerprint", "phash"):
            out = self._join(obs, out)
        if self.mode == "time" or self.fallback:
            first = {}
            for (it, _m), o, t in zip(out, obs, t_boot):
                if it is None:
                    continue
                key = (0 if o.stage == "DELIVERED" else 1, t)
                if it not in first or key < first[it]:
                    first[it] = key
            deliveries = [(k[1], it) for it, k in first.items()]
            item_pkgs = {}
            for (it, _m), o in zip(out, obs):
                if it and o.package and not o.package.startswith(SYSTEM_PREFIXES):
                    item_pkgs.setdefault(it, set()).add(o.package)
            item_codecs = self._item_codecs(obs, out)
            for i, t in enumerate(t_boot):
                o = obs[i]
                if out[i][0] is None and self.mode != "time":
                    # Observations that IDENTIFY their object are never guessed by time: a
                    # pulled file whose content matched no item (e.g. an Element avatar in the
                    # Glide cache), or a row/line naming a path/MediaStore id/inode that joined
                    # to no item (e.g. a PickerSync line about a row from an earlier trial).
                    if _safe_path(o.artifact_path, self.base_dir) is not None or self._keys(o):
                        continue
                if out[i][0] is None:
                    it = self._time_bind(t, deliveries, o.package, item_pkgs, obs_codec(o), item_codecs,
                                        o.stage)
                    if it:
                        out[i] = (it, "time" if self.mode == "time" else "time_fallback")
        return out
