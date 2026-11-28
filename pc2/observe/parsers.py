"""Parse investigator-visible artifacts/ into Observation rows (detector input).

Predicates, clock domains and resolutions are documented in PREDICATES.md. Rules:
  * every Observation's timestamp comes from the artifact itself; if an artifact has no
    time, no Observation is emitted for it;
  * nothing here reads reference/, witness.json, ledger.json or the trial nonce.
    item_hint is only set when the artifact ITSELF names a `pc[0-9a-z]{8}` string
    (file name, MediaStore _display_name/_data).
"""
from __future__ import annotations

import calendar
import json
import os
import re

from pc2.common.schema import Observation, dump_jsonl

from .artifacts import parse_stat_listing
from .derivative import IMAGE_KINDS, THUMB_PATH_RE as DERIV_PATH_RE, app_rule, classify, image_dims, sniff_kind

NONCE_RE = re.compile(r"pc[0-9a-z]{8}")
MEDIA_EXT = re.compile(r"\.(jpe?g|png|webp|gif|heic|heif|avif|bmp|dng|mp4|m4v|3gp|mkv|webm|mov|"
                       r"mp3|m4a|aac|ogg|oga|opus|flac|wav|amr|tgs|pdf)$", re.I)
MAGICS = (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"ID3", b"OggS", b"\x1aE\xdf\xa3",
          b"%PDF", b"fLaC", b"#!AMR")

FS_RES_NS = 4_000_000       # coarse kernel clock: 1/CONFIG_HZ (HZ=250) on this build
LOGCAT_RES_NS = 1_000       # -v usec
MS_RES_NS = 1_000_000_000   # MediaStore date_added / date_modified are seconds
NOTIF_RES_NS = 1_000_000    # mCreationTimeMs
# SystemUI inflates (and decodes) a notification asynchronously AFTER it is posted; the dump keeps
# only the post time. The render time is modelled as the window [post, post + 1 s] (the
# detector centres such windows); main1 references show the decode 0.43-0.81 s after the post.
NOTIF_RENDER_RES_NS = 1_000_000_000
USAGE_RES_NS = 1_000_000_000

LOGCAT_RE = re.compile(r"^\s*(\d+)\.(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+(.+?)\s*: (.*)$")

# (stage, tag regex, message regex, detail extractor-name, note) -- lines verified on this build
LOGCAT_RULES = [
    ("DECODER_INIT", r"^CCodec$", r"^allocate\((?P<component>[^)]+)\)", "codec allocate"),
    ("DECODER_INIT", r"^CCodec$", r"^Created component \[(?P<component>[^\]]+)\]", "codec component created"),
    ("DECODED", r"^CCodecBuffers$", r"^\[(?P<component>[^#\]]+)#\d+:[^\]]*Output\] updating image-data",
     "codec output buffer format set (first decoded frame metadata)"),
    ("THUMBNAIL", r"^MetadataRetrieverClient$", r"failed to extract an album art", "album-art extraction attempted (failed)"),
    ("THUMBNAIL", r"^MediaMetadataRetrieverJNI$", r"getEmbeddedPicture", "embedded picture extraction attempted"),
    ("THUMBNAIL", r"^MediaMetadataRetrieverJNI$", r"getFrameAtTime", "frame extraction (JNI)"),
    ("INDEXED", r"^PickerSyncController$", r"^Saving next page token: (?P<token_ms>\d+)\|(?P<media_id>\d+)",
     "MediaProvider picker sync saw a new MediaStore row"),
    ("PARSED", r"^(skia|BitmapFactory|ImageDecoder)$", r"(?i)decoder|decode|failed to create image",
     "Skia / BitmapFactory / ImageDecoder diagnostic"),
    ("DECODED", r"^(Glide|DecodeJob|Engine)$", r"(?i)decoded|finished|load", "Glide (only when verbose logging on)"),
]
_RULES = [(s, re.compile(t), re.compile(m), note) for s, t, m, note in LOGCAT_RULES]


def _is_media(path: str, local: str | None) -> bool:
    if MEDIA_EXT.search(path):
        return True
    if local and os.path.exists(local):
        try:
            with open(local, "rb") as f:
                h = f.read(16)
            return h.startswith(MAGICS) or h[4:8] == b"ftyp"
        except OSError:
            return False
    return False


def _cutoff(trial_dir: str, lookback_s: float) -> int | None:
    for name in ("anchor_pre.json",):
        p = os.path.join(trial_dir, name)
        if os.path.exists(p):
            with open(p) as f:
                return int(json.load(f)["realtime_ns"]) - int(lookback_s * 1e9)
    p = os.path.join(trial_dir, "artifacts", "collect_meta.json")
    if os.path.exists(p):
        with open(p) as f:
            t = json.load(f).get("t_start_realtime_ns")
            if t:
                return int(t) - int(lookback_s * 1e9)
    return None


class _Ids:
    def __init__(self):
        self.n = {}

    def __call__(self, src):
        self.n[src] = self.n.get(src, 0) + 1
        return f"{src}:{self.n[src]}"


# ---------------------------------------------------------------------------- fs
def _fs(adir, cutoff, profile, oid):
    out, all_cands, per_source = [], [], []
    srcs = [("fs_shared.txt", "fs")]
    if profile == "fullfs":
        srcs.append(("fs_private.txt", "appdata"))
    for fname, source in srcs:
        p = os.path.join(adir, fname)
        if not os.path.exists(p):
            continue
        with open(p, errors="replace") as f:
            rows = parse_stat_listing(f.read())
        cands = []
        for r in rows:
            if r["type"] != "regular file" or not r["ctime_ns"]:
                continue
            path = r["path"]
            if path.endswith((".tmp", ".part", ".nomedia", ".database_uuid")):
                continue
            mt, ct = r["mtime_ns"], r["ctime_ns"]
            if cutoff is not None and max(mt or 0, ct) < cutoff:
                continue
            local = os.path.join(adir, "files", path.lstrip("/"))
            local = local if os.path.exists(local) else None
            if not _is_media(path, local):
                continue
            cands.append((r, path, local))
        all_cands.extend(cands)
        per_source.append((source, cands))
    peers = _content_peers([c[2] for c in all_cands if c[2]])
    for source, cands in per_source:
        for r, path, local in cands:
            mt, ct = r["mtime_ns"], r["ctime_ns"]
            if local:
                origs = [q for q in peers.get(local, []) if not DERIV_PATH_RE.search(q)
                         and (app_rule(q) or ("",))[0] not in ("derivative", "app_ui")]
                verdict, why = classify(local, path, origs)
            else:
                rule = app_rule(path)
                verdict, why = (rule if rule else (("derivative", "thumbnail path")
                                                   if DERIV_PATH_RE.search(path) else ("unknown", "not pulled")))
            if verdict == "app_ui":  # app UI images (avatars, shortcut icons): not media items
                continue
            is_thumb = verdict == "derivative"
            # arrival time: mtime if it lies inside the window (written on device), else ctime
            # (adb push / some downloaders preserve the sender's mtime; ctime cannot be set by userspace)
            if mt is not None and (cutoff is None or mt >= cutoff) and mt <= ct:
                t, tf = mt, "mtime"
            else:
                t, tf = ct, "ctime"
            m = NONCE_RE.search(os.path.basename(path))
            det = {"mtime_ns": mt, "ctime_ns": ct, "atime_ns": r["atime_ns"], "size": r["size"],
                   "inode": r["inode"], "file_uid": r["uid"], "t_field": tf,
                   "copy_verdict": verdict, "copy_reason": why}
            if local and sniff_kind(local) in IMAGE_KINDS:
                dims = image_dims(local)
                if dims:
                    det["width"], det["height"] = dims
            pkg = None
            pm = re.search(r"/(?:data/data|data/user/\d+|Android/(?:data|media))/([^/]+)/", path)
            if pm:
                pkg = pm.group(1)
            if is_thumb:
                mid = re.match(r"^(\d+)\.jpg$", os.path.basename(path))
                if mid and "/.thumbnails/" in path:
                    det["media_id"] = mid.group(1)
                    det["thumb_kind"] = "mediaprovider"
                else:
                    det["thumb_kind"] = "app_cache"
            out.append(Observation(obs_id=oid(source), source=source,
                                   stage="THUMBNAIL" if is_thumb else "DELIVERED", clock_domain="FS",
                                   t_raw_ns=t, t_res_ns=FS_RES_NS,
                                   artifact_path=os.path.relpath(local, os.path.dirname(adir)) if local else None,
                                   device_path=path, item_hint=m.group(0) if m else None,
                                   package=pkg, uid=r["uid"], detail=det))
    return out


def _content_peers(locals_, max_dist: int = 8) -> dict:
    """Investigator-side originals for copy/derivative checks: other pulled images that look the
    same (perceptual hash distance <= max_dist, aspect ratio within 5 %). No nonce is used."""
    try:
        from pc2.corpus.decode import phash, phash_distance
    except Exception:  # noqa: BLE001
        return {}
    info = {}
    for lp in locals_:
        if sniff_kind(lp) in IMAGE_KINDS:
            try:
                h, d = phash(lp), image_dims(lp)
            except Exception:  # noqa: BLE001
                continue
            if h and d:
                info[lp] = (h, d[0] / max(d[1], 1))
    out = {}
    for a, (ha, ra) in info.items():
        out[a] = [b for b, (hb, rb) in info.items()
                  if b != a and abs(ra - rb) <= 0.05 * ra and phash_distance(ha, hb) <= max_dist]
    return out


# ---------------------------------------------------------------------------- mediastore
def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _shared_stat(adir):
    """path -> stat row of shared storage (fs_shared.txt), for the re-index check."""
    p = os.path.join(adir, "fs_shared.txt")
    if not os.path.exists(p):
        return {}
    with open(p, errors="replace") as f:
        return {r["path"]: r for r in parse_stat_listing(f.read()) if r["type"] == "regular file"}


def _norm_shared(path):
    for a in ("/sdcard/", "/storage/self/primary/", "/data/media/0/"):
        if path and path.startswith(a):
            return "/storage/emulated/0/" + path[len(a):]
    return path


def _reindexed(rows, stat, cutoff):
    """MediaStore rows re-indexed inside the window although their date_added is old (a file
    re-written at a path that still had a row: MediaProvider updates the row, keeps date_added
    and bumps generation_modified). Evidence, all from artifacts:
      * G_start = the highest generation (added or modified) among old rows whose file is
        untouched in the window (fs ctime < cutoff): every generation assigned later is in-window;
      * the row: date_added < cutoff, generation_modified > G_start, and its file has fs
        ctime >= cutoff (written in the window).
    No artifact records WHEN the re-index happened (date_modified is the file mtime, which adb
    push / downloaders copy from the source), so callers emit these with time_unknown=True.
    Returns ({_id: row}, G_start) or ({}, None) when G_start cannot be established."""
    if cutoff is None or not stat:
        return {}, None
    old = [r for r in rows if _int(r.get("date_added")) is not None
           and _int(r["date_added"]) * 10**9 < cutoff - MS_RES_NS]
    untouched, touched = [], []
    for r in old:
        st = stat.get(_norm_shared(r.get("_data") or ""))
        if st is None or not st.get("ctime_ns"):
            continue
        (touched if st["ctime_ns"] >= cutoff else untouched).append((r, st))
    gens = [g for r, _ in untouched for g in (_int(r.get("generation_added")), _int(r.get("generation_modified")))
            if g is not None]
    if not gens:
        return {}, None
    g0 = max(gens)
    out = {}
    for r, st in touched:
        gm = _int(r.get("generation_modified"))
        if gm is not None and gm > g0:
            out[r.get("_id")] = (r, st)
    return out, g0


def _mediastore(adir, cutoff, oid):
    p = os.path.join(adir, "mediastore.json")
    if not os.path.exists(p):
        return []
    with open(p) as f:
        ms = json.load(f)
    all_rows, ids = [], set()
    for coll in ("images", "video", "audio", "files"):
        for r in ms.get(coll, {}).get("rows", []):
            if r.get("_id") not in ids:
                ids.add(r.get("_id"))
                all_rows.append(r)
    reidx, g0 = _reindexed(all_rows, _shared_stat(adir), cutoff)
    seen, out = set(), []
    # 'files' is the superset; prefer the typed collection when the row appears there
    for coll in ("images", "video", "audio", "files"):
        for r in ms.get(coll, {}).get("rows", []):
            rid = r.get("_id")
            if rid in seen:
                continue
            da = _int(r.get("date_added"))
            if da is None:
                continue
            t = da * 10**9
            re_st = None
            if cutoff is not None and t < cutoff - MS_RES_NS:
                if rid not in reidx:
                    continue
                re_st = reidx[rid][1]
            mt = (r.get("mime_type") or "")
            if coll == "files" and not mt.startswith(("image/", "video/", "audio/")) and \
                    not MEDIA_EXT.search(r.get("_data") or ""):
                continue
            seen.add(rid)
            name = r.get("_display_name") or os.path.basename(r.get("_data") or "")
            m = NONCE_RE.search(name or "") or NONCE_RE.search(r.get("_data") or "")
            det = {"collection": coll, "media_id": rid, "mime_type": r.get("mime_type"),
                   "generation_added": _int(r.get("generation_added")),
                   "generation_modified": _int(r.get("generation_modified")),
                   "date_modified_s": _int(r.get("date_modified")), "datetaken_ms": _int(r.get("datetaken")),
                   "is_pending": _int(r.get("is_pending")), "size": _int(r.get("_size")),
                   "owner_package_name": r.get("owner_package_name"),
                   "relative_path": r.get("relative_path")}
            common = dict(source="mediastore", clock_domain="REALTIME", t_raw_ns=t, t_res_ns=MS_RES_NS,
                          device_path=r.get("_data"), item_hint=m.group(0) if m else None,
                          package=r.get("owner_package_name"))
            if re_st is not None:
                # re-index: no artifact holds its time. t_raw is the file's fs ctime, a LOWER
                # BOUND kept only for ordering; detail.time_unknown makes the detector/scorer
                # treat the row as presence-only evidence.
                det.update(reindexed=True, time_unknown=True, g_start=g0,
                           t_raw_is="lower_bound:fs_ctime", date_added_s=da)
                common.update(clock_domain="FS", t_raw_ns=int(re_st["ctime_ns"]), t_res_ns=FS_RES_NS)
            out.append(Observation(obs_id=oid("mediastore"), stage="INDEXED", detail=det, **common))
            w, h, dur = _int(r.get("width")), _int(r.get("height")), _int(r.get("duration"))
            if (w and h) or dur:
                det2 = dict(det, width=w, height=h, duration_ms=dur,
                            note="metadata extraction has no own timestamp; t = date_added")
                out.append(Observation(obs_id=oid("mediastore"), stage="METADATA", detail=det2, **common))
    return out


# ---------------------------------------------------------------------------- logcat
def _logcat(adir, cutoff, oid):
    p = os.path.join(adir, "logcat.txt")
    if not os.path.exists(p):
        return []
    out = []
    with open(p, errors="replace") as f:
        for line in f:
            m = LOGCAT_RE.match(line)
            if not m:
                continue
            tag, msg = m.group(7).strip(), m.group(8)
            for stage, trx, mrx, note in _RULES:
                if not trx.search(tag):
                    continue
                mm = mrx.search(msg)
                if not mm:
                    continue
                t = int(m.group(1)) * 10**9 + int(m.group(2).ljust(9, "0")[:9])
                if cutoff is not None and t < cutoff:
                    break
                uid = m.group(3)
                det = {"tag": tag, "msg": msg[:300], "rule": note, "level": m.group(6),
                       "tid": int(m.group(5))}
                det.update({k: v for k, v in mm.groupdict().items() if v is not None})
                hint = NONCE_RE.search(msg)
                out.append(Observation(obs_id=oid("logcat"), source="logcat", stage=stage,
                                       clock_domain="REALTIME", t_raw_ns=t, t_res_ns=LOGCAT_RES_NS,
                                       pid=int(m.group(4)), uid=int(uid) if uid.isdigit() else None,
                                       item_hint=hint.group(0) if hint else None,
                                       detail=dict(det, uid_name=None if uid.isdigit() else uid)))
                break
    return out


# ---------------------------------------------------------------------------- notification
REC_RE = re.compile(r"^\s{4}NotificationRecord\(0x[0-9a-f]+: pkg=(\S+) user=\S+ id=(-?\d+) tag=(\S*) .*?key=(\S+?):")
MSG_RE = re.compile(r"^\s*\[\d+\] Bundle\[\{(?P<body>.*)\}\]\s*$", re.M)
# Messenger FileProvider content URIs -> the app-private file they serve (verified against the
# fs_private listings: Element cache-path "downloads", Conversations files/attachments).
PROVIDER_MAP = [
    (re.compile(r"^content://im\.vector\.app\.mx-sdk\.fileprovider/downloads/(.+)$"),
     "/data/data/im.vector.app/cache/{0}"),
    (re.compile(r"^content://eu\.siacs\.conversations\.files/attachments/(.+)$"),
     "/data/data/eu.siacs.conversations/files/attachments/{0}"),
]
SYSTEMUI = "com.android.systemui"


def provider_path(uri):
    """Map a messenger content:// URI to the app-private path it serves (None if unknown)."""
    from urllib.parse import unquote
    for rx, fmt in PROVIDER_MAP:
        m = rx.match(uri or "")
        if m:
            return fmt.format(unquote(m.group(1)))
    return None


def _messages(block):
    """MessagingStyle messages of one record: [{uri, type, time_ms}] (only those with a uri)."""
    out = []
    for m in MSG_RE.finditer(block):
        body = m.group("body")
        u = re.search(r"(?:^|, )uri=(content://[^,\s}]+)", body)
        if not u:
            continue
        ty = re.search(r"(?:^|, )type=([^,\s}]*)", body)
        tm = re.search(r"(?:^|, )time=(\d+)", body)
        out.append({"uri": u.group(1), "type": ty.group(1) if ty else None,
                    "time_ms": int(tm.group(1)) if tm else None})
    return out


def _notification(adir, cutoff, oid):
    p = os.path.join(adir, "notification.txt")
    if not os.path.exists(p):
        return []
    with open(p, errors="replace") as f:
        text = f.read()
    out = []
    blocks = re.split(r"(?m)^(?=\s{4}NotificationRecord\()", text)
    for b in blocks:
        m = REC_RE.match(b)
        if not m:
            continue
        ct = re.search(r"mCreationTimeMs=(\d+)", b)
        if not ct:
            continue
        t = int(ct.group(1)) * 10**6
        upd = re.search(r"mUpdateTimeMs=(\d+)", b)
        upd_ms = int(upd.group(1)) if upd else None
        t_field = "mCreationTimeMs"
        if cutoff is not None and t < cutoff:
            # a record created earlier (an ongoing conversation) and re-posted inside the window:
            # mUpdateTimeMs is that post (Conversations appends the new message to the record)
            if upd_ms is None or upd_ms * 10**6 < cutoff:
                continue
            t, t_field = upd_ms * 10**6, "mUpdateTimeMs"
        pic = re.search(r"android\.picture=(Bitmap \([^)]*\)|Icon \(.*?\))\s*$", b, re.M)
        pic_icon = re.search(r"android\.pictureIcon=(Icon.*)$", b, re.M)
        large = re.search(r"android\.largeIcon(?:\.big)?=(Icon \(.*\)|Bitmap \([^)]*\))\s*$", b, re.M)
        msgs = re.search(r"android\.messages=", b)
        # MessagingStyle image messages: SystemUI loads and renders the image behind the uri
        msg_imgs = [x for x in _messages(b) if (x["type"] or "").startswith("image/")
                    and (cutoff is None or x["time_ms"] is None or x["time_ms"] * 10**6 >= cutoff)]
        has_pic = bool(pic) or bool(pic_icon and "null" not in pic_icon.group(1)) or bool(msg_imgs)
        if not (has_pic or large):
            continue
        el = re.search(r"posttimeElapsedMs=(\d+)", b)
        title = re.search(r"android\.title=String \((.*)\)\s*$", b, re.M)
        uid = re.search(r"^\s+uid=(\d+)", b, re.M)
        det = {"key": m.group(4), "id": int(m.group(2)), "tag": m.group(3) or None,
               "has_picture": has_pic, "picture": pic.group(1) if pic else None,
               "has_large_icon": bool(large), "large_icon": large.group(1)[:80] if large else None,
               "has_messages": bool(msgs), "title": title.group(1)[:120] if title else None,
               "posttime_elapsed_ms": int(el.group(1)) if el else None,
               "template": (re.search(r"android\.template=String \((.*)\)", b) or [None, None])[1],
               "t_field": t_field}
        if msg_imgs:
            det["picture_source"] = "messages_uri" if not (pic or pic_icon) else "picture+messages_uri"
            det["message_uris"] = [x["uri"] for x in msg_imgs][:10]
        out.append(Observation(obs_id=oid("notification"), source="notification", stage="NOTIFIED",
                               clock_domain="REALTIME", t_raw_ns=t, t_res_ns=NOTIF_RES_NS,
                               package=m.group(1), uid=int(uid.group(1)) if uid else None, detail=det))
        seen_uri = set()
        for x in msg_imgs:
            if x["uri"] in seen_uri:
                continue
            seen_uri.add(x["uri"])
            # post time: the record's creation, or for a message newer than the record the last
            # update (the only later post time the dump keeps; an upper bound for that render)
            t_ms, tf = t // 10**6, t_field
            if x["time_ms"] is not None and upd_ms is not None and x["time_ms"] > t_ms:
                t_ms, tf = upd_ms, "mUpdateTimeMs"
            dp = provider_path(x["uri"])
            hint = NONCE_RE.search(x["uri"])
            out.append(Observation(
                obs_id=oid("notification"), source="notification", stage="DECODED",
                clock_domain="REALTIME", t_raw_ns=t_ms * 10**6, t_res_ns=NOTIF_RENDER_RES_NS,
                device_path=dp, item_hint=hint.group(0) if hint else None,
                process=SYSTEMUI, package=SYSTEMUI,
                detail={"render_context": "notification", "uri": x["uri"], "mime": x["type"],
                        "message_time_ms": x["time_ms"], "poster_package": m.group(1),
                        "key": m.group(4), "t_field": tf, "provider_path_mapped": dp is not None,
                        "t_is": "post time; the render follows within t_res",
                        "rule": "MessagingStyle image message rendered by SystemUI"}))
    return out


# ---------------------------------------------------------------------------- usagestats
def _usagestats(adir, cutoff, oid):
    p = os.path.join(adir, "usagestats.txt")
    mp = os.path.join(adir, "collect_meta.json")
    if not os.path.exists(p) or not os.path.exists(mp):
        return []
    with open(mp) as f:
        tz = json.load(f).get("tz_offset") or "+0000"
    sign = 1 if tz[0] == "+" else -1
    off = sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
    seen, out = set(), []
    rx = re.compile(r'time="(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)" type=NOTIFICATION_INTERRUPTION '
                    r'package=(\S+) channelId=(\S+)')
    with open(p, errors="replace") as f:
        for line in f:
            m = rx.search(line)
            if not m:
                continue
            key = m.groups()
            if key in seen:
                continue
            seen.add(key)
            y, mo, d, hh, mi, ss = (int(x) for x in m.groups()[:6])
            t = (calendar.timegm((y, mo, d, hh, mi, ss)) - off) * 10**9
            if cutoff is not None and t < cutoff - USAGE_RES_NS:
                continue
            out.append(Observation(obs_id=oid("usagestats"), source="usagestats", stage="NOTIFIED",
                                   clock_domain="REALTIME", t_raw_ns=t, t_res_ns=USAGE_RES_NS,
                                   package=m.group(7),
                                   detail={"event": "NOTIFICATION_INTERRUPTION", "channel": m.group(8),
                                           "picture_unknown": True, "tz_offset": tz}))
    return out


def parse(trial_dir: str, profile: str = "fullfs", lookback_s: float = 5.0) -> list:
    adir = os.path.join(trial_dir, "artifacts")
    cutoff = _cutoff(trial_dir, lookback_s)
    oid = _Ids()
    obs = []
    obs += _fs(adir, cutoff, profile, oid)
    obs += _mediastore(adir, cutoff, oid)
    obs += _logcat(adir, cutoff, oid)
    obs += _notification(adir, cutoff, oid)
    obs += _usagestats(adir, cutoff, oid)
    obs.sort(key=lambda o: (o.t_raw_ns, o.obs_id))
    dump_jsonl(os.path.join(trial_dir, "observations.jsonl"), obs)
    return obs
