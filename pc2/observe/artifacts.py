"""INVESTIGATOR plane: collect what a forensic examiner can recover after the fact.

collect(dev, trial_dir, packages, private_paths, profile) writes trial_dir/artifacts/:
  logcat.txt            logcat -d -b main,system,events,crash -v epoch -v usec -v uid -v printable
  mediastore_<c>.txt    raw `content query` output per collection (+ mediastore.json parsed)
  fs_shared.txt         stat listing of shared storage (ns times)        [stock + fullfs]
  fs_private.txt        stat listing of private_paths (root extraction)  [fullfs only]
  files/<device path>   new/changed regular files since t_start (size/count capped)
  notification.txt      dumpsys notification --noredact
  usagestats.txt        dumpsys usagestats
  collect_meta.json     what was collected, profile, caps, device timezone, errors

No kernel tracing, no reference/ data, nothing the scorer owns. fs times come from toybox
`stat -c` (%x atime, %y mtime, %z ctime; toybox labels %z "creation" but prints st_ctime),
printed with nanoseconds and the device UTC offset.
"""
from __future__ import annotations

import io
import json
import os
import re
import tarfile
import time

from pc2.common.device import Device

SHARED_ROOT = "/storage/emulated/0"
# Stock (non-root) shell cannot read these on Android 11+; exclude from the stock profile.
STOCK_EXCLUDE = ("/storage/emulated/0/Android/data", "/storage/emulated/0/Android/obb")

MS_COLUMNS = ["_id", "_data", "_display_name", "mime_type", "_size", "width", "height",
              "duration", "date_added", "date_modified", "datetaken", "generation_added",
              "generation_modified", "owner_package_name", "relative_path", "is_pending",
              "is_download", "media_type"]
MS_COLLECTIONS = {
    "images": "content://media/external/images/media",
    "video": "content://media/external/video/media",
    "audio": "content://media/external/audio/media",
    "files": "content://media/external/file",
}
STAT_FMT = "%n|%F|%s|%i|%u|%g|%x|%y|%z"
SKIP_PULL_RE = re.compile(r"\.(db-wal|db-shm|db-journal|so|apk|dex|odex|vdex|art|prof)$|/code_cache/")


def _write(path, text):
    with open(path, "w", encoding="utf-8", errors="replace") as f:
        f.write(text)


def parse_content_rows(text: str, cols) -> list[dict]:
    """`content query` prints `Row: N k=v, k=v`; values may contain ', ' so split only
    on ', <known column>='."""
    rx = re.compile(r", (?=(?:%s)=)" % "|".join(re.escape(c) for c in cols))
    rows = []
    for line in text.splitlines():
        m = re.match(r"^Row: \d+ (.*)$", line)
        if not m:
            continue
        d = {}
        for part in rx.split(m.group(1)):
            k, _, v = part.partition("=")
            d[k] = None if v == "NULL" else v
        rows.append(d)
    return rows


def _query_collection(dev: Device, uri: str):
    cols = list(MS_COLUMNS)
    for _ in range(len(MS_COLUMNS)):
        out = dev.sh(f"content query --uri {uri} --projection {':'.join(cols)}", timeout=120)
        m = re.search(r"no such column: (\w+)", out)
        if m and m.group(1) in cols:
            cols.remove(m.group(1))
            continue
        return out, cols
    return out, cols


def _stat_listing(dev: Device, roots, excludes=()) -> str:
    prune = " ".join(f"-path '{e}' -prune -o" for e in excludes)
    parts = []
    for r in roots:
        parts.append(f"find '{r}' {prune} -exec stat -c '{STAT_FMT}' {{}} + 2>/dev/null")
    return dev.sh("; ".join(parts), timeout=600)


TIME_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))? ([+-])(\d\d)(\d\d)$")


def parse_stat_time(s: str):
    """'2026-11-24 19:48:44.880000045 +0600' -> UTC epoch ns (REALTIME domain)."""
    import calendar
    m = TIME_RE.match(s.strip())
    if not m:
        return None
    y, mo, d, hh, mi, ss = (int(m.group(i)) for i in range(1, 7))
    frac = int((m.group(7) or "0").ljust(9, "0"))
    off = (int(m.group(9)) * 3600 + int(m.group(10)) * 60) * (1 if m.group(8) == "+" else -1)
    return (calendar.timegm((y, mo, d, hh, mi, ss)) - off) * 10**9 + frac


def parse_stat_listing(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        parts = line.rsplit("|", 8)
        if len(parts) != 9:
            continue
        name, ftype, size, ino, uid, gid, at, mt, ct = parts
        out.append({"path": name, "type": ftype, "size": int(size) if size.isdigit() else None,
                    "inode": int(ino) if ino.isdigit() else None,
                    "uid": int(uid) if uid.isdigit() else None,
                    "atime_ns": parse_stat_time(at), "mtime_ns": parse_stat_time(mt),
                    "ctime_ns": parse_stat_time(ct), "raw_mtime": mt, "raw_ctime": ct})
    return out


def _pull_files(dev: Device, paths, dest: str) -> dict:
    if not paths:
        return {"pulled": 0}
    lst = os.path.join(dest, ".pull_list")
    os.makedirs(dest, exist_ok=True)
    with open(lst, "w") as f:
        f.write("\n".join(p.lstrip("/") for p in paths) + "\n")
    dev.push(lst, "/data/local/tmp/pc_art_pull")
    os.remove(lst)
    blob = dev.adb("exec-out", "cd / && tar -cf - -T /data/local/tmp/pc_art_pull 2>/dev/null",
                   text=False, timeout=900)
    dev.sh("rm -f /data/local/tmp/pc_art_pull")
    n, err = 0, None
    try:
        with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
            members = [m for m in tf.getmembers() if m.isfile()]
            tf.extractall(dest, members=members, filter="data")
            n = len(members)
    except Exception as e:  # noqa: BLE001
        err = str(e)
    return {"pulled": n, "requested": len(paths), "error": err}


def _t_start(trial_dir: str, t_start_realtime_ns):
    if t_start_realtime_ns:
        return int(t_start_realtime_ns)
    p = os.path.join(trial_dir, "anchor_pre.json")
    if os.path.exists(p):
        with open(p) as f:
            return int(json.load(f)["realtime_ns"])
    return None


def collect(dev: Device, trial_dir: str, packages=(), private_paths=(), profile: str = "fullfs",
            *, t_start_realtime_ns: int | None = None, max_file_bytes: int = 20 << 20,
            max_files: int = 400, slack_s: float = 2.0) -> dict:
    assert profile in ("stock", "fullfs"), profile
    adir = os.path.join(trial_dir, "artifacts")
    os.makedirs(adir, exist_ok=True)
    meta = {"profile": profile, "packages": list(packages), "private_paths": list(private_paths),
            "collected_at_realtime_ns": dev.realtime_ns_now(), "errors": [],
            "tz_offset": dev.sh("date +%z").strip(), "timezone": dev.sh("getprop persist.sys.timezone").strip()}
    t0 = _t_start(trial_dir, t_start_realtime_ns)
    meta["t_start_realtime_ns"] = t0

    # ---------------------------------------------------------------- logcat
    try:
        lc = dev.adb("exec-out", "logcat -d -b main,system,events,crash -v epoch -v usec -v uid -v printable",
                     timeout=300)
        _write(os.path.join(adir, "logcat.txt"), lc)
        meta["logcat_lines"] = lc.count("\n")
    except Exception as e:  # noqa: BLE001
        meta["errors"].append(f"logcat: {e}")

    # ---------------------------------------------------------------- MediaStore
    ms = {}
    for name, uri in MS_COLLECTIONS.items():
        try:
            out, cols = _query_collection(dev, uri)
            _write(os.path.join(adir, f"mediastore_{name}.txt"), out)
            ms[name] = {"uri": uri, "columns": cols, "rows": parse_content_rows(out, cols)}
        except Exception as e:  # noqa: BLE001
            meta["errors"].append(f"mediastore {name}: {e}")
    with open(os.path.join(adir, "mediastore.json"), "w") as f:
        json.dump(ms, f, indent=1)

    # ---------------------------------------------------------------- fs listings
    listings = {}
    shared_txt = _stat_listing(dev, [SHARED_ROOT], STOCK_EXCLUDE if profile == "stock" else ())
    _write(os.path.join(adir, "fs_shared.txt"), shared_txt)
    listings["fs_shared"] = parse_stat_listing(shared_txt)
    if profile == "fullfs" and private_paths:
        priv = [p for p in private_paths if not p.startswith(("/sdcard", SHARED_ROOT))]
        priv_txt = _stat_listing(dev, priv)
        _write(os.path.join(adir, "fs_private.txt"), priv_txt)
        listings["fs_private"] = parse_stat_listing(priv_txt)

    # ---------------------------------------------------------------- new/changed files
    cand = []
    if t0 is not None:
        thr = t0 - int(slack_s * 1e9)
        for src, rows in listings.items():
            for r in rows:
                if r["type"] != "regular file" or not r["size"] or r["size"] > max_file_bytes:
                    continue
                if SKIP_PULL_RE.search(r["path"]):
                    continue
                if max(r["mtime_ns"] or 0, r["ctime_ns"] or 0) >= thr:
                    cand.append(r["path"])
    cand = sorted(set(cand))
    meta["files_candidates"] = len(cand)
    meta["files_truncated"] = len(cand) > max_files
    meta["files"] = _pull_files(dev, cand[:max_files], os.path.join(adir, "files"))

    # ---------------------------------------------------------------- dumpsys
    for name, cmd in (("notification", "dumpsys notification --noredact"),
                      ("usagestats", "dumpsys usagestats")):
        try:
            _write(os.path.join(adir, f"{name}.txt"), dev.adb("exec-out", cmd, timeout=300))
        except Exception as e:  # noqa: BLE001
            meta["errors"].append(f"{name}: {e}")

    meta["thumbnail_dirs"] = sorted({os.path.dirname(r["path"]) for r in listings["fs_shared"]
                                     if "/.thumbnails/" in r["path"] + "/"})
    with open(os.path.join(adir, "collect_meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    return meta
