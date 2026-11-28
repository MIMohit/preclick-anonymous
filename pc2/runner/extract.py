"""Device extraction for the ALEAPP practitioner baseline, plus ALEAPP -> Observation glue.

Profiles
  fullfs  as root, `tar` streamed over `adb exec-out` (nothing is written on the device):
          /data/data, /data/user_de, /data/media/0, /data/system, /data/system_ce/0,
          /data/system_de/0 and the relevant /data/misc dirs (FULL_ROOTS), minus EXCLUDES
          (code caches, package/dex/apk artefacts, OBB, huge caches). The stream is cut at
          --cap-gb (the manifest then says truncated=true).
  stock   what a non-root logical acquisition can get: `adb pull` of shared storage as the
          shell user would see it (/sdcard minus Android/data and Android/obb), dumpsys outputs
          (notification --noredact, usagestats, package, activity, media), MediaStore `content
          query` dumps and, unless --no-bugreport, an `adb bugreport` zip. Packed into a tar
          with the same layout ALEAPP expects for a folder input.
Output: runs/<run>/extraction/<label>.tar and <label>.manifest.json (sha256 of the tar,
per-member size + sha256 for members <= 64 MiB, roots, excludes, profile, device props).

Glue: `aleapp_observations(tar, out_dir)` runs pc2.analysis.aleapp_baseline on the tar and
maps its events to Observation rows (source "aleapp:<artifact type>") the scorer can compare
with ours. Stage mapping (ALEAPP_STAGE_MAP; everything else -> stage None, kept but not scored):
  Emulated Storage Metadata - Images/Videos/Audio/Files/Downloads   INDEXED (Date Added)
      ... and the same row with width/height or duration > 0          METADATA
  Native Downloads (downloads.db)                                     DELIVERED
  Image Manager Cache (Glide disk cache of any app)                   THUMBNAIL
  *Thumb* artifacts (vlcThumbs, torThumbs, ...)                       THUMBNAIL
  Android Notification History                                       NOTIFIED
  Usage Stats rows whose event type is NOTIFICATION_INTERRUPTION      NOTIFIED
  Recent Activity / task snapshots, app-usage, settings, accounts     None (not a pre-interaction stage)
ALEAPP timestamps are UTC with the artifact's own resolution: t_res = 1 s unless the value
carries a fraction (then 1 ms). clock_domain REALTIME. artifact_path points to the member
extracted from the tar when ALEAPP reports a path inside the extraction (content binding).

Usage:
  python -m pc2.runner.extract --serial emulator-5554 --run main1 --label after_main --profile fullfs
  python -m pc2.runner.extract --serial emulator-5554 --run main1 --label after_main_stock --profile stock
  python -m pc2.runner.extract --aleapp runs/main1/extraction/after_main.tar [--out DIR]
  python -m pc2.runner.extract --dry-run --run _tmp/extract_dry
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import time

from pc2.common.device import ADB, Device
from pc2.common.schema import Observation, dump_jsonl

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

FULL_ROOTS = ["data/data", "data/user_de", "data/media/0", "data/system", "data/system_ce/0",
              "data/system_de/0", "data/misc/user/0", "data/misc_ce/0", "data/misc_de/0"]
EXCLUDES = ["*/code_cache/*", "*/app_webview/*", "*/cache/WebView/*", "*/oat/*", "*.odex", "*.vdex",
            "*.apk", "*.dex", "*.prof", "data/media/0/Android/obb/*", "data/system/package_cache/*",
            "data/system/dropbox/*", "data/data/com.google.android.gms/app_chimera/*",
            "data/data/com.google.android.gms/files/*", "data/data/com.android.chrome/app_chrome/*",
            "*/no_backup/*.tmp", "data/data/*/lib/*", "*/cache/exoplayer/*"]
STOCK_EXCLUDE = ("Android/data", "Android/obb")
DUMPSYS = ["notification --noredact", "usagestats", "package", "activity", "media.extractor",
           "media.player", "media_session"]
MEDIASTORE = {"images": "content://media/external/images/media", "video": "content://media/external/video/media",
              "audio": "content://media/external/audio/media", "files": "content://media/external/file",
              "downloads": "content://media/external/downloads"}


def _run_dir(run: str) -> str:
    return run if os.path.isabs(run) or run.startswith("runs/") else os.path.join(REPO, "runs", run)


def _sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def manifest_of(tar_path: str, member_hash_max: int = 64 << 20) -> dict:
    members, total = [], 0
    with tarfile.open(tar_path, errors="replace") as tf:
        try:
            for m in tf:
                if not m.isfile():
                    continue
                ent = {"path": m.name, "size": m.size, "mtime": m.mtime}
                if m.size <= member_hash_max:
                    f = tf.extractfile(m)
                    ent["sha256"] = hashlib.sha256(f.read()).hexdigest() if f else None
                members.append(ent)
                total += m.size
        except (tarfile.ReadError, EOFError) as e:  # truncated stream
            members.append({"error": f"truncated: {e}"})
    return {"tar_sha256": _sha256_file(tar_path), "tar_bytes": os.path.getsize(tar_path),
            "n_files": sum(1 for m in members if "path" in m), "payload_bytes": total, "members": members}


# ============================================================================ fullfs
def extract_fullfs(dev: Device, out_tar: str, *, roots=FULL_ROOTS, excludes=EXCLUDES,
                   cap_gb: float = 6.0, extra_roots=()) -> dict:
    roots = list(roots) + list(extra_roots)
    present = [r for r in roots if dev.sh(f"[ -e /{r} ] && echo y").strip() == "y"]
    du = dev.sh("du -sk " + " ".join(f"/{r}" for r in present) + " 2>/dev/null", timeout=600)
    ex = " ".join(f"--exclude='{e}'" for e in excludes)
    cmd = f"cd / && tar -cf - {ex} {' '.join(present)} 2>/dev/null"
    cap = int(cap_gb * (1 << 30))
    os.makedirs(os.path.dirname(out_tar), exist_ok=True)
    t0 = time.time()
    written, truncated = 0, False
    with open(out_tar, "wb") as f:
        p = subprocess.Popen(["nice", "-n", "10", ADB, "-s", dev.serial, "exec-out", cmd],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        while True:
            b = p.stdout.read(1 << 20)
            if not b:
                break
            if written + len(b) > cap:
                f.write(b[: cap - written])
                written = cap
                truncated = True
                p.kill()
                break
            f.write(b)
            written += len(b)
        p.wait()
    return {"profile": "fullfs", "roots": present, "excludes": list(excludes), "du_kb": du.strip().splitlines(),
            "cap_bytes": cap, "truncated": truncated, "seconds": round(time.time() - t0, 1), "command": cmd}


# ============================================================================ stock (logical)
def extract_stock(dev: Device, out_tar: str, *, bugreport: bool = True) -> dict:
    """Non-root logical acquisition. Files are pulled as they appear to the shell user
    (Android/data + Android/obb are not readable by shell on Android 11+, so excluded)."""
    work = out_tar[:-4] + "_stock"
    if os.path.isdir(work):
        shutil.rmtree(work)
    os.makedirs(work)
    info = {"profile": "stock", "errors": []}
    sd = os.path.join(work, "sdcard")
    entries = [e for e in dev.sh("ls -A /sdcard/").split() if e]
    for e in entries:
        if e == "Android":
            for sub in dev.sh("ls -A /sdcard/Android/").split():
                if sub not in ("data", "obb"):
                    dev.pull(f"/sdcard/Android/{sub}", os.path.join(sd, "Android", sub))
            continue
        dev.pull(f"/sdcard/{e}", os.path.join(sd, e))
    dd = os.path.join(work, "dumpsys")
    os.makedirs(dd)
    for d in DUMPSYS:
        try:
            out = dev.adb("exec-out", f"dumpsys {d}", timeout=300)
        except Exception as ex:  # noqa: BLE001
            info["errors"].append(f"dumpsys {d}: {ex}")
            continue
        with open(os.path.join(dd, d.split()[0] + ".txt"), "w") as f:
            f.write(out)
    cq = os.path.join(work, "content")
    os.makedirs(cq)
    for name, uri in MEDIASTORE.items():
        with open(os.path.join(cq, f"{name}.txt"), "w") as f:
            f.write(dev.sh(f"content query --uri {uri}", timeout=300))
    with open(os.path.join(work, "logcat.txt"), "w") as f:
        f.write(dev.adb("exec-out", "logcat -d -b main,system,events,crash -v epoch -v usec -v uid", timeout=300))
    if bugreport:
        try:
            dev.adb("bugreport", os.path.join(work, "bugreport.zip"), timeout=1800)
        except Exception as ex:  # noqa: BLE001
            info["errors"].append(f"bugreport: {ex}")
    with tarfile.open(out_tar, "w") as tf:
        tf.add(work, arcname="stock")
    info["staging_dir"] = os.path.relpath(work, REPO)
    return info


def extract(dev: Device, run: str, label: str, profile: str = "fullfs", **kw) -> dict:
    out_dir = os.path.join(_run_dir(run), "extraction")
    os.makedirs(out_dir, exist_ok=True)
    tar = os.path.join(out_dir, f"{label}.tar")
    t_rt = dev.realtime_ns_now()
    info = extract_fullfs(dev, tar, **{k: v for k, v in kw.items() if k in ("cap_gb", "extra_roots")}) \
        if profile == "fullfs" else extract_stock(dev, tar, **{k: v for k, v in kw.items() if k == "bugreport"})
    man = manifest_of(tar)
    man.update(info, label=label, serial=dev.serial, device_realtime_ns=t_rt,
               created=time.strftime("%Y-%m-%dT%H:%M:%S"))
    try:
        man["device"] = dev.props()
    except Exception:  # noqa: BLE001
        pass
    with open(os.path.join(out_dir, f"{label}.manifest.json"), "w") as f:
        json.dump(man, f, indent=1)
    return man


# ============================================================================ ALEAPP glue
ALEAPP_STAGE_MAP = [
    (r"^Emulated Storage Metadata", "INDEXED"),
    (r"^Native Downloads", "DELIVERED"),
    (r"^Image Manager Cache", "THUMBNAIL"),
    (r"(?i)thumb", "THUMBNAIL"),
    (r"^Android Notification History$", "NOTIFIED"),
    (r"^Usage Stats", "NOTIFIED"),   # only NOTIFICATION_INTERRUPTION rows, see below
]
NONCE_RE = re.compile(r"pc[0-9a-z]{8}")


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def map_aleapp_event(ev: dict):
    """-> list of (stage, extra_detail). Empty list = not a scored stage."""
    at = ev.get("artifact_type") or ""
    raw = ev.get("raw") or {}
    for rx, stage in ALEAPP_STAGE_MAP:
        if not re.search(rx, at):
            continue
        if at.startswith("Usage Stats"):
            et = " ".join(str(v) for v in raw.values())
            return [("NOTIFIED", {"usage_event": "NOTIFICATION_INTERRUPTION"})] \
                if "NOTIFICATION_INTERRUPTION" in et else []
        out = [(stage, {})]
        if stage == "INDEXED":
            w = _num(raw.get("Width")) or 0
            h = _num(raw.get("Height")) or 0
            dur = _num(raw.get("Duration")) or 0
            if (w > 0 and h > 0) or dur > 0:
                out.append(("METADATA", {"width": w, "height": h, "duration": dur,
                                         "note": "no own timestamp; t = Date Added"}))
        return out
    return []


def _extract_member(tar_path: str, inner_path: str, dest: str):
    """Extract the tar member ALEAPP refers to (path relative to the extraction root)."""
    cand = inner_path.lstrip("/")
    try:
        with tarfile.open(tar_path) as tf:
            names = {m.name.lstrip("./"): m for m in tf.getmembers() if m.isfile()}
            m = names.get(cand)
            if m is None:  # ALEAPP shows device paths (/storage/emulated/0/...) for MediaStore rows
                alt = re.sub(r"^(storage/emulated/0|sdcard)/", "data/media/0/", cand)
                m = names.get(alt) or names.get("stock/sdcard/" + re.sub(r"^(storage/emulated/0|sdcard)/", "", cand))
            if m is None:
                return None
            tf.extract(m, dest, filter="data")
            return os.path.join(dest, m.name)
    except (tarfile.TarError, OSError):
        return None


def aleapp_observations(tar_path: str, out_dir: str, *, events=None, extract_members: bool = True) -> list:
    """Run ALEAPP on a tar (or take pre-parsed `events`) and map to Observation rows.
    Writes <out_dir>/observations_aleapp.jsonl and returns the rows."""
    from pc2.analysis import aleapp_baseline as AB
    os.makedirs(out_dir, exist_ok=True)
    if events is None:
        report = AB.run_aleapp(tar_path, out_dir, "tar")
        events = AB.parse_report(report, "tsv", include_raw=True)
    member_dir = os.path.join(out_dir, "members")
    obs, n, seen = [], 0, set()
    for ev in events:
        for stage, extra in map_aleapp_event(ev):
            t = ev.get("timestamp_utc_ns")
            if t is None:
                continue  # never invent a timestamp
            key = (stage, ev.get("path"), t)
            if ev.get("path") and key in seen:
                continue  # same MediaStore row listed under Files and its typed collection
            seen.add(key)
            n += 1
            raw_ts = " ".join(str(v) for v in (ev.get("raw") or {}).values())
            res = 1_000_000 if re.search(r"\d{2}:\d{2}:\d{2}\.\d+", raw_ts) else 1_000_000_000
            path = ev.get("path")
            local = _extract_member(tar_path, path, member_dir) if (extract_members and path and tar_path) else None
            m = NONCE_RE.search(os.path.basename(path or ""))
            obs.append(Observation(
                obs_id=f"aleapp:{n}", source=f"aleapp:{ev.get('artifact_type')}", stage=stage,
                clock_domain="REALTIME", t_raw_ns=int(t), t_res_ns=res,
                artifact_path=os.path.relpath(local, out_dir) if local else None, device_path=path,
                item_hint=m.group(0) if m else None,
                package=(ev.get("raw") or {}).get("Owner Package Name") or (ev.get("raw") or {}).get("Package"),
                detail=dict(extra, artifact_type=ev.get("artifact_type"), description=(ev.get("description") or "")[:300],
                            report_file=ev.get("report_file"))))
    dump_jsonl(os.path.join(out_dir, "observations_aleapp.jsonl"), obs)
    return obs


# ============================================================================ dry run
class FakeExtractDevice(Device):
    def __init__(self):
        super().__init__("fake-extract")

    def sh(self, cmd, check=False, timeout=120):
        if cmd.startswith("[ -e"):
            return "y"
        if cmd.startswith("du -sk"):
            return "1024 /data/data"
        if cmd.startswith("ls -A /sdcard/Android"):
            return "media data obb"
        if cmd.startswith("ls -A /sdcard"):
            return "DCIM Pictures Android"
        if "date +%s%N" in cmd:
            return str(time.time_ns())
        return ""

    def adb(self, *args, check=True, timeout=120, text=True):
        return "" if text else b""

    def pull(self, remote, local, check=False):
        os.makedirs(local, exist_ok=True)
        with open(os.path.join(local, "fake.txt"), "w") as f:
            f.write(remote)
        return ""

    def props(self):
        return {"fake": True}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--run")
    ap.add_argument("--label")
    ap.add_argument("--profile", choices=("fullfs", "stock"), default="fullfs")
    ap.add_argument("--cap-gb", type=float, default=6.0)
    ap.add_argument("--no-bugreport", action="store_true")
    ap.add_argument("--aleapp", metavar="TAR", help="run ALEAPP on an extraction tar and map to observations")
    ap.add_argument("--out")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if a.aleapp:
        out = a.out or a.aleapp[:-4] + "_aleapp"
        obs = aleapp_observations(a.aleapp, out)
        from collections import Counter
        print(len(obs), "observations", dict(Counter(o.stage for o in obs)), "->", out)
        return
    if a.dry_run:
        dev = FakeExtractDevice()
        run = a.run or "_tmp/extract_dry"
        man = extract(dev, run, "dry_stock", "stock", bugreport=False)
        print(json.dumps({k: man[k] for k in ("n_files", "tar_bytes", "profile")}))
        return
    if not (a.run and a.label):
        ap.error("--run and --label are required")
    dev = Device(a.serial)
    if a.profile == "fullfs":
        dev.root()
    man = extract(dev, a.run, a.label, a.profile, cap_gb=a.cap_gb, bugreport=not a.no_bugreport)
    print(json.dumps({k: man.get(k) for k in ("n_files", "tar_bytes", "payload_bytes", "truncated", "tar_sha256")}))


if __name__ == "__main__":
    main()
