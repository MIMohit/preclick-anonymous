"""ALEAPP practitioner baseline (review §11.4).

Runs ALEAPP (github.com/abrignoni/ALEAPP) over an investigator-visible extraction and
normalises its output into flat event dicts so it can be scored next to pc2.correlate.detect:

    {"timestamp_utc_ns": int | None, "artifact_type": str, "path": str | None,
     "description": str, "source": "tsv" | "timeline", "report_file": str}

ALEAPP writes, per report directory ``ALEAPP_Output_<date>/``:
  * ``_TSV Exports/<Artifact Name>.tsv``  one TSV per artifact that produced rows (all rows);
  * ``_Timeline/tl.db``                   SQLite table data(key, activity, datalist JSON),
                                          only rows of artifacts that declare a timestamp.
``parse_report(..., source="tsv")`` (default) reads every TSV; ``source="timeline"`` reads tl.db.

ALEAPP prints timestamps as ``YYYY-MM-DD HH:MM:SS[.ffffff]+00:00`` in UTC (it applies no local
offset unless one is configured in a case profile). Naive timestamps are therefore read as UTC.
Its resolution is whatever the parsed artifact stores (MediaStore date_added: whole seconds).

This module is a baseline only: it must never read a trial's ledger/witness/reference.

Usage (from the repo root):
    .venv/bin/python -m pc2.analysis.aleapp_baseline run -i <dir|tar> -t fs -o <out_dir> [--json out.json]
    .venv/bin/python -m pc2.analysis.aleapp_baseline parse <ALEAPP_Output_dir> [--source timeline]
    .venv/bin/python -m pc2.analysis.aleapp_baseline selftest
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import glob
import json
import os
import re
import sqlite3
import subprocess
import sys
import tarfile
from typing import Optional

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ALEAPP_DIR = os.environ.get("PC2_ALEAPP_DIR", os.path.join(REPO, "runs", "_tools", "ALEAPP"))
ALEAPP_PY = os.environ.get("PC2_ALEAPP_PYTHON",
                           os.path.join(REPO, "runs", "_tools", "aleapp_venv", "bin", "python"))

# Columns tried, in order, for the event's path field.
_PATH_COLS = ("Path", "File Path", "Full Path", "Source Path", "Location", "Filename",
              "File Name", "Display Name", "Source DB Path", "Source File")
# Columns tried, in order, for the event's timestamp (first non-empty parseable value wins).
_TS_COLS = ("Key Timestamp", "Timestamp", "Date Added", "Date Modified", "Timestamp Added",
            "Created", "Creation Time", "Last Modified", "Date Taken")
_DESC_SKIP = set(_TS_COLS) | {"Source DB Path"}
_EPOCH = _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc)


class AleappError(RuntimeError):
    pass


# --------------------------------------------------------------------------------------------
# running ALEAPP
# --------------------------------------------------------------------------------------------
def run_aleapp(input_path: str, out_dir: str, input_type: str = "fs", *,
               aleapp_dir: str = ALEAPP_DIR, python: str = ALEAPP_PY,
               timeout_s: int = 3600, nice: int = 10, log_path: Optional[str] = None) -> str:
    """Run ALEAPP on ``input_path`` (a directory for ``fs``; an archive for tar/zip/gz).

    Returns the ALEAPP report directory (``<out_dir>/ALEAPP_Output_*``) created by this run.
    """
    if input_type not in ("fs", "tar", "zip", "gz"):
        raise ValueError(f"unsupported input type {input_type!r}")
    input_path = os.path.abspath(input_path)
    out_dir = os.path.abspath(out_dir)
    if input_type == "fs" and not os.path.isdir(input_path):
        raise AleappError(f"-t fs needs a directory: {input_path}")
    if input_type != "fs" and not os.path.isfile(input_path):
        raise AleappError(f"-t {input_type} needs an archive file: {input_path}")
    script = os.path.join(aleapp_dir, "aleapp.py")
    if not os.path.isfile(script) or not os.path.isfile(python):
        raise AleappError(f"ALEAPP not installed (looked for {script} and {python}); see "
                          "runs/_tools/ALEAPP and runs/_tools/aleapp_venv")
    os.makedirs(out_dir, exist_ok=True)
    before = set(glob.glob(os.path.join(out_dir, "ALEAPP_Output_*")))
    cmd = [python, script, "-t", input_type, "-i", input_path, "-o", out_dir]
    if nice and hasattr(os, "nice"):
        cmd = ["nice", "-n", str(nice)] + cmd
    proc = subprocess.run(cmd, cwd=aleapp_dir, capture_output=True, text=True, timeout=timeout_s)
    if log_path:
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(proc.stdout)
            f.write(proc.stderr)
    created = sorted(set(glob.glob(os.path.join(out_dir, "ALEAPP_Output_*"))) - before,
                     key=os.path.getmtime)
    if proc.returncode != 0 or not created:
        tail = (proc.stdout + proc.stderr)[-2000:]
        raise AleappError(f"ALEAPP failed (rc={proc.returncode}): {tail}")
    return created[-1]


# --------------------------------------------------------------------------------------------
# parsing
# --------------------------------------------------------------------------------------------
def parse_ts_utc_ns(value) -> Optional[int]:
    """ALEAPP timestamp string -> integer ns since the Unix epoch (UTC). None if unparseable."""
    if value is None:
        return None
    s = str(value).strip()
    if not s or s.lower() in ("none", "null", "n/a", "nan"):
        return None
    s = s.replace("Z", "+00:00").replace(" UTC", "+00:00")
    try:
        d = _dt.datetime.fromisoformat(s)
    except ValueError:
        m = re.match(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})(\.\d+)?", s)
        if not m:
            return None
        d = _dt.datetime.fromisoformat(m.group(1) + ((m.group(2) or "")[:7]))
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    delta = d - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def _pick_ts(row: dict) -> Optional[int]:
    for col in _TS_COLS:
        if col in row:
            ns = parse_ts_utc_ns(row[col])
            if ns is not None:
                return ns
    for col, v in row.items():  # fall back: any column whose header names a time
        if re.search(r"time|date", col, re.I):
            ns = parse_ts_utc_ns(v)
            if ns is not None:
                return ns
    return None


def _pick_path(row: dict) -> Optional[str]:
    for col in _PATH_COLS:
        v = row.get(col)
        if v not in (None, ""):
            return str(v)
    return None


def _describe(row: dict, path: Optional[str]) -> str:
    parts = [f"{k}={v}" for k, v in row.items()
             if k not in _DESC_SKIP and v not in (None, "") and str(v) != path]
    return "; ".join(parts)


def _event(row: dict, artifact_type: str, source: str, report_file: str, include_raw: bool):
    path = _pick_path(row)
    ev = {"timestamp_utc_ns": _pick_ts(row), "artifact_type": artifact_type, "path": path,
          "description": _describe(row, path), "source": source, "report_file": report_file}
    if include_raw:
        ev["raw"] = row
    return ev


def _parse_tsv_dir(report_dir: str, include_raw: bool) -> list:
    out = []
    for tsv in sorted(glob.glob(os.path.join(report_dir, "_TSV Exports", "*.tsv"))):
        artifact_type = os.path.splitext(os.path.basename(tsv))[0]
        with open(tsv, encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                row = {(k or "").strip(): v for k, v in row.items()}
                out.append(_event(row, artifact_type, "tsv",
                                  os.path.relpath(tsv, report_dir), include_raw))
    return out


def _parse_timeline(report_dir: str, include_raw: bool) -> list:
    db = os.path.join(report_dir, "_Timeline", "tl.db")
    if not os.path.isfile(db):
        return []
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT key, activity, datalist FROM data").fetchall()
    finally:
        con.close()
    out = []
    for key, activity, datalist in rows:
        try:
            row = json.loads(datalist) if datalist else {}
        except (TypeError, ValueError):
            row = {"datalist": datalist}
        ev = _event(row, activity or "", "timeline", "_Timeline/tl.db", include_raw)
        if ev["timestamp_utc_ns"] is None:
            ev["timestamp_utc_ns"] = parse_ts_utc_ns(key)
        out.append(ev)
    return out


def parse_report(report_dir: str, source: str = "tsv", *, include_raw: bool = False,
                 require_ts: bool = False) -> list:
    """Normalise one ALEAPP report directory into event dicts, sorted by time (None last)."""
    if source == "tsv":
        evs = _parse_tsv_dir(report_dir, include_raw)
    elif source == "timeline":
        evs = _parse_timeline(report_dir, include_raw)
    else:
        raise ValueError("source must be 'tsv' or 'timeline'")
    if require_ts:
        evs = [e for e in evs if e["timestamp_utc_ns"] is not None]
    evs.sort(key=lambda e: (e["timestamp_utc_ns"] is None, e["timestamp_utc_ns"] or 0,
                            e["artifact_type"], e["path"] or ""))
    return evs


def baseline(input_path: str, out_dir: str, input_type: str = "fs", source: str = "tsv",
             **kw) -> list:
    """run_aleapp + parse_report."""
    report = run_aleapp(input_path, out_dir, input_type, **kw)
    return parse_report(report, source)


# --------------------------------------------------------------------------------------------
# synthetic fixture (for the self-test only; NOT evidence)
# --------------------------------------------------------------------------------------------
FIXTURE_ROWS = (
    # _id, _data, display, size, date_added(s), date_modified(s), media_type, mime, is_download
    (1, "/storage/emulated/0/Pictures/PC2/trial_ab12.jpg", "trial_ab12.jpg", 2048,
     1795600000, 1795600000, 1, "image/jpeg", 0),
    (2, "/storage/emulated/0/Movies/PC2/trial_cd34.mp4", "trial_cd34.mp4", 40960,
     1795600060, 1795600061, 3, "video/mp4", 0),
    (3, "/storage/emulated/0/Download/trial_ef56.ogg", "trial_ef56.ogg", 1000,
     1795600120, 1795600120, 2, "audio/ogg", 1),
)


def make_fixture(root: str) -> str:
    """Write a tiny Android-like tree: a MediaProvider external.db with three media rows.

    Schema is the subset of AOSP MediaProvider's ``files`` table (and the images/video/audio/
    downloads views) that ALEAPP's emulatedSmeta artifact queries.
    """
    dbdir = os.path.join(root, "data", "data", "com.google.android.providers.media.module",
                         "databases")
    os.makedirs(dbdir, exist_ok=True)
    p = os.path.join(dbdir, "external.db")
    if os.path.exists(p):
        os.remove(p)
    con = sqlite3.connect(p)
    con.execute(
        "CREATE TABLE files (_id INTEGER PRIMARY KEY, _data TEXT, title TEXT, _display_name TEXT,"
        " _size INTEGER, date_added INTEGER, date_modified INTEGER, datetaken INTEGER,"
        " latitude REAL, longitude REAL, orientation INTEGER, owner_package_name TEXT,"
        " bucket_display_name TEXT, referer_uri TEXT, download_uri TEXT, relative_path TEXT,"
        " is_download INTEGER, is_favorite INTEGER, is_trashed INTEGER, xmp BLOB,"
        " width INTEGER, height INTEGER, media_type INTEGER, mime_type TEXT)")
    for _id, data, disp, size, da, dm, mt, mime, dl in FIXTURE_ROWS:
        rel = data.split("/storage/emulated/0/", 1)[1].rsplit("/", 1)[0] + "/"
        con.execute(
            "INSERT INTO files (_id,_data,title,_display_name,_size,date_added,date_modified,"
            "orientation,owner_package_name,bucket_display_name,relative_path,is_download,"
            "is_favorite,is_trashed,media_type,mime_type) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (_id, data, disp.rsplit(".", 1)[0], disp, size, da, dm, 0, "org.example.messenger",
             rel.rstrip("/").split("/")[-1], rel, dl, 0, 0, mt, mime))
    for view, cond in (("images", "media_type=1"), ("video", "media_type=3"),
                       ("audio", "media_type=2"), ("downloads", "is_download=1")):
        con.execute(f"CREATE VIEW {view} AS SELECT * FROM files WHERE {cond}")
    con.commit()
    con.close()
    return root


def selftest(workdir: str = os.path.join(REPO, "runs", "_tmp")) -> dict:
    fixture = make_fixture(os.path.join(workdir, "aleapp_fixture"))
    tar_path = os.path.join(workdir, "aleapp_fixture.tar")
    with tarfile.open(tar_path, "w") as t:
        t.add(os.path.join(fixture, "data"), arcname="data")
    expected = {r[1]: r[4] * 1_000_000_000 for r in FIXTURE_ROWS}
    result = {}
    for itype, inp in (("fs", fixture), ("tar", tar_path)):
        out = os.path.join(workdir, f"aleapp_out_{itype}")
        report = run_aleapp(inp, out, itype, log_path=os.path.join(workdir, f"aleapp_{itype}.log"))
        for src in ("tsv", "timeline"):
            evs = parse_report(report, src)
            files = {e["path"]: e["timestamp_utc_ns"] for e in evs
                     if e["artifact_type"] == "Emulated Storage Metadata - Files"}
            ok = files == expected
            result[f"{itype}/{src}"] = {"report": report, "n_events": len(evs),
                                        "files_rows_match": ok}
            if not ok:
                raise AssertionError(f"{itype}/{src}: {files} != {expected}")
    return result


def _main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("-i", "--input", required=True)
    r.add_argument("-t", "--type", default="fs", choices=("fs", "tar", "zip", "gz"))
    r.add_argument("-o", "--out", required=True)
    r.add_argument("--source", default="tsv", choices=("tsv", "timeline"))
    r.add_argument("--json")
    p = sub.add_parser("parse")
    p.add_argument("report_dir")
    p.add_argument("--source", default="tsv", choices=("tsv", "timeline"))
    p.add_argument("--json")
    sub.add_parser("selftest")
    a = ap.parse_args(argv)
    if a.cmd == "selftest":
        print(json.dumps(selftest(), indent=2))
        return 0
    evs = (baseline(a.input, a.out, a.type, a.source) if a.cmd == "run"
           else parse_report(a.report_dir, a.source))
    text = "\n".join(json.dumps(e, sort_keys=True) for e in evs)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"{len(evs)} events -> {a.json}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(_main())
