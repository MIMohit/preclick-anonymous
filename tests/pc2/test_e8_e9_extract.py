"""Offline tests for the E8 survival, E9 overhead and extraction scripts (no device).
Fixtures: synthetic rows (marked) and the REAL-derived matrix fixture (tests/pc2/fixtures/matrix_real)."""
import json
import math
import os
import shutil

import pytest

MATRIX = os.path.join(os.path.dirname(__file__), "fixtures", "matrix_real", "pc7d7o2h60")


# ------------------------------------------------------------------ E8 survival
def test_needles_exclude_shared_ids():
    from pc2.runner.survival import needles
    rec = {"filename": "media_c6218f8d.jpg", "message_id": "$x-XuZ28rZQZqXJJT6CaQ11aeX967NHt2ELAHAf9lY10",
           "extra": {"room_id": "!RB85IKA65bruT0NlIx9-RAoiSKWEZO6WDEQJJ2GF72w", "mxc": "mxc://preclick.local/mXoqcVVHsNsCZYFdzpwoqklN",
                     "sender_user": "alice"}}
    n = needles(rec, "pc7d7o2h60")
    assert "media_c6218f8d.jpg" in n and "mXoqcVVHsNsCZYFdzpwoqklN" in n and "pc7d7o2h60" in n
    assert not any("RB85IKA" in x or x == "alice" for x in n)


def test_km_rows_match_analysis_input():
    """SYNTHETIC rows: present at t0/+10min, gone after cache_clear, back after reboot."""
    from pc2.runner.survival import km_rows
    from pc2.analysis.survival import km_fit
    seq = [("t0", 30, True), ("+10min", 630, True), ("retract", 700, True), ("+1h", 3630, True),
           ("restart", 3700, True), ("cache_clear", 3750, False), ("reboot", 3900, True)]
    rows = [dict(item="pcaaaaaaaa", cls="thumbnail", profile="fullfs", accessible=True, present=p, checkpoint=c,
                 t_since_delivery_s=t, channel="matrix", fmt="jpeg", retracted=False) for c, t, p in seq]
    rows += [dict(item="pcbbbbbbbb", cls="thumbnail", profile="fullfs", accessible=True, present=True, checkpoint=c,
                  t_since_delivery_s=t, channel="matrix", fmt="jpeg", retracted=True) for c, t, _p in seq]
    km = km_rows(rows)
    a = next(r for r in km if r["item"] == "pcaaaaaaaa")
    b = next(r for r in km if r["item"] == "pcbbbbbbbb")
    assert a["last_present"] == 3700 and a["first_absent"] == 3750 and a["reappeared"]
    assert b["first_absent"] is None and b["censored"]
    import pandas as pd
    df = pd.DataFrame(km)
    df["first_absent"] = df["first_absent"].astype(float)
    k = km_fit(df)
    assert math.isclose(float(k.survival_function_at_times(3800).iloc[0]), 0.5)


def test_evaluate_checkpoint_real_matrix(tmp_path):
    """REAL-derived: Element's download in the matrix pilot binds to the item."""
    from pc2.observe.parsers import parse
    from pc2.runner.survival import ContentOracle, evaluate_checkpoint
    d = tmp_path / "ck"
    shutil.copytree(MATRIX, d)
    parse(str(d), "fullfs")
    items = [{"nonce": "pc7d7o2h60", "send_wall_ns": 0,
              "receipt": {"filename": "media_c6218f8d.jpg", "extra": {}}}]
    rows = {r["cls"]: r for r in evaluate_checkpoint(str(d), "fullfs", items, ["im.vector.app"], ContentOracle())}
    assert rows["app_private_copy"]["present"]
    assert not rows["thumbnail"]["present"]          # Glide avatar is not the item
    stock = {r["cls"]: r for r in evaluate_checkpoint(str(d), "stock", items, ["im.vector.app"], ContentOracle())}
    assert not stock["app_private_copy"]["accessible"]


def test_survival_dry_run_resumes(tmp_path):
    from pc2.runner.survival import CHECKPOINTS, dry_run
    st = dry_run(str(tmp_path / "surv"), "drop")
    assert set(st["checkpoints"]) == set(CHECKPOINTS)
    assert len(st["retracted"]) == 2
    assert os.path.exists(tmp_path / "surv" / "survival.jsonl")


# ------------------------------------------------------------------ E9 overhead
def test_overhead_stats_synthetic():
    """SYNTHETIC rows: on-arm 100 ms slower, identical outcomes."""
    from pc2.runner.overhead import summarize
    rows = []
    for i in range(30):
        for arm, base in (("off", 1000.0), ("on", 1100.0)):
            for w in ("jpeg", "mp4"):
                rows.append(dict(workload=w, arm=arm, scan_ms=base + (i % 5), thumb_ms=base / 2 + (i % 3),
                                 INDEXED=True, METADATA=True, THUMBNAIL=True, DECODER_INIT=True if w == "mp4" else None))
    s = summarize(rows)
    lat = s["latency"]["jpeg.scan_ms"]
    assert abs(lat["median_diff"] - 100) < 1 and lat["ci_lo"] <= 100 <= lat["ci_hi"]
    assert not s["behaviour_changed"]
    rows[1]["THUMBNAIL"] = False
    for r in rows:
        if r["arm"] == "on" and r["workload"] == "jpeg":
            r["THUMBNAIL"] = False
    assert summarize(rows)["behaviour_changed"]


def test_overhead_dry_run(tmp_path, monkeypatch):
    import pc2.runner.overhead as O
    monkeypatch.setattr(O.TracerToggle, "setup", lambda self: (setattr(self, "i", "/x"), setattr(self, "groups", ("preclick", "preclick_k")), 2)[-1])
    monkeypatch.setattr(O.TracerToggle, "teardown", lambda self: "")
    s = O.run(O.FakeOverheadDevice(), str(tmp_path), n=3, pause_s=0.0)
    assert s["outcomes"]["mp4.DECODER_INIT"]["on"]["n"] == 3
    assert os.path.exists(tmp_path / "overhead" / "iterations.csv")


# ------------------------------------------------------------------ extraction / ALEAPP glue
def test_aleapp_stage_mapping():
    from pc2.runner.extract import map_aleapp_event
    ms = {"artifact_type": "Emulated Storage Metadata - Images", "raw": {"Width": "472", "Height": "839"}}
    assert [s for s, _ in map_aleapp_event(ms)] == ["INDEXED", "METADATA"]
    assert map_aleapp_event({"artifact_type": "Usage Stats", "raw": {"Event": "ACTIVITY_RESUMED"}}) == []
    assert map_aleapp_event({"artifact_type": "Usage Stats", "raw": {"Event": "NOTIFICATION_INTERRUPTION"}})[0][0] == "NOTIFIED"
    assert map_aleapp_event({"artifact_type": "Image Manager Cache", "raw": {}})[0][0] == "THUMBNAIL"
    assert map_aleapp_event({"artifact_type": "Recent Activity", "raw": {}}) == []


def test_aleapp_glue_never_invents_time(tmp_path):
    from pc2.runner.extract import aleapp_observations
    ev = [{"artifact_type": "Emulated Storage Metadata - Images", "timestamp_utc_ns": None, "path": "/x.jpg", "raw": {}},
          {"artifact_type": "Emulated Storage Metadata - Images", "timestamp_utc_ns": 1795600000000000000,
           "path": "/storage/emulated/0/Pictures/a.jpg", "raw": {}},
          {"artifact_type": "Emulated Storage Metadata - Files", "timestamp_utc_ns": 1795600000000000000,
           "path": "/storage/emulated/0/Pictures/a.jpg", "raw": {}}]
    obs = aleapp_observations("", str(tmp_path), events=ev, extract_members=False)
    assert len(obs) == 1 and obs[0].stage == "INDEXED" and obs[0].t_res_ns == 1_000_000_000


def test_extract_stock_dry_run(tmp_path):
    from pc2.runner.extract import FakeExtractDevice, extract
    man = extract(FakeExtractDevice(), str(tmp_path), "dry", "stock", bugreport=False)
    names = [m["path"] for m in man["members"] if "path" in m]
    assert any(n.startswith("stock/dumpsys/notification") for n in names)
    assert not any("/Android/data/" in n or "/Android/obb/" in n for n in names)
    assert len(man["tar_sha256"]) == 64
