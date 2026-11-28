"""Regression tests from REAL pilot data (tests/pc2/fixtures/pilot1_real, see REAL_PILOT_DERIVED.txt).

pilot1 bugs: (a) MediaStore INDEXED rows carry only the _data path (no pulled artifact) and
were bound by time to the wrong delivery; (b) fs DELIVERED used mtime, which adb push -a
preserves from the host, so the decoy looked delivered 18 s early; (c) a 1 s-resolution
MediaStore timestamp was matched with a tolerance tighter than its resolution; (d) the
detector timed INDEXED by a lagging PickerSync logcat line instead of date_added.
"""
import json
import os

import pytest

from pc2.analysis.load import decoys_of, ledger_main, load_trial
from pc2.common.schema import DetectedEvent, RefEvent, TrialSpec
from pc2.correlate import detect_trial, score

ROOT = os.path.join(os.path.dirname(__file__), "fixtures", "pilot1_real")
JPEG, MP3, DECOY = "pcym9ye4wq", "pc124tyxdc", "pcdr7sm6az"
MS = 1_000_000


def _trial(t):
    tr = load_trial(os.path.join(ROOT, t))
    assert not tr["synthetic"]
    return tr


def _rt(tr, boot):
    a = tr["anchor_pre"]
    return boot + a["realtime_ns"] - a["boot_ns"]


def _events(t):
    return {(e.item, e.stage): e for e in detect_trial(os.path.join(ROOT, t), write=False)}


def test_mediastore_row_bound_by_path_join():
    ev = _events(JPEG)
    assert ("pcym9ye4wq", "INDEXED") in ev and ("pcdr7sm6az", "INDEXED") in ev
    e = ev[(JPEG, "INDEXED")]
    assert "join" in e.detail["bind_methods"]
    assert set(e.sources) == {"logcat", "mediastore"}  # PickerSync line joined via media_id


def test_delivered_uses_arrival_not_preserved_mtime():
    for t, item in ((JPEG, JPEG), (JPEG, DECOY), (MP3, MP3)):
        tr = _trial(t)
        ev = _events(t)
        led = ledger_main(tr)["extra"]
        push = led["push_done_realtime_ns"] if item == t else \
            next(r["push_realtime_ns"] for r in led["decoy_records"] if r["nonce"] == item)
        e = ev[(item, "DELIVERED")]
        assert e.detail["time_note"] == "fs_arrival:ctime_ns"
        assert abs(_rt(tr, e.t_boot_ns) - push) < 100 * MS, (t, item)


@pytest.mark.parametrize("tol_ms", [50, 2000])
def test_pilot_indexed_true_positives(tol_ms):
    tr = _trial(JPEG)
    det = detect_trial(tr["dir"], write=False)
    sc = score(det, tr["ref_events"], ledger_main(tr), tr["witness"], tr["spec"], tol_ms * MS,
               decoys_of(tr), anchors=(tr["anchor_pre"], tr["anchor_post"]),
               unavailable_stages={"DELIVERED", "METADATA", "NOTIFIED", "DECODER_INIT"})
    out = {(u["item"], u["stage"]): u["outcome"] for u in sc["units"]}
    assert out[(JPEG, "INDEXED")] == "tp"
    assert out[(DECOY, "INDEXED")] == "tp"   # was time_miss before the fix
    assert out[(JPEG, "NOTIFIED")] == "unavailable"
    assert "NOTIFIED" not in sc["per_stage"]
    assert sc["unavailable_coverage"]["DELIVERED"]["detected"] == 2
    # INDEXED timed by date_added midpoint, within 100 ms of Scanner.scanItem
    errs = [abs(e) for s, _d, e in sc["ts_errors"] if s == "INDEXED"]
    assert errs and min(errs) < 100 * MS


def test_tolerance_respects_source_resolution():
    ref = [RefEvent(ref_id="r", kind="slice", stage="INDEXED", t_boot_ns=10_000 * MS, pid=1, item=JPEG)]
    spec = TrialSpec(run_id="u", trial_id=JPEG, device="x", channel="c", fmt="jpeg", condition="pre")

    def det(res):
        return [DetectedEvent(item=JPEG, stage="INDEXED", t_boot_ns=10_400 * MS, sources=("mediastore",),
                              p=0.5, label="INFERRED", detail={"t_res_ns": res, "skew_ns": 17 * MS})]
    assert score(det(1000 * MS), ref, {}, {}, spec, 50 * MS)["per_stage"]["INDEXED"]["tp"] == 1
    assert score(det(1 * MS), ref, {}, {}, spec, 50 * MS)["per_stage"]["INDEXED"]["time_miss"] == 1
    assert score(det(1000 * MS), ref, {}, {}, spec, 50 * MS, k_res=0)["per_stage"]["INDEXED"]["tp"] == 0


def test_multi_stage_reference_events():
    ref = [RefEvent(ref_id="r", kind="uprobe", stage="PARSED", t_boot_ns=1_000 * MS, pid=1, item=JPEG,
                    detail={"stages": ["DECODER_INIT", "DECODED"]})]
    spec = TrialSpec(run_id="u", trial_id=JPEG, device="x", channel="c", fmt="jpeg", condition="pre")
    det = [DetectedEvent(item=JPEG, stage=s, t_boot_ns=1_000 * MS, sources=("logcat",), p=0.5,
                         label="INFERRED", detail={}) for s in ("DECODED", "THUMBNAIL")]
    sc = score(det, ref, {}, {}, spec, 50 * MS)
    st = sc["per_stage"]
    assert st["DECODED"]["tp"] == 1 and st["DECODER_INIT"]["fn"] == 1 and st["PARSED"]["fn"] == 1
    assert st["THUMBNAIL"]["fp"] == 1


def test_unavailable_inferred_from_run():
    from pc2.analysis.load import unavailable_stages
    trs = [_trial(JPEG), _trial(MP3)]
    un, how = unavailable_stages(trs)
    assert how == "inferred_no_reference_events_in_run" or how == "reference_meta"
    if how.startswith("inferred"):
        assert "NOTIFIED" in un and "INDEXED" not in un


def test_fixture_reference_files_untouched_by_detector(monkeypatch):
    import builtins
    real = builtins.open

    def guard(f, *a, **k):
        p = os.fspath(f) if not isinstance(f, int) else ""
        assert "reference" not in p.split(os.sep) and not p.endswith(("ledger.json", "witness.json")), p
        return real(f, *a, **k)
    monkeypatch.setattr(builtins, "open", guard)
    detect_trial(os.path.join(ROOT, JPEG), write=False, binding="phash")
    detect_trial(os.path.join(ROOT, JPEG), write=False, binding="fingerprint")


def test_fixture_marked_real_pilot():
    txt = open(os.path.join(ROOT, "REAL_PILOT_DERIVED.txt")).read()
    assert "REAL-PILOT-DERIVED" in txt
    assert json.load(open(os.path.join(ROOT, JPEG, "spec.json")))["run_id"] == "pilot1"
