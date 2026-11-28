"""Detector / scorer / calibration unit tests (synthetic fixtures; never results)."""
import pytest

from pc2.analysis.load import decoys_of, ledger_main, load_run
from pc2.common.schema import DetectedEvent, Observation, RefEvent, TrialSpec
from pc2.correlate import ClockMapper, cross_validate, detect, fit_reliabilities, score
from pc2.correlate.score import match_events

S = 1_000_000_000
MS = 1_000_000
PRE = dict(realtime_ns=1_700_000_000 * S, boot_ns=100 * S, skew_bound_ns=10 * MS)
POST = dict(realtime_ns=1_700_000_100 * S + 50 * MS, boot_ns=200 * S, skew_bound_ns=20 * MS)


# ----------------------------------------------------------------------------- clock
def test_clock_modes():
    rt = 1_700_000_050 * S + 25 * MS  # exactly half way, drift 50 ms over the bracket
    t, u = ClockMapper(PRE, POST, "multi").to_boot("REALTIME", rt, 1 * MS)
    assert t == 150 * S and u == 15 * MS + 1 * MS
    t1, u1 = ClockMapper(PRE, POST, "single").to_boot("REALTIME", rt, 1 * MS)
    assert t1 == 150 * S + 25 * MS and u1 == 11 * MS
    t2, _ = ClockMapper(PRE, POST, "none").to_boot("REALTIME", rt)
    assert t2 == rt
    assert ClockMapper(PRE, POST, "multi").to_boot("BOOTTIME", 123, 7) == (123, 7)
    # FS is wall-clock based
    assert ClockMapper(PRE, POST, "multi").to_boot("FS", rt)[0] == 150 * S


# ----------------------------------------------------------------------------- detect
def _o(i, src, stage, t_boot, item="pcabc12345", pkg="app.x", **kw):
    return Observation(obs_id=f"o{i}", source=src, stage=stage, clock_domain="BOOTTIME",
                       t_raw_ns=t_boot, t_res_ns=1 * MS, item_hint=item, package=pkg, process=pkg, **kw)


def test_detect_count_and_contradictions():
    obs = [_o(1, "logcat", "DECODED", 110 * S), _o(2, "appdata", "DECODED", 110 * S + 5 * MS),
           _o(3, "logcat", "PARSED", 120 * S),           # PARSED after DECODED: order violation
           _o(4, "fs_private", "THUMBNAIL", 111 * S),
           _o(5, "mediastore", "THUMBNAIL", 111 * S, pkg="other.app")]
    ev = {(e.item, e.stage): e for e in detect(obs, PRE, POST, binding="name")}
    assert ev[("pcabc12345", "DECODED")].detail["contradiction"]
    assert ev[("pcabc12345", "DECODED")].label == "UNKNOWN"
    assert ev[("pcabc12345", "THUMBNAIL")].label == "UNKNOWN"  # attribution conflict
    ev2 = {(e.item, e.stage): e for e in detect(obs, PRE, POST, binding="name", contradictions="drop")}
    assert ("pcabc12345", "DECODED") not in ev2 and ("pcabc12345", "PARSED") not in ev2
    ev3 = {(e.item, e.stage): e for e in detect(obs[:2], PRE, POST, binding="name")}
    assert ev3[("pcabc12345", "DECODED")].label == "CORROBORATED"
    assert ev3[("pcabc12345", "DECODED")].pre_interaction is None  # detector never sets it
    ev4 = detect(obs[:1], PRE, POST, binding="name")
    assert ev4[0].label == "INFERRED"
    with pytest.raises(ValueError):
        detect(obs, PRE, POST, confidence="calibrated")


def test_source_filter_and_unbound():
    obs = [_o(1, "logcat", "DECODED", 110 * S, item=None), _o(2, "fs_shared", "INDEXED", 110 * S)]
    ev = detect(obs, PRE, POST, binding="name", sources=["fs"])
    assert [(e.item, e.stage) for e in ev] == [("pcabc12345", "INDEXED")]
    ev = detect(obs, PRE, POST, binding="name")
    assert any(e.item is None for e in ev)


# ----------------------------------------------------------------------------- score
def _spec(neg=False):
    return TrialSpec(run_id="SYNTHETIC_u", trial_id="pcabc12345", device="x", channel="c",
                     fmt="jpeg", condition="pre", negative=neg)


def _d(item, stage, t, label="INFERRED"):
    return DetectedEvent(item=item, stage=stage, t_boot_ns=t, sources=("logcat",), p=0.5, label=label,
                         detail={"clock_domain": "REALTIME"})


def test_score_counts_and_none():
    refs = [RefEvent(ref_id="r1", kind="uprobe", stage="DECODED", t_boot_ns=110 * S, pid=1,
                     comm="app.x", item="pcabc12345")]
    det = [_d("pcabc12345", "DECODED", 110 * S + 40 * MS), _d("pcabc12345", "THUMBNAIL", 111 * S),
           _d(None, "PARSED", 111 * S), _d("pczzzzzzzz", "DECODED", 1)]
    sc = score(det, refs, {}, {}, _spec(), tol_ns=100 * MS)
    st = sc["per_stage"]
    assert st["DECODED"]["tp"] == 1 and st["THUMBNAIL"]["fp"] == 1
    assert st["PARSED"]["tn"] == 1 and st["PARSED"]["precision"] is None  # 0/0 -> None
    assert st["PARSED"]["recall"] is None
    assert sc["n_unbound"] == 1 and sc["foreign"] == 1
    assert sc["timestamp_error"]["median_ns"] == 40 * MS
    # outside tolerance: counts as FP and FN
    sc2 = score(det[:1], refs, {}, {}, _spec(), tol_ns=10 * MS)
    assert sc2["per_stage"]["DECODED"]["fp"] == 1 and sc2["per_stage"]["DECODED"]["fn"] == 1
    # negative trial with no detections: all TN, precision/recall undefined
    sc3 = score([], [], {}, {}, _spec(neg=True))
    assert sc3["overall"]["tn"] == 8 and sc3["overall"]["precision"] is None
    assert sc3["overall"]["specificity"] == 1.0
    # abstentions are not positives
    sc4 = score([_d("pcabc12345", "DECODED", 110 * S, "UNKNOWN")], refs, {}, {}, _spec())
    assert sc4["per_stage"]["DECODED"]["fn"] == 1 and sc4["per_stage"]["DECODED"]["abstain_true"] == 1


def test_score_prepost_and_decoys():
    refs = [RefEvent(ref_id="r1", kind="uprobe", stage="DECODED", t_boot_ns=110 * S, pid=1, item="pcabc12345"),
            RefEvent(ref_id="r2", kind="uprobe", stage="DECODED", t_boot_ns=130 * S, pid=1, item="pcdecoy001")]
    wit = {"interaction": {"t_int_boot_ns": 120 * S}}
    det = [_d("pcabc12345", "DECODED", 119 * S), _d("pcdecoy001", "DECODED", 130 * S)]
    sc = score(det, refs, {"extra": {"decoys": ["pcdecoy001"]}}, wit, _spec(), tol_ns=10 * S)
    assert sc["per_role"]["decoy"]["tp"] == 1
    assert sc["prepost"]["n"] == 2 and sc["prepost"]["accuracy"] == 1.0
    det[0] = _d("pcabc12345", "DECODED", 121 * S)  # within tol, but wrong side of T_int
    sc = score(det, refs, {"extra": {"decoys": ["pcdecoy001"]}}, wit, _spec(), tol_ns=20 * S)
    assert sc["prepost"]["accuracy"] == 0.5
    # REALTIME-only witness converted with anchors
    w2 = {"interaction": {"t_int_realtime_ns": PRE["realtime_ns"] + 20 * S}}
    sc = score(det, refs, {}, w2, _spec(), anchors=(PRE, POST))
    assert abs(sc["t_int_boot_ns"] - 120 * S) < 20 * MS


# ----------------------------------------------------------------------------- end to end
@pytest.fixture(scope="module")
def trials(synthetic_root):
    return load_run(synthetic_root, allow_synthetic=True)


def _agg(trials, **kw):
    tot = dict(tp=0, fp=0, fn=0, tn=0)
    for tr in trials:
        ev = detect(tr["observations"], tr["anchor_pre"], tr["anchor_post"], base_dir=tr["dir"], **kw)
        sc = score(ev, tr["ref_events"], ledger_main(tr), tr["witness"], tr["spec"], 500 * MS, decoys_of(tr))
        for k in tot:
            tot[k] += sc["overall"][k]
    return tot


def test_end_to_end_ablation_directions(trials):
    fp = _agg(trials, binding="fingerprint")
    assert fp["tp"] > 0 and fp["tn"] > 0
    assert _agg(trials, binding="fingerprint", clock="none")["tp"] < fp["tp"]
    assert _agg(trials, binding="name")["tp"] < fp["tp"]
    rec_fp = fp["tp"] / (fp["tp"] + fp["fn"])
    t = _agg(trials, binding="time")
    assert t["tp"] / (t["tp"] + t["fn"]) <= rec_fp + 0.05


def test_negative_trials_never_bind_trial_nonce(trials):
    for tr in trials:
        if tr["spec"].negative:
            ev = detect(tr["observations"], tr["anchor_pre"], tr["anchor_post"], base_dir=tr["dir"])
            assert all(e.item != tr["spec"].trial_id for e in ev)


def test_calibration_cv(trials):
    groups = [t["spec"].trial_id for t in trials]
    cv = cross_validate(trials, groups, n_splits=4, min_n=5)
    assert cv["n"] > 0 and 0 <= cv["brier"] <= 1 and 0 <= cv["ece"] <= 1
    assert len(cv["bins"]) == 10
    rel = fit_reliabilities(trials, min_n=5)
    ev = detect(trials[0]["observations"], trials[0]["anchor_pre"], trials[0]["anchor_post"],
                base_dir=trials[0]["dir"], confidence="calibrated", reliabilities=rel)
    assert all(0 <= e.p <= 1 for e in ev)
    assert all(e.label == "UNKNOWN" for e in ev if e.p < 0.5)
    ys = match_events(ev, trials[0]["ref_events"])
    assert len(ys) == len(ev)
    # leave-format-out grouping also works
    cv2 = cross_validate(trials, [t["spec"].fmt for t in trials], n_splits=3, min_n=5)
    assert cv2["folds"] == 3
