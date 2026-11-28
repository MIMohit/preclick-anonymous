"""Regression tests from the main1 error audit (REAL-derived fixture tests/pc2/fixtures/main1_real).

Bugs fixed (detector/binder/scorer):
  1. Element avatars (Glide-cache PNGs whose content matches no item) were time-bound to the
     nearest delivery -> THUMBNAIL FPs. Content-bearing observations never fall back to time.
  2. The notification ringtone's c2.android.vorbis.decoder was time-bound to image items ->
     DECODER_INIT FPs. Codec rows only bind to items whose content uses that codec family.
  3. A PickerSync line about a MediaStore row from an earlier trial (media_id joins nothing)
     was time-bound -> INDEXED FP. Observations naming an object (path/media_id/inode) bind
     only by join.
  4. Third-party app rows were bound to decoys no app ever touched; processing rows were bound
     forward to a delivery seconds later.
  5. Decoys pushed after the reference stopped were scored FP/TN although the reference could
     not see them -> excluded as out_of_ref_window.
"""
import os

import pytest

from pc2.analysis.load import decoy_times, decoys_of, ledger_main, load_trial, ref_window
from pc2.correlate import detect_trial, score

ROOT = os.path.join(os.path.dirname(__file__), "fixtures", "main1_real")


def _det(t, **kw):
    return detect_trial(os.path.join(ROOT, t), write=False, **kw)


def _score(t, det=None, **kw):
    tr = load_trial(os.path.join(ROOT, t))
    det = det if det is not None else _det(t)
    return score(det, tr["ref_events"], ledger_main(tr), tr["witness"], tr["spec"], 2_000_000_000,
                 decoys_of(tr), anchors=(tr["anchor_pre"], tr["anchor_post"]),
                 unavailable_stages={"NOTIFIED"}, **kw), tr


def test_fixture_is_real_derived():
    assert "REAL-DATA-DERIVED" in open(os.path.join(ROOT, "REAL_DERIVED.txt")).read()
    assert not load_trial(os.path.join(ROOT, "pcs4yq611w"))["synthetic"]


def test_avatars_not_time_bound():
    ev = _det("pcs4yq611w")
    thumbs = [e for e in ev if e.stage == "THUMBNAIL"]
    # the four 283x283 Glide PNGs are avatars (decode to nothing): they must stay unbound
    assert all(e.item is None for e in thumbs), [(e.item, e.detail["obs_ids"]) for e in thumbs]
    assert not any("time_fallback" in e.detail["bind_methods"] and e.stage == "THUMBNAIL" for e in ev)


def test_ringtone_codec_not_bound_to_image_item():
    ev = _det("pcs4yq611w")
    di = [e for e in ev if e.stage == "DECODER_INIT"]
    assert di and all(e.item is None for e in di)  # vorbis decoder vs a gif item


def test_codec_family_helpers():
    from pc2.common.schema import Observation
    from pc2.correlate.binding import content_codecs, obs_codec
    o = Observation(obs_id="x", source="logcat", stage="DECODER_INIT", clock_domain="REALTIME",
                    t_raw_ns=0, detail={"msg": "allocate(c2.goldfish.h264.decoder)"})
    assert obs_codec(o) == "avc"
    mp4 = next(os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(ROOT, "pci4al6be3"))
               for f in fs if f.endswith(".mp4"))
    assert {"avc", "aac"} <= content_codecs(mp4)


def test_stale_picker_line_not_time_bound():
    ev = _det("pci4al6be3")
    for e in ev:
        if "logcat:3" in e.detail["obs_ids"]:
            assert e.item is None  # media_id 1000000043 belongs to no item of this trial


def test_no_forward_binding_of_processing():
    ev = _det("pc9vh7h9ta")
    for e in ev:
        if e.stage in ("DECODER_INIT", "DECODED") and e.item is not None:
            raise AssertionError(f"history-video decode bound to {e.item}")


def test_out_of_reference_window_excluded():
    sc, tr = _score("pci4al6be3", ref_window=ref_window(load_trial(os.path.join(ROOT, "pci4al6be3"))),
                    item_times=decoy_times(load_trial(os.path.join(ROOT, "pci4al6be3"))))
    late = {"pcrdjicbq9", "pcjgofmxmi", "pcn2josymj"}  # pushed after the reference stopped
    for u in sc["units"]:
        if u["item"] in late and u["stage"] != "NOTIFIED":
            assert u["outcome"] == "out_of_ref_window", u
    assert sc["overall"]["fp"] == 0
    assert sum(sc["out_of_ref_window"].values()) == 3 * 7  # 3 decoys x 7 scored stages
    # without the window the same decoys produce FPs (the pre-fix behaviour)
    sc2, _ = _score("pci4al6be3")
    assert sc2["overall"]["fp"] > 0


def test_ref_window_does_not_hide_truth():
    from pc2.common.schema import DetectedEvent, RefEvent, TrialSpec
    spec = TrialSpec(run_id="u", trial_id="pcabc12345", device="x", channel="c", fmt="jpeg",
                     condition="pre")
    ref = [RefEvent(ref_id="r", kind="open", stage="DELIVERED", t_boot_ns=50, pid=1, item="pcdecoy001")]
    det = [DetectedEvent(item="pcdecoy001", stage="DELIVERED", t_boot_ns=60, sources=("fs",), p=.5,
                         label="INFERRED", detail={})]
    sc = score(det, ref, {"extra": {"decoys": ["pcdecoy001"]}}, {}, spec, 1000,
               ref_window=(0, 40), item_times={"pcdecoy001": 45})
    assert sc["per_role"]["decoy"]["tp"] == 1


@pytest.mark.parametrize("t", ["pcs4yq611w", "pci4al6be3", "pc9vh7h9ta"])
def test_detector_blind_on_fixture(t, monkeypatch):
    import builtins
    real = builtins.open

    def guard(f, *a, **k):
        p = os.fspath(f) if not isinstance(f, int) else ""
        assert "reference" not in p.split(os.sep) and not p.endswith(("ledger.json", "witness.json",
                                                                       "noise.json")), p
        return real(f, *a, **k)
    monkeypatch.setattr(builtins, "open", guard)
    _det(t)


def test_fuse_owner_uid_not_used_for_attribution():
    for e in _det("pci4al6be3"):
        if e.stage == "DELIVERED" and e.item and e.item != "pci4al6be3":
            assert e.detail["uids"] == []  # /sdcard files are owned by MediaProvider's FUSE uid
