"""Regression tests for the second main1 audit round (REAL-derived fixture
tests/pc2/fixtures/main1_real2, see REAL_DERIVED.txt).

R1  decode_then_write bound Glide avatar writes to the item; now verified by content.
R2  frame extraction (getFrameAtTime/extractFrame/findThumbnailSample) carries DECODER_INIT +
    DECODED when the codec fired; the ringtone's makeExtractor starts its own daemon burst.
R3  decoy pushed before the trace started: not in the trace; DELIVERED is out_of_ref_window.
R4  goldfish codec probes in the catalogue; unresolved probes are harmless; probes.json rebuilt.
P1  MessagingStyle image messages -> SystemUI DECODED with the app-private path.
P2  MediaStore re-index (old date_added, new generation) -> INDEXED with time_unknown;
    presence-only scoring.
D1  inferred PARSED (from MediaStore METADATA or DECODED), reported separately.
"""
import json
import os
import shutil

import pytest

from pc2.common.schema import Observation, RefEvent

ROOT = os.path.join(os.path.dirname(__file__), "fixtures", "main1_real2")


def _events(d):
    with open(os.path.join(ROOT, d, "ref_window.jsonl")) as f:
        return [RefEvent(**json.loads(l)) for l in f if l.strip()]


def _kinds(ev):
    out = {}
    for e in ev:
        if e.item and e.detail.get("file_kind"):
            out.setdefault(e.item, set()).add(e.detail["file_kind"])
    return out


def _ref_pipeline(d, trial_dir=None):
    from pc2.observe.reference import assign_stages, attribute, trial_originals
    ev = _events(d)
    trial_dir = trial_dir or os.path.join(ROOT, d)
    attribute(ev, 5_000_000_000, _kinds(ev))
    meta = {"_trial_dir": trial_dir}
    assign_stages(ev, meta, originals=trial_originals(trial_dir))
    return {e.ref_id: e for e in ev}, meta


def test_real_derived_marker():
    assert "REAL-DATA-DERIVED" in open(os.path.join(ROOT, "REAL_DERIVED.txt")).read()


# ------------------------------------------------------------------------------------- R1
def test_r1_avatar_glide_writes_not_bound():
    ev, meta = _ref_pipeline("pcs4yq611w_ref")
    for rid in ("k592", "k613"):  # e80b34c8...0.tmp, 0e69c904...0.tmp: avatars
        e = ev[rid]
        assert e.item is None, (rid, e.item)
        assert e.detail["dtw_check"] == "mismatch" and e.detail["dtw_rejected_item"] == "pcs4yq611w"
        assert "THUMBNAIL" not in (e.detail.get("stages") or [])
    assert meta["post_hoc"]["decode_then_write"]["dropped"] >= 2
    # the real derivatives of the item still resolve by content (rename into place)
    real = [e for e in ev.values() if e.kind == "rename" and e.item == "pcs4yq611w"]
    assert {os.path.basename(e.path)[:8] for e in real} >= {"d2b3db79", "fc4624e3"}
    glide_thumbs = [e for e in ev.values() if e.item == "pcs4yq611w" and e.path and
                    any(k in e.path for k in ("e80b34c8", "0e69c904"))]
    assert not glide_thumbs


def test_r1_verify_derivative_on_real_files():
    from pc2.observe.reference import _verify_derivative
    base = os.path.join(ROOT, "pcs4yq611w_ref", "reference", "files", "data", "user", "0", "im.vector.app",
                        "cache", "image_manager_disk_cache")
    orig = [os.path.join(ROOT, "pcs4yq611w_ref", ".media", "media_fa20927e.gif")]
    f = {n[:8]: os.path.join(base, n) for n in os.listdir(base)}
    assert _verify_derivative("pcs4yq611w", f["d2b3db79"], orig)[0] == "decode"
    assert _verify_derivative("pcs4yq611w", f["e80b34c8"], orig)[0] == "mismatch"
    assert _verify_derivative("pcs4yq611w", f["0e69c904"], orig)[0] == "mismatch"


def test_r1_no_pulled_copy_keeps_binding_unverified(tmp_path):
    d = tmp_path / "t"
    shutil.copytree(os.path.join(ROOT, "pcs4yq611w_ref"), d)
    for p in d.rglob("e80b34c8*"):
        p.unlink()
    from pc2.observe.reference import assign_stages, attribute, trial_originals
    with open(d / "ref_window.jsonl") as f:
        ev = [RefEvent(**json.loads(l)) for l in f if l.strip()]
    for e in ev:  # the copy is gone, so nothing points at it any more
        if e.path and "e80b34c8" in e.path:
            e.detail.pop("pulled", None)
    attribute(ev, 5_000_000_000, _kinds(ev))
    assign_stages(ev, {"_trial_dir": str(d)}, originals=trial_originals(str(d)))
    k = next(e for e in ev if e.ref_id == "k592")
    assert k.item == "pcs4yq611w" and k.detail["dtw_verified"] is False
    assert k.detail["dtw_check"] == "no_pulled_copy"
    assert next(e for e in ev if e.ref_id == "k613").item is None  # its copy still says avatar


# ------------------------------------------------------------------------------------- R2
def test_r2_frame_extraction_carries_decode_stages():
    ev, _ = _ref_pipeline("pc6icknhvw_ref")
    item = "pc6icknhvw"
    for rid in ("u108", "u111", "u114"):  # framedecoder_init, c2_avc_oninit, c2_avc_process
        assert ev[rid].item == item, (rid, ev[rid].detail.get("attribution"))
    for rid in ("u100", "u101", "u106", "u113"):  # getFrameAtTime (JNI, SMR), thumbsample, extractFrame
        st = ev[rid].detail.get("stages")
        assert ev[rid].item == item and {"THUMBNAIL", "DECODER_INIT", "DECODED"} <= set(st), (rid, st)
    # the notification sound (own makeExtractor 268 ms later) still never binds to the mp4
    # (extractor sniffers inside the mp4 request are format-agnostic and stay bound)
    for e in ev.values():
        if (e.probe or "").startswith(("ext_ogg", "c2_vorbis")) and not e.probe.endswith("_sniff"):
            assert e.item != item, e.ref_id


def test_r2_request_entry_splits_daemon_burst():
    ev, _ = _ref_pipeline("pc6icknhvw_ref")
    assert ev["u133"].probe == "extsvc_make_extractor"
    assert ev["u133"].item is None and ev["u141"].item is None  # rejected by its own OGG init
    assert ev["u84"].item == "pc6icknhvw"  # smr_setdatasource of the frame extraction kept


# ------------------------------------------------------------------------------------- R3
def test_r3_decoy_push_precedes_trace():
    from pc2.analysis.load import decoy_times, load_trial, ref_window
    d = os.path.join(ROOT, "pc740luiv1")
    tr = load_trial(d)
    w0, _w1 = ref_window(tr)
    t_push = decoy_times(tr)["pcz1lugrzy"]
    lines = [l for l in open(os.path.join(d, "reference", "trace_raw_head.txt")) if not l.startswith("#")]
    first_ts = float(lines[0].split(": ", 1)[0].split()[-1]) * 1e9
    assert t_push < first_ts < w0 + 1e6  # push completed before the first traced line
    opens = [l for l in lines if "media_fee09990.png" in l]
    assert opens, "MediaProvider's scan of the decoy is in the trace"
    for l in opens:  # ... but only reads: no O_CREAT/O_WRONLY open (adbd's create preceded tracing)
        fl = int(l.rsplit("flags=", 1)[1], 16)
        assert not (fl & 0x40) and (fl & 0x3) == 0, l
    assert "sync svc" not in lines[0]


def test_r3_early_decoy_delivered_out_of_window():
    from pc2.analysis.load import decoy_times, decoys_of, ledger_main, load_trial, ref_window
    from pc2.common.schema import DetectedEvent
    from pc2.correlate import score
    d = os.path.join(ROOT, "pc740luiv1")
    tr = load_trial(d)
    t_push = decoy_times(tr)["pcz1lugrzy"]
    det = [DetectedEvent(item="pcz1lugrzy", stage="DELIVERED", t_boot_ns=t_push, sources=("fs",), p=.5,
                         label="INFERRED", detail={"t_res_ns": 4_000_000})]
    kw = dict(anchors=(tr["anchor_pre"], tr["anchor_post"]), unavailable_stages={"NOTIFIED"})
    sc = score(det, tr["ref_events"], ledger_main(tr), tr["witness"], tr["spec"], 2_000_000_000,
               decoys_of(tr), ref_window=ref_window(tr), item_times=decoy_times(tr), **kw)
    u = next(u for u in sc["units"] if u["item"] == "pcz1lugrzy" and u["stage"] == "DELIVERED")
    assert u["outcome"] == "out_of_ref_window"
    # INDEXED of the same decoy has reference truth and is scored normally
    assert next(u for u in sc["units"] if u["item"] == "pcz1lugrzy" and u["stage"] == "INDEXED")["truth"]
    sc2 = score(det, tr["ref_events"], ledger_main(tr), tr["witness"], tr["spec"], 2_000_000_000,
                decoys_of(tr), **kw)
    assert next(u for u in sc2["units"] if u["item"] == "pcz1lugrzy" and u["stage"] == "DELIVERED")["outcome"] == "fp"


# ------------------------------------------------------------------------------------- R4
def test_r4_goldfish_catalogue_and_family():
    from pc2.observe import probecat
    from pc2.observe.reference import CODEC_DECODE_RE, CODEC_INIT_RE, event_family
    names = {e[0]: e for e in probecat.CATALOGUE}
    for n in ("c2_gfavc_oninit", "c2_gfavc_process", "c2_gfvp9_process", "c2_aac_process"):
        assert n in names
    assert names["c2_gfavc_process"][1] == "/vendor/lib64/libcodec2_goldfish_avcdec.so"
    assert CODEC_INIT_RE.match("c2_gfavc_oninit") and CODEC_DECODE_RE.match("c2_gfavc_process")
    e = RefEvent(ref_id="u", kind="uprobe", stage="DECODED", t_boot_ns=0, pid=1, probe="c2_gfavc_process")
    assert "mp4" in event_family(e)


class _FakeDev:
    def __init__(self):
        self.pulled = []

    def sh(self, cmd, **kw):
        return "fp/test\n" if "ro.build.fingerprint" in cmd else ""

    def pull(self, remote, local, check=False):
        self.pulled.append(remote)  # library not on this "device": nothing written


def test_r4_unresolved_probe_harmless(tmp_path):
    from pc2.observe import reference as R
    doc = R.build_probes(_FakeDev(), out_path=str(tmp_path / "probes.json"), cache_dir=str(tmp_path / "libs"))
    gf = [p for p in doc["probes"] if p["name"].startswith("c2_gf")]
    assert gf and all(not p["resolved"] and p["reason"] == "library not present on device" for p in gf)
    script = R._setup_script([p for p in doc["probes"] if p["resolved"]], 1024, True)
    assert "c2_gf" not in script  # only resolved probes are registered


def test_r4_stale_probes_json_is_rebuilt(tmp_path, monkeypatch):
    from pc2.observe import reference as R
    p = tmp_path / "probes.json"
    old = {"fingerprint": "fp/test", "probes": [{"name": "jpeg_read_header", "resolved": True}]}
    p.write_text(json.dumps(old))
    calls = []
    monkeypatch.setattr(R, "build_probes", lambda dev, path: calls.append(path) or {"rebuilt": True})
    assert R.load_probes(_FakeDev(), str(p)) == {"rebuilt": True} and calls
    full = {"fingerprint": "fp/test", "probes": [{"name": e[0]} for e in R.probecat.CATALOGUE]}
    p.write_text(json.dumps(full))
    calls.clear()
    assert R.load_probes(_FakeDev(), str(p))["fingerprint"] == "fp/test" and not calls


# ------------------------------------------------------------------------------------- P1
def test_p1_messagingstyle_image_rendered_by_systemui(tmp_path):
    from pc2.observe.parsers import parse
    d = tmp_path / "pc6vu0sr7g"
    shutil.copytree(os.path.join(ROOT, "pc6vu0sr7g"), d)
    obs = parse(str(d), "fullfs")
    notif = [o for o in obs if o.source == "notification" and o.stage == "NOTIFIED"]
    assert notif and notif[0].detail["has_picture"] and notif[0].detail["picture_source"] == "messages_uri"
    dec = [o for o in obs if o.source == "notification" and o.stage == "DECODED"]
    assert len(dec) == 1
    o = dec[0]
    assert o.process == o.package == "com.android.systemui"
    assert o.detail["render_context"] == "notification"
    assert o.t_raw_ns == notif[0].t_raw_ns and o.t_res_ns == 1_000_000_000
    assert o.device_path.startswith("/data/data/im.vector.app/cache/downloads/") and \
        o.device_path.endswith("/media_8f40db86.webp.jpg")
    assert any(x.device_path == o.device_path and x.stage == "DELIVERED" for x in obs)
    # the detector binds it to the pulled download by path join, close to the reference render
    from pc2.correlate import detect_trial
    ev = detect_trial(str(d), write=False)
    de = [e for e in ev if e.stage == "DECODED" and e.item == "pc6vu0sr7g"]
    assert de and "join" in de[0].detail["bind_methods"]
    with open(os.path.join(ROOT, "pc6vu0sr7g", "ref_systemui.jsonl")) as f:
        ref = [json.loads(l) for l in f]
    ref_dec = [r["t_boot_ns"] for r in ref if "DECODED" in (r["detail"].get("stages") or [])]
    assert ref_dec and abs(de[0].t_boot_ns - min(ref_dec)) < 2_000_000_000


def test_p1_provider_paths():
    from pc2.observe.parsers import provider_path
    assert provider_path("content://eu.siacs.conversations.files/attachments/20570f96-da7d-40d4-975b-"
                         "951724c0b5a2.mp4") == \
        "/data/data/eu.siacs.conversations/files/attachments/20570f96-da7d-40d4-975b-951724c0b5a2.mp4"
    assert provider_path("content://im.vector.app.mx-sdk.fileprovider/downloads/downloads/a/F/b/x%20y.jpg") == \
        "/data/data/im.vector.app/cache/downloads/a/F/b/x y.jpg"
    assert provider_path("content://other.app/x") is None


# ------------------------------------------------------------------------------------- P2
DECOYS = ("pcxyd92zg3", "pcjtegc7ch", "pc584wkwlh")


def _p2_obs(tmp_path):
    from pc2.observe.parsers import parse
    d = tmp_path / "pc3bmt76um"
    shutil.copytree(os.path.join(ROOT, "pc3bmt76um"), d)
    return d, parse(str(d), "fullfs")


def test_p2_reindex_emits_presence_only_indexed(tmp_path):
    d, obs = _p2_obs(tmp_path)
    ms = [o for o in obs if o.source == "mediastore"]
    re_ = [o for o in ms if o.detail.get("reindexed")]
    assert {o.stage for o in re_} == {"INDEXED", "METADATA"}
    assert len([o for o in re_ if o.stage == "INDEXED"]) == 3
    for o in re_:
        assert o.detail["time_unknown"] is True and o.detail["g_start"] == 435
        assert o.detail["date_added_s"] * 10**9 < o.t_raw_ns  # old row; t_raw is only a bound
        assert o.clock_domain == "FS"
    # rows whose file was not touched in the window are not re-index evidence
    assert all(o.detail.get("reindexed") for o in ms)


def test_p2_presence_only_scoring(tmp_path):
    d, _obs = _p2_obs(tmp_path)
    from pc2.analysis.load import decoy_times, decoys_of, ledger_main, load_trial, ref_window
    from pc2.correlate import detect_trial, score
    ev = detect_trial(str(d), write=False)
    idx = {e.item: e for e in ev if e.stage == "INDEXED" and e.item}
    # pcxyd92zg3's PNG was never pulled (no content to bind): its row stays unbound, never guessed
    pulled = ("pcjtegc7ch", "pc584wkwlh")
    assert set(idx) == set(pulled)
    assert all(idx[i].detail.get("time_unknown") for i in pulled)
    tr = load_trial(str(d))
    sc = score(ev, tr["ref_events"], ledger_main(tr), tr["witness"], tr["spec"], 2_000_000_000,
               decoys_of(tr), anchors=(tr["anchor_pre"], tr["anchor_post"]),
               unavailable_stages={"NOTIFIED"}, ref_window=ref_window(tr), item_times=decoy_times(tr))
    us = {(u["item"], u["stage"]): u for u in sc["units"]}
    hit = [i for i in pulled if us[(i, "INDEXED")]["truth"]]
    assert hit, "reference has INDEXED for the re-indexed decoys"
    for i in hit:
        assert us[(i, "INDEXED")]["outcome"] == "tp" and us[(i, "INDEXED")]["presence_only"]
    assert sc["per_stage"]["INDEXED"]["tp_presence"] == len(hit)
    assert not any(s == "INDEXED" for s, _dom, _err in sc["ts_errors"])  # no timing claimed


# ------------------------------------------------------------------------------------- D1
def test_d1_inferred_parsed_from_mediastore_metadata(tmp_path):
    d, _obs = _p2_obs(tmp_path)
    from pc2.correlate import detect_trial
    ev = detect_trial(str(d), write=False)
    par = [e for e in ev if e.stage == "PARSED" and e.item in DECOYS]
    assert len(par) == 2 and all(e.sources == ("inferred",) and e.label == "INFERRED" for e in par)
    assert all(e.detail["inferred"] and "metadata_mediastore" in e.detail["inference_rules"] for e in par)
    assert all(e.detail.get("time_unknown") for e in par)  # supported only by re-index rows
    assert not [e for e in detect_trial(str(d), write=False, infer_parsed=False) if e.stage == "PARSED"]


def test_d1_inferred_parsed_from_decoded_and_split(tmp_path):
    d = tmp_path / "pc6vu0sr7g"
    shutil.copytree(os.path.join(ROOT, "pc6vu0sr7g"), d)
    from pc2.observe.parsers import parse
    parse(str(d), "fullfs")
    from pc2.correlate import detect_trial
    ev = detect_trial(str(d), write=False)
    p = [e for e in ev if e.stage == "PARSED" and e.item == "pc6vu0sr7g"]
    dec = next(e for e in ev if e.stage == "DECODED" and e.item == "pc6vu0sr7g")
    assert len(p) == 1 and p[0].detail["inference_rules"] == ["decoded"]
    assert p[0].t_boot_ns == dec.t_boot_ns and p[0].label == "INFERRED"
    import pandas as pd
    from pc2.analysis.evaluate import parsed_split
    units = pd.DataFrame([
        dict(stage="PARSED", detected=True, inferred=True, truth=True, outcome="tp", presence_only=False),
        dict(stage="PARSED", detected=True, inferred=False, truth=True, outcome="tp", presence_only=False),
        dict(stage="PARSED", detected=True, inferred=True, truth=False, outcome="fp", presence_only=False),
        dict(stage="PARSED", detected=False, inferred=None, truth=True, outcome="fn", presence_only=False)])
    s = parsed_split(units)
    assert s["direct"]["tp"] == 1 and s["inferred"]["tp"] == 1 and s["inferred"]["fp"] == 1
    assert s["truth_units"] == 3 and s["fn_undetected"] == 1


def test_d1_is_an_ablation_dimension():
    from pc2.analysis.evaluate import DEFAULT_CFG
    import inspect
    from pc2.analysis import evaluate
    assert DEFAULT_CFG["infer_parsed"] is True
    assert '"infer_parsed", [True, False]' in inspect.getsource(evaluate.all_ablations)


# ------------------------------------------------------------------------------------- reprocess
def test_reprocess_skips_incomplete_and_backs_up(tmp_path):
    from pc2.runner.reprocess import completed_trials, reprocess_trial
    run = tmp_path / "run"
    for name, st in (("pc6vu0sr7g", {"ok": True}), ("pcbad00001", {"ok": False, "error": "x"}),
                     ("pcnostat01", None)):
        shutil.copytree(os.path.join(ROOT, "pc6vu0sr7g"), run / name)
        if st is not None:
            (run / name / "status.json").write_text(json.dumps(st))
    ok, skipped = completed_trials(str(run))
    assert [os.path.basename(t) for t in ok] == ["pc6vu0sr7g"]
    assert {n for n, _ in skipped} == {"pcbad00001", "pcnostat01"}
    td = ok[0]
    (run / "pc6vu0sr7g" / "observations.jsonl").write_text("")
    r = reprocess_trial(td, reference=False)
    assert r["n_obs_full"] > 0 and r["n_det"] > 0
    for fn in ("observations.jsonl", "observations_stock.jsonl", "observations.v1.jsonl",
               "detected.jsonl", "detected_stock.jsonl"):
        assert os.path.exists(os.path.join(td, fn)), fn
    stock = [json.loads(l) for l in open(os.path.join(td, "observations_stock.jsonl"))]
    assert not any(o["source"] == "appdata" for o in stock)


def test_p1_render_window_does_not_void_heif_decode(tmp_path):
    """pceue7iq8t: the HEIC notification picture is decoded by SystemUI ~0.47 s after the post,
    through the HEVC decoder. With the render timed at the bare post time, DECODED preceded
    DECODER_INIT and the stage-order contradiction made both UNKNOWN (tp -> fn)."""
    from pc2.observe.parsers import parse
    from pc2.correlate import detect_trial
    d = tmp_path / "pceue7iq8t"
    shutil.copytree(os.path.join(ROOT, "pceue7iq8t"), d)
    parse(str(d), "fullfs")
    ev = {e.stage: e for e in detect_trial(str(d), write=False) if e.item == "pceue7iq8t"}
    assert ev["DECODED"].label != "UNKNOWN" and ev["DECODER_INIT"].label != "UNKNOWN"
    assert "notification" in ev["DECODED"].sources
    with open(os.path.join(ROOT, "pceue7iq8t", "ref_decode.jsonl")) as f:
        ref = [json.loads(l) for l in f]
    for st in ("DECODED", "DECODER_INIT"):
        ts = [r["t_boot_ns"] for r in ref if st in r["detail"]["stages"]]
        assert min(abs(ev[st].t_boot_ns - t) for t in ts) < 2_000_000_000
