"""Regression tests from REAL Matrix/Element data (tests/pc2/fixtures/matrix_real, see
REAL_DERIVED.txt).

Bug 1 (reference plane): the notification sound (OGG/Vorbis decoded by mediaserver /
media.swcodec ~0.44 s after Element touched the JPEG) was bound to the JPEG item by cross-pid
time attribution. Bug 2 (investigator plane): Element's full original download
(cache/downloads/<session>/F/<md5>/<file>) was labelled THUMBNAIL.
"""
import json
import os
import shutil

from pc2.common.schema import RefEvent

ROOT = os.path.join(os.path.dirname(__file__), "fixtures", "matrix_real", "pc7d7o2h60")
ITEM = "pc7d7o2h60"


def _events():
    with open(os.path.join(ROOT, "ref_window.jsonl")) as f:
        return [RefEvent(**json.loads(l)) for l in f if l.strip()]


def test_real_derived_marker():
    assert os.path.exists(os.path.join(ROOT, "..", "REAL_DERIVED.txt"))


def test_notification_sound_not_bound_to_jpeg():
    from pc2.observe.reference import assign_stages, attribute
    ev = _events()
    with open(os.path.join(ROOT, "item_kinds.json")) as f:
        kinds = {k: set(v) for k, v in json.load(f).items()}
    attribute(ev, 5_000_000_000, kinds)
    meta = {}
    assign_stages(ev, meta)
    audio = [e for e in ev if (e.probe or "").startswith(("c2_vorbis", "c2_opus", "ext_ogg"))
             or "vorbis" in (e.probe or "")]
    assert audio, "fixture must contain the Vorbis/OGG work"
    assert all(e.item != ITEM for e in audio)
    daemons = [e for e in ev if e.kind in ("uprobe", "slice") and e.selinux in
               ("u:r:mediaserver:s0", "u:r:mediaswcodec:s0", "u:r:mediaextractor:s0")]
    assert all(e.item != ITEM for e in daemons), "no media-daemon event may claim the JPEG"
    # SystemUI decodes the notification picture through Element's FileProvider
    sui = [e for e in ev if e.item == ITEM and "systemui" in (e.detail.get("process_name") or "")
           and "DECODED" in (e.detail.get("stages") or [])]
    assert sui and all(e.detail.get("attribution") == "via_provider" for e in sui)
    assert all(e.detail.get("render_context") == "notification" for e in sui)
    assert any(e.probe == "sk_jpeg_getpixels" for e in sui)
    # SystemUI's PNG (avatar) bursts must not be bound to the JPEG
    assert not any(e.item == ITEM and (e.probe or "").startswith(("sk_png", "png_")) for e in ev)
    # DELIVERED = Element's first create (.part, then renamed into place); never THUMBNAIL
    deliv = [e for e in ev if e.item == ITEM and "DELIVERED" in (e.detail.get("stages") or [])]
    assert len(deliv) == 1 and deliv[0].path.endswith(".jpg.part")
    assert not any(e.item == ITEM and e.kind in ("open", "rename") and
                   "THUMBNAIL" in (e.detail.get("stages") or []) for e in ev)
    assert meta["reference_unavailable"] == ["NOTIFIED"]


def test_element_download_is_delivered_not_thumbnail(tmp_path):
    from pc2.observe.parsers import parse
    t = tmp_path / "trial"
    shutil.copytree(ROOT, t)
    obs = [o for o in parse(str(t), "fullfs") if o.source == "appdata"]
    by = {o.device_path.split("/im.vector.app/")[1].split("/")[1]: o for o in obs}
    dl = [o for o in obs if "/cache/downloads/" in o.device_path]
    assert len(dl) == 1 and dl[0].stage == "DELIVERED"
    assert dl[0].detail["copy_verdict"] == "copy"
    glide = [o for o in obs if "/image_manager_disk_cache/" in o.device_path]
    assert glide and all(o.stage == "THUMBNAIL" for o in glide)
    assert not any("ShortcutInfoCompatSaver" in o.device_path for o in obs), "app UI icons are not items"
    assert by  # non-empty


def test_downscaled_copy_is_thumbnail(tmp_path):
    """Derived from the real download: a half-size re-encode next to the original is a THUMBNAIL."""
    from PIL import Image
    from pc2.observe.derivative import classify
    src = os.path.join(ROOT, "artifacts", "files", "data", "data", "im.vector.app", "cache", "downloads")
    orig = next(os.path.join(r, f) for r, _d, fs in os.walk(src) for f in fs if f.endswith(".jpg"))
    small = tmp_path / "small.jpg"
    with Image.open(orig) as im:
        im.resize((im.width // 2, im.height // 2)).save(small, "JPEG")
    same = tmp_path / "same.jpg"
    with Image.open(orig) as im:
        im.save(same, "JPEG", quality=70)
    assert classify(str(small), "/data/data/x.app/cache/a/small.jpg", [orig])[0] == "derivative"
    assert classify(str(same), "/data/data/x.app/cache/a/same.jpg", [orig])[0] == "copy"
    assert classify(orig, "/data/data/x.app/cache/a/o.jpg", [orig])[0] in ("copy", "unknown")
