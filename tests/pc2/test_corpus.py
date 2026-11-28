"""Corpus: well-formedness, round-trip decoding, and visual/acoustic robustness."""
import gzip
import json
import os
import random
import subprocess

import numpy as np
import pytest
from PIL import Image

from pc2.corpus import (FORMATS, decode, decode_all, decode_meta, generate, is_nonce, new_nonce,
                        phash, phash_distance)
from pc2.corpus.nonce import decode_bits, encode_bits
from pc2.corpus.robustness import IMAGE_TRANSFORMS, audio_row, base_images
from pc2.corpus.visual import decode_image

NONCES = ["pcabc12345", "pc0z9y8x7w"]


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    d = tmp_path_factory.mktemp("corpus")
    return {(n, f): generate(n, f, str(d / n)) for n in NONCES for f in FORMATS}


def test_nonce_codec():
    rng = random.Random(0)
    for _ in range(200):
        n = new_nonce(rng)
        assert is_nonce(n)
        assert decode_bits(encode_bits(n)) == n
    bits = encode_bits("pcabc12345")
    bits[5] ^= 1
    assert decode_bits(bits) is None
    assert new_nonce(np.random.default_rng(1)).startswith("pc")


def test_registry():
    for k in ("jpeg", "png", "webp", "heif", "gif_anim", "webp_anim", "tgs", "mp4_h264",
              "webm_vp9", "mp3", "ogg_opus", "m4a_aac", "pdf"):
        assert k in FORMATS, k
        assert {"ext", "mime", "category"} <= set(FORMATS[k])


def test_deterministic(tmp_path):
    a = generate("pcabc12345", "png", str(tmp_path / "a"))
    b = generate("pcabc12345", "png", str(tmp_path / "b"))
    assert open(a, "rb").read() == open(b, "rb").read()
    assert "pcabc12345" not in os.path.basename(a)  # default names are nonce-free


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_well_formed(corpus, fmt):
    for n in NONCES:
        p = corpus[(n, fmt)]
        assert os.path.getsize(p) > 0
        cat = FORMATS[fmt]["category"]
        if fmt == "tgs":
            doc = json.loads(gzip.decompress(open(p, "rb").read()))
            assert doc["w"] == doc["h"] == 512 and doc["fr"] == 60
            assert doc["op"] / doc["fr"] <= 3.0 and os.path.getsize(p) < 64 * 1024
        elif fmt == "pdf":
            data = open(p, "rb").read()
            assert data.startswith(b"%PDF-") and b"%%EOF" in data[-64:] and b"xref" in data
        elif cat in ("image", "animated", "sticker"):
            with Image.open(p) as im:
                im.load()
                nf = getattr(im, "n_frames", 1)
                if cat in ("animated", "sticker"):
                    assert nf > 1
                for i in range(nf):
                    im.seek(i)
                    im.load()
        if cat in ("video", "audio", "image", "animated") and fmt not in ("heif", "avif"):
            r = subprocess.run(["ffprobe", "-v", "error", "-show_streams", "-of", "json", p],
                               capture_output=True, text=True)
            assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
            streams = json.loads(r.stdout)["streams"]
            kinds = {s["codec_type"] for s in streams}
            if cat == "video":
                assert kinds == {"video", "audio"}
            if cat == "audio":
                assert "audio" in kinds


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_roundtrip(corpus, fmt):
    for n in NONCES:
        p = corpus[(n, fmt)]
        assert decode(p) == n
        assert decode_meta(p) == n
        r = decode_all(p)
        if FORMATS[fmt]["visual"]:
            assert r["visual"] == n, fmt
        if FORMATS[fmt]["audio"]:
            assert r["audio"] == n, fmt


VIS = [f for f in sorted(FORMATS) if FORMATS[f]["visual"]]
ROBUST_REQUIRED = ["fit64", "fit48", "crop96", "crop48", "jpeg50", "jpeg50+crop48", "webp",
                   "webp+fit64", "grey"]


@pytest.mark.parametrize("fmt", VIS)
def test_visual_robustness(corpus, fmt):
    for n in NONCES:
        ims = base_images(corpus[(n, fmt)], fmt)  # video: ffmpeg frame extraction
        assert ims, fmt
        for name in ROBUST_REQUIRED + ["fit32", "crop32"]:
            got = decode_image(IMAGE_TRANSFORMS[name](ims[0]))
            if name in ROBUST_REQUIRED:
                assert got == n, (fmt, name)
            else:
                assert got in (n, None), (fmt, name)  # never a wrong nonce


@pytest.mark.parametrize("fmt", ["ogg_opus", "mp4_h264"])
def test_audio_robustness(corpus, fmt):
    row = audio_row(corpus[(NONCES[0], fmt)])
    assert all(v == NONCES[0] for v in row.values()), row


def test_no_false_positive(tmp_path):
    rng = np.random.default_rng(3)
    for i in range(5):
        a = (rng.random((120, 160, 3)) * 255).astype(np.uint8)
        im = Image.fromarray(a)
        assert decode_image(im) is None
        p = tmp_path / f"n{i}.png"
        im.save(p)
        assert decode(str(p)) is None
    # a checkerboard (adversarially code-like) must not decode
    cb = np.kron((np.indices((10, 10)).sum(0) % 2) * 255, np.ones((20, 20))).astype(np.uint8)
    assert decode_image(Image.fromarray(cb)) is None


def test_phash_binds_thumbnails(corpus, tmp_path):
    a, b = (corpus[(n, "jpeg")] for n in NONCES)
    thumb = tmp_path / "t.jpg"
    with Image.open(a) as im:
        im.thumbnail((96, 96))
        im.save(thumb, quality=60)
    ha, hb, ht = phash(a), phash(b), phash(str(thumb))
    assert phash_distance(ha, ht) < phash_distance(hb, ht)
    assert phash(corpus[(NONCES[0], "mp3")]) is None
