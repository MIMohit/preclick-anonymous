"""Visual block code: render and decode.

Layout (all centred in the image): a white quiet-zone card, a 1-unit black square ring, and an
8x8 grid of black/white data cells carrying the 64-bit code word (42-bit nonce + 22-bit CRC).
The ring's outer side is CODE_FRAC * min(W, H), so the code lies wholly inside the central
square: a centre crop to a square, any aspect-preserving resize, and letterboxing keep the code
centred; only its scale changes. The decoder searches over (scale, centre offset), scores each
hypothesis by ring-vs-quiet-zone contrast, then reads cells and verifies the CRC (with a small
Chase-style flip of the least confident cells). Black/white cells survive grey-scale and colour
space changes and chroma subsampling. Cells are ~2.7 px at a 32 px short side.
"""
from __future__ import annotations

import itertools

import numpy as np
from PIL import Image, ImageDraw, ImageOps
from scipy.ndimage import map_coordinates

from .nonce import CODE_BITS, decode_bits, encode_bits, nonce_seed

GRID = 8                 # data cells per side
UNITS = GRID + 2         # ring + data + ring
CODE_FRAC = 0.84         # ring outer side / min(W, H)
QUIET_UNITS = 0.7        # white quiet zone beyond the ring, in units


# ----------------------------------------------------------------------------- render
def _background(w, h, rng_seed, t=0.0):
    rng = np.random.default_rng(rng_seed)
    c0, c1, c2 = (rng.integers(40, 220, 3) for _ in range(3))
    ang = rng.uniform(0, 2 * np.pi) + 0.6 * t
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    u = (np.cos(ang) * xx / max(w, 1) + np.sin(ang) * yy / max(h, 1))
    u = (u - u.min()) / max(np.ptp(u), 1e-6)
    v = 0.5 + 0.5 * np.sin(2 * np.pi * (xx / max(w, 1) * rng.uniform(0.5, 2) + t * 0.5))
    img = (c0[None, None, :] * (1 - u[..., None]) + c1[None, None, :] * u[..., None])
    img = img * (0.8 + 0.2 * v[..., None]) + 0.15 * c2[None, None, :] * v[..., None]
    im = Image.fromarray(np.clip(img, 0, 255).astype(np.uint8), "RGB")
    d = ImageDraw.Draw(im)
    for _ in range(int(rng.integers(3, 8))):
        r = rng.uniform(0.05, 0.2) * min(w, h)
        cx = (rng.uniform(0, 1) * w + t * 0.1 * w * rng.uniform(-1, 1)) % w
        cy = rng.uniform(0, 1) * h
        col = tuple(int(x) for x in rng.integers(30, 230, 3))
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=col)
    return im


def draw_code(im: Image.Image, nonce: str) -> Image.Image:
    """Draw the block code onto `im` (in place, RGB) and return it."""
    w, h = im.size
    m = min(w, h)
    L = CODE_FRAC * m
    u = L / UNITS
    cx, cy = w / 2.0, h / 2.0
    x0, y0 = cx - L / 2, cy - L / 2
    d = ImageDraw.Draw(im)
    q = QUIET_UNITS * u
    d.rectangle([round(x0 - q), round(y0 - q), round(x0 + L + q) - 1, round(y0 + L + q) - 1],
                fill=(255, 255, 255))
    d.rectangle([round(x0), round(y0), round(x0 + L) - 1, round(y0 + L) - 1], fill=(0, 0, 0))
    d.rectangle([round(x0 + u), round(y0 + u), round(x0 + L - u) - 1, round(y0 + L - u) - 1],
                fill=(255, 255, 255))
    bits = encode_bits(nonce)
    for k, b in enumerate(bits):
        if b:
            r, c = divmod(k, GRID)
            xa, ya = x0 + (c + 1) * u, y0 + (r + 1) * u
            d.rectangle([round(xa), round(ya), round(xa + u) - 1, round(ya + u) - 1],
                        fill=(0, 0, 0))
    return im


def render_frame(nonce: str, w: int, h: int, t: float = 0.0, mode="RGB") -> Image.Image:
    im = _background(w, h, nonce_seed(nonce), t)
    draw_code(im, nonce)
    return im.convert(mode) if mode != "RGB" else im


# ----------------------------------------------------------------------------- decode
def _ring_template(n_side=10):
    pts = []
    half_ring = 0.5 - 0.5 / UNITS          # ring centreline
    half_quiet = 0.5 + 0.5 * QUIET_UNITS / UNITS
    s = np.linspace(-0.5 + 0.5 / UNITS, 0.5 - 0.5 / UNITS, n_side)
    ring = np.concatenate([np.stack([s, np.full_like(s, v)], 1) for v in (-half_ring, half_ring)] +
                          [np.stack([np.full_like(s, v), s], 1) for v in (-half_ring, half_ring)])
    sq = np.linspace(-0.5, 0.5, n_side)
    quiet = np.concatenate([np.stack([sq, np.full_like(sq, v)], 1) for v in (-half_quiet, half_quiet)] +
                           [np.stack([np.full_like(sq, v), sq], 1) for v in (-half_quiet, half_quiet)])
    return ring, quiet  # (x, y) in units of L, relative to centre


_RING, _QUIET = _ring_template()
_SUB = np.array(list(itertools.product((-0.22, 0.0, 0.22), repeat=2)))  # in units
_CELL_C = np.array([((c + 1.5) / UNITS - 0.5, (r + 1.5) / UNITS - 0.5)
                    for r in range(GRID) for c in range(GRID)])  # (x, y) in L units


def _sample(g, xs, ys):
    return map_coordinates(g, [ys.ravel(), xs.ravel()], order=1, mode="nearest").reshape(xs.shape)


def _scores(g, cx, cy, L, Ly=None):
    """cx, cy, L (and optional vertical side Ly): 1-D arrays of hypotheses."""
    Ly = L if Ly is None else Ly
    rx = cx[:, None] + L[:, None] * _RING[None, :, 0]
    ry = cy[:, None] + Ly[:, None] * _RING[None, :, 1]
    qx = cx[:, None] + L[:, None] * _QUIET[None, :, 0]
    qy = cy[:, None] + Ly[:, None] * _QUIET[None, :, 1]
    r = _sample(g, rx, ry)
    q = _sample(g, qx, qy)
    return (q.mean(1) - r.mean(1)) - 0.5 * (q.std(1) + r.std(1)), r.mean(1), q.mean(1)


def _read_cells(g, cx, cy, L, Ly=None):
    Ly = L if Ly is None else Ly
    xs = cx + L * _CELL_C[:, 0][:, None] + (L / UNITS) * _SUB[None, :, 0]
    ys = cy + Ly * _CELL_C[:, 1][:, None] + (Ly / UNITS) * _SUB[None, :, 1]
    return _sample(g, xs, ys).mean(1)


def _try_decode(vals, thr, max_flip=2, n_weak=6):
    grid = vals.reshape(GRID, GRID)
    for k in range(4):
        v = np.rot90(grid, k).ravel()
        bits = (v < thr).astype(int)  # dark = 1
        res = decode_bits(list(bits))
        if res:
            return res
        weak = np.argsort(np.abs(v - thr))[:n_weak]
        for nf in range(1, max_flip + 1):
            for combo in itertools.combinations(weak, nf):
                b2 = bits.copy()
                b2[list(combo)] ^= 1
                res = decode_bits(list(b2))
                if res:
                    return res
    return None


def _prep(img: Image.Image, max_side=200):
    if getattr(img, "mode", None) == "P" or img.mode in ("LA", "RGBA", "PA"):
        bg = Image.new("RGBA", img.size, (255, 255, 255, 255))
        img = Image.alpha_composite(bg, img.convert("RGBA"))
    g = ImageOps.grayscale(img.convert("RGB"))
    m = min(g.size)
    if m > max_side:
        s = max_side / m
        g = g.resize((max(1, round(g.size[0] * s)), max(1, round(g.size[1] * s))), Image.BOX)
    a = np.asarray(g, dtype=np.float32) / 255.0
    return a


_LGRID = np.geomspace(0.28, 1.0, 36)


def _search(g, aspects):
    h, w = g.shape
    m = min(w, h)
    offs = np.linspace(-0.15, 0.15, 13) * m
    AA, LL, DX, DY = np.meshgrid(np.asarray(aspects, float), m * _LGRID, offs, offs, indexing="ij")
    cx = w / 2 + DX.ravel()
    cy = h / 2 + DY.ravel()
    sa = np.sqrt(AA.ravel())
    L, Ly = LL.ravel() * sa, LL.ravel() / sa
    sc, _, _ = _scores(g, cx, cy, L, Ly)
    order = np.argsort(-sc)
    seeds = []
    for i in order:
        if len(seeds) >= 6:
            break
        if all(abs(L[i] - L[j]) > 0.04 * m or abs(Ly[i] - Ly[j]) > 0.04 * m
               or abs(cx[i] - cx[j]) > 0.02 * m or abs(cy[i] - cy[j]) > 0.02 * m for j in seeds):
            seeds.append(i)
    stepr = _LGRID[1] / _LGRID[0] - 1
    stepO = offs[1] - offs[0]
    cands = []
    for i in seeds:
        fr = 1 + np.linspace(-stepr, stepr, 9)
        fo = np.linspace(-stepO, stepO, 9)
        A, B, C = np.meshgrid(fr, fo, fo, indexing="ij")
        fcx, fcy = cx[i] + B.ravel(), cy[i] + C.ravel()
        fL, fLy = L[i] * A.ravel(), Ly[i] * A.ravel()
        s2, rm, qm = _scores(g, fcx, fcy, fL, fLy)
        j = int(np.argmax(s2))
        best = (s2[j], fcx[j], fcy[j], fL[j], fLy[j], rm[j], qm[j])
        # local anisotropic refinement
        asp = np.geomspace(0.8, 1.25, 9)
        fl2 = np.sqrt(best[3] * best[4]) * np.linspace(0.94, 1.06, 5)
        a0 = best[3] / best[4]
        A, B = np.meshgrid(asp * a0, fl2, indexing="ij")
        Lx, Lyy = (B * np.sqrt(A)).ravel(), (B / np.sqrt(A)).ravel()
        n = Lx.size
        s3, rm3, qm3 = _scores(g, np.full(n, best[1]), np.full(n, best[2]), Lx, Lyy)
        k = int(np.argmax(s3))
        if s3[k] > best[0]:
            best = (s3[k], best[1], best[2], Lx[k], Lyy[k], rm3[k], qm3[k])
        cands.append(best)
    cands.sort(key=lambda t: -t[0])
    for _s, x, y, Lx_, Ly_, rm, qm in cands[:4]:
        if qm - rm < 0.12:
            continue
        thr = (rm + qm) / 2
        for dx, dy, dl in [(0, 0, 0)] + [(a, b, 0) for a in (-0.5, 0.5) for b in (-0.5, 0.5)] + \
                          [(0, 0, -0.01), (0, 0, 0.01)]:
            vals = _read_cells(g, x + dx, y + dy, Lx_ * (1 + dl), Ly_ * (1 + dl))
            res = _try_decode(vals, thr)
            if res:
                return res
    return None


def decode_image(img: Image.Image, anisotropic: bool = True) -> str | None:
    """Recover a nonce from an image (or derived thumbnail). None if no valid code found."""
    g = _prep(img)
    if min(g.shape) < 12:
        return None
    res = _search(g, [1.0])
    if res is None and anisotropic:
        # fallback for thumbnailers that squash the whole image into a fixed box
        res = _search(g, [a for a in np.geomspace(0.4, 2.5, 9) if abs(np.log(a)) > 0.1])
    return res
