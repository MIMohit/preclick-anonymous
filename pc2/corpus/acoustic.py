"""Acoustic nonce channel: 4-FSK tone sequence carrying the 64-bit code word.

Frame = 8 preamble symbols + 32 data symbols (2 bits each), 70 ms per symbol (2.8 s), tones at
700/1100/1500/1900 Hz (inside the narrowband speech band, so it survives Opus/AAC/MP3/AMR
transcoding and 8-16 kHz resampling). The frame is repeated to fill the clip, over a quiet
low-frequency benign pad.
"""
from __future__ import annotations

import numpy as np

from .nonce import CODE_BITS, decode_bits, encode_bits, nonce_seed

TONES = (700.0, 1100.0, 1500.0, 1900.0)
SYM_S = 0.070
PREAMBLE = (0, 3, 0, 3, 1, 2, 1, 2)
N_DATA = CODE_BITS // 2
FRAME_SYMS = len(PREAMBLE) + N_DATA
FRAME_S = FRAME_SYMS * SYM_S
GAP_S = 0.35


def _symbols(nonce):
    bits = encode_bits(nonce)
    return list(PREAMBLE) + [bits[2 * i] * 2 + bits[2 * i + 1] for i in range(N_DATA)]


def synth(nonce: str, duration_s: float, sr: int = 48000, amp: float = 0.35) -> np.ndarray:
    rng = np.random.default_rng(nonce_seed(nonce))
    n = int(duration_s * sr)
    t = np.arange(n) / sr
    base = rng.choice([110.0, 130.81, 146.83, 164.81, 196.0])
    pad = 0.05 * np.sin(2 * np.pi * base * t) + 0.03 * np.sin(2 * np.pi * base * 1.5 * t)
    pad *= 0.6 + 0.4 * np.sin(2 * np.pi * rng.uniform(0.2, 0.6) * t) ** 2
    out = pad + 0.003 * rng.standard_normal(n)
    ns = int(SYM_S * sr)
    ramp = int(0.005 * sr)
    win = np.ones(ns)
    win[:ramp] = 0.5 - 0.5 * np.cos(np.pi * np.arange(ramp) / ramp)
    win[-ramp:] = win[:ramp][::-1]
    syms = _symbols(nonce)
    pos = int(0.25 * sr)
    while pos + FRAME_SYMS * ns <= n:
        for s in syms:
            tt = np.arange(ns) / sr
            out[pos:pos + ns] += amp * win * np.sin(2 * np.pi * TONES[s] * tt)
            pos += ns
        pos += int(GAP_S * sr)
    return np.clip(out, -0.99, 0.99).astype(np.float32)


def min_duration() -> float:
    return 0.25 + FRAME_S + 0.1


def _energies(x, sr):
    """E[f, n]: tone energy in a SYM_S-long window starting at sample n."""
    ns = int(SYM_S * sr)
    n = np.arange(len(x))
    E = []
    for f in TONES:
        z = x * np.exp(-2j * np.pi * f * n / sr)
        c = np.concatenate([[0], np.cumsum(z)])
        E.append(np.abs(c[ns:] - c[:-ns]) ** 2)
    return np.array(E), ns


def demod(x: np.ndarray, sr: int) -> str | None:
    x = np.asarray(x, dtype=np.float64)
    if x.ndim > 1:
        x = x.mean(1)
    if len(x) < int(FRAME_S * sr):
        return None
    E, ns = _energies(x, sr)
    tot = E.sum(0) + 1e-12
    R = E / tot  # normalised tone dominance per window start
    hop = max(1, int(0.004 * sr))
    starts = np.arange(0, E.shape[1] - FRAME_SYMS * ns, hop)
    if len(starts) == 0:
        return None
    pre = np.zeros(len(starts))
    for k, s in enumerate(PREAMBLE):
        pre += R[s, starts + k * ns]
    pre /= len(PREAMBLE)
    # candidate frame starts: local maxima of the preamble metric
    order = np.argsort(-pre)
    chosen = []
    for i in order:
        if pre[i] < 0.5 or len(chosen) >= 8:
            break
        if all(abs(starts[i] - starts[j]) > ns * 4 for j in chosen):
            chosen.append(i)
    for i in chosen:
        for d in (0, -hop // 2, hop // 2):
            st = starts[i] + d
            if st < 0 or st + FRAME_SYMS * ns > E.shape[1]:
                continue
            idx = st + (len(PREAMBLE) + np.arange(N_DATA)) * ns
            M = R[:, idx]  # (4, N_DATA)
            sym = M.argmax(0)
            res = _bits_to_nonce(sym)
            if res:
                return res
            srt = np.sort(M, 0)
            margin = srt[-1] - srt[-2]
            second = np.argsort(M, 0)[-2]
            weak = np.argsort(margin)[:5]
            for a in range(len(weak)):
                s2 = sym.copy()
                s2[weak[a]] = second[weak[a]]
                res = _bits_to_nonce(s2)
                if res:
                    return res
                for b in range(a + 1, len(weak)):
                    s3 = s2.copy()
                    s3[weak[b]] = second[weak[b]]
                    res = _bits_to_nonce(s3)
                    if res:
                        return res
    return None


def _bits_to_nonce(sym):
    bits = []
    for s in sym:
        bits += [int(s) >> 1, int(s) & 1]
    return decode_bits(bits)
