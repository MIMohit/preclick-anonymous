"""Nonce format and the 64-bit code word shared by the visual and acoustic channels.

Nonce: "pc" + 8 base36 chars (regex ``pc[0-9a-z]{8}``). 36^8 < 2^42, so the nonce value is
carried in 42 bits. Code word = 42 payload bits + 22 CRC bits = 64 bits, whitened with a fixed
PN sequence so that no nonce yields a near-uniform block pattern.
"""
from __future__ import annotations

import random
import re
import zlib

ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
NONCE_RE = re.compile(r"pc[0-9a-z]{8}")
NONCE_FULL_RE = re.compile(r"^pc[0-9a-z]{8}$")
PAYLOAD_BITS = 42
CRC_BITS = 22
CODE_BITS = PAYLOAD_BITS + CRC_BITS  # 64
MAX_VALUE = 36 ** 8

_PN = [(0x9E3779B97F4A7C15 >> i) & 1 for i in range(CODE_BITS)]


def is_nonce(s) -> bool:
    return isinstance(s, str) and bool(NONCE_FULL_RE.match(s))


def new_nonce(rng=None) -> str:
    """rng: random.Random, numpy Generator, or None (system randomness)."""
    if rng is None:
        rng = random.SystemRandom()
    if hasattr(rng, "integers"):  # numpy Generator
        v = int(rng.integers(0, MAX_VALUE))
    else:
        v = rng.randrange(MAX_VALUE)
    return value_to_nonce(v)


def nonce_to_value(nonce: str) -> int:
    if not is_nonce(nonce):
        raise ValueError(f"bad nonce {nonce!r}")
    return int(nonce[2:], 36)


def value_to_nonce(v: int) -> str:
    if not 0 <= v < MAX_VALUE:
        raise ValueError(v)
    s = ""
    for _ in range(8):
        v, r = divmod(v, 36)
        s = ALPHABET[r] + s
    return "pc" + s


def _crc(v: int) -> int:
    return zlib.crc32(b"PreClick" + v.to_bytes(6, "big")) & ((1 << CRC_BITS) - 1)


def encode_bits(nonce: str) -> list[int]:
    v = nonce_to_value(nonce)
    word = (v << CRC_BITS) | _crc(v)
    bits = [(word >> (CODE_BITS - 1 - i)) & 1 for i in range(CODE_BITS)]
    return [b ^ p for b, p in zip(bits, _PN)]


def decode_bits(bits) -> str | None:
    if len(bits) != CODE_BITS:
        return None
    word = 0
    for b, p in zip(bits, _PN):
        word = (word << 1) | (int(b) ^ p)
    v, c = word >> CRC_BITS, word & ((1 << CRC_BITS) - 1)
    if v >= MAX_VALUE or _crc(v) != c:
        return None
    return value_to_nonce(v)


def nonce_seed(nonce: str) -> int:
    """Deterministic seed for benign per-file property variation."""
    return zlib.crc32(nonce.encode()) ^ (nonce_to_value(nonce) & 0xFFFFFFFF)
