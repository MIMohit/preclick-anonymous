"""CLI: python -m pc2.corpus.cli gen --nonce pcabc12345 --fmt jpeg --out runs/_tmp
          python -m pc2.corpus.cli decode FILE [FILE...]
          python -m pc2.corpus.cli formats"""
from __future__ import annotations

import argparse
import json
import random

from . import FORMATS, decode_all, generate, new_nonce


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pc2.corpus.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--nonce", default=None, help="pc + 8 base36 chars; random if omitted")
    g.add_argument("--fmt", required=True, help="format key or 'all'")
    g.add_argument("--out", required=True)
    g.add_argument("--filename", default=None)
    d = sub.add_parser("decode")
    d.add_argument("paths", nargs="+")
    sub.add_parser("formats")
    a = ap.parse_args(argv)
    if a.cmd == "gen":
        nonce = a.nonce or new_nonce(random.SystemRandom())
        fmts = sorted(FORMATS) if a.fmt == "all" else [a.fmt]
        for f in fmts:
            p = generate(nonce, f, a.out, a.filename if len(fmts) == 1 else None)
            print(json.dumps({"nonce": nonce, "fmt": f, "path": p}))
    elif a.cmd == "decode":
        for p in a.paths:
            print(json.dumps({"path": p, **decode_all(p)}))
    else:
        print(json.dumps(FORMATS, indent=1))


if __name__ == "__main__":
    main()
