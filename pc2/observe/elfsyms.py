"""ELF symbol resolution for uprobes (host side, pyelftools).

Android release builds strip .symtab but keep (a) .dynsym (exported symbols) and
(b) .gnu_debugdata ("MiniDebugInfo"): an xz-compressed ELF whose .symtab lists
local FUNC symbols for unwinding. We read both so internal parser functions such
as SkJpegCodec::MakeFromStream or MPEG4Extractor::readMetaData become probe-able.

Uprobe offsets are FILE offsets: off = st_value - seg.p_vaddr + seg.p_offset for
the PT_LOAD segment that contains st_value.
"""
from __future__ import annotations

import io
import lzma
import subprocess
from functools import lru_cache

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection


def _func_syms(elf: ELFFile, origin: str):
    out = {}
    for sec in elf.iter_sections():
        if not isinstance(sec, SymbolTableSection):
            continue
        for s in sec.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or s["st_shndx"] == "SHN_UNDEF":
                continue
            if not s.name or s["st_value"] == 0:
                continue
            out.setdefault(s.name, (s["st_value"], s["st_size"], origin))
    return out


@lru_cache(maxsize=None)
def load_symbols(path: str) -> dict:
    """name -> (vaddr, size, origin) where origin is 'dynsym'|'symtab'|'minidebuginfo'."""
    with open(path, "rb") as f:
        data = f.read()
    elf = ELFFile(io.BytesIO(data))
    syms = {}
    for name, v in _func_syms(elf, "dynsym").items():
        syms[name] = (v[0], v[1], ".symtab" if elf.get_section_by_name(".symtab") else "dynsym")
    gd = elf.get_section_by_name(".gnu_debugdata")
    if gd is not None:
        try:
            inner = ELFFile(io.BytesIO(lzma.decompress(gd.data())))
            for name, v in _func_syms(inner, "minidebuginfo").items():
                syms.setdefault(name, v)
        except Exception:  # noqa: BLE001 - corrupt/unsupported minidebuginfo
            pass
    return syms


@lru_cache(maxsize=None)
def load_segments(path: str):
    with open(path, "rb") as f:
        elf = ELFFile(io.BytesIO(f.read()))
        return [(s["p_vaddr"], s["p_memsz"], s["p_offset"], s["p_flags"])
                for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def vaddr_to_offset(path: str, vaddr: int):
    for va, memsz, off, flags in load_segments(path):
        if va <= vaddr < va + memsz:
            return vaddr - va + off
    return None


def demangle(names):
    try:
        p = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True,
                           text=True, timeout=30)
        out = p.stdout.splitlines()
        if len(out) == len(names):
            return dict(zip(names, out))
    except Exception:  # noqa: BLE001
        pass
    return {n: n for n in names}
