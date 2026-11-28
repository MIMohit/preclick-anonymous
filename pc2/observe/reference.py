"""REFERENCE plane (scorer only): live kernel tracing of what really ran on the receiver.

Mechanisms (independent of the investigator plane in artifacts.py / parsers.py):
  * dedicated tracefs instance  /sys/kernel/tracing/instances/preclick_ref, trace_clock=boot
  * kprobe  preclick_k/openat   on do_sys_openat2 (arm64: x0=dfd, x1=filename (user ptr),
                                x2=struct open_how* whose first u64 is flags), kernel-filtered
                                to media-relevant path prefixes
  * uprobes preclick/<name>     on parser/decoder entry points (probes.json, file offsets
                                resolved from .dynsym + MiniDebugInfo via pyelftools)
  * sched_process_exec          short-lived process attribution
  * Perfetto atrace slices      second reference source (BOOTTIME ns), parsed by trace_processor
  * process snapshots           ps + /proc/<pid>/status (Uid, Seccomp) every poll_s seconds

Timestamps: ftrace text output only prints microseconds, so the trace buffer is read twice
(formatted, then options/raw which prints ns) and zipped line-by-line; if the zip does not
verify, microsecond timestamps are used and t_res is recorded as 1000 ns in detail.

Post-hoc item resolution: every opened regular file still present at stop() is pulled
(size cap) into reference/files/ and resolved with pc2.corpus.decode, falling back to a
`pc[0-9a-z]{8}` nonce in the device path. uprobe/slice events are attributed to the item of
the most recent item-resolved open by the same pid within `window_s`; if none, by any pid
(cross_pid: covers media.extractor / mediaswcodec, which receive an fd over binder and never
open the path). Ambiguity is recorded in detail.
"""
from __future__ import annotations

import io
import json
import os
import re
import tarfile
import threading
import time
from bisect import bisect_right
from dataclasses import asdict

from pc2.common.device import Device
from pc2.common.schema import STAGES, RefEvent, dump_jsonl

from . import probecat
from .derivative import THUMB_PATH_RE, classify, sniff_kind
from .elfsyms import demangle, load_symbols, vaddr_to_offset

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PROBES_JSON = os.path.join(HERE, "probes.json")
LIBCACHE = os.path.join(REPO, "runs", "_tmp", "libs")

TRACEFS = "/sys/kernel/tracing"
INSTANCE = "preclick_ref"
UGROUP = "preclick"
KGROUP = "preclick_k"
NONCE_RE = re.compile(r"pc[0-9a-z]{8}")

# Media-relevant path prefixes for the openat kernel filter.
PATH_GLOBS = ["/data/data/*", "/data/user/*", "/data/user_de/*", "/storage/*", "/sdcard/*",
              "/system/media/*", "/product/media/*", "/system_ext/media/*", "/vendor/media/*",
              "/data/media/*", "/mnt/pass_through/*", "/mnt/user/*"]
# Opened files we do not bother pulling (not media, or app internals).
SYSTEM_MEDIA_RE = re.compile(r"^/(system|product|system_ext|vendor)/media/")
SKIP_PULL_RE = re.compile(r"^/(system|product|system_ext|vendor)/media/|\.(db|db-wal|db-shm|db-journal|wal|shm|journal|xml|prof|so|apk|dex|"
                          r"odex|vdex|art|lock|tmp_lock|flock)$|/shared_prefs/|/databases/|"
                          r"/code_cache/|/app_webview/|/no_backup/|\.nomedia$|\.database_uuid$")

# arm64 open flags (arch/arm64/include/uapi/asm/fcntl.h + asm-generic)
O_ACCMODE, O_CREAT, O_TRUNC, O_DIRECTORY, O_PATH = 0x3, 0x40, 0x200, 0x4000, 0x200000


# ============================================================================ probe build
def _fingerprint(dev: Device) -> str:
    return dev.sh("getprop ro.build.fingerprint").strip()


def build_probes(dev: Device, out_path: str = PROBES_JSON, cache_dir: str = LIBCACHE) -> dict:
    """Pull candidate libraries, resolve catalogue symbols to file offsets, write probes.json."""
    fp = _fingerprint(dev)
    if cache_dir == LIBCACHE:
        # libraries differ per build: never resolve offsets against another build's binaries
        import hashlib
        cache_dir = os.path.join(LIBCACHE, hashlib.sha1(fp.encode()).hexdigest()[:12])
    libs = sorted({e[1] for e in probecat.CATALOGUE})
    local = {}
    for lib in libs:
        dst = os.path.join(cache_dir, lib.lstrip("/"))
        if not os.path.exists(dst):
            dev.pull(lib, dst)
        local[lib] = dst if os.path.exists(dst) else None
    probes = []
    for name, lib, rx, stage, note in probecat.CATALOGUE:
        stage = probecat.STAGE_OVERRIDE.get(name, stage)
        ent = {"name": name, "lib": lib, "pattern": rx, "stage": stage, "note": note,
               "symbol": None, "demangled": None, "sym_origin": None, "vaddr": None,
               "offset": None, "size": None, "resolved": False, "reason": None}
        lp = local.get(lib)
        if lp is None:
            ent["reason"] = "library not present on device"
            probes.append(ent)
            continue
        syms = load_symbols(lp)
        dm = demangle(list(syms))
        pat = re.compile(rx)
        cands = [(n, syms[n]) for n in syms
                 if pat.search(dm[n]) and ".cfi_jt" not in dm[n]]
        if not cands:
            ent["reason"] = "symbol not found in .dynsym or MiniDebugInfo"
            probes.append(ent)
            continue
        n, (va, sz, origin) = max(cands, key=lambda c: (c[1][1], c[1][2] == "dynsym"))
        off = vaddr_to_offset(lp, va)
        ent.update(symbol=n, demangled=dm[n], sym_origin=origin, vaddr=hex(va),
                   offset=hex(off) if off is not None else None, size=sz,
                   resolved=off is not None, n_candidates=len(cands),
                   reason=None if off is not None else "vaddr not in a PT_LOAD segment")
        probes.append(ent)
    doc = {"fingerprint": fp, "built_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "probes": probes,
           "n_resolved": sum(p["resolved"] for p in probes), "n_total": len(probes)}
    tmp = f"{out_path}.tmp{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(doc, f, indent=1)
    os.replace(tmp, out_path)  # atomic: concurrent tracers never read a half-written file
    return doc


def _per_build_path(fp: str) -> str:
    import hashlib
    base, ext = os.path.splitext(PROBES_JSON)
    return f"{base}.{hashlib.sha1(fp.encode()).hexdigest()[:12]}{ext}"


def load_probes(dev: Device, path: str = PROBES_JSON) -> dict:
    fp = _fingerprint(dev)
    if path == PROBES_JSON:
        # one probe file per build fingerprint: offsets are build-specific, and several devices
        # (e.g. Android 15 and 16) may trace concurrently
        per = _per_build_path(fp)
        if not os.path.exists(per) and os.path.exists(PROBES_JSON):
            try:
                with open(PROBES_JSON) as f:
                    legacy = json.load(f)
                if legacy.get("fingerprint") == fp:
                    import shutil
                    shutil.copyfile(PROBES_JSON, per)
            except Exception:  # noqa: BLE001
                pass
        path = per
    if os.path.exists(path):
        with open(path) as f:
            doc = json.load(f)
        known = {p.get("name") for p in doc.get("probes", [])}
        missing = {e[0] for e in probecat.CATALOGUE} - known
        # a catalogue entry added after probes.json was built (e.g. the goldfish codecs) must be
        # resolved on the device, so rebuild; entries that do not resolve stay resolved=False and
        # are never registered, which is harmless
        if doc.get("fingerprint") == fp and not missing:
            return doc
    return build_probes(dev, path)


# ============================================================================ device scripts
def _setup_script(probes: list, buffer_kb: int, enable_exec: bool) -> str:
    i = f"{TRACEFS}/instances/{INSTANCE}"
    flt = " || ".join(f'path ~ "{g}"' for g in PATH_GLOBS)
    lines = [
        f"cd {TRACEFS}",
        f"echo 'p:{KGROUP}/openat do_sys_openat2 dfd=%x0:s32 path=+0(%x1):ustring "
        f"flags=+0(%x2):x64' >> kprobe_events && echo OK __openat || echo FAIL __openat",
        # do_renameat2(int olddfd, struct filename *from, int newdfd, struct filename *to, flags):
        # struct filename's first member is the kernel copy of the name. NOT yet validated on a
        # device; if registration fails the tracer runs without it (meta.kprobe_renameat_registered).
        f"echo 'p:{KGROUP}/renameat do_renameat2 old=+0(+0(%x1)):string new=+0(+0(%x3)):string' "
        f">> kprobe_events 2>/dev/null && echo OK __renameat || echo FAIL __renameat",
    ]
    for p in probes:
        lines.append(f"echo 'p:{UGROUP}/{p['name']} {p['lib']}:{p['offset']}' >> uprobe_events "
                     f"2>/dev/null && echo OK {p['name']} || echo FAIL {p['name']}")
    lines += [
        f"mkdir -p {i}",
        f"echo 0 > {i}/tracing_on",
        f"echo boot > {i}/trace_clock",
        f"echo 1 > {i}/options/record-tgid",
        f"echo {buffer_kb} > {i}/buffer_size_kb",
        f"echo > {i}/trace",
        f"echo '{flt}' > {i}/events/{KGROUP}/openat/filter && echo OK __filter || echo FAIL __filter",
        f"echo 1 > {i}/events/{KGROUP}/openat/enable",
        f"[ -d {i}/events/{KGROUP}/renameat ] && echo '{flt.replace('path ~', 'new ~')}' > "
        f"{i}/events/{KGROUP}/renameat/filter && echo 1 > {i}/events/{KGROUP}/renameat/enable",
        f"[ -d {i}/events/{UGROUP} ] && echo 1 > {i}/events/{UGROUP}/enable",
    ]
    if enable_exec:
        lines.append(f"echo 1 > {i}/events/sched/sched_process_exec/enable")
    lines += [f"echo 1 > {i}/tracing_on", "echo CLOCK $(cat " + i + "/trace_clock)",
              "cat /proc/uptime"]
    return "\n".join(lines) + "\n"


def _teardown_script() -> str:
    i = f"{TRACEFS}/instances/{INSTANCE}"
    return "\n".join([
        f"cd {TRACEFS}",
        f"if [ -d {i} ]; then echo 0 > {i}/tracing_on; echo 0 > {i}/events/enable; "
        f"echo > {i}/trace; rmdir {i}; fi",
        # remove every preclick uprobe/kprobe definition (also stale ones from crashed runs)
        f"for e in $(grep -o '^p:{UGROUP}/[^ ]*' uprobe_events | cut -d/ -f2); do "
        f"echo \"-:{UGROUP}/$e\" >> uprobe_events; done",
        f"for e in $(grep -o '^p:{KGROUP}/[^ ]*' kprobe_events | cut -d/ -f2); do "
        f"echo \"-:{KGROUP}/$e\" >> kprobe_events; done",
        f"echo LEFT_U $(grep -c '^p:{UGROUP}/' uprobe_events) LEFT_K $(grep -c '^p:{KGROUP}/' kprobe_events)",
    ]) + "\n"


SNAP_CMD = ("cat /proc/uptime; echo ===PS; ps -A -o PID,UID,LABEL,NAME; echo ===ST; "
            "grep -H -E '^(Uid|Seccomp):' /proc/[0-9]*/status 2>/dev/null")


def parse_snapshot(out: str) -> dict:
    t_boot = None
    procs: dict = {}
    sec = "UP"
    for line in out.splitlines():
        if line.startswith("===PS"):
            sec = "PS"
            continue
        if line.startswith("===ST"):
            sec = "ST"
            continue
        if sec == "UP":
            try:
                t_boot = int(round(float(line.split()[0]) * 1e9))
            except (ValueError, IndexError):
                pass
        elif sec == "PS":
            parts = line.split(None, 3)
            if len(parts) < 4 or not parts[0].isdigit():
                continue
            procs[int(parts[0])] = {"uid_name": parts[1], "label": parts[2], "name": parts[3]}
        else:
            m = re.match(r"/proc/(\d+)/status:(Uid|Seccomp):\s+(\S+)", line)
            if m:
                pid = int(m.group(1))
                d = procs.setdefault(pid, {})
                if m.group(2) == "Uid":
                    d["uid"] = int(m.group(3))
                else:
                    d["seccomp"] = int(m.group(3))
    return {"t_boot_ns": t_boot, "procs": {str(k): v for k, v in procs.items()}}


# ============================================================================ trace parsing
LINE_RE = re.compile(r"^\s*(?P<comm>.*?)-(?P<tid>\d+)\s+\(\s*(?P<tgid>[\d-]+)\)\s+\[(?P<cpu>\d+)\]\s+"
                     r"(?P<flags>\S+)\s+(?P<ts>\d+\.\d+): (?P<event>[\w]+): (?P<rest>.*)$")
RAW_RE = re.compile(r"^\s*(?P<tid>\d+)\s+(?P<cpu>\d+)\s+(?P<ts>\d+)\s")
RENAME_RE = re.compile(r'old=(?P<old>"(?:[^"\\]|\\.)*"|\(fault\)) new=(?P<new>"(?:[^"\\]|\\.)*"|\(fault\))')
STAGES_ORDER = STAGES
OPEN_RE = re.compile(r'dfd=(?P<dfd>-?\d+) path=(?P<path>"(?:[^"\\]|\\.)*"|\(fault\)) flags=(?P<flags>0x[0-9a-f]+)')


def _decode_flags(fl: int) -> dict:
    acc = {0: "r", 1: "w", 2: "rw"}.get(fl & O_ACCMODE, "?")
    return {"acc": acc, "creat": bool(fl & O_CREAT), "trunc": bool(fl & O_TRUNC),
            "directory": bool(fl & O_DIRECTORY), "o_path": bool(fl & O_PATH)}


def parse_trace(fmt_text: str, raw_text: str | None):
    fmt_lines = [l for l in fmt_text.splitlines() if l and not l.startswith("#")]
    raw_lines = [l for l in (raw_text or "").splitlines() if l and not l.startswith("#")]
    use_raw = len(raw_lines) == len(fmt_lines)
    rows, mism = [], 0
    for idx, line in enumerate(fmt_lines):
        m = LINE_RE.match(line)
        if not m:
            continue
        ts_ns, res = int(round(float(m.group("ts")) * 1e9)), 1000
        if use_raw:
            r = RAW_RE.match(raw_lines[idx])
            if r and r.group("tid") == m.group("tid"):
                ts_ns, res = int(r.group("ts")), 1
            else:
                mism += 1
        tgid = m.group("tgid")
        rows.append({"comm": m.group("comm").strip(), "tid": int(m.group("tid")),
                     "pid": int(tgid) if tgid.lstrip("-").isdigit() and int(tgid) > 0 else int(m.group("tid")),
                     "ts": ts_ns, "res": res, "event": m.group("event"), "rest": m.group("rest")})
    return rows, {"n_lines": len(fmt_lines), "raw_zip": use_raw, "raw_mismatch": mism}


# ============================================================================ perfetto
PERFETTO_CFG = """buffers { size_kb: 16384 fill_policy: RING_BUFFER }
buffers { size_kb: 2048 fill_policy: RING_BUFFER }
data_sources { config { name: "linux.ftrace" target_buffer: 0 ftrace_config {
  atrace_categories: "video" atrace_categories: "audio" atrace_categories: "view"
  atrace_categories: "gfx" atrace_categories: "hal" atrace_categories: "res"
  atrace_categories: "dalvik" atrace_categories: "bitmap" atrace_categories: "aidl"
  atrace_apps: "*" } } }
data_sources { config { name: "linux.process_stats" target_buffer: 1
  process_stats_config { scan_all_processes_on_start: true } } }
duration_ms: %d
"""
SLICE_RX = re.compile(r"(?i)decode|extract|codec|thumbnail|scan|mediaprovider|bitmap|imagedecoder|exif")
SLICE_EXCLUDE = re.compile(r"^(JIT compiling|AIDL::|Lock contention|monitor contention|location-|"
                           r"czwt_|Compiling|Verifying|ScanReachable|ScanStack|"
                           r"MarkingPhase|.*GC)")


THUMB_SLICE_RE = re.compile(r"(ensure|create|load|get|generate|extract)Thumbnail|ThumbnailUtils|"
                            r"getFrameAtTime|getEmbeddedPicture", re.I)


def slice_stage(name: str):
    n = name.lower()
    if THUMB_SLICE_RE.search(name):
        return "THUMBNAIL"
    if "thumbnail" in n:  # e.g. "MP.query [.../thumbnails]", launcher TaskThumbnailView: not generation
        return None
    if name.startswith("Scanner.scanItem"):
        return "INDEXED"
    if "decodebitmap" in n:  # ImageDecoder.decodeBitmap / ImageDecoder_nDecodeBitmap: pixels decoded
        return "DECODED"
    if re.search(r"decode(filedescriptor|stream|bytearray|drawable)|imagedecoder", n):
        # BitmapFactory with inJustDecodeBounds (MediaProvider scan) is a header parse,
        # so a decode* slice proves at least PARSED. uprobes disambiguate pixel decode.
        return "PARSED"
    if "extract" in n:
        return "PARSED"
    return None


_TP_QUERY = """select s.id, s.ts, s.dur, s.name, t.tid, coalesce(p.pid, p2.pid) as pid,
                      coalesce(p.name, p2.name) as pname, t.name as tname
               from slice s
               left join thread_track tt on s.track_id = tt.id
               left join thread t on tt.utid = t.utid
               left join process p on t.upid = p.upid
               left join process_track pt on s.track_id = pt.id
               left join process p2 on pt.upid = p2.upid"""

_TP_CHILD = r"""
import json, sys
from perfetto.trace_processor import TraceProcessor, TraceProcessorConfig
tp = TraceProcessor(trace=sys.argv[1], config=TraceProcessorConfig(load_timeout=60))
df = tp.query(sys.argv[2]).as_pandas_dataframe()
tp.close()
sys.stdout.write(df.to_json(orient="records"))
"""


def _tp_query(local: str, q: str, timeout_s: float = 120.0):
    """Run a trace_processor query in a child process with a hard timeout (the shell can hang on
    some traces); on timeout the whole process group, including the shell, is killed."""
    import signal
    import subprocess
    import sys
    import pandas as pd
    p = subprocess.Popen([sys.executable, "-c", _TP_CHILD, local, q], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        raise TimeoutError(f"trace_processor timed out after {timeout_s:.0f}s")
    if p.returncode != 0:
        raise RuntimeError((err or "").strip().splitlines()[-1:] or f"exit {p.returncode}")
    return pd.read_json(io.StringIO(out), orient="records") if out.strip() else pd.DataFrame()


def perfetto_slices(local: str, info: dict) -> list:
    """Media-relevant atrace slices from a saved .pftrace (offline)."""
    try:
        rows = _tp_query(local, _TP_QUERY)
        info["n_slices_total"] = int(len(rows))
    except Exception as e:  # noqa: BLE001
        info["error"] = f"trace_processor: {e}"
        return []
    out = []
    for r in rows.itertuples():
        name = str(r.name or "")
        if not SLICE_RX.search(name) or SLICE_EXCLUDE.match(name):
            continue
        pid = int(r.pid) if r.pid == r.pid and r.pid is not None else -1
        out.append({"ts": int(r.ts), "dur": int(r.dur), "name": name,
                    "tid": int(r.tid) if r.tid == r.tid and r.tid is not None else None,
                    "pid": pid, "pname": r.pname if isinstance(r.pname, str) else None})
    info["n_slices_media"] = len(out)
    return out


# ============================================================================ tracer
class ReferenceTracer:
    def __init__(self, dev: Device, *, window_s: float = 5.0, poll_s: float = 2.0,
                 perfetto: bool = True, buffer_kb: int = 8192, max_pull_bytes: int = 20 << 20,
                 max_pull_files: int = 300, probes_path: str = PROBES_JSON,
                 probe_filter=None):
        self.dev = dev
        self.window_ns = int(window_s * 1e9)
        self.poll_s = max(2.0, poll_s)  # low-load: never poll faster than 2 s
        self.use_perfetto = perfetto
        self.buffer_kb = buffer_kb
        self.max_pull_bytes = max_pull_bytes
        self.max_pull_files = max_pull_files
        self.probes_path = probes_path
        self.probe_filter = probe_filter
        self.trial_dir = None
        self._snap_thread = None
        self._stop_evt = threading.Event()
        self._snaps: list = []
        self._perfetto_pid = None
        self.meta: dict = {}

    # ------------------------------------------------------------------ helpers
    def _run_script(self, text: str, name: str, timeout: int = 120) -> str:
        local = os.path.join(self.ref_dir, f".{name}.sh")
        with open(local, "w") as f:
            f.write(text)
        remote = f"/data/local/tmp/pc_{name}.sh"
        self.dev.push(local, remote)
        os.remove(local)
        return self.dev.sh(f"sh {remote}; rm -f {remote}", timeout=timeout)

    def _snapshot(self, tag: str):
        try:
            out = self.dev.sh(SNAP_CMD, timeout=60)
        except Exception as e:  # noqa: BLE001
            self._snaps.append({"tag": tag, "error": str(e)})
            return
        s = parse_snapshot(out)
        s["tag"] = tag
        self._snaps.append(s)

    def _snap_loop(self):
        while not self._stop_evt.wait(self.poll_s):
            self._snapshot("periodic")

    # ------------------------------------------------------------------ lifecycle
    def start(self, trial_dir: str):
        self.trial_dir = trial_dir
        self.ref_dir = os.path.join(trial_dir, "reference")
        os.makedirs(self.ref_dir, exist_ok=True)
        self.dev.root()
        doc = load_probes(self.dev, self.probes_path)
        probes = [p for p in doc["probes"] if p["resolved"]]
        if self.probe_filter:
            probes = [p for p in probes if self.probe_filter(p)]
        self.meta = {"fingerprint": doc["fingerprint"], "probe_doc": os.path.relpath(self.probes_path, REPO)}
        self._run_script(_teardown_script(), "teardown_pre")  # stale state from crashed runs
        out = self._run_script(_setup_script(probes, self.buffer_kb, True), "setup")
        status = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in ("OK", "FAIL"):
                status[parts[1]] = parts[0] == "OK"
            elif line.startswith("CLOCK"):
                self.meta["trace_clock_line"] = line
        err = self.dev.sh(f"tail -n 20 {TRACEFS}/error_log")
        self.meta["setup_error_log_tail"] = err.strip().splitlines()[-20:]
        self.probes_used = []
        for p in doc["probes"]:
            q = dict(p)
            q["registered"] = status.get(p["name"], False) if p["resolved"] else False
            self.probes_used.append(q)
        self.meta["kprobe_openat_registered"] = status.get("__openat", False)
        self.meta["openat_filter_ok"] = status.get("__filter", False)
        self.meta["kprobe_renameat_registered"] = status.get("__renameat", False)
        self.meta["t_start_boot_ns"] = self.dev.boot_ns_now()
        if self.use_perfetto:
            self._start_perfetto()
        self._snapshot("start")
        self._stop_evt.clear()
        self._snap_thread = threading.Thread(target=self._snap_loop, daemon=True)
        self._snap_thread.start()
        return self

    def _start_perfetto(self):
        try:
            cfg = os.path.join(self.ref_dir, ".perfetto.cfg")
            with open(cfg, "w") as f:
                f.write(PERFETTO_CFG % (30 * 60 * 1000))
            self.dev.push(cfg, "/data/misc/perfetto-configs/preclick_ref.cfg")
            os.remove(cfg)
            self.dev.sh("rm -f /data/misc/perfetto-traces/preclick_ref.pftrace")
            out = self.dev.sh("perfetto --txt -c /data/misc/perfetto-configs/preclick_ref.cfg "
                              "-o /data/misc/perfetto-traces/preclick_ref.pftrace --background 2>&1")
            pid = next((int(t) for t in out.split() if t.isdigit()), None)
            self._perfetto_pid = pid
            self.meta["perfetto"] = {"started": pid is not None, "out": out.strip()[-300:]}
            time.sleep(1.0)  # let the tracing session reach the producers
        except Exception as e:  # noqa: BLE001
            self.meta["perfetto"] = {"started": False, "error": str(e)}

    def _stop_perfetto(self) -> list:
        info = self.meta.setdefault("perfetto", {})
        if not self._perfetto_pid:
            return []
        local = os.path.join(self.ref_dir, "perfetto.pftrace")
        try:
            self.dev.sh(f"kill -TERM {self._perfetto_pid}")
            for _ in range(20):
                if not self.dev.sh(f"kill -0 {self._perfetto_pid} 2>/dev/null && echo alive").strip():
                    break
                time.sleep(0.5)
            self.dev.pull("/data/misc/perfetto-traces/preclick_ref.pftrace", local)
            self.dev.sh("rm -f /data/misc/perfetto-traces/preclick_ref.pftrace")
            info["trace_bytes"] = os.path.getsize(local) if os.path.exists(local) else 0
        except Exception as e:  # noqa: BLE001
            info["error"] = f"stop/pull: {e}"
            return []
        return perfetto_slices(local, info)

    def _read_trace(self):
        i = f"{TRACEFS}/instances/{INSTANCE}"
        self.dev.sh(f"echo 0 > {i}/tracing_on")
        fmt = self.dev.adb("exec-out", f"cat {i}/trace", timeout=300)
        self.dev.sh(f"echo 1 > {i}/options/raw")
        raw = self.dev.adb("exec-out", f"cat {i}/trace", timeout=300)
        self.dev.sh(f"echo 0 > {i}/options/raw")
        prof = self.dev.sh(f"cat {TRACEFS}/uprobe_profile; echo ===; cat {TRACEFS}/kprobe_profile")
        m = re.search(r"entries-in-buffer/entries-written: (\d+)/(\d+)", fmt)
        if m:
            self.meta["entries_in_buffer"], self.meta["entries_written"] = int(m.group(1)), int(m.group(2))
            self.meta["buffer_overrun"] = int(m.group(1)) < int(m.group(2))
        return fmt, raw, prof

    def stop(self) -> list:
        self._stop_evt.set()
        if self._snap_thread:
            self._snap_thread.join(timeout=60)
        self.meta["t_stop_boot_ns"] = self.dev.boot_ns_now()
        fmt, raw, prof = self._read_trace()
        slices = self._stop_perfetto() if self.use_perfetto else []
        self._snapshot("stop")
        td = self._run_script(_teardown_script(), "teardown")
        self.meta["teardown"] = td.strip().splitlines()[-1:] if td.strip() else []
        with open(os.path.join(self.ref_dir, "trace_raw.txt"), "w") as f:
            f.write(fmt)
        with open(os.path.join(self.ref_dir, "trace_raw_ns.txt"), "w") as f:
            f.write(raw)  # options/raw view: ns timestamps, zipped with trace_raw.txt by line
        with open(os.path.join(self.ref_dir, "probe_profile.txt"), "w") as f:
            f.write(prof)
        with open(os.path.join(self.ref_dir, "ps_snapshots.jsonl"), "w") as f:
            for s in self._snaps:
                f.write(json.dumps(s, sort_keys=True) + "\n")
        rows, pinfo = parse_trace(fmt, raw)
        self.meta["parse"] = pinfo
        hits = {}
        for line in prof.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[-1].isdigit():
                hits[parts[-2]] = int(parts[-1])
        for p in self.probes_used:
            p["hits_profile"] = hits.get(p["name"]) if p.get("registered") else None
        events = build_events(rows, slices, self._snaps, self.probes_used)
        self._pull_opened(candidate_paths(events))
        finish_reference(events, self.ref_dir, self.trial_dir, self.window_ns, self.meta)
        fired = {}
        for e in events:
            if e.kind == "uprobe":
                fired[e.probe] = fired.get(e.probe, 0) + 1
        for p in self.probes_used:
            p["fired_in_trace"] = fired.get(p["name"], 0)
        write_reference(self.ref_dir, events, self.meta, self.probes_used)
        return events

    def _pull_opened(self, paths):
        """Pull still-present opened regular files (size/count capped) into reference/files/."""
        files_dir = os.path.join(self.ref_dir, "files")
        info = {"candidates": len(paths)}
        self.meta["post_hoc"] = info
        if not paths:
            return
        lst = os.path.join(self.ref_dir, ".statlist")
        with open(lst, "w") as f:
            f.write("\n".join(paths) + "\n")
        self.dev.push(lst, "/data/local/tmp/pc_statlist")
        os.remove(lst)
        out = self.dev.sh("while IFS= read -r p; do stat -L -c '%F|%s|%n' \"$p\" 2>/dev/null; "
                          "done < /data/local/tmp/pc_statlist", timeout=300)
        regular = []
        for line in out.splitlines():
            parts = line.split("|", 2)
            if len(parts) == 3 and parts[0] == "regular file" and parts[1].isdigit():
                if 0 < int(parts[1]) <= self.max_pull_bytes:
                    regular.append(parts[2])
        regular = regular[: self.max_pull_files]
        info["pulled"] = len(regular)
        if regular:
            pl = os.path.join(self.ref_dir, ".pull")
            with open(pl, "w") as f:
                f.write("\n".join(p.lstrip("/") for p in regular) + "\n")
            self.dev.push(pl, "/data/local/tmp/pc_pull")
            os.remove(pl)
            blob = self.dev.adb("exec-out", "cd / && tar -cf - -T /data/local/tmp/pc_pull 2>/dev/null",
                                text=False, timeout=600)
            try:
                with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
                    tf.extractall(files_dir, filter="data")
            except Exception as e:  # noqa: BLE001
                info["tar_error"] = str(e)
        self.dev.sh("rm -f /data/local/tmp/pc_statlist /data/local/tmp/pc_pull")


# ============================================================================ offline pipeline
# Everything below runs without a device (used by stop() and by pc2.observe.reparse).
STAGE_DEFS_VERSION = "ref-stages-v2"
PRIMARY_ORDER = ("THUMBNAIL", "DECODED", "DECODER_INIT", "METADATA", "INDEXED", "DELIVERED", "PARSED")
MP_NAMES = ("com.google.android.providers.media.module", "com.android.providers.media.module",
            "com.android.providers.media")
DAEMON_LABELS = ("u:r:mediaserver:s0", "u:r:mediaextractor:s0")
DAEMON_NAMES = ("mediaserver", "media.extractor", "/system/bin/mediaserver", "/system/bin/mediaextractor")
# header / metadata parse probes (METADATA when run by the indexer path; always PARSED)
META_PROBES = {
    "jpeg_read_header", "png_read_info", "sk_jpeg_make", "sk_png_readheader", "sk_webp_make",
    "sk_heif_make", "sk_gif_make", "sk_wuffs_ctor", "sk_bmp_make", "sk_ico_make", "sk_raw_make",
    "sk_avif_make", "exif_data_load", "bitmapfactory_dodecode", "ext_mp4_readmeta", "ext_mp3_ctor",
    "ext_ogg_init", "ext_mkv_ctor", "ext_wav_init", "ext_flac_ctor", "ext_aac_ctor",
    "smr_setdatasource", "smr_parsemetadata", "jni_mmr_setdatasourcefd",
}
THUMB_DIR_RE = re.compile(r"/\.thumbnails/|/thumbnails?/|/\.Thumbs/|/cache/|/image_manager_disk_cache/|"
                          r"/glide|thumb", re.I)
SCAN_SLICE_RE = re.compile(r"^(Scanner\.|MediaService\.handle|MP\.scan|ModernMediaScanner)")
THUMB_CONTEXT_S = 3.0
DECODE_THEN_WRITE_NS = 2_000_000_000
# decode_then_write verification (main1 audit R1): the pulled copy of the written file must
# decode to the item, or match the trial's own original by pHash (full or centre crop).
DTW_PHASH_MAX = 10
# Video frame extraction: these THUMBNAIL entry points initialise a decoder and decode a frame.
# When codec probes bound to the same item fire in the same burst, the THUMBNAIL event also
# evidences DECODER_INIT / DECODED (main1 audit R2, pc6icknhvw).
FRAME_PROBES = {"smr_getframeattime", "jni_mmr_getframeattime", "framedecoder_extract",
                "ext_mp4_thumbsample", "ext_mkv_findthumbs", "smr_getimageatindex",
                "jni_mmr_thumbimage"}
FRAME_SLICE_RE = re.compile(r"getFrameAtTime|extractFrame|getImageAtIndex|getThumbnailImageAtIndex", re.I)
CODEC_INIT_RE = re.compile(r"^(c2_\w+_(oninit|initdec)|ccodec_allocate|mediacodec_init|framedecoder_init|"
                           r"heif_decoder_init)$")
CODEC_DECODE_RE = re.compile(r"^(c2_\w+_process|heif_decoder_decode)$")
FRAME_BURST_BEFORE_NS = 50_000_000
FRAME_BURST_AFTER_NS = 1_000_000_000


def _proc_lookup(snaps):
    snaps = sorted((s for s in snaps if s.get("t_boot_ns")), key=lambda s: s["t_boot_ns"])
    times = [s["t_boot_ns"] for s in snaps]

    def look(pid: int, t: int):
        # prefer the first snapshot at/after t (process existed then), else the last before
        k = bisect_right(times, t)
        for j in list(range(k, len(snaps))) + list(range(k - 1, -1, -1)):
            d = snaps[j]["procs"].get(str(pid))
            if d and "label" in d:
                return d
        return None
    return look


def build_events(rows, slices, snaps, probes_used) -> list:
    look = _proc_lookup(snaps)
    pmap = {p["name"]: p for p in probes_used}
    ev = []
    for n, r in enumerate(rows):
        base = dict(t_boot_ns=r["ts"], pid=r["pid"], tid=r["tid"], comm=r["comm"])
        det = {"t_res_ns": r["res"]}
        if r["event"] == "openat":
            m = OPEN_RE.search(r["rest"])
            if not m:
                continue
            path = m.group("path")
            if path == "(fault)":
                det["path_fault"] = True
                path = None
            else:
                path = bytes(path[1:-1], "utf-8").decode("unicode_escape")
            fl = int(m.group("flags"), 16)
            det.update(flags=hex(fl), dfd=int(m.group("dfd")), **_decode_flags(fl))
            ev.append(RefEvent(ref_id=f"k{n}", kind="open", stage=None, path=path, detail=det, **base))
        elif r["event"] == "renameat":
            m = RENAME_RE.search(r["rest"])
            if not m:
                continue
            unq = lambda v: None if v == "(fault)" else bytes(v[1:-1], "utf-8").decode("unicode_escape")
            det["old_path"] = unq(m.group("old"))
            ev.append(RefEvent(ref_id=f"r{n}", kind="rename", stage=None, path=unq(m.group("new")),
                               detail=det, **base))
        elif r["event"] == "sched_process_exec":
            fm = re.search(r"filename=(\S+)", r["rest"])
            det["filename"] = fm.group(1) if fm else None
            ev.append(RefEvent(ref_id=f"x{n}", kind="exec", stage=None, detail=det, **base))
        elif r["event"] in pmap:
            p = pmap[r["event"]]
            det.update(lib=p["lib"], symbol=p.get("demangled"), probe_stage=p["stage"])
            ev.append(RefEvent(ref_id=f"u{n}", kind="uprobe", stage=p["stage"],
                               probe=p["name"], detail=det, **base))
    for n, s in enumerate(slices):
        ev.append(RefEvent(ref_id=f"s{n}", kind="slice", stage=slice_stage(s["name"]),
                           t_boot_ns=s["ts"], pid=s["pid"], tid=s["tid"], comm=s.get("pname"),
                           probe=s["name"], detail={"dur_ns": s["dur"], "t_res_ns": 1,
                                                    "source": "perfetto_atrace"}))
    for e in ev:
        d = look(e.pid, e.t_boot_ns) if e.pid and e.pid > 0 else None
        if d:
            e.uid = d.get("uid")
            e.selinux = d.get("label")
            e.detail["process_name"] = d.get("name")
            e.detail["seccomp"] = d.get("seccomp")
    ev.sort(key=lambda e: e.t_boot_ns)
    return ev


def candidate_paths(events) -> list:
    out = set()
    for e in events:
        if e.kind in ("open", "rename") and e.path and not e.detail.get("directory") \
                and not SKIP_PULL_RE.search(e.path):
            out.add(e.path)
    return sorted(out)


def _views(path: str):
    """Equivalent device paths of one shared-storage file (FUSE / lower-fs / sdcard views)."""
    out = [path]
    for a in ("/sdcard/", "/storage/emulated/0/", "/storage/self/primary/", "/data/media/0/",
              "/mnt/pass_through/0/emulated/0/", "/mnt/user/0/emulated/0/"):
        if path.startswith(a):
            rest = path[len(a):]
            out += [b + rest for b in ("/sdcard/", "/storage/emulated/0/", "/data/media/0/")]
            break
    return list(dict.fromkeys(out))


def _pulled_copy(path: str, trial_dir: str):
    """Local copy of a device file under reference/files/ (any shared-storage view), or None."""
    if not path or not trial_dir:
        return None
    for v in _views(path):
        lp = os.path.join(trial_dir, "reference", "files", v.lstrip("/"))
        if os.path.isfile(lp):
            return lp
    return None


_PH_CACHE: dict = {}


def _phashes(path: str):
    """pHashes (full frame, centre-square crop) of the first frame; None if not an image/video."""
    key = (os.path.abspath(path), os.path.getsize(path) if os.path.exists(path) else -1)
    if key in _PH_CACHE:
        return _PH_CACHE[key]
    out = None
    try:
        import imagehash
        from PIL import Image

        from pc2.corpus import load_images
        ims = load_images(path, max_frames=1)
        if ims:
            im = ims[0]
            if im.mode == "RGBA":
                im = Image.alpha_composite(Image.new("RGBA", im.size, (255, 255, 255, 255)), im)
            im = im.convert("RGB")
            w, h = im.size
            m = min(w, h)
            sq = im.crop(((w - m) // 2, (h - m) // 2, (w - m) // 2 + m, (h - m) // 2 + m))
            out = (imagehash.phash(im), imagehash.phash(sq))
    except Exception:  # noqa: BLE001
        out = None
    _PH_CACHE[key] = out
    return out


def _verify_derivative(item: str, local: str, originals) -> tuple:
    """-> (how, value): ("decode", nonce) if the file decodes to `item`; ("phash", distance) if it
    looks like one of the trial's own originals of `item`; otherwise ("other_item", nonce) or
    ("mismatch", best distance or None)."""
    decode = _corpus_decode()
    got = None
    if decode and _looks_media(local):
        try:
            got = decode(local)
        except Exception:  # noqa: BLE001
            got = None
    if got == item:
        return "decode", got
    ph = _phashes(local)
    best = None
    if ph:
        for o in originals or ():
            po = _phashes(o)
            if po:
                d = min(int(a - b) for a in ph for b in po)
                best = d if best is None else min(best, d)
    if best is not None and best <= DTW_PHASH_MAX and not got:
        return "phash", best
    if got:
        return "other_item", got
    return "mismatch", best


def resolve_items(events, files_dir: str, trial_dir: str, info: dict):
    """Bind opens/renames to items from pulled file content (pc2.corpus.decode), falling back to
    a nonce in the file name. Rename sources (temp files) inherit the item of the target."""
    decode = _corpus_decode()
    info["decoder"] = "pc2.corpus.decode" if decode else "filename-regex-only"
    cache: dict = {}
    kinds: dict = {}

    def res(path):
        if path in cache:
            return cache[path]
        r = (None, None, None)
        for v in _views(path):
            lp = os.path.join(files_dir, v.lstrip("/"))
            if not os.path.isfile(lp):
                continue
            item = method = None
            if decode and _looks_media(lp):
                try:
                    item = decode(lp)
                    method = "corpus.decode" if item else None
                except Exception as e:  # noqa: BLE001
                    info.setdefault("decode_errors", []).append(f"{v}: {e}")
            if not item:
                m = NONCE_RE.search(os.path.basename(v))
                if m:
                    item, method = m.group(0), "filename"
            r = (item, method, os.path.relpath(lp, trial_dir))
            kinds[path] = sniff_kind(lp)
            if item:
                break
        if r[0] is None:
            m = NONCE_RE.search(os.path.basename(path))
            if m:  # gone (deleted/renamed) but the name carries the nonce
                r = (m.group(0), "filename_gone", r[2])
        cache[path] = r
        return r

    renamed_from = {}
    for e in events:
        if e.kind not in ("open", "rename") or not e.path:
            continue
        item, method, lp = res(e.path)
        e.item, e.detail["item_method"], e.detail["pulled"] = item, method, lp
        if kinds.get(e.path):
            e.detail["file_kind"] = kinds[e.path]
        if SYSTEM_MEDIA_RE.match(e.path):
            e.detail["system_media"] = True
        if e.kind == "rename" and item:
            renamed_from[e.detail.get("old_path")] = (item, e.path)
    for e in events:  # temp file -> renamed into place
        if e.kind == "open" and not e.item and e.path in renamed_from:
            e.item = renamed_from[e.path][0]
            e.detail["item_method"] = "rename_target"
            e.detail["renamed_to"] = renamed_from[e.path][1]
    info["resolved_paths"] = sum(1 for v in cache.values() if v[0])
    item_kinds: dict = {}
    for path, (item, _m, _lp) in cache.items():
        if item and kinds.get(path):
            item_kinds.setdefault(item, set()).add(kinds[path])
    return item_kinds


# probe/slice -> media kinds it can be processing (None = format-agnostic)
_IMG = {"jpeg", "png", "gif", "webp", "heif", "bmp"}
_FAMILY_RULES = [
    (r"^(jpeg_|sk_jpeg_)", {"jpeg"}), (r"^(png_|sk_png_)", {"png"}), (r"^sk_webp_", {"webp"}),
    (r"^(sk_heif_|heif_)", {"heif"}), (r"^(sk_gif_|sk_wuffs_)", {"gif"}), (r"^sk_(bmp|ico)_", {"bmp"}),
    (r"^(sk_codec_make|bitmapfactory_dodecode|jni_imagedecoder_|hwui_imagedecoder_)", _IMG),
    (r"^ext_mp4_(?!sniff)", {"mp4", "heif"}), (r"^ext_mp3_(?!sniff)", {"mp3"}), (r"^ext_ogg_(?!sniff)", {"ogg"}),
    (r"^ext_mkv_(?!sniff)", {"webm"}), (r"^ext_wav_(?!sniff)", {"wav"}), (r"^ext_flac_(?!sniff)", {"flac", "ogg"}),
    (r"^ext_aac_(ctor)", {"aac"}),
    (r"^c2_(avc|hevc)_", {"mp4", "heif", "webm"}), (r"^c2_av1", {"mp4", "heif", "webm"}),
    (r"^c2_vp[89]_", {"webm", "mp4"}), (r"^c2_gf(avc|hevc)_", {"mp4", "heif", "webm"}),
    (r"^c2_gfvp[89]_", {"webm", "mp4"}), (r"^c2_(opus|vorbis)_", {"ogg", "webm", "mp4"}),
    (r"^c2_aac_", {"mp4", "aac"}), (r"^c2_mp3_", {"mp3", "mp4"}), (r"^c2_flac_", {"flac", "ogg"}),
    (r"^(exif_)", {"jpeg", "heif", "webp", "png"}),
]
_SLICE_FAMILY = [(r"c2\.(android|goldfish)\.(avc|h264|hevc|av1)", {"mp4", "heif", "webm"}),
                 (r"c2\.(android|goldfish)\.vp[89]", {"webm", "mp4"}),
                 (r"c2\.android\.(vorbis|opus)", {"ogg", "webm", "mp4"}), (r"c2\.android\.aac", {"mp4", "aac"}),
                 (r"c2\.android\.mp3", {"mp3", "mp4"}), (r"c2\.android\.flac", {"flac", "ogg"}),
                 (r"(?i)decodeBitmap|ImageDecoder|decodeFileDescriptor|decodeStream|extractGainmap", _IMG)]
CLUSTER_DAEMON_NS = 1_000_000_000   # media-daemon work belonging to one request
CLUSTER_APP_NS = 10_000_000         # one decode burst on one app thread
# A new client request to the media daemons (MediaMetadataRetriever.setDataSource or a fresh
# makeExtractor binder call after a pause) starts a new daemon burst even within 1 s. main1
# pc6icknhvw: Conversations' video frame extraction (mp4/avc) was followed 268 ms later by the
# notification sound's own makeExtractor + OGG init; one merged burst made ext_ogg_init reject
# the whole frame extraction (framedecoder/c2_avc probes lost the mp4 item).
REQUEST_ENTRY_PROBES = ("extsvc_make_extractor", "smr_setdatasource")
REQUEST_GAP_NS = 50_000_000


def event_family(e):
    if e.kind == "uprobe":
        for rx, fam in _FAMILY_RULES:
            if re.search(rx, e.probe or ""):
                return fam
    elif e.kind == "slice":
        for rx, fam in _SLICE_FAMILY:
            if re.search(rx, e.probe or ""):
                return fam
    return None


def _is_read(o) -> bool:
    d = o.detail
    return not d.get("o_path") and not d.get("directory") and not _is_create(o)


def _is_media_read(o) -> bool:
    """A read open of something that is media but NOT an item (system sound, unrelated file)."""
    if not _is_read(o) or o.item:
        return False
    return bool(o.detail.get("system_media") or o.detail.get("file_kind") or
                (o.path and re.search(r"\.(ogg|mp3|m4a|wav|flac|opus|mp4|webm|jpe?g|png|webp|gif|heic)$", o.path, re.I)))


def attribute(events, window_ns: int, item_kinds: dict | None = None):
    """uprobe/slice -> item, conservative. Only real read opens (not O_PATH stat-opens,
    not creates) bind. Modes, in order:
      in_slice      item read-opened by the same tid inside the slice (slices only)
      same_pid      most recent item read open by the same pid within window_ns
      cross_pid     fd-receiving media daemons only: the unique item read-opened by any pid in
                    the window; refused (ambiguous, no item) if several items or any competing
                    non-item media read (system sound, unrelated media) lies in the window
      via_provider  apps: a read open by a BINDER thread of another process (content provider
                    / FileProvider openFile) <= 1 s before
    Then a per-burst format check: an event whose probe/slice implies a media kind (e.g. Vorbis,
    OGG extractor, PNG header) can't belong to an item of another kind; every event of the same
    burst (daemons: gaps <= 1 s across daemons; apps: same tid, gaps <= 10 ms) loses that
    binding (attribution "rejected_kind")."""
    item_kinds = item_kinds or {}
    reads = [e for e in events if e.kind == "open" and _is_read(e) and (e.item or _is_media_read(e))]
    item_reads = [e for e in reads if e.item]
    by_pid: dict = {}
    for e in item_reads:
        by_pid.setdefault(e.pid, []).append(e)
    all_t = [e.t_boot_ns for e in reads]
    for e in events:
        if e.kind not in ("uprobe", "slice"):
            continue
        t0, t1 = e.t_boot_ns - window_ns, e.t_boot_ns
        cands, mode, competing = [], None, []
        if e.kind == "slice":
            t_end = e.t_boot_ns + int(e.detail.get("dur_ns") or 0)
            cands = [o for o in by_pid.get(e.pid, []) if o.tid == e.tid and e.t_boot_ns <= o.t_boot_ns <= t_end]
            mode = "in_slice"
            t1 = t_end
        if not cands:
            cands = [o for o in by_pid.get(e.pid, []) if t0 <= o.t_boot_ns <= t1]
            mode = "same_pid"
        if not cands:
            lo, hi = bisect_right(all_t, t0 - 1), bisect_right(all_t, t1)
            win = reads[lo:hi]
            if _is_fd_receiver(e):
                cands = [o for o in win if o.item]
                competing = [o for o in win if not o.item]
                mode = "cross_pid"
            else:
                cands = [o for o in win if o.item and o.pid != e.pid and (o.comm or "").startswith("binder")
                         and e.t_boot_ns - o.t_boot_ns <= VIA_PROVIDER_NS]
                mode = "via_provider"
        if not cands:
            e.detail["attribution"] = "none"
            continue
        items = []
        for o in sorted(cands, key=lambda o: -o.t_boot_ns):
            if o.item not in items:
                items.append(o.item)
        if mode == "cross_pid" and (len(items) > 1 or competing):
            e.detail.update(attribution="cross_pid_refused", candidates=items, ambiguous=True,
                            competing_paths=sorted({o.path for o in competing})[:5])
            continue
        e.item = items[0]
        src = max((o for o in cands if o.item == items[0]), key=lambda o: o.t_boot_ns)
        e.detail.update(attribution=mode, candidates=items, ambiguous=len(items) > 1, window_ns=window_ns,
                        dt_from_open_ns=e.t_boot_ns - src.t_boot_ns, open_ref=src.ref_id,
                        open_same_tid=(src.pid == e.pid and src.tid == e.tid),
                        open_by=src.detail.get("process_name") or src.comm)
        if mode == "via_provider" and "systemui" in (e.detail.get("process_name") or e.comm or ""):
            e.detail["render_context"] = "notification"  # SystemUI rendering a notification picture

    # ---- per-burst media-kind consistency
    seq = sorted((e for e in events if e.kind in ("uprobe", "slice")), key=lambda e: e.t_boot_ns)
    clusters, last_daemon, last_app = [], None, {}
    for e in seq:
        if _is_fd_receiver(e):
            if last_daemon is None or e.t_boot_ns - last_daemon[0] > CLUSTER_DAEMON_NS or \
                    (e.kind == "uprobe" and e.probe in REQUEST_ENTRY_PROBES
                     and e.t_boot_ns - last_daemon[0] > REQUEST_GAP_NS):
                last_daemon = [e.t_boot_ns, []]
                clusters.append(last_daemon[1])
            last_daemon[0] = e.t_boot_ns
            last_daemon[1].append(e)
        else:
            k = (e.pid, e.tid)
            c = last_app.get(k)
            if c is None or e.t_boot_ns - c[0] > CLUSTER_APP_NS:
                c = [e.t_boot_ns, []]
                last_app[k] = c
                clusters.append(c[1])
            c[0] = e.t_boot_ns
            c[1].append(e)
    rejected = 0
    for cl in clusters:
        for item in {e.item for e in cl if e.item and e.detail.get("attribution") != "in_slice"}:
            kinds = item_kinds.get(item)
            if not kinds:
                continue
            bad = [e for e in cl if (fam := event_family(e)) is not None and not (fam & kinds)]
            if bad:
                for e in cl:
                    if e.item == item and e.detail.get("attribution") != "in_slice":
                        e.detail.update(attribution="rejected_kind", rejected_item=item, ambiguous=True,
                                        rejected_by=bad[0].probe, item_kinds=sorted(kinds))
                        e.item = None
                        rejected += 1
    return rejected


def _is_mp(e) -> bool:
    return (e.detail.get("process_name") in MP_NAMES) or (e.comm in MP_NAMES) or \
        bool(e.selinux and e.selinux.startswith("u:r:mediaprovider"))


def _is_daemon(e) -> bool:
    return (e.selinux in DAEMON_LABELS) or (e.detail.get("process_name") in DAEMON_NAMES)


FD_RECEIVER_LABELS = ("u:r:mediaserver:s0", "u:r:mediaextractor:s0", "u:r:mediaswcodec:s0",
                      "u:r:mediacodec:s0", "u:r:hal_codec2_server:s0", "u:r:hal_omx_server:s0")
VIA_PROVIDER_NS = 1_000_000_000


def _is_fd_receiver(e) -> bool:
    return (e.selinux in FD_RECEIVER_LABELS) or (e.detail.get("process_name") in
                                                 ("mediaserver", "media.extractor", "media.swcodec", "media.codec"))


def _is_create(e) -> bool:
    d = e.detail
    return e.kind == "rename" or (not d.get("o_path") and (d.get("creat") or d.get("acc") in ("w", "rw")))


def assign_stages(events, meta: dict, originals: dict | None = None):
    """Ground-truth stage semantics (PREDICATES.md, "Reference stage definitions").
    Sets detail["stages"] (all supported stages) and RefEvent.stage (primary)."""
    stages = {id(e): set() for e in events}
    for e in events:
        if e.kind == "uprobe":
            ps = e.detail.get("probe_stage") or e.stage
            stages[id(e)].add(ps)
            if e.probe in META_PROBES:
                stages[id(e)].add("PARSED")
        elif e.kind == "slice" and e.stage:
            stages[id(e)].add(e.stage)
            if e.stage == "INDEXED":
                stages[id(e)].discard("INDEXED")  # re-added below only for the earliest
    bound = [e for e in events if e.item]
    scan_slices = [e for e in bound if e.kind == "slice" and SCAN_SLICE_RE.match(e.probe or "") and _is_mp(e)]
    have_perfetto = any(e.kind == "slice" for e in events)
    spans = {}
    for s in scan_slices:
        spans.setdefault(s.item, []).append((s.t_boot_ns - 5_000_000,
                                             s.t_boot_ns + int(s.detail.get("dur_ns") or 0) + 5_000_000))
    thumb_slices = [e for e in bound if e.kind == "slice" and e.stage == "THUMBNAIL"]
    deep = [(e.item, e.t_boot_ns) for e in bound
            if e.kind in ("uprobe", "slice") and (stages[id(e)] & {"THUMBNAIL", "DECODED"})]

    def in_thumb_context(e) -> bool:
        for s in thumb_slices:
            if s.item == e.item and s.t_boot_ns <= e.t_boot_ns <= s.t_boot_ns + int(s.detail.get("dur_ns") or 0):
                return True
        return any(it == e.item and e.t_boot_ns < t <= e.t_boot_ns + THUMB_CONTEXT_S * 1e9 for it, t in deep)

    # ---- METADATA: header/metadata parse by the indexer path (MediaProvider / media daemons)
    for e in bound:
        if e.kind == "uprobe" and e.probe in META_PROBES and (_is_mp(e) or _is_daemon(e)):
            if e.item in spans:  # Perfetto present: must lie inside a scan slice of that item
                ok = any(a <= e.t_boot_ns <= b for a, b in spans[e.item])
                e.detail["metadata_rule"] = "in_scan_slice" if ok else "outside_scan_slice"
            else:
                ok = not in_thumb_context(e)
                e.detail["metadata_rule"] = "no_scan_slice:not_thumb_context" if ok else "no_scan_slice:thumb_context"
            if ok:
                stages[id(e)].add("METADATA")

    # ---- video frame extraction: THUMBNAIL + DECODER_INIT + DECODED when the codec fired
    codec_ev = [e for e in bound if e.kind == "uprobe" and
                (CODEC_INIT_RE.match(e.probe or "") or CODEC_DECODE_RE.match(e.probe or ""))]
    for e in bound:
        is_frame = (e.kind == "uprobe" and e.probe in FRAME_PROBES) or \
            (e.kind == "slice" and e.stage == "THUMBNAIL" and FRAME_SLICE_RE.search(e.probe or ""))
        if not is_frame:
            continue
        near = [c for c in codec_ev if c.item == e.item and
                e.t_boot_ns - FRAME_BURST_BEFORE_NS <= c.t_boot_ns <= e.t_boot_ns + FRAME_BURST_AFTER_NS]
        init = [c for c in near if CODEC_INIT_RE.match(c.probe)]
        dec = [c for c in near if CODEC_DECODE_RE.match(c.probe)]
        if init:
            stages[id(e)].add("DECODER_INIT")
        if dec:
            stages[id(e)].add("DECODED")
        if init or dec:
            e.detail["frame_burst"] = {"init": init[0].ref_id if init else None,
                                       "decode": dec[0].ref_id if dec else None}

    # ---- thumbnail temp files: a create in a thumbnail/cache dir whose content cannot be resolved
    # (written as *.tmp then renamed) inherits the item that the SAME thread decoded within +-2 s
    # (only decodes whose own item binding came from an open by that same thread, unambiguous)
    dec_by_tid = {}
    for e in bound:
        if e.kind in ("uprobe", "slice") and (stages[id(e)] & {"DECODED", "THUMBNAIL"}) and e.tid \
                and e.detail.get("open_same_tid") and not e.detail.get("ambiguous"):
            dec_by_tid.setdefault((e.pid, e.tid), []).append(e)
    originals = originals or {}
    trial_dir = meta.get("_trial_dir") or ""
    rename_to = {e.detail.get("old_path"): e.path for e in events if e.kind == "rename" and e.path}
    pulled_by_path = {}
    for ev in events:
        if ev.path and ev.detail.get("pulled") and ev.path not in pulled_by_path:
            pulled_by_path[ev.path] = os.path.join(trial_dir, ev.detail["pulled"])
    dtw_info = {"verified": 0, "dropped": 0, "unverified": 0}
    for e in events:
        if e.kind == "open" and not e.item and e.path and _is_create(e) and THUMB_DIR_RE.search(e.path):
            near = [d for d in dec_by_tid.get((e.pid, e.tid), [])
                    if abs(e.t_boot_ns - d.t_boot_ns) <= DECODE_THEN_WRITE_NS]
            if near:  # MediaProvider creates thumb*.tmp first and then decodes into it
                d = min(near, key=lambda x: abs(x.t_boot_ns - e.t_boot_ns))
                # R1: the written file must really be a derivative of that item. Find the pulled
                # copy of the final file (rename target, or the name without .tmp) and check it.
                target = rename_to.get(e.path) or (e.path[:-4] if e.path.endswith(".tmp") else e.path)
                lp = pulled_by_path.get(target) or _pulled_copy(target, trial_dir)
                if lp is None:
                    e.item = d.item
                    e.detail.update(item_method="decode_then_write", bound_via=d.ref_id,
                                    dtw_verified=False, dtw_check="no_pulled_copy", dtw_target=target)
                    dtw_info["unverified"] += 1
                    bound.append(e)
                    continue
                how, val = _verify_derivative(d.item, lp, originals.get(d.item, []))
                if how in ("decode", "phash"):
                    e.item = d.item
                    e.detail.update(item_method="decode_then_write", bound_via=d.ref_id,
                                    dtw_verified=True, dtw_check=how, dtw_value=val, dtw_target=target)
                    dtw_info["verified"] += 1
                    bound.append(e)
                else:  # pulled copy decodes to nothing / another item and does not look like it
                    e.detail.update(dtw_rejected_item=d.item, dtw_check=how, dtw_value=val,
                                    bound_via=d.ref_id, dtw_target=target, attribution="dtw_rejected")
                    dtw_info["dropped"] += 1
    meta.setdefault("post_hoc", {})["decode_then_write"] = dtw_info

    # ---- copy vs derivative for every created/renamed item file (derivative.classify)
    verdict_cache: dict = {}

    def verdict(e):
        target = e.detail.get("renamed_to") or e.path
        if target in verdict_cache:
            return verdict_cache[target]
        lp = None
        for ev in events:
            if ev.path == target and ev.detail.get("pulled"):
                lp = os.path.join(trial_dir, ev.detail["pulled"])
                break
        if e.detail.get("item_method") == "decode_then_write":
            v = ("derivative", "written by the thread that decoded the item")
        elif lp and os.path.exists(lp):
            v = classify(lp, target, originals.get(e.item, []))
        else:
            v = ("derivative", "thumbnail path") if THUMB_PATH_RE.search(target or "") else ("unknown", "not pulled")
        verdict_cache[target] = v
        return v

    creates = [e for e in bound if e.kind in ("open", "rename") and _is_create(e) and e.path]
    for e in creates:
        v, why = verdict(e)
        e.detail["copy_verdict"], e.detail["copy_reason"] = v, why
        if v == "derivative":  # ---- THUMBNAIL (extra): a downscaled/re-encoded derivative
            stages[id(e)].add("THUMBNAIL")

    # ---- DELIVERED: first create/write open (or rename into place) of a copy of the item
    first_deliv = {}
    for e in creates:
        if e.detail.get("copy_verdict") in ("copy", "unknown"):
            if e.item not in first_deliv:
                first_deliv[e.item] = e
    for e in first_deliv.values():
        stages[id(e)].add("DELIVERED")

    # ---- INDEXED: earliest MediaProvider event bound to the item during a scan
    first_idx = {}
    for e in bound:
        if not _is_mp(e):
            continue
        cand = False
        if e.kind == "slice" and SCAN_SLICE_RE.match(e.probe or ""):
            cand = True
        elif e.kind == "uprobe" and "METADATA" in stages[id(e)]:
            cand = True
        elif e.kind == "open" and not _is_create(e):
            if have_perfetto and e.item in spans:
                cand = any(a <= e.t_boot_ns <= b for a, b in spans[e.item])
            elif not have_perfetto:
                cand = not in_thumb_context(e)
        if cand and e.item not in first_idx:
            first_idx[e.item] = e
    for e in first_idx.values():
        stages[id(e)].add("INDEXED")
        e.detail["indexed_first"] = True

    for e in events:
        st = stages[id(e)]
        if not st:
            if e.kind != "uprobe":
                e.stage = None
            continue
        e.detail["stages"] = [s for s in STAGES_ORDER if s in st]
        e.stage = next(s for s in PRIMARY_ORDER if s in st)
    meta["stage_definitions"] = STAGE_DEFS_VERSION
    meta["reference_unavailable"] = ["NOTIFIED"]
    meta["perfetto_scan_slices"] = len(scan_slices)


def expand_stages(events):
    """For scorers keyed on (item, stage): one (event, stage) pair per supported stage."""
    for e in events:
        d = e.detail if hasattr(e, "detail") else e.get("detail", {})
        st = d.get("stages") or [e.stage if hasattr(e, "stage") else e.get("stage")]
        for s in st:
            if s:
                yield e, s


def trial_originals(trial_dir: str) -> dict:
    """item -> local original file(s) the trial itself generated (scorer side: .media/, media/,
    .noise/ decoys). Used to tell a byte-/dimension-identical copy from a derivative."""
    decode = _corpus_decode()
    out: dict = {}
    for sub in (".media", "media", ".noise"):
        d = os.path.join(trial_dir, sub)
        if not os.path.isdir(d):
            continue
        for root, _dirs, files in os.walk(d):
            for fn in files:
                lp = os.path.join(root, fn)
                if not _looks_media(lp):
                    continue
                item = None
                try:
                    item = decode(lp) if decode else None
                except Exception:  # noqa: BLE001
                    item = None
                if not item:
                    m = NONCE_RE.search(fn)
                    item = m.group(0) if m else None
                if item:
                    out.setdefault(item, []).append(lp)
    return out


def finish_reference(events, ref_dir: str, trial_dir: str, window_ns: int, meta: dict):
    info = meta.setdefault("post_hoc", {})
    meta["_trial_dir"] = trial_dir
    item_kinds = resolve_items(events, os.path.join(ref_dir, "files"), trial_dir, info)
    info["rejected_kind"] = attribute(events, window_ns, item_kinds)
    assign_stages(events, meta, originals=trial_originals(trial_dir))
    meta.pop("_trial_dir", None)


def write_reference(ref_dir: str, events, meta: dict, probes_used):
    with open(os.path.join(ref_dir, "probes_used.json"), "w") as f:
        json.dump({"meta": meta, "probes": probes_used}, f, indent=1, default=str)
    with open(os.path.join(ref_dir, "meta.json"), "w") as f:
        json.dump({k: meta.get(k) for k in ("stage_definitions", "reference_unavailable", "perfetto",
                                            "parse", "buffer_overrun", "post_hoc", "perfetto_scan_slices",
                                            "kprobe_openat_registered", "kprobe_renameat_registered",
                                            "fingerprint", "t_start_boot_ns", "t_stop_boot_ns")},
                  f, indent=1, default=str)
    dump_jsonl(os.path.join(ref_dir, "ref_events.jsonl"), events)


def _corpus_decode():
    try:
        from pc2.corpus import decode as dmod  # type: ignore
        fn = getattr(dmod, "decode", None)
        if callable(fn):
            return fn
    except Exception:  # noqa: BLE001
        pass
    try:
        import pc2.corpus as c  # type: ignore
        fn = getattr(c, "decode", None)
        return fn if callable(fn) else None
    except Exception:  # noqa: BLE001
        return None


MAGICS = (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"ID3", b"OggS", b"\x1aE\xdf\xa3",
          b"%PDF", b"fLaC", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")


def _looks_media(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            h = f.read(16)
    except OSError:
        return False
    return h.startswith(MAGICS) or h[4:8] == b"ftyp" or h.startswith(b"{\"tgs") or h[:2] == b"\x1f\x8b"


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--build-probes", action="store_true")
    ap.add_argument("--teardown", action="store_true")
    a = ap.parse_args()
    d = Device(a.serial)
    if a.build_probes:
        doc = build_probes(d)
        print(f"resolved {doc['n_resolved']}/{doc['n_total']} -> {PROBES_JSON}")
        for p in doc["probes"]:
            print(f"  {'OK ' if p['resolved'] else '-- '} {p['stage']:<12} {p['name']:<30} "
                  f"{p['offset'] or '':<10} {p['sym_origin'] or p['reason']}")
    if a.teardown:
        print(d.sh(_teardown_script().replace("\n", "; ")))
