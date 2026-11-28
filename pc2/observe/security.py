"""Security context of processes that parse attacker-controlled bytes (attack-surface table).

context(dev, pids_or_names) -> {pid: {...}} with uid, uid class (system / app / isolated /
app_zygote / sdk_sandbox), SELinux label, seccomp mode, exe, and which parser/decoder
libraries are mapped (/proc/<pid>/maps). One adb shell call for all targets.
"""
from __future__ import annotations

import re

from pc2.common.device import Device

PARSER_LIB_RE = re.compile(
    r"/(libjpeg|libpng|libwebp\w*|libgif|libheif|libhwui|libexif|libimage_io|libultrahdr|"
    r"libjpegdecoder|libstagefright|libmediandk|libmedia_jni|libmediaplayerservice|"
    r"libmediaextractorservice|libsfplugin_ccodec|libcodec2_soft_\w+|lib\w+extractor|"
    r"libgav1|libdav1d|libvpx|libopus|libavservices_minijail|libyuv|libjnigraphics|"
    r"libpdfium|libft2|libskia\w*)\.so$")

SECCOMP = {0: "disabled", 1: "strict", 2: "filter"}


def uid_class(uid: int | None) -> str:
    if uid is None:
        return "unknown"
    appid = uid % 100000
    if appid < 10000:
        return "system"
    if 10000 <= appid <= 19999:
        return "app"
    if 20000 <= appid <= 29999:
        return "sdk_sandbox"
    if 90000 <= appid <= 98999:
        return "app_zygote_isolated"
    if 99000 <= appid <= 99999:
        return "isolated"
    return "other"


def _resolve_pids(dev: Device, targets) -> list[int]:
    pids, names = [], []
    for t in targets:
        if isinstance(t, int) or (isinstance(t, str) and t.isdigit()):
            pids.append(int(t))
        else:
            names.append(t)
    if names:
        out = dev.sh("ps -A -o PID,NAME")
        for line in out.splitlines()[1:]:
            parts = line.split(None, 1)
            if len(parts) == 2 and any(n == parts[1] or n in parts[1] for n in names):
                pids.append(int(parts[0]))
    return sorted(set(pids))


def context(dev: Device, targets) -> dict:
    pids = _resolve_pids(dev, targets)
    if not pids:
        return {}
    script = ("for p in " + " ".join(map(str, pids)) + "; do "
              "[ -d /proc/$p ] || { echo \"@@@ $p GONE\"; continue; }; "
              "echo \"@@@ $p\"; grep -E '^(Name|Uid|Gid|Seccomp|NoNewPrivs|CapEff):' /proc/$p/status; "
              "echo \"LABEL $(cat /proc/$p/attr/current 2>/dev/null | tr -d '\\0')\"; "
              "echo \"EXE $(readlink /proc/$p/exe)\"; "
              "echo \"CMD $(tr '\\0' ' ' < /proc/$p/cmdline | cut -c1-200)\"; "
              "awk '$6 ~ /\\.so$/ {print \"MAP \" $6}' /proc/$p/maps | sort -u; done")
    out = dev.sh(script, timeout=120)
    res: dict = {}
    cur = None
    for line in out.splitlines():
        if line.startswith("@@@"):
            parts = line.split()
            cur = {"pid": int(parts[1]), "alive": len(parts) < 3, "libs": []}
            res[cur["pid"]] = cur
            continue
        if cur is None:
            continue
        if line.startswith("MAP "):
            path = line[4:].strip()
            if PARSER_LIB_RE.search(path):
                cur["libs"].append(path)
        elif line.startswith("LABEL "):
            cur["selinux"] = line[6:].strip()
        elif line.startswith("EXE "):
            cur["exe"] = line[4:].strip()
        elif line.startswith("CMD "):
            cur["cmdline"] = line[4:].strip()
        else:
            k, _, v = line.partition(":")
            v = v.split()
            if k == "Name":
                cur["name"] = v[0] if v else None
            elif k == "Uid" and v:
                cur["uid"] = int(v[0])
            elif k == "Gid" and v:
                cur["gid"] = int(v[0])
            elif k == "Seccomp" and v:
                cur["seccomp"] = SECCOMP.get(int(v[0]), v[0])
            elif k == "NoNewPrivs" and v:
                cur["no_new_privs"] = v[0] == "1"
            elif k == "CapEff" and v:
                cur["cap_eff"] = v[0]
    for c in res.values():
        c["uid_class"] = uid_class(c.get("uid"))
        c["isolated"] = c["uid_class"] in ("isolated", "app_zygote_isolated", "sdk_sandbox")
        c["libs"] = sorted(set(c["libs"]))
        c["parser_libs"] = sorted({l.rsplit("/", 1)[-1] for l in c["libs"]})
    return res


def from_ref_events(dev: Device, events, stages=("PARSED", "DECODER_INIT", "DECODED", "THUMBNAIL")) -> dict:
    """Security context for every pid that hit a stage-bearing reference event (live pids only;
    dead ones fall back to the label/uid captured in the RefEvent itself)."""
    pids = sorted({e.pid for e in events if e.stage in stages and e.pid and e.pid > 0})
    ctx = context(dev, pids)
    for e in events:
        if e.stage in stages and e.pid in pids and e.pid not in ctx:
            ctx[e.pid] = {"pid": e.pid, "alive": False, "selinux": e.selinux, "uid": e.uid,
                          "uid_class": uid_class(e.uid), "name": e.comm}
    return ctx
