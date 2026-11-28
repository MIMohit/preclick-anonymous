"""Live validation of the Matrix -> Element channel on a real emulator (default emulator-5554).

    .venv/bin/python -m pc2.channels.test_matrix_live [--device emulator-5554] [--window 20]

Steps: setup_receiver + configure, app_state=background, then (no interaction for `window` s)
alice sends JPEG, MP4 and OGG/Opus, mallory sends one JPEG. Afterwards it lists new files
under the app-private dirs and /sdcard (find -newer a device-side marker), pulls every new
file and decodes the nonce with pc2.corpus.decode, inspects `dumpsys notification --noredact`
for each event (matched by origin_server_ts), then opens alice's JPEG (open_item) and redacts
alice's MP4 (retract). Writes runs/_tmp/matrix/validation_<ts>/result.json and prints a
markdown report (pasted into pc2/channels/MATRIX_VALIDATION.md).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import time
from dataclasses import asdict

from pc2.channels.matrix import PKG, MatrixChannel
from pc2.common.device import Device
from pc2.corpus import decode, generate, new_nonce

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MARK = "/data/local/tmp/pc2_matrix_mark"
SCAN = [f"/data/data/{PKG}", f"/data/user_de/0/{PKG}", "/sdcard", "/data/media/0"]
NOISE = re.compile(r"(\.realm|realm\.management|\.sqlite3|shared_prefs|workdb|/pc2_ui\.xml)")


def new_files(dev: Device) -> list:
    out = dev.su(f"find {' '.join(SCAN)} -newer {MARK} -type f 2>/dev/null")
    files = sorted(set(ln.strip() for ln in out.splitlines() if ln.strip()))
    # /sdcard and /data/media/0 are the same storage; keep the /sdcard spelling.
    return [f for f in files if not f.startswith("/data/media/0/")] + \
        [f for f in files if f.startswith("/data/media/0/")
         and f.replace("/data/media/0/", "/sdcard/") not in files
         and f.replace("/data/media/0/", "/storage/emulated/0/") not in files]


def notif_for(nd: str, ts: int | None) -> dict | None:
    if ts is None:
        return None
    for line in nd.splitlines():
        if f"time={ts}" in line:
            d = {"raw": line.strip()}
            for k in ("sender", "text", "type", "uri"):
                m = re.search(rf"\b{k}=([^,}}]*)", line)
                if m:
                    d[k] = m.group(1)
            return d
    return None


def stranger_notifs(nd: str) -> list:
    out = []
    for blk in nd.split("NotificationRecord(")[1:]:
        if f"pkg={PKG}" in blk and ("mallory" in blk or "invite" in blk.lower()):
            out.append([ln.strip() for ln in blk.splitlines()
                        if "android.title=" in ln or "android.text=" in ln or "tickerText" in ln])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default="emulator-5554")
    ap.add_argument("--window", type=float, default=20.0)
    ap.add_argument("--settle", type=float, default=10.0, help="s in background before sending")
    a = ap.parse_args()
    dev = Device(a.device)
    out_dir = os.path.join(ROOT, "runs", "_tmp", "matrix", f"validation_{time.strftime('%Y%m%d_%H%M%S')}")
    os.makedirs(out_dir, exist_ok=True)
    res: dict = {"device": a.device, "props": dev.props(), "window_s": a.window}

    ch = MatrixChannel()
    t = time.time()
    ch.setup_receiver(dev)
    res["setup_s"] = round(time.time() - t, 1)
    res["element_version"] = ch.installed_version(dev)
    res["session"] = ch.verify_session()
    res["configure"] = ch.configure(dev, auto_download=True, notif_preview=True)
    ch.set_app_state(dev, "background")
    time.sleep(a.settle)
    res["pid_before"] = dev.sh(f"pidof {PKG}").strip()

    items = [("alice_jpeg", "jpeg", "contact"), ("alice_mp4", "mp4_h264", "contact"),
             ("alice_opus", "ogg_opus", "contact"), ("mallory_jpeg", "jpeg", "stranger")]
    media = {}
    for key, fmt, _ in items:
        nonce = new_nonce()
        media[key] = (nonce, generate(nonce, fmt, os.path.join(out_dir, "media")))

    dev.su(f"touch {MARK}")
    time.sleep(1.1)  # mtime granularity
    res["anchor_pre"] = dev.anchor().to_dict()
    receipts = {}
    for key, fmt, sender in items:
        nonce, path = media[key]
        r = ch.send(path, trial_id=nonce, sender=sender)
        receipts[key] = r
    t_last = time.time()
    # ---- pre-interaction window: NOTHING touches the receiver UI -----------------------
    time.sleep(max(0.0, a.window - (time.time() - t_last)))
    res["anchor_post"] = dev.anchor().to_dict()
    res["pid_after"] = dev.sh(f"pidof {PKG}").strip()
    res["receipts"] = {k: asdict(v) for k, v in receipts.items()}

    files = new_files(dev)
    pulled = []
    for f in files:
        local = os.path.join(out_dir, "pulled", f.lstrip("/"))
        dev.pull(f, local)
        nonce = None
        if os.path.exists(local) and not NOISE.search(f):
            try:
                nonce = decode(local)
            except Exception as e:  # noqa: BLE001
                nonce = f"decode-error: {e}"
        st = dev.su(f"stat -c '%s %Y %y' '{f}'").strip()
        pulled.append({"path": f, "stat": st, "nonce": nonce,
                       "item": next((k for k, (n, _) in media.items() if n == nonce), None)})
    res["new_files"] = pulled

    nd = dev.su("dumpsys notification --noredact")
    with open(os.path.join(out_dir, "dumpsys_notification.txt"), "w") as fh:
        fh.write(nd)
    res["notifications"] = {k: notif_for(nd, r.server_ts_ms) for k, r in receipts.items()}
    res["stranger_notifications"] = stranger_notifs(nd)
    res["element_log_tail"] = dev.su(f"tail -n 60 /data/data/{PKG}/cache/logs/logs.0.txt").splitlines()

    # ---- explicit interaction + retraction ---------------------------------------------
    rec = ch.open_item(dev, receipts["alice_jpeg"])
    res["open_item"] = asdict(rec)
    time.sleep(3)
    files_after_open = new_files(dev)
    res["new_files_after_open"] = [f for f in files_after_open if f not in files]
    res["retract"] = ch.retract(receipts["alice_mp4"])
    time.sleep(8)
    res["focus_end"] = dev.sh("dumpsys window | grep mCurrentFocus").strip()
    dev.sh("input keyevent KEYCODE_HOME")

    with open(os.path.join(out_dir, "result.json"), "w") as fh:
        json.dump(res, fh, indent=1, default=str)
    print(report(res, out_dir))


def report(res: dict, out_dir: str) -> str:
    L = [f"Run dir: `{os.path.relpath(out_dir, ROOT)}`  device `{res['device']}`  "
         f"Element {res['element_version']}  window {res['window_s']} s",
         f"Process before/after window: pid {res['pid_before']} / {res['pid_after']}",
         f"configure(): sync={res['configure']['background_sync_mode']} "
         f"delay={res['configure']['sync_delay_s']}s exempt={res['configure']['battery_optimisation_exempt']}",
         "", "| item | event_id | server_ts | notification (sender/text/type/uri) |", "|---|---|---|---|"]
    for k, r in res["receipts"].items():
        n = res["notifications"].get(k)
        ns = "none" if not n else f"{n.get('sender')} / {n.get('text')} / {n.get('type', '-')} / {n.get('uri', '-')}"
        L.append(f"| {k} | `{r['message_id'][:14]}…` | {r['server_ts_ms']} | {ns} |")
    L.append(f"\nStranger (mallory) notifications: {res['stranger_notifications'] or 'none'}")
    L += ["", "New files during the pre-interaction window (find -newer marker):", "",
          "| path | size mtime | decoded nonce -> item |", "|---|---|---|"]
    for f in res["new_files"]:
        L.append(f"| `{f['path']}` | {f['stat']} | {f['nonce']} -> {f['item']} |")
    L += ["", f"open_item: witnessed={res['open_item']['witnessed']} "
          f"t_int={res['open_item']['t_int_realtime_ns']}",
          "```", json.dumps(res["open_item"]["detail"], indent=1), "```",
          "New files after open_item:", *[f"- `{p}`" for p in res["new_files_after_open"]],
          "", f"retract(alice_mp4): {res['retract']}"]
    return "\n".join(L)


if __name__ == "__main__":
    main()
