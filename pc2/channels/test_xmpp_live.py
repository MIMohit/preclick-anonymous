"""Live validation of a delivery channel on emulator-5558 (default: xmpp).

    .venv/bin/python -m pc2.channels.test_xmpp_live [--serial emulator-5558] [--window 20]
                                                    [--extra]   # also stopped-state + auto-off probes

Sends (from the contact) a JPEG, an MP4 and an Ogg/Opus file, and one JPEG from the stranger,
with the receiver app in background and NO interaction for `window` seconds. Then records:
new files under the app dirs and /sdcard, the notification content (dumpsys notification
--noredact), and per item whether it was received / auto-downloaded before any interaction
(the file is pulled and the corpus nonce decoded). Then opens one item and retracts one.
Results go to runs/_tmp/xmpp_email/<channel>_validation/results.json (and are printed).
`run_validation()` is reused by test_email_live.py.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
from dataclasses import asdict

from pc2.common.device import Device

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCAN_DIRS_EXCLUDE = re.compile(r"(/oat/|workdb|pc2_ui|/code_cache/|\.lck$|-journal$|/app_KeyStore/|"
                               r"ShortcutInfoCompatSaver|profileInstalled|/files/fonts/)")


def new_files(dev: Device, mark: str, dirs: list) -> list:
    out = dev.sh("find " + " ".join(dirs) + f" -newer {mark} -type f 2>/dev/null "
                 "-exec stat -c '%s|%y|%n' {} \\;", timeout=120)
    rows = []
    for ln in out.splitlines():
        parts = ln.split("|", 2)
        if len(parts) == 3 and not SCAN_DIRS_EXCLUDE.search(parts[2]):
            rows.append({"size": int(parts[0]), "mtime": parts[1], "path": parts[2]})
    return rows


def notif_dump(dev: Device, pkg: str) -> list:
    """Per-notification records of `pkg` from dumpsys notification --noredact."""
    out = dev.sh("dumpsys notification --noredact", timeout=60)
    recs, cur = [], None
    for ln in out.splitlines():
        if "NotificationRecord(" in ln:
            cur = {"header": ln.strip()[:300], "extras": []} if f"pkg={pkg}" in ln else None
            if cur is not None:
                recs.append(cur)
        elif cur is not None and (re.search(r"android\.(title|text|bigText|subText|summaryText|"
                                           r"textLines|messages|picture|largeIcon|conversationTitle)",
                                           ln) or re.search(r"^\s*\[\d+\] Bundle\[", ln)):
            cur["extras"].append(ln.strip()[:600])
    # strip duplicate sections (dumpsys prints the active list and history views)
    seen, uniq = set(), []
    for r in recs:
        k = (r["header"], tuple(r["extras"]))
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


def decode_pulled(dev: Device, remote: str, local_dir: str):
    from pc2.corpus import decode
    os.makedirs(local_dir, exist_ok=True)
    local = os.path.join(local_dir, os.path.basename(remote))
    dev.sh(f"cp '{remote}' /data/local/tmp/pc2_pull.bin && chmod 644 /data/local/tmp/pc2_pull.bin")
    dev.pull("/data/local/tmp/pc2_pull.bin", local)
    dev.sh("rm -f /data/local/tmp/pc2_pull.bin")
    try:
        return decode(local)
    except Exception as e:  # noqa: BLE001
        return f"decode-error: {e}"


def run_validation(ch, serial: str, window: float, extra: bool, out_dir: str) -> dict:
    from pc2.corpus import generate, new_nonce
    dev = Device(serial)
    rng = random.Random(int(time.time()))
    media_dir = os.path.join(ROOT, "runs", "_tmp", "xmpp_email", f"{ch.name}_media")
    os.makedirs(out_dir, exist_ok=True)
    res: dict = {"channel": ch.name, "serial": serial, "window_s": window,
                 "started": time.strftime("%F %T")}

    ch.setup_receiver(dev)
    res["app_version"] = getattr(ch, "version", None)
    res["configure"] = ch.configure(dev, auto_download=True, notif_preview=True)
    ch.set_app_state(dev, "background")
    time.sleep(3)
    dev.sh("input keyevent KEYCODE_HOME")

    plan = [("jpeg", "contact"), ("mp4_h264", "contact"), ("ogg_opus", "contact"),
            ("jpeg", "stranger")]
    items = []
    for fmt, snd in plan:
        n = new_nonce(rng)
        items.append({"fmt": fmt, "sender": snd, "nonce": n,
                      "path": generate(n, fmt, media_dir)})

    mark = "/data/local/tmp/pc2/val_mark"
    dev.sh(f"mkdir -p /data/local/tmp/pc2 && touch {mark}")
    time.sleep(1.1)
    res["t_window_start_realtime_ns"] = dev.realtime_ns_now()
    for it in items:
        r = ch.send(it["path"], trial_id=it["nonce"], sender=it["sender"])
        it["receipt"] = asdict(r)
        it["_r"] = r
    t_sent = time.time()
    # ---- pre-interaction window: nothing touches the receiver UI
    arrivals = {}
    while time.time() - t_sent < window:
        for it in items:
            if it["nonce"] in arrivals:
                continue
            p = ch.probe_item(dev, it["_r"])
            if p.get("received"):
                arrivals[it["nonce"]] = {"received_after_s": round(time.time() - t_sent, 1)}
            if p.get("downloaded") and "downloaded_after_s" not in arrivals.get(it["nonce"], {}):
                arrivals[it["nonce"]]["downloaded_after_s"] = round(time.time() - t_sent, 1)
        time.sleep(1.0)
    res["t_window_end_realtime_ns"] = dev.realtime_ns_now()
    res["focus_during_window_end"] = dev.sh("dumpsys window | grep mCurrentFocus").strip()

    dirs = [d for d in ch.private_paths() if d.startswith("/data/")] + ["/data/media/0"]
    res["new_files_pre_interaction"] = new_files(dev, mark, dirs)
    res["notifications_pre_interaction"] = notif_dump(dev, ch.packages[0])
    pulled = os.path.join(out_dir, "pulled")
    for it in items:
        p = ch.probe_item(dev, it["_r"])
        it["probe_pre"] = p
        it["timing"] = arrivals.get(it["nonce"], {})
        it["auto_downloaded_pre_interaction"] = bool(p.get("downloaded"))
        if p.get("file"):
            it["decoded_nonce"] = decode_pulled(dev, p["file"], pulled)
            it["nonce_match"] = it["decoded_nonce"] == it["nonce"]
        it["files_naming_nonce_or_name"] = [f["path"] for f in res["new_files_pre_interaction"]
                                            if os.path.basename(it["path"]) in f["path"]
                                            or it["nonce"] in f["path"]]

    # ---- explicit interaction on the first contact item, then retract the second one
    ia = ch.open_item(dev, items[0]["_r"])
    res["open_item"] = {"target": items[0]["nonce"], **asdict(ia)}
    time.sleep(3)
    res["new_files_after_open"] = [f for f in new_files(dev, mark, dirs)
                                   if f not in res["new_files_pre_interaction"]]
    dev.sh("input keyevent KEYCODE_BACK"); dev.sh("input keyevent KEYCODE_HOME")
    rt = ch.retract(items[1]["_r"])
    time.sleep(6)
    res["retract"] = {"target": items[1]["nonce"], "result": rt,
                      "receiver_after": ch.probe_item(dev, items[1]["_r"])}
    res["notifications_after_retract"] = notif_dump(dev, ch.packages[0])

    if extra:
        res["extra"] = extra_probes(ch, dev, rng, media_dir)

    for it in items:
        it.pop("_r", None)
    res["items"] = items
    res["finished"] = time.strftime("%F %T")
    with open(os.path.join(out_dir, "results.json"), "w") as f:
        json.dump(res, f, indent=1, default=str)
    return res


def _wait_probe(ch, dev, r, timeout, key="downloaded"):
    t0 = time.time()
    while time.time() - t0 < timeout:
        p = ch.probe_item(dev, r)
        if p.get(key):
            return round(time.time() - t0, 1), p
        time.sleep(1)
    return None, ch.probe_item(dev, r)


def extra_probes(ch, dev, rng, media_dir) -> dict:
    """App-state and setting probes: stopped app, then auto-download off."""
    from pc2.corpus import generate, new_nonce
    out = {}
    # stopped: send, wait 20 s, check; then launch and measure catch-up
    ch.set_app_state(dev, "stopped")
    n = new_nonce(rng)
    r = ch.send(generate(n, "jpeg", media_dir), trial_id=n, sender="contact")
    lat, p = _wait_probe(ch, dev, r, 20, key="received")
    out["stopped"] = {"nonce": n, "received_while_stopped_s": lat, "probe_after_20s": p}
    t0 = time.time()
    ch.set_app_state(dev, "background")
    _lat2, p2 = _wait_probe(ch, dev, r, 60)
    out["stopped"].update(downloaded_s_after_relaunch_cmd=(round(time.time() - t0, 1)
                                                           if p2.get("downloaded") else None),
                          probe_after_relaunch=p2)
    # auto-download off
    out["configure_off"] = ch.configure(dev, auto_download=False, notif_preview=True)
    ch.set_app_state(dev, "background")
    n = new_nonce(rng)
    r = ch.send(generate(n, "jpeg", media_dir), trial_id=n, sender="contact")
    time.sleep(20)
    out["auto_off"] = {"nonce": n, "probe_after_20s": ch.probe_item(dev, r)}
    out["configure_restore"] = ch.configure(dev, auto_download=True, notif_preview=True)
    return out


def summarize(res: dict) -> str:
    lines = [f"channel={res['channel']} app={res.get('app_version')} window={res['window_s']}s"]
    for it in res["items"]:
        lines.append(f"  {it['fmt']:9s} {it['sender']:8s} nonce={it['nonce']} "
                     f"received={it['probe_pre'].get('received')} "
                     f"auto_downloaded={it['auto_downloaded_pre_interaction']} "
                     f"decoded={it.get('decoded_nonce')} timing={it['timing']}")
    lines.append(f"  new files pre-interaction: {len(res['new_files_pre_interaction'])}")
    for f in res["new_files_pre_interaction"]:
        lines.append(f"    {f['size']:>8} {f['path']}")
    lines.append("  notifications:")
    for n in res["notifications_pre_interaction"]:
        lines.append("    " + n["header"][:160])
        for e in n["extras"]:
            lines.append("       " + e)
    lines.append(f"  open_item: {res['open_item']}")
    lines.append(f"  new files after open: {res['new_files_after_open']}")
    lines.append(f"  retract: {json.dumps(res['retract'], default=str)[:600]}")
    if "extra" in res:
        lines.append(f"  extra: {json.dumps(res['extra'], default=str)[:1500]}")
    return "\n".join(lines)


def main(default_channel="xmpp"):
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5558")
    ap.add_argument("--window", type=float, default=20.0)
    ap.add_argument("--extra", action="store_true")
    a = ap.parse_args()
    if a.serial in ("emulator-5554", "emulator-5556"):
        sys.exit("refusing to touch another worker's emulator")
    if default_channel == "xmpp":
        from pc2.channels.xmpp import XmppChannel
        ch = XmppChannel()
    else:
        from pc2.channels.email import EmailChannel
        ch = EmailChannel()
    out_dir = os.path.join(ROOT, "runs", "_tmp", "xmpp_email", f"{ch.name}_validation")
    res = run_validation(ch, a.serial, a.window, a.extra, out_dir)
    print(summarize(res))


if __name__ == "__main__":
    main("xmpp")
