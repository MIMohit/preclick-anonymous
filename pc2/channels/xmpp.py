"""PreClick v2 channel: XMPP (Prosody 13 + XEP-0363 HTTP File Upload) -> Conversations.

Server   : Prosody 13 on the remote lab host (pc2/servers/remote.sh), reached via the SSH
           tunnel at 127.0.0.1 (host) / 10.0.2.2 (emulator). pc2/channels/xmpp_server.sh verifies
           it. Domain pc2.test, upload component share.pc2.test (https :5281), self-signed cert
           runs/_servers/xmpp/certs/pc2.test.crt.
Sender   : slixmpp as alice (contact: mutual roster subscription with rx) or mallory (stranger,
           not in rx's roster). Delivery is what Conversations itself does: request an upload slot
           (XEP-0363), HTTP PUT the file, then send a chat message whose body is the GET URL plus
           an XEP-0066 <x xmlns='jabber:x:oob'><url/></x> element (no aesgcm://, no OMEMO).
           Each message carries an XEP-0359 origin-id (= stanza id) so it can be retracted.
Receiver : Conversations (eu.siacs.conversations, F-Droid "free" build), account rx@pc2.test,
           server certificate memorised ("Always") in the app's MemorizingTrustManager during
           setup; pc2.test / share.pc2.test resolve to 10.0.2.2 through a bind-mounted
           /system/etc/hosts (root; re-applied by setup_receiver after every reboot).

Real settings (Conversations 2.21.4, read from the APK's res/xml/preferences_*.xml):
  * Settings > Attachments > Receiving > "Automatic download"  key auto_accept_file_size
    (ListPreference, string bytes; entries 0=Never, 524288 (default), 1048576, 5242880,
    10485760, 52428800). Applies only to "trusted" senders (see XMPP_VALIDATION.md).
  * Settings > Attachments > "Save to Gallery"                key use_shared_storage (default off)
  * Settings > Notifications > "Notifications from strangers" key notifications_from_strangers
  * No in-app message-preview switch exists; notif_preview maps to the OS lock-screen setting
    Settings.Secure.lock_screen_allow_private_notifications.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import mimetypes
import os
import re
import socket
import ssl
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from typing import Optional

from pc2.channels.base import Channel
from pc2.channels.xmpp_ui import (UI, app_state, ensure_apk, ensure_hosts, grant_basics, launch,
                                  realtime_ns, set_lockscreen_preview)
from pc2.common.device import Device
from pc2.common.schema import InteractionRecord, SendReceipt

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRV_DIR = os.path.join(ROOT, "runs", "_servers", "xmpp")
CERT = os.path.join(SRV_DIR, "certs", "pc2.test.crt")
STATE_FILE = os.path.join(ROOT, "runs", "_servers", "xmpp_state.json")
DOMAIN = "pc2.test"
UPLOAD_HOST = "share.pc2.test"
HOST = os.environ.get("PC2_XMPP_HOST", "127.0.0.1")      # tunnel endpoint on the Mac
C2S_PORT = 5222
HTTPS_PORT = 5281
PKG = "eu.siacs.conversations"
APK = "conversations-2.21.4-free-arm64.apk"
APK_URL = "https://f-droid.org/repo/eu.siacs.conversations_4218704.apk"   # arm64-v8a split
PREFS = f"/data/data/{PKG}/shared_prefs/{PKG}_preferences.xml"
DB = f"/data/data/{PKG}/databases/history"
SENDER_USER = {"contact": "alice", "stranger": "mallory"}
# Receiver account (env PC2_RX, default "rx"); one Conversations device per account.
RX = os.environ.get("PC2_RX", "rx")
AUTO_ACCEPT_MAX = 52428800      # largest value the real ListPreference offers (50 MiB)

log = logging.getLogger("pc2.xmpp")


def jid(u: str) -> str:
    return f"{u}@{DOMAIN}"


def pw(u: str) -> str:
    return f"pc2pass-{u}"


def _load_state() -> dict:
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_state(st: dict):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE + ".tmp", "w") as f:
        json.dump(st, f, indent=2, sort_keys=True)
    os.replace(STATE_FILE + ".tmp", STATE_FILE)


_EXT_MIME = {".opus": "audio/ogg", ".ogg": "audio/ogg", ".oga": "audio/ogg", ".m4a": "audio/mp4",
             ".webp": "image/webp", ".heic": "image/heic", ".heif": "image/heif",
             ".avif": "image/avif", ".webm": "video/webm", ".mp3": "audio/mpeg",
             ".tgs": "application/x-tgsticker"}


def guess_mime(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return _EXT_MIME.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"


# ============================================================================ slixmpp session
def _ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=CERT)
    return ctx


async def _with_session(user: str, fn, *, resource: str = "pc2sender", timeout: float = 60):
    """Connect as `user`, run `await fn(client)` after session_start, disconnect."""
    import slixmpp
    c = slixmpp.ClientXMPP(f"{jid(user)}/{resource}", pw(user))
    c.ssl_context = _ssl_ctx()
    for p in ("xep_0030", "xep_0066", "xep_0199", "xep_0359", "xep_0363", "xep_0424", "xep_0428"):
        c.register_plugin(p)
    c.auto_authorize = True
    c.auto_subscribe = True
    loop = asyncio.get_running_loop()
    started: asyncio.Future = loop.create_future()
    failed: asyncio.Future = loop.create_future()

    async def on_start(_):
        c.send_presence(ppriority=-1)
        await c.get_roster()
        if not started.done():
            started.set_result(True)

    c.add_event_handler("session_start", on_start)
    c.add_event_handler("failed_auth", lambda *_: failed.done() or failed.set_result("auth"))
    c.connect(host=HOST, port=C2S_PORT)
    done, _ = await asyncio.wait({started, failed}, timeout=timeout,
                                 return_when=asyncio.FIRST_COMPLETED)
    if started not in done:
        c.disconnect()
        raise RuntimeError(f"xmpp login {user} failed: {failed.result() if failed in done else 'timeout'}")
    try:
        return await fn(c)
    finally:
        c.disconnect()
        try:
            await asyncio.wait_for(c.disconnected, 5)
        except Exception:  # noqa: BLE001
            pass


async def _http_put(url: str, data: bytes, headers: dict) -> int:
    """PUT to the upload service through the tunnel (share.pc2.test -> 127.0.0.1), verifying our cert."""
    import aiohttp
    from aiohttp.abc import AbstractResolver

    class _Res(AbstractResolver):
        async def resolve(self, host, port=0, family=socket.AF_INET):
            h = HOST if host.endswith(DOMAIN) else host
            return [{"hostname": host, "host": h, "port": port, "family": socket.AF_INET,
                     "proto": 0, "flags": socket.AI_NUMERICHOST}]

        async def close(self):
            pass

    conn = aiohttp.TCPConnector(resolver=_Res(), ssl=_ssl_ctx())
    async with aiohttp.ClientSession(connector=conn) as s:
        async with s.put(url, data=data, headers=headers) as r:
            await r.read()
            return r.status


# ============================================================================ server bootstrap
def roster_expected() -> dict:
    return {f"{RX}->alice": "both", f"alice->{RX}": "both", f"mallory_in_{RX}_roster": False}


def roster_state_key() -> str:
    return "roster" if RX == "rx" else f"roster_{RX}"


async def _roster_bootstrap() -> dict:
    """Make RX <-> alice a mutual ('both') subscription; ensure mallory is NOT in RX's roster."""
    out = {}

    async def rx_side(rx):
        async def alice_side(al):
            al.send_presence_subscription(pto=jid(RX))
            rx.send_presence_subscription(pto=jid("alice"))
            for _ in range(20):
                await asyncio.sleep(0.5)
                if (rx.client_roster[jid("alice")]["subscription"] == "both"
                        and al.client_roster[jid(RX)]["subscription"] == "both"):
                    break
            out[f"{RX}->alice"] = rx.client_roster[jid("alice")]["subscription"]
            out[f"alice->{RX}"] = al.client_roster[jid(RX)]["subscription"]
        await _with_session("alice", alice_side, resource="pc2boot")
        if jid("mallory") in rx.client_roster:
            rx.del_roster_item(jid("mallory"))
        out[f"mallory_in_{RX}_roster"] = jid("mallory") in rx.client_roster
    await _with_session(RX, rx_side, resource="pc2boot")
    return out


def ensure_server() -> dict:
    p = subprocess.run([os.path.join(ROOT, "pc2", "channels", "xmpp_server.sh")],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("xmpp server not ready:\n" + p.stdout + p.stderr)
    st = _load_state()
    key = roster_state_key()
    if st.get(key) != roster_expected():
        roster = asyncio.run(_roster_bootstrap())
        st = _load_state()
        st[key] = roster
        _save_state(st)
    return st[key]


# ============================================================================ channel
class XmppChannel(Channel):
    name = "xmpp"
    packages = [PKG]

    def __init__(self):
        self.version = None
        self.applied = {}

    # ------------------------------------------------------------------ receiver setup
    def _account_ok(self, dev: Device) -> bool:
        out = dev.sh(f"sqlite3 {DB} \"select username||'@'||server from accounts\" 2>/dev/null")
        return jid(RX) in out

    def setup_receiver(self, dev: Device) -> None:
        roster = ensure_server()
        self.version = ensure_apk(dev, PKG, APK, APK_URL)
        if not ensure_hosts(dev):
            raise RuntimeError("could not bind-mount /system/etc/hosts (needs adb root)")
        grant_basics(dev, PKG)
        dev.sh(f"dumpsys deviceidle whitelist +{PKG}")   # what the app's own battery dialog asks for
        if not self._account_ok(dev):
            self._login(dev)
        if not self._account_ok(dev):
            raise RuntimeError(f"Conversations account {jid(RX)} not configured after login flow")
        # bring the service up once so it (re)connects with the memorised certificate
        launch(dev, PKG, 4)
        self._dismiss_dialogs(dev, rounds=3)
        dev.sh("input keyevent KEYCODE_HOME")
        log.info("xmpp receiver ready: Conversations %s roster=%s", self.version, roster)

    def _dismiss_dialogs(self, dev: Device, rounds=4):
        ui = UI(dev)
        for _ in range(rounds):
            root = ui.dump()
            if ui.tap_first(root, text="Always", rid="android:id/button1"):
                time.sleep(3); continue
            if ui.find(root, text_re="^Battery optimizations"):
                ui.tap_first(root, rid="android:id/button1"); time.sleep(2); continue
            if ui.find(root, text_re="always run in background"):
                ui.tap_first(root, text="Allow"); time.sleep(2); continue
            if ui.tap_first(root, text="Skip", rid="cancel_button"):
                time.sleep(2); continue
            break

    def _login(self, dev: Device):
        ui = UI(dev)
        dev.sh(f"am force-stop {PKG}")
        launch(dev, PKG, 1)
        n, _ = ui.wait(timeout=25, rid="id/use_existing")
        if n is None:
            raise RuntimeError("Conversations welcome screen not found")
        ui.tap(n)
        jf, root = ui.wait(timeout=15, rid="id/account_jid")
        ui.set_text(jf, jid(RX))
        pf = ui.find(rid="id/account_password")[0]
        ui.set_text(pf, pw(RX))
        if not ui.tap_first(rid="id/save_button"):
            ui.key("KEYCODE_BACK")          # soft keyboard may cover the button bar
            time.sleep(0.5)
            ui.tap_first(rid="id/save_button")
        # certificate memorisation dialog ("Accept Unknown Certificate?") -> Always
        name, node, _ = ui.wait_any({"cert": {"text": "Always"},
                                     "avatar": {"rid": "id/publish_button"},
                                     "list": {"rid": "id/fab"}}, timeout=40)
        if name == "cert":
            ui.tap(node)
            name, node, _ = ui.wait_any({"avatar": {"rid": "id/publish_button"},
                                         "list": {"rid": "id/fab"}}, timeout=40)
        if name is None:
            raise RuntimeError("login did not reach the avatar/conversation screen: "
                               + "; ".join(ui.texts()[:20]))
        self._dismiss_dialogs(dev, rounds=5)

    # ------------------------------------------------------------------ settings
    def _read_prefs(self, dev: Device) -> str:
        return dev.sh(f"cat {PREFS} 2>/dev/null")

    def _write_prefs(self, dev: Device, updates: dict):
        """Edit the app's real SharedPreferences file (app force-stopped so it is re-read)."""
        dev.sh(f"am force-stop {PKG}")
        cur = self._read_prefs(dev)
        if "<map" not in cur:
            cur = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n</map>\n"
        root = ET.fromstring(cur[cur.find("<map"):])
        for key, (typ, val) in updates.items():
            for el in list(root):
                if el.get("name") == key:
                    root.remove(el)
            el = ET.SubElement(root, typ, {"name": key})
            if typ == "string":
                el.text = str(val)
            else:
                el.set("value", str(val).lower() if isinstance(val, bool) else str(val))
        body = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n" + \
               ET.tostring(root, encoding="unicode") + "\n"
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write(body)
            tmp = f.name
        try:
            dev.push(tmp, "/data/local/tmp/pc2_prefs.xml")
        finally:
            os.unlink(tmp)
        owner = dev.sh(f"stat -c %u:%g /data/data/{PKG}").strip()
        dev.sh(f"cp /data/local/tmp/pc2_prefs.xml {PREFS} && chown {owner} {PREFS} && "
               f"chmod 660 {PREFS} && restorecon {PREFS}; rm -f /data/local/tmp/pc2_prefs.xml")

    def configure(self, dev: Device, *, auto_download: bool = True,
                  notif_preview: bool = True) -> dict:
        size = AUTO_ACCEPT_MAX if auto_download else 0
        self._write_prefs(dev, {"auto_accept_file_size": ("string", size)})
        txt = self._read_prefs(dev)
        m = re.search(r'name="auto_accept_file_size">(\d+)<', txt)
        applied = {
            "auto_accept_file_size": int(m.group(1)) if m else None,
            "auto_accept_file_size_ui": "Never" if size == 0 else "50 MiB",
            "auto_download": bool(m and int(m.group(1)) > 0),
            "auto_download_scope": "trusted senders only (roster contacts); strangers never",
            "notif_preview_in_app": "unsupported (no such Conversations setting)",
        }
        applied.update(set_lockscreen_preview(dev, notif_preview))
        applied["notif_preview"] = applied["lock_screen_allow_private_notifications"] == "1"
        # restart the service so it reconnects with the new prefs
        launch(dev, PKG, 4)
        dev.sh("input keyevent KEYCODE_HOME")
        self.applied = applied
        return applied

    def set_app_state(self, dev: Device, state: str) -> None:
        ensure_hosts(dev)
        app_state(dev, PKG, state)

    # ------------------------------------------------------------------ sending
    def send(self, path: str, *, trial_id: str, sender: str = "contact",
             as_document: bool = False, declared_mime: Optional[str] = None) -> SendReceipt:
        user = SENDER_USER[sender]
        data = open(path, "rb").read()
        real_mime = guess_mime(path)
        mime = declared_mime or real_mime
        fname = os.path.basename(path)
        msg_id = str(uuid.uuid4())
        info: dict = {}

        async def go(c):
            t0 = time.time_ns()
            slot = await c["xep_0363"].request_slot(jid=UPLOAD_HOST, filename=fname,
                                                     size=len(data), content_type=mime)
            put_url = slot["http_upload_slot"]["put"]["url"]
            get_url = slot["http_upload_slot"]["get"]["url"]
            hdrs = {"Content-Type": mime, "Content-Length": str(len(data))}
            for h in slot["http_upload_slot"]["put"].xml.findall("{urn:xmpp:http:upload:0}header"):
                hdrs[h.get("name")] = h.text or ""
            status = await _http_put(put_url, data, hdrs)
            if status not in (200, 201):
                raise RuntimeError(f"upload PUT {status}")
            t1 = time.time_ns()
            m = c.make_message(mto=jid(RX), mbody=get_url, mtype="chat")
            m["id"] = msg_id
            m["origin_id"]["id"] = msg_id
            m["oob"]["url"] = get_url
            m.enable("markable") if "markable" in m.plugins else None
            info["send_wall_ns"] = time.time_ns()
            m.send()
            await asyncio.sleep(0.5)      # let the stanza flush before disconnect
            info.update(get_url=get_url, upload_ns=t1 - t0, put_status=status)

        asyncio.run(_with_session(user, go))
        return SendReceipt(
            trial_id=trial_id, channel=self.name, sender_wall_ns=info["send_wall_ns"],
            message_id=msg_id, filename=fname, sha256=hashlib.sha256(data).hexdigest(),
            extra={"sender": sender, "sender_jid": jid(user), "to": jid(RX),
                   "url": info["get_url"], "declared_mime": mime, "real_mime": real_mime,
                   "size": len(data), "upload_ns": info["upload_ns"],
                   "as_document": as_document,
                   "as_document_effective": False,  # XMPP OOB has no image-vs-document distinction
                   "protocol": "XEP-0363 upload + XEP-0066 OOB, plaintext (no OMEMO/aesgcm)"})

    def retract(self, receipt: SendReceipt) -> dict:
        """Sends what a retracting XMPP client sends: an XEP-0424 v1 retraction (urn:xmpp:message-retract:1) referencing the origin-id.
        Semantics: a *request* to the recipient's client to hide the message. The uploaded file
        stays on the HTTP upload server (mod_http_file_share has no client-side delete), and any
        copy the receiver already downloaded is outside the sender's control."""
        user = receipt.extra.get("sender_jid", jid("alice")).split("@")[0]

        async def go(c):
            c["xep_0424"].send_retraction(mto=jid(RX), id=receipt.message_id, mtype="chat",
                                          include_fallback=True)
            await asyncio.sleep(0.5)

        t = time.time_ns()
        asyncio.run(_with_session(user, go))
        return {"supported": False, "sent": True, "method": "XEP-0424 message-retract:1 (+fallback body)",
                "sent_wall_ns": t, "target_id": receipt.message_id, "server_file_deleted": False,
                "receiver_applies": False,
                "note": ("Conversations 2.21.4 ignores 1:1 XEP-0424 retractions (tested by origin-id "
                         "and by stanza-id): the message and the downloaded file stay; the fallback "
                         "body is shown as a NEW message and notification ('This person attempted "
                         "to retract a previous message, but your client does not support it.')")}

    # ------------------------------------------------------------------ interaction
    def open_item(self, dev: Device, receipt: SendReceipt) -> InteractionRecord:
        """Open the sender's chat (xmpp: URI intent into Conversations) and tap the newest media
        item. t_int_realtime_ns = device REALTIME immediately before the app launch (the first
        explicit interaction); the media-tap time is kept in detail['t_tap_realtime_ns']."""
        ui = UI(dev)
        peer = receipt.extra.get("sender_jid", jid("alice"))
        focus0 = ui.focus()
        t_launch = realtime_ns(dev)
        dev.sh(f"am start -a android.intent.action.VIEW -d xmpp:{peer} -p {PKG}")
        node, root = ui.wait(timeout=30, rid="id/messages_view")
        if root is None:
            root = ui.dump()
        focus1 = ui.focus()
        launched = PKG in focus1 and focus1 != focus0
        detail = {"peer": peer, "focus_before_launch": focus0, "focus_after_launch": focus1}
        target = None
        for kw in ({"rid": "id/message_image"}, {"rid": "id/download_button"},
                   {"rid": "id/audio_player"}, {"rid": "id/message_body"}):
            ns = ui.find(root, **kw)
            if ns:
                target = ns[-1]          # newest message is at the bottom
                detail["target"] = kw["rid"]
                break
        if target is not None and detail["target"] == "id/audio_player":
            play = ui.find(root, rid="id/play_pause")
            if play:
                target = play[-1]
        if target is not None:
            x, y = ui.center(target)
            detail["t_tap_realtime_ns"] = realtime_ns(dev)
            ui.tap_xy(x, y)
            time.sleep(3)
            focus2 = ui.focus()
            detail.update(xy=[x, y], focus_after_tap=focus2,
                          tap_witnessed=(focus2 != focus1 and bool(focus2)))
        else:
            detail["error"] = "no media item found in chat"
        return InteractionRecord(t_int_realtime_ns=t_launch, method="open_chat_tap_media",
                                 witnessed=launched, detail=detail)

    # ------------------------------------------------------------------ validation helper
    def probe_item(self, dev: Device, receipt: SendReceipt) -> dict:
        """Receiver-side state of one sent item, from Conversations' own DB (root). Validation
        and debugging only; NOT for the detector (it reads only collected artifacts)."""
        cols = ["uuid", "conversationUuid", "timeSent", "counterpart", "status", "type",
                "relativeFilePath", "oob", "deleted", "read", "remoteMsgId", "serverMsgId", "body"]
        mid = receipt.message_id.replace("'", "")
        out = dev.sh(f"sqlite3 -separator '\x1f' {DB} \"select {','.join(cols)} from messages "
                     f"where remoteMsgId='{mid}'\"").strip()
        if not out:
            return {"received": False}
        row = dict(zip(cols, out.splitlines()[0].split("\x1f")))
        path = row.get("relativeFilePath") or ""
        exists = bool(path) and dev.sh(f"[ -f '{path}' ] && echo y").strip() == "y"
        size = int(dev.sh(f"stat -c %s '{path}'").strip() or 0) if exists else 0
        return {"received": True, "row": row, "file": path if exists else None,
                "file_size": size, "downloaded": exists and size == receipt.extra.get("size"),
                "deleted_flag": row.get("deleted")}

    def private_paths(self) -> list:
        return [f"/data/data/{PKG}",
                f"/sdcard/Android/data/{PKG}",
                f"/sdcard/Android/media/{PKG}",
                "/sdcard/Download/Conversations",
                "/sdcard/Pictures/Conversations", "/sdcard/Movies/Conversations",
                "/sdcard/Music/Conversations", "/sdcard/Documents/Conversations"]
