"""PreClick v2 channel: plain e-mail (SMTP/IMAP, GreenMail) -> Delta Chat.

Server   : GreenMail 2.1.2 (container pc2-mail) on the remote lab host (pc2/servers/remote.sh),
           SMTP 3025 / IMAP 3143, plain text, no TLS; reached through the SSH tunnel at
           127.0.0.1 (host) / 10.0.2.2 (emulator). Accounts rx|alice|mallory@pc2.test,
           password pc2pass-<user>, login with the full address.
Sender   : Python smtplib, an ordinary MIME e-mail as a non-Delta MUA writes it
           (multipart/mixed: short text/plain part + the file as a base64 MIME part with
           filename). No Autocrypt header, no encryption.
Receiver : Delta Chat (F-Droid package com.b44t.messenger, NOT chat.delta, which is the Play
           Store id), profile created with "Use other server > Use classic email as relay",
           IMAP/SMTP security "Off".
           "contact" = alice@pc2.test, whose first (bootstrap) e-mail was ACCEPTED in the UI during
           setup, so her chat is a normal chat. "stranger" = mallory@pc2.test, never accepted:
           her mail lands in a "contact request" chat (chats.blocked = 2).

Real settings (Delta Chat 2.69.0; preferences xml in the APK + core config keys):
  * "Enforce Encryption for All Relays" switch on the relay login screen = core config
    force_encryption. Default ON for a classic-email profile; with it ON every unencrypted e-mail is
    fetched over IMAP and then silently dropped (no chat, no blob, no notification). It must be OFF
    for this channel; setup_receiver turns it off in the UI (and re-checks the DB value).
  * Settings > Chats & Media > "Auto-Download Messages" (pref key auto_download -> core config
    download_limit; values All=0, 160 KiB, 640 KiB, 5 MiB, 25 MiB). There is NO "never" value:
    auto_download=False maps to the smallest limit (160 KiB = 163840), which does not prevent
    the download of smaller files (see EMAIL_VALIDATION.md).
  * Settings > Notifications > "Show" (pref_notification_privacy: all = "Name and message",
    contact = "Name only", none = "No name or message"). notif_preview True->all, False->contact.
"""
from __future__ import annotations

import email.message
import email.utils
import hashlib
import imaplib
import mimetypes
import os
import re
import smtplib
import socket
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Optional

from pc2.channels.base import Channel
from pc2.channels.xmpp_ui import (UI, app_state, ensure_apk, ensure_hosts, grant_basics, launch,
                                  realtime_ns, set_lockscreen_preview)
from pc2.common.device import Device
from pc2.common.schema import InteractionRecord, SendReceipt

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOST = os.environ.get("PC2_MAIL_HOST", "127.0.0.1")     # tunnel endpoint on the Mac
DEV_HOST = "10.0.2.2"
SMTP_PORT, IMAP_PORT = 3025, 3143
DOMAIN = "pc2.test"
PKG = "com.b44t.messenger"
APK = "deltachat-2.69.0-arm64.apk"
APK_URL = "https://f-droid.org/repo/com.b44t.messenger_7612.apk"   # arm64-v8a split
PREFS = f"/data/data/{PKG}/shared_prefs/{PKG}_preferences.xml"
SENDER_USER = {"contact": "alice", "stranger": "mallory"}
# Receiver account (env PC2_RX, default "rx"); one Delta Chat device per account.
RX = os.environ.get("PC2_RX", "rx")
DOWNLOAD_LIMIT_MIN = 163840      # smallest real "Auto-Download Messages" value (160 KiB)
BOOTSTRAP_SUBJECT = "pc2 hello"


def addr(u: str) -> str:
    return f"{u}@{DOMAIN}"


def pw(u: str) -> str:
    return f"pc2pass-{u}"


_EXT_MIME = {".opus": "audio/ogg", ".ogg": "audio/ogg", ".oga": "audio/ogg", ".m4a": "audio/mp4",
             ".webp": "image/webp", ".heic": "image/heic", ".heif": "image/heif",
             ".avif": "image/avif", ".webm": "video/webm", ".mp3": "audio/mpeg",
             ".tgs": "application/x-tgsticker"}


def guess_mime(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return _EXT_MIME.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"


# ============================================================================ server helpers
def ensure_server() -> dict:
    out = {}
    for p in (SMTP_PORT, IMAP_PORT):
        with socket.create_connection((HOST, p), timeout=5):
            out[p] = "open"
    for u in (RX, "alice", "mallory"):
        im = imaplib.IMAP4(HOST, IMAP_PORT, timeout=15)
        im.login(addr(u), pw(u))
        im.logout()
    out["imap_logins"] = "ok"
    return out


def _smtp_once(msg: email.message.EmailMessage, user: str):
    s = smtplib.SMTP(HOST, SMTP_PORT, timeout=60)
    try:
        s.login(addr(user), pw(user))
        s.send_message(msg)
    finally:
        try:
            s.quit()
        except Exception:  # noqa: BLE001  a failing QUIT must not mask the real outcome
            pass


def smtp_send(msg: email.message.EmailMessage, user: str, to_user: str | None = None):
    """Send once; on a transport error, check the recipient mailbox for the Message-ID before
    retrying, so a retry can never create a duplicate delivery."""
    try:
        _smtp_once(msg, user)
        return
    except (smtplib.SMTPException, OSError) as e:
        first = e
    mid = msg.get("Message-ID")
    time.sleep(3)
    if mid and imap_find(to_user or RX, mid):
        return  # accepted despite the error
    _smtp_once(msg, user)  # a second failure propagates (trial fails cleanly, nothing delivered)
    print(f"smtp_send: recovered after transient error: {first!r}", flush=True)


def imap_find(user: str, message_id: str, folder: str = "INBOX") -> list:
    im = imaplib.IMAP4(HOST, IMAP_PORT, timeout=15)
    try:
        im.login(addr(user), pw(user))
        im.select(folder)
        typ, data = im.uid("SEARCH", None, "HEADER", "Message-ID", message_id)
        return data[0].split() if typ == "OK" and data and data[0] else []
    finally:
        im.logout()


# ============================================================================ channel
class EmailChannel(Channel):
    name = "email"
    packages = [PKG]

    def __init__(self):
        self.version = None
        self.applied = {}

    # ------------------------------------------------------------------ device-side DB
    def _db(self, dev: Device) -> str:
        out = dev.sh(f"ls /data/data/{PKG}/files/accounts/*/dc.db 2>/dev/null").strip().splitlines()
        return out[0] if out else ""

    def _q(self, dev: Device, sql: str) -> str:
        db = self._db(dev)
        if not db:
            return ""
        return dev.sh(f"sqlite3 -separator '\x1f' {db} \"{sql}\"").strip()

    def _config(self, dev: Device, key: str) -> Optional[str]:
        out = self._q(dev, f"select value from config where keyname='{key}'")
        return out.splitlines()[0] if out else None

    def _configured(self, dev: Device) -> bool:
        return (self._config(dev, "configured") == "1"
                and self._config(dev, "configured_addr") == addr(RX))

    def _set_core_config(self, dev: Device, kv: dict):
        """Write core config rows with the app force-stopped, then restore ownership/labels."""
        dev.sh(f"am force-stop {PKG}")
        db = self._db(dev)
        stmts = ";".join(f"delete from config where keyname='{k}';"
                         f"insert into config(keyname,value) values('{k}','{v}')"
                         for k, v in kv.items())
        dev.sh(f"sqlite3 {db} \"{stmts}\"")
        d = os.path.dirname(db)
        owner = dev.sh(f"stat -c %u:%g /data/data/{PKG}").strip()
        dev.sh(f"chown -R {owner} {d} && restorecon -R {d}")

    # ------------------------------------------------------------------ setup
    def setup_receiver(self, dev: Device) -> None:
        ensure_server()
        self.version = ensure_apk(dev, PKG, APK, APK_URL)
        ensure_hosts(dev)
        grant_basics(dev, PKG)
        dev.sh(f"dumpsys deviceidle whitelist +{PKG}")   # what the app's own dialog asks for
        if not self._configured(dev):
            self._login(dev)
        if not self._configured(dev):
            raise RuntimeError(f"Delta Chat profile {addr(RX)} not configured after login flow")
        if self._config(dev, "force_encryption") not in ("0",):
            # setting the UI switch failed or was reset: same key the switch writes
            self._set_core_config(dev, {"force_encryption": 0})
        self._ensure_contact(dev)
        app_state(dev, PKG, "background")

    def _scroll_find(self, ui: UI, rid: str, tries: int = 4):
        for _ in range(tries):
            ns = ui.find(rid=rid)
            if ns:
                return ns[0]
            ui.dev.sh("input swipe 540 1700 540 900 300")
            time.sleep(1)
        return None

    def _fill(self, ui: UI, rid: str, value: str):
        n = self._scroll_find(ui, rid)
        if n is None:
            raise RuntimeError(f"field {rid} not found")
        ui.set_text(n, value)
        ui.key("KEYCODE_BACK")      # hide the keyboard so the next field is in the dump
        time.sleep(0.8)
        n = self._scroll_find(ui, rid)
        if n is None or n.get("text") != value:
            raise RuntimeError(f"field {rid} not set (got {n.get('text') if n is not None else None})")

    def _pick_off(self, ui: UI, rid: str):
        n = self._scroll_find(ui, rid)
        ui.tap(n)
        off, _ = ui.wait(timeout=10, text="Off")
        ui.tap(off)
        time.sleep(1)

    def _login(self, dev: Device):
        ui = UI(dev)
        dev.sh(f"am force-stop {PKG}")
        launch(dev, PKG, 2)
        n, _ = ui.wait(timeout=40, rid="id/signup_button")
        if n is None:
            raise RuntimeError("Delta Chat welcome screen not found (profile exists but is not "
                               f"{addr(RX)}? clear the app data manually)")
        ui.tap(n)
        n, _ = ui.wait(timeout=20, rid="id/name_text")
        self._fill(ui, "id/name_text", RX)
        ui.tap_first(rid="id/other_options_button")
        n, _ = ui.wait(timeout=15, rid="id/login_button")      # "USE CLASSIC EMAIL AS RELAY"
        ui.tap(n)
        ui.wait(timeout=15, rid="id/email_text")
        self._fill(ui, "id/email_text", addr(RX))
        self._fill(ui, "id/password_text", pw(RX))
        if not ui.find(rid="id/imap_server_text"):
            ui.tap_first(rid="id/advanced_text")
            time.sleep(1.5)
        self._fill(ui, "id/imap_login_text", addr(RX))
        self._fill(ui, "id/imap_server_text", DEV_HOST)
        self._fill(ui, "id/imap_port_text", str(IMAP_PORT))
        self._pick_off(ui, "id/imap_security")
        self._fill(ui, "id/smtp_login_text", addr(RX))
        self._fill(ui, "id/smtp_password_text", pw(RX))
        self._fill(ui, "id/smtp_server_text", DEV_HOST)
        self._fill(ui, "id/smtp_port_text", str(SMTP_PORT))
        self._pick_off(ui, "id/smtp_security")
        sw = self._scroll_find(ui, "id/enforce_e2ee_switch")
        if sw is not None and sw.get("checked") == "true":
            ui.tap(sw)
            time.sleep(1)
        ui.tap_first(rid="id/do_register")
        for _ in range(8):
            name, node, _root = ui.wait_any({
                "continue": {"text": "CONTINUE"}, "allow": {"text": "Allow"},
                "list": {"rid": "id/fab"}, "error": {"rid": "android:id/message"}}, timeout=60)
            if name in ("continue", "allow"):
                ui.tap(node)
                time.sleep(2)
                continue
            if name == "error":
                raise RuntimeError("Delta Chat login error: " + (node.get("text") or ""))
            break

    def _chat_of(self, dev: Device, who: str) -> Optional[tuple]:
        out = self._q(dev, "select c.id, c.blocked from chats c join chats_contacts cc on "
                           "cc.chat_id=c.id join contacts k on k.id=cc.contact_id "
                           f"where k.addr='{addr(who)}' and c.type=100")
        if not out:
            return None
        cid, blocked = out.splitlines()[0].split("\x1f")
        return int(cid), int(blocked)

    def _ensure_contact(self, dev: Device):
        """alice must be an accepted contact (normal chat, blocked=0)."""
        st = self._chat_of(dev, "alice")
        if st and st[1] == 0:
            return
        if st is None:
            m = email.message.EmailMessage()
            m["From"], m["To"] = addr("alice"), addr(RX)
            m["Subject"] = BOOTSTRAP_SUBJECT
            m["Date"] = email.utils.formatdate(localtime=True)
            m["Message-ID"] = email.utils.make_msgid(domain=DOMAIN)
            m.set_content(f"hi {RX}, it's alice")
            launch(dev, PKG, 2)
            smtp_send(m, "alice")
            for _ in range(90):
                if self._chat_of(dev, "alice"):
                    break
                time.sleep(1)
        ui = UI(dev)
        # The chat list can re-sort under the tap (e.g. the "what's new" device message arriving
        # on a fresh profile, seen on Android 16), so re-find the row and retry until accepted.
        for _attempt in range(4):
            launch(dev, PKG, 3)
            n, _ = ui.wait(timeout=20, text=addr("alice"), rid="id/from_text")
            if n is None:
                raise RuntimeError("alice's chat not shown in Delta Chat")
            if _attempt:
                time.sleep(2)
                n = (ui.find(text=addr("alice"), rid="id/from_text") or [n])[0]
            ui.tap(n)
            acc, _ = ui.wait(timeout=15, rid="id/message_request_accept")
            if acc is not None:
                ui.tap(acc)
                time.sleep(2)
            ui.key("KEYCODE_BACK")
            st = self._chat_of(dev, "alice")
            if st and st[1] == 0:
                break
            time.sleep(1)
        st = self._chat_of(dev, "alice")
        if not st or st[1] != 0:
            raise RuntimeError(f"alice not accepted: {st}")

    # ------------------------------------------------------------------ settings
    def _write_prefs(self, dev: Device, updates: dict):
        cur = dev.sh(f"cat {PREFS} 2>/dev/null")
        if "<map" not in cur:
            cur = "<map>\n</map>"
        root = ET.fromstring(cur[cur.find("<map"):])
        for key, val in updates.items():
            for el in list(root):
                if el.get("name") == key:
                    root.remove(el)
            ET.SubElement(root, "string", {"name": key}).text = str(val)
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
        limit = 0 if auto_download else DOWNLOAD_LIMIT_MIN
        self._set_core_config(dev, {"download_limit": limit, "force_encryption": 0})
        self._write_prefs(dev, {"pref_notification_privacy": "all" if notif_preview else "contact"})
        dl = self._config(dev, "download_limit")
        pv = re.search(r'name="pref_notification_privacy">(\w+)<', dev.sh(f"cat {PREFS}"))
        applied = {
            "download_limit": int(dl) if dl is not None else None,
            "download_limit_ui": "All" if limit == 0 else "160 KiB",
            "auto_download": limit == 0,
            "auto_download_note": ("" if limit == 0 else
                                   "no 'never' option; files < 160 KiB are still downloaded"),
            "force_encryption": self._config(dev, "force_encryption"),
            "pref_notification_privacy": pv.group(1) if pv else None,
            "notif_preview": bool(pv and pv.group(1) == "all"),
        }
        applied.update(set_lockscreen_preview(dev, notif_preview))
        app_state(dev, PKG, "background")
        self.applied = applied
        return applied

    def set_app_state(self, dev: Device, state: str) -> None:
        app_state(dev, PKG, state)

    # ------------------------------------------------------------------ sending
    def send(self, path: str, *, trial_id: str, sender: str = "contact",
             as_document: bool = False, declared_mime: Optional[str] = None) -> SendReceipt:
        user = SENDER_USER[sender]
        data = open(path, "rb").read()
        real_mime = guess_mime(path)
        mime = declared_mime or real_mime
        fname = os.path.basename(path)
        maintype, subtype = mime.split("/", 1)
        mid = email.utils.make_msgid(domain=DOMAIN)
        m = email.message.EmailMessage()
        m["From"] = addr(user)
        m["To"] = addr(RX)
        m["Subject"] = "file"
        m["Date"] = email.utils.formatdate(localtime=True)
        m["Message-ID"] = mid
        m["User-Agent"] = "pc2-mua"
        m.set_content("see attachment")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname,
                         disposition="attachment" if as_document else "inline")
        t = time.time_ns()
        smtp_send(m, user)
        uids = []
        try:
            uids = [u.decode() for u in imap_find(RX, mid)]
        except Exception:  # noqa: BLE001
            pass
        return SendReceipt(
            trial_id=trial_id, channel=self.name, sender_wall_ns=t, message_id=mid,
            filename=fname, sha256=hashlib.sha256(data).hexdigest(),
            extra={"sender": sender, "from": addr(user), "to": addr(RX),
                   "declared_mime": mime, "real_mime": real_mime, "size": len(data),
                   "disposition": "attachment" if as_document else "inline",
                   "as_document": as_document, "rx_imap_uids": uids,
                   "protocol": "SMTP plain MIME multipart/mixed, no Autocrypt/PGP"})

    def retract(self, receipt: SendReceipt) -> dict:
        """E-mail cannot be recalled by the sender. Closest real-world equivalent: the message is
        deleted from the recipient's mailbox on the server (as a server operator / admin
        or a mail-recall feature would do): IMAP STORE \\Deleted + EXPUNGE in rx's INBOX.
        A copy Delta Chat already fetched stays in its DB/blob dir (checked in validation)."""
        im = imaplib.IMAP4(HOST, IMAP_PORT, timeout=15)
        res = {"supported": True, "method": f"IMAP delete+expunge in {RX} INBOX (server-side)",
               "sender_recall": False}
        try:
            im.login(addr(RX), pw(RX))
            im.select("INBOX")
            typ, data = im.uid("SEARCH", None, "HEADER", "Message-ID", receipt.message_id)
            uids = data[0].split() if typ == "OK" and data and data[0] else []
            for u in uids:
                im.uid("STORE", u, "+FLAGS", "(\\Deleted)")
            im.expunge()
            res.update(deleted_uids=[u.decode() for u in uids], t_wall_ns=time.time_ns())
        finally:
            im.logout()
        res["found_on_server"] = bool(res.get("deleted_uids"))
        return res

    # ------------------------------------------------------------------ interaction
    def open_item(self, dev: Device, receipt: SendReceipt) -> InteractionRecord:
        """Launch Delta Chat, open the sender's chat, tap the newest media item.
        t_int_realtime_ns = device REALTIME immediately before the app launch."""
        ui = UI(dev)
        who = receipt.extra.get("from", addr("alice"))
        focus0 = ui.focus()
        t_launch = realtime_ns(dev)
        launch(dev, PKG, 2)
        focus1 = ui.focus()
        detail = {"peer": who, "focus_before_launch": focus0, "focus_after_launch": focus1}
        n, _ = ui.wait(timeout=30, text=who, rid="id/from_text")
        if n is None:
            detail["error"] = "chat not found in list"
            return InteractionRecord(t_int_realtime_ns=t_launch, method="open_chat_tap_media",
                                     witnessed=PKG in focus1 and focus1 != focus0, detail=detail)
        root = None
        for _ in range(3):                      # the list re-sorts right after launch; retry
            time.sleep(2)
            ns = ui.find(text=who, rid="id/from_text")
            if ns:
                ui.tap_xy(540, ui.center(ns[0])[1])
            name, _n, root = ui.wait_any({"chat": {"rid": "id/embedded_text_editor"},
                                          "request": {"rid": "id/message_request_accept"}},
                                         timeout=15)
            if name:
                detail["chat_kind"] = name
                break
        target = None
        t_end = time.time() + 30
        while target is None and time.time() < t_end:   # message list loads asynchronously
            root = ui.dump()
            for kw in ({"rid": "id/conversation_thumbnail_image"}, {"rid": "id/play"},
                       {"rid": "id/audio_view"}, {"rid": "id/document_view"}):
                ns = ui.find(root, **kw)
                if ns:
                    target, detail["target"] = ns[-1], kw["rid"]
                    break
            if target is None:
                time.sleep(2)
        if target is not None:
            before = ui.focus()
            x, y = ui.center(target)
            detail["t_tap_realtime_ns"] = realtime_ns(dev)
            ui.tap_xy(x, y)
            time.sleep(3)
            after = ui.focus()
            detail.update(xy=[x, y], focus_before_tap=before, focus_after_tap=after,
                          tap_witnessed=(after != before and bool(after)))
        else:
            detail["error"] = "no media item in chat"
        return InteractionRecord(t_int_realtime_ns=t_launch, method="open_chat_tap_media",
                                 witnessed=PKG in focus1 and focus1 != focus0, detail=detail)

    # ------------------------------------------------------------------ validation helper
    def probe_item(self, dev: Device, receipt: SendReceipt) -> dict:
        """Receiver-side state of one item from Delta Chat's core DB (root). Validation only."""
        mid = receipt.message_id.strip("<>")
        cols = ["id", "chat_id", "from_id", "type", "state", "download_state", "hidden",
                "timestamp_rcvd", "param", "txt"]
        out = self._q(dev, f"select {','.join(cols)} from msgs where rfc724_mid='{mid}'")
        if not out:
            return {"received": False}
        flat = out.replace("\n", "\\n")
        row = dict(zip(cols, flat.split("\x1f")))
        m = re.search(r"f=\$BLOBDIR/([^\\\s]+)", row.get("param", ""))
        db = self._db(dev)
        path = os.path.join(os.path.dirname(db), "dc.db-blobs", m.group(1)) if m else None
        size = 0
        if path:
            s = dev.sh(f"stat -c %s '{path}' 2>/dev/null").strip()
            size = int(s) if s.isdigit() else 0
        chat = self._q(dev, f"select blocked from chats where id={int(row['chat_id'])}")
        return {"received": True, "row": row, "file": path if size else None, "file_size": size,
                "downloaded": bool(size) and size == receipt.extra.get("size"),
                "chat_blocked": chat, "contact_request": chat == "2",
                "trashed": row.get("chat_id") == "3"}

    def private_paths(self) -> list:
        return [f"/data/data/{PKG}",
                f"/sdcard/Android/data/{PKG}",
                f"/sdcard/Android/media/{PKG}"]
