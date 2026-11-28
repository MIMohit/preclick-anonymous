"""PreClick v2 channel: Matrix (local Synapse) -> Element Android (im.vector.app).

Server side : pc2/channels/matrix_server.sh starts Synapse (docker) on host :8008,
              reachable from the emulator at http://10.0.2.2:8008.
Sender side : matrix-nio as `alice` (contact, shares a joined DM room with rx) or
              `mallory` (stranger; every send creates a NEW room and invites rx, so the
              receiver sees only an invite until it accepts).
Receiver    : Element Android, logged in as `rx` via UI automation.

See pc2/channels/MATRIX.md for settings, menu paths and observed behaviour.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import mimetypes
import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Optional

from pc2.channels.base import Channel
from pc2.common.device import Device, q
from pc2.common.schema import InteractionRecord, SendReceipt

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HS_HOST_URL = os.environ.get("PC2_MATRIX_HS", "http://127.0.0.1:8008")
HS_DEVICE_URL = "http://10.0.2.2:8008"
SERVER_NAME = "preclick.local"
STATE_FILE = os.path.join(ROOT, "runs", "_servers", "synapse", "pc2_state.json")
APK_DIR = os.path.join(ROOT, "runs", "_apks")
# F-Droid flavour: no FCM, uses Element's own background sync (the gplay flavour registers an
# HTTP pusher at matrix.org's Sygnal, i.e. pushes would leave our infrastructure).
ELEMENT_VERSION = "1.6.62"
ELEMENT_VERSION_CODE = 40106622           # F-Droid build, arm64-v8a
ELEMENT_APK_URL = f"https://f-droid.org/repo/im.vector.app_{ELEMENT_VERSION_CODE}.apk"
ELEMENT_APK_SHA256 = "ff73751599211c709c1e691d1a2b7412df0bab979ffbe8ff0d4b7f31c6a444c9"
ELEMENT_APK = os.path.join(APK_DIR, f"element-{ELEMENT_VERSION}-fdroid-arm64.apk")
PKG = "im.vector.app"

SYNC_MODES = {  # our name -> (pref value, dialog row resource-id)
    "battery": ("FDROID_BACKGROUND_SYNC_MODE_FOR_BATTERY", "backgroundSyncModeBattery"),
    "realtime": ("FDROID_BACKGROUND_SYNC_MODE_FOR_REALTIME", "backgroundSyncModeReal"),
    "off": ("FDROID_BACKGROUND_SYNC_MODE_DISABLED", "backgroundSyncModeOff"),
}
PREFS = f"/data/data/{PKG}/shared_prefs/{PKG}_preferences.xml"
SETTINGS_ACTIVITY = f"{PKG}/.features.settings.VectorSettingsActivity"

# Receiver account (env PC2_RX, default "rx"). A second receiver device needs its own account
# (Element sessions are per device); e.g. PC2_RX=rx2 for the Android 16 runs.
RX = os.environ.get("PC2_RX", "rx")
USERS = {RX: f"{RX}-pc2-pass", "alice": "alice-pc2-pass", "mallory": "mallory-pc2-pass"}
SENDER_USER = {"contact": "alice", "stranger": "mallory"}


def mxid(u: str) -> str:
    return f"@{u}:{SERVER_NAME}"


def dm_key() -> str:
    """State key of the alice<->receiver DM room ("dm_alice_rx" for the default receiver)."""
    return f"dm_alice_{RX}"


def seeded_key() -> str:
    return "dm_seeded" if RX == "rx" else f"dm_seeded_{RX}"


# ============================================================================ state
def _load_state() -> dict:
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_state(st: dict):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=2, sort_keys=True)
    os.replace(tmp, STATE_FILE)


# ============================================================================ nio helpers
def _run(coro):
    return asyncio.run(coro)


async def _client(user: str, hs: str = HS_HOST_URL):
    """Logged-in nio AsyncClient for a test user; reuses a stored access token."""
    from nio import AsyncClient, LoginResponse, WhoamiResponse
    st = _load_state()
    sess = st.get("sessions", {}).get(user)
    c = AsyncClient(hs, mxid(user))
    if sess:
        c.restore_login(mxid(user), sess["device_id"], sess["access_token"])
        r = await c.whoami()
        if isinstance(r, WhoamiResponse):
            return c
    r = await c.login(USERS[user], device_name=f"pc2-{user}")
    if not isinstance(r, LoginResponse):
        await c.close()
        raise RuntimeError(f"login {user} failed: {r}")
    st = _load_state()
    st.setdefault("sessions", {})[user] = {"device_id": r.device_id, "access_token": r.access_token}
    _save_state(st)
    return c


async def _bootstrap(hs: str) -> dict:
    import aiohttp
    from nio import RoomCreateResponse, RoomPreset, JoinResponse
    clients = {u: await _client(u, hs) for u in USERS}
    out = {}
    try:
        # 1. rate-limit overrides via the Synapse admin API (alice is admin).
        admin_tok = clients["alice"].access_token
        async with aiohttp.ClientSession() as s:
            for u in USERS:
                url = f"{hs}/_synapse/admin/v1/users/{mxid(u)}/override_ratelimit"
                async with s.post(url, headers={"Authorization": f"Bearer {admin_tok}"},
                                  json={"messages_per_second": 0, "burst_count": 0}) as r:
                    out[f"ratelimit_{u}"] = r.status
        # 2. alice <-> receiver DM (unencrypted), both joined, flagged as direct for both.
        st = _load_state()
        room = st.get(dm_key())
        if room:
            jr = await clients[RX].joined_rooms()
            if room not in getattr(jr, "rooms", []):
                room = None
        if not room:
            r = await clients["alice"].room_create(
                is_direct=True, invite=[mxid(RX)], preset=RoomPreset.trusted_private_chat,
                name=None)
            if not isinstance(r, RoomCreateResponse):
                raise RuntimeError(f"room_create: {r}")
            room = r.room_id
            j = await clients[RX].join(room)
            if not isinstance(j, JoinResponse):
                raise RuntimeError(f"{RX} join: {j}")
            for a, b in (("alice", RX), (RX, "alice")):
                await _set_direct(clients[a], {mxid(b): [room]})
            st = _load_state()
            st[dm_key()] = room
            _save_state(st)
        out[dm_key()] = room
    finally:
        for c in clients.values():
            await c.close()
    return out


async def _set_direct(c, mapping: dict):
    """Merge into m.direct account data."""
    import aiohttp
    url = f"{c.homeserver}/_matrix/client/v3/user/{c.user_id}/account_data/m.direct"
    h = {"Authorization": f"Bearer {c.access_token}"}
    async with aiohttp.ClientSession() as s:
        async with s.get(url, headers=h) as r:
            cur = await r.json() if r.status == 200 else {}
        for k, v in mapping.items():
            cur[k] = sorted(set(cur.get(k, [])) | set(v))
        async with s.put(url, headers=h, json=cur) as r:
            r.raise_for_status()


def bootstrap_server(hs: str = HS_HOST_URL) -> dict:
    """Called by matrix_server.sh after users are registered. Idempotent."""
    return _run(_bootstrap(hs))


# ============================================================================ media info
def _ffprobe(path: str) -> dict:
    try:
        p = subprocess.run(["ffprobe", "-v", "error", "-print_format", "json", "-show_format",
                            "-show_streams", path], capture_output=True, text=True, timeout=60)
        return json.loads(p.stdout or "{}")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}


_EXT_MIME = {".opus": "audio/ogg", ".ogg": "audio/ogg", ".oga": "audio/ogg", ".m4a": "audio/mp4",
             ".webp": "image/webp", ".heic": "image/heic", ".heif": "image/heif",
             ".avif": "image/avif", ".mkv": "video/x-matroska", ".webm": "video/webm",
             ".mp3": "audio/mpeg", ".flac": "audio/flac", ".amr": "audio/amr",
             ".3gp": "video/3gpp", ".dng": "image/x-adobe-dng"}


def guess_mime(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return _EXT_MIME.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"


def msgtype_for(mime: str, as_document: bool) -> str:
    if as_document:
        return "m.file"
    major = mime.split("/", 1)[0]
    return {"image": "m.image", "video": "m.video", "audio": "m.audio"}.get(major, "m.file")


def media_info(path: str, real_mime: str) -> dict:
    """Fields Element Android itself puts in content.info (w/h/duration where known)."""
    info: dict = {"size": os.path.getsize(path)}
    major = real_mime.split("/", 1)[0]
    if major == "image":
        try:
            from PIL import Image
            with Image.open(path) as im:
                info["w"], info["h"] = im.size
        except Exception:
            pass
    if major in ("video", "audio") or "w" not in info and major == "image":
        pr = _ffprobe(path)
        for s in pr.get("streams", []):
            if s.get("codec_type") == "video" and "w" not in info and major != "audio":
                if s.get("width"):
                    info["w"], info["h"] = int(s["width"]), int(s["height"])
        dur = pr.get("format", {}).get("duration")
        if dur and major in ("video", "audio"):
            info["duration"] = int(round(float(dur) * 1000))
    return info


def _make_thumbnail(path: str, real_mime: str) -> Optional[tuple]:
    """Sender-side thumbnail like Element (JPEG, max 800x600). Returns (bytes, info)."""
    major = real_mime.split("/", 1)[0]
    if major not in ("image", "video"):
        return None
    from PIL import Image
    with tempfile.TemporaryDirectory() as td:
        src = path
        if major == "video":
            src = os.path.join(td, "f.png")
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", path, "-frames:v", "1", src],
                           capture_output=True, timeout=60)
            if not os.path.exists(src):
                return None
        try:
            with Image.open(src) as im:
                im = im.convert("RGB")
                im.thumbnail((800, 600))
                out = os.path.join(td, "t.jpg")
                im.save(out, "JPEG", quality=80)
                w, h = im.size
            data = open(out, "rb").read()
        except Exception:
            return None
    return data, {"mimetype": "image/jpeg", "size": len(data), "w": w, "h": h}


# ============================================================================ UI automation
class UI:
    """Minimal uiautomator-dump based automation on top of pc2.common.device.Device."""

    def __init__(self, dev: Device):
        self.dev = dev

    def dump(self) -> ET.Element:
        for _ in range(4):
            out = self.dev.sh("rm -f /data/local/tmp/pc2_ui.xml; uiautomator dump /data/local/tmp/pc2_ui.xml >/dev/null 2>&1; cat /data/local/tmp/pc2_ui.xml",
                              timeout=60)
            i = out.find("<?xml")
            if i >= 0:
                try:
                    return ET.fromstring(out[i:].strip())
                except ET.ParseError:
                    pass
            time.sleep(1)
        raise RuntimeError("uiautomator dump failed")

    @staticmethod
    def nodes(root: ET.Element):
        return root.iter("node")

    @staticmethod
    def center(n) -> tuple:
        x1, y1, x2, y2 = map(int, re.findall(r"\d+", n.get("bounds")))
        return (x1 + x2) // 2, (y1 + y2) // 2

    def find(self, root=None, *, text=None, text_re=None, rid=None, desc=None, desc_re=None,
             cls=None, clickable=None):
        root = root if root is not None else self.dump()
        res = []
        for n in self.nodes(root):
            t, r, d = n.get("text", ""), n.get("resource-id", ""), n.get("content-desc", "")
            if text is not None and t != text:
                continue
            if text_re is not None and not re.search(text_re, t, re.I):
                continue
            if rid is not None and not r.endswith(rid):
                continue
            if desc is not None and d != desc:
                continue
            if desc_re is not None and not re.search(desc_re, d, re.I):
                continue
            if cls is not None and n.get("class") != cls:
                continue
            if clickable is not None and (n.get("clickable") == "true") != clickable:
                continue
            res.append(n)
        return res

    def tap_xy(self, x: int, y: int):
        self.dev.sh(f"input tap {x} {y}")

    def tap(self, node):
        self.tap_xy(*self.center(node))

    def tap_first(self, root=None, **kw) -> bool:
        ns = self.find(root, **kw)
        if ns:
            self.tap(ns[0])
            return True
        return False

    def wait(self, timeout=20, interval=1.0, **kw):
        t0 = time.time()
        while time.time() - t0 < timeout:
            root = self.dump()
            ns = self.find(root, **kw)
            if ns:
                return ns[0], root
            time.sleep(interval)
        return None, None

    def text(self, s: str):
        # `input text` needs spaces escaped; our inputs are simple ascii.
        self.dev.sh("input text " + q(s.replace(" ", "%s")))

    def key(self, k: str):
        self.dev.sh(f"input keyevent {k}")

    def all_text(self, root=None) -> list:
        root = root if root is not None else self.dump()
        return [n.get("text") or n.get("content-desc") for n in self.nodes(root)
                if (n.get("text") or n.get("content-desc"))]

    def focus(self) -> str:
        out = self.dev.sh("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'")
        return out.strip()


# ============================================================================ channel
class MatrixChannel(Channel):
    """Matrix -> Element Android (F-Droid flavour, background sync; see MATRIX.md).

    MatrixChannel(sender_thumbnail=False, hs_host_url=HS_HOST_URL, apk=ELEMENT_APK)
    """
    name = "matrix"
    packages = [PKG]

    def __init__(self, *, sender_thumbnail: bool = False, sync_mode: str = "realtime",
                 sync_delay_s: int = 5, hs_host_url: str = HS_HOST_URL, apk: str | None = None):
        """sync_mode: Element F-Droid "Background Sync Mode": "realtime" (Optimized for real
        time; Element asks for a battery-optimisation exemption, which configure() grants
        through the system dialog), "battery" (Optimized for battery, the app default) or
        "off" (No background sync). sync_delay_s: "Delay between each Sync" (app default 60).
        Defaults (realtime, 5 s) make delivery fit the 20 s pre-interaction window; with the
        app defaults (battery, 60 s) delivery in background takes ~30-100 s or longer."""
        if sync_mode not in SYNC_MODES:
            raise ValueError(sync_mode)
        self.sender_thumbnail = sender_thumbnail
        self.sync_mode = sync_mode
        self.sync_delay_s = int(sync_delay_s)
        self.hs = hs_host_url
        self.apk = apk or ELEMENT_APK
        self.applied: dict = {}

    # ------------------------------------------------------------------ receiver setup
    def _ensure_apk(self) -> str:
        if not os.path.exists(self.apk):
            os.makedirs(APK_DIR, exist_ok=True)
            subprocess.run(["curl", "-sfL", "-o", self.apk + ".part", ELEMENT_APK_URL], check=True,
                           timeout=900)
            got = hashlib.sha256(open(self.apk + ".part", "rb").read()).hexdigest()
            if got != ELEMENT_APK_SHA256:
                raise RuntimeError(f"Element APK sha256 mismatch: {got}")
            os.replace(self.apk + ".part", self.apk)
        return self.apk

    def installed_version(self, dev: Device) -> str | None:
        out = dev.sh(f"dumpsys package {PKG} | grep versionName")
        m = re.search(r"versionName=(\S+)", out)
        return m.group(1) if m else None

    def launcher_component(self, dev: Device) -> str:
        out = dev.sh(f"cmd package resolve-activity --brief -a android.intent.action.MAIN "
                     f"-c android.intent.category.LAUNCHER {PKG}")
        lines = [ln.strip() for ln in out.splitlines() if ln.strip().startswith(PKG + "/")]
        return lines[-1] if lines else f"{PKG}/im.vector.application.features.Alias"

    def _launch(self, dev: Device, wait: float = 4.0) -> str:
        # NB: `monkey -p im.vector.app` (base.set_app_state) does NOT start this build: its
        # launcher entry is an activity-alias that monkey fails to resolve. Use am start.
        out = dev.sh(f"am start -W -n {self.launcher_component(dev)}")
        time.sleep(wait)
        return out

    def _dismiss_overlays(self, ui: UI, root) -> bool:
        """Dismiss known one-off dialogs/banners. Returns True if something was tapped."""
        for kw in (dict(rid="view_download_replacement_app_room_list_button_close"),
                   dict(rid="later", text="NOT NOW"),
                   dict(text="Allow", rid="permission_allow_button"),
                   dict(rid="permission_allow_button"),
                   dict(text="NOT NOW"), dict(text="Not now"), dict(text="LATER"),
                   dict(text="DISMISS"), dict(text="Dismiss"), dict(text="Got it"),
                   dict(text="GOT IT"), dict(text="SKIP"), dict(text="Skip")):
            if ui.tap_first(root, **kw):
                time.sleep(2)
                return True
        return False

    def is_logged_in(self, dev: Device) -> bool:
        """Logged in <=> Element resumes into any window other than onboarding/login."""
        self._launch(dev)
        for _ in range(5):
            f = UI(dev).focus()
            if "OnboardingActivity" in f or "LoginActivity" in f:
                return False
            if f"{PKG}/" in f and "MainActivity" not in f:
                return True
            time.sleep(2)
        return False

    def _to_room_list(self, dev: Device, ui: UI) -> bool:
        for _ in range(6):
            f = ui.focus()
            if "HomeActivity" in f:
                return True
            if f"{PKG}/" not in f:
                self._launch(dev, wait=3)
                continue
            dev.sh("input keyevent KEYCODE_BACK")
            time.sleep(1.5)
        return "HomeActivity" in ui.focus()

    def setup_receiver(self, dev: Device) -> None:
        dev.root()
        ver = self.installed_version(dev)
        if ver is None:
            dev.install(self._ensure_apk(), grant=True)
        dev.sh(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
        dev.sh(f"appops set {PKG} POST_NOTIFICATION allow")
        self._ensure_dm_has_message()
        self.cleanup_stranger_rooms()
        ui = UI(dev)
        if not self.is_logged_in(dev):
            self._login(dev, ui)
        # Land on home with overlays dismissed.
        self._to_room_list(dev, ui)
        for _ in range(6):
            root = ui.dump()
            if not self._dismiss_overlays(ui, root):
                break
        if "HomeActivity" not in ui.focus():
            raise RuntimeError(f"Element setup: not on HomeActivity: {ui.focus()}")
        sess = self.verify_session()
        if not sess["element_device"]:
            raise RuntimeError(f"Element setup: no Element device for {RX} on server: {sess}")
        if sess["pushers"]:
            raise RuntimeError(f"Element registered a pusher (third-party push!): {sess}")
        dev.sh("input keyevent KEYCODE_HOME")

    def _login(self, dev: Device, ui: UI):
        deadline = time.time() + 180
        typed_server = typed_creds = False
        while time.time() < deadline:
            root = ui.dump()
            focus = ui.focus()
            if "HomeActivity" in focus:
                return
            if self._dismiss_overlays(ui, root):
                continue
            if ui.find(root, rid="chooseServerSubmit"):
                if typed_server:
                    time.sleep(2)
                ui.tap_first(root, desc="Clear text")
                time.sleep(0.5)
                ui.tap_first(cls="android.widget.EditText")
                time.sleep(0.5)
                ui.text(HS_DEVICE_URL)
                time.sleep(0.5)
                ui.tap_first(rid="chooseServerSubmit")
                typed_server = True
                time.sleep(5)
                continue
            srv = ui.find(root, rid="selectedServerName")
            if srv and srv[0].get("text") != HS_DEVICE_URL.split("//")[1]:
                ui.tap_first(root, rid="editServerButton")
                time.sleep(2)
                continue
            if ui.find(root, rid="loginEditText") and not typed_creds:
                ui.tap_first(root, rid="loginEditText")
                time.sleep(0.5)
                ui.text(RX)
                ui.tap_first(rid="loginPasswordEditText")
                time.sleep(0.5)
                ui.text(USERS[RX])
                time.sleep(0.5)
                ui.tap_first(rid="loginSubmit")
                typed_creds = True
                time.sleep(10)
                continue
            if ui.tap_first(root, text="SIGN IN") or ui.tap_first(root, text="I ALREADY HAVE AN ACCOUNT"):
                time.sleep(3)
                continue
            time.sleep(2)
        raise RuntimeError(f"Element login did not reach HomeActivity: {ui.focus()} {ui.all_text()[:20]}")

    def verify_session(self) -> dict:
        """Server-side view of rx: Element devices and pushers (admin API as alice)."""
        import aiohttp

        async def go():
            c = await _client("alice", self.hs)
            h = {"Authorization": f"Bearer {c.access_token}"}
            try:
                async with aiohttp.ClientSession() as s:
                    async with s.get(f"{self.hs}/_synapse/admin/v2/users/{mxid(RX)}/devices",
                                     headers=h) as r:
                        devs = (await r.json()).get("devices", [])
                    async with s.get(f"{self.hs}/_synapse/admin/v1/users/{mxid(RX)}/pushers",
                                     headers=h) as r:
                        pushers = (await r.json()).get("pushers", [])
            finally:
                await c.close()
            el = [d for d in devs if "Element" in (d.get("last_seen_user_agent") or "")
                  or "Element" in (d.get("display_name") or "")]
            return {"element_device": [d["device_id"] for d in el],
                    "user_agent": [d.get("last_seen_user_agent") for d in el],
                    "pushers": [{"app_id": p.get("app_id"), "url": p.get("data", {}).get("url")}
                                for p in pushers]}
        return _run(go())

    def _ensure_dm_has_message(self):
        """Element hides an empty DM from the room list; post one setup text once."""
        st = _load_state()
        if st.get(seeded_key()):
            return
        if not st.get(dm_key()):
            # receiver account without a DM yet (e.g. PC2_RX=rx2): idempotent bootstrap
            bootstrap_server(self.hs)
            st = _load_state()

        async def go():
            c = await _client("alice", self.hs)
            try:
                await c.room_send(st[dm_key()], "m.room.message",
                                  {"msgtype": "m.text", "body": "pc2 setup"})
            finally:
                await c.close()
        _run(go())
        st = _load_state()
        st[seeded_key()] = True
        _save_state(st)

    # ------------------------------------------------------------------ settings
    def read_prefs(self, dev: Device) -> dict:
        """Element's SharedPreferences (root read) as {key: value-string}."""
        xml = dev.su(f"cat {PREFS}")
        out = {}
        for m in re.finditer(r'<(boolean|int|long|string) name="([^"]+)"(?: value="([^"]*)")?\s*/?>'
                             r'(?:([^<]*)</string>)?', xml):
            out[m.group(2)] = m.group(3) if m.group(3) is not None else (m.group(4) or "")
        return out

    def _open_settings(self, dev: Device, ui: UI, section: str):
        dev.sh(f"am start -W -n {SETTINGS_ACTIVITY}")
        time.sleep(2)
        self._clear_alert(dev, ui)
        if not ui.tap_first(text=section):
            raise RuntimeError(f"settings section {section!r} not found")
        time.sleep(2)

    def _clear_alert(self, dev: Device, ui: UI):
        """Element's top 'Unable to verify this device' alert overlaps the first rows."""
        for _ in range(3):
            root = ui.dump()
            if not ui.find(root, rid="llAlertBackground"):
                return
            dev.sh("input swipe 200 300 1050 300 150")
            time.sleep(1.5)

    def _scroll_tap(self, dev: Device, ui: UI, text: str, tries: int = 4) -> bool:
        for _ in range(tries):
            root = ui.dump()
            ns = [n for n in ui.find(root, text=text) if UI.center(n)[1] > 450]
            if ns:
                ui.tap(ns[0])
                time.sleep(1.5)
                return True
            dev.sh("input swipe 540 1900 540 900 400")
            time.sleep(1.5)
        return False

    def configure(self, dev: Device, *, auto_download: bool = True, notif_preview: bool = True) -> dict:
        """Apply what Element really offers; return what was actually applied (verified from
        Element's SharedPreferences). Element Android has NO media auto-download setting and NO
        notification-content/preview setting, so those two are reported as not applicable."""
        ui = UI(dev)
        before = self.read_prefs(dev)
        want_mode, row = SYNC_MODES[self.sync_mode]
        steps = []
        if before.get("SETTINGS_FDROID_BACKGROUND_SYNC_MODE") != want_mode or \
                before.get("SETTINGS_SET_SYNC_DELAY_PREFERENCE_KEY", "60") != str(self.sync_delay_s):
            self._open_settings(dev, ui, "Notifications")
            if before.get("SETTINGS_FDROID_BACKGROUND_SYNC_MODE") != want_mode:
                if not self._scroll_tap(dev, ui, "Background Sync Mode"):
                    raise RuntimeError("Background Sync Mode not found")
                if not ui.tap_first(rid=row):
                    raise RuntimeError(f"sync mode row {row} not found")
                time.sleep(2)
                steps.append(f"sync_mode->{self.sync_mode}")
                # realtime asks for a battery-optimisation exemption via a system dialog.
                n, _ = ui.wait(timeout=5, text="Allow", rid="button1")
                if n is not None:
                    ui.tap(n)
                    time.sleep(2)
                    steps.append("battery_optimisation_exemption: Allow")
            if self.sync_mode != "off" and \
                    self.read_prefs(dev).get("SETTINGS_SET_SYNC_DELAY_PREFERENCE_KEY", "60") != str(self.sync_delay_s):
                if not self._scroll_tap(dev, ui, "Delay between each Sync"):
                    raise RuntimeError("Delay between each Sync not found")
                ui.tap_first(rid="edit")
                time.sleep(0.5)
                ui.key("KEYCODE_MOVE_END")
                for _ in range(6):
                    ui.key("KEYCODE_DEL")
                ui.text(str(self.sync_delay_s))
                time.sleep(0.5)
                ui.tap_first(text="OK")
                time.sleep(1.5)
                steps.append(f"sync_delay->{self.sync_delay_s}")
            dev.sh("input keyevent KEYCODE_BACK")
            dev.sh("input keyevent KEYCODE_BACK")
        if self.sync_mode != "realtime" and PKG in dev.sh("dumpsys deviceidle whitelist"):
            # Element never revokes the exemption it asked for; restore the default.
            dev.sh(f"dumpsys deviceidle whitelist -{PKG}")
            steps.append("battery_optimisation_exemption: removed (adb)")
        p = self.read_prefs(dev)
        whitelist = PKG in dev.sh("dumpsys deviceidle whitelist")
        applied = {
            "auto_download": {"requested": auto_download, "applied": None, "exists": False,
                              "note": "Element Android has no media auto-download setting; it "
                                      "always fetches image media for message notifications"},
            "notif_preview": {"requested": notif_preview, "applied": None, "exists": False,
                              "note": "Element Android has no notification content/preview "
                                      "setting (only per-account/per-session on/off)"},
            "background_sync_mode": p.get("SETTINGS_FDROID_BACKGROUND_SYNC_MODE"),
            "sync_delay_s": int(p.get("SETTINGS_SET_SYNC_DELAY_PREFERENCE_KEY", "60")),
            "sync_timeout_s": int(p.get("SETTINGS_SET_SYNC_TIMEOUT_PREFERENCE_KEY", "6")),
            "notifications_this_session": p.get("SETTINGS_ENABLE_THIS_DEVICE_PREFERENCE_KEY"),
            "notifications_account": p.get("SETTINGS_ENABLE_ALL_NOTIF_PREFERENCE_KEY"),
            "autoplay_animated_images": p.get("SETTINGS_AUTOPLAY_ANIMATED_IMAGES"),
            "inline_url_preview": p.get("SETTINGS_SHOW_URL_PREVIEW_KEY"),
            "battery_optimisation_exempt": whitelist,
            "sender_thumbnail": self.sender_thumbnail,
            "steps": steps,
        }
        if applied["background_sync_mode"] != want_mode:
            raise RuntimeError(f"sync mode not applied: {applied}")
        self.applied = applied
        return applied

    # ------------------------------------------------------------------ app state
    def set_app_state(self, dev: Device, state: str) -> None:
        """foreground: Element HomeActivity focused. background: launched then HOME (process
        alive). stopped: `am force-stop` (process killed, alarms/jobs cancelled, package
        stopped=true; verified)."""
        if state == "stopped":
            dev.sh(f"am force-stop {PKG}")
            time.sleep(1)
            if dev.sh(f"pidof {PKG}").strip():
                raise RuntimeError("force-stop: process still alive")
            return
        if state not in ("foreground", "background"):
            raise ValueError(state)
        self._launch(dev, wait=4)
        ui = UI(dev)
        if not self._to_room_list(dev, ui):
            raise RuntimeError(f"set_app_state: cannot reach room list: {ui.focus()}")
        if state == "background":
            dev.sh("input keyevent KEYCODE_HOME")
            time.sleep(1)

    # ------------------------------------------------------------------ sending
    def send(self, path: str, *, trial_id: str, sender: str = "contact", as_document: bool = False,
             declared_mime: str | None = None) -> SendReceipt:
        return _run(self._send(path, trial_id, sender, as_document, declared_mime))

    async def _send(self, path, trial_id, sender, as_document, declared_mime) -> SendReceipt:
        from nio import RoomCreateResponse, RoomPreset, RoomSendResponse, UploadResponse
        user = SENDER_USER[sender]
        data = open(path, "rb").read()
        sha = hashlib.sha256(data).hexdigest()
        real_mime = guess_mime(path)
        mime = declared_mime or real_mime
        fname = os.path.basename(path)
        c = await _client(user, self.hs)
        extra = {"sender_user": user, "real_mime": real_mime, "declared_mime": mime,
                 "sender_thumbnail": self.sender_thumbnail}
        try:
            if sender == "contact":
                room = _load_state()[dm_key()]
                extra["new_room"] = False
            else:
                # Stranger: a fresh room per message; rx only gets an invite.
                r = await c.room_create(is_direct=True, invite=[mxid(RX)],
                                        preset=RoomPreset.private_chat)
                if not isinstance(r, RoomCreateResponse):
                    raise RuntimeError(f"room_create: {r}")
                room = r.room_id
                extra["new_room"] = True
            extra["room_id"] = room
            up, _ = await c.upload(lambda *_: data, content_type=mime, filename=fname,
                                   filesize=len(data))
            if not isinstance(up, UploadResponse):
                raise RuntimeError(f"upload: {up}")
            extra["mxc"] = up.content_uri
            info = media_info(path, real_mime)
            info["mimetype"] = mime
            msgtype = msgtype_for(mime, as_document)
            if msgtype == "m.file":
                info = {k: v for k, v in info.items() if k in ("size", "mimetype")}
            if self.sender_thumbnail and msgtype in ("m.image", "m.video"):
                th = _make_thumbnail(path, real_mime)
                if th:
                    tup, _ = await c.upload(lambda *_: th[0], content_type="image/jpeg",
                                            filename="thumb.jpg", filesize=len(th[0]))
                    if isinstance(tup, UploadResponse):
                        info["thumbnail_url"] = tup.content_uri
                        info["thumbnail_info"] = th[1]
                        extra["thumbnail_mxc"] = tup.content_uri
            content = {"msgtype": msgtype, "body": fname, "url": up.content_uri, "info": info}
            extra["content"] = content
            wall = time.time_ns()
            r = await c.room_send(room, "m.room.message", content)
            if not isinstance(r, RoomSendResponse):
                raise RuntimeError(f"room_send: {r}")
            ev = await c.room_get_event(room, r.event_id)
            ts = getattr(getattr(ev, "event", None), "server_timestamp", None)
        finally:
            await c.close()
        return SendReceipt(trial_id=trial_id, channel=self.name, sender_wall_ns=wall,
                           message_id=r.event_id, server_ts_ms=ts, filename=fname, sha256=sha,
                           extra=extra)

    # ------------------------------------------------------------------ retract
    def retract(self, receipt: SendReceipt) -> dict:
        async def go():
            from nio import RoomRedactResponse
            c = await _client(receipt.extra["sender_user"], self.hs)
            try:
                r = await c.room_redact(receipt.extra["room_id"], receipt.message_id,
                                        reason="pc2 retract")
            finally:
                await c.close()
            ok = isinstance(r, RoomRedactResponse)
            return {"supported": True, "ok": ok, "redaction_event_id": getattr(r, "event_id", None),
                    "wall_ns": time.time_ns(), "error": None if ok else str(r)}
        return _run(go())

    # ------------------------------------------------------------------ housekeeping
    def cleanup_stranger_rooms(self, keep: str | None = None) -> list:
        """rx (via a separate nio session, not the receiver UI) leaves every room mallory
        invited it to, except `keep`. All stranger rooms look identical in Element
        ("mallory"), so open_item needs exactly one pending invite."""
        async def go():
            c = await _client(RX, self.hs)
            left = []
            try:
                r = await c.sync(timeout=0)
                rooms = list(getattr(r.rooms, "invite", {}).keys()) + \
                    [rid for rid in getattr(r.rooms, "join", {}).keys()
                     if rid != _load_state().get(dm_key())]
                for rid in rooms:
                    if rid != keep:
                        await c.room_leave(rid)
                        await c.room_forget(rid)
                        left.append(rid)
            finally:
                await c.close()
            return left
        return _run(go())

    # ------------------------------------------------------------------ interaction
    def _timed(self, dev: Device, cmd: str) -> int:
        """Run cmd on the device right after sampling REALTIME in the same shell."""
        out = dev.sh(f"date +%s%N; {cmd} >/dev/null 2>&1")
        return int(out.strip().splitlines()[0])

    @staticmethod
    def _activity(focus: str) -> str:
        m = re.search(r"mCurrentFocus=Window\{\S+ \S+ ([^}\s]+)\}", focus)
        return m.group(1) if m else focus.strip()[:120]

    def _find_item(self, ui: UI, root, filename: str):
        for kw in (dict(desc=filename), dict(rid="messageFilenameView", text=filename),
                   dict(desc=f"Play {filename}"), dict(text=filename)):
            ns = ui.find(root, **kw)
            if ns:
                return ns[-1]
        return None

    def open_item(self, dev: Device, receipt: SendReceipt) -> InteractionRecord:
        """Explicit interaction. Path: (1) bring Element to the front (am start launcher; this is
        the FIRST interaction and its REALTIME is t_int, because opening the room already makes
        Element render/download the timeline media), (2) tap the room row (stranger: open the
        invite and tap ACCEPT), (3) tap the media item. witnessed=True only if the focused
        window changed after step 1 and the room activity became focused."""
        ui = UI(dev)
        detail = {"steps": []}
        fname = receipt.filename
        stranger = receipt.extra.get("sender_user") == "mallory"
        f0 = self._activity(ui.focus())
        t_int = self._timed(dev, f"am start -n {self.launcher_component(dev)}")
        time.sleep(3)
        f1 = self._activity(ui.focus())
        detail["steps"].append({"action": "launch", "t_realtime_ns": t_int, "focus_before": f0,
                                "focus_after": f1})
        self._to_room_list(dev, ui)   # back out of any sub-screen to the room list
        self._clear_alert(dev, ui)
        root = ui.dump()
        if stranger:
            self.cleanup_stranger_rooms(keep=receipt.extra.get("room_id"))
            time.sleep(6)   # let Element sync the leaves (delay is sync_delay_s in background)
            root = ui.dump()
            # Pending invites sit behind an "INVITES" header on the home list.
            if ui.tap_first(root, rid="invites_count_title"):
                time.sleep(2)
                root = ui.dump()
            acc = ui.find(root, rid="buttonStateButtonBig", text="ACCEPT")
            if acc:
                t_acc = self._timed(dev, "input tap %d %d" % UI.center(acc[0]))
                detail["steps"].append({"action": "accept_invite", "t_realtime_ns": t_acc})
                time.sleep(4)
                root = ui.dump()
            rows = ui.find(root, rid="itemRoomLayout") or ui.find(root, rid="itemRoomInvitationLayout")
            row = next((n for n in rows if any(c.get("text") == "mallory" for c in n.iter("node"))), None)
        else:
            row = next((n for n in ui.find(root, rid="itemRoomLayout")
                        if any(c.get("text") == "alice" for c in n.iter("node"))), None)
        in_room = "RoomDetailActivity" in ui.focus()   # ACCEPT opens the room directly
        if row is None and not in_room:
            detail["error"] = "room row not found"
            return InteractionRecord(t_int_realtime_ns=t_int, method="launch_open_room_tap_media",
                                     witnessed=f1 != f0 and PKG in f1, detail=detail)
        if not in_room:
            t_row = self._timed(dev, "input tap %d %d" % UI.center(row))
            time.sleep(3)
            detail["steps"].append({"action": "tap_room", "t_realtime_ns": t_row,
                                    "focus_after": self._activity(ui.focus())})
        item = None
        for _ in range(5):
            root = ui.dump()
            item = self._find_item(ui, root, fname)
            if item is not None:
                break
            dev.sh("input swipe 540 900 540 1700 300")   # scroll timeline up
            time.sleep(1.5)
        room_focus = self._activity(ui.focus())
        if item is None:
            detail["error"] = f"media item {fname} not found in timeline"
        else:
            fb = self._activity(ui.focus())
            t_tap = self._timed(dev, "input tap %d %d" % UI.center(item))
            time.sleep(3)
            fa = self._activity(ui.focus())
            detail["steps"].append({"action": "tap_media", "t_realtime_ns": t_tap,
                                    "focus_before": fb, "focus_after": fa,
                                    "focus_changed": fa != fb})
            detail["t_media_tap_realtime_ns"] = t_tap
        witnessed = (f1 != f0 and PKG in f1) and "RoomDetailActivity" in room_focus
        return InteractionRecord(t_int_realtime_ns=t_int, method="launch_open_room_tap_media",
                                 witnessed=witnessed, detail=detail)

    # ------------------------------------------------------------------ collection
    def private_paths(self) -> list:
        """Where Element keeps received media and its evidence (observed on 1.6.62 F-Droid):
        /data/data/im.vector.app/cache/downloads/<session>/F/<md5>/<filename>  full media files
            (fetched pre-interaction for m.image notifications; on open for others)
        /data/data/im.vector.app/cache/image_manager_disk_cache/              Glide disk cache
        /data/data/im.vector.app/cache/logs/logs.0.txt                         Element's own log
        /data/data/im.vector.app/cache/im.vector.notifications.cache            notification state
        /data/data/im.vector.app/files/<session>/disk_store.realm              Matrix event store
        /data/data/im.vector.app/files/<session>/rustFlavor/*.sqlite3          crypto store
        /data/data/im.vector.app/files/ShortcutInfoCompatSaver_share_targets/  share-target icons
        /data/data/im.vector.app/no_backup/androidx.work.workdb                WorkManager jobs
        """
        return [f"/data/data/{PKG}", f"/data/user_de/0/{PKG}",
                f"/sdcard/Android/data/{PKG}", f"/sdcard/Android/media/{PKG}"]
