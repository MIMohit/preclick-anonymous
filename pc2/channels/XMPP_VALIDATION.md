# XMPP channel: live validation (emulator-5558)

Run: `.venv/bin/python -m pc2.channels.test_xmpp_live --extra` (2026-11-25 12:01, raw results in
`runs/_tmp/xmpp_email/xmpp_validation/results.json`), plus the runner pilot `runs/xmpp_pilot/`.
Repeated at 13:53 after the emulator restart (host-GPU rendering), without `--extra`: same outcome
(3 contact items downloaded < 1 s, stranger not downloaded, retraction ignored); `open_item` recorded
t_int at the app launch, launch and tap both witnessed (ConversationsActivity, then Google Photos
HostPhotoPagerActivity). Previous run kept as `results_run1.json`.
Everything below was observed on the device; nothing is inferred unless marked.

## Setup

| item | value |
|---|---|
| server | Prosody 13.0 (nightly 103), container pc2-xmpp on the remote lab host, through the SSH tunnel (127.0.0.1 on the Mac, 10.0.2.2 on the emulator) |
| domain / upload | `pc2.test`, XEP-0363 component `share.pc2.test` (mod_http_file_share, https :5281) |
| TLS | self-signed cert (CN/SAN pc2.test, share.pc2.test). Conversations shows "Accept Unknown Certificate?" at login; setup taps **Always** (MemorizingTrustManager; the same trust is used for the HTTPS download) |
| name resolution | `/system/etc/hosts` bind-mounted from `/data/local/tmp/pc2/hosts` (root). Not persistent: `setup_receiver` / `set_app_state` re-apply it after a reboot |
| receiver app | Conversations **2.21.4+free** (F-Droid versionCode 4218704, arm64-v8a), account rx@pc2.test |
| contact / stranger | alice (rx<->alice roster subscription `both`, created with slixmpp in `ensure_server`), mallory (not in rx's roster) |
| sender | slixmpp 1.17: slot request, HTTPS PUT, then `<message type=chat>` with body = GET URL, `<x xmlns=jabber:x:oob><url/>`, `<origin-id/>`. Plaintext (no OMEMO, no aesgcm://) |

## Real settings found (from the APK's `res/xml/preferences_*.xml`, applied to the app's SharedPreferences)

* **Settings > Attachments > Receiving > "Automatic download"**: key `auto_accept_file_size`,
  string values `0` (Never), `524288` (**default, 512 KiB**), `1048576`, `5242880`, `10485760`, `52428800`.
  `configure(auto_download=True)` sets `52428800` (largest real option); `False` sets `0` (Never).
* Settings > Attachments > "Save to Gallery" (`use_shared_storage`, default off: files stay app-private).
* Settings > Notifications > "Notifications from strangers" (`notifications_from_strangers`, default on).
* **There is no message-preview setting in Conversations.** `notif_preview` is mapped to the OS-level
  `Settings.Secure.lock_screen_allow_private_notifications` (only redacts on the lock screen; the
  posted notification still contains the text and the content:// URI). The returned dict says so.
* Battery optimisation: the app's own setup dialog asks to be whitelisted; setup accepts it
  (`dumpsys deviceidle whitelist +eu.siacs.conversations`). The app keeps a foreground service
  ("1 of 1 accounts connected").

## Pre-interaction window (app in background, 20 s, no UI interaction)

| item | sender | received | auto-downloaded pre-interaction | where | nonce decoded from the pulled file |
|---|---|---|---|---|---|
| JPEG (15 401 B) | alice (contact) | yes, < 1 s | **yes**, < 1 s | `/data/data/eu.siacs.conversations/files/attachments/<uuid>.jpg` | yes |
| MP4 H.264 (71 249 B) | alice | yes, < 1 s | **yes** | `.../files/attachments/<uuid>.mp4` | yes |
| Ogg/Opus (15 897 B) | alice | yes, < 1 s | **yes** | `.../files/attachments/<uuid>.ogg` | yes |
| JPEG (26 011 B) | mallory (stranger) | yes, < 1 s | **no** (not "trusted": not in roster) | nothing written; DB row only, body = URL | n/a |

(timing = first 1 s poll of the app DB after the send returned; the host-to-device path includes the tunnel)

New files under app dirs and /sdcard during the window: exactly the 3 attachments above plus the
`databases/history` DB. Nothing under `/sdcard` (Save to Gallery is off). Downloaded files are stored
byte-identical under a fresh UUID name (the original filename is not in the path; it is in the DB
`messages.body` as `URL|size|w|h[|duration]`). Width/height/duration in the DB body show the app
parsed the media metadata pre-interaction.

Notifications (`dumpsys notification --noredact`) pre-interaction:
* per-chat MessagingStyle notification for alice; each media message carries
  **`uri=content://eu.siacs.conversations.files/attachments/<uuid>.<ext>` with `type=image/jpeg|video/mp4`**
  (text "image"/"video"; the Ogg item shows text "multimedia file" and no URI). So SystemUI is handed
  the downloaded image/video before the user interacts. The runner pilot's reference plane confirms
  it: reference events resolved to the trial nonce are dominated by `com.android.systemui` /
  `NotifInflation` (plus mediaserver / mediaextractor for MP4 and Ogg).
* mallory: separate notification, text **"image offered for download"**, no URI.
* group summary "2 unread chats" (text "alice, mallory@pc2.test"), plus the foreground-service notification.

## Interaction and retraction

* `open_item` (first JPEG): opens the chat via `xmpp:alice@pc2.test` VIEW intent, taps the newest
  `message_image`. Observed focus change ConversationsActivity -> `com.google.android.apps.photos/...HostPhotoPagerActivity`
  (Conversations hands the file to the gallery app). Opening the chat also made Conversations fetch older
  history via MAM and auto-download one older JPEG (new file after open).
  Since the runner integration the record uses t_int = REALTIME immediately before the app launch;
  the tap time is in `detail.t_tap_realtime_ns`.
* `retract` (MP4): XEP-0424 v1 retraction sent (with the XEP-0428 fallback body, as a real retracting
  client does). **Conversations 2.21.4 does not apply 1:1 retractions**: the DB row (`deleted=0`) and the
  downloaded file stay; the fallback body shows up as a new message and a new notification
  ("This person attempted to retract a previous message, but your client does not support it.").
  Retracting by origin-id and by the server stanza-id, without fallback, was also tested: no effect.
  The uploaded file also stays on the upload server. `retract()` therefore returns `supported: False, sent: True`.

## App states (extra probes)

* **background**: delivered and auto-downloaded within ~1 s (healthy emulator). After the emulator
  was restarted under heavy load (load average ~30) one smoke send took 37 s, because the app had just
  been started and was still connecting.
* **stopped** (`am force-stop`): nothing is received while stopped (no push in the F-Droid build, the
  force-stopped app gets no broadcasts). After relaunch the app catches up through MAM
  ("running mam query ... catchup=true") and auto-downloads: item downloaded 9.1 s after the relaunch
  command. Note: a message sent before the account had any message in its local DB was *not*
  recovered by the first catch-up (it later appeared only when opening the chat).
* **auto_download=False** (`auto_accept_file_size=0`): contact JPEG received (DB row `type=0`, body = URL), not downloaded after 20 s.

## Runner pilot (`runs/xmpp_pilot/`, 3 trials jpeg / mp4_h264 / ogg_opus, pre, background, contact)

All three `status.json` ok (43.8 s, 44.9 s, 42.1 s per trial). Observations 8 / 15 / 8 (fullfs),
reference events 1379 / 1194 / 999, of which 661 / 197 / 134 were resolved to the trial nonce. The `appdata`
DELIVERED observation points at `/data/data/eu.siacs.conversations/files/attachments/<uuid>.<ext>`.

## Limitations / notes

* The `monkey` launch in the base class aborts on this AVD ("SYS_KEYS has no physical keys", exit -5);
  the channel uses `am start -n <resolved launcher activity>`.
* `uiautomator dump` cannot run while a T3 device-panel / agent-device snapshot helper holds the
  UiAutomation connection (it is killed with 137).
* `as_document` has no protocol meaning in XMPP OOB; it is recorded but ignored (`as_document_effective: False`).
  `declared_mime` is the Content-Type of the upload slot, which the server returns on GET.
