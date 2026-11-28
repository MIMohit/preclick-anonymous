# Matrix channel: local Synapse -> Element Android

`pc2/channels/matrix.py` (`MatrixChannel`), server helper `pc2/channels/matrix_server.sh`,
live validation `pc2/channels/test_matrix_live.py` (results: `MATRIX_VALIDATION.md`).

## Components

| part | what | where |
|---|---|---|
| homeserver | Synapse 1.166.0 (`matrixdotorg/synapse`), server_name `preclick.local` | remote host, container `pc2-synapse`, bound to the remote 127.0.0.1:8008, SSH-tunnelled to the Mac's 127.0.0.1:8008 (emulator: `http://10.0.2.2:8008`). Managed by `pc2/servers/remote.sh`. Data originally generated under `runs/_servers/synapse` (gitignored). |
| users | `rx` (receiver), `alice` (contact, admin), `mallory` (stranger); password `<user>-pc2-pass` | `matrix_server.sh start` registers missing users through `ssh ... docker exec pc2-synapse register_new_matrix_user` |
| rate limits | `rc_*` raised in homeserver.yaml + admin `override_ratelimit` (0/0) for all 3 users | `bootstrap_server()` |
| contact room | unencrypted `trusted_private_chat` DM alice<->rx, both joined, `m.direct` set for both | id in `runs/_servers/synapse/pc2_state.json` (`dm_alice_rx`) |
| stranger | every `send(sender="stranger")` creates a NEW room (`private_chat`, `is_direct`) and invites rx; rx is never joined, so Element only sees an invite | |
| receiver | **Element Classic 1.6.62, F-Droid build** (`im.vector.app`, versionCode 40106622, arm64-v8a), `runs/_apks/element-1.6.62-fdroid-arm64.apk`, sha256 `ff737515...a444c9` | |

### Why the F-Droid build and not GitHub gplay 1.6.66
The GitHub release APK (gplay flavour, 1.6.66, also cached in `runs/_apks`) offers only
"Notification method: Google Services". On login it registered an HTTP pusher
`https://matrix.org/_matrix/push/v1/notify` (FCM via matrix.org's Sygnal). Our Synapse would
then send event_id/room_id notifications to third-party infrastructure. That breaks the "own
servers only" rule, and delivery would also depend on Google/matrix.org. I uninstalled it and
deleted its session/pusher with the admin API. The F-Droid flavour has no FCM: it uses
Element's own background sync. `setup_receiver` verifies that rx has **no pushers** and fails
otherwise.

## Public API
```python
ch = MatrixChannel(sender_thumbnail=False, sync_mode="realtime", sync_delay_s=5)  # all optional
ch.setup_receiver(dev)        # idempotent: install, grant POST_NOTIFICATIONS, UI login as rx, dismiss onboarding, verify session
ch.configure(dev, auto_download=..., notif_preview=...) -> dict   # applies sync mode/delay; reports what really exists
ch.set_app_state(dev, "foreground" | "background" | "stopped")
ch.send(path, trial_id=..., sender="contact"|"stranger", as_document=False, declared_mime=None) -> SendReceipt
ch.retract(receipt) -> dict   # m.room.redaction by the original sender
ch.open_item(dev, receipt) -> InteractionRecord
ch.private_paths() -> list
# extras: ch.verify_session(), ch.read_prefs(dev), ch.cleanup_stranger_rooms(keep=None), bootstrap_server()
```
`MatrixChannel()` with no arguments works (this is what `pc2.runner.run_plan.make_channel` uses).

### send()
- matrix-nio upload as alice/mallory, then `m.room.message`:
  `{"msgtype", "body": filename, "url": mxc, "info": {...}}`, in an **unencrypted** room.
- msgtype comes from the (declared) MIME type: image/* -> `m.image`, video/* -> `m.video`,
  audio/* -> `m.audio`, else `m.file`. `as_document=True` forces `m.file`.
- `info`: `size`, `mimetype` (= `declared_mime` if given), `w`/`h` (images: Pillow;
  video: ffprobe), `duration` in ms (audio/video: ffprobe). `m.file` carries only size+mimetype.
- No sender thumbnail by default. `sender_thumbnail=True` uploads a JPEG thumbnail (max
  800x600, first frame for video) as `info.thumbnail_url` + `info.thumbnail_info`, like Element.
- Receipt: `sender_wall_ns` = host `time.time_ns()` immediately before `room_send`,
  `message_id` = event_id, `server_ts_ms` = origin_server_ts (fetched back), `sha256`,
  `extra` = room_id, mxc, sender_user, real/declared MIME, the full content.
- **E2EE is not implemented.** matrix-nio[e2e] needs libolm, and Element's Rust crypto would
  also need device verification. In an encrypted room the media would be AES-CTR encrypted
  (`content.file`) and Element would decrypt into its cache. This is not measured here.

## Settings in Element 1.6.62 (F-Droid): what exists
Menu paths start at the avatar (top-left on the room list) -> Settings
(`VectorSettingsActivity`, which configure() opens directly with `am start` as root):

| setting | menu path | pref key (`shared_prefs/im.vector.app_preferences.xml`) | used |
|---|---|---|---|
| Background Sync Mode: Optimized for battery / Optimized for real time / No background sync | Settings > Notifications > Background synchronization > Background Sync Mode | `SETTINGS_FDROID_BACKGROUND_SYNC_MODE` = `FDROID_BACKGROUND_SYNC_MODE_FOR_BATTERY` (default) / `_FOR_REALTIME` / `_DISABLED` | yes (`sync_mode`) |
| Delay between each Sync (s), default 60 | ... > Delay between each Sync | `SETTINGS_SET_SYNC_DELAY_PREFERENCE_KEY` | yes (`sync_delay_s`) |
| Sync request timeout (s), default 6 | ... > Sync request timeout | `SETTINGS_SET_SYNC_TIMEOUT_PREFERENCE_KEY` | reported |
| Start on boot | ... > Start on boot | `SETTINGS_START_ON_BOOT_PREFERENCE_KEY` | no |
| Enable notifications for this account / this session | Settings > Notifications | `SETTINGS_ENABLE_ALL_NOTIF_PREFERENCE_KEY` / `SETTINGS_ENABLE_THIS_DEVICE_PREFERENCE_KEY` | reported |
| Autoplay animated images | Settings > Preferences > Timeline | `SETTINGS_AUTOPLAY_ANIMATED_IMAGES` (default false) | reported |
| Inline URL preview | Settings > Preferences > Timeline | `SETTINGS_SHOW_URL_PREVIEW_KEY` | reported |

Choosing "Optimized for real time" opens the system dialog "Let app always run in background?"
(battery-optimisation exemption). configure() taps **Allow**. For other modes, configure()
removes the exemption with `dumpsys deviceidle whitelist -im.vector.app`, because Element
never revokes it itself.

### What does NOT exist (configure reports `exists: False, applied: None`)
- **Media auto-download**: Element Android has no setting for it. I checked every section:
  General, Notifications, Preferences, Voice & Video, Security & Privacy, Labs, Advanced.
  Image events are always fetched for the notification (see below), and timeline media is
  loaded when the room is opened.
- **Notification content / preview**: no setting. The only options are notifications on/off
  per account or per session, and the per-channel Android settings (sound, LED, vibration).

## Observed behaviour (unencrypted, F-Droid build, sync realtime/5 s unless noted)
These are real observations; the full log is in MATRIX_VALIDATION.md.

| state | delivery | pre-interaction effect |
|---|---|---|
| background, realtime 5 s | notification about 0.1-1.3 s after send | **m.image**: the full file is downloaded to `cache/downloads/<sessionhash>/F/<md5>/<original filename>`, and the MessagingStyle notification carries `uri=content://im.vector.app.mx-sdk.fileprovider/downloads/...`, so SystemUI loads the image too. **m.video / m.audio / m.file**: notification text only ("Video." / "Audio" / "File"); no media file is fetched. |
| foreground (room list visible) | same as background | same as background |
| background, realtime **60 s** (app default delay) | nothing within 70 s in one run (the alarm is inexact; dumpsys showed `window=+45s`) | — |
| background, battery mode (app default), 60 s | one run: delivered and the image downloaded about 29 s after send | same as above, but later |
| stopped (`am force-stop`) | **nothing** within 90 s: no process, no alarms (package `stopped=true`), and no FCM in this build | none until the user launches Element |
| stranger (mallory invite) | invite synced (the INVITES section shows it on the next app open), but **no notification** was posted in any run, and nothing was downloaded | none (the media event is not visible before join) |

Further observations:
- `sender_thumbnail=True` made no pre-interaction difference. The m.image notification still
  downloads the full file, and m.video still fetches nothing.
- Content-type confusion: an **MP4 declared as `image/jpeg`** (sent as m.image) is downloaded
  before any interaction as `media_<x>.mp4.jpg`, and its URI is placed in the notification. SystemUI
  therefore attempts to decode an MP4 as an image. A JPEG declared `application/pdf` (m.file) is not fetched.
- Glide disk cache (`cache/image_manager_disk_cache/*.0`): before interaction it holds only
  283x283 letter-avatar PNGs (no nonce). After open_item it holds two nonce-bearing JPEGs
  (timeline render + viewer).
- Element keeps its own log, `cache/logs/logs.0.txt`, with ms timestamps (sync requests,
  "Skipping notification update", Activity onCreate/onResume...). This is useful app-level
  investigator evidence.
- Other files touched by every sync: `files/<session>/disk_store.realm` (event store),
  `rustFlavor/matrix-sdk-crypto.sqlite3-wal`, `cache/im.vector.notifications.cache`,
  `files/ShortcutInfoCompatSaver_share_targets/` (avatar bitmap per notification),
  `no_backup/androidx.work.workdb`.
- Nothing is written to shared storage (/sdcard) or MediaStore by Element before or after open.

## set_app_state
- `foreground`: `am start` launcher component, BACK until `HomeActivity` (room list) is focused.
- `background`: as foreground, then HOME. The process stays alive. In realtime mode the
  `GuardAndroidService` foreground service ("Listening for notifications") runs, together with
  an `AlarmSyncBroadcastReceiver` alarm every `sync_delay_s`.
- `stopped`: `am force-stop`, then verified (`pidof` is empty). Nothing is delivered until a launch.
- **The base implementation does not work for this APK.** `monkey -p im.vector.app` does not
  start Element, because its launcher entry is an activity-alias
  (`im.vector.application.features.Alias`). MatrixChannel overrides set_app_state to use
  `am start -n <resolved component>`.

## open_item
1. `date +%s%N; am start -n <launcher>` in one shell call. **This launch is t_int.** Opening the
   room already makes Element render and download timeline media, so the first touch of the app
   is the conservative interaction time.
2. BACK to the room list. Then tap the alice row; for a stranger, first leave all other mallory
   rooms through a separate rx nio session, open INVITES and tap ACCEPT, which opens the room.
3. Find the item by its content-desc/filename and tap it (timestamped). The image/video viewer
   is `VectorAttachmentViewerActivity`.
`witnessed=True` only if the focused window changed at step 1 to an Element window and
`RoomDetailActivity` was focused before the media tap. `detail.steps` records every action with its
REALTIME and the focus before/after; `detail.t_media_tap_realtime_ns` is the media tap itself.

## Integration notes
- **agent-device / UiAutomation conflict.** Only one UiAutomation client may be registered. While a T3
  agent-device snapshot session is open on the device, `uiautomator dump` crashes ("UiAutomationService
  already registered") and every UI step fails. Close that session first (`agent-device close`).
- UI dumps go to `/data/local/tmp/pc2_ui.xml`, never /sdcard (which would pollute shared-storage evidence).
- An "Unable to verify this device" alert sometimes covers the top 450 px of Element.
  `_clear_alert` swipes it away, and settings rows are only tapped below y=450.
- setup_receiver takes about 60 s on a fresh install (login + initial sync) and a few seconds when already logged in.
- Each stranger send creates a room; `cleanup_stranger_rooms()` (called by setup_receiver and open_item) has rx leave them.
