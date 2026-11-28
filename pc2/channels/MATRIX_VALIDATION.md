# Matrix channel: live validation (real observations)

Device: emulator-5554 (preclick_rx1, Android 15 arm64 userdebug, rooted). Element Classic
1.6.62 F-Droid. Synapse 1.166.0 (remote, SSH tunnel). Unencrypted rooms. configure():
Background Sync Mode = Optimized for real time, delay 5 s, battery-optimisation exempt.
No sender thumbnails. Date: 2026-11-25.

## 1. `pc2/channels/test_matrix_live.py` (app_state=background, 20 s, no interaction)
Command: `.venv/bin/python -m pc2.channels.test_matrix_live --device emulator-5554`.
Alice sent JPEG, MP4 (H.264) and OGG/Opus, then mallory sent a JPEG (stranger, new room + invite).
Media came from `pc2.corpus.generate` with one nonce per item. Each new file was pulled
and passed to `pc2.corpus.decode`.
Note: the `/data/media/0/pc2_ui.xml` line after open_item came from the channel's own
uiautomator dump at that time. It is now written to /data/local/tmp instead.

Run dir: `runs/_tmp/matrix/validation_20261125_123759`  device `emulator-5554`  Element 1.6.62  window 20.0 s
Process before/after window: pid 28594 / 28594
configure(): sync=FDROID_BACKGROUND_SYNC_MODE_FOR_REALTIME delay=5s exempt=True

| item | event_id | server_ts | notification (sender/text/type/uri) |
|---|---|---|---|
| alice_jpeg | `$SuEuV3qTflVwm…` | 1795588712485 | alice / Image. / image/ / content://im.vector.app.mx-sdk.fileprovider/downloads/downloads/729f69ace826365ec6ed109a4b308d9b/F/bbeec34f753765978345e13ea5545e27/media_91e11952.jpg |
| alice_mp4 | `$1fXAm2zh3lNH0…` | 1795588714703 | alice / Video. / - / - |
| alice_opus | `$oBDcxcXT1odLc…` | 1795588716237 | alice / Audio / - / - |
| mallory_jpeg | `$S2FucP2cLeXBi…` | 1795588718013 | none |

Stranger (mallory) notifications: none

New files during the pre-interaction window (find -newer marker):

| path | size mtime | decoded nonce -> item |
|---|---|---|
| `/data/data/im.vector.app/cache/downloads/729f69ace826365ec6ed109a4b308d9b/F/bbeec34f753765978345e13ea5545e27/media_91e11952.jpg` | 22325 1795588712 2026-11-25 12:38:32.744002359 +0600 | pch0jfzgxh -> alice_jpeg |
| `/data/data/im.vector.app/cache/im.vector.notifications.cache` | 3416 1795588719 2026-11-25 12:38:39.900002363 +0600 | None -> None |
| `/data/data/im.vector.app/cache/image_manager_disk_cache/4674b66f95f848e2dfcc3909f572407e92289ad1c9bf14ac0de9bf48d7ebd7e2.0` | 2847 1795588719 2026-11-25 12:38:39.828002363 +0600 | None -> None |
| `/data/data/im.vector.app/cache/image_manager_disk_cache/58d80f62acb1f949fb873ac67f06264a92e5b9948b3bd82c85b1deddf0a62263.0` | 2847 1795588714 2026-11-25 12:38:34.388002360 +0600 | None -> None |
| `/data/data/im.vector.app/cache/image_manager_disk_cache/be264e33983a0bf48f37784f9dbae095897a7f4f6c96488d141ca9f8c204efff.0` | 2847 1795588712 2026-11-25 12:38:32.280002359 +0600 | None -> None |
| `/data/data/im.vector.app/cache/image_manager_disk_cache/journal` | 17776 1795588719 2026-11-25 12:38:39.828002363 +0600 | None -> None |
| `/data/data/im.vector.app/cache/logs/logs.0.txt` | 62989 1795588736 2026-11-25 12:38:56.916002371 +0600 | None -> None |
| `/data/data/im.vector.app/files/729f69ace826365ec6ed109a4b308d9b/disk_store.realm` | 270336 1795588736 2026-11-25 12:38:56.924002371 +0600 | None -> None |
| `/data/data/im.vector.app/files/729f69ace826365ec6ed109a4b308d9b/disk_store.realm.lock` | 1456 1795588712 2026-11-25 12:38:32.200002359 +0600 | None -> None |
| `/data/data/im.vector.app/files/729f69ace826365ec6ed109a4b308d9b/rustFlavor/matrix-sdk-crypto.sqlite3-shm` | 32768 1795588712 2026-11-25 12:38:32.136002359 +0600 | None -> None |
| `/data/data/im.vector.app/files/729f69ace826365ec6ed109a4b308d9b/rustFlavor/matrix-sdk-crypto.sqlite3-wal` | 605672 1795588736 2026-11-25 12:38:56.856002371 +0600 | None -> None |
| `/data/data/im.vector.app/files/ShortcutInfoCompatSaver_share_targets/ShortcutInfoCompatSaver_share_targets_bitmaps/2ef5559b-a4f6-4334-bfa6-c41317fc6934` | 9269 1795588719 2026-11-25 12:38:39.828002363 +0600 | None -> None |
| `/data/data/im.vector.app/files/ShortcutInfoCompatSaver_share_targets/targets.xml` | 583 1795588719 2026-11-25 12:38:39.828002363 +0600 | None -> None |
| `/data/data/im.vector.app/files/matrix-sdk-auth.realm.lock` | 1456 1795588730 2026-11-25 12:38:50.576002368 +0600 | None -> None |
| `/data/data/im.vector.app/files/matrix-sdk-auth.realm.management/access_control.control.mx` | 1 1795588730 2026-11-25 12:38:50.572002368 +0600 | None -> None |
| `/data/data/im.vector.app/files/matrix-sdk-auth.realm.management/access_control.versions.mx` | 1 1795588730 2026-11-25 12:38:50.572002368 +0600 | None -> None |
| `/data/data/im.vector.app/files/matrix-sdk-auth.realm.management/access_control.write.mx` | 1 1795588730 2026-11-25 12:38:50.572002368 +0600 | None -> None |

open_item: witnessed=True t_int=1795588739992590331
```
{
 "steps": [
  {
   "action": "launch",
   "t_realtime_ns": 1795588739992590331,
   "focus_before": "com.google.android.apps.nexuslauncher/com.google.android.apps.nexuslauncher.NexusLauncherActivity",
   "focus_after": "im.vector.app/im.vector.app.features.home.HomeActivity"
  },
  {
   "action": "tap_room",
   "t_realtime_ns": 1795588751647083586,
   "focus_after": "im.vector.app/im.vector.app.features.home.room.detail.RoomDetailActivity"
  },
  {
   "action": "tap_media",
   "t_realtime_ns": 1795588756883478172,
   "focus_before": "im.vector.app/im.vector.app.features.home.room.detail.RoomDetailActivity",
   "focus_after": "im.vector.app/im.vector.app.features.media.VectorAttachmentViewerActivity",
   "focus_changed": true
  }
 ],
 "t_media_tap_realtime_ns": 1795588756883478172
}
```
New files after open_item:
- `/data/data/im.vector.app/cache/image_manager_disk_cache/10ed23ff07a75716ff4457eb52807facc5740f5a8283548d4f7e81446a4bf3f5.0`
- `/data/data/im.vector.app/cache/image_manager_disk_cache/2c2131207604dff26de991894f8dac882e0d66f335dbfe4aba22ff5552cd758a.0`
- `/data/data/im.vector.app/cache/image_manager_disk_cache/626ba64319068166af00a2cf1d0d7288d0a0fa0c6c1ec1947e7715a451238836.0`
- `/data/data/im.vector.app/cache/image_manager_disk_cache/c1b323b67cafc82ca448f71ae3105b2722bdecf3fa5f18e3c3852f4f81a26fd9.0`
- `/data/data/im.vector.app/cache/image_manager_disk_cache/d43f95b82f3e6eabdbca6364fb1baa41791002ffaa9983ac0de674f6fb8240a5.0`
- `/data/data/im.vector.app/files/ShortcutInfoCompatSaver_share_targets/ShortcutInfoCompatSaver_share_targets_bitmaps/cb8ab2f1-ff6b-40da-a9aa-27e52477257f`
- `/data/media/0/pc2_ui.xml`

retract(alice_mp4): {'supported': True, 'ok': True, 'redaction_event_id': '$EVdFqsSdNvuX1I-V8qXfItweJR-Hpdf7iJmCGk6RpJQ', 'wall_ns': 1795588764209044000, 'error': None}

Glide entries written after open_item (pulled and decoded separately): `10ed23ff…` and
`626ba643…` are JPEGs that decode to the alice_jpeg nonce (timeline render + viewer); the
other three are 283x283 letter-avatar PNGs (no nonce). All 3 Glide entries written during
the pre-interaction window are letter-avatar PNGs.

### Reading
- **alice JPEG (m.image)**: fetched before any interaction. The full original file is at
  `cache/downloads/<session>/F/<md5>/media_91e11952.jpg` (decodes to the nonce), written
  about 0.3 s after send. The notification (MessagingStyle) names it:
  `uri=content://im.vector.app.mx-sdk.fileprovider/.../media_91e11952.jpg, type=image/`.
- **alice MP4 (m.video)**: notification "Video." only. No media file was fetched.
- **alice OGG/Opus (m.audio)**: notification "Audio" only. No media file was fetched.
- **mallory JPEG (stranger invite)**: no notification and no file. Element synced the invite
  (on the next open the room list showed "INVITES 1"), but the media event is not visible
  before join.
- Shared storage / MediaStore: Element wrote nothing there.
- open_item: witnessed=True (launcher -> HomeActivity, then RoomDetailActivity, then
  VectorAttachmentViewerActivity on the media tap). retract: redaction accepted by the server.

## 2. Exploratory probes (same device, `runs/_tmp/matrix/probe*.py`)
| condition | observation |
|---|---|
| background, realtime 5 s, JPEG | notification + full JPEG in cache/downloads at t+1.2 s |
| background, realtime 5 s, MP4 / OGG | notification at t+0.1-0.2 s, text only, no download |
| foreground (room list), JPEG / MP4 | same as background (notification posted; JPEG downloaded, MP4 not) |
| background, realtime **60 s** (app default delay), JPEG | nothing within 70 s. dumpsys alarm: `AlarmSyncBroadcastReceiver ... window=+45s`, already 39 s overdue |
| background, **battery** mode (app default), JPEG | one run: notification + download about 29 s after send |
| **stopped** (force-stop), JPEG | nothing within 90 s; `pidof` empty and `stopped=true` throughout |
| sender_thumbnail=True, MP4 / JPEG | no difference: MP4 still not fetched (thumbnail not fetched either); JPEG full file fetched |
| as_document JPEG (m.file) | notification "File", no download |
| **MP4 declared image/jpeg** (m.image) | downloaded pre-interaction as `media_<x>.mp4.jpg`. Its content URI is placed in the notification, so SystemUI is handed an MP4 to decode as an image |
| JPEG declared application/pdf (m.file) | notification "File", no download |

## 3. Integrated runner pilot
Plan `runs/matrix_pilot/plan.jsonl` (3 trials: jpeg, mp4_h264, ogg_opus; condition pre,
background, contact, noise low, window 20 s).
`.venv/bin/python -m pc2.runner.run_plan --plan runs/matrix_pilot/plan.jsonl --device emulator-5554`

| trial | fmt | status.ok | duration | ref events | nonce-bound ref events | observations (fullfs) |
|---|---|---|---|---|---|---|
| pc7d7o2h60 | jpeg | True | 41.7 s | 1092 | 175 | 12 |
| pclwh4mcen | mp4_h264 | True | 39.7 s | 798 | 0 | 9 |
| pcff2hgd59 | ogg_opus | True | 39.1 s | 861 | 0 | 6 |

JPEG trial, reference plane: Element (`DefaultDispatch` thread) opens `…/media_c6218f8d.jpg.part`
and renames it to `.jpg`. Then Element's binder thread `binder:28594_7` opens the file 9 times;
this is the FileProvider serving the notification image to SystemUI. The appdata parser saw the
file in cache/downloads. **Caveat for the observe owner**: the same trial also has 1
`ext_ogg_init`, `mediacodec_init` (NPDecoder) and 49 `c2_vorbis_process` events with
`item=pc7d7o2h60` via `attribution: cross_pid`, about 0.44 s after the JPEG open. That is almost
certainly the **notification sound** (OGG/Vorbis played by mediaserver), not the JPEG: a
cross-process mis-attribution in the reference binding.
The parser also labels the cache/downloads file stage THUMBNAIL, but it is the full original file.

The first pilot attempt failed in setup_receiver: Element resumed into the attachment viewer
left open by the validation run, and is_logged_in() treated that as "not logged in". I fixed it
(any Element window other than onboarding counts as logged in, then BACK to the room list) and
re-ran; all 3 trials were ok.
