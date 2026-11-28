# E-mail channel (Delta Chat): live validation (emulator-5558)

Run: `.venv/bin/python -m pc2.channels.test_email_live --extra` (2026-11-25 13:44, after the emulator
was restarted with host-GPU rendering; raw results in `runs/_tmp/xmpp_email/email_validation/results.json`),
plus the runner pilot `runs/email_pilot/`. All values below were observed on the device.

## Setup

| item | value |
|---|---|
| server | GreenMail 2.1.2 (container pc2-mail, remote lab host) SMTP 3025 / IMAP 3143, plain, no TLS, via the SSH tunnel (127.0.0.1 on the Mac, 10.0.2.2 on the emulator) |
| receiver app | Delta Chat **2.69.0**, F-Droid package **`com.b44t.messenger`** (versionCode 7612, arm64-v8a). `chat.delta` is the Play Store id, not on F-Droid |
| profile | Welcome > "Create new profile" > name `rx` > "Use other server" > **"Use classic email as relay"** > address/password, More options: IMAP `rx@pc2.test` @ 10.0.2.2:3143 security **Off**, SMTP 10.0.2.2:3025 security **Off**, "Enforce Encryption for All Relays" **off**. Then the app's background-connection dialog (Continue, Allow = battery-optimisation exemption) |
| sender | Python smtplib, normal MIME mail as from a non-Delta MUA: multipart/mixed, text/plain "see attachment" + the file (base64, filename, `Content-Disposition: inline`, or `attachment` when `as_document`). No Autocrypt, no PGP |
| contact | alice@pc2.test: a bootstrap mail from alice was **accepted** in the UI ("ACCEPT" in the contact-request bar) during setup, so her chat is a normal chat (`chats.blocked=0`) |
| stranger | mallory@pc2.test: never accepted, her chat stays a **contact request** (`chats.blocked=2`, "Request" badge) |

Delta Chat did NOT need a fallback to K-9/Thunderbird: it works with a local plain-text IMAP/SMTP server.

## Real settings found

* **"Enforce Encryption for All Relays"** (relay login screen; core config `force_encryption`).
  Default ON for a classic-email profile. Observed with it ON: the plain e-mail is fetched over IMAP
  ("1 mails read from INBOX", contact alice added to the contacts table) and then **silently dropped**:
  no message row, no chat, no blob file, no notification. It must be OFF for this channel; setup turns
  the switch off in the UI and `configure` re-asserts `force_encryption=0`.
* **Settings > Chats & Media > "Auto-Download Messages"** (pref key `auto_download`, core config
  `download_limit`): All = 0 (default), 160 KiB, 640 KiB, 5 MiB, 25 MiB. **There is no "never" option.**
  `configure(auto_download=True)` -> 0 (All); `False` -> 163840 (160 KiB), the most restrictive real value.
  Observed with 160 KiB: a 40 KB JPEG from the contact was still fully downloaded within 20 s. So for
  the current corpus sizes (14 to 75 KB) auto_download=False does not change behaviour on this channel.
* **Settings > Notifications > "Show"** (`pref_notification_privacy`: all = "Name and message",
  contact = "Name only", none = "No name or message"). notif_preview True -> all, False -> contact.
  The OS lock-screen setting is also applied, as for XMPP.

## Pre-interaction window (app in background, 20 s, no UI interaction)

| item | sender | received (DB row) | auto-downloaded pre-interaction | where | nonce decoded from the pulled blob |
|---|---|---|---|---|---|
| JPEG (25 588 B) | alice (contact) | yes, < 1 s | **yes** | `/data/data/com.b44t.messenger/files/accounts/<uuid>/dc.db-blobs/<hash>.jpg` | yes |
| MP4 H.264 (62 196 B) | alice | yes, ~1 s | **yes** | `.../dc.db-blobs/<hash>.mp4` | yes |
| Ogg/Opus (18 343 B) | alice | yes, ~2 s | **yes** | `.../dc.db-blobs/<hash>.ogg` | yes |
| JPEG (33 005 B) | mallory (stranger) | yes, ~3 s (contact-request chat) | **yes** (requests are downloaded too) | `.../dc.db-blobs/<hash>.jpg` | yes |

(timing = 1 s polling of the app DB after the four sends; the mails are sent one after the other)

* Blobs are byte-identical copies under a hash name; the original filename is in `msgs.param` (`v=`).
* For JPEGs Delta stores `w=`/`h=` in `msgs.param` pre-interaction (the app read the image header).
  For MP4 no dimensions are stored pre-interaction; after the chat was opened Delta wrote
  `<hash>.mp4-preview.jpg` (a video thumbnail, 8.7 to 14 KB) into the blob dir and added `w=`/`h=`.
  So the video thumbnail is a **post-interaction** artifact on this app.
* New files during the window: only the four blobs plus `dc.db-wal`/`dc.db-shm`. Nothing under `/sdcard`.

Notifications (`dumpsys notification --noredact`) pre-interaction:
* alice: MessagingStyle notification, messages "📷 file – see attachment", "🎥 file – see attachment",
  "🎵 media_<..>.ogg – file – see attachment" (subject + body, file name for audio). **No content:// URI,
  no picture**: Delta does not hand the media to SystemUI (unlike Conversations).
* mallory (contact request): **no notification at all**, although the file was downloaded.
* group summary "New messages" and the foreground-service notification "Background connection enabled".

Runner pilot reference plane (`runs/email_pilot/`, no interaction): events resolved to the trial nonce:
JPEG 55 (52 in `com.b44t.messenger`), MP4 9 (6 in the app), Ogg 318 (202 `/system/bin/mediaserver`,
102 `.vorbis.decoder`, 9 `mediaextractor`, i.e. the audio was decoded by the media framework before any interaction).

## Interaction and retraction

* `open_item`: launches the app (t_int = REALTIME just before `am start`), taps the sender's row in the chat list, waits
  for the message list, taps the newest `conversation_thumbnail_image`. Observed: RoutingActivity ->
  ConversationActivity -> **MediaPreviewActivity** (in-app viewer), `tap_witnessed=True`, for both the
  contact chat and the stranger's contact-request chat (opening a request chat does not accept it).
  Opening the app also created WebView cache/profile files under `/data/data/com.b44t.messenger/{cache,app_webview}`.
* `retract`: a sender cannot recall an e-mail. Implemented as server-side deletion from rx's INBOX via
  IMAP (`UID STORE +FLAGS \Deleted` + `EXPUNGE`, found by Message-ID). Observed: the server copy was
  deleted (UID found and expunged), **Delta Chat kept the message and the blob** (row unchanged, `hidden=0`,
  file still 62 196 B). Returned as `supported: True, sender_recall: False`.

## App states (extra probes)

* **background**: fetched via IMAP IDLE, ~1 to 3 s from SMTP submission to the DB row + blob. One early
  delivery (right after the app had started) took ~60 s.
* **stopped** (`am force-stop`): nothing fetched while stopped (no push for a classic-email profile).
  After relaunch: downloaded 4.8 s after the relaunch command (10.8 s in the first run).
* **auto_download=False** (160 KiB): 40 KB JPEG still downloaded (see above).

## Runner pilot (`runs/email_pilot/`, 3 trials jpeg / mp4_h264 / ogg_opus, pre, background, contact)

All three `status.json` ok (41.5 s, 41.3 s, 40.6 s). Observations (fullfs) 5 / 16 / 8, reference
events 941 / 1688 / 933. Each trial has an `appdata` DELIVERED observation for the blob under `dc.db-blobs/`.

## Limitations / notes

* The stranger condition on e-mail = contact request (Delta's own model); it still downloads the blob.
* `as_document` only changes Content-Disposition; Delta shows the item by MIME type either way (not
  separately validated). `declared_mime` sets the MIME part's Content-Type (Delta stores it as `m=`).
* Under heavy emulator load the app hit ANR dialogs; the UI helper presses "Wait" automatically.
* Reading the core DB as root (`sqlite3` on `dc.db`, WAL mode) is done only by `probe_item`
  (validation) and `configure`/`setup_receiver` (app force-stopped before writes, then ownership and SELinux labels restored).
