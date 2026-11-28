# Verification of suspicious-looking results (2026-11-25, after final.py run)

## V1. Attribution accuracy = 100% (952/952): verified, but report the breakdown
Instrumented `attribution_ok` over all main1 trials (which rule decided each match):
- 728 matches by **uid only**: all INDEXED/THUMBNAIL units attributed to MediaProvider, uids
  10203 (rx1) / 10188 (rx3) / 10159. These are **app-specific** uids (u0_aXXX), not shared system
  uids, so the match is specific, but it is structurally determined (INDEXED is always done by
  MediaProvider, and the detector reads the row's owner).
- 319 matches by **process/package name**: DELIVERED by the receiving app (Delta Chat 104,
  Conversations 67, Element 44), PARSED/DECODED by SystemUI (50+50), THUMBNAIL by Element (4).
  These are the non-trivial attributions, and they are 100% correct as well.
- 0 failures.
Paper: report attribution accuracy split into "structural (MediaProvider indexing)" and
"non-trivial (app / SystemUI)" rather than a single 100%.

## V2. Delta Chat downloads attachments above its download limit: verified (app behaviour, not harness)
- Device config (dc.db `config` table, pulled read-only from emulator-5558): `download_limit=163840`
  (160 KiB). It was written with the app force-stopped (`EmailChannel._set_core_config`), so the core
  loads it on start; the same mechanism demonstrably applied `force_encryption=0`.
- All 183 messages in the DB have `download_state=0` (fully downloaded).
- Delta Chat's own debug log in E7 trial pc3g0jx10p (jpeg_large, auto_download=False):
  ```
  src/imap.rs:666: "<msgid>@pc2.test" is not a post-message.
  src/imap.rs:747: available_post_msgs: 0, download_later: 1.
  src/download.rs:197: Downloading message INBOX/162 fully...
  src/mimeparser.rs:1573: added blobfile: "$BLOBDIR/....jpg"
  ```
- Interpretation: Delta Chat 2.69.0 applies the size limit through its pre-/post-message scheme
  (large attachments split by a Delta Chat sender). A plain MIME email from an ordinary client, which is
  what an attacker would send, is "not a post-message" and is downloaded **fully regardless of the
  limit**. The user-facing auto-download limit therefore offers no protection against non-Delta senders.
  Scope: measured on Delta Chat 2.69.0 against our GreenMail server; the decision is client-side
  (log above), so it does not depend on server capabilities.

## V3. ALEAPP recall 0.00: correct, reflects what ALEAPP extracts
ALEAPP rows fall in 90/202 rx1 trial windows, but all of them are notification-history rows (NOTIFIED,
reference-unavailable) plus MediaStore rows for files that no longer exist. It has no parser for
Element's cache/downloads, so there is no scoreable stage evidence. Report it as coverage (NOTIFIED
present for N items), not as a P/R competitor.

## V4. E8 usagestats "disappears" at +24h: a dumpsys window limit, not deletion (2026-11-26)
surv_matrix: usagestats evidence present for 7/8 items at every checkpoint up to `reboot`, 0/8 at +24h
(retaken at 24.0 h device time). `dumpsys usagestats` (our stock and fullfs collector) prints only
"Last 24 hour events" by *wall clock*. The on-disk daily file (/data/system_ce/0/usagestats/daily/1795545219882,
dumped with `dumpsys usagestats file 0 daily <ts>`) still holds Element NOTIFICATION_INTERRUPTION events
throughout the delivery window (1795611035897–1795612059263 ms). Paper: report usagestats at +24h as
"not visible to the standard dumpsys query; still on disk (root / full-FS extraction)", not as erased.
Applies equally to the rx3 runs. Separately: the first surv_matrix +24h reading (19:22) waited wall time
and was only ~21 h device time (3.25 h host sleep); it is kept as survival/+24h_superseded_device21h and
excluded; the wait is now device-elapsed (commit b042dca).
