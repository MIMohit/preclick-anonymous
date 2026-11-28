# Investigator-plane predicates (pc2/observe/parsers.py)

Every `Observation` is derived from an artifact in `artifacts/` and carries the artifact's own
timestamp. If an artifact has no time, nothing is emitted. Parsers never read `reference/`,
`witness.json`, `ledger.json`, `noise.json` or the trial nonce. `item_hint` is set only when
the artifact itself contains a `pc[0-9a-z]{8}` string (file name, MediaStore name or path,
log message). `pc2.corpus` file names carry no nonce, so binding normally needs
`artifact_path` (content) or `device_path` / `media_id` joins.

Time cutoff: rows older than `anchor_pre.realtime_ns - lookback_s` (default 5 s) are dropped,
with a 1 s grace for second-resolution sources. Without `anchor_pre.json` the cutoff falls back
to `collect_meta.t_start_realtime_ns`, and if that is missing there is no cutoff.

## Clock domains and resolution (measured on emulator-5554, Android 15, kernel 6.6, HZ=250)

| source | field | domain | t_res_ns | notes |
|---|---|---|---|---|
| fs (shared), appdata (private) | toybox `stat` %y mtime / %z ctime | FS (REALTIME-derived) | 4 000 000 | Printed with 9 digits, but the values sit on a 4 ms grid (`.640000045`, `.776000333`). The kernel stamps inodes with the coarse tick clock (`ktime_get_coarse_real_ts64`, 1/HZ). Printed with a local UTC offset, which the parser converts to UTC epoch ns. toybox calls `%z` "creation time" but it prints st_ctime. Birth time (crtime) is not exposed by toybox. |
| mediastore | `date_added` | REALTIME | 1 000 000 000 | Seconds. `generation_added` / `generation_modified` are a monotone counter with no time (kept in detail for ordering). `date_modified` is the file mtime in seconds, not an index time. |
| logcat | `-v epoch -v usec` | REALTIME | 1 000 | The time the line was written, by the logging process's pid/uid. |
| notification | `mCreationTimeMs` | REALTIME | 1 000 000 | `stats.posttimeElapsedMs` (BOOTTIME ms) is kept in detail as a second domain. |
| usagestats | `time="YYYY-MM-DD HH:MM:SS"` | REALTIME | 1 000 000 000 | Local time without an offset. The parser applies `collect_meta.tz_offset` (wrong across a DST change). |

## Stage predicates

**DELIVERED** (`fs`, `appdata`, stage DELIVERED)
A regular file under shared storage (`/storage/emulated/0`, minus `Android/data` and
`Android/obb` for the `stock` profile) or under a `private_paths` root (`fullfs` only).
It must be a media file (by extension, or by magic bytes of the pulled copy), not classified
as a derivative or app-UI image (see "THUMBNAIL vs DELIVERED" below), and have
max(mtime, ctime) ≥ cutoff.
- t_raw = mtime if mtime ≥ cutoff and mtime ≤ ctime (the file was written on the device);
  otherwise ctime. `adb push` and some downloaders preserve the sender's mtime, while
  userspace cannot set ctime. Note that ctime is the last inode change, so it is ≥ arrival.
  `detail.t_field` says which field was used. `artifact_path` points at the pulled copy
  under `artifacts/files/` when it was pulled (cap 20 MB, 400 files).

**INDEXED** (`mediastore`)
A MediaStore row with `date_added` ≥ cutoff in images, video, audio, or files with an
image/video/audio MIME or media extension. One row per `_id`. t_raw = date_added (1 s).
`detail.media_id` and `device_path=_data` allow joins with fs and thumbnails.

**INDEXED** (`logcat`)
`PickerSyncController: Saving next page token: <ms>|<media_id>` (MediaProvider, uid of
the MediaProvider module). It is logged when the photo-picker sync picks up new rows, and
binds to a MediaStore `_id` (`detail.media_id`). Seen on this build after every scan in
the validation runs.

**INDEXED / METADATA, re-index** (`mediastore`, `detail.reindexed`, `detail.time_unknown`)
A file re-written at a path that still has a MediaStore row (main1: decoys re-pushed under a
file name an earlier trial had used) is not inserted again: MediaProvider updates the row,
keeps the old `date_added` and bumps `generation_modified`. The parser emits INDEXED (and
METADATA if width/height/duration are set) for such a row when
- `date_added` < cutoff, and its file in `fs_shared.txt` has ctime ≥ cutoff (written in the
  window), and
- `generation_modified` > G_start, where G_start is the highest generation (added or modified)
  of the old rows whose files are untouched in the window (ctime < cutoff). Every generation
  above G_start was assigned inside the window. Without such rows, nothing is emitted.

No artifact records when the re-index happened (`date_modified` is the file mtime, which
`adb push` and downloaders copy from the source; main1 pc3bmt76um: three decoys pushed at
906/910/930 s all have `date_modified`=905 s, the host-side generation time). So these rows
carry `detail.time_unknown=true`, `clock_domain=FS` and t_raw = the file's ctime, which is
only a lower bound kept for ordering (`detail.t_raw_is="lower_bound:fs_ctime"`). The detector
never takes an event time from a time-unknown observation while a timed one exists, and an
event built only from them is flagged `time_unknown`. The scorer matches such detections on
presence only (TP or FP, never a time miss), counts them in `per_stage[s].tp_presence` /
units `presence_only`, and keeps them out of timestamp-error and pre/post accuracy.

**METADATA** (`mediastore`)
The same row as INDEXED with width&height > 0 or duration > 0, meaning the scanner
extracted format metadata. Metadata extraction has no timestamp of its own, so t_raw =
date_added, at 1 s resolution.

**THUMBNAIL vs DELIVERED for derived files** (`fs`, `appdata`; `pc2/observe/derivative.py`)
A pulled media file is a THUMBNAIL only if it is a downscaled or re-encoded derivative. A
byte-identical or same-dimension copy of the original is DELIVERED (to that app's storage).
The investigator does not know the nonce, so the "original" is any other pulled image that
looks the same (pHash distance ≤ 8, aspect ratio within 5 %), excluding peers that sit in
derivative locations themselves. The checks run in this order:
1. Per-app UI rule (`app_ui`): not a media item, so no Observation.
2. Byte-identical to a peer original: copy, so DELIVERED.
3. Different media kind than the original (a JPEG frame of an MP4): derivative.
4. Fewer pixels than the original: derivative. Same or more: copy.
5. Otherwise, per-app path rules (`APP_RULES`), then the generic thumbnail-path regex
   (`/.thumbnails/`, `thumbnails/`, `.Thumbs/`, `image_manager_disk_cache/`, `glide*/`,
   `thumbs/`, `thumb*.{jpg,png,webp,tmp}`, `preview(s)/`).
6. Anything else is DELIVERED (`copy_verdict=unknown`). A plain `cache/` directory alone no
   longer implies THUMBNAIL.

`detail.copy_verdict` / `copy_reason` / `width` / `height` record the decision.

Per-app path heuristics (`derivative.APP_RULES`):

| app | path | verdict |
|---|---|---|
| Element `im.vector.app` | `cache/downloads/<session>/F/<md5>/<filename>` | copy, i.e. the full original download (verified: byte-identical to the sent JPEG, 472×839) |
| Element | `cache/image_manager_disk_cache/<key>.0` | derivative (Glide). In the matrix pilot these were 283×283 avatars that bind to no item |
| Element | `files/ShortcutInfoCompatSaver_share_targets/…_bitmaps/<uuid>` | app_ui (room-avatar shortcut icons, never items; no Observation) |
| any | `/.thumbnails/<_id>.jpg` | derivative (MediaProvider) |

MediaProvider thumbnails live at `/storage/emulated/0/{Pictures,Movies,Music}/.thumbnails/<_id>.jpg`.
The bucket follows the media type, not the source folder. They are written as
`thumb<random>.tmp` and then renamed. `detail.media_id` is set for `<_id>.jpg`, and
`artifact_path` points to the pulled copy so the detector can bind by content.

**THUMBNAIL** (`logcat`)
`MetadataRetrieverClient: failed to extract an album art` (mediaserver),
`MediaMetadataRetrieverJNI: getEmbeddedPicture…` / `…getFrameAtTime…` (the calling app).
These are attempts at thumbnail/album-art extraction, and a failed album-art attempt still
parsed the container. There is no media id, so binding needs time and process.

**DECODER_INIT** (`logcat`)
`CCodec: allocate(<component>)` and `CCodec: Created component [<component>]`, written by
the process hosting MediaCodec (mediaserver for MediaMetadataRetriever, or the app).
`detail.component` is e.g. `c2.android.avc.decoder`.

**DECODED** (`logcat`)
`CCodecBuffers: [<component>#N:…Output] updating image-data`. The output buffer format is
set once the decoder reports the first frame's output format. This is weaker evidence than
the frame itself, and it exists for video decoders only.

**PARSED** / **DECODED** (`logcat`, Skia/BitmapFactory/ImageDecoder/Glide)
Patterns for `skia`, `BitmapFactory`, `ImageDecoder` diagnostics and Glide `DecodeJob` /
`Engine` lines. On this build, benign images produced none of these during the scan or
thumbnail generation. Skia is silent on success, and Glide logs only with verbose logging.
The rules stay in place for apps that do log.

**NOTIFIED** (`notification`)
A `NotificationRecord` in `dumpsys notification --noredact` with `android.picture`
(Bitmap/Icon), a non-null `android.pictureIcon`, `android.largeIcon`, or a MessagingStyle
message (`android.messages`) whose `uri=content://…` has `type=image/…` (`has_picture=true`,
`picture_source="messages_uri"`; Element and Conversations post pictures this way and set
`android.largeIcon=null`). t_raw = `mCreationTimeMs`; a record created before the cutoff but
re-posted inside the window (Conversations appends a new message to the conversation's
record) uses `mUpdateTimeMs` (`detail.t_field`). Only records still present at collection
time are visible, so dismissed or cancelled notifications are lost. Detail: package, key,
template, title, picture dimensions, posttimeElapsedMs, message_uris.

**DECODED by SystemUI** (`notification`, `detail.render_context="notification"`)
For every MessagingStyle image message (message time ≥ cutoff) SystemUI opens the content
URI and decodes the image to render the notification (the reference sees these decodes as
SystemUI `via_provider` events). One DECODED Observation per URI: process/package
`com.android.systemui`, t_raw = the record's post time (`mCreationTimeMs`, or `mUpdateTimeMs`
for a message newer than the record's creation), with `t_res_ns` = 1 s: SystemUI inflates the
notification asynchronously after the post, so the render lies in [post, post + 1 s] and the
detector centres the window (main1 references: decode 0.43–0.81 s after the post, 8 trials).
Without this, the post time preceded a HEIF item's HEVC DECODER_INIT and the stage-order check
voided both (pceue7iq8t, pcxw2suqwz).
`device_path` = the app-private file behind the provider URI:

| provider URI | app-private path |
|---|---|
| `content://im.vector.app.mx-sdk.fileprovider/downloads/<rest>` | `/data/data/im.vector.app/cache/<rest>` |
| `content://eu.siacs.conversations.files/attachments/<f>` | `/data/data/eu.siacs.conversations/files/attachments/<f>` |

Both were checked against the `fs_private.txt` listings. The binder's path join attaches the
observation to the pulled download (fullfs). In the stock profile the private file is not
listed, so the observation stays unbound (never time-guessed). Video/audio messages are not
rendered as pictures and produce no DECODED.

**NOTIFIED** (`usagestats`)
A `NOTIFICATION_INTERRUPTION` event (package, channel), deduplicated across the dump's
sections. It survives dismissal but has no picture information
(`detail.picture_unknown=true`), at 1 s resolution.

## Not emitted (no honest predicate on this build)
- PARSED for anything, and DECODED for still images apart from the SystemUI notification
  render above. Skia, BitmapFactory and ImageDecoder write no log line on success, so the
  investigator-visible traces of an image decode are a derived THUMBNAIL file and a
  MessagingStyle picture. The detector can INFER PARSED (see "Detector inference" below), but
  no parser emits it.
- `MediaProvider: Open with lower FS for <path>. Uid: N` names the path, but it is an
  access, not a stage.
- `MediaProvider: Begin Intent { act=…MEDIA_SCANNER_SCAN_FILE … }` is a scan request with a
  redacted path, so it proves neither which file nor that indexing happened.

## Detector inference (pc2/correlate/detect.py, not a parser predicate)
**PARSED, inferred** (`detect(..., infer_parsed=True)`, the default; ablation dimension
`infer_parsed` in `pc2.analysis`). For an item with no direct PARSED event, a PARSED event is
added when the detector has, for that item, (a) a MediaStore METADATA event (the row has
width/height/duration, which the scanner gets only by parsing the container; rule
`metadata_mediastore`) or (b) a DECODED event (decoding needs parsing first; rule `decoded`).
Only non-abstaining supporting events count. Time = the earliest supporting event (time-unknown
supports only if nothing else), `sources=("inferred",)`, `label="INFERRED"` (never
CORROBORATED), `detail.inferred=true`, `detail.inference_rules`, `detail.time_rule`. It runs
after the contradiction checks, so it never flags other stages. A direct PARSED event, when
present, is kept and gets `detail.inference_also`. Reports keep direct and inferred PARSED
apart (`summary.json: parsed_direct_vs_inferred`, units column `inferred`).

# Reference stage definitions (scorer ground truth, `ref-stages-v2`)

Implemented in `pc2/observe/reference.py` (`assign_stages`). They apply to live tracing and to
offline `python -m pc2.observe.reparse runs/<run_id>`. One RefEvent can support several
stages. `RefEvent.stage` holds the primary one, by priority THUMBNAIL > DECODED >
DECODER_INIT > METADATA > INDEXED > DELIVERED > PARSED. `detail["stages"]` holds the full
list. A scorer keyed on `(item, stage)` must expand `detail["stages"]` (helper:
`reference.expand_stages`). All times are CLOCK_BOOTTIME ns (`trace_clock=boot`, ns via
the raw-mode zip; Perfetto slices are BOOTTIME ns).

**Item binding (conservative, v2.1 after the matrix pilot).** An open or rename is bound to an item through the content of the pulled
file (`pc2.corpus.decode`), trying every shared-storage view of the path (`/sdcard`,
`/storage/emulated/0`, `/data/media/0`). If that fails, a `pc[0-9a-z]{8}` nonce in the file
name is used. Temp files renamed into place inherit the target's item (needs the renameat
kprobe). A uprobe or slice is bound only through real **read** opens (not O_PATH stat-opens, not
creates), in this order:
1. **in_slice**: the item read-opened by the same tid inside the slice (slices only).
2. **same_pid**: the most recent item read open by the same pid within 5 s.
3. **cross_pid**: only for fd-receiving media daemons (mediaserver, media.extractor,
   media.swcodec, codec HALs), and only if exactly **one** item was read-opened by any pid in
   the window **and** no competing non-item media read lies in it. Competing reads are a
   system sound under `/system|product|system_ext|vendor/media/` (now inside the kprobe
   filter) or a media file resolving to no nonce. Otherwise the event gets
   `attribution=cross_pid_refused`, `ambiguous=true`, the candidates listed, and **no item**.
4. **via_provider**: apps only. A read open by a **binder thread of another process** (a
   content provider or FileProvider `openFile`) at most 1 s earlier. When the app is SystemUI,
   `detail.render_context="notification"`: SystemUI decoding a notification picture handed
   over by the messenger's FileProvider. Its decodes are reference DECODED events (by SystemUI,
   `platform_app`), while NOTIFIED itself stays reference-unavailable.

Then a **media-kind check per burst** applies. A burst is the media daemons' work with gaps
≤ 1 s across daemons, or one app thread with gaps ≤ 10 ms. If any event in a burst implies a
media kind (Vorbis/Opus/AAC/AVC codecs, OGG/MP4/MP3 extractor init, PNG/JPEG header, ...)
that is incompatible with the item's file kind (magic bytes of the pulled file), every event
of that burst loses that item (`attribution=rejected_kind`, `rejected_by`). Extractor
*sniffers* and format-agnostic entry points imply no kind.

Matrix pilot (Element, JPEG): about 0.44 s after Element touched the JPEG, the notification
sound (OGG/Vorbis in mediaserver + media.swcodec) had been bound to the JPEG via cross_pid.
Those 150 codec events are now `rejected_kind` (by `ext_ogg_init`) or `cross_pid_refused`.
Regression test: `tests/pc2/test_matrix_binding.py`, real-derived fixture
`tests/pc2/fixtures/matrix_real`.

| stage | definition |
|---|---|
| DELIVERED | The **first** create/write open (O_CREAT, O_WRONLY or O_RDWR; O_PATH excluded) or rename-into-place of a file whose content resolves to the item, by any process (adbd `sync svc` for drop, the app for messengers), when that file is a **copy** of the item (`derivative.classify`: byte-identical or same dimensions as the trial's own original in `.media/` / `.noise/`, or per-app path rules). A temp file (`.part`) renamed into place counts from its first create. t = that open. |
| INDEXED | The **earliest** MediaProvider-process event bound to the item during a scan. That is one of: a Perfetto scan slice (`Scanner.*`, `MediaService.handle[...]`) bound to the item; a MediaProvider METADATA probe; or a MediaProvider read open of the item lying inside a scan slice of that item. Without Perfetto, any MediaProvider read open not in a thumbnail context counts. |
| METADATA | A header/metadata parse probe (`jpeg_read_header`, `png_read_info`, the Skia `*_make` / `read_header`, `bitmapfactory_dodecode`, `exif_data_load`, `ext_mp4_readmeta`, `ext_mp3_ctor`, the ogg/mkv/wav/flac/aac init/ctor probes, `smr_setdatasource`, `smr_parsemetadata`, `jni_mmr_setdatasourcefd`) running in MediaProvider, mediaserver or media.extractor. With Perfetto scan slices for the item, the probe must lie inside one (±5 ms). Without them, it must not be in a thumbnail context, i.e. no THUMBNAIL/DECODED event of the same item within the next 3 s and not inside a thumbnail slice. ExifInterface is Java and not probed. |
| PARSED | **Any** container/header parse in any process: every catalogue probe with stage PARSED (including extractor sniffers, `sk_codec_make`, `makeExtractor`, JNI entry points) plus every METADATA event, plus Perfetto `decodeFileDescriptor` / `decodeStream` / `extract*` slices. |
| DECODER_INIT | Catalogue DECODER_INIT probes (Codec2 `onInit`/`initDecoder`, `CCodec::allocate`, `MediaCodec::init`, `FrameDecoder::init`, `HeifDecoderImpl::init`). |
| DECODED | Catalogue DECODED probes (Skia `onGetPixels`, `jpeg_start_decompress`, `ImageDecoder::decode`, Codec2 `process`, `HeifDecoderImpl::decode`) and Perfetto `decodeBitmap` slices. |
| THUMBNAIL | Catalogue THUMBNAIL probes (`getFrameAtTime`, `extractFrame`, album art, `findThumbnailSample`, ...). Also Perfetto slices named `ensure/create/load/get/generate/extractThumbnail`, `ThumbnailUtils`, `getFrameAtTime`, `getEmbeddedPicture`; `MP.query [.../thumbnails]` and launcher `TaskThumbnailView` slices do NOT count. Also a create/write open (or rename) of a file whose content resolves to the item and that `derivative.classify` calls a **derivative** (downscaled, different kind, or thumbnail path). A create there whose content cannot be resolved (MediaProvider's `thumb*.tmp`, Glide `*.tmp`) is bound to the item that the **same thread** decoded within ±2 s, provided that decode was bound by an open of that same thread and is unambiguous (`item_method=decode_then_write`), **and** the written file checks out (v2.2, see below). |
| frame extraction | Video frame/thumbnail extraction (`smr_getframeattime`, `jni_mmr_getframeattime`, `framedecoder_extract`, `ext_mp4_thumbsample`, `ext_mkv_findthumbs`, `smr_getimageatindex`, `jni_mmr_thumbimage`, and `getFrameAtTime`/`extractFrame` slices) initialises a decoder and decodes a frame. Such an event carries THUMBNAIL **+ DECODER_INIT** if a codec-init probe (`c2_*_oninit/initdec`, `ccodec_allocate`, `mediacodec_init`, `framedecoder_init`, `heif_decoder_init`) bound to the same item fires within [−50 ms, +1 s], **+ DECODED** if a decode probe (`c2_*_process`, `heif_decoder_decode`) does (`detail.frame_burst` names them). |
| NOTIFIED | **No independent reference**: nothing is emitted, and `reference/meta.json` has `reference_unavailable: ["NOTIFIED"]`. |

**v2.2 changes after the second main1 audit** (regression tests `tests/pc2/test_main1_audit2.py`,
real-derived fixture `tests/pc2/fixtures/main1_real2`):
- *decode_then_write verification (R1).* The final file (rename target of the `.tmp`, or the
  name without `.tmp`) is looked up among the pulled copies. If the copy decodes to the item
  (`pc2.corpus.decode`) or matches the trial's own original of that item by pHash (full frame or
  centre crop, distance ≤ 10), the binding stays (`dtw_verified=true`, `dtw_check=decode|phash`).
  If the copy exists but decodes to nothing or to another item and does not look like the
  original, the binding is dropped (`attribution=dtw_rejected`, `dtw_rejected_item`). If there is
  no copy, the binding stays, flagged `dtw_verified=false`, `dtw_check=no_pulled_copy`. main1:
  Element Glide avatars in pcs4yq611w (2), pchy3sfew1 (1) and pc7l9jwriv (2, bound to an item of
  an earlier trial) were dropped. `meta.post_hoc.decode_then_write` counts the outcomes.
- *Request split of daemon bursts (R2).* A new daemon burst also starts at a request entry
  (`extsvc_make_extractor`, `smr_setdatasource`) that follows > 50 ms of daemon silence. In main1
  pc6icknhvw the notification sound's own makeExtractor + OGG init came 268 ms after
  Conversations' video frame extraction, and the merged burst made `ext_ogg_init` reject the
  whole extraction (framedecoder/c2_avc probes lost the mp4 item).
- *Goldfish codecs (R4, coverage gap in recorded data).* The emulator's hardware-backed video
  decoders `c2.goldfish.h264.decoder` / `c2.goldfish.vp9.decoder` run in
  `android.hardware.media.c2@1.0-service-goldfish` (`u:r:mediacodec:s0`), whose libraries
  (`/vendor/lib64/libcodec2_goldfish_*.so`) were not in the catalogue. main1 logcat shows 4
  goldfish h264 lines (allocate + created; pcgda6otu0, pcoan8rudp) and a goldfish vp9 allocation (pcyfegaii5):
  those decodes have **no DECODER_INIT/DECODED reference events** in the recorded data, so
  reference truth for them is missing (a detector DECODER_INIT for them scores FP, e.g.
  pcgda6otu0). This cannot be fixed retroactively. The catalogue now has `c2_gf{avc,hevc,vp9,
  vp8}_{oninit,initdec,process}`; `load_probes` rebuilds probes.json when the catalogue has
  entries the cached file lacks, and an entry whose library/symbol is missing stays
  `resolved=false` and is never registered. `c2.android.aac.decoder` is NOT a gap: it is the
  APEX soft decoder (`c2_aac_*`, media.swcodec), and it fired in both trials that used it
  (pcgda6otu0: 162 `c2_aac_process` hits; pcoan8rudp: 623).
- *Decoys pushed before the trace started (R3).* The noise generator starts before the tracer,
  and its first push can land during tracer setup. main1 pc740luiv1: decoy pcz1lugrzy's push
  completed 0.106 s before `t_start_boot_ns`; the first traced line (MediaProvider reading the
  file, flags 0x280000/0x20000, no O_CREAT) is 0.048 s before t_start; adbd's create-open is not
  in `trace_raw.txt`. Not a binding/filter bug: the event is outside the trace. The scorer
  treats a decoy DELIVERED unit with no reference truth whose push completed before
  t_start + 0.5 s as `out_of_ref_window` (score.py `EARLY_PUSH_SLACK_NS`). 5 decoys in
  main1_snapshot1 are affected. (Harness fix for future runs, not applied while main1 runs:
  start the tracer before the noise generator.)

Known approximations:
- With an `open` interaction, retriever parses triggered by an app's metadata service (e.g.
  `com.google.android.apps.photos:mediametadataservice`) also satisfy METADATA when no scan
  slice exists for that item.
- App-side same_pid binding uses a 5 s window. A different thread of the same app decoding
  its own assets within that window could be misbound. `open_same_tid=false` marks these
  events.
- `renameat` (do_renameat2, kernel `struct filename` → `+0(+0(%xN)):string`) registered and
  fired on the device in the matrix pilot (Element `.jpg.part` → `.jpg`). Runs recorded
  before it was added have no rename events.
