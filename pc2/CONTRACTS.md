# PreClick v2: component contracts

Every parallel worker codes against this file. If you must change a contract, write the
change at the bottom under "Change log" with your component name and the reason.

Python: `.venv/bin/python` (all deps already installed). Device access: `pc2.common.device.Device`
only. Data model: `pc2.common.schema`. adb: `~/Library/Android/sdk/platform-tools/adb`.

## Devices (one owner each during the build phase; never touch another worker's device)
| serial | AVD | build owner |
|---|---|---|
| emulator-5554 | preclick_rx1 (Android 15 arm64, userdebug, google_apis) | observe (reference + artifacts) |
| emulator-5556 | preclick_rx2 | channels/matrix |
| emulator-5558 | preclick_rx3 | channels/xmpp + email |

Host is reachable from the emulator at `10.0.2.2`. Docker Desktop is running on the host.

## Run directory layout (written by the runner; read by detector / scorer)
```
runs/<run_id>/<trial_id>/
  spec.json            TrialSpec
  anchor_pre.json      ClockAnchor before send;  anchor_post.json after collection
  ledger.json          SendReceipt  (sender side; SCORER ONLY)
  witness.json         interaction witness: input events + focus changes + InteractionRecord (SCORER ONLY)
  reference/           kernel/perfetto raw + ref_events.jsonl (RefEvent)    (SCORER ONLY)
  artifacts/           investigator-visible raw artifacts (logcat, mediastore, fs listings,
                       pulled files, dumpsys notification, usagestats)       (DETECTOR INPUT)
  observations.jsonl   Observation rows parsed from artifacts/ (DETECTOR INPUT)
  detected.jsonl       DetectedEvent rows (detector output)
```
The detector must read ONLY `artifacts/`, `observations.jsonl`, `anchor_*.json`, `spec.json`
fields `{trial_id? NO}`: the detector must NOT know the trial nonce or whether the trial is
negative. It receives only the artifacts and anchors. The scorer joins detector output with
ledger/witness/reference.

## Interfaces

### pc2.corpus (owner: core)
- `generate(nonce: str, fmt: str, out_dir: str, filename: str|None=None) -> str` writes a benign,
  well-formed file of format `fmt` carrying `nonce` both visually (block code robust to 32px
  thumbnails / re-encoding) and in metadata where the format has metadata. Returns path.
- `decode(path: str) -> str|None` recovers the nonce from the file or from ANY derived artifact
  (thumbnail, re-encoded copy, video frame). `decode_meta(path)` metadata-only; `decode_visual(path)`.
- `FORMATS: dict[str, dict]` format registry (ext, mime, category).
- `phash(path) -> str|None` perceptual hash (for investigator-realistic binding).

### pc2.channels.base.Channel (owners: channels/*)
```
name: str; packages: list[str]
setup_receiver(dev) -> None                       # idempotent: install, login, permissions
configure(dev, *, auto_download, notif_preview) -> dict   # returns the settings actually applied
set_app_state(dev, state)                         # foreground | background | stopped
send(path, *, trial_id, sender="contact", as_document=False, declared_mime=None) -> SendReceipt
retract(receipt) -> dict                          # delete-for-everyone / redaction, if supported
open_item(dev, receipt) -> InteractionRecord      # explicit interaction via UI automation
private_paths() -> list[str]                      # app-private dirs worth collecting (fullfs)
```
UI automation is allowed on the receiver ONLY in setup_receiver/configure/set_app_state/open_item.
During a pre-interaction window nothing may touch the receiver UI.

### pc2.observe (owner: observe)
- `reference.ReferenceTracer(dev).start(trial_dir)` / `.stop() -> list[RefEvent]`; writes
  `reference/`. Kernel ftrace instance with trace_clock=boot: kprobe on openat (path), uprobes on
  parser entry points that resolve on this build, process exec/fork, plus a process snapshot
  (pid, uid, SELinux label, name, seccomp, isolated). Post-hoc: pull opened candidate files and
  resolve `RefEvent.item` with `pc2.corpus.decode`.
- `witness.Witness(dev).start(trial_dir)` / `.stop() -> dict`.
- `artifacts.collect(dev, trial_dir, packages, private_paths, profile="fullfs")` writes `artifacts/`.
- `parsers.parse(trial_dir, profile) -> list[Observation]` writes `observations.jsonl`.
- `security.context(dev, pids) -> dict` per process: uid, label, seccomp, isolated, binary, libs.

### pc2.correlate (owner: core)
- `detect(trial_dirs_or_obs, anchors, *, sources, binding, confidence, clock, contradictions,
   reliabilities=None) -> list[DetectedEvent]`
- `score(detected, ref_events, ledger, witness, spec, tol_ns) -> dict`
- `calibrate(train_trials) -> reliabilities`

## Change log

- 2026-11-25 (core, main1 audit round 2): `detect(..., infer_parsed=True)` adds INFERRED PARSED
  events (sources `("inferred",)`, `detail.inferred`); ablation dimension `infer_parsed`.
  Observation convention: `detail.time_unknown=True` marks evidence without a usable time
  (t_raw is only a lower bound); detections built only from such evidence carry
  `detail.time_unknown` and `score()` matches them on presence only (`tp_presence`,
  units `presence_only`). Units also carry `inferred`. `score()` excludes early-pushed decoys'
  DELIVERED units without truth as `out_of_ref_window`. New `pc2.runner.reprocess`.
