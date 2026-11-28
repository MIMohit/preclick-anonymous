# main1 plan amendments

## A1 (2026-11-25 ~14:05), before any xmpp/email trial had run
- **Why:** the email receiver (Delta Chat 2.69.0) has no "never auto-download" setting; its
  smallest limit is 160 KiB, larger than every standard corpus file. The v1 design's email
  `auto_download=False` E1 block (115 trials) would therefore have measured nothing.
- **Change:**
  1. email gets a single auto-download level in E1 (like matrix, whose app has no such setting);
  2. new experiment **E7 (size threshold)** for xmpp and email: formats {jpeg, jpeg_large,
     mp4_h264, mp4_large} x auto-download {on, off} x 3 reps, background, contact; one block per
     setting level. `jpeg_large`/`mp4_large` (~0.9-1.1 MB, camera-sized) were added to the corpus.
  3. xmpp/email specs regenerated with seed 20261126; matrix/drop/drop_scan specs are byte-identical
     to v1 (trial ids unchanged).
- **Files:** v1 = plan.v1.frozen.jsonl (sha256 d96b93b3...), v2 = plan.v2.frozen.jsonl
  (sha256 9cfd0023...), plan.jsonl = v2. Totals: v1 662 -> v2 618 trials.

## H1 harness hygiene fix (2026-11-25 ~16:20), not a design change
- **Bug:** `run_trial` never called `NoiseGenerator.cleanup_device()` and the drop channel never removed
  its deliveries, so decoys accumulated in shared storage (~420 files on rx1, ~340 on rx3), and a
  re-run trial re-pushed identically named decoys (same seed) onto stale MediaStore rows, making
  indexing invisible (found by the real-data audit: all 41 INDEXED FNs in snapshot 1).
- **Fix:** fresh decoy seed per attempt (recorded in status.json `noise_seed`); after evidence
  collection, decoys and drop deliveries are purged together with their MediaStore rows
  (`purge_shared`); drop also purges a stale same-named file before sending.
- **Data handling:** both devices were purged; the 31 trials that were re-runs (stale decoys) were
  moved to runs/main1_stale and re-run under the fix. Trials completed between 13:45 and 16:20 ran
  with an accumulating decoy library; library size is not a design factor, but trial order /
  library size is checked as a covariate in the analysis.
