# PreClick: artifact for "Before You Tap"

This repository is the anonymised artifact for the ASIACCS 2027 submission *Before You Tap:
Measuring the Pre-Interaction Media Attack Surface of Android Messaging and the Evidence It
Leaves*. It contains the measurement system, the frozen trial plans, the per-trial evidence of
every run the paper reports, and the analysis that regenerates every number, table and figure.

PreClick sends benign media with a per-trial fingerprint through real messaging channels
(Matrix/Element, XMPP/Conversations, email/Delta Chat) to Android receivers that nobody touches.
A kernel-trace reference plane records which process parses each item before the first
witnessed interaction, and in which security context. A blind detector reconstructs the same
events from what a forensic examiner could extract, and a scorer compares the two.

## Layout

| Path | Contents |
|---|---|
| `pc2/corpus/` | corpus generator and fingerprint encoder/decoder (visual block code, FSK audio, metadata); robustness check |
| `pc2/channels/` | channel drivers (Matrix, XMPP, email, shared-storage drop) and server deployment scripts |
| `pc2/servers/` | loopback-only deployment of Synapse, Prosody and GreenMail on a separate host (`remote.sh`), service wrapper (`svc.sh`) |
| `pc2/observe/` | reference plane (ftrace kprobe, parser uprobes resolved per build, atrace), security snapshots, interaction witness, artifact collection and parsers, E11 harness (`validate_provider.py`) |
| `pc2/correlate/` | blind detector (binding, clock mapping, evidence fusion, calibration) and scorer |
| `pc2/runner/` | trial runner, frozen-plan execution, survival (E8) and overhead (E9) runners, extraction |
| `pc2/analysis/` | analysis pipeline (`final.py`), statistics, ALEAPP baseline, E11 analysis (`e11.py`) |
| `pc2/CONTRACTS.md` | data model and run-directory layout shared by all components |
| `tests/` | test suite (138 tests), including the detector-isolation tests |
| `plans/` | frozen trial plans with the documented amendment, calibration set, device and environment manifests |
| `data/runs/` | per-trial evidence of every reported run, as split `.tar.zst` archives (see below) |
| `results/final/` | analysis output: per-trial CSVs, tables, `PAPER_NUMBERS.md`, `FINDINGS.md`, `VERIFICATION.md`, cached ablations |
| `figures/` | script that builds the paper's figures from `results/final/`, and the resulting PDFs |

## Experiments and data

| Paper | Run archive(s) in `data/runs/` | Trials |
|---|---|---|
| E1–E7 (Android 15 main study) | `main1` | 618 |
| E10 (Android 16, shared storage and negatives) | `a16` | 64 |
| E10b (Android 16, messengers) | `a16m` | 138 |
| E8 evidence survival | `surv_matrix`, `surv_xmpp`, `surv_xmpp_autooff`, `surv_email` | 4 runs |
| E9 observer overhead | `e9_overhead` | 120 |
| E11 reference validation | `e11_provider_main` | 96 |

Each trial directory follows `pc2/CONTRACTS.md`: `spec.json`, clock anchors, sender ledger,
interaction witness, `reference/` (kernel and atrace events, process and security snapshots,
pulled files), `artifacts/` (investigator-visible evidence), `observations.jsonl` and
`detected.jsonl`.

## Reproducing the analysis (no device needed)

Tested with Python 3.12 on macOS (arm64).

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
bash data/unpack.sh                 # reassembles and extracts data/runs/* into runs/ (~10 GB)
python -m pytest -q tests           # 138 tests
python -m pc2.analysis.final --out results/final   # regenerates every number and table
python -m pc2.analysis.e11 runs/e11_provider/main  # E11 (Table 3)
python figures/make_figs.py         # regenerates the figures from results/final/
```

`results/final/` is already populated, so `figures/make_figs.py` and the tests run without
unpacking the data. `final.py` caches its expensive steps (ablations, tolerance sweep,
calibration cross-validation) under `results/final/cache/`; pass `--force` to recompute them.

## Running new trials (device needed)

The reference plane needs an Android `userdebug` build with ftrace and uprobes. We used the
public Android emulator images (Android 15 `AE3A.240806.043` and Android 16
`BE2A.250530.026.F3`, arm64, `google_apis`). Clients: Element 1.6.62 (F-Droid build),
Conversations 2.21.4 and Delta Chat 2.69.0; we do not redistribute their APKs.

The chat servers run in resource-capped containers bound to the loopback interface of a
separate host, reached through an SSH tunnel:

```sh
export PC2_REMOTE=user@your-server-host
bash pc2/servers/remote.sh deploy    # after creating keys and certificates, see runs/_servers/README.md
bash pc2/servers/remote.sh up
bash pc2/servers/remote.sh tunnel    # forwards the server ports to 127.0.0.1 (10.0.2.2 from the emulator)
```

Test accounts and their passwords are fixed in the channel modules and server scripts; they are
valid only on these throwaway loopback servers.

## What is not included

- Server secrets, signing keys, TLS keys, databases, session tokens and other server state.
- The two end-of-study full-file-system images of the emulators' `/data` partitions (about 1 GB
  each). The ALEAPP baseline uses only ALEAPP's parsed output of these images, which is included
  (`runs/main1/extraction/*_fullfs_aleapp/observations_aleapp.jsonl`).
- Trial attempts that the runner discarded and re-ran, pilot runs, and runs invalidated by the
  host-sleep guard (the paper reports these counts).
- Third-party binaries (client APKs, ALEAPP).
