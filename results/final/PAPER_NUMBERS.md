# PreClick v2 -- paper numbers

The 29 headline numbers for abstract / introduction / contributions (generated 2026-11-27 10:52; full list with context in FINDINGS.md).

1. main1 (Android 15): 618 completed trials (E1 320, E2 60, E3 60, E4 70, E5 36, E6 24, E7 48); 0 trial dirs without ok status excluded; held-out = 573 trials (45 calibration trials removed). a16 (Android 16): 202 trials.  
   source: `data/attack_surface_trials.csv`
2. com.android.systemui (SystemUI; SELinux platform_app, uid class app [10178], seccomp filter, isolated=False) ran stages PARSED,DECODER_INIT,DECODED on the attacker item before interaction in 50 trials (channels matrix,xmpp; formats gif_anim,heif,jpeg,jpeg_large,png,webp,webp_anim). Blast radius: platform-signed SystemUI (platform_app): privileged platform permissions, all apps' notification contents, status bar / lock-screen UI.  
   source: `tables/A1_who_parses.tex; data/who_parses_full.csv`
3. com.google.android.providers.media.module (MediaProvider; SELinux mediaprovider_app, uid class app [10203], seccomp filter, isolated=False) ran stages INDEXED,METADATA,PARSED,DECODER_INIT,DECODED on the attacker item before interaction in 30 trials (channels drop_scan; formats gif_anim,heif,jpeg,mp3,mp4_h264,ogg_opus,png,webm_vp9,webp,webp_anim). Blast radius: MediaProvider (mediaprovider_app): all shared-storage media and the MediaStore DB.  
   source: `tables/A1_who_parses.tex; data/who_parses_full.csv`
4. No pre-interaction parse of an attacker item ran in an isolated process (uid class isolated / app_zygote / sdk_sandbox). Distinct processes that parsed/decoded attacker items pre-interaction: 9.  
   source: `tables/A1_who_parses.tex`
5. sender=stranger (E1): pre-interaction DELIVERED / PARSED per channel: matrix 0/40 (0%) / 0/40 (0%); xmpp 0/80 (0%) / 0/80 (0%); email 20/40 (50%) / 0/40 (0%).  
   source: `tables/A3_factor_rates.tex`
6. app_state=stopped (E1): pre-interaction DELIVERED / PARSED per channel: matrix 0/40 (0%) / 0/40 (0%); xmpp 2/80 (2%) / 2/80 (2%); email 0/40 (0%) / 0/40 (0%).  
   source: `tables/A3_factor_rates.tex`
7. Messenger E1 trials (matrix/xmpp/email, all factor levels): attacker media was parsed before any interaction in 30/320 (9%) [7, 13]. In 28/30 (93%) [79, 98] of those a process OTHER than the receiving app parsed it (SystemUI in 22/30 (73%) [56, 86]); in 12/30 (40%) [25, 58] ONLY processes outside the receiving app parsed it.  
   source: `data/attack_surface_processes.csv; tables/A1_who_parses.tex`
8. Default-like configuration (E1, contact, background, auto-download on) email: pre-interaction DELIVERED 20/20 (100%) [84, 100], PARSED 0/20 (0%) [0, 16], DECODED 0/20 (0%) [0, 16]; formats parsed: none.  
   source: `data/attack_surface_trials.csv`
9. Default-like configuration (E1, contact, background, auto-download on) matrix: pre-interaction DELIVERED 12/20 (60%) [39, 78], PARSED 12/20 (60%) [39, 78], DECODED 12/20 (60%) [39, 78]; formats parsed: gif_anim,heif,jpeg,png,webp,webp_anim.  
   source: `data/attack_surface_trials.csv`
10. Default-like configuration (E1, contact, background, auto-download on) xmpp: pre-interaction DELIVERED 16/20 (80%) [58, 92], PARSED 16/20 (80%) [58, 92], DECODED 11/20 (55%) [34, 74]; formats parsed: gif_anim,heif,jpeg,mp3,mp4_h264,ogg_opus,png,webm_vp9,webp,webp_anim.  
   source: `data/attack_surface_trials.csv`
11. email (Delta Chat) with the smallest download limit (160 KiB = 163840 B, the 'auto-download off' level): 6/6 trials with files ABOVE the limit (277-942 KiB) were still fully delivered before interaction (reference DELIVERED = content-verified copy written by the app).  
   source: `tables/B1_E7_size_threshold.tex; data/attack_surface_processes.csv`
12. E10: 20 channel x format cells compared (A15 n=60, A16 n=60 trials); 7 cells differ in a stage rate or the parsing-process set: drop/jpeg: INDEXED; drop_scan/jpeg: DECODED; drop_scan/png: DECODED; drop_scan/heif: DECODER_INIT, THUMBNAIL; drop_scan/gif_anim: DECODED; drop_scan/mp4_h264: proc:com.google.android.apps.photos; drop_scan/webm_vp9: proc:media.extractor,mediaserver.  
   source: `tables/B4_E10_cross_build.tex; data/E10_cross_build_full.csv`
13. xmpp/contact (n 20 | 20): DELIVERED 16/20 | 20/20, PARSED 16/20 | 20/20, DECODED 11/20 | 15/20; differs: DELIVERED, PARSED, DECODER_INIT, DECODED.  
   source: `tables/B5_E10b_cross_build_messengers.tex`
14. email/contact (n 20 | 20): DELIVERED 20/20 | 20/20, PARSED 0/20 | 3/20, DECODED 0/20 | 3/20; differs: PARSED, DECODER_INIT, DECODED, proc:com.b44t.messenger,media.extractor,media.swcodec,mediaserver.  
   source: `tables/B5_E10b_cross_build_messengers.tex`
15. held-out/fullfs (n=573 trials, 10952 scored units): precision 0.97 [0.97, 0.98], recall 0.90 [0.89, 0.91], F1 0.93, specificity 0.98 [0.98, 0.98]; attribution 952/952; median |timestamp error| 143.6 ms (p95 458 ms).  
   source: `tables/C1_detector_overall.tex`
16. held-out/stock (n=573 trials, 10953 scored units): precision 0.97 [0.96, 0.97], recall 0.82 [0.81, 0.83], F1 0.89, specificity 0.98 [0.98, 0.98]; attribution 665/665; median |timestamp error| 158.4 ms (p95 457 ms).  
   source: `tables/C1_detector_overall.tex`
17. held-out fullfs DECODED: P 0.84 [0.74, 0.91], R 0.18 [0.14, 0.22] (TP 58, FP 11, FN 270, TN 1239).  
   source: `tables/C2_per_stage_heldout.tex`
18. held-out fullfs PARSED: P 0.97 [0.95, 0.98], R 0.91 [0.89, 0.92] (TP 1007, FP 35, FN 102, TN 451).  
   source: `tables/C2_per_stage_heldout.tex`
19. held-out fullfs PARSED, inferred: 1042 detections, 1007 TP, 35 FP (precision 0.97), share of the 1109 reference PARSED units recovered 0.91; 84 reference PARSED units had no detection.  
   source: `tables/C3_parsed_direct_vs_inferred.tex`
20. Timestamp error, FS clock (held-out fullfs, n=1174 matched events in 474 trials): median |error| 5.9 ms [5.3, 6.4], p95 229 ms, median signed 1.3 ms.  
   source: `tables/C4_timestamp_error_by_clock.tex`
21. Timestamp error, REALTIME clock (held-out fullfs, n=2977 matched events in 445 trials): median |error| 222.8 ms [208.6, 243.3], p95 463 ms, median signed 6.0 ms.  
   source: `tables/C4_timestamp_error_by_clock.tex`
22. held-out/fullfs: pre/post-interaction classification of matched detections in E3 open trials correct in 546/546 (100%) [99, 100]; process attribution correct in 952/952 (100%) [100, 100] of matched detections that name a process.  
   source: `tables/C5_prepost_attribution.tex`
23. Negatives all/fullfs (nothing sent, n=70 trials): false alarm for the (never-sent) trial item in 0/70 (0%) [0, 5] trials; trials with any FP unit incl. decoys 4/70 (6%) [2, 14]; 102 unbound detections.  
   source: `tables/C7_negatives.tex`
24. Source ablation (all trials): full detector F1 0.93; removing fs costs the most (F1 0.14, delta -0.793); leave-one-out deltas: -logcat -0.005, -mediastore -0.491, -fs -0.793, -appdata -0.043, -notification -0.009, -usagestats +0.000.  
   source: `tables/C9_ablations.tex; figs/fig_ablations.pdf`
25. Calibration (trial-grouped 5-fold CV, n=5402 candidate events, base rate 0.85): naive-Bayes reliabilities Brier 0.098 / ECE 0.005 vs count rule n/(n+1) Brier 0.238 / ECE 0.322.  
   source: `tables/C11_calibration.tex; figs/fig_reliability.pdf`
26. E9 jpeg.scan_ms: median 1029.7 ms (events off) vs 1033.1 ms (on), difference 3.4 ms, 95% CI [-37.8, 45.5] (+0.3%), n=30 pairs.  
   source: `tables/D1_E9_overhead.tex`
27. E9 behaviour change (stage outcomes on vs off, Fisher exact): none; jpeg.INDEXED 30/30 vs 30/30, jpeg.METADATA 30/30 vs 30/30, jpeg.THUMBNAIL 30/30 vs 30/30, mp4.INDEXED 30/30 vs 30/30, mp4.METADATA 30/30 vs 30/30, mp4.THUMBNAIL 30/30 vs 30/30, mp4.DECODER_INIT 30/30 vs 30/30.  
   source: `tables/D1_E9_outcomes.csv`
28. rx1 (202 trials, 229 ALEAPP rows): recall preclick_fullfs 0.89 (P 0.99), preclick_stock 0.82 (P 0.99), aleapp 0.00 (P --). ALEAPP saw the end-of-run state; PreClick collected per trial.  
   source: `tables/D6_baseline_aleapp.tex`
29. rx3 (416 trials, 717 ALEAPP rows): recall preclick_fullfs 0.90 (P 0.96), preclick_stock 0.82 (P 0.96), aleapp 0.00 (P --). ALEAPP saw the end-of-run state; PreClick collected per trial.  
   source: `tables/D6_baseline_aleapp.tex`
