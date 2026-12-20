# Results - Neuro-heuristic EDR detection (mini version)

All numbers below are produced by `src/s02..s13` on Kaggle (plus `src/s14_soc_stats.py` locally) and assembled by `src/make_report.py`
(raw CSVs: `results/results_table.csv`, `outputs/05_models/`). Seed 42 everywhere.

## Key findings (numbers computed from the tables below)
P1 = 5-fold CV grouped by recording, P2 = grouped by ATT&CK technique, both repeated with 5 split seeds.
1. **Learned rule weights beat fixed severities.** P1 F1 / PR-AUC: A (Sigma, fixed severity) 0.587 / 0.556; R (same rule hits, learned weights, LogReg) 0.740 / 0.618; R > A in 5/5 repeats (mean dF1 +0.153). Permutation test over recordings (split seed 42): F1 p = 0.0008, PR-AUC p = 0.38 - the learned weights mainly fix the alert decision (which rule hits are worth an alert); the ranking gain is smaller.
2. **Hybrid D1 vs event model B with all training data: tied.** P1 F1 / PR-AUC: D1-LightGBM 0.878 / 0.900, B-LightGBM 0.877 / 0.901; D1 > B in 3/5 repeats (mean dF1 +0.002). P2 (unseen techniques): D1 0.814 / 0.846, B 0.794 / 0.831, D1 > B in 5/5 repeats (mean dF1 +0.020). D1 using only Sigma rules dated before each recording scores 0.893 / 0.906 in P1, so rules written after (possibly with) these recordings do not inflate the hybrid. Paired permutation test over recordings (split seed 42): D1 vs B p = 0.80 (PR-AUC), 0.38 (F1) - not significant. Where the rule features do matter is shown by the learning curve (finding on scarce data).
3. **Time-ordered splits: rank by PR-AUC.** D1-LightGBM PR-AUC 0.786 (2020-10 cut) and 0.820 (2021 cut) vs B-LightGBM 0.733 / 0.789 and A 0.562 / 0.561. F1 at a threshold chosen on older data is unstable (B-LightGBM 2020-10: F1 0.531).
4. **Renaming attacker binaries** (recorded test logs only): A F1 0.587 -> 0.454 when OriginalFileName is also renamed; D1-LightGBM 0.878 -> 0.819; B without process-name features 0.841 -> 0.835. Part of the rule and hybrid advantage comes from name-based signals.
5. **Security-log rules do not improve detection here**: A without them F1 0.596 (with: 0.587); D1-LightGBM without them 0.884 (with: 0.878); many Security events cannot be attached to a process window.
6. **Neural models (N, D2, D3) do not beat LightGBM here.** P1 F1 / PR-AUC: N 0.782 / 0.862, D2 0.826 / 0.860, D3 0.805 / 0.872 (D1-LightGBM 0.878 / 0.900). Context-dependent rule weights (D3) vs static ones (D2), F1: **mixed** (P1 2/5 repeats (mean dF1 -0.021), P2 4/5 repeats (mean dF1 +0.034)); ranking: P1 PR-AUC 4/5 (mean +0.013), P2 PR-AUC 2/5 (mean +0.000). D3 vs N (rules added to the encoder): P1 3/5 repeats (mean dF1 +0.023), P2 5/5 repeats (mean dF1 +0.052). Time cuts (one split each), PR-AUC: D3 0.663 / 0.808 vs D1-LightGBM 0.786 / 0.820. **The 3-model ensemble (introduced after the first run) improved ranking but not the threshold:** PR-AUC up in 5 of 6 system x protocol cells (P1/P2), mean F1 up in only 0; its threshold (median of the members' thresholds applied to the averaged score) sometimes misfires, e.g. D3 Neural encoder + context-dependent rule weights - 3-model ensemble by_recording split seed 42: F1 0.602 vs 0.837 for the single model. Neural F1 values are therefore threshold-limited; compare neural systems by PR-AUC. On the 2020-10 time cut D2 F1 went 0.266 -> 0.618.
7. **On OTRF, rule features matter most when labelled data is scarce (learning curve).** D1-LightGBM minus B-LightGBM, F1, P1: +0.098 (9/9 runs) with 10% of the training recordings, +0.039 (9/9 runs) with 20 %, +0.026 (8/9 runs) with 40 %, +0.000 (2/3 runs) with all; P2: +0.118 (9/9 runs) at 10% vs +0.022 (3/3 runs) with all. With 10% of the data the fixed rules (A, F1 0.587) beat the event model (B 0.551), and the hybrid beats both (0.649). (Runs within a fraction share test folds, so win counts are descriptive, not independent tests.) **On the second dataset (Splunk, stage 16) this pattern does not replicate:** D1 minus B, F1: -0.038 (4/9 runs) with 10% of the training groups vs +0.013 (2/3 runs) with all; there the fixed rules are weak (A F1 0.277, below B at every fraction), a likely reason why rule features give no head start there. The scarce-data benefit is therefore shown on OTRF only.
8. **Abstention works for the learned models, not for the rules (RQ2, stage 17).** Deferring the 5 % least certain windows to an analyst cuts the error on the remaining windows of D1-LightGBM from 1.60% to 0.42% (P1; P2 2.29% -> 0.87%); at 10 % deferred, false alarms fall from 55 to 4 and missed attack windows from 33 to 5, and 98.4% of attack windows are either alerted or sent to the analyst. Lowest error at 10 % deferred (P1): D1 Hybrid - event + rule features (LightGBM). Rule-only detectors cannot use abstention: their error stays near 2.1% (A) and 2.3% (R), because an attack that fires no rule gets the lowest score and looks certainly benign (R still misses 113 attack windows at 10 % deferred). Deferred windows (D1-LightGBM, 10 %) are mostly **ambiguous** - 49% of them are attacks vs 1.3% of the decided ones - and **enriched in novelty**: 14% have a process name never seen in training (decided: 2.5%). The conformal p-values are close to valid when recordings are held out (largest per-class error at alpha 0.05: 0.060) but not for unseen techniques (D1-LightGBM, malicious class: 0.082 at alpha 0.05), as expected when test attacks differ from the calibration attacks.
9. **Second dataset (Splunk attack_data, Atomic Red Team): learned rule weights again beat fixed severities, D1 is again at least as good as B; trained on Splunk, the LightGBM hybrid transfers to OTRF better than the event model.** Within Splunk (F1 / PR-AUC): fixed-severity rules A 0.277 / 0.235 (they fire on legitimate remote-administration automation), learned rule weights R-LightGBM 0.550 / 0.442 (better in 5/5 repeats); B-LightGBM 0.714 / 0.807, D1-LightGBM 0.728 / 0.833 (D1 > B in 4/5 repeats; without name features 0.748 vs 0.699, 5/5 repeats). Across datasets (one split each way): trained on OTRF, every system fails on Splunk (best PR-AUC 0.278). Trained on Splunk and tested on OTRF (PR-AUC with 95 % bootstrap CI over test recordings, stage 18): D1-LightGBM 0.685 [0.595, 0.775], R-LightGBM 0.639 [0.562, 0.713], B-LightGBM 0.543 [0.427, 0.659], A 0.569 [0.493, 0.657]; paired differences D1 - B +0.142 [+0.087, +0.195], R - B +0.096 [-0.009, +0.189], R - A +0.070 [+0.024, +0.106]. F1 in this direction depends on the threshold split (5 inner seeds: R-LightGBM 0.662-0.728, B-LightGBM 0.433-0.473, D1-LightGBM 0.379-0.626), so the transfer claim is made on PR-AUC. **The transfer advantage is seen with LightGBM only:** with logistic regression D1 - B is -0.043 [-0.131, +0.038]. Splunk labels are noisier (about 1-3 % of benign windows are missed attack processes, see labelling.md section 6).

## Data
- Source: OTRF Security-Datasets, atomic Windows host recordings, commit `d9d40ef1` (pinned).
  111 recording files from 99 metadata entries; events parsed: Sysmon (all IDs),
  PowerShell Operational 4103/4104 and the **Security** channel (System / Application channels not parsed).
- Security events: 133,237 in total, 122,695 carry a process id, **94,266 could be attached to a Sysmon
  process** (same recording and host, PID -> ProcessGuid from all GUID/PID pairs in the raw events). Actor of a 4688
  event = the creating process. In 8 recordings Security events carry only a local `TimeCreated`; it is
  converted to UTC with the per-recording offset median(Sysmon UtcTime - TimeCreated), rounded to 15 min.
- Windows: one window = one process (Sysmon ProcessGuid) in one recording, with all its own events plus the
  process-creation events of its direct children (Sysmon, PowerShell and attached Security events). Total windows: 5713 in 109 recordings.
- Evaluation set: 5547 windows from 106 recordings (94 metadata ids) in
  which at least one malicious process could be identified; **342 malicious / 5205 benign windows**
  (positive rate 0.062). 3 metadata ids are excluded because no attack
  process could be identified for them (see `labelling.md`).
- Labels: window-level, derived from the attacker's own console log (`adversary_view`) and the process tree,
  never from Sigma. Full method: `results/labelling.md`.

## Detectors
- **A - Rules only**: SigmaHQ `rules/windows` at commit `d0fff95217`; 2216 rules converted with pySigma
  (sqlite backend) and run per logsource category; `service: security` rules run on the Security events
  (210 rules for other services - System, Application, Defender, ... - skipped because those logs are not parsed).
  233 rules fired at least once on events (40 of them Security rules); rules that fire on events
  attached to a window become features: 208 rule columns, 18 of them Security rules; windows with
  any rule hit: 401 (380 without the Security rules). Window score = sum of fixed level weights of the distinct
  rules that fired (informational 0.5, low 1, medium 2, high 3, critical 4); alert = at least one rule of level >= medium.
- **B - Model only**: 64 event features (event-type counts, children, command-line length/entropy/base64
  tokens, process-access / network / image-load / registry / file / PowerShell statistics, integrity level, path)
  + one-hot of the 40 most frequent process names and 20 parent names (vocabulary from the training fold). No rule hits.
- **R - Rule features only, learned weights**: one binary column per Sigma rule that fired (208), one count column
  per ATT&CK technique (105), plus number of rules / sum / max level.
- **D1 - Hybrid**: B features + R features in the same model; the model learns the rule weights.
- Models: logistic regression (standardised, L2, C=0.5, balanced class weights) and LightGBM (300 trees, 15 leaves).
  The decision threshold of every learned model is chosen on the training part only (inner grouped 3-fold
  out-of-fold predictions, maximum F1).

## Split
- **P1 by recording**: StratifiedGroupKFold(5), group = OTRF metadata id (a recording and its variants are always
  on the same side). Main protocol.
- **P2 by technique**: StratifiedGroupKFold(5), group = first ATT&CK technique of the recording (test techniques
  are unseen in training).
- Metrics are computed on the pooled out-of-fold predictions (every window is scored exactly once by a model
  that did not see its recording). The whole 5-fold CV is **repeated with 5 split seeds (42-46)**; tables give the
  mean over repeats, the sd and the min-max of F1 across repeats (TP/FP/FN are repeat means). With only 94
  recording groups a single split is noisy: in a first run, adding one recording changed the logistic-regression F1 by
  ~0.1 purely through a different fold assignment; this is why repeats are reported.

## Main results - P1 (split by recording)
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.629 | 0.550 | **0.587** ± 0.000 | 0.587-0.587 | **0.556** ± 0.000 | 0.849 | 188 | 111 | 154 |
| B  Model only - event features (LogReg) | 0.758 | 0.865 | **0.808** ± 0.022 | 0.783-0.842 | **0.806** ± 0.016 | 0.984 | 296 | 95 | 46 |
| B  Model only - event features (LightGBM) | 0.874 | 0.880 | **0.877** ± 0.014 | 0.856-0.889 | **0.901** ± 0.013 | 0.990 | 301 | 43 | 41 |
| R  Rule features only, learned weights (LogReg) | 0.832 | 0.666 | **0.740** ± 0.013 | 0.720-0.756 | **0.618** ± 0.020 | 0.794 | 228 | 46 | 114 |
| R  Rule features only, learned weights (LightGBM) | 0.711 | 0.692 | **0.701** ± 0.009 | 0.693-0.715 | **0.607** ± 0.016 | 0.834 | 237 | 97 | 105 |
| D1 Hybrid - event + rule features (LogReg) | 0.800 | 0.880 | **0.838** ± 0.009 | 0.827-0.850 | **0.831** ± 0.017 | 0.974 | 301 | 75 | 41 |
| D1 Hybrid - event + rule features (LightGBM) | 0.860 | 0.898 | **0.878** ± 0.006 | 0.869-0.886 | **0.900** ± 0.013 | 0.994 | 307 | 50 | 35 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.838 | 0.820 | **0.826** ± 0.036 | 0.770-0.859 | **0.860** ± 0.024 | - | 281 | 56 | 61 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.769 | 0.874 | **0.805** ± 0.117 | 0.602-0.886 | **0.872** ± 0.015 | - | 299 | 119 | 43 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.785 | 0.806 | **0.782** ± 0.099 | 0.619-0.863 | **0.862** ± 0.025 | - | 276 | 99 | 66 |

Rules-only variant "alert on any rule hit": precision 0.616, recall 0.722,
F1 0.665 (same score, so same PR-AUC 0.556).

## Results - P2 (split by ATT&CK technique)
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.629 | 0.550 | **0.587** ± 0.000 | 0.587-0.587 | **0.556** ± 0.000 | 0.849 | 188 | 111 | 154 |
| B  Model only - event features (LogReg) | 0.771 | 0.810 | **0.788** ± 0.024 | 0.750-0.812 | **0.771** ± 0.023 | 0.975 | 277 | 85 | 65 |
| B  Model only - event features (LightGBM) | 0.829 | 0.763 | **0.794** ± 0.017 | 0.777-0.812 | **0.831** ± 0.010 | 0.983 | 261 | 54 | 81 |
| R  Rule features only, learned weights (LogReg) | 0.829 | 0.656 | **0.732** ± 0.014 | 0.715-0.750 | **0.610** ± 0.008 | 0.785 | 224 | 46 | 118 |
| R  Rule features only, learned weights (LightGBM) | 0.720 | 0.690 | **0.705** ± 0.006 | 0.696-0.713 | **0.606** ± 0.018 | 0.831 | 236 | 92 | 106 |
| D1 Hybrid - event + rule features (LogReg) | 0.797 | 0.791 | **0.794** ± 0.023 | 0.764-0.815 | **0.802** ± 0.015 | 0.975 | 271 | 69 | 71 |
| D1 Hybrid - event + rule features (LightGBM) | 0.821 | 0.807 | **0.814** ± 0.023 | 0.795-0.841 | **0.846** ± 0.010 | 0.989 | 276 | 60 | 66 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.789 | 0.727 | **0.751** ± 0.052 | 0.695-0.820 | **0.817** ± 0.024 | - | 249 | 69 | 93 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.775 | 0.802 | **0.785** ± 0.036 | 0.737-0.830 | **0.817** ± 0.018 | - | 274 | 84 | 68 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.774 | 0.699 | **0.733** ± 0.057 | 0.661-0.792 | **0.811** ± 0.024 | - | 239 | 71 | 103 |

## Time-ordered splits (train on older recordings, test on newer ones; one split each)
- by_time_2020-10: train 3407 windows (156 pos, 53 recordings), test 2140 windows (186 pos, 53 recordings)
- by_time_2021: train 4411 windows (255 pos, 85 recordings), test 1136 windows (87 pos, 21 recordings)

**Read these by PR-AUC.** The decision threshold is chosen on the older training recordings and often does not
transfer to the newer ones: some models keep a good ranking (PR-AUC) but lose much F1 at the transferred
threshold. Summary (F1 at the transferred threshold, PR-AUC threshold-free):

| system | pr_auc_2020-10 | f1_2020-10 | pr_auc_2021 | f1_2021 |
|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.562 | 0.617 | 0.561 | 0.530 |
| B  Model only - event features (LogReg) | 0.215 | 0.389 | 0.540 | 0.625 |
| B  Model only - event features (LightGBM) | 0.733 | 0.531 | 0.789 | 0.687 |
| R  Rule features only, learned weights (LogReg) | 0.536 | 0.672 | 0.556 | 0.686 |
| R  Rule features only, learned weights (LightGBM) | 0.532 | 0.673 | 0.593 | 0.689 |
| D1 Hybrid - event + rule features (LogReg) | 0.221 | 0.383 | 0.598 | 0.676 |
| D1 Hybrid - event + rule features (LightGBM) | 0.786 | 0.732 | 0.820 | 0.634 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.684 | 0.618 | 0.778 | 0.541 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.663 | 0.699 | 0.808 | 0.692 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.730 | 0.433 | 0.748 | 0.641 |

Full tables:

### by_time_2020-10
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.696 | 0.554 | **0.617** | single split | **0.562** | 0.846 | 103 | 45 | 83 |
| B  Model only - event features (LogReg) | 0.246 | 0.925 | **0.389** | single split | **0.215** | 0.829 | 172 | 527 | 14 |
| B  Model only - event features (LightGBM) | 0.820 | 0.392 | **0.531** | single split | **0.733** | 0.976 | 73 | 16 | 113 |
| R  Rule features only, learned weights (LogReg) | 0.702 | 0.645 | **0.672** | single split | **0.536** | 0.791 | 120 | 51 | 66 |
| R  Rule features only, learned weights (LightGBM) | 0.628 | 0.726 | **0.673** | single split | **0.532** | 0.846 | 135 | 80 | 51 |
| D1 Hybrid - event + rule features (LogReg) | 0.243 | 0.914 | **0.383** | single split | **0.221** | 0.834 | 170 | 531 | 16 |
| D1 Hybrid - event + rule features (LightGBM) | 0.885 | 0.624 | **0.732** | single split | **0.786** | 0.983 | 116 | 15 | 70 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.797 | 0.505 | **0.618** | single split | **0.684** | - | 94 | 24 | 92 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.641 | 0.769 | **0.699** | single split | **0.663** | - | 143 | 80 | 43 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.809 | 0.296 | **0.433** | single split | **0.730** | - | 55 | 13 | 131 |

### by_time_2021
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.778 | 0.402 | **0.530** | single split | **0.561** | 0.817 | 35 | 10 | 52 |
| B  Model only - event features (LogReg) | 0.511 | 0.805 | **0.625** | single split | **0.540** | 0.949 | 70 | 67 | 17 |
| B  Model only - event features (LightGBM) | 0.722 | 0.655 | **0.687** | single split | **0.789** | 0.965 | 57 | 22 | 30 |
| R  Rule features only, learned weights (LogReg) | 0.940 | 0.540 | **0.686** | single split | **0.556** | 0.718 | 47 | 3 | 40 |
| R  Rule features only, learned weights (LightGBM) | 0.836 | 0.586 | **0.689** | single split | **0.593** | 0.820 | 51 | 10 | 36 |
| D1 Hybrid - event + rule features (LogReg) | 0.561 | 0.851 | **0.676** | single split | **0.598** | 0.957 | 74 | 58 | 13 |
| D1 Hybrid - event + rule features (LightGBM) | 0.818 | 0.517 | **0.634** | single split | **0.820** | 0.980 | 45 | 10 | 42 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.943 | 0.379 | **0.541** | single split | **0.778** | - | 33 | 2 | 54 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.653 | 0.736 | **0.692** | single split | **0.808** | - | 64 | 34 | 23 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.955 | 0.483 | **0.641** | single split | **0.748** | - | 42 | 2 | 45 |

## Paired comparisons across CV repeats (same folds for every system)
f1_wins / pr_auc_wins = in how many repeats system a beat system b.
| a | b | protocol | n_repeats | f1_wins | mean_d_f1 | pr_auc_wins | mean_d_pr_auc |
|---|---|---|---|---|---|---|---|
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - 3-model ensemble | by_recording | 5 | 2 | -0.021 | 4 | 0.013 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - 3-model ensemble | by_technique | 5 | 4 | 0.034 | 2 | 0.000 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - 3-model ensemble | by_time_2020-10 | 1 | 1 | 0.081 | 0 | -0.022 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - 3-model ensemble | by_time_2021 | 1 | 1 | 0.151 | 1 | 0.029 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_recording | 5 | 3 | 0.044 | 2 | -0.002 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_technique | 5 | 3 | 0.018 | 4 | 0.006 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_time_2020-10 | 1 | 1 | 0.185 | 0 | -0.045 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_time_2021 | 1 | 0 | -0.100 | 1 | 0.030 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_recording | 5 | 3 | 0.023 | 3 | 0.011 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_technique | 5 | 5 | 0.052 | 3 | 0.006 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_time_2020-10 | 1 | 1 | 0.266 | 0 | -0.067 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | by_time_2021 | 1 | 1 | 0.051 | 1 | 0.059 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | B  Model only - event features (LightGBM) | by_recording | 5 | 0 | -0.094 | 0 | -0.039 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | B  Model only - event features (LightGBM) | by_technique | 5 | 2 | -0.061 | 2 | -0.019 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | B  Model only - event features (LightGBM) | by_time_2020-10 | 1 | 0 | -0.098 | 0 | -0.003 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | B  Model only - event features (LightGBM) | by_time_2021 | 1 | 0 | -0.046 | 0 | -0.041 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D1 Hybrid - event + rule features (LightGBM) | by_recording | 5 | 1 | -0.073 | 0 | -0.028 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D1 Hybrid - event + rule features (LightGBM) | by_technique | 5 | 2 | -0.028 | 1 | -0.028 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D1 Hybrid - event + rule features (LightGBM) | by_time_2020-10 | 1 | 0 | -0.033 | 0 | -0.123 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D1 Hybrid - event + rule features (LightGBM) | by_time_2021 | 1 | 1 | 0.058 | 0 | -0.013 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | A  Rules only (Sigma, fixed severity) | by_recording | 5 | 5 | 0.218 | 5 | 0.316 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | A  Rules only (Sigma, fixed severity) | by_technique | 5 | 5 | 0.198 | 5 | 0.261 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | A  Rules only (Sigma, fixed severity) | by_time_2020-10 | 1 | 1 | 0.083 | 1 | 0.101 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | A  Rules only (Sigma, fixed severity) | by_time_2021 | 1 | 1 | 0.162 | 1 | 0.247 |
| D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | by_recording | 5 | 3 | 0.002 | 2 | -0.001 |
| D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | by_technique | 5 | 5 | 0.020 | 5 | 0.015 |
| D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | by_time_2020-10 | 1 | 1 | 0.201 | 1 | 0.053 |
| D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | by_time_2021 | 1 | 0 | -0.053 | 1 | 0.031 |
| R  Rule features only, learned weights (LogReg) | A  Rules only (Sigma, fixed severity) | by_recording | 5 | 5 | 0.153 | 5 | 0.061 |
| R  Rule features only, learned weights (LogReg) | A  Rules only (Sigma, fixed severity) | by_technique | 5 | 5 | 0.146 | 5 | 0.054 |
| R  Rule features only, learned weights (LogReg) | A  Rules only (Sigma, fixed severity) | by_time_2020-10 | 1 | 1 | 0.056 | 0 | -0.026 |
| R  Rule features only, learned weights (LogReg) | A  Rules only (Sigma, fixed severity) | by_time_2021 | 1 | 1 | 0.156 | 0 | -0.004 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | N  Neural encoder only, no rules - single model (v1 setting) | by_recording | 5 | 1 | -0.047 | 3 | 0.026 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | N  Neural encoder only, no rules - single model (v1 setting) | by_technique | 5 | 2 | -0.047 | 3 | 0.017 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | N  Neural encoder only, no rules - single model (v1 setting) | by_time_2020-10 | 1 | 1 | 0.157 | 1 | 0.051 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | N  Neural encoder only, no rules - single model (v1 setting) | by_time_2021 | 1 | 0 | -0.102 | 0 | -0.079 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - single model (v1 setting) | by_recording | 5 | 2 | -0.011 | 4 | 0.026 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - single model (v1 setting) | by_technique | 5 | 1 | -0.028 | 4 | 0.028 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - single model (v1 setting) | by_time_2020-10 | 1 | 1 | 0.352 | 0 | -0.035 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - single model (v1 setting) | by_time_2021 | 1 | 0 | -0.190 | 0 | -0.065 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | by_recording | 5 | 3 | -0.041 | 4 | 0.028 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | by_technique | 5 | 3 | -0.014 | 2 | -0.005 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | by_time_2020-10 | 1 | 1 | 0.532 | 1 | 0.125 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | by_time_2021 | 1 | 1 | 0.080 | 0 | -0.058 |

## Neural models: N, D2, D3 (single model vs 3-model ensemble) next to LightGBM
Transformer encoder over the window's events (<= 256 events, d=64, 2 layers) gives h(window).
N = MLP(h); D2 = MLP(h) + sum_r hit_r * w_r (static learned rule weights);
D3 = MLP(h) + sum_r hit_r * (w_r + u_r . h) (rule weight depends on the window context).
**Change after the first run (reported openly):** the first neural run (single model per fold, Sysmon-only data,
see the last section) gave thresholds that transferred badly in the time splits (e.g. D2 on by_time_2020-10: F1 0.21 at PR-AUC 0.66).
The final run therefore trains an **ensemble of 3 models** per fold (seeds differ), averages their scores and uses
the median of their thresholds. Member 0 alone is the single-model setting and is reported as "single model".
Same folds and split seeds as A/B/D1.

### by_recording
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| B  Model only - event features (LightGBM) | 0.874 | 0.880 | **0.877** ± 0.014 | 0.856-0.889 | **0.901** ± 0.013 | 0.990 | 301 | 43 | 41 |
| D1 Hybrid - event + rule features (LightGBM) | 0.860 | 0.898 | **0.878** ± 0.006 | 0.869-0.886 | **0.900** ± 0.013 | 0.994 | 307 | 50 | 35 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.838 | 0.820 | **0.826** ± 0.036 | 0.770-0.859 | **0.860** ± 0.024 | - | 281 | 56 | 61 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.826 | 0.850 | **0.838** ± 0.032 | 0.785-0.862 | **0.833** ± 0.043 | - | 291 | 61 | 51 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.769 | 0.874 | **0.805** ± 0.117 | 0.602-0.886 | **0.872** ± 0.015 | - | 299 | 119 | 43 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.824 | 0.871 | **0.846** ± 0.018 | 0.821-0.864 | **0.845** ± 0.015 | - | 298 | 64 | 44 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.785 | 0.806 | **0.782** ± 0.099 | 0.619-0.863 | **0.862** ± 0.025 | - | 276 | 99 | 66 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.807 | 0.853 | **0.829** ± 0.038 | 0.769-0.865 | **0.835** ± 0.034 | - | 292 | 70 | 50 |

### by_technique
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| B  Model only - event features (LightGBM) | 0.829 | 0.763 | **0.794** ± 0.017 | 0.777-0.812 | **0.831** ± 0.010 | 0.983 | 261 | 54 | 81 |
| D1 Hybrid - event + rule features (LightGBM) | 0.821 | 0.807 | **0.814** ± 0.023 | 0.795-0.841 | **0.846** ± 0.010 | 0.989 | 276 | 60 | 66 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.789 | 0.727 | **0.751** ± 0.052 | 0.695-0.820 | **0.817** ± 0.024 | - | 249 | 69 | 93 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.731 | 0.834 | **0.779** ± 0.033 | 0.724-0.806 | **0.789** ± 0.034 | - | 285 | 105 | 57 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.775 | 0.802 | **0.785** ± 0.036 | 0.737-0.830 | **0.817** ± 0.018 | - | 274 | 84 | 68 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.755 | 0.851 | **0.800** ± 0.039 | 0.738-0.844 | **0.822** ± 0.019 | - | 291 | 96 | 51 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.774 | 0.699 | **0.733** ± 0.057 | 0.661-0.792 | **0.811** ± 0.024 | - | 239 | 71 | 103 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.741 | 0.822 | **0.779** ± 0.043 | 0.719-0.834 | **0.795** ± 0.046 | - | 281 | 99 | 61 |

### by_time_2020-10
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| B  Model only - event features (LightGBM) | 0.820 | 0.392 | **0.531** | single split | **0.733** | 0.976 | 73 | 16 | 113 |
| D1 Hybrid - event + rule features (LightGBM) | 0.885 | 0.624 | **0.732** | single split | **0.786** | 0.983 | 116 | 15 | 70 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.797 | 0.505 | **0.618** | single split | **0.684** | - | 94 | 24 | 92 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.660 | 0.167 | **0.266** | single split | **0.719** | - | 31 | 16 | 155 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.641 | 0.769 | **0.699** | single split | **0.663** | - | 143 | 80 | 43 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.621 | 0.097 | **0.167** | single split | **0.538** | - | 18 | 11 | 168 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.809 | 0.296 | **0.433** | single split | **0.730** | - | 55 | 13 | 131 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.696 | 0.172 | **0.276** | single split | **0.678** | - | 32 | 14 | 154 |

### by_time_2021
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| B  Model only - event features (LightGBM) | 0.722 | 0.655 | **0.687** | single split | **0.789** | 0.965 | 57 | 22 | 30 |
| D1 Hybrid - event + rule features (LightGBM) | 0.818 | 0.517 | **0.634** | single split | **0.820** | 0.980 | 45 | 10 | 42 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.943 | 0.379 | **0.541** | single split | **0.778** | - | 33 | 2 | 54 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.762 | 0.701 | **0.731** | single split | **0.843** | - | 61 | 19 | 26 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.653 | 0.736 | **0.692** | single split | **0.808** | - | 64 | 34 | 23 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.464 | 0.897 | **0.612** | single split | **0.866** | - | 78 | 90 | 9 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.955 | 0.483 | **0.641** | single split | **0.748** | - | 42 | 2 | 45 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.841 | 0.667 | **0.744** | single split | **0.828** | - | 58 | 11 | 29 |

## Neural D3: explanations
Contribution of a rule in a window = hit x (w_r + u_r . h(window)) (D3, P1, split seed 42, test windows only).
A rule whose contribution varies a lot (std) or differs between malicious and benign windows is weighted by
context, which a fixed severity or a static learned weight cannot do.
| title | level | n | n_mal | mean | std | mean_in_malicious | mean_in_benign |
|---|---|---|---|---|---|---|---|
| Suspicious High IntegrityLevel Conhost Legacy Option | informational | 72 | 60 | 0.162 | 0.564 | 0.160 | 0.171 |
| Local Accounts Discovery | low | 44 | 42 | 0.892 | 0.647 | 0.853 | 1.719 |
| New PowerShell Instance Created | informational | 39 | 27 | 0.742 | 0.632 | 0.517 | 1.250 |
| Non Interactive PowerShell Process Spawned | low | 37 | 31 | 0.791 | 0.708 | 0.652 | 1.506 |
| HackTool - Empire PowerShell Launch Parameters | high | 26 | 21 | 0.281 | 0.369 | 0.218 | 0.547 |
| Uncommon Process Access Rights For Target Image | low | 25 | 11 | 0.466 | 0.485 | 0.948 | 0.087 |
| Suspicious Execution of Powershell with Base64 | medium | 23 | 23 | 0.837 | 0.535 | 0.837 | nan |
| Suspicious WSMAN Provider Image Loads | medium | 21 | 12 | 0.922 | 0.391 | 0.784 | 1.107 |
| Net WebClient Casing Anomalies | high | 20 | 20 | 0.696 | 0.565 | 0.696 | nan |
| Elevated System Shell Spawned From Uncommon Parent Location | medium | 18 | 0 | -1.093 | 0.324 | nan | -1.093 |
| PSScriptPolicyTest Creation By Uncommon Process | medium | 17 | 10 | 0.933 | 0.322 | 0.741 | 1.207 |
| PowerShell Core DLL Loaded By Non PowerShell Process | medium | 16 | 11 | 1.139 | 0.472 | 0.910 | 1.641 |
| Suspicious SYSTEM User Process Creation | high | 15 | 6 | -0.264 | 0.951 | -1.073 | 0.275 |
| New Application in AppCompat | informational | 15 | 0 | -0.311 | 0.084 | nan | -0.311 |
| Remote PowerShell Session Host Process (WinRM) | medium | 14 | 4 | 1.792 | 2.482 | -0.034 | 2.522 |
| Potentially Suspicious AccessMask Requested From LSASS | medium | 13 | 7 | 0.511 | 0.347 | 0.237 | 0.831 |
| Alternate PowerShell Hosts Pipe | medium | 11 | 10 | 0.974 | 0.355 | 0.936 | 1.359 |
| Potential Credential Dumping Activity Via LSASS | medium | 11 | 5 | 0.294 | 0.170 | 0.194 | 0.377 |
| AMSI Bypass Pattern Assembly GetType | high | 11 | 11 | 0.382 | 0.130 | 0.382 | nan |
| Suspicious PowerShell Invocations - Specific | high | 11 | 11 | 0.382 | 0.130 | 0.382 | nan |
| Whoami.EXE Execution From Privileged Process | high | 10 | 10 | 0.819 | 0.049 | 0.819 | nan |
| Alternate PowerShell Hosts - PowerShell Module | medium | 9 | 1 | -1.202 | 0.169 | -1.137 | -1.210 |
| WmiPrvSE Spawned A Process | medium | 8 | 6 | 0.060 | 0.937 | -0.182 | 0.785 |
| Cmd Launched with Hidden Start Flags to Suspicious Targets | medium | 8 | 3 | -0.406 | 0.372 | -0.707 | -0.226 |
| Suspicious Processes Spawned by WinRM | high | 8 | 2 | 0.000 | 0.000 | 0.000 | 0.000 |

## Ablation A5 - single events instead of process-tree windows (P1, 5 repeats)
Event-level models (no window context) score each event; a window's score is the max of its events' scores.
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| B  Model only - event features (LightGBM) | 0.874 | 0.880 | **0.877** ± 0.014 | 0.856-0.889 | **0.901** ± 0.013 | 0.990 | 301 | 43 | 41 |
| D1 Hybrid - event + rule features (LightGBM) | 0.860 | 0.898 | **0.878** ± 0.006 | 0.869-0.886 | **0.900** ± 0.013 | 0.994 | 307 | 50 | 35 |
| A5: B on single events (max over window) | 0.779 | 0.782 | **0.780** ± 0.042 | - | **0.829** ± 0.028 | - | 268 | 77 | 74 |
| A5: D1 on single events (max over window) | 0.808 | 0.790 | **0.799** ± 0.029 | - | **0.843** ± 0.022 | - | 270 | 64 | 72 |

## Learning curve: does the value of rule features change with the amount of training data?
Outer folds as in the main protocols (split seeds 42-44). Inside each outer fold only a fraction of the training
recordings is kept (whole recordings, 3 random draws per fraction < 1); test folds are unchanged, so all points are
measured on the same windows. Values are means over repeats x draws. Check against stage 05 (same split seeds, 100 %
of the data): 42 system x split cells compared, max |dF1| = 0.0e+00, max |dPR-AUC| = 2.0e-05 (floating point). A (fixed severities) needs no training and is
constant. Figure: `learning_curve.png`.

### by_recording - F1
| frac | mean_train_recordings | mean_train_pos | A | R_LR | B_LGBM | D1_LGBM | B_LR | D1_LR |
|---|---|---|---|---|---|---|---|---|
| 0.100 | 7.700 | 26.900 | 0.587 | 0.655 | 0.551 | 0.649 | 0.580 | 0.594 |
| 0.200 | 15.100 | 56.000 | 0.587 | 0.680 | 0.718 | 0.757 | 0.694 | 0.687 |
| 0.400 | 30.100 | 111.400 | 0.587 | 0.705 | 0.820 | 0.846 | 0.769 | 0.778 |
| 0.600 | 45.100 | 161.500 | 0.587 | 0.720 | 0.848 | 0.871 | 0.802 | 0.812 |
| 0.800 | 60.100 | 219.400 | 0.587 | 0.730 | 0.866 | 0.881 | 0.818 | 0.829 |
| 1.000 | 75.200 | 273.600 | 0.587 | 0.738 | 0.874 | 0.874 | 0.818 | 0.838 |

### by_recording - PR-AUC
| frac | mean_train_recordings | mean_train_pos | A | R_LR | B_LGBM | D1_LGBM | B_LR | D1_LR |
|---|---|---|---|---|---|---|---|---|
| 0.100 | 7.700 | 26.900 | 0.556 | 0.564 | 0.609 | 0.716 | 0.531 | 0.583 |
| 0.200 | 15.100 | 56.000 | 0.556 | 0.600 | 0.780 | 0.818 | 0.623 | 0.649 |
| 0.400 | 30.100 | 111.400 | 0.556 | 0.606 | 0.863 | 0.877 | 0.728 | 0.757 |
| 0.600 | 45.100 | 161.500 | 0.556 | 0.617 | 0.888 | 0.899 | 0.780 | 0.799 |
| 0.800 | 60.100 | 219.400 | 0.556 | 0.612 | 0.899 | 0.903 | 0.799 | 0.807 |
| 1.000 | 75.200 | 273.600 | 0.556 | 0.610 | 0.904 | 0.903 | 0.803 | 0.822 |

Paired differences on identical runs (same repeat, draw and test folds):
| pair | frac | n_runs | mean_d_f1 | f1_wins | mean_d_pr_auc | pr_auc_wins |
|---|---|---|---|---|---|---|
| D1_hybrid_LGBM - B_event_model_LGBM | 0.100 | 9 | 0.098 | 9 | 0.107 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.200 | 9 | 0.039 | 9 | 0.038 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.400 | 9 | 0.026 | 8 | 0.014 | 7 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.600 | 9 | 0.023 | 9 | 0.012 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.800 | 9 | 0.015 | 9 | 0.004 | 6 |
| D1_hybrid_LGBM - B_event_model_LGBM | 1.000 | 3 | 0.000 | 2 | -0.002 | 1 |
| D1_hybrid_LR - B_event_model_LR | 0.100 | 9 | 0.014 | 6 | 0.052 | 8 |
| D1_hybrid_LR - B_event_model_LR | 0.200 | 9 | -0.007 | 5 | 0.025 | 7 |
| D1_hybrid_LR - B_event_model_LR | 0.400 | 9 | 0.008 | 5 | 0.029 | 8 |
| D1_hybrid_LR - B_event_model_LR | 0.600 | 9 | 0.011 | 5 | 0.019 | 8 |
| D1_hybrid_LR - B_event_model_LR | 0.800 | 9 | 0.011 | 5 | 0.008 | 6 |
| D1_hybrid_LR - B_event_model_LR | 1.000 | 3 | 0.020 | 2 | 0.018 | 3 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.100 | 9 | 0.068 | 9 | 0.008 | 5 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.200 | 9 | 0.093 | 9 | 0.044 | 8 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.400 | 9 | 0.118 | 9 | 0.050 | 9 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.600 | 9 | 0.133 | 9 | 0.061 | 9 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.800 | 9 | 0.143 | 9 | 0.055 | 9 |
| R_rules_learned_LR - A_rules_fixed_severity | 1.000 | 3 | 0.151 | 3 | 0.054 | 3 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.100 | 9 | 0.006 | 7 | -0.040 | 1 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.200 | 9 | 0.076 | 9 | -0.001 | 4 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.400 | 9 | 0.093 | 9 | 0.035 | 8 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.600 | 9 | 0.099 | 9 | 0.038 | 9 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.800 | 9 | 0.109 | 9 | 0.036 | 9 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 1.000 | 3 | 0.111 | 3 | 0.042 | 3 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.100 | 9 | 0.056 | 6 | 0.200 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.200 | 9 | 0.094 | 9 | 0.263 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.400 | 9 | 0.167 | 9 | 0.286 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.600 | 9 | 0.185 | 9 | 0.305 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.800 | 9 | 0.185 | 9 | 0.311 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 1.000 | 3 | 0.177 | 3 | 0.305 | 3 |

### by_technique - F1
| frac | mean_train_recordings | mean_train_pos | A | R_LR | B_LGBM | D1_LGBM | B_LR | D1_LR |
|---|---|---|---|---|---|---|---|---|
| 0.100 | 7.700 | 27.100 | 0.587 | 0.641 | 0.503 | 0.620 | 0.536 | 0.619 |
| 0.200 | 15.100 | 52.800 | 0.587 | 0.662 | 0.663 | 0.716 | 0.665 | 0.659 |
| 0.400 | 30.100 | 110.500 | 0.587 | 0.696 | 0.785 | 0.805 | 0.731 | 0.750 |
| 0.600 | 45.100 | 163.100 | 0.587 | 0.720 | 0.789 | 0.800 | 0.740 | 0.768 |
| 0.800 | 60.100 | 221.200 | 0.587 | 0.732 | 0.804 | 0.810 | 0.758 | 0.759 |
| 1.000 | 75.200 | 273.600 | 0.587 | 0.742 | 0.790 | 0.812 | 0.793 | 0.797 |

### by_technique - PR-AUC
| frac | mean_train_recordings | mean_train_pos | A | R_LR | B_LGBM | D1_LGBM | B_LR | D1_LR |
|---|---|---|---|---|---|---|---|---|
| 0.100 | 7.700 | 27.100 | 0.556 | 0.568 | 0.557 | 0.698 | 0.458 | 0.564 |
| 0.200 | 15.100 | 52.800 | 0.556 | 0.591 | 0.742 | 0.786 | 0.604 | 0.631 |
| 0.400 | 30.100 | 110.500 | 0.556 | 0.598 | 0.826 | 0.845 | 0.726 | 0.750 |
| 0.600 | 45.100 | 163.100 | 0.556 | 0.606 | 0.815 | 0.841 | 0.743 | 0.766 |
| 0.800 | 60.100 | 221.200 | 0.556 | 0.616 | 0.825 | 0.841 | 0.731 | 0.761 |
| 1.000 | 75.200 | 273.600 | 0.556 | 0.615 | 0.832 | 0.845 | 0.781 | 0.808 |

Paired differences on identical runs (same repeat, draw and test folds):
| pair | frac | n_runs | mean_d_f1 | f1_wins | mean_d_pr_auc | pr_auc_wins |
|---|---|---|---|---|---|---|
| D1_hybrid_LGBM - B_event_model_LGBM | 0.100 | 9 | 0.118 | 9 | 0.141 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.200 | 9 | 0.054 | 8 | 0.045 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.400 | 9 | 0.020 | 8 | 0.019 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.600 | 9 | 0.011 | 6 | 0.026 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 0.800 | 9 | 0.006 | 7 | 0.016 | 9 |
| D1_hybrid_LGBM - B_event_model_LGBM | 1.000 | 3 | 0.022 | 3 | 0.013 | 3 |
| D1_hybrid_LR - B_event_model_LR | 0.100 | 9 | 0.082 | 8 | 0.107 | 8 |
| D1_hybrid_LR - B_event_model_LR | 0.200 | 9 | -0.006 | 4 | 0.027 | 6 |
| D1_hybrid_LR - B_event_model_LR | 0.400 | 9 | 0.020 | 6 | 0.024 | 8 |
| D1_hybrid_LR - B_event_model_LR | 0.600 | 9 | 0.028 | 6 | 0.023 | 7 |
| D1_hybrid_LR - B_event_model_LR | 0.800 | 9 | 0.001 | 6 | 0.030 | 7 |
| D1_hybrid_LR - B_event_model_LR | 1.000 | 3 | 0.004 | 2 | 0.027 | 3 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.100 | 9 | 0.054 | 8 | 0.011 | 6 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.200 | 9 | 0.076 | 9 | 0.035 | 7 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.400 | 9 | 0.109 | 9 | 0.042 | 9 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.600 | 9 | 0.133 | 9 | 0.049 | 9 |
| R_rules_learned_LR - A_rules_fixed_severity | 0.800 | 9 | 0.145 | 9 | 0.060 | 9 |
| R_rules_learned_LR - A_rules_fixed_severity | 1.000 | 3 | 0.155 | 3 | 0.058 | 3 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.100 | 9 | -0.060 | 6 | -0.052 | 1 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.200 | 9 | 0.059 | 9 | -0.011 | 3 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.400 | 9 | 0.082 | 9 | 0.041 | 9 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.600 | 9 | 0.106 | 9 | 0.050 | 9 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 0.800 | 9 | 0.103 | 9 | 0.046 | 9 |
| R_rules_learned_LGBM - A_rules_fixed_severity | 1.000 | 3 | 0.121 | 3 | 0.053 | 3 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.100 | 9 | 0.094 | 6 | 0.194 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.200 | 9 | 0.071 | 9 | 0.241 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.400 | 9 | 0.136 | 9 | 0.248 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.600 | 9 | 0.107 | 9 | 0.234 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 0.800 | 9 | 0.121 | 9 | 0.239 | 9 |
| D1_hybrid_LGBM - R_rules_learned_LGBM | 1.000 | 3 | 0.104 | 3 | 0.235 | 3 |

### Learning curve on Splunk (stage 16)
Same design as above inside the Splunk dataset (5-fold CV grouped by technique group, split seeds 42-44, fractions of the training groups, 3 draws; stage-13 feature space). LogReg systems are left out to save time.

#### Splunk - F1
| frac | mean_train_windows | A | R_LGBM | B_LGBM | D1_LGBM | B_no_names_LGBM | D1_no_names_LGBM |
|---|---|---|---|---|---|---|---|
| 0.100 | 1559.000 | 0.277 | 0.444 | 0.652 | 0.614 | 0.622 | 0.628 |
| 0.200 | 3026.000 | 0.277 | 0.497 | 0.686 | 0.698 | 0.676 | 0.701 |
| 0.400 | 6454.000 | 0.277 | 0.531 | 0.681 | 0.709 | 0.694 | 0.716 |
| 0.600 | 9557.000 | 0.277 | 0.542 | 0.687 | 0.708 | 0.692 | 0.727 |
| 1.000 | 15674.000 | 0.277 | 0.562 | 0.712 | 0.725 | 0.710 | 0.755 |

#### Splunk - PR-AUC
| frac | mean_train_windows | A | R_LGBM | B_LGBM | D1_LGBM | B_no_names_LGBM | D1_no_names_LGBM |
|---|---|---|---|---|---|---|---|
| 0.100 | 1559.000 | 0.235 | 0.382 | 0.689 | 0.696 | 0.674 | 0.696 |
| 0.200 | 3026.000 | 0.235 | 0.404 | 0.742 | 0.759 | 0.715 | 0.745 |
| 0.400 | 6454.000 | 0.235 | 0.425 | 0.787 | 0.813 | 0.786 | 0.827 |
| 0.600 | 9557.000 | 0.235 | 0.423 | 0.791 | 0.828 | 0.804 | 0.842 |
| 1.000 | 15674.000 | 0.235 | 0.451 | 0.804 | 0.833 | 0.823 | 0.868 |

Paired differences on identical runs:
| pair | frac | n_runs | mean_d_f1 | wins_f1 | mean_d_pr_auc | wins_pr_auc |
|---|---|---|---|---|---|---|
| D1_LGBM - B_LGBM | 0.100 | 9 | -0.038 | 4 | 0.006 | 6 |
| D1_LGBM - B_LGBM | 0.200 | 9 | 0.012 | 6 | 0.017 | 6 |
| D1_LGBM - B_LGBM | 0.400 | 9 | 0.028 | 7 | 0.026 | 9 |
| D1_LGBM - B_LGBM | 0.600 | 9 | 0.021 | 8 | 0.038 | 9 |
| D1_LGBM - B_LGBM | 1.000 | 3 | 0.013 | 2 | 0.028 | 3 |
| D1_no_names_LGBM - B_no_names_LGBM | 0.100 | 9 | 0.006 | 6 | 0.022 | 6 |
| D1_no_names_LGBM - B_no_names_LGBM | 0.200 | 9 | 0.025 | 6 | 0.030 | 8 |
| D1_no_names_LGBM - B_no_names_LGBM | 0.400 | 9 | 0.022 | 5 | 0.041 | 9 |
| D1_no_names_LGBM - B_no_names_LGBM | 0.600 | 9 | 0.035 | 8 | 0.038 | 9 |
| D1_no_names_LGBM - B_no_names_LGBM | 1.000 | 3 | 0.045 | 3 | 0.045 | 3 |
| R_LGBM - A | 0.100 | 9 | 0.167 | 8 | 0.147 | 9 |
| R_LGBM - A | 0.200 | 9 | 0.221 | 9 | 0.169 | 9 |
| R_LGBM - A | 0.400 | 9 | 0.254 | 9 | 0.190 | 9 |
| R_LGBM - A | 0.600 | 9 | 0.266 | 9 | 0.188 | 9 |
| R_LGBM - A | 1.000 | 3 | 0.286 | 3 | 0.216 | 3 |
| A - B_LGBM | 0.100 | 9 | -0.375 | 0 | -0.454 | 0 |
| A - B_LGBM | 0.200 | 9 | -0.410 | 0 | -0.507 | 0 |
| A - B_LGBM | 0.400 | 9 | -0.404 | 0 | -0.552 | 0 |
| A - B_LGBM | 0.600 | 9 | -0.410 | 0 | -0.555 | 0 |
| A - B_LGBM | 1.000 | 3 | -0.435 | 0 | -0.569 | 0 |

## Second dataset: Splunk attack_data (Atomic Red Team) and cross-dataset tests
Recorded Atomic Red Team runs from Splunk attack_data (commit `5950536c`), Windows Sysmon only. Selection rule (fixed
before any model was run): `atomic_red_team` Sysmon files < 60 MB with >= 500 events and >= 20 process creations
(smaller files are filtered exports without background activity). Labels: see `labelling.md` section 6. Common feature
space for all experiments here: Sysmon-only event features (PowerShell / Security features removed) and Sigma rules
that fired in either dataset minus Security-log rules; rule counts and severity scores recomputed from these columns.
The thresholds of E2 come from the training dataset only.

| dataset | windows | pos | recordings | groups | windows_any_rule |
|---|---|---|---|---|---|
| OTRF | 5547 | 342 | 106 | 94 | 380 |
| Splunk | 19592 | 1289 | 49 | 46 | 4534 |

### E1 Splunk only (5-fold CV by technique directory, 5 repeats) - tested on Splunk
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.184 | 0.555 | **0.277** ± 0.000 | - | **0.235** ± 0.000 | - | 715 | 3167 | 574 |
| A_predata_rules | 0.275 | 0.400 | **0.326** ± 0.000 | - | **0.278** ± 0.000 | - | 516 | 1357 | 773 |
| R  Rule features only, learned weights (LogReg) | 0.548 | 0.408 | **0.466** ± 0.019 | - | **0.339** ± 0.025 | - | 526 | 440 | 763 |
| B  Model only - event features (LightGBM) | 0.628 | 0.826 | **0.714** ± 0.012 | - | **0.807** ± 0.015 | - | 1065 | 631 | 224 |
| D1 Hybrid - event + rule features (LightGBM) | 0.653 | 0.825 | **0.728** ± 0.007 | - | **0.833** ± 0.016 | - | 1063 | 568 | 226 |
| B  Model only - event features (LogReg) | 0.561 | 0.783 | **0.654** ± 0.014 | - | **0.562** ± 0.022 | - | 1010 | 789 | 279 |
| D1 Hybrid - event + rule features (LogReg) | 0.599 | 0.764 | **0.671** ± 0.027 | - | **0.568** ± 0.025 | - | 985 | 663 | 304 |
| B without process-name features (LightGBM) | 0.626 | 0.794 | **0.699** ± 0.024 | - | **0.822** ± 0.015 | - | 1023 | 615 | 266 |
| D1 without process-name features (LightGBM) | 0.676 | 0.840 | **0.748** ± 0.032 | - | **0.867** ± 0.011 | - | 1083 | 529 | 206 |
| D1_predata_LGBM | 0.648 | 0.829 | **0.727** ± 0.017 | - | **0.826** ± 0.017 | - | 1069 | 584 | 220 |

### E3 pooled OTRF + Splunk (5-fold CV by group, 5 repeats) - tested on OTRF
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.663 | 0.541 | **0.596** ± 0.000 | - | **0.569** ± 0.000 | - | 185 | 94 | 157 |
| A_predata_rules | 0.791 | 0.398 | **0.529** ± 0.000 | - | **0.414** ± 0.000 | - | 136 | 36 | 206 |
| R  Rule features only, learned weights (LogReg) | 0.885 | 0.590 | **0.708** ± 0.011 | - | **0.603** ± 0.025 | - | 202 | 26 | 140 |
| B  Model only - event features (LightGBM) | 0.783 | 0.870 | **0.824** ± 0.009 | - | **0.879** ± 0.009 | - | 298 | 82 | 44 |
| D1 Hybrid - event + rule features (LightGBM) | 0.843 | 0.887 | **0.864** ± 0.016 | - | **0.904** ± 0.006 | - | 303 | 57 | 39 |
| B  Model only - event features (LogReg) | 0.663 | 0.792 | **0.722** ± 0.010 | - | **0.702** ± 0.016 | - | 271 | 138 | 71 |
| D1 Hybrid - event + rule features (LogReg) | 0.751 | 0.794 | **0.770** ± 0.016 | - | **0.783** ± 0.013 | - | 271 | 91 | 71 |
| B without process-name features (LightGBM) | 0.818 | 0.800 | **0.809** ± 0.016 | - | **0.845** ± 0.011 | - | 274 | 61 | 68 |
| D1 without process-name features (LightGBM) | 0.833 | 0.884 | **0.858** ± 0.010 | - | **0.889** ± 0.008 | - | 302 | 61 | 40 |
| D1_predata_LGBM | 0.833 | 0.881 | **0.856** ± 0.011 | - | **0.907** ± 0.009 | - | 301 | 61 | 41 |

### E3 pooled OTRF + Splunk (5-fold CV by group, 5 repeats) - tested on Splunk
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.184 | 0.555 | **0.277** ± 0.000 | - | **0.235** ± 0.000 | - | 715 | 3167 | 574 |
| A_predata_rules | 0.275 | 0.400 | **0.326** ± 0.000 | - | **0.278** ± 0.000 | - | 516 | 1357 | 773 |
| R  Rule features only, learned weights (LogReg) | 0.554 | 0.467 | **0.507** ± 0.010 | - | **0.410** ± 0.013 | - | 603 | 486 | 686 |
| B  Model only - event features (LightGBM) | 0.623 | 0.827 | **0.710** ± 0.018 | - | **0.807** ± 0.022 | - | 1066 | 645 | 223 |
| D1 Hybrid - event + rule features (LightGBM) | 0.656 | 0.867 | **0.747** ± 0.010 | - | **0.847** ± 0.009 | - | 1118 | 588 | 171 |
| B  Model only - event features (LogReg) | 0.577 | 0.819 | **0.677** ± 0.003 | - | **0.572** ± 0.007 | - | 1056 | 775 | 233 |
| D1 Hybrid - event + rule features (LogReg) | 0.605 | 0.809 | **0.692** ± 0.014 | - | **0.638** ± 0.020 | - | 1042 | 682 | 247 |
| B without process-name features (LightGBM) | 0.654 | 0.817 | **0.725** ± 0.048 | - | **0.837** ± 0.014 | - | 1053 | 572 | 236 |
| D1 without process-name features (LightGBM) | 0.720 | 0.881 | **0.792** ± 0.028 | - | **0.863** ± 0.008 | - | 1136 | 447 | 153 |
| D1_predata_LGBM | 0.631 | 0.855 | **0.725** ± 0.013 | - | **0.839** ± 0.015 | - | 1102 | 649 | 187 |

### E3 pooled OTRF + Splunk (5-fold CV by group, 5 repeats) - tested on all
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.216 | 0.552 | **0.311** ± 0.000 | - | **0.261** ± 0.000 | - | 900 | 3261 | 731 |
| A_predata_rules | 0.319 | 0.400 | **0.355** ± 0.000 | - | **0.286** ± 0.000 | - | 652 | 1393 | 979 |
| R  Rule features only, learned weights (LogReg) | 0.611 | 0.493 | **0.546** ± 0.009 | - | **0.451** ± 0.008 | - | 804 | 512 | 827 |
| B  Model only - event features (LightGBM) | 0.652 | 0.836 | **0.732** ± 0.015 | - | **0.816** ± 0.020 | - | 1363 | 728 | 268 |
| D1 Hybrid - event + rule features (LightGBM) | 0.688 | 0.871 | **0.769** ± 0.009 | - | **0.857** ± 0.009 | - | 1421 | 645 | 210 |
| B  Model only - event features (LogReg) | 0.593 | 0.814 | **0.686** ± 0.003 | - | **0.607** ± 0.009 | - | 1327 | 913 | 304 |
| D1 Hybrid - event + rule features (LogReg) | 0.630 | 0.806 | **0.707** ± 0.012 | - | **0.671** ± 0.013 | - | 1314 | 774 | 317 |
| B without process-name features (LightGBM) | 0.682 | 0.814 | **0.740** ± 0.040 | - | **0.836** ± 0.010 | - | 1327 | 634 | 304 |
| D1 without process-name features (LightGBM) | 0.741 | 0.882 | **0.805** ± 0.024 | - | **0.868** ± 0.006 | - | 1438 | 508 | 193 |
| D1_predata_LGBM | 0.665 | 0.860 | **0.750** ± 0.010 | - | **0.851** ± 0.013 | - | 1403 | 710 | 228 |

### E0 OTRF only, common Sysmon-only feature space (5-fold CV by recording group, 5 repeats) - tested on OTRF
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.663 | 0.541 | **0.596** ± 0.000 | - | **0.569** ± 0.000 | - | 185 | 94 | 157 |
| A_predata_rules | 0.791 | 0.398 | **0.529** ± 0.000 | - | **0.414** ± 0.000 | - | 136 | 36 | 206 |
| R  Rule features only, learned weights (LogReg) | 0.849 | 0.655 | **0.739** ± 0.012 | - | **0.610** ± 0.022 | - | 224 | 40 | 118 |
| B  Model only - event features (LightGBM) | 0.861 | 0.876 | **0.868** ± 0.008 | - | **0.898** ± 0.008 | - | 300 | 49 | 42 |
| D1 Hybrid - event + rule features (LightGBM) | 0.850 | 0.906 | **0.876** ± 0.004 | - | **0.899** ± 0.009 | - | 310 | 55 | 32 |
| B  Model only - event features (LogReg) | 0.760 | 0.874 | **0.813** ± 0.029 | - | **0.794** ± 0.018 | - | 299 | 95 | 43 |
| D1 Hybrid - event + rule features (LogReg) | 0.798 | 0.885 | **0.839** ± 0.010 | - | **0.826** ± 0.018 | - | 303 | 77 | 39 |
| B without process-name features (LightGBM) | 0.820 | 0.821 | **0.820** ± 0.021 | - | **0.870** ± 0.015 | - | 281 | 62 | 61 |
| D1 without process-name features (LightGBM) | 0.849 | 0.870 | **0.859** ± 0.008 | - | **0.890** ± 0.011 | - | 298 | 53 | 44 |
| D1_predata_LGBM | 0.861 | 0.905 | **0.882** ± 0.008 | - | **0.905** ± 0.010 | - | 309 | 50 | 33 |

### E2 train on OTRF, test on Splunk (one split) - tested on Splunk
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.184 | 0.555 | **0.277** | single split | **0.235** | - | 715 | 3167 | 574 |
| A_predata_rules | 0.275 | 0.400 | **0.326** | single split | **0.278** | - | 516 | 1357 | 773 |
| R  Rule features only, learned weights (LogReg) | 0.188 | 0.631 | **0.290** | single split | **0.174** | - | 814 | 3519 | 475 |
| B  Model only - event features (LightGBM) | 0.139 | 0.607 | **0.226** | single split | **0.150** | - | 782 | 4840 | 507 |
| D1 Hybrid - event + rule features (LightGBM) | 0.234 | 0.694 | **0.350** | single split | **0.185** | - | 895 | 2934 | 394 |
| B  Model only - event features (LogReg) | 0.168 | 0.905 | **0.283** | single split | **0.133** | - | 1167 | 5788 | 122 |
| D1 Hybrid - event + rule features (LogReg) | 0.178 | 0.938 | **0.299** | single split | **0.171** | - | 1209 | 5593 | 80 |
| B without process-name features (LightGBM) | 0.062 | 0.180 | **0.093** | single split | **0.115** | - | 232 | 3495 | 1057 |
| D1 without process-name features (LightGBM) | 0.185 | 0.583 | **0.281** | single split | **0.169** | - | 751 | 3298 | 538 |
| D1_predata_LGBM | 0.258 | 0.605 | **0.362** | single split | **0.197** | - | 780 | 2242 | 509 |

### E2 train on Splunk, test on OTRF (one split) - tested on OTRF
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.663 | 0.541 | **0.596** | single split | **0.569** | - | 185 | 94 | 157 |
| A_predata_rules | 0.791 | 0.398 | **0.529** | single split | **0.414** | - | 136 | 36 | 206 |
| R  Rule features only, learned weights (LogReg) | 0.894 | 0.520 | **0.658** | single split | **0.514** | - | 178 | 21 | 164 |
| B  Model only - event features (LightGBM) | 0.864 | 0.260 | **0.400** | single split | **0.543** | - | 89 | 14 | 253 |
| D1 Hybrid - event + rule features (LightGBM) | 0.847 | 0.436 | **0.575** | single split | **0.685** | - | 149 | 27 | 193 |
| B  Model only - event features (LogReg) | 0.763 | 0.462 | **0.576** | single split | **0.535** | - | 158 | 49 | 184 |
| D1 Hybrid - event + rule features (LogReg) | 0.704 | 0.424 | **0.529** | single split | **0.491** | - | 145 | 61 | 197 |
| B without process-name features (LightGBM) | 0.658 | 0.292 | **0.405** | single split | **0.457** | - | 100 | 52 | 242 |
| D1 without process-name features (LightGBM) | 0.816 | 0.468 | **0.595** | single split | **0.661** | - | 160 | 36 | 182 |
| D1_predata_LGBM | 0.887 | 0.345 | **0.497** | single split | **0.636** | - | 118 | 15 | 224 |

### Cross-dataset (E2) with uncertainty (stage 18)
Bootstrap over the test recording groups (2000 paired resamples; only test-side variation). F1 range = F1 of the same model when its threshold is chosen with 5 different inner split seeds.


| experiment | system | F1 [95% CI] | PR-AUC [95% CI] | F1 range over threshold seeds |
|---|---|---|---|---|
| E2_train_OTRF_test_Splunk | A  Rules only (Sigma, fixed severity) | 0.277 [0.197, 0.369] | 0.235 [0.145, 0.365] | - |
| E2_train_OTRF_test_Splunk | B  Model only - event features (LightGBM) | 0.226 [0.164, 0.303] | 0.150 [0.110, 0.214] | 0.224-0.232 |
| E2_train_OTRF_test_Splunk | B  Model only - event features (LogReg) | 0.283 [0.208, 0.356] | 0.133 [0.092, 0.187] | 0.277-0.283 |
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LogReg) | 0.290 [0.213, 0.380] | 0.174 [0.120, 0.262] | 0.288-0.309 |
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LightGBM) | 0.293 [0.210, 0.389] | 0.259 [0.147, 0.420] | 0.292-0.325 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LightGBM) | 0.350 [0.265, 0.444] | 0.185 [0.135, 0.260] | 0.303-0.337 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LogReg) | 0.299 [0.215, 0.386] | 0.171 [0.121, 0.238] | 0.295-0.313 |
| E2_train_Splunk_test_OTRF | A  Rules only (Sigma, fixed severity) | 0.596 [0.528, 0.663] | 0.569 [0.493, 0.657] | - |
| E2_train_Splunk_test_OTRF | B  Model only - event features (LightGBM) | 0.400 [0.315, 0.478] | 0.543 [0.427, 0.659] | 0.433-0.473 |
| E2_train_Splunk_test_OTRF | B  Model only - event features (LogReg) | 0.576 [0.494, 0.653] | 0.535 [0.423, 0.663] | 0.568-0.597 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LogReg) | 0.658 [0.586, 0.725] | 0.514 [0.434, 0.594] | 0.562-0.658 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LightGBM) | 0.728 [0.667, 0.784] | 0.639 [0.562, 0.713] | 0.662-0.728 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LightGBM) | 0.575 [0.487, 0.648] | 0.685 [0.595, 0.775] | 0.379-0.626 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LogReg) | 0.529 [0.447, 0.608] | 0.491 [0.395, 0.591] | 0.527-0.531 |

Paired differences (share_gt0 = share of resamples with a > b):
| experiment | a | b | metric | diff [95% CI] | share_gt0 |
|---|---|---|---|---|---|
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LightGBM) | B  Model only - event features (LightGBM) | f1 | +0.066 [+0.034, +0.095] | 1.000 |
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LightGBM) | B  Model only - event features (LightGBM) | pr_auc | +0.108 [-0.002, +0.250] | 0.973 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | f1 | +0.123 [+0.095, +0.148] | 1.000 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | pr_auc | +0.034 [+0.019, +0.058] | 1.000 |
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LightGBM) | A  Rules only (Sigma, fixed severity) | f1 | +0.016 [+0.005, +0.031] | 1.000 |
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LightGBM) | A  Rules only (Sigma, fixed severity) | pr_auc | +0.023 [-0.028, +0.085] | 0.799 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LightGBM) | A  Rules only (Sigma, fixed severity) | f1 | +0.073 [+0.055, +0.094] | 1.000 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LightGBM) | A  Rules only (Sigma, fixed severity) | pr_auc | -0.051 [-0.143, +0.036] | 0.120 |
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LogReg) | B  Model only - event features (LogReg) | f1 | +0.006 [-0.084, +0.073] | 0.586 |
| E2_train_OTRF_test_Splunk | R  Rule features only, learned weights (LogReg) | B  Model only - event features (LogReg) | pr_auc | +0.042 [-0.021, +0.113] | 0.905 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LogReg) | B  Model only - event features (LogReg) | f1 | +0.016 [+0.004, +0.032] | 1.000 |
| E2_train_OTRF_test_Splunk | D1 Hybrid - event + rule features (LogReg) | B  Model only - event features (LogReg) | pr_auc | +0.038 [+0.018, +0.062] | 1.000 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LightGBM) | B  Model only - event features (LightGBM) | f1 | +0.328 [+0.252, +0.417] | 1.000 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LightGBM) | B  Model only - event features (LightGBM) | pr_auc | +0.096 [-0.009, +0.189] | 0.962 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | f1 | +0.175 [+0.111, +0.242] | 1.000 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | pr_auc | +0.142 [+0.087, +0.195] | 1.000 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LightGBM) | A  Rules only (Sigma, fixed severity) | f1 | +0.132 [+0.087, +0.176] | 1.000 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LightGBM) | A  Rules only (Sigma, fixed severity) | pr_auc | +0.070 [+0.024, +0.106] | 1.000 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LightGBM) | A  Rules only (Sigma, fixed severity) | f1 | -0.021 [-0.113, +0.065] | 0.299 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LightGBM) | A  Rules only (Sigma, fixed severity) | pr_auc | +0.116 [+0.045, +0.181] | 1.000 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LogReg) | B  Model only - event features (LogReg) | f1 | +0.082 [-0.002, +0.168] | 0.972 |
| E2_train_Splunk_test_OTRF | R  Rule features only, learned weights (LogReg) | B  Model only - event features (LogReg) | pr_auc | -0.020 [-0.151, +0.091] | 0.334 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LogReg) | B  Model only - event features (LogReg) | f1 | -0.046 [-0.111, +0.021] | 0.084 |
| E2_train_Splunk_test_OTRF | D1 Hybrid - event + rule features (LogReg) | B  Model only - event features (LogReg) | pr_auc | -0.043 [-0.131, +0.038] | 0.128 |

## Robustness: attacker binaries renamed in the recorded test telemetry (P1, 5 repeats)
Models trained on clean data, tested on the same test windows rebuilt from telemetry in which every attack
process launched by the attacker has a new file name (PE-header fields such as OriginalFileName kept, as in a real
rename). Labels from the clean run. No attack code was written or executed.
Columns: clean = original test telemetry; renamed = attacker binaries renamed (file name only, PE header kept); renamed_pe = also OriginalFileName in the PE header renamed (as a recompiled tool). Mean of 5 CV repeats.

| system | recall_clean | recall_renamed | recall_renamed_pe | f1_clean | f1_renamed | f1_renamed_pe | pr_auc_clean | pr_auc_renamed | pr_auc_renamed_pe |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.550 | 0.681 | 0.389 | 0.587 | 0.679 | 0.454 | 0.556 | 0.642 | 0.392 |
| A counting only rules that also fire on clean data | 0.550 | 0.529 | 0.374 | 0.587 | 0.571 | 0.441 | 0.556 | 0.528 | 0.375 |
| B  Model only - event features (LightGBM) | 0.880 | 0.762 | 0.762 | 0.877 | 0.807 | 0.807 | 0.901 | 0.825 | 0.825 |
| B  Model only - event features (LogReg) | 0.865 | 0.716 | 0.716 | 0.808 | 0.718 | 0.718 | 0.806 | 0.710 | 0.710 |
| R  Rule features only, learned weights (LogReg) | 0.666 | 0.705 | 0.406 | 0.740 | 0.767 | 0.528 | 0.618 | 0.644 | 0.357 |
| D1 Hybrid - event + rule features (LightGBM) | 0.898 | 0.853 | 0.796 | 0.878 | 0.853 | 0.819 | 0.900 | 0.859 | 0.821 |
| D1 Hybrid - event + rule features (LogReg) | 0.880 | 0.806 | 0.733 | 0.838 | 0.796 | 0.751 | 0.831 | 0.773 | 0.711 |
| B without process-name features (LightGBM) | 0.851 | 0.840 | 0.840 | 0.841 | 0.835 | 0.835 | 0.883 | 0.875 | 0.875 |
| D1 without process-name features (LightGBM) | 0.875 | 0.880 | 0.780 | 0.870 | 0.873 | 0.814 | 0.892 | 0.895 | 0.844 |

Recall (split seed 42) on the malicious windows whose own process was renamed (n = 228):
| system | clean | renamed | renamed_pe |
|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.601 | 0.798 | 0.425 |
| A counting only rules that also fire on clean data | 0.601 | 0.583 | 0.408 |
| B  Model only - event features (LightGBM) | 0.882 | 0.754 | 0.754 |
| B  Model only - event features (LogReg) | 0.925 | 0.724 | 0.724 |
| B without process-name features (LightGBM) | 0.833 | 0.807 | 0.807 |
| D1 Hybrid - event + rule features (LightGBM) | 0.921 | 0.886 | 0.833 |
| D1 Hybrid - event + rule features (LogReg) | 0.917 | 0.851 | 0.763 |
| D1 without process-name features (LightGBM) | 0.877 | 0.877 | 0.776 |
| R  Rule features only, learned weights (LogReg) | 0.658 | 0.719 | 0.355 |

Sigma rules that appear / disappear after renaming:
| variant | change | title | level | n_windows |
|---|---|---|---|---|
| renamed | fires only after renaming | Potential Defense Evasion Via Rename Of Highly Relevant Binaries | high | 70 |
| renamed | fires only after renaming | Potential Defense Evasion Via Binary Rename | medium | 69 |
| renamed | fires only after renaming | Usage of Renamed Sysinternals Tools - RegistrySet | high | 1 |
| renamed | fires only after renaming | Whoami.EXE Execution Anomaly | medium | 39 |
| renamed | fires only after renaming | Renamed Whoami Execution | critical | 39 |
| renamed | fires only after renaming | Suspicious Execution Of Renamed Sysinternals Tools - Registry | high | 1 |
| renamed | fires only after renaming | Renamed Schtasks Execution | high | 6 |
| renamed | no longer fires | Suspicious MSHTA Child Process | high | 4 |
| renamed | no longer fires | WMIC Loading Scripting Libraries | medium | 2 |
| renamed | no longer fires | Suspicious Service Path Modification | high | 2 |
| renamed | no longer fires | Legitimate Application Writing Files In Uncommon Location | high | 3 |
| renamed | no longer fires | HackTool - Dumpert Process Dumper Execution | critical | 2 |
| renamed | no longer fires | Invocation of Active Directory Diagnostic Tool (ntdsutil.exe) | medium | 2 |
| renamed | no longer fires | Potential Persistence Attempt Via Existing Service Tampering | medium | 3 |
| renamed | no longer fires | Windows Shell/Scripting Processes Spawning Suspicious Programs | high | 6 |
| renamed | no longer fires | HTML Help HH.EXE Suspicious Child Process | high | 2 |
| renamed | no longer fires | Esentutl Volume Shadow Copy Service Keys | high | 1 |
| renamed | no longer fires | Potentially Suspicious Child Process Of Regsvr32 | high | 2 |
| renamed | no longer fires | Registry Tampering by Potentially Suspicious Processes | medium | 3 |
| renamed | no longer fires | Bypass UAC via Fodhelper.exe | high | 2 |
| renamed | no longer fires | Suspicious Process By Web Server Process | high | 3 |
| renamed | no longer fires | Schtasks Creation Or Modification With SYSTEM Privileges | high | 4 |
| renamed | no longer fires | Scheduled Task Creation Via Schtasks.EXE | low | 6 |
| renamed | no longer fires | Suspicious PowerShell Invocation From Script Engines | medium | 2 |
| renamed | no longer fires | LSASS Memory Access by Tool With Dump Keyword In Name | high | 1 |
| renamed | no longer fires | DLL Execution Via Register-cimprovider.exe | medium | 2 |
| renamed | no longer fires | Lsass Memory Dump via Comsvcs DLL | high | 1 |
| renamed | no longer fires | Scripting/CommandLine Process Spawned Regsvr32 | medium | 2 |
| renamed | no longer fires | Unsigned DLL Loaded by Windows Utility | medium | 2 |
| renamed | no longer fires | Network Connection Initiated By Regsvr32.EXE | medium | 1 |
| renamed | no longer fires | Suspicious Process Parents | high | 2 |
| renamed | no longer fires | Potential Dropper Script Execution Via WScript/CScript/MSHTA | medium | 2 |
| renamed | no longer fires | Suspicious Execution of InstallUtil Without Log | medium | 2 |
| renamed | no longer fires | HackTool - Generic Process Access | high | 2 |
| renamed | no longer fires | Detected Windows Software Discovery | medium | 2 |
| renamed | no longer fires | Suspicious Command Patterns In Scheduled Task Creation | high | 6 |
| renamed | no longer fires | Suspicious Execution of Powershell with Base64 | medium | 23 |
| renamed_pe | fires only after renaming | Potential Defense Evasion Via Rename Of Highly Relevant Binaries | high | 33 |
| renamed_pe | fires only after renaming | Usage of Renamed Sysinternals Tools - RegistrySet | high | 1 |
| renamed_pe | fires only after renaming | Suspicious Execution Of Renamed Sysinternals Tools - Registry | high | 1 |
| renamed_pe | fires only after renaming | Renamed Schtasks Execution | high | 6 |
| renamed_pe | no longer fires | Suspicious MSHTA Child Process | high | 4 |
| renamed_pe | no longer fires | WMIC Loading Scripting Libraries | medium | 2 |
| renamed_pe | no longer fires | Audit Policy Tampering Via Auditpol | high | 7 |
| renamed_pe | no longer fires | Script Interpreter Execution From Suspicious Folder | high | 2 |
| renamed_pe | no longer fires | Suspicious Service Path Modification | high | 2 |
| renamed_pe | no longer fires | Security Event Logging Disabled via MiniNt Registry Key - Process | high | 2 |
| renamed_pe | no longer fires | Firewall Rule Deleted Via Netsh.EXE | medium | 2 |
| renamed_pe | no longer fires | Legitimate Application Writing Files In Uncommon Location | high | 3 |
| renamed_pe | no longer fires | Potential Process Reconnaissance via Wmic.EXE | medium | 2 |
| renamed_pe | no longer fires | HackTool - Dumpert Process Dumper Execution | critical | 2 |
| renamed_pe | no longer fires | Invocation of Active Directory Diagnostic Tool (ntdsutil.exe) | medium | 2 |
| renamed_pe | no longer fires | Potentially Suspicious Regsvr32 HTTP IP Pattern | high | 2 |
| renamed_pe | no longer fires | File Download Via Bitsadmin To A Suspicious Target Folder | high | 2 |
| renamed_pe | no longer fires | Potential Persistence Attempt Via Existing Service Tampering | medium | 3 |
| renamed_pe | no longer fires | Windows Shell/Scripting Processes Spawning Suspicious Programs | high | 6 |
| renamed_pe | no longer fires | Operator Bloopers Cobalt Strike Modules | high | 2 |
| renamed_pe | no longer fires | Process Creation Attempt via Wmic.EXE | medium | 2 |
| renamed_pe | no longer fires | HTML Help HH.EXE Suspicious Child Process | high | 2 |
| renamed_pe | no longer fires | Esentutl Volume Shadow Copy Service Keys | high | 1 |
| renamed_pe | no longer fires | File With Suspicious Extension Downloaded Via Bitsadmin | high | 2 |
| renamed_pe | no longer fires | Process Memory Dump Via Comsvcs.DLL | high | 2 |
| renamed_pe | no longer fires | Suspicious JavaScript Execution Via Mshta.EXE | high | 2 |
| renamed_pe | no longer fires | HH.EXE Execution | low | 2 |
| renamed_pe | no longer fires | Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell | medium | 4 |
| renamed_pe | no longer fires | Potentially Suspicious Child Process Of Regsvr32 | high | 2 |
| renamed_pe | no longer fires | Psexec Execution | medium | 2 |
| renamed_pe | no longer fires | WMIC Remote Command Execution | medium | 4 |
| renamed_pe | no longer fires | Whoami.EXE Execution From Privileged Process | high | 10 |
| renamed_pe | no longer fires | Suspicious Schtasks Schedule Type With High Privileges | medium | 4 |
| renamed_pe | no longer fires | Registry Tampering by Potentially Suspicious Processes | medium | 3 |
| renamed_pe | no longer fires | Bypass UAC via Fodhelper.exe | high | 2 |
| renamed_pe | no longer fires | Stop Windows Service Via Sc.EXE | low | 2 |
| renamed_pe | no longer fires | Suspicious Process By Web Server Process | high | 3 |
| renamed_pe | no longer fires | Suspicious Download From File-Sharing Website Via Bitsadmin | high | 2 |
| renamed_pe | no longer fires | Potentially Suspicious Regsvr32 HTTP/FTP Pattern | medium | 2 |
| renamed_pe | no longer fires | Schtasks Creation Or Modification With SYSTEM Privileges | high | 4 |
| renamed_pe | no longer fires | Potential Remote SquiblyTwo Technique Execution | high | 2 |
| renamed_pe | no longer fires | Scheduled Task Creation Via Schtasks.EXE | low | 6 |
| renamed_pe | no longer fires | Suspicious PowerShell Invocation From Script Engines | medium | 2 |
| renamed_pe | no longer fires | LSASS Memory Access by Tool With Dump Keyword In Name | high | 1 |
| renamed_pe | no longer fires | DLL Execution Via Register-cimprovider.exe | medium | 2 |
| renamed_pe | no longer fires | Lsass Memory Dump via Comsvcs DLL | high | 1 |
| renamed_pe | no longer fires | Suspicious Usage Of Active Directory Diagnostic Tool (ntdsutil.exe) | medium | 2 |
| renamed_pe | no longer fires | Scripting/CommandLine Process Spawned Regsvr32 | medium | 2 |
| renamed_pe | no longer fires | Proxy Execution Via Wuauclt.EXE | high | 2 |
| renamed_pe | no longer fires | Shadow Copies Creation Using Operating Systems Utilities | medium | 2 |
| renamed_pe | no longer fires | HackTool - SharpView Execution | high | 2 |
| renamed_pe | no longer fires | Unsigned DLL Loaded by Windows Utility | medium | 2 |
| renamed_pe | no longer fires | Remotely Hosted HTA File Executed Via Mshta.EXE | high | 2 |
| renamed_pe | no longer fires | Group Membership Reconnaissance Via Whoami.EXE | medium | 3 |
| renamed_pe | no longer fires | Network Connection Initiated By Regsvr32.EXE | medium | 1 |
| renamed_pe | no longer fires | Net WebClient Casing Anomalies | high | 20 |
| renamed_pe | no longer fires | Suspicious Process Parents | high | 2 |
| renamed_pe | no longer fires | Suspicious Eventlog Clearing or Configuration Change Activity | high | 2 |
| renamed_pe | no longer fires | MSHTA Execution with Suspicious File Extensions | high | 2 |
| renamed_pe | no longer fires | New User Created Via Net.EXE | medium | 3 |
| renamed_pe | no longer fires | New Firewall Rule Added Via Netsh.EXE | medium | 5 |
| renamed_pe | no longer fires | Potential Dropper Script Execution Via WScript/CScript/MSHTA | medium | 2 |
| renamed_pe | no longer fires | Suspicious Execution of InstallUtil Without Log | medium | 2 |
| renamed_pe | no longer fires | File Download Via Bitsadmin | medium | 2 |
| renamed_pe | no longer fires | HackTool - Generic Process Access | high | 2 |
| renamed_pe | no longer fires | Suspicious Group And Account Reconnaissance Activity Using Net.EXE | medium | 6 |
| renamed_pe | no longer fires | Detected Windows Software Discovery | medium | 2 |
| renamed_pe | no longer fires | Renamed Mavinject.EXE Execution | high | 2 |
| renamed_pe | no longer fires | Bypass UAC via CMSTP | high | 2 |
| renamed_pe | no longer fires | Copying Sensitive Files with Credential Data | high | 2 |
| renamed_pe | no longer fires | Suspicious Command Patterns In Scheduled Task Creation | high | 6 |
| renamed_pe | no longer fires | Suspicious Execution of Powershell with Base64 | medium | 23 |
| renamed_pe | no longer fires | Dumping of Sensitive Hives Via Reg.EXE | high | 6 |
| renamed_pe | no longer fires | HackTool - PurpleSharp Execution | critical | 4 |

Rules that lose the most malicious windows (top 15 per variant):
| variant | change | title | level |
|---|---|---|---|
| renamed_pe | fewer malicious windows hit (42 -> 0) | Local Accounts Discovery | low |
| renamed_pe | fewer malicious windows hit (31 -> 0) | Non Interactive PowerShell Process Spawned | low |
| renamed_pe | fewer malicious windows hit (23 -> 0) | Suspicious Execution of Powershell with Base64 | medium |
| renamed | fewer malicious windows hit (23 -> 0) | Suspicious Execution of Powershell with Base64 | medium |
| renamed_pe | fewer malicious windows hit (20 -> 0) | Net WebClient Casing Anomalies | high |
| renamed_pe | fewer malicious windows hit (10 -> 0) | Whoami.EXE Execution From Privileged Process | high |
| renamed | fewer malicious windows hit (11 -> 1) | Uncommon Process Access Rights For Target Image | low |
| renamed_pe | fewer malicious windows hit (11 -> 1) | Uncommon Process Access Rights For Target Image | low |
| renamed_pe | fewer malicious windows hit (7 -> 0) | Audit Policy Tampering Via Auditpol | high |
| renamed_pe | fewer malicious windows hit (6 -> 0) | Suspicious Command Patterns In Scheduled Task Creation | high |
| renamed_pe | fewer malicious windows hit (6 -> 0) | Suspicious Group And Account Reconnaissance Activity Using Net.EXE | medium |
| renamed_pe | fewer malicious windows hit (6 -> 0) | Scheduled Task Creation Via Schtasks.EXE | low |
| renamed | fewer malicious windows hit (6 -> 0) | Suspicious Command Patterns In Scheduled Task Creation | high |
| renamed | fewer malicious windows hit (6 -> 0) | Windows Shell/Scripting Processes Spawning Suspicious Programs | high |
| renamed | fewer malicious windows hit (6 -> 0) | Scheduled Task Creation Via Schtasks.EXE | low |
| renamed_pe | fewer malicious windows hit (6 -> 0) | Dumping of Sensitive Hives Via Reg.EXE | high |
| renamed_pe | fewer malicious windows hit (6 -> 0) | Windows Shell/Scripting Processes Spawning Suspicious Programs | high |
| renamed_pe | fewer malicious windows hit (5 -> 0) | New Firewall Rule Added Via Netsh.EXE | medium |
| renamed | fewer malicious windows hit (4 -> 0) | Schtasks Creation Or Modification With SYSTEM Privileges | high |
| renamed | fewer malicious windows hit (5 -> 1) | Dynamic .NET Compilation Via Csc.EXE | medium |
| renamed | fewer malicious windows hit (6 -> 2) | Suspicious PowerShell Parent Process | high |
| renamed_pe | fewer malicious windows hit (5 -> 1) | Dynamic .NET Compilation Via Csc.EXE | medium |
| renamed_pe | fewer malicious windows hit (4 -> 0) | Suspicious MSHTA Child Process | high |
| renamed | fewer malicious windows hit (4 -> 0) | Suspicious MSHTA Child Process | high |
| renamed | fewer malicious windows hit (3 -> 0) | Potential Persistence Attempt Via Existing Service Tampering | medium |
| renamed | fewer malicious windows hit (3 -> 0) | Suspicious Process By Web Server Process | high |
| renamed | fewer malicious windows hit (42 -> 39) | Local Accounts Discovery | low |
| renamed | fewer malicious windows hit (3 -> 0) | Registry Tampering by Potentially Suspicious Processes | medium |
| renamed | fewer malicious windows hit (3 -> 0) | Legitimate Application Writing Files In Uncommon Location | high |
| renamed | fewer malicious windows hit (2 -> 0) | Suspicious PowerShell Invocation From Script Engines | medium |

## Ablations (P1)
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.629 | 0.550 | **0.587** ± 0.000 | 0.587-0.587 | **0.556** ± 0.000 | 0.849 | 188 | 111 | 154 |
| B  Model only - event features (LogReg) | 0.758 | 0.865 | **0.808** ± 0.022 | 0.783-0.842 | **0.806** ± 0.016 | 0.984 | 296 | 95 | 46 |
| B  Model only - event features (LightGBM) | 0.874 | 0.880 | **0.877** ± 0.014 | 0.856-0.889 | **0.901** ± 0.013 | 0.990 | 301 | 43 | 41 |
| R  Rule features only, learned weights (LogReg) | 0.832 | 0.666 | **0.740** ± 0.013 | 0.720-0.756 | **0.618** ± 0.020 | 0.794 | 228 | 46 | 114 |
| D1 Hybrid - event + rule features (LogReg) | 0.800 | 0.880 | **0.838** ± 0.009 | 0.827-0.850 | **0.831** ± 0.017 | 0.974 | 301 | 75 | 41 |
| D1 Hybrid - event + rule features (LightGBM) | 0.860 | 0.898 | **0.878** ± 0.006 | 0.869-0.886 | **0.900** ± 0.013 | 0.994 | 307 | 50 | 35 |
| B without process-name features (LightGBM) | 0.833 | 0.851 | **0.841** ± 0.014 | 0.826-0.860 | **0.883** ± 0.019 | 0.986 | 291 | 59 | 51 |
| D1 without process-name features (LightGBM) | 0.865 | 0.875 | **0.870** ± 0.010 | 0.857-0.881 | **0.892** ± 0.013 | 0.993 | 299 | 47 | 43 |
| B without process-name features (LogReg) | 0.642 | 0.745 | **0.689** ± 0.032 | 0.636-0.717 | **0.697** ± 0.027 | 0.962 | 255 | 144 | 87 |
| D1 without process-name features (LogReg) | 0.737 | 0.805 | **0.769** ± 0.020 | 0.750-0.798 | **0.743** ± 0.026 | 0.949 | 275 | 99 | 67 |
| A with only rules dated before the recording | 0.741 | 0.401 | **0.520** ± 0.000 | 0.520-0.520 | **0.402** ± 0.000 | 0.718 | 137 | 48 | 205 |
| R with only rules dated before the recording (LogReg) | 0.790 | 0.412 | **0.542** ± 0.003 | 0.537-0.545 | **0.398** ± 0.016 | 0.688 | 141 | 38 | 201 |
| D1 with only rules dated before the recording (LightGBM) | 0.884 | 0.901 | **0.893** ± 0.007 | 0.881-0.901 | **0.906** ± 0.010 | 0.994 | 308 | 40 | 34 |
| D1 with only rules dated before the recording (LogReg) | 0.807 | 0.850 | **0.828** ± 0.014 | 0.804-0.841 | **0.812** ± 0.014 | 0.962 | 291 | 70 | 51 |
| A without Security-log rules (Sysmon/PowerShell rules only) | 0.663 | 0.541 | **0.596** ± 0.000 | 0.596-0.596 | **0.569** ± 0.000 | 0.849 | 185 | 94 | 157 |
| R without Security-log rules (LogReg) | 0.849 | 0.655 | **0.739** ± 0.012 | 0.723-0.753 | **0.610** ± 0.022 | 0.786 | 224 | 40 | 118 |
| D1 without Security-log rules (LightGBM) | 0.871 | 0.897 | **0.884** ± 0.008 | 0.872-0.892 | **0.902** ± 0.011 | 0.994 | 307 | 46 | 35 |

## Earlier complete run without Security-log events (Sysmon + PowerShell only)
Same code and splits before the Security channel was added (neural rows: first neural run, single model).
Kept so the effect of the Security logs can be seen; the main results above supersede it.

### by_recording
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.655 | 0.529 | **0.585** ± 0.000 | 0.585-0.585 | **0.560** ± 0.000 | 0.844 | 180 | 95 | 160 |
| B  Model only - event features (LightGBM) | 0.853 | 0.877 | **0.865** ± 0.007 | 0.856-0.872 | **0.896** ± 0.007 | 0.990 | 298 | 51 | 42 |
| R  Rule features only, learned weights (LogReg) | 0.841 | 0.640 | **0.727** ± 0.007 | 0.717-0.735 | **0.603** ± 0.014 | 0.778 | 218 | 41 | 122 |
| D1 Hybrid - event + rule features (LightGBM) | 0.847 | 0.901 | **0.873** ± 0.008 | 0.860-0.880 | **0.908** ± 0.005 | 0.995 | 306 | 56 | 34 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.817 | 0.808 | **0.812** ± 0.023 | - | **0.795** ± 0.054 | - | 275 | 62 | 65 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.816 | 0.798 | **0.806** ± 0.038 | - | **0.810** ± 0.022 | - | 271 | 61 | 69 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.822 | 0.788 | **0.803** ± 0.033 | - | **0.819** ± 0.046 | - | 268 | 58 | 72 |

### by_technique
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.655 | 0.529 | **0.585** ± 0.000 | 0.585-0.585 | **0.560** ± 0.000 | 0.844 | 180 | 95 | 160 |
| B  Model only - event features (LightGBM) | 0.794 | 0.798 | **0.795** ± 0.018 | 0.774-0.818 | **0.819** ± 0.017 | 0.984 | 271 | 71 | 69 |
| R  Rule features only, learned weights (LogReg) | 0.822 | 0.618 | **0.706** ± 0.013 | 0.686-0.721 | **0.579** ± 0.010 | 0.757 | 210 | 46 | 130 |
| D1 Hybrid - event + rule features (LightGBM) | 0.798 | 0.818 | **0.808** ± 0.020 | 0.781-0.830 | **0.837** ± 0.021 | 0.989 | 278 | 71 | 62 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.652 | 0.812 | **0.712** ± 0.055 | - | **0.770** ± 0.054 | - | 276 | 163 | 64 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.678 | 0.852 | **0.752** ± 0.067 | - | **0.765** ± 0.012 | - | 290 | 144 | 50 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.675 | 0.816 | **0.729** ± 0.083 | - | **0.753** ± 0.062 | - | 278 | 156 | 62 |

### by_time_2020-10
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.729 | 0.551 | **0.628** | single split | **0.578** | 0.848 | 102 | 38 | 83 |
| B  Model only - event features (LightGBM) | 0.806 | 0.562 | **0.662** | single split | **0.774** | 0.981 | 104 | 25 | 81 |
| R  Rule features only, learned weights (LogReg) | 0.787 | 0.459 | **0.580** | single split | **0.402** | 0.621 | 85 | 23 | 100 |
| D1 Hybrid - event + rule features (LightGBM) | 0.810 | 0.762 | **0.786** | single split | **0.806** | 0.983 | 141 | 33 | 44 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.657 | 0.124 | **0.209** | single split | **0.663** | - | 23 | 12 | 162 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.759 | 0.238 | **0.362** | single split | **0.700** | - | 44 | 14 | 141 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.832 | 0.589 | **0.690** | single split | **0.707** | - | 109 | 22 | 76 |

### by_time_2021
| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0.810 | 0.391 | **0.527** | single split | **0.571** | 0.813 | 34 | 8 | 53 |
| B  Model only - event features (LightGBM) | 0.959 | 0.540 | **0.691** | single split | **0.817** | 0.979 | 47 | 2 | 40 |
| R  Rule features only, learned weights (LogReg) | 0.957 | 0.517 | **0.672** | single split | **0.531** | 0.700 | 45 | 2 | 42 |
| D1 Hybrid - event + rule features (LightGBM) | 0.926 | 0.575 | **0.709** | single split | **0.829** | 0.977 | 50 | 4 | 37 |
| D2 Neural encoder + rules, static learned weights - single model (v1 setting) | 0.600 | 0.448 | **0.513** | single split | **0.501** | - | 39 | 26 | 48 |
| D3 Neural encoder + context-dependent rule weights - single model (v1 setting) | 0.818 | 0.621 | **0.706** | single split | **0.785** | - | 54 | 12 | 33 |
| N  Neural encoder only, no rules - single model (v1 setting) | 0.600 | 0.448 | **0.513** | single split | **0.502** | - | 39 | 26 | 48 |

`pre-data rules ablation: 207 rules hit, 105 of them dated before the recording; windows with any hit 401 -> 224`

## SOC view: operating points (P1, split seed 42, pooled out-of-fold)
"own threshold" = the threshold each model chose on its training data (A: a rule of level >= medium fired).
"false-alarm budget x %" = the threshold is set so that at most x % of the benign windows alert (A and R have few
distinct scores, so the achieved rate can be lower than the budget and recall saturates). "attack groups detected" =
attack scenarios (metadata ids) with at least one correctly alerted malicious window. Computed by
`src/s14_soc_stats.py` from the stored predictions.

| system | operating_point | achieved_fpr | recall | precision | false_alarms | false_alarms_per_recording | attack groups detected |
|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | own threshold | 0.021 | 0.550 | 0.629 | 111 | 1.047 | 76/94 |
| A  Rules only (Sigma, fixed severity) | false-alarm budget 0.5% | 0.004 | 0.251 | 0.796 | 22 | 0.208 | 51/94 |
| A  Rules only (Sigma, fixed severity) | false-alarm budget 1.0% | 0.007 | 0.377 | 0.768 | 39 | 0.368 | 64/94 |
| A  Rules only (Sigma, fixed severity) | false-alarm budget 2.0% | 0.012 | 0.471 | 0.722 | 62 | 0.585 | 71/94 |
| A  Rules only (Sigma, fixed severity) | false-alarm budget 5.0% | 0.030 | 0.722 | 0.616 | 154 | 1.453 | 79/94 |
| R  Rule features only, learned weights (LogReg) | own threshold | 0.010 | 0.649 | 0.807 | 53 | 0.500 | 77/94 |
| R  Rule features only, learned weights (LogReg) | false-alarm budget 0.5% | 0.005 | 0.494 | 0.867 | 26 | 0.245 | 65/94 |
| R  Rule features only, learned weights (LogReg) | false-alarm budget 1.0% | 0.009 | 0.620 | 0.819 | 47 | 0.443 | 76/94 |
| R  Rule features only, learned weights (LogReg) | false-alarm budget 2.0% | 0.010 | 0.655 | 0.809 | 53 | 0.500 | 78/94 |
| R  Rule features only, learned weights (LogReg) | false-alarm budget 5.0% | 0.010 | 0.655 | 0.809 | 53 | 0.500 | 78/94 |
| B  Model only - event features (LightGBM) | own threshold | 0.009 | 0.851 | 0.861 | 47 | 0.443 | 89/94 |
| B  Model only - event features (LightGBM) | false-alarm budget 0.5% | 0.005 | 0.775 | 0.911 | 26 | 0.245 | 84/94 |
| B  Model only - event features (LightGBM) | false-alarm budget 1.0% | 0.010 | 0.892 | 0.854 | 52 | 0.491 | 91/94 |
| B  Model only - event features (LightGBM) | false-alarm budget 2.0% | 0.020 | 0.936 | 0.755 | 104 | 0.981 | 94/94 |
| B  Model only - event features (LightGBM) | false-alarm budget 5.0% | 0.050 | 0.962 | 0.559 | 260 | 2.453 | 94/94 |
| D1 Hybrid - event + rule features (LightGBM) | own threshold | 0.012 | 0.904 | 0.837 | 60 | 0.566 | 90/94 |
| D1 Hybrid - event + rule features (LightGBM) | false-alarm budget 0.5% | 0.005 | 0.734 | 0.906 | 26 | 0.245 | 84/94 |
| D1 Hybrid - event + rule features (LightGBM) | false-alarm budget 1.0% | 0.010 | 0.892 | 0.854 | 52 | 0.491 | 88/94 |
| D1 Hybrid - event + rule features (LightGBM) | false-alarm budget 2.0% | 0.020 | 0.956 | 0.759 | 104 | 0.981 | 93/94 |
| D1 Hybrid - event + rule features (LightGBM) | false-alarm budget 5.0% | 0.050 | 0.980 | 0.563 | 260 | 2.453 | 94/94 |
| B  Model only - event features (LogReg) | own threshold | 0.019 | 0.877 | 0.752 | 99 | 0.934 | 90/94 |
| B  Model only - event features (LogReg) | false-alarm budget 0.5% | 0.005 | 0.363 | 0.827 | 26 | 0.245 | 66/94 |
| B  Model only - event features (LogReg) | false-alarm budget 1.0% | 0.010 | 0.754 | 0.832 | 52 | 0.491 | 83/94 |
| B  Model only - event features (LogReg) | false-alarm budget 2.0% | 0.020 | 0.918 | 0.751 | 104 | 0.981 | 94/94 |
| B  Model only - event features (LogReg) | false-alarm budget 5.0% | 0.050 | 0.944 | 0.554 | 260 | 2.453 | 94/94 |
| D1 Hybrid - event + rule features (LogReg) | own threshold | 0.015 | 0.883 | 0.797 | 77 | 0.726 | 91/94 |
| D1 Hybrid - event + rule features (LogReg) | false-alarm budget 0.5% | 0.005 | 0.494 | 0.867 | 26 | 0.245 | 72/94 |
| D1 Hybrid - event + rule features (LogReg) | false-alarm budget 1.0% | 0.010 | 0.801 | 0.840 | 52 | 0.491 | 84/94 |
| D1 Hybrid - event + rule features (LogReg) | false-alarm budget 2.0% | 0.020 | 0.918 | 0.751 | 104 | 0.981 | 94/94 |
| D1 Hybrid - event + rule features (LogReg) | false-alarm budget 5.0% | 0.050 | 0.936 | 0.552 | 260 | 2.453 | 94/94 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | own threshold | 0.061 | 0.868 | 0.481 | 320 | 3.019 | 87/94 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | false-alarm budget 0.5% | 0.005 | 0.795 | 0.913 | 26 | 0.245 | 87/94 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | false-alarm budget 1.0% | 0.010 | 0.865 | 0.851 | 52 | 0.491 | 88/94 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | false-alarm budget 2.0% | 0.020 | 0.918 | 0.751 | 104 | 0.981 | 90/94 |
| N  Neural encoder only, no rules (Transformer) - 3-model ensemble | false-alarm budget 5.0% | 0.050 | 0.924 | 0.549 | 260 | 2.453 | 91/94 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | own threshold | 0.019 | 0.901 | 0.753 | 101 | 0.953 | 86/94 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | false-alarm budget 0.5% | 0.005 | 0.754 | 0.908 | 26 | 0.245 | 85/94 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | false-alarm budget 1.0% | 0.010 | 0.842 | 0.847 | 52 | 0.491 | 87/94 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | false-alarm budget 2.0% | 0.020 | 0.906 | 0.749 | 104 | 0.981 | 88/94 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | false-alarm budget 5.0% | 0.050 | 0.939 | 0.552 | 260 | 2.453 | 90/94 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | own threshold | 0.073 | 0.912 | 0.450 | 382 | 3.604 | 89/94 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | false-alarm budget 0.5% | 0.005 | 0.772 | 0.910 | 26 | 0.245 | 86/94 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | false-alarm budget 1.0% | 0.010 | 0.886 | 0.854 | 52 | 0.491 | 88/94 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | false-alarm budget 2.0% | 0.020 | 0.927 | 0.753 | 104 | 0.981 | 89/94 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | false-alarm budget 5.0% | 0.050 | 0.947 | 0.555 | 260 | 2.453 | 91/94 |

## Paired permutation tests over recordings (P1, split seed 42)
H0: the two systems are exchangeable. Scores are turned into percentile ranks per system; in each permutation the two
systems' outputs are swapped for each recording group with probability 1/2 (5000 permutations, two-sided p).
Small differences between strong systems are not significant with 94 recording groups.

| a | b | d_pr_auc | p_pr_auc | d_f1 | p_f1 | n_groups | n_perm |
|---|---|---|---|---|---|---|---|
| D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | -0.003 | 0.798 | 0.013 | 0.383 | 94 | 5000 |
| D1 Hybrid - event + rule features (LogReg) | B  Model only - event features (LogReg) | 0.030 | 0.227 | 0.028 | 0.233 | 94 | 5000 |
| R  Rule features only, learned weights (LogReg) | A  Rules only (Sigma, fixed severity) | 0.037 | 0.375 | 0.133 | 0.001 | 94 | 5000 |
| D1 Hybrid - event + rule features (LightGBM) | A  Rules only (Sigma, fixed severity) | 0.340 | 0.000 | 0.283 | 0.000 | 94 | 5000 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | D2 Neural encoder + rules, static learned weights - 3-model ensemble | 0.030 | 0.038 | -0.218 | 0.004 | 94 | 5000 |
| D3 Neural encoder + context-dependent rule weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | 0.025 | 0.055 | -0.017 | 0.303 | 94 | 5000 |
| D2 Neural encoder + rules, static learned weights - 3-model ensemble | N  Neural encoder only, no rules (Transformer) - 3-model ensemble | -0.005 | 0.569 | 0.201 | 0.003 | 94 | 5000 |
| D1 Hybrid - event + rule features (LightGBM) | D3 Neural encoder + context-dependent rule weights - 3-model ensemble | 0.015 | 0.456 | 0.267 | 0.005 | 94 | 5000 |

## Worked examples (`case_studies.md`, stage 15)
Six windows chosen by fixed rules from the P1 out-of-fold predictions (split seed 42); for each, D1-LightGBM is
retrained without the window's recording group and its score is split into per-feature contributions (tree SHAP).
Reading of the examples (written for the 2026-12-20 run; see the file for the numbers):
- Where D1 catches what B misses, the rule features carry the decision (e.g. "Dumping of Sensitive Hives Via Reg.EXE"
  + "PsExec Service Child Process Execution"). LightGBM mostly uses the aggregate rule features (number of rules, sum
  of levels) rather than single rule columns.
- Where fixed severities alert on a benign window and D1 does not (WmiPrvSE hosting PowerShell/WinRM, 7 medium rules),
  the rule features still push towards "malicious"; the context features (parent, registry/file activity) and the low
  base rate keep the score below the threshold - context weighting, not ignoring the rules.
- D1's most confident false alarm (cmd.exe spawned by dllhost.exe at high integrity in the CMSTP UAC-bypass recording,
  "UAC Bypass via ICMLuaUtil" fired) is most likely the attack's elevated shell missed by the labels - a label error.
- The most confident miss and one of the catches are services.exe windows labelled malicious only because they
  started a malicious service process (window rule "P spawned a process in M"): a labelling artifact that no
  detector should be expected to flag.

## How often does one system beat another across the 5 CV repeats
| a | b | protocol | f1_wins | pr_auc_wins | n_repeats | mean_d_f1 | mean_d_pr_auc |
|---|---|---|---|---|---|---|---|
| D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | by_recording | 3 | 2 | 5 | 0.002 | -0.001 |
| D1 Hybrid - event + rule features (LightGBM) | B  Model only - event features (LightGBM) | by_technique | 5 | 5 | 5 | 0.020 | 0.015 |
| D1 Hybrid - event + rule features (LogReg) | B  Model only - event features (LogReg) | by_recording | 4 | 5 | 5 | 0.030 | 0.025 |
| D1 Hybrid - event + rule features (LogReg) | B  Model only - event features (LogReg) | by_technique | 3 | 5 | 5 | 0.006 | 0.032 |
| D1 Hybrid - event + rule features (LightGBM) | A  Rules only (Sigma, fixed severity) | by_recording | 5 | 5 | 5 | 0.292 | 0.344 |
| D1 Hybrid - event + rule features (LightGBM) | A  Rules only (Sigma, fixed severity) | by_technique | 5 | 5 | 5 | 0.227 | 0.289 |
| R  Rule features only, learned weights (LogReg) | A  Rules only (Sigma, fixed severity) | by_recording | 5 | 5 | 5 | 0.153 | 0.061 |
| R  Rule features only, learned weights (LogReg) | A  Rules only (Sigma, fixed severity) | by_technique | 5 | 5 | 5 | 0.146 | 0.054 |
| D1 without process-name features (LightGBM) | B without process-name features (LightGBM) | by_recording | 5 | 4 | 5 | 0.029 | 0.009 |
| D1 without process-name features (LightGBM) | B without process-name features (LightGBM) | by_technique | 5 | 5 | 5 | 0.030 | 0.023 |
| D1 without process-name features (LogReg) | B without process-name features (LogReg) | by_recording | 5 | 5 | 5 | 0.080 | 0.046 |
| D1 without process-name features (LogReg) | B without process-name features (LogReg) | by_technique | 5 | 5 | 5 | 0.071 | 0.068 |
| D1 with only rules dated before the recording (LightGBM) | B  Model only - event features (LightGBM) | by_recording | 5 | 4 | 5 | 0.016 | 0.005 |
| D1 with only rules dated before the recording (LightGBM) | B  Model only - event features (LightGBM) | by_technique | 5 | 5 | 5 | 0.023 | 0.019 |

## Paired differences (P1, split seed 42), 1000 bootstrap resamples of recordings, mean [95% CI]
| Comparison | dF1 | dPR-AUC |
|---|---|---|
| D1 Hybrid - event + rule features (LightGBM) vs B  Model only - event features (LightGBM) | +0.013 [-0.017, +0.043] | -0.001 [-0.024, +0.020] |
| D1 Hybrid - event + rule features (LightGBM) vs A  Rules only (Sigma, fixed severity) | +0.282 [+0.214, +0.353] | +0.339 [+0.258, +0.418] |
| D1 Hybrid - event + rule features (LogReg) vs B  Model only - event features (LogReg) | +0.028 [-0.013, +0.072] | +0.032 [-0.016, +0.086] |
| D1 Hybrid - event + rule features (LightGBM) vs R  Rule features only, learned weights (LightGBM) | +0.174 [+0.117, +0.234] | +0.296 [+0.221, +0.371] |
| R  Rule features only, learned weights (LogReg) vs A  Rules only (Sigma, fixed severity) | +0.133 [+0.074, +0.191] | +0.040 [-0.037, +0.118] |
| D1 without process-name features (LightGBM) vs B without process-name features (LightGBM) | +0.031 [-0.002, +0.069] | +0.015 [-0.009, +0.043] |
| D1 without process-name features (LogReg) vs B without process-name features (LogReg) | +0.132 [+0.067, +0.200] | +0.057 [-0.016, +0.131] |
| D1 with only rules dated before the recording (LightGBM) vs B  Model only - event features (LightGBM) | +0.026 [+0.000, +0.052] | +0.013 [-0.003, +0.027] |

## Top learned rule weights (D1, logistic regression, standardised coefficients, fit on all evaluation windows)
| title | level | techniques | lr_std_coef | lgbm_gain | mal_hit | ben_hit |
|---|---|---|---|---|---|---|
| HackTool - Covenant PowerShell Launcher | high | T1059.001;T1564.003 | 0.532 | 0.000 | 5 | 0 |
| Whoami.EXE Execution From Privileged Process | high | T1033 | 0.390 | 7.065 | 10 | 0 |
| New User Created Via Net.EXE | medium | T1136.001 | 0.289 | 0.000 | 3 | 0 |
| Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell | medium | T1047;T1059.001 | 0.281 | 0.000 | 4 | 0 |
| Alternate PowerShell Hosts Pipe | medium | T1059.001 | 0.273 | 7.069 | 10 | 1 |
| Net WebClient Casing Anomalies | high | T1059.001 | 0.264 | 19.198 | 20 | 0 |
| Suspicious Execution of Powershell with Base64 | medium | T1059.001 | 0.261 | 23.699 | 23 | 0 |
| PowerShell Core DLL Loaded By Non PowerShell Process | medium | T1059.001 | 0.258 | 0.000 | 11 | 5 |
| Potential CobaltStrike Process Patterns | high | T1059 | 0.219 | 0.000 | 4 | 0 |
| PSScriptPolicyTest Creation By Uncommon Process | medium | nan | 0.199 | 0.000 | 10 | 7 |
| Remote PowerShell Session Host Process (WinRM) | medium | T1021.006;T1059.001 | 0.153 | 4.778 | 4 | 10 |
| Suspicious Process By Web Server Process | high | T1190;T1505.003 | 0.149 | 0.000 | 3 | 0 |
| WMI Persistence - Script Event Consumer | medium | T1546.003 | 0.139 | 0.000 | 2 | 0 |
| Suspicious PowerShell Parent Process | high | T1059.001 | 0.131 | 0.000 | 6 | 0 |
| Suspicious Group And Account Reconnaissance Activity Using Net.EXE | medium | T1087.001;T1087.002 | 0.127 | 0.000 | 6 | 0 |

Most negative learned rule weights (rules the model learned to discount):
| title | level | techniques | lr_std_coef | lgbm_gain | mal_hit | ben_hit |
|---|---|---|---|---|---|---|
| WmiPrvSE Spawned A Process | medium | T1047 | -0.399 | 0.000 | 6 | 2 |
| Suspicious Processes Spawned by WinRM | high | T1190 | -0.283 | 0.000 | 2 | 6 |
| Potential Remote PowerShell Session Initiated | high | T1021.006;T1059.001 | -0.222 | 0.000 | 2 | 1 |
| Elevated System Shell Spawned From Uncommon Parent Location | medium | T1059 | -0.209 | 101.818 | 0 | 18 |
| Removal of Potential COM Hijacking Registry Keys | medium | T1112 | -0.200 | 0.000 | 1 | 4 |
| Suspicious High IntegrityLevel Conhost Legacy Option | informational | T1202 | -0.176 | 32.765 | 60 | 12 |
| Dynamic .NET Compilation Via Csc.EXE | medium | T1027.004 | -0.160 | 0.000 | 5 | 2 |
| Cmd Launched with Hidden Start Flags to Suspicious Targets | medium | T1564.003 | -0.134 | 0.000 | 3 | 5 |

Top D1-LightGBM features by gain:
| feature | lgbm_gain | lr_std_coef |
|---|---|---|
| S_n_rules | 26788.119 | 0.159 |
| N_img_svchost.exe | 9911.050 | -1.621 |
| F_integrity_high | 5211.618 | 1.451 |
| F_path_users | 4764.070 | 0.925 |
| F_n_image_load | 4488.784 | -0.476 |
| N_img_powershell.exe | 4263.639 | 0.883 |
| F_childcmd_max_ent | 3950.576 | 1.304 |
| F_n_security | 3913.821 | -0.283 |
| F_img_distinct | 3853.828 | -0.521 |
| N_par_svchost.exe | 2687.751 | -1.294 |
| F_user_system | 2414.725 | -0.246 |
| S_sum_level | 2378.221 | 0.208 |
| F_duration_s | 2296.535 | -0.078 |
| F_n_events | 1935.924 | -0.163 |
| F_n_pipe_created | 1641.592 | 0.252 |

## Abstention with conformal prediction (stretch; split seed 42)
Class-conditional (Mondrian) split conformal prediction. Calibration scores = inner out-of-fold predictions on the
training part of each fold (never the test recordings). For level alpha a window gets a label only if exactly one
class has conformal p-value > alpha; otherwise (both labels plausible, or neither) it is **deferred to an analyst**.
Metrics are on the decided windows; alpha = 0 is the same model without abstention.
| system | alpha | deferred_n | deferred_frac | deferred_pos | decided_error_rate | benign_flagged_rate | mal_missed_rate | precision | recall | f1 |
|---|---|---|---|---|---|---|---|---|---|---|
| B_event_model_LGBM | 0.000 | 0 | 0.000 | 0 | 0.018 | 0.009 | 0.149 | 0.861 | 0.851 | 0.856 |
| B_event_model_LGBM | 0.010 | 1695 | 0.306 | 51 | 0.011 | 0.008 | 0.009 | 0.875 | 0.990 | 0.929 |
| B_event_model_LGBM | 0.050 | 56 | 0.010 | 6 | 0.038 | 0.038 | 0.032 | 0.620 | 0.967 | 0.756 |
| B_event_model_LGBM | 0.100 | 452 | 0.081 | 22 | 0.018 | 0.016 | 0.029 | 0.787 | 0.969 | 0.868 |
| B_event_model_LGBM | 0.200 | 1114 | 0.201 | 59 | 0.008 | 0.006 | 0.012 | 0.894 | 0.986 | 0.938 |
| D1_hybrid_LGBM | 0.000 | 0 | 0.000 | 0 | 0.017 | 0.012 | 0.096 | 0.837 | 0.904 | 0.869 |
| D1_hybrid_LGBM | 0.010 | 627 | 0.113 | 38 | 0.011 | 0.010 | 0.009 | 0.855 | 0.990 | 0.918 |
| D1_hybrid_LGBM | 0.050 | 82 | 0.015 | 9 | 0.029 | 0.028 | 0.023 | 0.687 | 0.976 | 0.806 |
| D1_hybrid_LGBM | 0.100 | 445 | 0.080 | 24 | 0.013 | 0.012 | 0.012 | 0.837 | 0.987 | 0.906 |
| D1_hybrid_LGBM | 0.200 | 986 | 0.178 | 54 | 0.008 | 0.006 | 0.006 | 0.897 | 0.993 | 0.942 |
| D1_hybrid_LR | 0.000 | 0 | 0.000 | 0 | 0.021 | 0.015 | 0.117 | 0.797 | 0.883 | 0.838 |
| D1_hybrid_LR | 0.010 | 4624 | 0.834 | 102 | 0.053 | 0.009 | 0.009 | 0.837 | 0.988 | 0.906 |
| D1_hybrid_LR | 0.050 | 244 | 0.044 | 7 | 0.060 | 0.058 | 0.044 | 0.514 | 0.955 | 0.669 |
| D1_hybrid_LR | 0.100 | 341 | 0.061 | 15 | 0.049 | 0.047 | 0.032 | 0.562 | 0.966 | 0.711 |
| D1_hybrid_LR | 0.200 | 1051 | 0.189 | 51 | 0.016 | 0.012 | 0.029 | 0.824 | 0.966 | 0.889 |

Same for P2 (unseen techniques):
| system | alpha | deferred_n | deferred_frac | deferred_pos | decided_error_rate | benign_flagged_rate | mal_missed_rate | precision | recall | f1 |
|---|---|---|---|---|---|---|---|---|---|---|
| B_event_model_LGBM | 0.000 | 0 | 0.000 | 0 | 0.027 | 0.012 | 0.246 | 0.801 | 0.754 | 0.777 |
| B_event_model_LGBM | 0.010 | 2783 | 0.502 | 87 | 0.020 | 0.011 | 0.000 | 0.820 | 1.000 | 0.901 |
| B_event_model_LGBM | 0.050 | 213 | 0.038 | 21 | 0.047 | 0.045 | 0.044 | 0.567 | 0.953 | 0.711 |
| B_event_model_LGBM | 0.100 | 267 | 0.048 | 22 | 0.047 | 0.045 | 0.050 | 0.565 | 0.947 | 0.708 |
| B_event_model_LGBM | 0.200 | 1050 | 0.189 | 84 | 0.015 | 0.012 | 0.009 | 0.797 | 0.988 | 0.882 |
| D1_hybrid_LGBM | 0.000 | 0 | 0.000 | 0 | 0.025 | 0.013 | 0.211 | 0.801 | 0.789 | 0.795 |
| D1_hybrid_LGBM | 0.010 | 957 | 0.173 | 85 | 0.011 | 0.010 | 0.003 | 0.834 | 0.996 | 0.908 |
| D1_hybrid_LGBM | 0.050 | 213 | 0.038 | 10 | 0.037 | 0.034 | 0.064 | 0.635 | 0.934 | 0.756 |
| D1_hybrid_LGBM | 0.100 | 320 | 0.058 | 30 | 0.034 | 0.033 | 0.026 | 0.639 | 0.971 | 0.771 |
| D1_hybrid_LGBM | 0.200 | 923 | 0.166 | 82 | 0.012 | 0.010 | 0.000 | 0.828 | 1.000 | 0.906 |
| D1_hybrid_LR | 0.000 | 0 | 0.000 | 0 | 0.025 | 0.013 | 0.205 | 0.802 | 0.795 | 0.799 |
| D1_hybrid_LR | 0.010 | 4514 | 0.814 | 151 | 0.041 | 0.008 | 0.006 | 0.825 | 0.990 | 0.900 |
| D1_hybrid_LR | 0.050 | 1092 | 0.197 | 19 | 0.058 | 0.049 | 0.018 | 0.556 | 0.981 | 0.710 |
| D1_hybrid_LR | 0.100 | 256 | 0.046 | 14 | 0.063 | 0.063 | 0.018 | 0.496 | 0.982 | 0.659 |
| D1_hybrid_LR | 0.200 | 973 | 0.175 | 73 | 0.017 | 0.014 | 0.012 | 0.786 | 0.985 | 0.875 |

**Why this rule behaves oddly (checked):** with "exactly one plausible label", small alpha defers windows where
*both* labels are plausible and large alpha defers windows where *neither* is (columns deferred_both /
deferred_none in `outputs/05_models/abstention_conformal.csv`), so the number deferred is U-shaped in alpha; and alpha
is a per-class error budget, so alpha = 0.05 allows ~5 % of benign windows to be flagged, more than the F1-chosen
threshold does. The p-values themselves are valid (table below). The proposal's question - how do errors fall as the
share of deferred cases rises - is answered directly in the next section.

## Abstention: error vs share of cases deferred to an analyst (stage 17)
Defer the least certain windows first. Certainty of a window = distance between its score and the fold's
threshold, measured in the empirical CDF of that fold's calibration scores (train side only). Random deferral would
keep the error rate constant. Figure: `risk_coverage.png`.

### by_recording: error rate (%) on the decided windows vs share deferred (mean of split seeds 42-44)
| system | err% defer 0% | err% defer 1% | err% defer 2% | err% defer 5% | err% defer 10% | err% defer 15% | err% defer 20% | err% defer 30% |
|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 4.777 | 4.079 | 3.747 | 2.416 | 2.063 | 2.107 | 2.005 | 2.035 |
| B  Model only - event features (LightGBM) | 1.550 | 1.135 | 0.889 | 0.525 | 0.294 | 0.163 | 0.128 | 0.077 |
| B  Model only - event features (LogReg) | 2.410 | 1.991 | 1.588 | 1.101 | 0.668 | 0.262 | 0.098 | 0.060 |
| D1 Hybrid - event + rule features (LightGBM) | 1.598 | 1.123 | 0.883 | 0.417 | 0.187 | 0.057 | 0.030 | 0.026 |
| D1 Hybrid - event + rule features (LogReg) | 2.079 | 1.633 | 1.410 | 1.018 | 0.634 | 0.290 | 0.225 | 0.197 |
| R  Rule features only, learned weights (LogReg) | 2.896 | 2.671 | 2.447 | 2.182 | 2.264 | 2.262 | 2.201 | 2.283 |

by_recording: counts (false alarms / missed attacks among decided windows; attacks_handled = share of all attack windows that are either alerted or sent to the analyst)
| system | defer_frac | deferred | deferred_pos | false_alarms | missed | attacks_handled |
|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0% | 0.000 | 0.000 | 111.000 | 154.000 | 0.550 |
| A  Rules only (Sigma, fixed severity) | 5% | 277.000 | 154.333 | 21.667 | 105.667 | 0.691 |
| A  Rules only (Sigma, fixed severity) | 10% | 555.000 | 195.667 | 10.333 | 92.667 | 0.729 |
| A  Rules only (Sigma, fixed severity) | 20% | 1109.000 | 213.333 | 9.000 | 80.000 | 0.766 |
| B  Model only - event features (LightGBM) | 0% | 0.000 | 0.000 | 43.333 | 42.667 | 0.875 |
| B  Model only - event features (LightGBM) | 5% | 277.000 | 140.000 | 11.000 | 16.667 | 0.951 |
| B  Model only - event features (LightGBM) | 10% | 555.000 | 279.000 | 4.000 | 10.667 | 0.969 |
| B  Model only - event features (LightGBM) | 20% | 1109.000 | 336.333 | 0.000 | 5.667 | 0.983 |
| B  Model only - event features (LogReg) | 0% | 0.000 | 0.000 | 91.667 | 42.000 | 0.877 |
| B  Model only - event features (LogReg) | 5% | 277.000 | 112.667 | 38.333 | 19.667 | 0.942 |
| B  Model only - event features (LogReg) | 10% | 555.000 | 217.333 | 22.000 | 11.333 | 0.967 |
| B  Model only - event features (LogReg) | 20% | 1109.000 | 337.667 | 0.000 | 4.333 | 0.987 |
| D1 Hybrid - event + rule features (LightGBM) | 0% | 0.000 | 0.000 | 55.333 | 33.333 | 0.903 |
| D1 Hybrid - event + rule features (LightGBM) | 5% | 277.000 | 128.667 | 12.667 | 9.333 | 0.973 |
| D1 Hybrid - event + rule features (LightGBM) | 10% | 555.000 | 274.667 | 4.000 | 5.333 | 0.984 |
| D1 Hybrid - event + rule features (LightGBM) | 20% | 1109.000 | 340.667 | 0.000 | 1.333 | 0.996 |
| D1 Hybrid - event + rule features (LogReg) | 0% | 0.000 | 0.000 | 71.667 | 43.667 | 0.872 |
| D1 Hybrid - event + rule features (LogReg) | 5% | 277.000 | 122.333 | 29.333 | 24.333 | 0.929 |
| D1 Hybrid - event + rule features (LogReg) | 10% | 555.000 | 234.667 | 11.000 | 20.667 | 0.940 |
| D1 Hybrid - event + rule features (LogReg) | 20% | 1109.000 | 332.000 | 0.000 | 10.000 | 0.971 |
| R  Rule features only, learned weights (LogReg) | 0% | 0.000 | 0.000 | 45.000 | 115.667 | 0.662 |
| R  Rule features only, learned weights (LogReg) | 5% | 277.000 | 227.000 | 0.000 | 115.000 | 0.664 |
| R  Rule features only, learned weights (LogReg) | 10% | 555.000 | 229.000 | 0.000 | 113.000 | 0.670 |
| R  Rule features only, learned weights (LogReg) | 20% | 1109.000 | 244.333 | 0.000 | 97.667 | 0.714 |

### by_technique: error rate (%) on the decided windows vs share deferred (mean of split seeds 42-44)
| system | err% defer 0% | err% defer 1% | err% defer 2% | err% defer 5% | err% defer 10% | err% defer 15% | err% defer 20% | err% defer 30% |
|---|---|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 4.777 | 4.079 | 3.765 | 2.505 | 2.057 | 2.114 | 2.065 | 1.957 |
| B  Model only - event features (LightGBM) | 2.470 | 1.954 | 1.576 | 1.075 | 0.648 | 0.240 | 0.158 | 0.043 |
| B  Model only - event features (LogReg) | 2.572 | 2.161 | 1.846 | 1.316 | 0.761 | 0.460 | 0.368 | 0.163 |
| D1 Hybrid - event + rule features (LightGBM) | 2.290 | 1.839 | 1.435 | 0.867 | 0.534 | 0.127 | 0.030 | 0.000 |
| D1 Hybrid - event + rule features (LogReg) | 2.506 | 2.179 | 1.803 | 1.176 | 0.581 | 0.318 | 0.255 | 0.258 |
| R  Rule features only, learned weights (LogReg) | 2.860 | 2.598 | 2.453 | 2.163 | 2.230 | 2.248 | 2.253 | 2.215 |

by_technique: counts (false alarms / missed attacks among decided windows; attacks_handled = share of all attack windows that are either alerted or sent to the analyst)
| system | defer_frac | deferred | deferred_pos | false_alarms | missed | attacks_handled |
|---|---|---|---|---|---|---|
| A  Rules only (Sigma, fixed severity) | 0% | 0.000 | 0.000 | 111.000 | 154.000 | 0.550 |
| A  Rules only (Sigma, fixed severity) | 5% | 277.000 | 155.667 | 19.333 | 112.667 | 0.671 |
| A  Rules only (Sigma, fixed severity) | 10% | 555.000 | 202.000 | 8.667 | 94.000 | 0.725 |
| A  Rules only (Sigma, fixed severity) | 20% | 1109.000 | 213.000 | 8.667 | 83.000 | 0.757 |
| B  Model only - event features (LightGBM) | 0% | 0.000 | 0.000 | 52.000 | 85.000 | 0.751 |
| B  Model only - event features (LightGBM) | 5% | 277.000 | 138.000 | 14.667 | 42.000 | 0.877 |
| B  Model only - event features (LightGBM) | 10% | 555.000 | 281.000 | 3.000 | 29.333 | 0.914 |
| B  Model only - event features (LightGBM) | 20% | 1109.000 | 335.000 | 0.000 | 7.000 | 0.980 |
| B  Model only - event features (LogReg) | 0% | 0.000 | 0.000 | 73.667 | 69.000 | 0.798 |
| B  Model only - event features (LogReg) | 5% | 277.000 | 121.667 | 36.000 | 33.333 | 0.903 |
| B  Model only - event features (LogReg) | 10% | 555.000 | 237.000 | 13.000 | 25.000 | 0.927 |
| B  Model only - event features (LogReg) | 20% | 1109.000 | 325.667 | 0.000 | 16.333 | 0.952 |
| D1 Hybrid - event + rule features (LightGBM) | 0% | 0.000 | 0.000 | 59.667 | 67.333 | 0.803 |
| D1 Hybrid - event + rule features (LightGBM) | 5% | 277.000 | 135.000 | 17.000 | 28.667 | 0.916 |
| D1 Hybrid - event + rule features (LightGBM) | 10% | 555.000 | 276.333 | 4.667 | 22.000 | 0.936 |
| D1 Hybrid - event + rule features (LightGBM) | 20% | 1109.000 | 340.667 | 0.000 | 1.333 | 0.996 |
| D1 Hybrid - event + rule features (LogReg) | 0% | 0.000 | 0.000 | 69.667 | 69.333 | 0.797 |
| D1 Hybrid - event + rule features (LogReg) | 5% | 277.000 | 135.333 | 26.667 | 35.333 | 0.897 |
| D1 Hybrid - event + rule features (LogReg) | 10% | 555.000 | 259.667 | 7.333 | 21.667 | 0.937 |
| D1 Hybrid - event + rule features (LogReg) | 20% | 1109.000 | 330.667 | 0.000 | 11.333 | 0.967 |
| R  Rule features only, learned weights (LogReg) | 0% | 0.000 | 0.000 | 44.667 | 114.000 | 0.667 |
| R  Rule features only, learned weights (LogReg) | 5% | 277.000 | 228.000 | 0.667 | 113.333 | 0.669 |
| R  Rule features only, learned weights (LogReg) | 10% | 555.000 | 230.667 | 0.000 | 111.333 | 0.674 |
| R  Rule features only, learned weights (LogReg) | 20% | 1109.000 | 242.000 | 0.000 | 100.000 | 0.708 |

### Are deferred windows ambiguous or only rare? (10 % deferred, mean of split seeds 42-44)
unseen_name = process name never seen in the training fold; name_in_lt3_train_recs = name seen in < 3 training recordings; pos_rate = share of attack windows.
| protocol | system | part | n | pos_rate | unseen_name | name_in_lt3_train_recs |
|---|---|---|---|---|---|---|
| by_recording | A  Rules only (Sigma, fixed severity) | decided | 4992.000 | 0.029 | 0.034 | 0.072 |
| by_recording | A  Rules only (Sigma, fixed severity) | deferred | 555.000 | 0.353 | 0.059 | 0.132 |
| by_recording | B  Model only - event features (LightGBM) | decided | 4992.000 | 0.013 | 0.021 | 0.056 |
| by_recording | B  Model only - event features (LightGBM) | deferred | 555.000 | 0.503 | 0.170 | 0.270 |
| by_recording | B  Model only - event features (LogReg) | decided | 4992.000 | 0.025 | 0.023 | 0.061 |
| by_recording | B  Model only - event features (LogReg) | deferred | 555.000 | 0.392 | 0.157 | 0.226 |
| by_recording | D1 Hybrid - event + rule features (LightGBM) | decided | 4992.000 | 0.013 | 0.025 | 0.059 |
| by_recording | D1 Hybrid - event + rule features (LightGBM) | deferred | 555.000 | 0.495 | 0.138 | 0.245 |
| by_recording | D1 Hybrid - event + rule features (LogReg) | decided | 4992.000 | 0.022 | 0.027 | 0.064 |
| by_recording | D1 Hybrid - event + rule features (LogReg) | deferred | 555.000 | 0.423 | 0.122 | 0.199 |
| by_recording | R  Rule features only, learned weights (LogReg) | decided | 4992.000 | 0.023 | 0.033 | 0.072 |
| by_recording | R  Rule features only, learned weights (LogReg) | deferred | 555.000 | 0.413 | 0.064 | 0.127 |
| by_technique | A  Rules only (Sigma, fixed severity) | decided | 4992.000 | 0.028 | 0.047 | 0.086 |
| by_technique | A  Rules only (Sigma, fixed severity) | deferred | 555.000 | 0.364 | 0.080 | 0.156 |
| by_technique | B  Model only - event features (LightGBM) | decided | 4992.000 | 0.012 | 0.031 | 0.070 |
| by_technique | B  Model only - event features (LightGBM) | deferred | 555.000 | 0.506 | 0.226 | 0.306 |
| by_technique | B  Model only - event features (LogReg) | decided | 4992.000 | 0.021 | 0.035 | 0.075 |
| by_technique | B  Model only - event features (LogReg) | deferred | 555.000 | 0.427 | 0.187 | 0.261 |
| by_technique | D1 Hybrid - event + rule features (LightGBM) | decided | 4992.000 | 0.013 | 0.035 | 0.073 |
| by_technique | D1 Hybrid - event + rule features (LightGBM) | deferred | 555.000 | 0.498 | 0.189 | 0.279 |
| by_technique | D1 Hybrid - event + rule features (LogReg) | decided | 4992.000 | 0.016 | 0.037 | 0.077 |
| by_technique | D1 Hybrid - event + rule features (LogReg) | deferred | 555.000 | 0.468 | 0.172 | 0.237 |
| by_technique | R  Rule features only, learned weights (LogReg) | decided | 4992.000 | 0.022 | 0.045 | 0.087 |
| by_technique | R  Rule features only, learned weights (LogReg) | deferred | 555.000 | 0.416 | 0.097 | 0.149 |

### Validity of the stage-05 conformal p-values (split seed 42)
Share of windows of each true class whose own label gets p <= alpha; valid conformal prediction keeps this <= alpha (up to noise).
| protocol | system | alpha | miscov_benign | miscov_malicious |
|---|---|---|---|---|
| by_recording | R  Rule features only, learned weights (LogReg) | 0.010 | 0.010 | 0.012 |
| by_recording | R  Rule features only, learned weights (LogReg) | 0.050 | 0.010 | 0.047 |
| by_recording | R  Rule features only, learned weights (LogReg) | 0.100 | 0.010 | 0.056 |
| by_recording | R  Rule features only, learned weights (LogReg) | 0.200 | 0.010 | 0.249 |
| by_recording | B  Model only - event features (LogReg) | 0.010 | 0.008 | 0.003 |
| by_recording | B  Model only - event features (LogReg) | 0.050 | 0.056 | 0.050 |
| by_recording | B  Model only - event features (LogReg) | 0.100 | 0.116 | 0.088 |
| by_recording | B  Model only - event features (LogReg) | 0.200 | 0.215 | 0.161 |
| by_recording | B  Model only - event features (LightGBM) | 0.010 | 0.008 | 0.009 |
| by_recording | B  Model only - event features (LightGBM) | 0.050 | 0.043 | 0.044 |
| by_recording | B  Model only - event features (LightGBM) | 0.100 | 0.099 | 0.094 |
| by_recording | B  Model only - event features (LightGBM) | 0.200 | 0.209 | 0.184 |
| by_recording | D1 Hybrid - event + rule features (LogReg) | 0.010 | 0.009 | 0.009 |
| by_recording | D1 Hybrid - event + rule features (LogReg) | 0.050 | 0.060 | 0.044 |
| by_recording | D1 Hybrid - event + rule features (LogReg) | 0.100 | 0.110 | 0.076 |
| by_recording | D1 Hybrid - event + rule features (LogReg) | 0.200 | 0.204 | 0.178 |
| by_recording | D1 Hybrid - event + rule features (LightGBM) | 0.010 | 0.010 | 0.009 |
| by_recording | D1 Hybrid - event + rule features (LightGBM) | 0.050 | 0.042 | 0.050 |
| by_recording | D1 Hybrid - event + rule features (LightGBM) | 0.100 | 0.093 | 0.082 |
| by_recording | D1 Hybrid - event + rule features (LightGBM) | 0.200 | 0.185 | 0.164 |
| by_technique | R  Rule features only, learned weights (LogReg) | 0.010 | 0.008 | 0.000 |
| by_technique | R  Rule features only, learned weights (LogReg) | 0.050 | 0.009 | 0.056 |
| by_technique | R  Rule features only, learned weights (LogReg) | 0.100 | 0.009 | 0.056 |
| by_technique | R  Rule features only, learned weights (LogReg) | 0.200 | 0.009 | 0.056 |
| by_technique | B  Model only - event features (LogReg) | 0.010 | 0.007 | 0.000 |
| by_technique | B  Model only - event features (LogReg) | 0.050 | 0.040 | 0.029 |
| by_technique | B  Model only - event features (LogReg) | 0.100 | 0.093 | 0.096 |
| by_technique | B  Model only - event features (LogReg) | 0.200 | 0.210 | 0.216 |
| by_technique | B  Model only - event features (LightGBM) | 0.010 | 0.011 | 0.000 |
| by_technique | B  Model only - event features (LightGBM) | 0.050 | 0.045 | 0.044 |
| by_technique | B  Model only - event features (LightGBM) | 0.100 | 0.091 | 0.114 |
| by_technique | B  Model only - event features (LightGBM) | 0.200 | 0.198 | 0.254 |
| by_technique | D1 Hybrid - event + rule features (LogReg) | 0.010 | 0.008 | 0.006 |
| by_technique | D1 Hybrid - event + rule features (LogReg) | 0.050 | 0.049 | 0.018 |
| by_technique | D1 Hybrid - event + rule features (LogReg) | 0.100 | 0.085 | 0.050 |
| by_technique | D1 Hybrid - event + rule features (LogReg) | 0.200 | 0.187 | 0.225 |
| by_technique | D1 Hybrid - event + rule features (LightGBM) | 0.010 | 0.010 | 0.003 |
| by_technique | D1 Hybrid - event + rule features (LightGBM) | 0.050 | 0.042 | 0.082 |
| by_technique | D1 Hybrid - event + rule features (LightGBM) | 0.100 | 0.089 | 0.114 |
| by_technique | D1 Hybrid - event + rule features (LightGBM) | 0.200 | 0.172 | 0.240 |

## Recall per ATT&CK tactic (P1, split seed 42)
| tactic | n_pos | A_rules_fixed_severity | B_event_model_LGBM | D1_hybrid_LGBM |
|---|---|---|---|---|
| TA0002 | 67 | 0.672 | 0.687 | 0.806 |
| TA0003 | 41 | 0.756 | 0.610 | 0.829 |
| TA0004 | 47 | 0.660 | 0.851 | 0.894 |
| TA0005 | 150 | 0.467 | 0.933 | 0.973 |
| TA0006 | 53 | 0.660 | 0.830 | 0.811 |
| TA0007 | 21 | 0.667 | 0.905 | 1.000 |
| TA0008 | 76 | 0.474 | 0.816 | 0.842 |
| TA0009 | 1 | 0.000 | 1.000 | 0.000 |

## Figures
- `pr_curves_by_recording.png`, `pr_curves_by_technique.png` (pooled out-of-fold PR curves, split seed 42 only;
  the AP values in the legend are therefore single-repeat values, not the repeat means of the tables).

## Corrections made during the work (all numbers above are from the corrected pipeline)
- 2026-12-20: Sysmon spells the source/target GUID field `SourceProcessGUID` in event 10 but `SourceProcessGuid`
  in event 8 (CreateRemoteThread). The parser only read the first spelling, so the 350 CreateRemoteThread events
  were not attached to any window and the documented label rule "CreateRemoteThread targets of attack processes are
  malicious" never fired (impact measured before the fix: 2 additional malicious processes). Fixed in
  `s02_parse.py` / `s04_windows.py`; the whole pipeline (stages 02-10, neural included) was re-run.
- The neural 3-model ensemble replaced the single model after the first neural run (see the neural section).

## Limitations (read before quoting any number)
- **Benign data is scarce and not representative.** Benign windows are the background processes that happened
  to run during short (seconds to minutes) attack recordings in one lab. There is almost no benign admin or user
  activity (e.g. benign PowerShell, benign cmd), so a detector can separate "attack" from "Windows background"
  more easily than it could in production. Absolute precision numbers are therefore optimistic.
  The Splunk recordings are partly different: their benign windows include remote-administration automation
  (Ansible over WinRM, AWS SSM) that fires many Sigma rules, and precision there is much lower for every system.
- **Labels are heuristic.** Seeds come from the attacker's console log, then propagate through the process tree.
  Missed attack processes become false "benign" labels; processes in a malicious tree that were benign (e.g.
  conhost) count as malicious. The window rule "P spawned a process in M" also labels services.exe malicious when an
  attack starts a service, and at least one attack process (an elevated cmd.exe in the CMSTP UAC-bypass recording)
  appears to be missed (see the worked examples). 3 metadata ids had no identifiable attack process and were excluded.
- **Sigma rules may have seen these datasets.** OTRF data is public since 2019-2023 and SigmaHQ rules are often
  written or tested with it; see the "rules dated before the recording" ablation.
- **Small number of positives** (342 windows, 106 recordings): confidence intervals are wide;
  differences inside the bootstrap CI are not significant.
- **Time-ordered splits are single splits** (one train/test cut each), so they carry no repeat variance; read
  them as a check of direction, not as precise numbers. Recordings are independent short lab sessions, so
  "later" means newer attack tooling/recordings, not drift of the same hosts.
- **Rename test is a perturbation of recorded logs**, not a new attack recording. Only name fields are changed
  (file name; in the "renamed_pe" variant also OriginalFileName). Hashes, Description, Product, signatures and
  behaviour are unchanged, so detectors keyed on those keep working; a real recompiled tool would differ more.
  Labels are taken from the clean run.
- **Neural ensemble was a change made after seeing first results** (see the neural section); both single-model
  and ensemble numbers are reported, the single-model rows are the pre-change setting.
- **Security-log events** are attached to a process only when their process id maps to a Sysmon process GUID in
  the same recording and host; logon/privilege/object-access events without a usable process (e.g. 4624, 4672,
  4662, 5145) cannot be attached to a window, so Security rules on those events are not used by any detector.
- **Neural encoder is small** (2-layer Transformer, d=64, <= 256 events per window, trained from scratch on
  ~4.4k windows per fold, no pre-training). D4 (rule-guided attention) of the proposal is not built. CPU and GPU
  runs use the same seeds, but GPU kernels are not bit-for-bit deterministic.
- **Fold assignment depends on the scikit-learn version.** StratifiedGroupKFold(shuffle=True) gives different folds
  in newer scikit-learn (checked: 1.10 locally vs the Kaggle image). All reported numbers come from the Kaggle image;
  a re-run elsewhere gives the same protocol but different folds, so numbers move within the repeat spread.
- **Two dataset families only, from two labs.** OTRF (Empire/Covenant/manual attacks, 2019-2023) and Splunk attack_data
  (Atomic Red Team runs in Splunk Attack Range). Splunk labels are noisier (published test commands + ART artifacts;
  about 1-3 % of benign windows are missed attack processes) and its windows have Sysmon only. Cross-dataset numbers are
  single splits. DARPA OpTC and EVTX-ATTACK-SAMPLES are not used.
