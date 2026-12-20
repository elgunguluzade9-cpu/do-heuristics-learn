# Do Heuristics Learn? - mini version (results pipeline)

Elgun Guluzada, Altun Tarverdiyev (UFAZ). Read `results/SUMMARY.md` first (short), then `results/results_table.md` (key findings, all tables,
limitations), then `results/labelling.md`, `results/error_analysis.md`, `results/case_studies.md`.

## Pipeline (each stage = one Kaggle script kernel, account altuntarverdiyev; outputs downloaded to `outputs/<dir>`)
| stage | script | kernel(s) | what it does |
|---|---|---|---|
| 02 | `src/s02_parse.py` | edr-02-parse | download OTRF Security-Datasets (pinned commit), normalise Sysmon / PowerShell / Security events |
| 03 | `src/s03_sigma.py` | edr-03-sigma (03r, 03p, 03s) | run SigmaHQ rules (pinned commit) with pySigma + SQLite |
| 04 | `src/s04_windows.py` | edr-04-windows (04r, 04p, 04s) | process-tree windows, window labels (seeds S1-S5, see labelling.md) |
| 05 | `src/s05_models.py` | edr-05-models | A, B, R, D1 + ablations; P1/P2 grouped CV x 5 seeds, time splits, conformal abstention |
| 06 | `src/s06_events.py` | edr-06-events | ablation: single events instead of windows |
| 07 | `src/s07_neural.py` | edr-07g-neural-gpu | Transformer N, D2 (static rule weights), D3 (context-dependent rule weights) |
| 08/09 | `src/s08_rename.py`, `src/s09_rename_eval.py` | edr-08-rename, edr-08p-rename-pe, edr-09-rename-eval | robustness: binary names changed in recorded logs only |
| 10 | `src/s10_learning_curve.py` | edr-10-learning-curve | learning curve, OTRF |
| 11/12 | `src/s11_splunk_inspect.py`, `src/s12_splunk_parse.py` | edr-11-..., edr-12-splunk-parse | Splunk attack_data (Atomic Red Team) inventory and parsing |
| 13 | `src/s13_cross_dataset.py` | edr-13-cross-dataset | within-Splunk, cross-dataset and pooled experiments |
| 15 | `src/s15_case_studies.py` | edr-15-case-studies | worked examples with per-feature contributions |
| 16 | `src/s16_splunk_learning_curve.py` | edr-16-splunk-lc | learning curve, Splunk |
| 17 | `src/s17_abstention.py` | edr-17-abstention | error vs share deferred to an analyst, rare-vs-ambiguous, conformal validity |
| 18 | `src/s18_cross_bootstrap.py` | edr-18-cross-bootstrap | bootstrap CIs and threshold sensitivity for cross-dataset transfer |
| local | `src/s14_soc_stats.py`, `src/error_analysis.py`, `src/make_report.py` | - | read downloaded outputs only (no model training); write `results/` |

Kernel metadata (inputs = earlier kernels) is in `kaggle/<dir>/kernel-metadata.json`; `./push.sh <dir> <script>`
copies the script and pushes it; `run_chain.sh` / `run_full.sh` push, wait and download in dependency order
(the neural kernel edr-07g-neural-gpu downloads to `outputs/07g_neural_gpu`; copy it to `outputs/07_neural`, which the report reads).

## Re-create the results folder from downloaded outputs
```
python src/error_analysis.py && python src/s14_soc_stats.py && python src/make_report.py
```
All model numbers come from Kaggle runs (scikit-learn 1.6.1, LightGBM 4.6.0). Grouped fold assignment differs
between scikit-learn versions, so re-running stages 05/10 locally with another version gives slightly different numbers.

## Setup
`pip install -r requirements.txt` (versions of the Kaggle image that produced the reported numbers). The raw
normalised event tables (`outputs/*/events.parquet`, ~100 MB) are not in the repository; stages 02, 08 and 12
re-create them from the pinned public datasets. All other stage outputs needed by the local report scripts are included.
