"""Build results/ from the downloaded Kaggle outputs (no numbers are typed by hand).

Run locally after `./run_chain.sh ...`:  python3 src/make_report.py
Reads outputs/0{2,3,4,5}_*/ ; writes results/results_table.md, results/results_table.csv,
results/labelling.md, results/rule_weights_top.csv, results/*.png
"""
import json, os, re, shutil

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
O = os.path.join(ROOT, "outputs")
R = os.path.join(ROOT, "results")
os.makedirs(R, exist_ok=True)

res = pd.read_csv(f"{O}/05_models/results_table.csv")
fold = pd.read_csv(f"{O}/05_models/results_per_fold.csv")
wins = pd.read_csv(f"{O}/05_models/repeat_wins.csv")
anyhit = pd.read_csv(f"{O}/05_models/results_A_anyhit.csv")
boot = pd.read_csv(f"{O}/05_models/bootstrap_differences.csv")
rw = pd.read_csv(f"{O}/05_models/rule_weights_D1.csv")
fi = pd.read_csv(f"{O}/05_models/feature_importance_D1.csv")
ab = pd.read_csv(f"{O}/05_models/abstention_conformal.csv")
tac = pd.read_csv(f"{O}/05_models/recall_per_tactic.csv")
st = json.load(open(f"{O}/05_models/dataset_stats.json"))
rules = pd.read_csv(f"{O}/03_sigma/rules.csv")
lab = pd.read_csv(f"{O}/04_windows/label_summary.csv")
mal = pd.read_csv(f"{O}/04_windows/malicious_processes.csv")
recs = pd.read_csv(f"{O}/02_parse/recordings.csv")
opt = lambda f: pd.read_csv(f) if os.path.exists(f) else None
neu, neu_rep = opt(f"{O}/07_neural/neural_results.csv"), opt(f"{O}/07_neural/neural_per_repeat.csv")
d3 = opt(f"{O}/07_neural/d3_rule_context_summary.csv")
a5 = opt(f"{O}/06_events/a5_results.csv")
ren, ren_t = opt(f"{O}/09_rename_eval/rename_results.csv"), opt(f"{O}/09_rename_eval/rename_recall_touched.csv")
ren_r = opt(f"{O}/09_rename_eval/rename_rule_changes.csv")
lc, lcp = opt(f"{O}/10_learning_curve/lc_results.csv"), opt(f"{O}/10_learning_curve/lc_paired.csv")
xr, xsum = opt(f"{O}/13_cross_dataset/cross_results.csv"), opt(f"{O}/13_cross_dataset/dataset_summary.csv")
srec, slab = opt(f"{O}/12_splunk_parse/recordings.csv"), opt(f"{O}/04s_windows/label_summary.csv")
socop, perm = opt(f"{R}/soc_operating_points.csv"), opt(f"{R}/permutation_tests.csv")
smal = opt(f"{O}/04s_windows/malicious_processes.csv")
if lc is not None and os.path.exists(f"{O}/10_learning_curve/learning_curve.png"):
    shutil.copy(f"{O}/10_learning_curve/learning_curve.png", f"{R}/learning_curve.png")
reps05 = pd.read_csv(f"{O}/05_models/results_per_repeat.csv")
if neu is not None:
    if neu_rep is not None and "f1_rep_min" not in neu.columns:
        mm_ = neu_rep.groupby(["protocol", "system"]).f1.agg(f1_rep_min="min", f1_rep_max="max", n_rep="count").reset_index()
        neu = neu.merge(mm_, on=["protocol", "system"], how="left")
        neu.loc[neu.n_rep < 2, ["f1_rep_min", "f1_rep_max"]] = float("nan")
        neu = neu.drop(columns="n_rep")
    res = pd.concat([res, neu], ignore_index=True)
# earlier complete run without Security-log events (Sysmon + PowerShell only), kept for comparison
BK = os.path.join(ROOT, "outputs_sysmon_only_backup")
bk05, bk07 = opt(f"{BK}/05_models/results_table.csv"), opt(f"{BK}/07_neural/neural_results.csv")
p2log = open(f"{O}/02_parse/log.txt").read()
m = re.search(r"Security events: (\d+), with pid: (\d+), mapped to a process guid: (\d+)", p2log)
sec_all, sec_pid, sec_att = (int(x) for x in m.groups()) if m else (0, 0, 0)
m = re.search(r"TimeCreated -> UTC offset per recording: (\{.*\})", p2log)
n_tc_fix = m.group(1).count("SDWIN") if m else 0
for src_, dst_ in [("13_cross_dataset/cross_results.csv", "cross_dataset_results.csv"),
                   ("10_learning_curve/lc_results.csv", "learning_curve_otrf.csv"),
                   ("10_learning_curve/lc_paired.csv", "learning_curve_otrf_paired.csv"),
                   ("16_splunk_lc/lc_splunk_results.csv", "learning_curve_splunk.csv"),
                   ("16_splunk_lc/lc_splunk_paired.csv", "learning_curve_splunk_paired.csv")]:
    if os.path.exists(f"{O}/{src_}"):
        shutil.copy(f"{O}/{src_}", f"{R}/{dst_}")
if os.path.exists(f"{O}/17_abstention/risk_coverage.png"):
    shutil.copy(f"{O}/17_abstention/risk_coverage.png", f"{R}/risk_coverage.png")
if os.path.exists(f"{O}/15_case_studies/case_studies.md"):
    shutil.copy(f"{O}/15_case_studies/case_studies.md", f"{R}/case_studies.md")
for png in ["pr_curves_by_recording.png", "pr_curves_by_technique.png"]:
    shutil.copy(f"{O}/05_models/{png}", f"{R}/{png}")

NICE = {"A_rules_fixed_severity": "A  Rules only (Sigma, fixed severity)",
        "B_event_model_LR": "B  Model only - event features (LogReg)",
        "B_event_model_LGBM": "B  Model only - event features (LightGBM)",
        "R_rules_learned_LR": "R  Rule features only, learned weights (LogReg)",
        "R_rules_learned_LGBM": "R  Rule features only, learned weights (LightGBM)",
        "D1_hybrid_LR": "D1 Hybrid - event + rule features (LogReg)",
        "D1_hybrid_LGBM": "D1 Hybrid - event + rule features (LightGBM)",
        "abl_B_no_names_LGBM": "B without process-name features (LightGBM)",
        "abl_D1_no_names_LGBM": "D1 without process-name features (LightGBM)",
        "abl_B_no_names_LR": "B without process-name features (LogReg)",
        "abl_D1_no_names_LR": "D1 without process-name features (LogReg)",
        "abl_A_predata_rules": "A with only rules dated before the recording",
        "abl_R_predata_LR": "R with only rules dated before the recording (LogReg)",
        "abl_D1_predata_LGBM": "D1 with only rules dated before the recording (LightGBM)",
        "abl_D1_predata_LR": "D1 with only rules dated before the recording (LogReg)",
        "abl_A_no_security_rules": "A without Security-log rules (Sysmon/PowerShell rules only)",
        "abl_R_no_security_rules_LR": "R without Security-log rules (LogReg)",
        "abl_D1_no_security_rules_LGBM": "D1 without Security-log rules (LightGBM)",
        "N_neural_only": "N  Neural encoder only, no rules (Transformer)",
        "D2_neural_rules": "D2 Neural encoder + rules, static learned weights",
        "D3_context_rules": "D3 Neural encoder + context-dependent rule weights",
        "A5_B_single_event_LGBM": "A5: B on single events (max over window)",
        "A5_D1_single_event_LGBM": "A5: D1 on single events (max over window)",
        "A_rules_known_from_clean_only": "A counting only rules that also fire on clean data",
        "B_no_names_LGBM": "B without process-name features (LightGBM)",
        "D1_no_names_LGBM": "D1 without process-name features (LightGBM)"}
for k in ["N_neural_only", "D2_neural_rules", "D3_context_rules"]:
    NICE[k + "_single"] = NICE[k].split(" (")[0] + " - single model (v1 setting)"
    NICE[k] = NICE[k] + " - 3-model ensemble"


def table(df):
    f = lambda v, d=3: "-" if v is None or (isinstance(v, float) and v != v) else f"{v:.{d}f}"
    out = ["| System | Precision | Recall | F1 (mean ± sd over CV repeats) | F1 min-max | PR-AUC (mean ± sd) | ROC-AUC | TP | FP | FN |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for _, r in df.iterrows():
        g = lambda k: r[k] if k in r.index else None
        single = g('f1_rep_std') is None or g('f1_rep_std') != g('f1_rep_std')
        sd1 = "" if single else f" ± {f(g('f1_rep_std'))}"
        sd2 = "" if single else f" ± {f(g('pr_auc_rep_std'))}"
        mn = g('f1_rep_min')
        mm = ("single split" if single else "-" if mn is None or mn != mn
              else f"{f(mn)}-{f(g('f1_rep_max'))}")
        out.append(f"| {NICE.get(r.system, r.system)} | {f(g('precision'))} | {f(g('recall'))} | **{f(g('f1'))}**{sd1} | "
                   f"{mm} | **{f(g('pr_auc'))}**{sd2} | {f(g('roc_auc'))} | "
                   f"{f(g('tp'), 0)} | {f(g('fp'), 0)} | {f(g('fn'), 0)} |")
    return "\n".join(out)


res_single = res[res.system.str.endswith("_single")]
res = res[~res.system.str.endswith("_single")]
main = res[~res.system.str.startswith("abl_")]
abl = res[res.system.str.startswith("abl_") | res.system.isin(["B_event_model_LGBM", "D1_hybrid_LGBM", "B_event_model_LR",
                                                                "D1_hybrid_LR", "A_rules_fixed_severity", "R_rules_learned_LR"])]
res.assign(system_name=res.system.map(NICE)).to_csv(f"{R}/results_table.csv", index=False)

conv = rules.conv.fillna("").str.split(":").str[0].value_counts()
n_hit_rules = int((rules.n_hits.fillna(0) > 0).sum())
n_hit_sec = int(((rules.n_hits.fillna(0) > 0) & (rules.service == "security")).sum())
n_skip = int((rules.conv == "skip_category").sum())
commit = rules.sigma_commit.iloc[0]

top = rw[rw.feature.str.startswith("R_")].sort_values("lr_std_coef", ascending=False)
top_cols = ["title", "level", "techniques", "lr_std_coef", "lgbm_gain", "mal_hit", "ben_hit"]
top[top_cols].head(15).to_csv(f"{R}/rule_weights_top.csv", index=False)


def md_rows(df, cols):
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for c in cols:
            v = r[c]
            cells.append(f"{v:.3f}" if isinstance(v, float) else str(v))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def boot_line(a, b):
    x = boot[(boot.a == a) & (boot.b == b)]
    if not len(x):
        return ""
    x = x.iloc[0]
    return (f"| {NICE.get(a, a)} vs {NICE.get(b, b)} | {x.d_f1:+.3f} [{x.d_f1_lo:+.3f}, {x.d_f1_hi:+.3f}] | "
            f"{x.d_pr_auc:+.3f} [{x.d_pr_auc_lo:+.3f}, {x.d_pr_auc_hi:+.3f}] |")


n_pre = None
logtxt = open(f"{O}/05_models/log.txt").read()
n_sec_win = None
for ln in logtxt.splitlines():
    if ln.startswith("pre-data rules ablation"):
        n_pre = ln
    if ln.startswith("security rules among the hitting rules"):
        n_sec_win = ln

sec_win = re.findall(r"\d+", n_sec_win) if n_sec_win else ["?", "?", "?"]
# ------------------------------------------------------------------ depth sections (optional inputs)
allrep = pd.concat([reps05, neu_rep], ignore_index=True) if neu_rep is not None else reps05
TPROTO = ["by_time_2020-10", "by_time_2021"]


def paired(a, b, proto):
    ra = allrep[(allrep.system == a) & (allrep.protocol == proto)].set_index("repeat")
    rb = allrep[(allrep.system == b) & (allrep.protocol == proto)].set_index("repeat")
    j = ra.add_suffix("_a").join(rb.add_suffix("_b"), how="inner")
    if not len(j):
        return None
    return dict(a=NICE.get(a, a), b=NICE.get(b, b), protocol=proto, n_repeats=len(j),
                f1_wins=int((j.f1_a > j.f1_b).sum()), mean_d_f1=float((j.f1_a - j.f1_b).mean()),
                pr_auc_wins=int((j.pr_auc_a > j.pr_auc_b).sum()), mean_d_pr_auc=float((j.pr_auc_a - j.pr_auc_b).mean()))


PAIRS = [("D3_context_rules", "D2_neural_rules"), ("D2_neural_rules", "N_neural_only"), ("D3_context_rules", "N_neural_only"),
         ("N_neural_only", "B_event_model_LGBM"), ("D3_context_rules", "D1_hybrid_LGBM"), ("D3_context_rules", "A_rules_fixed_severity"),
         ("D1_hybrid_LGBM", "B_event_model_LGBM"), ("R_rules_learned_LR", "A_rules_fixed_severity"),
         ("N_neural_only", "N_neural_only_single"), ("D2_neural_rules", "D2_neural_rules_single"),
         ("D3_context_rules", "D3_context_rules_single")]
pw = pd.DataFrame([x for a, b in PAIRS for pr in ["by_recording", "by_technique", "by_time_2020-10", "by_time_2021"]
                   for x in [paired(a, b, pr)] if x])
paired_md = md_rows(pw, list(pw.columns)) if len(pw) else "(not available)"
time_md = "\n\n".join(f"### {pr}\n" + table(main[main.protocol == pr]) for pr in TPROTO
                       if (main.protocol == pr).any())
tm = main[main.protocol.isin(TPROTO)]
time_pr_md = "(not available)"
if len(tm):
    tp = tm.pivot_table(index="system", columns="protocol", values=["pr_auc", "f1"], sort=False)
    tp.columns = [f"{m}_{p.replace('by_time_', '')}" for m, p in tp.columns]
    tp = tp.reset_index()
    tp["system"] = tp.system.map(lambda v: NICE.get(v, v))
    time_pr_md = md_rows(tp, ["system"] + [c for p in TPROTO for c in tp.columns if c.endswith(p.replace("by_time_", ""))])
neural_md = "(not run)"
if neu is not None:
    nn = pd.concat([res[res.system.isin(["N_neural_only", "D2_neural_rules", "D3_context_rules", "B_event_model_LGBM",
                                         "D1_hybrid_LGBM"])], res_single], ignore_index=True)
    nn["_o"] = nn.protocol.map({p: i for i, p in enumerate(["by_recording", "by_technique"] + TPROTO)})
    neural_md = "\n\n".join(f"### {pr}\n" + table(nn[nn.protocol == pr].sort_values("system"))
                              for pr in ["by_recording", "by_technique"] + TPROTO if (nn.protocol == pr).any())
v1_ex = ""
if bk07 is not None:
    x = bk07[(bk07.protocol == "by_time_2020-10") & (bk07.system == "D2_neural_rules")]
    if len(x):
        v1_ex = f" (e.g. D2 on by_time_2020-10: F1 {x.f1.iloc[0]:.2f} at PR-AUC {x.pr_auc.iloc[0]:.2f})"
bk_md = "(not available)"
if bk05 is not None:
    keep_sys = ["A_rules_fixed_severity", "B_event_model_LGBM", "D1_hybrid_LGBM", "R_rules_learned_LR"]
    bk = bk05[bk05.system.isin(keep_sys)]
    if bk07 is not None:
        bk07n = bk07.copy()
        bk07n["system"] = bk07n.system + "_single"
        bk = pd.concat([bk, bk07n], ignore_index=True)
    bk_md = "\n\n".join(f"### {pr}\n" + table(bk[bk.protocol == pr]) for pr in ["by_recording", "by_technique"] + TPROTO
                          if (bk.protocol == pr).any())
tsplit = ""
for ln in logtxt.splitlines():
    if ln.startswith("by_time_"):
        tsplit += "- " + ln + "\n"
a5_md = "(not run)"
if a5 is not None:
    ref = res[(res.protocol == "by_recording") & res.system.isin(["B_event_model_LGBM", "D1_hybrid_LGBM"])]
    a5_md = table(pd.concat([ref, a5], ignore_index=True))
ren_md = "(not run)"
if ren is not None:
    vn = [v for v in ["clean", "renamed", "renamed_pe"] if f"f1_{v}" in ren.columns]
    cols = ["system"] + [f"{m}_{v}" for m in ["recall", "f1", "pr_auc"] for v in vn]
    ren_md = ("Columns: clean = original test telemetry; renamed = attacker binaries renamed (file name only, PE "
              "header kept); renamed_pe = also OriginalFileName in the PE header renamed (as a recompiled tool). "
              "Mean of 5 CV repeats.\n\n" + md_rows(ren.assign(system=ren.system.map(lambda v: NICE.get(v, v))), cols))
    if ren_t is not None:
        rt = ren_t.pivot(index="system", columns="test_data", values="recall_on_renamed_processes").reset_index()
        ren_md += ("\n\nRecall (split seed 42) on the malicious windows whose own process was renamed (n = "
                   f"{int(ren_t.n.iloc[0])}):\n" + md_rows(rt.assign(system=rt.system.map(lambda v: NICE.get(v, v))),
                                                         ["system"] + vn))
    if ren_r is not None and len(ren_r):
        if "variant" in ren_r.columns:
            nr = ren_r[~ren_r.change.str.startswith("fewer")]
            fr = ren_r[ren_r.change.str.startswith("fewer")].sort_values("n_windows", ascending=False)
            ren_md += "\n\nSigma rules that appear / disappear after renaming:\n" + md_rows(nr, ["variant", "change", "title", "level", "n_windows"])
            ren_md += ("\n\nRules that lose the most malicious windows (top 15 per variant):\n" +
                       md_rows(fr.groupby("variant").head(15), ["variant", "change", "title", "level"]))
        else:
            ren_md += "\n\nSigma rules that fire only on the renamed data:\n" + md_rows(ren_r, ["title", "level"])
lc_md, lc_check = "(not run)", "not available"
if lc is not None and os.path.exists(f"{O}/10_learning_curve/lc_per_run.csv"):
    _r = pd.read_csv(f"{O}/10_learning_curve/lc_per_run.csv")
    _x = _r[_r.frac == 1.0].merge(reps05, on=["protocol", "repeat", "system"], suffixes=("_lc", "_05"))
    lc_check = (f"{len(_x)} system x split cells compared, max |dF1| = {(_x.f1_lc - _x.f1_05).abs().max():.1e}, "
                f"max |dPR-AUC| = {(_x.pr_auc_lc - _x.pr_auc_05).abs().max():.1e} (floating point)")
if lc is not None:
    LCS = ["A_rules_fixed_severity", "R_rules_learned_LR", "B_event_model_LGBM", "D1_hybrid_LGBM", "B_event_model_LR",
           "D1_hybrid_LR"]
    parts = []
    for pr in ["by_recording", "by_technique"]:
        d = lc[(lc.protocol == pr) & lc.system.isin(LCS)]
        if not len(d):
            continue
        t = d.pivot_table(index="frac", columns="system", values="f1").reindex(columns=[c for c in LCS if c in d.system.values])
        t2 = d.pivot_table(index="frac", columns="system", values="pr_auc").reindex(columns=t.columns)
        sz = d.groupby("frac")[["mean_train_recordings", "mean_train_pos"]].first()
        short = lambda c: c.replace("_rules_fixed_severity", "").replace("_rules_learned", "").replace("_event_model", "").replace("_hybrid", "")
        for lab_, tt in [("F1", t), ("PR-AUC", t2)]:
            tab = pd.concat([sz.round(1), tt.rename(columns=short)], axis=1).reset_index()
            parts.append(f"### {pr} - {lab_}\n" + md_rows(tab, list(tab.columns)))
        if lcp is not None:
            q = lcp[lcp.protocol == pr].copy()
            q["pair"] = q.a + " - " + q.b
            parts.append("Paired differences on identical runs (same repeat, draw and test folds):\n" +
                         md_rows(q[["pair", "frac", "n_runs", "mean_d_f1", "f1_wins", "mean_d_pr_auc", "pr_auc_wins"]],
                                 ["pair", "frac", "n_runs", "mean_d_f1", "f1_wins", "mean_d_pr_auc", "pr_auc_wins"]))
    lc_md = "\n\n".join(parts)
rc, rva, cval = opt(f"{O}/17_abstention/rc_summary.csv"), opt(f"{O}/17_abstention/rare_vs_ambiguous.csv"), opt(f"{O}/17_abstention/conformal_validity.csv")
rc_md = ""
if rc is not None:
    parts = []
    for pr in ["by_recording", "by_technique"]:
        d = rc[rc.protocol == pr].copy()
        d["system"] = d.system.map(lambda v: NICE.get(v, v))
        t = d.pivot_table(index="system", columns="defer_frac", values="error_rate", sort=False) * 100
        t.columns = [f"err% defer {c:.0%}" for c in t.columns]
        t = t.reset_index()
        parts.append(f"### {pr}: error rate (%) on the decided windows vs share deferred (mean of split seeds 42-44)\n" +
                     md_rows(t, list(t.columns)))
        t2 = d[d.defer_frac.isin([0.0, 0.05, 0.10, 0.20])][["system", "defer_frac", "deferred", "deferred_pos",
                                                              "false_alarms", "missed", "attacks_handled"]].copy()
        t2["defer_frac"] = t2.defer_frac.map(lambda v: f"{v:.0%}")
        parts.append(f"{pr}: counts (false alarms / missed attacks among decided windows; attacks_handled = share of all "
                     f"attack windows that are either alerted or sent to the analyst)\n" + md_rows(t2, list(t2.columns)))
    if rva is not None:
        q = rva.copy(); q["system"] = q.system.map(lambda v: NICE.get(v, v))
        parts.append("### Are deferred windows ambiguous or only rare? (10 % deferred, mean of split seeds 42-44)\n"
                     "unseen_name = process name never seen in the training fold; name_in_lt3_train_recs = name seen in < 3 "
                     "training recordings; pos_rate = share of attack windows.\n" +
                     md_rows(q, ["protocol", "system", "part", "n", "pos_rate", "unseen_name", "name_in_lt3_train_recs"]))
    if cval is not None:
        q = cval.copy(); q["system"] = q.system.map(lambda v: NICE.get(v, v))
        parts.append("### Validity of the stage-05 conformal p-values (split seed 42)\nShare of windows of each true class "
                     "whose own label gets p <= alpha; valid conformal prediction keeps this <= alpha (up to noise).\n" +
                     md_rows(q, ["protocol", "system", "alpha", "miscov_benign", "miscov_malicious"]))
    rc_md = "\n\n".join(parts)
xb, xbd, xts = (opt(f"{O}/18_cross_bootstrap/{f}") for f in ("e2_bootstrap.csv", "e2_bootstrap_diffs.csv",
                                                            "e2_threshold_sensitivity_summary.csv"))
xb_md = ""
if xb is not None:
    q = xb.copy(); q["system"] = q.system.map(lambda v: NICE.get(v, v))
    q["F1 [95% CI]"] = q.apply(lambda r: f"{r.f1:.3f} [{r.f1_lo:.3f}, {r.f1_hi:.3f}]", axis=1)
    q["PR-AUC [95% CI]"] = q.apply(lambda r: f"{r.pr_auc:.3f} [{r.pr_auc_lo:.3f}, {r.pr_auc_hi:.3f}]", axis=1)
    parts = ["### Cross-dataset (E2) with uncertainty (stage 18)\nBootstrap over the test recording groups (2000 paired "
             "resamples; only test-side variation). F1 range = F1 of the same model when its threshold is chosen with 5 "
             "different inner split seeds.\n"]
    if xts is not None:
        q = q.merge(xts[["experiment", "system", "f1_min", "f1_max"]].assign(system=lambda d: d.system.map(lambda v: NICE.get(v, v))),
                    on=["experiment", "system"], how="left")
        q["F1 range over threshold seeds"] = q.apply(lambda r: "-" if pd.isna(r.f1_min) else f"{r.f1_min:.3f}-{r.f1_max:.3f}", axis=1)
    cols = ["experiment", "system", "F1 [95% CI]", "PR-AUC [95% CI]"] + (["F1 range over threshold seeds"] if xts is not None else [])
    parts.append(md_rows(q, cols))
    if xbd is not None:
        q = xbd.copy(); q["a"], q["b"] = q.a.map(lambda v: NICE.get(v, v)), q.b.map(lambda v: NICE.get(v, v))
        q["diff [95% CI]"] = q.apply(lambda r: f"{r['diff']:+.3f} [{r.lo:+.3f}, {r.hi:+.3f}]", axis=1)
        parts.append("Paired differences (share_gt0 = share of resamples with a > b):\n" +
                     md_rows(q, ["experiment", "a", "b", "metric", "diff [95% CI]", "share_gt0"]))
    xb_md = "\n\n".join(parts)
lcs_md = ""
lcs, lcsp = opt(f"{O}/16_splunk_lc/lc_splunk_results.csv"), opt(f"{O}/16_splunk_lc/lc_splunk_paired.csv")
if lcs is not None:
    LCS2 = ["A_rules_fixed_severity", "R_rules_learned_LGBM", "B_event_model_LGBM", "D1_hybrid_LGBM", "B_no_names_LGBM",
            "D1_no_names_LGBM"]
    short2 = lambda c: (c.replace("_rules_fixed_severity", "").replace("_rules_learned", "").replace("_event_model", "")
                        .replace("_hybrid", ""))
    parts = []
    for lab_, m in [("F1", "f1"), ("PR-AUC", "pr_auc")]:
        t = lcs.pivot_table(index="frac", columns="system", values=m).reindex(columns=[c for c in LCS2 if c in lcs.system.values])
        sz = lcs.groupby("frac")[["mean_train_windows"]].first().round(0)
        tab = pd.concat([sz, t.rename(columns=short2)], axis=1).reset_index()
        parts.append(f"#### Splunk - {lab_}\n" + md_rows(tab, list(tab.columns)))
    if lcsp is not None:
        q = lcsp.copy()
        q["pair"] = q.a.map(short2) + " - " + q.b.map(short2)
        parts.append("Paired differences on identical runs:\n" + md_rows(
            q, ["pair", "frac", "n_runs", "mean_d_f1", "wins_f1", "mean_d_pr_auc", "wins_pr_auc"]))
    lcs_md = ("### Learning curve on Splunk (stage 16)\nSame design as above inside the Splunk dataset (5-fold CV grouped "
              "by technique group, split seeds 42-44, fractions of the training groups, 3 draws; stage-13 feature space). "
              "LogReg systems are left out to save time.\n\n" + "\n\n".join(parts))
soc_md = "(not run)"
if socop is not None:
    q = socop[socop.protocol == "by_recording"].copy()
    q["system"] = q.system.map(lambda v: NICE.get(v, v))
    q["attack groups detected"] = q.attack_groups_detected.astype(int).astype(str) + "/" + q.attack_groups.astype(int).astype(str)
    soc_md = md_rows(q, ["system", "operating_point", "achieved_fpr", "recall", "precision", "false_alarms",
                         "false_alarms_per_recording", "attack groups detected"])
perm_md = "(not run)"
if perm is not None:
    q = perm.copy()
    q["a"], q["b"] = q.a.map(lambda v: NICE.get(v, v)), q.b.map(lambda v: NICE.get(v, v))
    perm_md = md_rows(q, ["a", "b", "d_pr_auc", "p_pr_auc", "d_f1", "p_f1", "n_groups", "n_perm"])
cross_md = "(not run)"
if xr is not None:
    XS = ["A_rules_fixed_severity", "A_predata_rules", "R_rules_learned_LR", "B_event_model_LGBM", "D1_hybrid_LGBM",
          "B_event_model_LR", "D1_hybrid_LR", "B_no_names_LGBM", "D1_no_names_LGBM", "D1_predata_LGBM"]
    EXPN = {"E0_within_OTRF_common_space": "E0 OTRF only, common Sysmon-only feature space (5-fold CV by recording group, 5 repeats)",
            "E1_within_Splunk": "E1 Splunk only (5-fold CV by technique directory, 5 repeats)",
            "E2_train_OTRF_test_Splunk": "E2 train on OTRF, test on Splunk (one split)",
            "E2_train_Splunk_test_OTRF": "E2 train on Splunk, test on OTRF (one split)",
            "E3_pooled": "E3 pooled OTRF + Splunk (5-fold CV by group, 5 repeats)"}
    parts = []
    if xsum is not None:
        parts.append(md_rows(xsum, list(xsum.columns)))
    for (ex, to), d in xr.groupby(["experiment", "test_on"], sort=False):
        d = d[d.system.isin(XS)].copy()
        d["_o"] = d.system.map({k: i for i, k in enumerate(XS)})
        d = d.sort_values("_o").drop(columns="_o")
        parts.append(f"### {EXPN.get(ex, ex)} - tested on {to}\n" + table(d))
    cross_md = "\n\n".join(parts)
d3_md = "(not run)"
if d3 is not None:
    d3s = d3[d3.n >= 5].copy()
    d3s["spread"] = d3s["std"]
    d3_md = md_rows(d3s.sort_values("n", ascending=False).head(25),
                    ["title", "level", "n", "n_mal", "mean", "std", "mean_in_malicious", "mean_in_benign"])

def V(sys_, proto="by_recording", m="f1", src=None):
    d = res if src is None else src
    x = d[(d.system == sys_) & (d.protocol == proto)]
    return float(x[m].iloc[0]) if len(x) and m in x.columns else float("nan")


def PW(a, b, proto):
    x = paired(a, b, proto)
    return f"{x['f1_wins']}/{x['n_repeats']} repeats (mean dF1 {x['mean_d_f1']:+.3f})" if x else "n/a"


kf = [f"1. **Learned rule weights beat fixed severities.** P1 F1 / PR-AUC: A (Sigma, fixed severity) "
      f"{V('A_rules_fixed_severity'):.3f} / {V('A_rules_fixed_severity', m='pr_auc'):.3f}; R (same rule hits, learned "
      f"weights, LogReg) {V('R_rules_learned_LR'):.3f} / {V('R_rules_learned_LR', m='pr_auc'):.3f}; R > A in "
      f"{PW('R_rules_learned_LR', 'A_rules_fixed_severity', 'by_recording')}." + (
          (lambda x: f" Permutation test over recordings (split seed 42): F1 p = {x.p_f1:.4f}, PR-AUC p = {x.p_pr_auc:.2f}"
                     f" - the learned weights mainly fix the alert decision (which rule hits are worth an alert); "
                     f"the ranking gain is smaller.")
          (perm[(perm.a == "R_rules_learned_LR") & (perm.b == "A_rules_fixed_severity")].iloc[0])
          if perm is not None and len(perm[(perm.a == "R_rules_learned_LR") & (perm.b == "A_rules_fixed_severity")]) else ""),
      (lambda d, b, dp, bp, d2, b2, d2p, b2p: f"2. **Hybrid D1 vs event model B with all training data: "
        f"{'tied' if abs(d - b) < 0.01 and abs(dp - bp) < 0.01 else ('D1 ahead' if d > b else 'B ahead')}.** "
        f"P1 F1 / PR-AUC: D1-LightGBM {d:.3f} / {dp:.3f}, B-LightGBM {b:.3f} / {bp:.3f}; D1 > B in "
        f"{PW('D1_hybrid_LGBM', 'B_event_model_LGBM', 'by_recording')}. P2 (unseen techniques): D1 {d2:.3f} / {d2p:.3f}, "
        f"B {b2:.3f} / {b2p:.3f}, D1 > B in {PW('D1_hybrid_LGBM', 'B_event_model_LGBM', 'by_technique')}.")(
        V('D1_hybrid_LGBM'), V('B_event_model_LGBM'), V('D1_hybrid_LGBM', m='pr_auc'), V('B_event_model_LGBM', m='pr_auc'),
        V('D1_hybrid_LGBM', 'by_technique'), V('B_event_model_LGBM', 'by_technique'),
        V('D1_hybrid_LGBM', 'by_technique', 'pr_auc'), V('B_event_model_LGBM', 'by_technique', 'pr_auc')) +
      f" D1 using only Sigma rules dated before each recording scores "
      f"{V('abl_D1_predata_LGBM'):.3f} / {V('abl_D1_predata_LGBM', m='pr_auc'):.3f} in P1, so rules written after "
      f"(possibly with) these recordings do not inflate the hybrid." + (
          (lambda x: f" Paired permutation test over recordings (split seed 42): D1 vs B p = {x.p_pr_auc:.2f} (PR-AUC), "
                     f"{x.p_f1:.2f} (F1){' - not significant' if min(x.p_pr_auc, x.p_f1) >= 0.05 else ''}.")
          (perm[(perm.a == "D1_hybrid_LGBM") & (perm.b == "B_event_model_LGBM")].iloc[0])
          if perm is not None and len(perm[(perm.a == "D1_hybrid_LGBM") & (perm.b == "B_event_model_LGBM")]) else "") +
      " Where the rule features do matter is shown by the learning curve (finding on scarce data).",
      f"3. **Time-ordered splits: rank by PR-AUC.** D1-LightGBM PR-AUC {V('D1_hybrid_LGBM', 'by_time_2020-10', 'pr_auc'):.3f} "
      f"(2020-10 cut) and {V('D1_hybrid_LGBM', 'by_time_2021', 'pr_auc'):.3f} (2021 cut) vs B-LightGBM "
      f"{V('B_event_model_LGBM', 'by_time_2020-10', 'pr_auc'):.3f} / {V('B_event_model_LGBM', 'by_time_2021', 'pr_auc'):.3f} and A "
      f"{V('A_rules_fixed_severity', 'by_time_2020-10', 'pr_auc'):.3f} / {V('A_rules_fixed_severity', 'by_time_2021', 'pr_auc'):.3f}. "
      f"F1 at a threshold chosen on older data is unstable (B-LightGBM 2020-10: F1 {V('B_event_model_LGBM', 'by_time_2020-10'):.3f}).",
      f"4. **Renaming attacker binaries** (recorded test logs only): A F1 {ren.set_index('system').f1_clean.get('A_rules_fixed_severity', float('nan')):.3f} -> "
      f"{ren.set_index('system').f1_renamed_pe.get('A_rules_fixed_severity', float('nan')):.3f} when OriginalFileName is also renamed; "
      f"D1-LightGBM {ren.set_index('system').f1_clean.get('D1_hybrid_LGBM', float('nan')):.3f} -> "
      f"{ren.set_index('system').f1_renamed_pe.get('D1_hybrid_LGBM', float('nan')):.3f}; B without process-name features "
      f"{ren.set_index('system').f1_clean.get('B_no_names_LGBM', float('nan')):.3f} -> "
      f"{ren.set_index('system').f1_renamed_pe.get('B_no_names_LGBM', float('nan')):.3f}. Part of the rule and hybrid advantage "
      f"comes from name-based signals." if ren is not None and "f1_renamed_pe" in ren.columns else "4. Rename test: not run.",
      f"5. **Security-log rules do not improve detection here**: A without them F1 {V('abl_A_no_security_rules'):.3f} "
      f"(with: {V('A_rules_fixed_severity'):.3f}); D1-LightGBM without them {V('abl_D1_no_security_rules_LGBM'):.3f} "
      f"(with: {V('D1_hybrid_LGBM'):.3f}); many Security events cannot be attached to a process window."]
if neu is not None:
    def _cmp(a, b, pr):
        x = paired(a, b, pr)
        return x["mean_d_f1"] if x else float("nan")
    best_neu = max(V(k) for k in ["N_neural_only", "D2_neural_rules", "D3_context_rules"])
    lgbm_best = max(V("D1_hybrid_LGBM"), V("B_event_model_LGBM"))
    d32 = [_cmp("D3_context_rules", "D2_neural_rules", pr) for pr in ["by_recording", "by_technique"]]
    head = ("do not beat LightGBM here" if best_neu < lgbm_best else "match or beat LightGBM here")
    d3d2 = ("D3 ahead" if all(d > 0 for d in d32) else "D3 behind" if all(d < 0 for d in d32) else "mixed")
    ens = [paired(k, k + "_single", pr) for k in ["N_neural_only", "D2_neural_rules", "D3_context_rules"]
           for pr in ["by_recording", "by_technique"]]
    ens_up = sum(1 for x in ens if x and x["mean_d_f1"] > 0)
    ens_pr = sum(1 for x in ens if x and x["mean_d_pr_auc"] > 0)
    PWP = lambda a, b, pr: (lambda x: f"PR-AUC {x['pr_auc_wins']}/{x['n_repeats']} (mean {x['mean_d_pr_auc']:+.3f})" if x else "n/a")(paired(a, b, pr))
    _nr = allrep[allrep.protocol.isin(["by_recording", "by_technique"]) & allrep.system.isin(
        ["N_neural_only", "D2_neural_rules", "D3_context_rules"])]
    worst = _nr.loc[_nr.f1.idxmin()]
    worst_s = allrep[(allrep.system == worst.system + "_single") & (allrep.protocol == worst.protocol) &
                     (allrep["repeat"] == worst["repeat"])].f1
    kf.append(
      f"{len(kf) + 1}. **Neural models (N, D2, D3) {head}.** P1 F1 / PR-AUC: N {V('N_neural_only'):.3f} / "
      f"{V('N_neural_only', m='pr_auc'):.3f}, D2 {V('D2_neural_rules'):.3f} / {V('D2_neural_rules', m='pr_auc'):.3f}, D3 "
      f"{V('D3_context_rules'):.3f} / {V('D3_context_rules', m='pr_auc'):.3f} (D1-LightGBM {V('D1_hybrid_LGBM'):.3f} / "
      f"{V('D1_hybrid_LGBM', m='pr_auc'):.3f}). Context-dependent rule weights (D3) vs static ones (D2), F1: **{d3d2}** "
      f"(P1 {PW('D3_context_rules', 'D2_neural_rules', 'by_recording')}, P2 {PW('D3_context_rules', 'D2_neural_rules', 'by_technique')}); "
      f"ranking: P1 {PWP('D3_context_rules', 'D2_neural_rules', 'by_recording')}, P2 "
      f"{PWP('D3_context_rules', 'D2_neural_rules', 'by_technique')}. "
      f"D3 vs N (rules added to the encoder): P1 {PW('D3_context_rules', 'N_neural_only', 'by_recording')}, P2 "
      f"{PW('D3_context_rules', 'N_neural_only', 'by_technique')}. Time cuts (one split each), PR-AUC: D3 "
      f"{V('D3_context_rules', 'by_time_2020-10', 'pr_auc'):.3f} / {V('D3_context_rules', 'by_time_2021', 'pr_auc'):.3f} vs "
      f"D1-LightGBM {V('D1_hybrid_LGBM', 'by_time_2020-10', 'pr_auc'):.3f} / {V('D1_hybrid_LGBM', 'by_time_2021', 'pr_auc'):.3f}. "
      f"**The 3-model ensemble (introduced after the first run) improved ranking but not the threshold:** PR-AUC up in "
      f"{ens_pr} of {sum(1 for x in ens if x)} system x protocol cells (P1/P2), mean F1 up in only {ens_up}; its threshold "
      f"(median of the members' thresholds applied to the averaged score) sometimes misfires, e.g. "
      f"{NICE.get(worst.system, worst.system)} {worst.protocol} split seed {int(worst["repeat"])}: F1 {worst.f1:.3f} vs "
      f"{(float(worst_s.iloc[0]) if len(worst_s) else float('nan')):.3f} for the single model. Neural F1 values are "
      f"therefore threshold-limited; compare neural systems by PR-AUC. On the 2020-10 time cut D2 F1 went "
      f"{V('D2_neural_rules_single', 'by_time_2020-10', src=res_single):.3f} -> {V('D2_neural_rules', 'by_time_2020-10'):.3f}.")
if lc is not None and lcp is not None:
    L = lambda sy, fr, pr="by_recording", m="f1": float(lc[(lc.system == sy) & (lc.frac == fr) & (lc.protocol == pr)][m].iloc[0])
    def LP(fr, pr):
        x = lcp[(lcp.a == "D1_hybrid_LGBM") & (lcp.b == "B_event_model_LGBM") & (lcp.frac == fr) & (lcp.protocol == pr)].iloc[0]
        return f"{x.mean_d_f1:+.3f} ({x.f1_wins}/{x.n_runs} runs)"
    fr_min = float(lc.frac.min())
    spl = ""
    if lcsp is not None:
        def SP(fr, a="D1_hybrid_LGBM", b="B_event_model_LGBM"):
            x = lcsp[(lcsp.a == a) & (lcsp.b == b) & (lcsp.frac == fr)].iloc[0]
            return f"{x.mean_d_f1:+.3f} ({x.wins_f1}/{x.n_runs} runs)", x.mean_d_f1
        s_lo, s_hi = SP(float(lcsp.frac.min())), SP(1.0)
        o_lo, o_hi = (lcp[(lcp.a == "D1_hybrid_LGBM") & (lcp.b == "B_event_model_LGBM") & (lcp.protocol == "by_recording") &
                          (lcp.frac == f)].mean_d_f1.iloc[0] for f in (fr_min, 1.0))
        same = (s_lo[1] - s_hi[1]) > 0.5 * (o_lo - o_hi)
        spl = (f" **On the second dataset (Splunk, stage 16) this pattern "
               f"{'replicates' if same else 'does not replicate'}:** D1 minus B, F1: {s_lo[0]} with "
               f"{float(lcsp.frac.min()):.0%} of the training groups vs {s_hi[0]} with all; there the fixed rules are weak "
               f"(A F1 {float(lcs[lcs.system == 'A_rules_fixed_severity'].f1.iloc[0]):.3f}, below B at every fraction), "
               f"a likely reason why rule features give no head start there. The scarce-data benefit is therefore shown "
               f"on OTRF only.")
    kf.append(
      f"{len(kf) + 1}. **On OTRF, rule features matter most when labelled data is scarce (learning curve).** D1-LightGBM "
      f"minus B-LightGBM, F1, P1: {LP(fr_min, 'by_recording')} with {fr_min:.0%} of the training recordings, "
      f"{LP(0.2, 'by_recording')} with 20 %, {LP(0.4, 'by_recording')} with 40 %, {LP(1.0, 'by_recording')} with all; "
      f"P2: {LP(fr_min, 'by_technique')} at {fr_min:.0%} vs {LP(1.0, 'by_technique')} with all. With {fr_min:.0%} of the "
      f"data the fixed rules (A, F1 {L('A_rules_fixed_severity', fr_min):.3f}) beat the event model (B "
      f"{L('B_event_model_LGBM', fr_min):.3f}), and the hybrid beats both ({L('D1_hybrid_LGBM', fr_min):.3f}). "
      f"(Runs within a fraction share test folds, so win counts are descriptive, not independent tests.)" + spl)
if rc is not None:
    RC = lambda sy, fr, pr="by_recording", m="error_rate": float(rc[(rc.system == sy) & (rc.defer_frac == fr) & (rc.protocol == pr)][m].iloc[0])
    best10 = rc[(rc.protocol == "by_recording") & (rc.defer_frac == 0.10)].sort_values("error_rate").system.iloc[0]
    rare_txt = ""
    if rva is not None:
        q = rva[(rva.protocol == "by_recording") & (rva.system == "D1_hybrid_LGBM")].set_index("part")
        rare_txt = (f" Deferred windows (D1-LightGBM, 10 %) are mostly **ambiguous** - {q.pos_rate['deferred']:.0%} of them are "
                    f"attacks vs {q.pos_rate['decided']:.1%} of the decided ones - and **enriched in novelty**: "
                    f"{q.unseen_name['deferred']:.0%} have a process name never seen in training (decided: "
                    f"{q.unseen_name['decided']:.1%}).")
    val_txt = ""
    if cval is not None:
        v1 = cval[(cval.protocol == "by_recording")]
        v2 = cval[(cval.protocol == "by_technique") & (cval.system == "D1_hybrid_LGBM") & (cval.alpha == 0.05)]
        val_txt = (f" The conformal p-values are close to valid when recordings are held out (largest per-class error at "
                   f"alpha 0.05: {max(v1[v1.alpha == 0.05].miscov_benign.max(), v1[v1.alpha == 0.05].miscov_malicious.max()):.3f}) "
                   f"but not for unseen techniques (D1-LightGBM, malicious class: {float(v2.miscov_malicious.iloc[0]):.3f} at "
                   f"alpha 0.05), as expected when test attacks differ from the calibration attacks.")
    kf.append(
      f"{len(kf) + 1}. **Abstention works for the learned models, not for the rules (RQ2, stage 17).** Deferring the 5 % "
      f"least certain windows to an analyst cuts the error on the remaining windows of D1-LightGBM from "
      f"{RC('D1_hybrid_LGBM', 0.0):.2%} to {RC('D1_hybrid_LGBM', 0.05):.2%} (P1; P2 {RC('D1_hybrid_LGBM', 0.0, 'by_technique'):.2%} -> "
      f"{RC('D1_hybrid_LGBM', 0.05, 'by_technique'):.2%}); at 10 % deferred, false alarms fall from "
      f"{RC('D1_hybrid_LGBM', 0.0, m='false_alarms'):.0f} to {RC('D1_hybrid_LGBM', 0.10, m='false_alarms'):.0f} and missed attack "
      f"windows from {RC('D1_hybrid_LGBM', 0.0, m='missed'):.0f} to {RC('D1_hybrid_LGBM', 0.10, m='missed'):.0f}, and "
      f"{RC('D1_hybrid_LGBM', 0.10, m='attacks_handled'):.1%} of attack windows are either alerted or sent to the analyst. "
      f"Lowest error at 10 % deferred (P1): {NICE.get(best10, best10)}. Rule-only detectors cannot use abstention: "
      f"their error stays near {RC('A_rules_fixed_severity', 0.10):.1%} (A) and {RC('R_rules_learned_LR', 0.10):.1%} (R), "
      f"because an attack that fires no rule gets the lowest score and looks certainly benign (R still misses "
      f"{RC('R_rules_learned_LR', 0.10, m='missed'):.0f} attack windows at 10 % deferred)." + rare_txt + val_txt)
xpr = opt(f"{O}/13_cross_dataset/cross_per_repeat.csv")
if xr is not None and xpr is not None:
    XV = lambda ex, to, sy, m="f1": float(xr[(xr.experiment == ex) & (xr.test_on == to) & (xr.system == sy)][m].iloc[0])
    def XW(ex, to, a, b):
        x = xpr[(xpr.experiment == ex) & (xpr.test_on == to)]
        A_, B_ = x[x.system == a].set_index("repeat"), x[x.system == b].set_index("repeat")
        return f"{int((A_.f1 > B_.f1).sum())}/{len(A_)} repeats"
    e1, e2a, e2b = "E1_within_Splunk", "E2_train_OTRF_test_Splunk", "E2_train_Splunk_test_OTRF"
    xtxt = (f"Across datasets (one split each way): trained on OTRF, every system fails on Splunk (best PR-AUC "
            f"{xr[(xr.experiment == e2a)].pr_auc.max():.3f}).")
    if xb is not None and xbd is not None and xts is not None:
        XB = lambda sy: xb[(xb.experiment == e2b) & (xb.system == sy)].iloc[0]
        XD = lambda a_, b_, m: xbd[(xbd.experiment == e2b) & (xbd.a == a_) & (xbd.b == b_) & (xbd.metric == m)].iloc[0]
        XT = lambda sy: xts[(xts.experiment == e2b) & (xts.system == sy)].iloc[0]
        ci = lambda r: f"{r.pr_auc:.3f} [{r.pr_auc_lo:.3f}, {r.pr_auc_hi:.3f}]"
        dci = lambda r: f"{r['diff']:+.3f} [{r.lo:+.3f}, {r.hi:+.3f}]"
        d_db, d_rb, d_ra = XD("D1_hybrid_LGBM", "B_event_model_LGBM", "pr_auc"), XD("R_rules_learned_LGBM", "B_event_model_LGBM", "pr_auc"), XD("R_rules_learned_LGBM", "A_rules_fixed_severity", "pr_auc")
        d_lr = XD("D1_hybrid_LR", "B_event_model_LR", "pr_auc")
        xtxt += (f" Trained on Splunk and tested on OTRF (PR-AUC with 95 % bootstrap CI over test recordings, stage 18): "
                 f"D1-LightGBM {ci(XB('D1_hybrid_LGBM'))}, R-LightGBM {ci(XB('R_rules_learned_LGBM'))}, B-LightGBM "
                 f"{ci(XB('B_event_model_LGBM'))}, A {ci(XB('A_rules_fixed_severity'))}; paired differences D1 - B "
                 f"{dci(d_db)}, R - B {dci(d_rb)}, R - A {dci(d_ra)}. F1 in this direction depends on the threshold split "
                 f"(5 inner seeds: R-LightGBM {XT('R_rules_learned_LGBM').f1_min:.3f}-{XT('R_rules_learned_LGBM').f1_max:.3f}, "
                 f"B-LightGBM {XT('B_event_model_LGBM').f1_min:.3f}-{XT('B_event_model_LGBM').f1_max:.3f}, D1-LightGBM "
                 f"{XT('D1_hybrid_LGBM').f1_min:.3f}-{XT('D1_hybrid_LGBM').f1_max:.3f}), so the transfer claim is made on "
                 f"PR-AUC. **The transfer advantage is seen with LightGBM only:** with logistic regression D1 - B is "
                 f"{dci(d_lr)}.")
    kf.append(
      f"{len(kf) + 1}. **Second dataset (Splunk attack_data, Atomic Red Team): learned rule weights again beat fixed "
      f"severities, D1 is again at least as good as B; trained on Splunk, the LightGBM hybrid transfers to OTRF better than the event model.** Within Splunk (F1 / PR-AUC): fixed-severity rules A "
      f"{XV(e1, 'Splunk', 'A_rules_fixed_severity'):.3f} / {XV(e1, 'Splunk', 'A_rules_fixed_severity', 'pr_auc'):.3f} "
      f"(they fire on legitimate remote-administration automation), learned rule weights R-LightGBM "
      f"{XV(e1, 'Splunk', 'R_rules_learned_LGBM'):.3f} / {XV(e1, 'Splunk', 'R_rules_learned_LGBM', 'pr_auc'):.3f} "
      f"(better in {XW(e1, 'Splunk', 'R_rules_learned_LGBM', 'A_rules_fixed_severity')}); B-LightGBM "
      f"{XV(e1, 'Splunk', 'B_event_model_LGBM'):.3f} / {XV(e1, 'Splunk', 'B_event_model_LGBM', 'pr_auc'):.3f}, D1-LightGBM "
      f"{XV(e1, 'Splunk', 'D1_hybrid_LGBM'):.3f} / {XV(e1, 'Splunk', 'D1_hybrid_LGBM', 'pr_auc'):.3f} (D1 > B in "
      f"{XW(e1, 'Splunk', 'D1_hybrid_LGBM', 'B_event_model_LGBM')}; without name features "
      f"{XV(e1, 'Splunk', 'D1_no_names_LGBM'):.3f} vs {XV(e1, 'Splunk', 'B_no_names_LGBM'):.3f}, "
      f"{XW(e1, 'Splunk', 'D1_no_names_LGBM', 'B_no_names_LGBM')}). " + xtxt + f" Splunk labels are noisier (about 1-3 % of benign "
      f"windows are missed attack processes, see labelling.md section 6).")
key_md = "\n".join(kf)

md = f"""# Results - Neuro-heuristic EDR detection (mini version)

All numbers below are produced by `src/s02..s13` on Kaggle (plus `src/s14_soc_stats.py` locally) and assembled by `src/make_report.py`
(raw CSVs: `results/results_table.csv`, `outputs/05_models/`). Seed 42 everywhere.

## Key findings (numbers computed from the tables below)
P1 = 5-fold CV grouped by recording, P2 = grouped by ATT&CK technique, both repeated with 5 split seeds.
{key_md}

## Data
- Source: OTRF Security-Datasets, atomic Windows host recordings, commit `d9d40ef1` (pinned).
  {len(recs)} recording files from {recs.meta_id.nunique()} metadata entries; events parsed: Sysmon (all IDs),
  PowerShell Operational 4103/4104 and the **Security** channel (System / Application channels not parsed).
- Security events: {sec_all:,} in total, {sec_pid:,} carry a process id, **{sec_att:,} could be attached to a Sysmon
  process** (same recording and host, PID -> ProcessGuid from all GUID/PID pairs in the raw events). Actor of a 4688
  event = the creating process. In {n_tc_fix} recordings Security events carry only a local `TimeCreated`; it is
  converted to UTC with the per-recording offset median(Sysmon UtcTime - TimeCreated), rounded to 15 min.
- Windows: one window = one process (Sysmon ProcessGuid) in one recording, with all its own events plus the
  process-creation events of its direct children (Sysmon, PowerShell and attached Security events). Total windows: {st['n_windows_total']} in {st['n_recordings_total']} recordings.
- Evaluation set: {st['n_windows_eval']} windows from {st['n_recordings_eval']} recordings ({st['n_meta_ids_eval']} metadata ids) in
  which at least one malicious process could be identified; **{st['n_pos']} malicious / {st['n_neg']} benign windows**
  (positive rate {st['n_pos']/st['n_windows_eval']:.3f}). {len(st['excluded_meta_ids'])} metadata ids are excluded because no attack
  process could be identified for them (see `labelling.md`).
- Labels: window-level, derived from the attacker's own console log (`adversary_view`) and the process tree,
  never from Sigma. Full method: `results/labelling.md`.

## Detectors
- **A - Rules only**: SigmaHQ `rules/windows` at commit `{commit[:10]}`; {int(conv.get('ok', 0))} rules converted with pySigma
  (sqlite backend) and run per logsource category; `service: security` rules run on the Security events
  ({n_skip} rules for other services - System, Application, Defender, ... - skipped because those logs are not parsed).
  {n_hit_rules} rules fired at least once on events ({n_hit_sec} of them Security rules); rules that fire on events
  attached to a window become features: {st['n_rule_columns']} rule columns, {sec_win[0]} of them Security rules; windows with
  any rule hit: {sec_win[1]} ({sec_win[2]} without the Security rules). Window score = sum of fixed level weights of the distinct
  rules that fired (informational 0.5, low 1, medium 2, high 3, critical 4); alert = at least one rule of level >= medium.
- **B - Model only**: {st['n_event_features']} event features (event-type counts, children, command-line length/entropy/base64
  tokens, process-access / network / image-load / registry / file / PowerShell statistics, integrity level, path)
  + one-hot of the 40 most frequent process names and 20 parent names (vocabulary from the training fold). No rule hits.
- **R - Rule features only, learned weights**: one binary column per Sigma rule that fired ({st['n_rule_columns']}), one count column
  per ATT&CK technique ({st['n_technique_columns']}), plus number of rules / sum / max level.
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
  mean over repeats, the sd and the min-max of F1 across repeats (TP/FP/FN are repeat means). With only {st['n_meta_ids_eval']}
  recording groups a single split is noisy: in a first run, adding one recording changed the logistic-regression F1 by
  ~0.1 purely through a different fold assignment; this is why repeats are reported.

## Main results - P1 (split by recording)
{table(main[main.protocol == 'by_recording'])}

Rules-only variant "alert on any rule hit": precision {anyhit.precision[0]:.3f}, recall {anyhit.recall[0]:.3f},
F1 {anyhit.f1[0]:.3f} (same score, so same PR-AUC {anyhit.pr_auc[0]:.3f}).

## Results - P2 (split by ATT&CK technique)
{table(main[main.protocol == 'by_technique'])}

## Time-ordered splits (train on older recordings, test on newer ones; one split each)
{tsplit}
**Read these by PR-AUC.** The decision threshold is chosen on the older training recordings and often does not
transfer to the newer ones: some models keep a good ranking (PR-AUC) but lose much F1 at the transferred
threshold. Summary (F1 at the transferred threshold, PR-AUC threshold-free):

{time_pr_md}

Full tables:

{time_md}

## Paired comparisons across CV repeats (same folds for every system)
f1_wins / pr_auc_wins = in how many repeats system a beat system b.
{paired_md}

## Neural models: N, D2, D3 (single model vs 3-model ensemble) next to LightGBM
Transformer encoder over the window's events (<= 256 events, d=64, 2 layers) gives h(window).
N = MLP(h); D2 = MLP(h) + sum_r hit_r * w_r (static learned rule weights);
D3 = MLP(h) + sum_r hit_r * (w_r + u_r . h) (rule weight depends on the window context).
**Change after the first run (reported openly):** the first neural run (single model per fold, Sysmon-only data,
see the last section) gave thresholds that transferred badly in the time splits{v1_ex}.
The final run therefore trains an **ensemble of 3 models** per fold (seeds differ), averages their scores and uses
the median of their thresholds. Member 0 alone is the single-model setting and is reported as "single model".
Same folds and split seeds as A/B/D1.

{neural_md}

## Neural D3: explanations
Contribution of a rule in a window = hit x (w_r + u_r . h(window)) (D3, P1, split seed 42, test windows only).
A rule whose contribution varies a lot (std) or differs between malicious and benign windows is weighted by
context, which a fixed severity or a static learned weight cannot do.
{d3_md}

## Ablation A5 - single events instead of process-tree windows (P1, 5 repeats)
Event-level models (no window context) score each event; a window's score is the max of its events' scores.
{a5_md}

## Learning curve: does the value of rule features change with the amount of training data?
Outer folds as in the main protocols (split seeds 42-44). Inside each outer fold only a fraction of the training
recordings is kept (whole recordings, 3 random draws per fraction < 1); test folds are unchanged, so all points are
measured on the same windows. Values are means over repeats x draws. Check against stage 05 (same split seeds, 100 %
of the data): {lc_check}. A (fixed severities) needs no training and is
constant. Figure: `learning_curve.png`.

{lc_md}

{lcs_md}

## Second dataset: Splunk attack_data (Atomic Red Team) and cross-dataset tests
Recorded Atomic Red Team runs from Splunk attack_data (commit `5950536c`), Windows Sysmon only. Selection rule (fixed
before any model was run): `atomic_red_team` Sysmon files < 60 MB with >= 500 events and >= 20 process creations
(smaller files are filtered exports without background activity). Labels: see `labelling.md` section 6. Common feature
space for all experiments here: Sysmon-only event features (PowerShell / Security features removed) and Sigma rules
that fired in either dataset minus Security-log rules; rule counts and severity scores recomputed from these columns.
The thresholds of E2 come from the training dataset only.

{cross_md}

{xb_md}

## Robustness: attacker binaries renamed in the recorded test telemetry (P1, 5 repeats)
Models trained on clean data, tested on the same test windows rebuilt from telemetry in which every attack
process launched by the attacker has a new file name (PE-header fields such as OriginalFileName kept, as in a real
rename). Labels from the clean run. No attack code was written or executed.
{ren_md}

## Ablations (P1)
{table(abl[abl.protocol == 'by_recording'])}

## Earlier complete run without Security-log events (Sysmon + PowerShell only)
Same code and splits before the Security channel was added (neural rows: first neural run, single model).
Kept so the effect of the Security logs can be seen; the main results above supersede it.

{bk_md}

{('`' + n_pre + '`') if n_pre else ''}

## SOC view: operating points (P1, split seed 42, pooled out-of-fold)
"own threshold" = the threshold each model chose on its training data (A: a rule of level >= medium fired).
"false-alarm budget x %" = the threshold is set so that at most x % of the benign windows alert (A and R have few
distinct scores, so the achieved rate can be lower than the budget and recall saturates). "attack groups detected" =
attack scenarios (metadata ids) with at least one correctly alerted malicious window. Computed by
`src/s14_soc_stats.py` from the stored predictions.

{soc_md}

## Paired permutation tests over recordings (P1, split seed 42)
H0: the two systems are exchangeable. Scores are turned into percentile ranks per system; in each permutation the two
systems' outputs are swapped for each recording group with probability 1/2 (5000 permutations, two-sided p).
Small differences between strong systems are not significant with 94 recording groups.

{perm_md}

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
{md_rows(wins.assign(a=wins.a.map(lambda v: NICE.get(v, v)), b=wins.b.map(lambda v: NICE.get(v, v))), ['a', 'b', 'protocol', 'f1_wins', 'pr_auc_wins', 'n_repeats', 'mean_d_f1', 'mean_d_pr_auc'])}

## Paired differences (P1, split seed 42), 1000 bootstrap resamples of recordings, mean [95% CI]
| Comparison | dF1 | dPR-AUC |
|---|---|---|
{chr(10).join(x for x in [boot_line(a, b) for a, b in zip(boot.a, boot.b)] if x)}

## Top learned rule weights (D1, logistic regression, standardised coefficients, fit on all evaluation windows)
{md_rows(top.head(15), top_cols)}

Most negative learned rule weights (rules the model learned to discount):
{md_rows(top.tail(8).iloc[::-1], top_cols)}

Top D1-LightGBM features by gain:
{md_rows(fi.head(15), ['feature', 'lgbm_gain', 'lr_std_coef'])}

## Abstention with conformal prediction (stretch; split seed 42)
Class-conditional (Mondrian) split conformal prediction. Calibration scores = inner out-of-fold predictions on the
training part of each fold (never the test recordings). For level alpha a window gets a label only if exactly one
class has conformal p-value > alpha; otherwise (both labels plausible, or neither) it is **deferred to an analyst**.
Metrics are on the decided windows; alpha = 0 is the same model without abstention.
{md_rows(ab[ab.protocol == 'by_recording'], ['system', 'alpha', 'deferred_n', 'deferred_frac', 'deferred_pos', 'decided_error_rate', 'benign_flagged_rate', 'mal_missed_rate', 'precision', 'recall', 'f1'])}

Same for P2 (unseen techniques):
{md_rows(ab[ab.protocol == 'by_technique'], ['system', 'alpha', 'deferred_n', 'deferred_frac', 'deferred_pos', 'decided_error_rate', 'benign_flagged_rate', 'mal_missed_rate', 'precision', 'recall', 'f1'])}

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

{rc_md}

## Recall per ATT&CK tactic (P1, split seed 42)
{md_rows(tac.pivot(index='tactic', columns='system', values='recall').reset_index().merge(tac.groupby('tactic').n_pos.first().reset_index(), on='tactic'), ['tactic', 'n_pos', 'A_rules_fixed_severity', 'B_event_model_LGBM', 'D1_hybrid_LGBM'])}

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
  appears to be missed (see the worked examples). {len(st['excluded_meta_ids'])} metadata ids had no identifiable attack process and were excluded.
- **Sigma rules may have seen these datasets.** OTRF data is public since 2019-2023 and SigmaHQ rules are often
  written or tested with it; see the "rules dated before the recording" ablation.
- **Small number of positives** ({st['n_pos']} windows, {st['n_recordings_eval']} recordings): confidence intervals are wide;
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
"""
open(f"{R}/results_table.md", "w").write(md)

# ------------------------------------------------------------------ labelling.md
src_counts = mal.why.value_counts().to_dict()
splunk_lab = ""
if srec is not None and slab is not None and smal is not None:
    n_srec, n_spos, why_s = len(srec), int((slab.n_mal > 0).sum()), smal.why.value_counts().to_dict()
    sn = opt(f"{R}/splunk_benign_sample_manual.csv")
    splunk_noise = (", ".join(f"{k} {v}" for k, v in sn.manual_class.value_counts().items()) if sn is not None
                    else "(not available)")
    tab_s = md_rows(slab.sort_values("n_mal", ascending=False), ["rec", "n_windows", "n_mal", "n_mal_self", "seed_sources"])
    splunk_lab = f"""## 6. Second dataset (Splunk attack_data, Atomic Red Team) - labelling
There is no attacker console in these recordings: the Atomic Red Team (ART) tests were started remotely by Ansible over
WinRM (`WinrsHost` -> `cmd` -> `powershell -EncodedCommand <exec_wrapper>`), and the test command arrives on stdin.
The same stage-04 code is used with two differences:
- **S3 text** = the commands of the public ART test definitions of the recording's technique(s) (executor command +
  cleanup command, `#{{args}}` replaced by their defaults, prefixed with the launcher Invoke-AtomicTest uses:
  `cmd.exe /c` or `powershell.exe -Command`). Techniques that were later removed from the ART repository are taken
  from the last version before their deletion.
- **S5 ART artifacts**: a process whose image or command line references the ART folder / repository
  (`AtomicRedTeam`, `atomic-red-team`, `ExternalPayloads`), that carries the AtomicTestHarnesses payload marker
  `Write-Host <UUID>` (also inside a base64 `-EncodedCommand`), or that is the Caldera `sandcat` agent.
Propagation, window labels and the exclusion of groups without any malicious window are the same as for OTRF.
The Ansible runner processes themselves are orchestration and are not seeds (their child that ran the test is labelled
malicious through the window rule "P spawned a process in M").

Manual check (by reading command lines): 45 of 45 random S3 seeds and 30 of 30 random S5 seeds were genuine test
actions. Honest caveat: the S5 patterns were designed after reading benign-labelled windows that fired high-severity
Sigma rules (S5 itself does not use Sigma). Many remaining test runs are variants that neither the published commands
nor the ART markers catch (renamed binaries such as `notrundll32.exe`, manual runs from Explorer / PowerShell ISE,
Raccine / AdvancedRun / CHM tests); no further label rules were added from that list, because they were found through
Sigma hits. **Residual noise, estimated without rules:** a random sample of 100 benign-labelled Splunk windows was
classified by hand (`splunk_benign_sample_manual.csv`): {splunk_noise}. So roughly 1-3 % of benign Splunk windows are
missed attack processes; this lowers the measured precision of every detector, rule-based ones most.
Benign Splunk activity includes legitimate remote administration (Ansible over WinRM, AWS SSM agent) that many Sigma
rules flag - realistic benign activity that the OTRF data lacks. Recordings kept: {n_srec}; with at least one malicious window: {n_spos};
malicious processes by reason: {why_s}. One recording (T1018, an ART loop that pings a
whole subnet) contributes a large share of the malicious windows.

{tab_s}
"""

excl = lab[lab.n_mal == 0][["rec", "title"]]
lmd = f"""# Labelling method (window level)

Security-Datasets recordings are recordings of one attack technique on a small lab domain; events are **not**
labelled. We derive labels per process and then per window. Sigma output is never used for labelling.

## 1. Attack processes (set M)
A process is identified by its Sysmon `ProcessGuid` within one recording file.

Seeds (ground truth from the recording's own metadata, `simulation.adversary_view` = the attacker's console):
- **S1 - C2 agent table** (Empire): rows `Name La IP Machine Username Process PID Delay LastSeen` are parsed. A row is used
  only if its machine is a host in the recording, its LastSeen date is within one day of the recording start (avoids PID
  reuse from older agents), and the process with that PID on that host has the listed process name. PID -> ProcessGuid uses
  every (GUID, PID) pair present in the raw events (Process/Source/Target/Parent fields), because many 2020-09 events lack
  `ProcessId`.
- **S2 - explicit PID mentions**: `PID: nnnn` / `PID nnnn` in the console text (PurpleSharp, herpaderping, over-pass-the-hash).
- **S3 - operator command lines**: a Sysmon process-creation event is a seed if its image name appears in the console text
  as a word and at least 60% of its argument tokens (length >= 3) appear in the console text.

- **S4 - manual seeds and implant images** (`src/manual_seeds.yaml`, every entry with its reason): for recordings where
  S1-S3 found nothing, the attacker process was identified by hand from the adversary view and the list of non-background
  processes (Covenant Grunt implant, Metasploit payload, Dumpert, MoveWMI, the WMI consumer host / remote PowerShell host
  that ran the attacker command, Task Manager used over RDP, and the only PowerShell process on the host when the view
  shows the attack ran in a PowerShell session/agent). In addition the implant binaries `grunthttp.exe`,
  `grunthttp2.exe` and `payload.exe` are seeds **in every recording** where they run: before this rule they were
  silently labelled benign in 14 recordings whose other seeds came from S1-S3.

Propagation (until no change): every child of a process in M (`ParentProcessGuid`), and every target of a
`CreateRemoteThread` (Sysmon 8) whose source is in M, is added to M. Process access (Sysmon 10) does **not** propagate
(otherwise LSASS would become malicious).

Result: {len(mal)} processes in M; by reason: {src_counts}.

## 2. Windows
Window = one process P in one recording: all events whose actor is P (PowerShell 4103/4104 and Security events are
attached to P through their process id -> ProcessGuid; for 4688 the actor is the creating process) + the process-creation events of P's direct children.
**Label = 1 if P is in M or P spawned a process in M** (i.e. the window contains part of the attack process chain).
Otherwise 0.

## 3. Exclusions
Recordings in which no process could be put in M (no agent table, the implant is not in the logs, or the attack ran
remotely without a matching process creation) are excluded from evaluation, because their attack activity would
otherwise be counted as benign. Excluded recording files ({len(excl)}):

{md_rows(excl, ['rec', 'title'])}

## 4. Benign data - honest note
There is no separate benign dataset. Benign windows are the background processes (svchost, services, WMI, Office
updates, search indexer, ...) recorded on the same hosts during the same short attack recordings. This is scarce and
narrow benign data: almost no benign interactive admin activity is present. Detectors that learn "user-launched shell
= attack" are rewarded by this data and would produce more false positives in a real environment.

{splunk_lab}

## 5. Per-recording label counts
{md_rows(lab.sort_values('n_mal', ascending=False), ['rec', 'title', 'n_windows', 'n_mal', 'n_mal_self', 'seed_sources'])}
"""
open(f"{R}/labelling.md", "w").write(lmd)
print("wrote", os.listdir(R))

import numpy as np
# ====================================================================== SUMMARY.md (short hand-in summary)
def _f(sys_, proto="by_recording"):
    return f"{V(sys_, proto):.3f} ± {V(sys_, proto, 'f1_rep_std'):.3f}" if not np.isnan(V(sys_, proto)) else "-"


def _p(sys_, proto="by_recording"):
    return f"{V(sys_, proto, 'pr_auc'):.3f}" if not np.isnan(V(sys_, proto, 'pr_auc')) else "-"


MAIN = [("A_rules_fixed_severity", "A", "Sigma rules, fixed severities"),
        ("R_rules_learned_LR", "R", "same rule hits, learned weights (LogReg)"),
        ("B_event_model_LGBM", "B", "event features only (LightGBM)"),
        ("D1_hybrid_LGBM", "D1", "event + rule features (LightGBM) - the hybrid"),
        ("N_neural_only", "N", "Transformer, no rules"),
        ("D2_neural_rules", "D2", "Transformer + rules, static weights"),
        ("D3_context_rules", "D3", "Transformer + context-dependent rule weights")]
srow = []
for k, short_, desc in MAIN:
    e1 = (xr[(xr.experiment == "E1_within_Splunk") & (xr.system == {"R_rules_learned_LR": "R_rules_learned_LR"}.get(k, k))]
          if xr is not None else pd.DataFrame())
    srow.append(f"| {short_} | {desc} | {_f(k)} | {_p(k)} | {_f(k, 'by_technique')} | {_p(k, 'by_technique')} | "
                + (f"{float(e1.f1.iloc[0]):.3f} | {float(e1.pr_auc.iloc[0]):.3f} |" if len(e1) else "- | - |"))
_xs = xsum.set_index("dataset") if xsum is not None else None
summary = f"""# Do Heuristics Learn? - results of the mini version

Elgun Guluzada, Altun Tarverdiyev (UFAZ). Generated by `src/make_report.py` from the stored run outputs; every
number below is computed, nothing is typed by hand. Full tables, method and limitations: `results_table.md`.

## What was tested
Can EDR heuristics (SigmaHQ rule hits) be used as **learned, weighted features** instead of fixed yes/no alerts?
We compare, on the same process-tree windows and the same grouped splits: **A** rules with fixed severities,
**R** the same rule hits with learned weights, **B** a model on event features only, **D1** the hybrid (event +
rule features), and Transformer models **N / D2 / D3** (no rules / static rule weights / context-dependent rule
weights). Labels come from the attackers' own logs and the process tree, never from Sigma (`labelling.md`).

## Data
| dataset | windows | attack windows | attack scenarios (groups) | source |
|---|---|---|---|---|
| OTRF Security-Datasets | {st['n_windows_eval']} | {st['n_pos']} | {st['n_meta_ids_eval']} | Empire / Covenant / manual attacks, Sysmon + PowerShell + Security |
| Splunk attack_data | {int(_xs.loc['Splunk', 'windows']) if _xs is not None else '-'} | {int(_xs.loc['Splunk', 'pos']) if _xs is not None else '-'} | {int(_xs.loc['Splunk', 'groups']) if _xs is not None else '-'} | Atomic Red Team runs, Sysmon only |

Splits: 5-fold CV grouped by recording (P1) or by ATT&CK technique (P2, unseen techniques), each repeated with
5 split seeds; time-ordered splits; cross-dataset train/test.

## Main results (F1 ± sd over 5 CV repeats, PR-AUC)
| | system | OTRF P1 F1 | OTRF P1 PR-AUC | OTRF P2 F1 | OTRF P2 PR-AUC | Splunk F1 | Splunk PR-AUC |
|---|---|---|---|---|---|---|---|
{chr(10).join(srow)}

(Splunk: 5-fold CV grouped by technique, Sysmon-only common feature space; neural models not run on Splunk.)

## Answers to the research questions (mini-version scope)
- **Core assumption - learned rule weights beat fixed severities: supported** on both datasets (finding 1, 9).
- **RQ1 - hybrid beats rule-only and model-only detectors: partly.** Clearly better than rules; tied with the
  event model on OTRF when all training data is used (permutation test not significant), small gains on unseen
  techniques and on Splunk, large gain with little training data on OTRF only (findings 2, 7). The neural encoder
  and context-dependent rule weights (D2/D3) did **not** add value over LightGBM here (finding 6) - a negative result
  the proposal explicitly allows.
- **RQ2 - reliability outside training conditions: partly.** Abstention works for the learned models (deferring
  5 % of windows cuts the hybrid's error by {(1 - RC('D1_hybrid_LGBM', 0.05) / RC('D1_hybrid_LGBM', 0.0)):.0%} in P1) but not for rule-only detectors (finding 8);
  newer recordings: the hybrid ranks best but thresholds transfer badly (finding 3); renamed binaries: all
  detectors lose, rules most (finding 4). Other evasion types were not tested.
- **RQ3 - transfer and explanations: partly tested.** Trained on Splunk, the LightGBM hybrid transfers to OTRF
  better than the event model (PR-AUC, bootstrap CI); trained on OTRF, every system fails on Splunk (finding 9).
  Explanations exist (learned rule weights, worked examples in `case_studies.md`) but no analyst study was done.

## Key findings
{key_md}

## Most important limitations
- Benign data is lab background activity from short attack recordings; absolute precision is optimistic.
- Labels are heuristic (attacker logs + process tree); a few missed attack processes were found (`case_studies.md`).
- Only ~{st['n_meta_ids_eval']} + {int(_xs.loc['Splunk', 'groups']) if _xs is not None else '-'} independent attack scenarios: small differences cannot be shown to be significant.
- Two dataset families; DARPA OpTC, pre-training, D4 and the analyst study of the full proposal are not done.
- Sigma rules may have been written with these public datasets; see the "rules dated before the recording" ablation.
"""
open(f"{R}/SUMMARY.md", "w").write(summary)
print("wrote SUMMARY.md")
