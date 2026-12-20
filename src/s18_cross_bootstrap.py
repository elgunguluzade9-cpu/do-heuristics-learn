"""Stage 18 - uncertainty of the cross-dataset results (E2 in stage 13 is one train/test split each way).

Code above the marker is copied unchanged from src/s13_cross_dataset.py (identical features, models, thresholds),
so the point estimates equal stage 13. Here the test predictions are kept and resampled: 2000 bootstrap samples of
the TEST recording groups (meta_id), paired across systems (same resample for every system). Reported: F1 and PR-AUC
with 95 % percentile intervals, and paired differences (R-LGBM - B-LGBM, D1-LGBM - B-LGBM, R-LGBM - A, D1 - A) with
intervals and the share of resamples in which the difference is > 0. Only test-side variation is captured (the
models are trained once).
Threshold sensitivity: the decision threshold comes from an inner grouped 3-fold split of the training data; the
same final model is thresholded with 5 different inner split seeds (0-4) to show how much F1 depends on it.
Writes e2_predictions.parquet, e2_bootstrap.csv, e2_bootstrap_diffs.csv, e2_threshold_sensitivity(_summary).csv.
"""
import glob, os, re, time, warnings

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_recall_curve, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out18"
os.makedirs(OUT, exist_ok=True)
SEED = 42
LOGF = open(f"{OUT}/log.txt", "w")
T0 = time.time()
LEVEL_W = {"informational": 0.5, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}


def log(*a):
    s = " ".join(str(x) for x in a)
    print(f"[{time.time() - T0:6.0f}s] {s}", flush=True)
    LOGF.write(s + "\n"); LOGF.flush()


LOCAL = {"edr-04-windows": "04_windows", "edr-03-sigma": "03_sigma", "edr-04s-windows": "04s_windows",
         "edr-03s-sigma": "03s_sigma"}
SMOKE = os.environ.get("SMOKE") == "1"


def find(slug, name):
    c = (glob.glob(f"/kaggle/input/**/{slug}/**/{name}", recursive=True) +
         glob.glob(f"/kaggle/input/**/{slug}/{name}", recursive=True) + glob.glob(f"./outputs/{LOCAL[slug]}/{name}"))
    log(slug, name, "->", c[:1])
    return c[0]


def load(slug_w, slug_r, tag):
    W = pd.read_parquet(find(slug_w, "windows.parquet"))
    n0 = len(W)
    W = W[W.groupby("meta_id").label.transform("max") > 0].reset_index(drop=True)
    W["dataset"] = tag
    log(f"{tag}: windows {n0} -> {len(W)} kept (groups with >=1 malicious window), pos {int(W.label.sum())}, "
        f"recordings {W.rec.nunique()}, groups {W.meta_id.nunique()}")
    return W, pd.read_csv(find(slug_r, "rules.csv")).set_index("rule_id")


WO, rules_o = load("edr-04-windows", "edr-03-sigma", "OTRF")
WS, rules_s = load("edr-04s-windows", "edr-03s-sigma", "Splunk")
rules = rules_o.combine_first(rules_s)
NON_SYSMON_F = {"F_n_ps_script", "F_n_ps_module", "F_n_security", "F_ps_script_len", "F_ps_script_maxent"}
F_COLS = [c for c in WO.columns if c.startswith("F_") and c not in NON_SYSMON_F and c in WS.columns]
log("event features in common space:", len(F_COLS), "| dropped:", sorted(NON_SYSMON_F))
rid = lambda W: {c[2:] for c in W.columns if c.startswith("R_")}
SEC = {r for r in rules.index if str(rules.service.get(r, "")) == "security"}
RULE_IDS = sorted((rid(WO) | rid(WS)) - SEC)
log(f"rules: OTRF {len(rid(WO))}, Splunk {len(rid(WS))}, shared {len(rid(WO) & rid(WS))}, "
    f"union without Security rules {len(RULE_IDS)}")
lw = np.array([LEVEL_W.get(str(rules.level.get(r)), 0.0) for r in RULE_IDS])
tech_of = {r: [t for t in str(rules.techniques.get(r, "")).split(";") if t and t != "nan"] for r in RULE_IDS}
TECHS = sorted({t for r in RULE_IDS for t in tech_of[r]})
rdate = pd.to_datetime(pd.Series([rules.date.get(r) for r in RULE_IDS]).astype(str).str.replace("/", "-"),
                       errors="coerce").values.astype("datetime64[ns]")


def build(W):
    Rm = np.column_stack([W[f"R_{r}"].values if f"R_{r}" in W.columns else np.zeros(len(W)) for r in RULE_IDS]).astype(float)
    recd = pd.to_datetime(W.creation_date.astype(str).str.replace("/", "-"), errors="coerce").values.astype("datetime64[ns]")
    Rpre = Rm * (rdate[None, :] < recd[:, None])
    out = {}
    for tag, M in [("all", Rm), ("pre", Rpre)]:
        T = np.column_stack([M[:, [i for i, r in enumerate(RULE_IDS) if t in tech_of[r]]].sum(1) for t in TECHS])
        S = np.column_stack([M.sum(1), M @ lw, (M * lw).max(1)])
        out[tag] = np.hstack([M, T, S])
    return out


for W in (WO, WS):
    W["img_base"] = W.image.map(lambda p: re.split(r"[\\/]", str(p or ""))[-1].lower())
    W["par_base"] = W.parent_image.map(lambda p: re.split(r"[\\/]", str(p or ""))[-1].lower())
    W["primary_tech"] = W.techniques.fillna("?").str.split(";").str[0]
D = pd.concat([WO, WS], ignore_index=True)
RB = {k: np.vstack([build(WO)[k], build(WS)[k]]) for k in ("all", "pre")}
FV = D[F_COLS].astype(float).values
y = D.label.values.astype(int)
ds = D.dataset.values
S_sum, S_max = RB["all"][:, -2], RB["all"][:, -1]
S_sum_pre, S_max_pre = RB["pre"][:, -2], RB["pre"][:, -1]
summ = D.groupby("dataset").agg(windows=("label", "size"), pos=("label", "sum"), recordings=("rec", "nunique"),
                                groups=("meta_id", "nunique")).reset_index()
summ["windows_any_rule"] = [int((S_sum[ds == d] > 0).sum()) for d in summ.dataset]
summ.to_csv(f"{OUT}/dataset_summary.csv", index=False)
log("\n" + summ.to_string())


def name_onehots(tr, k=40):
    vi = D.img_base.iloc[tr].value_counts().index[:k]
    vp = D.par_base.iloc[tr].replace("", np.nan).dropna().value_counts().index[:k // 2]
    cols = [(D.img_base.values == v) for v in vi] + [(D.par_base.values == v) for v in vp]
    return np.column_stack(cols).astype(float) if cols else np.zeros((len(D), 0))


def feats(kind, tr):
    if kind == "B":
        return np.hstack([FV, name_onehots(tr)])
    if kind == "B_nonames":
        return FV
    if kind == "R":
        return RB["all"]
    if kind == "D1":
        return np.hstack([FV, name_onehots(tr), RB["all"]])
    if kind == "D1_nonames":
        return np.hstack([FV, RB["all"]])
    if kind == "D1_pre":
        return np.hstack([FV, name_onehots(tr), RB["pre"]])
    raise ValueError(kind)


def make_model(algo, pos_w):
    if algo == "lr":
        return make_pipeline(StandardScaler(), LogisticRegression(C=0.5, class_weight="balanced", max_iter=3000,
                                                                  random_state=SEED))
    return lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=15, min_child_samples=10,
                              subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0,
                              scale_pos_weight=pos_w, random_state=SEED, n_jobs=4, deterministic=True,
                              force_col_wise=True, verbose=-1)


def best_threshold(yt, p):
    pr, rc, th = precision_recall_curve(yt, p)
    f = 2 * pr * rc / np.maximum(pr + rc, 1e-12)
    return float(th[int(np.nanargmax(f[:-1]))]) if len(th) else 0.5


def fit_predict(kind, algo, tr, te, groups):
    X = feats(kind, tr)
    Xtr, ytr = X[tr], y[tr]
    pos_w = (ytr == 0).sum() / max(1, (ytr == 1).sum())
    oof = np.full(len(tr), np.nan)
    for itr, iva in StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED).split(Xtr, ytr, groups[tr]):
        if ytr[itr].sum():
            oof[iva] = make_model(algo, pos_w).fit(Xtr[itr], ytr[itr]).predict_proba(Xtr[iva])[:, 1]
    ok = ~np.isnan(oof)
    thr = best_threshold(ytr[ok], oof[ok])
    s = make_model(algo, pos_w).fit(Xtr, ytr).predict_proba(X[te])[:, 1]
    return s, (s >= thr).astype(int)


def metrics(yt, s, p):
    return dict(precision=precision_score(yt, p, zero_division=0), recall=recall_score(yt, p, zero_division=0),
                f1=f1_score(yt, p, zero_division=0),
                pr_auc=average_precision_score(yt, s) if yt.sum() else np.nan,
                tp=int(((p == 1) & (yt == 1)).sum()), fp=int(((p == 1) & (yt == 0)).sum()),
                fn=int(((p == 0) & (yt == 1)).sum()), n=len(yt), n_pos=int(yt.sum()))


SYSTEMS = [("A_rules_fixed_severity", "A", None), ("A_predata_rules", "A_pre", None),
           ("B_event_model_LGBM", "B", "lgbm"), ("B_event_model_LR", "B", "lr"),
           ("R_rules_learned_LR", "R", "lr"), ("R_rules_learned_LGBM", "R", "lgbm"),
           ("D1_hybrid_LGBM", "D1", "lgbm"), ("D1_hybrid_LR", "D1", "lr"),
           ("B_no_names_LGBM", "B_nonames", "lgbm"), ("D1_no_names_LGBM", "D1_nonames", "lgbm"),
           ("D1_predata_LGBM", "D1_pre", "lgbm")]


if SMOKE:
    SYSTEMS = [x for x in SYSTEMS if x[0] in ("A_rules_fixed_severity", "B_event_model_LGBM", "D1_hybrid_LGBM", "R_rules_learned_LR")]


def run_system(kind, algo, tr, te, groups):
    if kind == "A":
        return S_sum[te], (S_max[te] >= 2).astype(int)
    if kind == "A_pre":
        return S_sum_pre[te], (S_max_pre[te] >= 2).astype(int)
    return fit_predict(kind, algo, tr, te, groups)


# ======================= end of code copied from s13 =======================
B_N = 200 if SMOKE else 2000
E2_SYS = [x for x in SYSTEMS if x[0] in ("A_rules_fixed_severity", "B_event_model_LGBM", "R_rules_learned_LGBM",
                                         "R_rules_learned_LR", "D1_hybrid_LGBM", "B_event_model_LR", "D1_hybrid_LR")]
groups_all = D.meta_id.values
pred_rows, brows, drows = [], [], []
PAIRS = [("R_rules_learned_LGBM", "B_event_model_LGBM"), ("D1_hybrid_LGBM", "B_event_model_LGBM"),
         ("R_rules_learned_LGBM", "A_rules_fixed_severity"), ("D1_hybrid_LGBM", "A_rules_fixed_severity"),
         ("R_rules_learned_LR", "B_event_model_LR"), ("D1_hybrid_LR", "B_event_model_LR")]
for exp, trd, ted in [("E2_train_OTRF_test_Splunk", "OTRF", "Splunk"), ("E2_train_Splunk_test_OTRF", "Splunk", "OTRF")]:
    tr, te = np.where(ds == trd)[0], np.where(ds == ted)[0]
    S, Pp = {}, {}
    for name, kind, algo in E2_SYS:
        S[name], Pp[name] = run_system(kind, algo, tr, te, groups_all)
        m = metrics(y[te], S[name], Pp[name])
        log(f"{exp} {name:24s} F1={m['f1']:.3f} PR-AUC={m['pr_auc']:.3f}")
        pred_rows.append(pd.DataFrame(dict(experiment=exp, system=name, row=te, label=y[te], score=S[name], pred=Pp[name])))
    g = groups_all[te]
    ug = np.unique(g)
    idx_of = {u: np.where(g == u)[0] for u in ug}
    rng = np.random.default_rng(SEED)
    boot = {n: [] for n in S}
    for b in range(B_N):
        pick = rng.choice(ug, len(ug), replace=True)
        ii = np.concatenate([idx_of[u] for u in pick])
        yy = y[te][ii]
        if yy.sum() == 0:
            continue
        for n in S:
            boot[n].append((f1_score(yy, Pp[n][ii], zero_division=0), average_precision_score(yy, S[n][ii])))
    PT = {n: metrics(y[te], S[n], Pp[n]) for n in S}
    for n in S:
        a = np.array(boot[n])
        m = PT[n]
        brows.append(dict(experiment=exp, system=n, f1=m["f1"], f1_lo=np.percentile(a[:, 0], 2.5),
                          f1_hi=np.percentile(a[:, 0], 97.5), pr_auc=m["pr_auc"], pr_auc_lo=np.percentile(a[:, 1], 2.5),
                          pr_auc_hi=np.percentile(a[:, 1], 97.5), n_boot=len(a), n_test_groups=len(ug)))
    for a_, b_ in [pq for pq in PAIRS if pq[0] in S and pq[1] in S]:
        A1, B1 = np.array(boot[a_]), np.array(boot[b_])
        for k, met in enumerate(["f1", "pr_auc"]):
            d = A1[:, k] - B1[:, k]
            point = PT[a_][met] - PT[b_][met]
            drows.append(dict(experiment=exp, a=a_, b=b_, metric=met, diff=point, lo=np.percentile(d, 2.5),
                              hi=np.percentile(d, 97.5), share_gt0=float((d > 0).mean()), n_boot=len(d)))
# ---- threshold sensitivity: same final model, threshold from inner grouped 3-fold OOF with 5 different inner seeds
trows = []
for exp, trd, ted in [("E2_train_OTRF_test_Splunk", "OTRF", "Splunk"), ("E2_train_Splunk_test_OTRF", "Splunk", "OTRF")]:
    tr, te = np.where(ds == trd)[0], np.where(ds == ted)[0]
    for name, kind, algo in [x for x in E2_SYS if x[1] not in ("A", "A_pre")]:
        X = feats(kind, tr)
        ytr = y[tr]
        pos_w = (ytr == 0).sum() / max(1, (ytr == 1).sum())
        s_te = make_model(algo, pos_w).fit(X[tr], ytr).predict_proba(X[te])[:, 1]
        for iseed in range(5):
            oof = np.full(len(tr), np.nan)
            for itr, iva in StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=iseed).split(X[tr], ytr, groups_all[tr]):
                if ytr[itr].sum():
                    oof[iva] = make_model(algo, pos_w).fit(X[tr][itr], ytr[itr]).predict_proba(X[tr][iva])[:, 1]
            ok = ~np.isnan(oof)
            thr = best_threshold(ytr[ok], oof[ok])
            m = metrics(y[te], s_te, (s_te >= thr).astype(int))
            trows.append(dict(experiment=exp, system=name, inner_seed=iseed, threshold=thr, f1=m["f1"],
                              precision=m["precision"], recall=m["recall"], pr_auc=m["pr_auc"]))
        t = pd.DataFrame([r for r in trows if r["experiment"] == exp and r["system"] == name])
        log(f"{exp} {name:24s} F1 over 5 inner seeds: {t.f1.min():.3f}-{t.f1.max():.3f} (PR-AUC {t.pr_auc.iloc[0]:.3f})")
T_ = pd.DataFrame(trows); T_.to_csv(f"{OUT}/e2_threshold_sensitivity.csv", index=False)
TS = T_.groupby(["experiment", "system"]).agg(f1_min=("f1", "min"), f1_max=("f1", "max"), f1_mean=("f1", "mean"),
                                               pr_auc=("pr_auc", "first")).reset_index()
TS.to_csv(f"{OUT}/e2_threshold_sensitivity_summary.csv", index=False)
log("\n" + TS.round(3).to_string())
pd.concat(pred_rows).to_parquet(f"{OUT}/e2_predictions.parquet", index=False)
B_ = pd.DataFrame(brows); B_.to_csv(f"{OUT}/e2_bootstrap.csv", index=False)
D_ = pd.DataFrame(drows); D_.to_csv(f"{OUT}/e2_bootstrap_diffs.csv", index=False)
log("\n" + B_.round(3).to_string()); log("\n" + D_.round(3).to_string())
log("DONE")
