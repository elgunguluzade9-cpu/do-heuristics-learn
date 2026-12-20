"""Stage 13 - second dataset (Splunk attack_data, Atomic Red Team) and cross-dataset evaluation.

Inputs: OTRF windows (stage 04) + rules.csv (stage 03), Splunk windows (stage 04s) + rules.csv (stage 03s).
Both rule tables come from the same pinned SigmaHQ commit, so rule ids are shared.

Common feature space (Splunk files contain only Sysmon): event features without the PowerShell / Security ones,
Sigma rule columns = union of rules that fired in either dataset minus Security-log rules (missing -> 0);
technique counts and S_n_rules / S_sum_level / S_max_level are recomputed from these aligned rule columns.

Experiments (models, threshold rule and seeds as in stage 05):
  E1 within-Splunk : StratifiedGroupKFold(5) grouped by technique directory (= metadata group), split seeds 42-46
  E2 cross-dataset : train on OTRF -> test on Splunk, and train on Splunk -> test on OTRF (threshold from the
                     training dataset only, inner grouped 3-fold OOF)
  E3 pooled        : OTRF + Splunk, StratifiedGroupKFold(5) by metadata group, seeds 42-46; metrics per dataset
Writes cross_results.csv, cross_per_repeat.csv, dataset_summary.csv, log.txt.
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
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out13"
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


rows = []
groups_all = D.meta_id.values
# ---- E1 within-Splunk and E3 pooled: grouped CV, 5 repeats
for exp, mask in [("E1_within_Splunk", ds == "Splunk"), ("E3_pooled", np.ones(len(D), bool)),
                  ("E0_within_OTRF_common_space", ds == "OTRF")]:
    idx = np.where(mask)[0]
    for rep in ([42] if SMOKE else [42, 43, 44, 45, 46]):
        folds = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=rep).split(idx, y[idx], groups_all[idx]))
        for name, kind, algo in SYSTEMS:
            sc, pr = np.full(len(D), np.nan), np.zeros(len(D), int)
            for tr_, te_ in folds:
                tr, te = idx[tr_], idx[te_]
                sc[te], pr[te] = run_system(kind, algo, tr, te, groups_all)
            for part in (["Splunk"] if exp.startswith("E1") else ["OTRF"] if exp.startswith("E0") else ["OTRF", "Splunk", "all"]):
                m = idx if part == "all" else idx[ds[idx] == part]
                rows.append(dict(experiment=exp, test_on=part, repeat=rep, system=name, **metrics(y[m], sc[m], pr[m])))
            r = rows[-1]
            log(f"{exp} rep{rep} {name:24s} [{r['test_on']}] F1={r['f1']:.3f} PR-AUC={r['pr_auc']:.3f}")
# ---- E2 cross-dataset, single deterministic split each way
for exp, trd, ted in [("E2_train_OTRF_test_Splunk", "OTRF", "Splunk"), ("E2_train_Splunk_test_OTRF", "Splunk", "OTRF")]:
    tr, te = np.where(ds == trd)[0], np.where(ds == ted)[0]
    for name, kind, algo in SYSTEMS:
        s, p = run_system(kind, algo, tr, te, groups_all)
        rows.append(dict(experiment=exp, test_on=ted, repeat=42, system=name, **metrics(y[te], s, p)))
        r = rows[-1]
        log(f"{exp} {name:24s} P={r['precision']:.3f} R={r['recall']:.3f} F1={r['f1']:.3f} PR-AUC={r['pr_auc']:.3f}")

P = pd.DataFrame(rows)
P.to_csv(f"{OUT}/cross_per_repeat.csv", index=False)
g = P.groupby(["experiment", "test_on", "system"], sort=False)
num = ["precision", "recall", "f1", "pr_auc", "tp", "fp", "fn", "n", "n_pos"]
res = g[num].mean().join(g[["f1", "pr_auc"]].std().add_suffix("_rep_std")).join(g.size().rename("n_repeats")).reset_index()
res.to_csv(f"{OUT}/cross_results.csv", index=False)
log("\n" + res.round(3).to_string())
log("DONE")
