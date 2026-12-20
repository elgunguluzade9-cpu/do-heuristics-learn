"""Stage 17 - abstention as the proposal asks for it: how do errors fall as the share of deferred cases rises, and
are the deferred cases ambiguous or only rare? Plus a validity check of the stage-05 conformal p-values.

Everything above the marker is copied from src/s05_models.py (only find() got a local-path fallback) (same windows, features, models, inner-CV
thresholds). Design fixed before looking at any result of this stage:
- P1 (by recording) and P2 (by technique), split seeds 42-44, 5 folds; systems A, R-LR, B-LR, B-LightGBM, D1-LR,
  D1-LightGBM.
- Uncertainty of a test window = |F(s) - F(thr)|: distance between its score and the fold's decision threshold,
  measured with F = empirical CDF of that fold's CALIBRATION scores (inner out-of-fold predictions on the training
  part; for A: training-window scores). Train-side only, comparable across folds and systems.
- Defer the x % least certain windows (x = 0,1,2,5,10,15,20,30; pooled over folds; ties by window order).
  On the decided windows: error rate, false alarms, missed attacks. Deferred windows go to an analyst.
  Random deferral keeps the expected error rate constant, which is the reference.
- Rare vs ambiguous: at 10 % deferral, share of deferred / decided windows whose process name never occurs in the
  training fold, or occurs in < 3 training recordings.
- Conformal validity (split seed 42): for each true class c, the share of windows with p_c <= alpha must be <= alpha.
Writes rc_per_run.csv, rc_summary.csv, rare_vs_ambiguous.csv, conformal_validity.csv, risk_coverage.png.
"""
import glob, json, os, re, warnings

import lightgbm as lgb
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, f1_score, precision_recall_curve, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out17"
os.makedirs(OUT, exist_ok=True)
SEED = 42
np.random.seed(SEED)


def log(*a):
    print(*a, flush=True)


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./outputs/0[34]_*/{name}")   # local fallback
    log(name, "->", c)
    return c[0]


W = pd.read_parquet(find("windows.parquet"))
rules = pd.read_csv(find("rules.csv")).set_index("rule_id")
n_all, rec_all = len(W), W.rec.nunique()
keep = W.groupby("meta_id").label.transform("max") > 0
excluded = sorted(W.loc[~keep, "meta_id"].unique())
W = W[keep].reset_index(drop=True)
log(f"windows {n_all} in {rec_all} recordings; kept {len(W)} windows / {W.meta_id.nunique()} metadata ids "
    f"with >=1 malicious window; excluded ids: {len(excluded)}")
y = W.label.values
log("positives:", int(y.sum()), "negatives:", int((1 - y).sum()))


def base(p):
    return re.split(r"[\\/]", str(p or ""))[-1].lower()


W["img_base"] = W.image.map(base)
W["par_base"] = W.parent_image.map(base)
F_COLS = [c for c in W.columns if c.startswith("F_")]
R_COLS = [c for c in W.columns if c.startswith(("R_", "T_"))] + ["S_n_rules", "S_sum_level", "S_max_level"]
W[F_COLS] = W[F_COLS].astype(float)
W[R_COLS] = W[R_COLS].astype(float)
W["primary_tech"] = W.techniques.fillna("?").str.split(";").str[0]


def name_onehots(train_idx, df, k=40):
    """Top-k image / parent basenames, vocabulary from the TRAIN part only."""
    vi = df.img_base.iloc[train_idx].value_counts().index[:k]
    vp = df.par_base.iloc[train_idx].replace("", np.nan).dropna().value_counts().index[:k // 2]
    X = pd.DataFrame({f"N_img_{v}": (df.img_base == v).astype(float) for v in vi})
    X = pd.concat([X, pd.DataFrame({f"N_par_{v}": (df.par_base == v).astype(float) for v in vp})], axis=1)
    return X


# ---- ablation: keep only Sigma rules whose `date` is before the recording's metadata creation_date
rules["date_p"] = pd.to_datetime(rules["date"].astype(str).str.replace("/", "-"), errors="coerce")
W["rec_date"] = pd.to_datetime(W.creation_date.astype(str).str.replace("/", "-"), errors="coerce")
RULE_IDS = [c[2:] for c in W.columns if c.startswith("R_")]
rdate = pd.to_datetime(pd.Series([rules.date_p.get(r, pd.NaT) for r in RULE_IDS])).values.astype("datetime64[ns]")
Rm = W[[f"R_{r}" for r in RULE_IDS]].values
mask = (rdate[None, :] < W.rec_date.values.astype("datetime64[ns]")[:, None])   # NaT -> False
Rpre = Rm * mask
LEVEL_W = {"informational": 0.5, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
lw = np.array([LEVEL_W.get(str(rules.level.get(r)), 0.0) for r in RULE_IDS])
tech_of = {r: [t for t in str(rules.techniques.get(r, "")).split(";") if t and t != "nan"] for r in RULE_IDS}
techs = sorted({t for r in RULE_IDS for t in tech_of[r]})
PRE = pd.DataFrame(Rpre, columns=[f"R_{r}" for r in RULE_IDS])
for t in techs:
    PRE[f"T_{t}"] = Rpre[:, [i for i, r in enumerate(RULE_IDS) if t in tech_of[r]]].sum(axis=1)
PRE["S_n_rules"] = Rpre.sum(axis=1)
PRE["S_sum_level"] = Rpre @ lw
PRE["S_max_level"] = (Rpre * lw).max(axis=1)
PRE = PRE.astype(float)
log(f"pre-data rules ablation: {int((Rm.sum(0) > 0).sum())} rules hit, {int((Rpre.sum(0) > 0).sum())} of them dated "
    f"before the recording; windows with any hit {int((Rm.sum(1) > 0).sum())} -> {int((Rpre.sum(1) > 0).sum())}")


# ---- ablation: drop the Security-log Sigma rules (= the earlier Sysmon/PowerShell-only rule set)
SEC_RULES = {r for r in RULE_IDS if str(rules.service.get(r, "")) == "security"}
keep_r = np.array([r not in SEC_RULES for r in RULE_IDS])
Rns = Rm * keep_r[None, :]
NOSEC = pd.DataFrame(Rns, columns=[f"R_{r}" for r in RULE_IDS])
for t in techs:
    NOSEC[f"T_{t}"] = Rns[:, [i for i, r in enumerate(RULE_IDS) if t in tech_of[r]]].sum(axis=1)
NOSEC["S_n_rules"] = Rns.sum(axis=1)
NOSEC["S_sum_level"] = Rns @ lw
NOSEC["S_max_level"] = (Rns * lw).max(axis=1)
NOSEC = NOSEC.astype(float)
log(f"security rules among the hitting rules: {len(SEC_RULES)}; windows with any hit: {int((Rm.sum(1) > 0).sum())} "
    f"-> without security rules {int((Rns.sum(1) > 0).sum())}")


def feats(kind, train_idx):
    if kind == "B":
        return pd.concat([W[F_COLS], name_onehots(train_idx, W)], axis=1)
    if kind == "R":
        return W[R_COLS]
    if kind == "D1":
        return pd.concat([W[F_COLS], name_onehots(train_idx, W), W[R_COLS]], axis=1)
    if kind == "B_nonames":
        return W[F_COLS]
    if kind == "D1_nonames":
        return pd.concat([W[F_COLS], W[R_COLS]], axis=1)
    if kind in ("A_nosec", "R_nosec", "D1_nosec"):
        return pd.concat([W[F_COLS], name_onehots(train_idx, W), NOSEC], axis=1) if kind == "D1_nosec" else NOSEC
    if kind == "R_predata":
        return PRE
    if kind == "D1_predata":
        return pd.concat([W[F_COLS], name_onehots(train_idx, W), PRE], axis=1)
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
    i = int(np.nanargmax(f[:-1])) if len(th) else 0
    return float(th[i]) if len(th) else 0.5


def fit_predict(kind, algo, tr, te, groups):
    X = feats(kind, tr)
    Xtr, Xte, ytr = X.iloc[tr].values, X.iloc[te].values, y[tr]
    pos_w = (ytr == 0).sum() / max(1, (ytr == 1).sum())
    # inner OOF on the train part -> threshold
    inner = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
    oof = np.zeros(len(tr))
    for itr, iva in inner.split(Xtr, ytr, groups[tr]):
        if ytr[itr].sum() == 0:
            continue
        m = make_model(algo, pos_w).fit(Xtr[itr], ytr[itr])
        oof[iva] = m.predict_proba(Xtr[iva])[:, 1]
    thr = best_threshold(ytr, oof)
    m = make_model(algo, pos_w).fit(Xtr, ytr)
    return m.predict_proba(Xte)[:, 1], thr, m, list(X.columns), oof, ytr


def conformal_pvalues(cal_p, cal_y, test_p):
    """Class-conditional (Mondrian) split conformal. Nonconformity of class c = 1 - P(c).
    Returns p-values (p0, p1) for each test window. Calibration = inner out-of-fold scores on the TRAIN part."""
    out = []
    for c in (0, 1):
        nc_cal = np.sort(1 - (cal_p[cal_y == c] if c == 1 else 1 - cal_p[cal_y == c]))
        nc_t = 1 - (test_p if c == 1 else 1 - test_p)
        n = len(nc_cal)
        ge = n - np.searchsorted(nc_cal, nc_t, side="left")   # number of cal scores >= test score
        out.append((ge + 1) / (n + 1))
    return out[0], out[1]


def metrics(yt, score, pred):
    return dict(precision=precision_score(yt, pred, zero_division=0), recall=recall_score(yt, pred, zero_division=0),
                f1=f1_score(yt, pred, zero_division=0), pr_auc=average_precision_score(yt, score),
                roc_auc=roc_auc_score(yt, score) if len(set(yt)) > 1 else np.nan,
                tp=int(((pred == 1) & (yt == 1)).sum()), fp=int(((pred == 1) & (yt == 0)).sum()),
                fn=int(((pred == 0) & (yt == 1)).sum()))


# ======================= end of code copied from s05 =======================
SYS17 = [("A_rules_fixed_severity", None, None), ("R_rules_learned_LR", "R", "lr"), ("B_event_model_LR", "B", "lr"),
         ("B_event_model_LGBM", "B", "lgbm"), ("D1_hybrid_LR", "D1", "lr"), ("D1_hybrid_LGBM", "D1", "lgbm")]
REPS17 = [42, 43, 44]
FRACS17 = [0.0, 0.01, 0.02, 0.05, 0.10, 0.15, 0.20, 0.30]
if os.environ.get("SMOKE") == "1":
    SYS17, REPS17 = [SYS17[0], SYS17[3]], [42]
rows, rare_rows, val_rows = [], [], []
for rep in REPS17:
    for proto, gcol in [("by_recording", "meta_id"), ("by_technique", "primary_tech")]:
        groups = W[gcol].values
        folds = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=rep).split(W, y, groups))
        for name, kind, algo in SYS17:
            amb, pred, novel, rare = np.full(len(W), np.nan), np.zeros(len(W), int), np.zeros(len(W), bool), np.zeros(len(W), bool)
            P0, P1 = np.full(len(W), np.nan), np.full(len(W), np.nan)
            for tr, te in folds:
                if kind is None:
                    s, cal = W.S_sum_level.values[te], np.sort(W.S_sum_level.values[tr])
                    p = (W.S_max_level.values[te] >= 2).astype(int)
                    thr = 2.0
                else:
                    s, thr, _, _, cal_p, cal_y = fit_predict(kind, algo, tr, te, groups)
                    p = (s >= thr).astype(int)
                    cal = np.sort(cal_p)
                    if rep == 42:
                        P0[te], P1[te] = conformal_pvalues(cal_p, cal_y, s)
                F = lambda v: np.searchsorted(cal, v, side="right") / len(cal)
                amb[te], pred[te] = np.abs(F(s) - F(thr)), p
                cnt = W.iloc[tr].groupby("img_base").rec.nunique()
                novel[te] = ~np.isin(W.img_base.values[te], cnt.index.values)
                rare[te] = cnt.reindex(W.img_base.values[te]).fillna(0).values < 3
            order = np.argsort(amb, kind="mergesort")             # least certain first
            for fr in FRACS17:
                k = int(round(fr * len(W)))
                dec = np.ones(len(W), bool)
                dec[order[:k]] = False
                yd, pd_ = y[dec], pred[dec]
                rows.append(dict(protocol=proto, repeat=rep, system=name, defer_frac=fr, deferred=k,
                                 deferred_pos=int(y[~dec].sum()), error_rate=float((pd_ != yd).mean()),
                                 false_alarms=int(((pd_ == 1) & (yd == 0)).sum()), missed=int(((pd_ == 0) & (yd == 1)).sum()),
                                 precision=precision_score(yd, pd_, zero_division=0),
                                 recall_decided=recall_score(yd, pd_, zero_division=0),
                                 attacks_handled=float((((pd_ == 1) & (yd == 1)).sum() + y[~dec].sum()) / y.sum())))
                if abs(fr - 0.10) < 1e-9:
                    for part, m in [("deferred", ~dec), ("decided", dec)]:
                        rare_rows.append(dict(protocol=proto, repeat=rep, system=name, part=part, n=int(m.sum()),
                                              pos_rate=float(y[m].mean()), unseen_name=float(novel[m].mean()),
                                              name_in_lt3_train_recs=float(rare[m].mean())))
            if rep == 42 and kind is not None:
                for a in [0.01, 0.05, 0.10, 0.20]:
                    val_rows.append(dict(protocol=proto, system=name, alpha=a,
                                         miscov_benign=float((P0[y == 0] <= a).mean()),
                                         miscov_malicious=float((P1[y == 1] <= a).mean())))
            r = [x for x in rows if x["system"] == name and x["protocol"] == proto and x["repeat"] == rep]
            log(f"rep{rep} {proto} {name:24s} err@0={r[0]['error_rate']:.4f} @5%={r[3]['error_rate']:.4f} "
                f"@10%={r[4]['error_rate']:.4f} @20%={r[6]['error_rate']:.4f}")
R_ = pd.DataFrame(rows)
R_.to_csv(f"{OUT}/rc_per_run.csv", index=False)
S_ = R_.groupby(["protocol", "system", "defer_frac"]).mean(numeric_only=True).drop(columns="repeat").reset_index()
S_["error_rel_to_no_deferral"] = S_.error_rate / S_.groupby(["protocol", "system"]).error_rate.transform("first")
S_.to_csv(f"{OUT}/rc_summary.csv", index=False)
log("\n" + S_.round(4).to_string())
Q_ = pd.DataFrame(rare_rows).groupby(["protocol", "system", "part"]).mean(numeric_only=True).drop(columns="repeat").reset_index()
Q_.to_csv(f"{OUT}/rare_vs_ambiguous.csv", index=False)
log("\n" + Q_.round(3).to_string())
V_ = pd.DataFrame(val_rows)
V_.to_csv(f"{OUT}/conformal_validity.csv", index=False)
log("\n" + V_.round(4).to_string())
fig, axs = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
for ax, proto in zip(axs, ["by_recording", "by_technique"]):
    for name in S_.system.unique():
        d = S_[(S_.protocol == proto) & (S_.system == name)]
        ax.plot(d.defer_frac * 100, d.error_rate * 100, marker="o", ms=3, label=name)
    ax.set_title(proto); ax.set_xlabel("windows deferred to an analyst (%)"); ax.grid(alpha=.3)
axs[0].set_ylabel("error rate on decided windows (%)"); axs[1].legend(fontsize=7)
plt.tight_layout(); plt.savefig(f"{OUT}/risk_coverage.png", dpi=130)
log("DONE")
