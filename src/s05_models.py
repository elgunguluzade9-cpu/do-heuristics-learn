"""Stage 05 - Baseline A (rules, fixed severity), Baseline B (event features), Hybrid D1 (event + rule
features), rules-only-learned ablation; grouped CV; metrics, bootstrap CIs, rule weights, PR curves,
simple abstention.

Split protocols (no event of one recording is ever on both sides):
  P1 'by_recording' : StratifiedGroupKFold(5), groups = OTRF metadata id (a recording + its variants)
  P2 'by_technique' : StratifiedGroupKFold(5), groups = first ATT&CK technique of the recording
Thresholds of learned models are picked on the TRAIN part only (inner grouped 3-fold OOF, max F1).
Baseline A needs no training: score = sum of fixed Sigma level weights of distinct rules hit in the window;
alert when a rule of level >= medium fired (S_max_level >= 2).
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
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out05"
os.makedirs(OUT, exist_ok=True)
SEED = 42
np.random.seed(SEED)


def log(*a):
    print(*a, flush=True)


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./out0*/{name}")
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


SYSTEMS = [("A_rules_fixed_severity", None, None), ("B_event_model_LR", "B", "lr"),
           ("B_event_model_LGBM", "B", "lgbm"), ("R_rules_learned_LR", "R", "lr"),
           ("R_rules_learned_LGBM", "R", "lgbm"), ("D1_hybrid_LR", "D1", "lr"), ("D1_hybrid_LGBM", "D1", "lgbm"),
           # ablations
           ("abl_B_no_names_LGBM", "B_nonames", "lgbm"), ("abl_D1_no_names_LGBM", "D1_nonames", "lgbm"),
           ("abl_B_no_names_LR", "B_nonames", "lr"), ("abl_D1_no_names_LR", "D1_nonames", "lr"),
           ("abl_A_predata_rules", "A_predata", None), ("abl_R_predata_LR", "R_predata", "lr"),
           ("abl_D1_predata_LGBM", "D1_predata", "lgbm"), ("abl_D1_predata_LR", "D1_predata", "lr"),
           ("abl_A_no_security_rules", "A_nosec", None), ("abl_R_no_security_rules_LR", "R_nosec", "lr"),
           ("abl_D1_no_security_rules_LGBM", "D1_nosec", "lgbm")]

# time-ordered protocols: one split each, train = recordings that started before the cut, test = after
W["rec_start_ts"] = pd.to_datetime(W.rec_start, utc=True)
TIME_CUTS = {"by_time_2020-10": "2020-10-01", "by_time_2021": "2021-01-01"}
for proto, cut in TIME_CUTS.items():
    te_m = (W.rec_start_ts >= pd.Timestamp(cut, tz="UTC")).values
    log(f"{proto}: train {int((~te_m).sum())} windows ({int(y[~te_m].sum())} pos, {W.rec[~te_m].nunique()} recordings), "
        f"test {int(te_m.sum())} windows ({int(y[te_m].sum())} pos, {W.rec[te_m].nunique()} recordings)")
REPEATS = [42, 43, 44, 45, 46]     # CV split seeds; model seed stays 42. All repeats are reported.
rep_rows, fold_rows, oof_store, conf_store = [], [], {}, {}
CONF_SYSTEMS = ["B_event_model_LGBM", "D1_hybrid_LGBM", "D1_hybrid_LR"]
PROTOS = [("by_recording", "meta_id"), ("by_technique", "primary_tech")] + [(p, "meta_id") for p in TIME_CUTS]
for rep in REPEATS:
    for proto, gcol in PROTOS:
        groups = W[gcol].values
        if proto in TIME_CUTS:
            if rep != REPEATS[0]:
                continue                     # deterministic split: run once
            te_m = (W.rec_start_ts >= pd.Timestamp(TIME_CUTS[proto], tz="UTC")).values
            folds = [(np.where(~te_m)[0], np.where(te_m)[0])]
        else:
            cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=rep)
            folds = list(cv.split(W, y, groups))
        tested = np.zeros(len(W), bool)
        for _, te_ in folds:
            tested[te_] = True
        for name, kind, algo in SYSTEMS:
            score = np.full(len(W), np.nan)
            pred = np.zeros(len(W), dtype=int)
            for k, (tr, te) in enumerate(folds):
                if kind is None:
                    s = W.S_sum_level.values[te]
                    p = (W.S_max_level.values[te] >= 2).astype(int)
                elif kind == "A_nosec":
                    s = NOSEC.S_sum_level.values[te]
                    p = (NOSEC.S_max_level.values[te] >= 2).astype(int)
                elif kind == "A_predata":
                    s = PRE.S_sum_level.values[te]
                    p = (PRE.S_max_level.values[te] >= 2).astype(int)
                else:
                    s, thr, _, _, cal_p, cal_y = fit_predict(kind, algo, tr, te, groups)
                    p = (s >= thr).astype(int)
                    if rep == REPEATS[0] and name in CONF_SYSTEMS:
                        p0, p1 = conformal_pvalues(cal_p, cal_y, s)
                        conf_store.setdefault((proto, name), [np.zeros(len(W)), np.zeros(len(W))])
                        conf_store[(proto, name)][0][te], conf_store[(proto, name)][1][te] = p0, p1
                score[te], pred[te] = s, p
                fold_rows.append(dict(repeat=rep, protocol=proto, system=name, fold=k, n_test=len(te),
                                      n_pos=int(y[te].sum()), **metrics(y[te], s, p)))
            mm = metrics(y[tested], score[tested], pred[tested])
            rep_rows.append(dict(repeat=rep, protocol=proto, system=name, n_test=int(tested.sum()),
                                 n_test_pos=int(y[tested].sum()), **mm))
            if rep == REPEATS[0]:
                oof_store[(proto, name)] = (score, pred)
            log(f"rep{rep} {proto:13s} {name:24s} P={mm['precision']:.3f} R={mm['recall']:.3f} F1={mm['f1']:.3f} "
                f"PR-AUC={mm['pr_auc']:.3f} TP={mm['tp']} FP={mm['fp']} FN={mm['fn']}")

reps = pd.DataFrame(rep_rows)
reps.to_csv(os.path.join(OUT, "results_per_repeat.csv"), index=False)
num = ["precision", "recall", "f1", "pr_auc", "roc_auc", "tp", "fp", "fn"]
order = {n: i for i, (n, _, _) in enumerate(SYSTEMS)}
g = reps.groupby(["protocol", "system"])[num]
res = g.mean().join(g.std()[["f1", "pr_auc"]].rename(columns={"f1": "f1_rep_std", "pr_auc": "pr_auc_rep_std"}))
res = res.join(g.min()[["f1"]].rename(columns={"f1": "f1_rep_min"})).join(g.max()[["f1"]].rename(columns={"f1": "f1_rep_max"}))
res = res.reset_index()
res["_o"] = res.system.map(order)
res = res.sort_values(["protocol", "_o"]).drop(columns="_o")
log("\nMEAN OVER REPEATS\n" + res.to_string())
# how often does a system beat another, repeat by repeat
wins = []
for a, b in [("D1_hybrid_LGBM", "B_event_model_LGBM"), ("D1_hybrid_LR", "B_event_model_LR"),
             ("D1_hybrid_LGBM", "A_rules_fixed_severity"), ("R_rules_learned_LR", "A_rules_fixed_severity"),
             ("abl_D1_no_names_LGBM", "abl_B_no_names_LGBM"), ("abl_D1_no_names_LR", "abl_B_no_names_LR"),
             ("abl_D1_predata_LGBM", "B_event_model_LGBM")]:
    for proto in ["by_recording", "by_technique"]:
        ra = reps[(reps.system == a) & (reps.protocol == proto)].set_index("repeat")
        rb = reps[(reps.system == b) & (reps.protocol == proto)].set_index("repeat")
        wins.append(dict(a=a, b=b, protocol=proto, f1_wins=int((ra.f1 > rb.f1).sum()),
                         pr_auc_wins=int((ra.pr_auc > rb.pr_auc).sum()), n_repeats=len(ra),
                         mean_d_f1=float((ra.f1 - rb.f1).mean()), mean_d_pr_auc=float((ra.pr_auc - rb.pr_auc).mean())))
wins = pd.DataFrame(wins)
wins.to_csv(os.path.join(OUT, "repeat_wins.csv"), index=False)
log(wins.to_string())

oof = W[["rec", "meta_id", "win", "image", "label"]].copy()
for (proto, name), (sc, pr) in oof_store.items():
    oof[f"{proto}|{name}|score"] = sc
    oof[f"{proto}|{name}|pred"] = pr
oof.to_parquet(os.path.join(OUT, "oof_predictions.parquet"), index=False)
res.to_csv(os.path.join(OUT, "results_table.csv"), index=False)
pd.DataFrame(fold_rows).to_csv(os.path.join(OUT, "results_per_fold.csv"), index=False)

# ------------------------------------------------------------------ "any rule hit" variant of A (reported too)
anyhit = (W.S_n_rules.values > 0).astype(int)
extra = dict(protocol="no_training", system="A_rules_any_hit", **metrics(y, W.S_sum_level.values, anyhit))
log("A any-hit:", extra)
pd.DataFrame([extra]).to_csv(os.path.join(OUT, "results_A_anyhit.csv"), index=False)

# ------------------------------------------------------------------ bootstrap over recordings (P1)
rng = np.random.default_rng(SEED)
ids = W.meta_id.values
uniq = np.unique(ids)
pos_of = {u: np.where(ids == u)[0] for u in uniq}
pairs = [("D1_hybrid_LGBM", "B_event_model_LGBM"), ("D1_hybrid_LGBM", "A_rules_fixed_severity"),
         ("D1_hybrid_LR", "B_event_model_LR"), ("D1_hybrid_LGBM", "R_rules_learned_LGBM"),
         ("R_rules_learned_LR", "A_rules_fixed_severity"), ("abl_D1_no_names_LGBM", "abl_B_no_names_LGBM"),
         ("abl_D1_no_names_LR", "abl_B_no_names_LR"), ("abl_D1_predata_LGBM", "B_event_model_LGBM")]
boot = []
for a, b in pairs:
    sa, pa = oof_store[("by_recording", a)]
    sb, pb = oof_store[("by_recording", b)]
    d_auc, d_f1 = [], []
    for _ in range(1000):
        idx = np.concatenate([pos_of[u] for u in rng.choice(uniq, len(uniq), replace=True)])
        if y[idx].sum() == 0:
            continue
        d_auc.append(average_precision_score(y[idx], sa[idx]) - average_precision_score(y[idx], sb[idx]))
        d_f1.append(f1_score(y[idx], pa[idx]) - f1_score(y[idx], pb[idx]))
    boot.append(dict(a=a, b=b, d_pr_auc=np.mean(d_auc), d_pr_auc_lo=np.percentile(d_auc, 2.5),
                     d_pr_auc_hi=np.percentile(d_auc, 97.5), d_f1=np.mean(d_f1),
                     d_f1_lo=np.percentile(d_f1, 2.5), d_f1_hi=np.percentile(d_f1, 97.5)))
boot = pd.DataFrame(boot)
boot.to_csv(os.path.join(OUT, "bootstrap_differences.csv"), index=False)
log(boot.to_string())

# ------------------------------------------------------------------ learned rule weights (fit on all kept data)
alli = np.arange(len(W))
X = feats("D1", alli)
lr = make_model("lr", None).fit(X.values, y)
coef = pd.Series(lr[-1].coef_[0], index=X.columns)      # standardized coefficients
gbm = make_model("lgbm", (y == 0).sum() / y.sum()).fit(X.values, y)
gain = pd.Series(gbm.booster_.feature_importance("gain"), index=X.columns)
rw = []
for c in X.columns:
    if not c.startswith(("R_", "T_", "S_")):
        continue
    rid = c[2:] if c.startswith("R_") else None
    meta = rules.loc[rid] if rid in rules.index else None
    col = W[c] > 0
    rw.append(dict(feature=c, title=(meta["title"] if meta is not None else c), level=(meta["level"] if meta is not None else ""),
                   techniques=(meta["techniques"] if meta is not None else ""), lr_std_coef=coef[c], lgbm_gain=gain[c],
                   windows_hit=int(col.sum()), mal_hit=int((col & (W.label == 1)).sum()),
                   ben_hit=int((col & (W.label == 0)).sum())))
rw = pd.DataFrame(rw).sort_values("lr_std_coef", ascending=False)
rw.to_csv(os.path.join(OUT, "rule_weights_D1.csv"), index=False)
log("top positive learned rule weights (D1-LR, standardized):\n",
    rw.head(20)[["title", "level", "lr_std_coef", "lgbm_gain", "mal_hit", "ben_hit"]].to_string())
log("most negative:\n", rw.tail(10)[["title", "level", "lr_std_coef", "mal_hit", "ben_hit"]].to_string())
fi = pd.DataFrame(dict(feature=X.columns, lr_std_coef=coef.values, lgbm_gain=gain.values)).sort_values("lgbm_gain", ascending=False)
fi.to_csv(os.path.join(OUT, "feature_importance_D1.csv"), index=False)
log("top D1-LGBM gain features:\n", fi.head(25).to_string())

# ------------------------------------------------------------------ per-tactic recall (P1)
tac = W.tactics.fillna("?")
rows = []
for name in ["A_rules_fixed_severity", "B_event_model_LGBM", "D1_hybrid_LGBM"]:
    _, p = oof_store[("by_recording", name)]
    for t in sorted({x for s in tac for x in s.split(";")}):
        msk = tac.str.contains(t, regex=False).values & (y == 1)
        if msk.sum():
            rows.append(dict(system=name, tactic=t, n_pos=int(msk.sum()), recall=p[msk].mean()))
pd.DataFrame(rows).to_csv(os.path.join(OUT, "recall_per_tactic.csv"), index=False)

# ------------------------------------------------------------------ conformal abstention (split seed 42)
ab = []
for (proto, name), (p0, p1) in conf_store.items():
    sc, pr = oof_store[(proto, name)]
    msk = ~np.isnan(sc)                       # time protocols: only the test period is scored
    sc, pr, p0, p1, yv = sc[msk], pr[msk], p0[msk], p1[msk], y[msk]
    for alpha in [0.01, 0.05, 0.10, 0.20]:
        in0, in1 = p0 > alpha, p1 > alpha
        decided = in0 ^ in1                       # exactly one plausible label
        dec_pred = in1.astype(int)                # if decided: label 1 iff 1 is the plausible one
        both, none = in0 & in1, ~in0 & ~in1
        m = metrics(yv[decided], sc[decided], dec_pred[decided]) if decided.sum() and len(set(yv[decided])) > 1 else {}
        ab.append(dict(protocol=proto, system=name, alpha=alpha, n=len(yv), deferred_n=int((~decided).sum()),
                       deferred_frac=float((~decided).mean()), deferred_pos=int(yv[~decided].sum()),
                       deferred_both=int(both.sum()), deferred_none=int(none.sum()),
                       decided_error_rate=float((dec_pred[decided] != yv[decided]).mean()) if decided.sum() else np.nan,
                       benign_flagged_rate=float(((dec_pred == 1) & decided & (yv == 0)).sum() / max(1, (yv == 0).sum())),
                       mal_missed_rate=float(((dec_pred == 0) & decided & (yv == 1)).sum() / max(1, (yv == 1).sum())),
                       **{k: v for k, v in m.items() if k in ("precision", "recall", "f1", "tp", "fp", "fn")}))
    # reference: no abstention, same system
    m = metrics(yv, sc, pr)
    ab.append(dict(protocol=proto, system=name, alpha=0.0, n=len(yv), deferred_n=0, deferred_frac=0.0, deferred_pos=0,
                   decided_error_rate=float((pr != yv).mean()),
                   benign_flagged_rate=float(((pr == 1) & (yv == 0)).sum() / (yv == 0).sum()),
                   mal_missed_rate=float(((pr == 0) & (yv == 1)).sum() / (yv == 1).sum()),
                   **{k: v for k, v in m.items() if k in ("precision", "recall", "f1", "tp", "fp", "fn")}))
ab = pd.DataFrame(ab).sort_values(["protocol", "system", "alpha"])
ab.to_csv(os.path.join(OUT, "abstention_conformal.csv"), index=False)
log(ab.round(3).to_string())

# ------------------------------------------------------------------ PR curves
for proto in ["by_recording", "by_technique"]:
    plt.figure(figsize=(6.2, 5))
    for name, style in [("A_rules_fixed_severity", "k--"), ("B_event_model_LGBM", "C0-"), ("B_event_model_LR", "C0:"),
                        ("R_rules_learned_LGBM", "C2-"), ("D1_hybrid_LGBM", "C3-"), ("D1_hybrid_LR", "C3:")]:
        sc, _ = oof_store[(proto, name)]
        pr, rc, _ = precision_recall_curve(y, sc)
        plt.plot(rc, pr, style, label=f"{name} (AP={average_precision_score(y, sc):.3f})", lw=1.6)
    plt.axhline(y.mean(), color="grey", lw=0.8)
    plt.xlabel("Recall")
    plt.ylabel("Precision")
    plt.title(f"PR curves, pooled out-of-fold ({proto.replace('_', ' ')})")
    plt.legend(fontsize=7.5, loc="lower left")
    plt.tight_layout()
    plt.savefig(os.path.join(OUT, f"pr_curves_{proto}.png"), dpi=160)
    plt.close()

json.dump(dict(n_windows_total=int(n_all), n_recordings_total=int(rec_all), n_windows_eval=int(len(W)),
               n_meta_ids_eval=int(W.meta_id.nunique()), n_recordings_eval=int(W.rec.nunique()),
               n_pos=int(y.sum()), n_neg=int((1 - y).sum()), excluded_meta_ids=excluded,
               n_event_features=len(F_COLS), n_rule_columns=len([c for c in R_COLS if c.startswith("R_")]),
               n_technique_columns=len([c for c in R_COLS if c.startswith("T_")]), seed=SEED),
          open(os.path.join(OUT, "dataset_stats.json"), "w"), indent=1)
log("DONE")
