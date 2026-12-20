"""Stage 09 - robustness to renamed attacker binaries (proposal Task 4 / RQ2, mini version).

Models are trained on CLEAN windows (stage 04) and tested on the same test windows rebuilt from RENAMED telemetry
(stage 08 -> 03r Sigma -> 04r windows). Labels always come from the clean run. Same StratifiedGroupKFold(5) folds,
split seeds 42-46, as stage 05. For every system we report clean-test and renamed-test metrics.
Rules that fire on the renamed data but never on clean data cannot be used by the learned models (no weight was
learned for them); the fixed-severity baseline A uses them with their Sigma level.
"""
import glob, os, re, warnings

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_recall_curve, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out09"
os.makedirs(OUT, exist_ok=True)
SEED = 42
REPEATS = [42, 43, 44, 45, 46]


def log(*a):
    print(*a, flush=True)


def find(name, slug):
    c = [p for p in glob.glob(f"/kaggle/input/**/{name}", recursive=True) if f"/{slug}/" in p]
    c += glob.glob(f"./{slug}/{name}")
    log(name, slug, "->", c)
    return c[0]


LEVEL_W = {"informational": 0.5, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
VARIANTS = {"renamed": ("edr-08-rename", "edr-03r-sigma", "edr-04r-windows"),
            "renamed_pe": ("edr-08p-rename-pe", "edr-03p-sigma", "edr-04p-windows")}
Wc = pd.read_parquet(find("windows.parquet", "edr-04-windows"))
rules_clean = pd.read_csv(find("rules.csv", "edr-03-sigma")).set_index("rule_id")
Wc = Wc[Wc.groupby("meta_id").label.transform("max") > 0].reset_index(drop=True)
y = Wc.label.values
groups = Wc.meta_id.values
pos = y == 1
base = lambda p: re.split(r"[\\/]", str(p or ""))[-1].lower()
Wc["img_base"], Wc["par_base"] = Wc.image.map(base), Wc.parent_image.map(base)
F_COLS = [c for c in Wc.columns if c.startswith("F_")]
R_COLS = [c for c in Wc.columns if c.startswith(("R_", "T_"))] + ["S_n_rules", "S_sum_level", "S_max_level"]
CLEAN_RULES = [c[2:] for c in Wc.columns if c.startswith("R_")]
Wc[F_COLS + R_COLS] = Wc[F_COLS + R_COLS].astype(float).fillna(0)
DATA = {"clean": Wc}
rule_changes, rmap = [], None
for v, (s8, s3, s4) in VARIANTS.items():
    try:
        Wv = pd.read_parquet(find("windows.parquet", s4))
        rules_v = pd.read_csv(find("rules.csv", s3)).set_index("rule_id")
        rm = pd.read_csv(find("rename_map.csv", s8))
    except IndexError:
        log("variant", v, "not available - skipped")
        continue
    rmap = rm if rmap is None else rmap
    vrules = {c[2:] for c in Wv.columns if c.startswith("R_")}
    Wv = Wv.set_index(["rec", "win"]).reindex(pd.MultiIndex.from_frame(Wc[["rec", "win"]])).reset_index()
    log(v, "windows matched", int(Wv.F_n_events.notna().sum()), "of", len(Wc))
    Wv["img_base"], Wv["par_base"] = Wv.image.map(base), Wv.parent_image.map(base)
    for c in F_COLS + R_COLS:
        if c not in Wv.columns:
            Wv[c] = 0.0                                # rule never fired in this variant
    Wv[F_COLS + R_COLS] = Wv[F_COLS + R_COLS].astype(float).fillna(0)
    # A restricted to the rules that also exist in the clean data (= without rules that fire ONLY on renamed data)
    lw = np.array([LEVEL_W.get(str(rules_clean.level.get(r)), 0.0) for r in CLEAN_RULES])
    Rv = Wv[[f"R_{r}" for r in CLEAN_RULES]].values
    Wv["S_sum_level_known"], Wv["S_max_level_known"] = Rv @ lw, (Rv * lw).max(axis=1)
    new = sorted(vrules - set(CLEAN_RULES))
    lost = sorted(set(CLEAN_RULES) - vrules)
    for r in new:
        rule_changes.append(dict(variant=v, change="fires only after renaming", title=rules_v.title.get(r, r),
                                 level=rules_v.level.get(r, ""), n_windows=int((Wv[f"R_{r}"] > 0).sum()) if f"R_{r}" in Wv else None))
    for r in lost:
        rule_changes.append(dict(variant=v, change="no longer fires", title=rules_clean.title.get(r, r),
                                 level=rules_clean.level.get(r, ""), n_windows=int((Wc[f"R_{r}"] > 0).sum())))
    # per-rule hit counts on malicious windows that drop
    for r in CLEAN_RULES:
        a_, b_ = int((Wc[f"R_{r}"][pos] > 0).sum()), int((Wv[f"R_{r}"][pos] > 0).sum())
        if b_ < a_:
            rule_changes.append(dict(variant=v, change=f"fewer malicious windows hit ({a_} -> {b_})",
                                     title=rules_clean.title.get(r, r), level=rules_clean.level.get(r, ""), n_windows=a_ - b_))
    log(f"{v}: rules only after renaming {[rules_v.title.get(r, r) for r in new]}; lost {[rules_clean.title.get(r, r) for r in lost]}")
    log(f"{v}: malicious windows with >=1 rule hit: clean {int((Wc.S_n_rules[pos] > 0).sum())}, "
        f"renamed {int((Wv.S_n_rules[pos] > 0).sum())}, renamed counting only clean-data rules {int((Wv.S_sum_level_known[pos] > 0).sum())}")
    DATA[v] = Wv
Wc["S_sum_level_known"], Wc["S_max_level_known"] = Wc.S_sum_level, Wc.S_max_level
VNAMES = list(DATA)


def name_oh(train_idx, df):
    vi = Wc.img_base.iloc[train_idx].value_counts().index[:40]
    vp = Wc.par_base.iloc[train_idx].replace("", np.nan).dropna().value_counts().index[:20]
    X = pd.DataFrame({f"N_img_{v}": (df.img_base == v).astype(float) for v in vi})
    return pd.concat([X, pd.DataFrame({f"N_par_{v}": (df.par_base == v).astype(float) for v in vp})], axis=1)


def feats(kind, tr, df):
    if kind == "B":
        return pd.concat([df[F_COLS], name_oh(tr, df)], axis=1)
    if kind == "R":
        return df[R_COLS]
    if kind == "D1":
        return pd.concat([df[F_COLS], name_oh(tr, df), df[R_COLS]], axis=1)
    if kind == "B_nonames":
        return df[F_COLS]
    if kind == "D1_nonames":
        return pd.concat([df[F_COLS], df[R_COLS]], axis=1)


def make_model(algo, pos_w):
    if algo == "lr":
        return make_pipeline(StandardScaler(), LogisticRegression(C=0.5, class_weight="balanced", max_iter=3000,
                                                                  random_state=SEED))
    return lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=15, min_child_samples=10,
                              subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0,
                              scale_pos_weight=pos_w, random_state=SEED, n_jobs=4, deterministic=True,
                              force_col_wise=True, verbose=-1)


def best_thr(yt, p):
    pr, rc, th = precision_recall_curve(yt, p)
    f = 2 * pr * rc / np.maximum(pr + rc, 1e-12)
    return float(th[int(np.nanargmax(f[:-1]))]) if len(th) else 0.5


def metrics(yt, s, p):
    return dict(precision=precision_score(yt, p, zero_division=0), recall=recall_score(yt, p, zero_division=0),
                f1=f1_score(yt, p, zero_division=0), pr_auc=average_precision_score(yt, s),
                tp=int(((p == 1) & (yt == 1)).sum()), fp=int(((p == 1) & (yt == 0)).sum()),
                fn=int(((p == 0) & (yt == 1)).sum()))


SYSTEMS = [("A_rules_fixed_severity", None, None), ("A_rules_known_from_clean_only", "A_known", None), ("B_event_model_LGBM", "B", "lgbm"), ("B_event_model_LR", "B", "lr"),
           ("R_rules_learned_LR", "R", "lr"), ("D1_hybrid_LGBM", "D1", "lgbm"), ("D1_hybrid_LR", "D1", "lr"),
           ("B_no_names_LGBM", "B_nonames", "lgbm"), ("D1_no_names_LGBM", "D1_nonames", "lgbm")]
if os.environ.get("SMOKE"):
    REPEATS, SYSTEMS = REPEATS[:1], SYSTEMS[:3]
rows, per_win = [], {}
for rep in REPEATS:
    folds = list(StratifiedGroupKFold(5, shuffle=True, random_state=rep).split(Wc, y, groups))
    for name, kind, algo in SYSTEMS:
        sc = {v: np.zeros(len(Wc)) for v in VNAMES}
        pr = {v: np.zeros(len(Wc), int) for v in VNAMES}
        for tr, te in folds:
            if kind in (None, "A_known"):
                suf = "_known" if kind else ""
                for v in VNAMES:
                    sc[v][te] = DATA[v][f"S_sum_level{suf}"].values[te]
                    pr[v][te] = (DATA[v][f"S_max_level{suf}"].values[te] >= 2).astype(int)
                continue
            Xtr = feats(kind, tr, Wc).values[tr]
            ytr = y[tr]
            pos_w = (ytr == 0).sum() / max(1, ytr.sum())
            oof = np.zeros(len(tr))
            for itr, iva in StratifiedGroupKFold(3, shuffle=True, random_state=SEED).split(Xtr, ytr, groups[tr]):
                oof[iva] = make_model(algo, pos_w).fit(Xtr[itr], ytr[itr]).predict_proba(Xtr[iva])[:, 1]
            thr = best_thr(ytr, oof)
            m = make_model(algo, pos_w).fit(Xtr, ytr)
            for v in VNAMES:
                s_ = m.predict_proba(feats(kind, tr, DATA[v]).values[te])[:, 1]
                sc[v][te], pr[v][te] = s_, (s_ >= thr).astype(int)
        msg = f"rep{rep} {name:30s}"
        for v in VNAMES:
            mm = metrics(y, sc[v], pr[v])
            rows.append(dict(repeat=rep, system=name, test_data=v, **mm))
            if rep == REPEATS[0]:
                per_win[f"{name}|{v}|pred"] = pr[v]
            msg += f" | {v}: R={mm['recall']:.3f} F1={mm['f1']:.3f} PR-AUC={mm['pr_auc']:.3f}"
        log(msg)

R = pd.DataFrame(rows)
R.to_csv(os.path.join(OUT, "rename_per_repeat.csv"), index=False)
g = R.groupby(["system", "test_data"])
res = g[["precision", "recall", "f1", "pr_auc", "tp", "fp", "fn"]].mean().join(
    g[["recall", "f1"]].std().rename(columns={"recall": "recall_rep_std", "f1": "f1_rep_std"})).reset_index()
wide = res.pivot(index="system", columns="test_data", values=["recall", "f1", "pr_auc", "precision"])
wide.columns = [f"{a}_{b}" for a, b in wide.columns]
for v in VNAMES[1:]:
    for mtr in ["recall", "f1", "pr_auc"]:
        wide[f"d_{mtr}_{v}"] = wide[f"{mtr}_{v}"] - wide[f"{mtr}_clean"]
wide = wide.reindex([s for s, _, _ in SYSTEMS]).reset_index()
wide.to_csv(os.path.join(OUT, "rename_results.csv"), index=False)
log(wide.round(3).to_string())

# recall on the malicious windows whose own process was renamed
ren_keys = set(zip(rmap.rec, rmap.guid))
touched = np.array([((r, w) in ren_keys) for r, w in zip(Wc.rec, Wc.win)]) & (y == 1)
P = pd.DataFrame(per_win)
rt = []
for name, _, _ in SYSTEMS:
    for v in VNAMES:
        rt.append(dict(system=name, test_data=v, n=int(touched.sum()),
                       recall_on_renamed_processes=float(P.loc[touched, f"{name}|{v}|pred"].mean())))
pd.DataFrame(rt).to_csv(os.path.join(OUT, "rename_recall_touched.csv"), index=False)
log(pd.DataFrame(rt).pivot(index="system", columns="test_data", values="recall_on_renamed_processes").round(3).to_string())
pd.DataFrame(rule_changes).to_csv(os.path.join(OUT, "rename_rule_changes.csv"), index=False)
log(pd.DataFrame(rule_changes).to_string())
log("DONE")
