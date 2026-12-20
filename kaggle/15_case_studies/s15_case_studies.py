"""Stage 15 - worked examples: why did the hybrid D1 decide what it decided on a few real windows?

Cases are picked deterministically from the stage-05 out-of-fold predictions (P1, split seed 42):
  C1 malicious windows that B-LightGBM misses and D1-LightGBM catches (largest score gain, 2 cases)
  C2 benign windows where fixed-severity rules alert (a rule of level >= medium fired) but D1 does not (2 cases)
  C3 D1's most confident false alarm, C4 D1's most confident miss
For each case D1-LightGBM (stage-05 features and parameters) is retrained on every window outside the case's
recording group, and the case's score is decomposed into per-feature contributions (LightGBM pred_contrib, i.e. tree
SHAP values in log-odds). Rule columns are shown with their Sigma title and level.
Writes case_studies.md, case_contributions.csv.
"""
import glob, os, re, warnings

import lightgbm as lgb
import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out15"
os.makedirs(OUT, exist_ok=True)
SEED = 42


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./outputs/0*/{name}")
    print(name, "->", c[:1], flush=True)
    return c[0]


W = pd.read_parquet(find("windows.parquet"))
W = W[W.groupby("meta_id").label.transform("max") > 0].reset_index(drop=True)
rules = pd.read_csv(find("rules.csv")).set_index("rule_id")
oof = pd.read_parquet(find("oof_predictions.parquet"))
assert (oof.win.values == W.win.values).all() and (oof.rec.values == W.rec.values).all()
y = W.label.values
base = lambda p: re.split(r"[\\/]", str(p or ""))[-1].lower()
W["img_base"], W["par_base"] = W.image.map(base), W.parent_image.map(base)
F_COLS = [c for c in W.columns if c.startswith("F_")]
R_COLS = [c for c in W.columns if c.startswith(("R_", "T_"))] + ["S_n_rules", "S_sum_level", "S_max_level"]


def name_onehots(tr, k=40):
    vi = W.img_base.iloc[tr].value_counts().index[:k]
    vp = W.par_base.iloc[tr].replace("", np.nan).dropna().value_counts().index[:k // 2]
    X = pd.DataFrame({f"N_img_{v}": (W.img_base == v).astype(float) for v in vi})
    return pd.concat([X, pd.DataFrame({f"N_par_{v}": (W.par_base == v).astype(float) for v in vp})], axis=1)


def nice(f):
    if f.startswith("R_") and f[2:] in rules.index:
        return f"rule: {rules.title.get(f[2:])} ({rules.level.get(f[2:])})"
    return f


g = lambda s, k: oof[f"by_recording|{s}|{k}"].values
sB, pB, sD, pD = g("B_event_model_LGBM", "score"), g("B_event_model_LGBM", "pred"), g("D1_hybrid_LGBM", "score"), g("D1_hybrid_LGBM", "pred")
pA = g("A_rules_fixed_severity", "pred")
cases = []
c1 = np.where((y == 1) & (pB == 0) & (pD == 1))[0]
cases += [("C1 malicious: B misses, D1 catches", i) for i in c1[np.argsort(-(sD[c1] - sB[c1]))][:2]]
c2 = np.where((y == 0) & (pA == 1) & (pD == 0))[0]
cases += [("C2 benign: fixed rules alert, D1 does not", i) for i in c2[np.argsort(-W.S_sum_level.values[c2])][:2]]
c3 = np.where((y == 0) & (pD == 1))[0]
cases += [("C3 D1 most confident false alarm", i) for i in c3[np.argsort(-sD[c3])][:1]]
c4 = np.where((y == 1) & (pD == 0))[0]
cases += [("C4 D1 most confident miss", i) for i in c4[np.argsort(sD[c4])][:1]]
print("cases:", [(t, int(i)) for t, i in cases], flush=True)

md, rows = ["# Worked examples: what drove the hybrid D1-LightGBM decision\n",
            "Contributions are tree-SHAP values (log-odds) of a D1-LightGBM retrained without the case's recording group; "
            "positive = pushes towards 'malicious'. Out-of-fold scores are from stage 05 (P1, split seed 42).\n"], []
for title, i in cases:
    tr = np.where(W.meta_id.values != W.meta_id.values[i])[0]
    X = pd.concat([W[F_COLS].astype(float), name_onehots(tr), W[R_COLS].astype(float)], axis=1)
    pos_w = (y[tr] == 0).sum() / max(1, (y[tr] == 1).sum())
    m = lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=15, min_child_samples=10, subsample=0.8,
                           subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0, scale_pos_weight=pos_w,
                           random_state=SEED, n_jobs=4, deterministic=True, force_col_wise=True, verbose=-1)
    m.fit(X.values[tr], y[tr])
    contrib = m.predict(X.values[i:i + 1], pred_contrib=True)[0]
    cs = pd.Series(contrib[:-1], index=X.columns)
    top = cs[cs.abs() > 0].sort_values(key=np.abs, ascending=False).head(10)
    fired = [r for r in str(W.S_rules.iloc[i]).split(";") if r]
    w = W.iloc[i]
    md.append(f"\n## {title}\n- recording `{w.rec}` ({w.title}), techniques {w.techniques}; label = {int(w.label)} "
              f"({w.why or 'benign'})\n- process `{w.image}` <- parent `{w.parent_image}`\n- command line: "
              f"`{str(w.cmdline)[:300]}`\n- out-of-fold scores: B-LightGBM {sB[i]:.3f}, D1-LightGBM {sD[i]:.3f}; "
              f"fixed-severity rules alert: {'yes' if pA[i] else 'no'} (sum of levels {w.S_sum_level:.1f})\n"
              f"- Sigma rules fired: " + ("; ".join(f"{rules.title.get(r)} ({rules.level.get(r)})" for r in fired) or "none") +
              f"\n- retrained-model score for this window: {m.predict_proba(X.values[i:i + 1])[0, 1]:.3f}; "
              f"base value {contrib[-1]:+.2f}\n\n| feature | value | contribution |\n|---|---|---|")
    for f, v in top.items():
        md.append(f"| {nice(f)} | {X[f].iloc[i]:.3g} | {v:+.3f} |")
        rows.append(dict(case=title, idx=int(i), rec=w.rec, feature=f, feature_name=nice(f), value=float(X[f].iloc[i]),
                         contribution=float(v)))
    rule_part = cs[[c for c in cs.index if c.startswith(("R_", "T_", "S_"))]].sum()
    md.append(f"\nSum of all rule-feature contributions: {rule_part:+.3f}; event/name features: "
              f"{cs.sum() - rule_part:+.3f}.")
open(f"{OUT}/case_studies.md", "w").write("\n".join(md) + "\n")
pd.DataFrame(rows).to_csv(f"{OUT}/case_contributions.csv", index=False)
print("\n".join(md))
print("DONE")
