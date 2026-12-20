"""Error analysis of A (rules), B (event model) and D1 (hybrid) - P1 split, split seed 42.

Local, light: reads outputs/04_windows/windows.parquet, outputs/05_models/oof_predictions.parquet,
outputs/03_sigma/rules.csv. Writes results/error_analysis.md and results/error_*.csv.
"""
import os, re

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
O, R = f"{ROOT}/outputs", f"{ROOT}/results"
os.makedirs(R, exist_ok=True)

W = pd.read_parquet(f"{O}/04_windows/windows.parquet",
                    columns=["rec", "win", "image", "parent_image", "cmdline", "label", "why", "S_rules", "title",
                             "techniques", "tactics", "meta_id"])
oof = pd.read_parquet(f"{O}/05_models/oof_predictions.parquet")
rules = pd.read_csv(f"{O}/03_sigma/rules.csv").set_index("rule_id")
D = oof.merge(W.drop(columns=["image", "label", "meta_id"]), on=["rec", "win"], how="left")
base = lambda p: re.split(r"[\\/]", str(p or ""))[-1].lower()
D["img"] = D.image.map(base)
D["par"] = D.parent_image.map(base)
SYS = {"A": "by_recording|A_rules_fixed_severity|pred", "B": "by_recording|B_event_model_LGBM|pred",
       "D1": "by_recording|D1_hybrid_LGBM|pred"}
for k, c in SYS.items():
    D[k] = D[c].astype(int)
y = D.label
rule_title = lambda ids: "; ".join(str(rules.title.get(r, r)) for r in str(ids).split(";") if r)[:300]

out = ["# Error analysis (P1 split by recording, split seed 42, LightGBM for B and D1)", ""]
n_pos, n_neg = int(y.sum()), int((1 - y).sum())
out.append(f"Evaluation windows: {len(D)} ({n_pos} malicious, {n_neg} benign).\n")

# ---- 1. confusion overview
rows = []
for k in SYS:
    rows.append(dict(system=k, TP=int(((D[k] == 1) & (y == 1)).sum()), FP=int(((D[k] == 1) & (y == 0)).sum()),
                     FN=int(((D[k] == 0) & (y == 1)).sum())))
out += ["## 1. Confusion counts", pd.DataFrame(rows).to_markdown(index=False), ""]

# ---- 2. complementarity on malicious windows
pos = D[y == 1]
comb = pos.groupby(["A", "B", "D1"]).size().reset_index(name="n_malicious_windows")
out += ["## 2. Which detector catches which attack window (malicious windows only; 1 = detected)",
        comb.to_markdown(index=False), ""]
neg = D[y == 0]
combn = neg.groupby(["A", "B", "D1"]).size().reset_index(name="n_benign_windows")
out += ["Benign windows (1 = false alarm):", combn.to_markdown(index=False), ""]

# ---- 3. false positives by process
for k in SYS:
    fp = D[(D[k] == 1) & (y == 0)]
    t = fp.groupby("img").size().sort_values(ascending=False).head(12).reset_index(name="n_FP")
    out += [f"## 3.{k} False positives of {k} by process image (top 12 of {len(fp)})", t.to_markdown(index=False), ""]
    fp.assign(rules=fp.S_rules.map(rule_title))[["rec", "title", "img", "par", "cmdline", "rules"]].to_csv(
        f"{R}/error_FP_{k}.csv", index=False)

# ---- 4. false negatives by technique / reason
for k in SYS:
    fn = D[(D[k] == 0) & (y == 1)]
    t1 = fn.groupby("tactics").size().sort_values(ascending=False).reset_index(name="n_FN")
    t2 = fn.groupby("img").size().sort_values(ascending=False).head(12).reset_index(name="n_FN")
    t3 = fn.groupby("why").size().sort_values(ascending=False).reset_index(name="n_FN")
    out += [f"## 4.{k} False negatives of {k} ({len(fn)})", "By tactic:", t1.to_markdown(index=False), "",
            "By process image:", t2.to_markdown(index=False), "", "By labelling reason:", t3.to_markdown(index=False), ""]
    fn.assign(rules=fn.S_rules.map(rule_title))[["rec", "title", "techniques", "img", "par", "why", "cmdline", "rules"]].to_csv(
        f"{R}/error_FN_{k}.csv", index=False)

# ---- 5. rule-level precision: noisy rules
hit = D[["rec", "win", "label", "S_rules"]].assign(rule=D.S_rules.str.split(";")).explode("rule")
hit = hit[hit.rule.fillna("") != ""]
rp = hit.groupby("rule").label.agg(mal="sum", n="size")
rp["ben"] = rp.n - rp.mal
rp["precision"] = rp.mal / rp.n
rp["title"] = rp.index.map(lambda r: rules.title.get(r, r))
rp["level"] = rp.index.map(lambda r: rules.level.get(r, ""))
rp = rp.sort_values(["ben", "precision"], ascending=[False, True])
rp.to_csv(f"{R}/error_rule_precision.csv")
out += ["## 5. Noisiest Sigma rules (most benign windows hit)",
        rp.head(15)[["title", "level", "mal", "ben", "precision"]].round(3).to_markdown(), "",
        f"Rules that fired: {len(rp)}; rules that fired ONLY on malicious windows: {int((rp.ben == 0).sum())}; "
        f"ONLY on benign windows: {int((rp.mal == 0).sum())}.", ""]

# ---- 6. examples where the hybrid fixes rule errors and vice versa
ex1 = D[(y == 0) & (D.A == 1) & (D.D1 == 0)]
ex2 = D[(y == 1) & (D.A == 0) & (D.D1 == 1)]
ex3 = D[(y == 1) & (D.A == 1) & (D.D1 == 0)]
fmt = lambda x: x.assign(rules=x.S_rules.map(rule_title), cmd=x.cmdline.fillna("").str[:90])[
    ["title", "img", "par", "cmd", "rules"]].head(12).to_markdown(index=False)
out += [f"## 6a. Rule false alarms that the hybrid suppresses ({len(ex1)})", fmt(ex1), "",
        f"## 6b. Attacks no rule (>= medium) flags but the hybrid catches ({len(ex2)})", fmt(ex2), "",
        f"## 6c. Attacks the rules catch but the hybrid misses ({len(ex3)})", fmt(ex3), ""]
open(f"{R}/error_analysis.md", "w").write("\n".join(out))
print("\n".join(out)[:6000])
