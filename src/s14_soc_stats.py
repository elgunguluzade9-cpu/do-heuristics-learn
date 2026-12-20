"""Stage 14 (local, light) - SOC-style operating points and paired permutation tests on the stored out-of-fold
predictions of split seed 42 (stage 05: A, B, R, D1; stage 07: N, D2, D3). No model is trained here.

1. Operating points (P1 by recording and P2 by technique):
   - at each system's own threshold: alerts, false alarms, false alarms per recording, attack recordings with >= 1
     correct alert;
   - at a false-alarm budget of 0.5 / 1 / 2 / 5 % of the benign windows (threshold = the score above which at most
     that share of benign windows lies): recall, precision, attack recordings detected.
2. Paired permutation test over recordings (P1): H0 = the two systems are exchangeable. Scores are converted to
   percentile ranks per system (so different score scales can be mixed), then for every recording group the two
   systems' ranks/predictions are swapped with probability 1/2; 5000 permutations, two-sided p for dPR-AUC and dF1.
Writes results/soc_operating_points.csv, results/permutation_tests.csv.
"""
import os

import numpy as np
import pandas as pd
from scipy.stats import rankdata
from sklearn.metrics import average_precision_score, f1_score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
O, R = f"{ROOT}/outputs", f"{ROOT}/results"
SEED, NPERM = 42, 5000
oof = pd.read_parquet(f"{O}/05_models/oof_predictions.parquet")
neu_f = f"{O}/07_neural/neural_oof.parquet"
if os.path.exists(neu_f):
    nn = pd.read_parquet(neu_f)
    same = len(nn) == len(oof) and (nn.win.values == oof.win.values).all() and (nn.rec.values == oof.rec.values).all()
    if not same:
        print("WARNING: neural OOF windows do not match stage-05 windows (different run) - neural systems skipped")
    for c in (nn.columns if same else []):
        if "|" in c and not c.split("|")[1].endswith("_single"):
            oof[c] = nn[c].values
y = oof.label.values.astype(int)
grp = oof.meta_id.values
SYS = ["A_rules_fixed_severity", "R_rules_learned_LR", "B_event_model_LGBM", "D1_hybrid_LGBM", "B_event_model_LR",
       "D1_hybrid_LR", "N_neural_only", "D2_neural_rules", "D3_context_rules"]


def recs_detected(pred, mask):
    """number of attack recording groups (with >= 1 malicious window) that get >= 1 true-positive alert"""
    g = pd.Series(grp[mask])
    tp = pd.Series((pred[mask] == 1) & (y[mask] == 1))
    return int(tp.groupby(g.values).any().sum()), int(pd.Series(y[mask]).groupby(g.values).max().sum())


rows = []
for proto in ["by_recording", "by_technique"]:
    for s in SYS:
        cs, cp = f"{proto}|{s}|score", f"{proto}|{s}|pred"
        if cs not in oof.columns:
            continue
        sc, pr = oof[cs].values.astype(float), oof[cp].values.astype(int)
        m = ~np.isnan(sc)
        n_rec = oof.rec[m].nunique()
        det, n_att = recs_detected(pr, m)
        rows.append(dict(protocol=proto, system=s, operating_point="own threshold", fp_budget=np.nan,
                         achieved_fpr=((pr == 1) & (y == 0) & m).sum() / ((y == 0) & m).sum(),
                         alerts=int(((pr == 1) & m).sum()), false_alarms=int(((pr == 1) & (y == 0) & m).sum()),
                         false_alarms_per_recording=((pr == 1) & (y == 0) & m).sum() / n_rec,
                         recall=((pr == 1) & (y == 1) & m).sum() / ((y == 1) & m).sum(),
                         precision=((pr == 1) & (y == 1) & m).sum() / max(1, ((pr == 1) & m).sum()),
                         attack_groups_detected=det, attack_groups=n_att))
        ben = np.sort(sc[m & (y == 0)])
        for b in [0.005, 0.01, 0.02, 0.05]:
            k = int(np.floor(b * len(ben)))                 # at most k benign windows strictly above the threshold
            thr = ben[len(ben) - k - 1] if k < len(ben) else -np.inf
            p = ((sc > thr) & m).astype(int)
            det, n_att = recs_detected(p, m)
            rows.append(dict(protocol=proto, system=s, operating_point=f"false-alarm budget {b:.1%}", fp_budget=b,
                             achieved_fpr=((p == 1) & (y == 0)).sum() / ((y == 0) & m).sum(),
                             alerts=int(p.sum()), false_alarms=int(((p == 1) & (y == 0)).sum()),
                             false_alarms_per_recording=((p == 1) & (y == 0)).sum() / n_rec,
                             recall=((p == 1) & (y == 1)).sum() / ((y == 1) & m).sum(),
                             precision=((p == 1) & (y == 1)).sum() / max(1, p.sum()),
                             attack_groups_detected=det, attack_groups=n_att))
OP = pd.DataFrame(rows)
OP.to_csv(f"{R}/soc_operating_points.csv", index=False)
print(OP[OP.protocol == "by_recording"].round(3).to_string())

# ---------------------------------------------------------------- paired permutation tests (P1)
rng = np.random.default_rng(SEED)
ug, gidx = np.unique(grp, return_inverse=True)
PAIRS = [("D1_hybrid_LGBM", "B_event_model_LGBM"), ("D1_hybrid_LR", "B_event_model_LR"),
         ("R_rules_learned_LR", "A_rules_fixed_severity"), ("D1_hybrid_LGBM", "A_rules_fixed_severity"),
         ("D3_context_rules", "D2_neural_rules"), ("D3_context_rules", "N_neural_only"),
         ("D2_neural_rules", "N_neural_only"), ("D1_hybrid_LGBM", "D3_context_rules")]
prow = []
for a, b in PAIRS:
    ca, cb = f"by_recording|{a}|score", f"by_recording|{b}|score"
    if ca not in oof.columns or cb not in oof.columns:
        continue
    ra, rb = rankdata(oof[ca].values) / len(oof), rankdata(oof[cb].values) / len(oof)
    pa, pb = oof[f"by_recording|{a}|pred"].values, oof[f"by_recording|{b}|pred"].values
    d_ap = average_precision_score(y, ra) - average_precision_score(y, rb)
    d_f1 = f1_score(y, pa) - f1_score(y, pb)
    null_ap, null_f1 = np.empty(NPERM), np.empty(NPERM)
    for i in range(NPERM):
        sw = rng.random(len(ug)) < 0.5
        w = sw[gidx]
        xa, xb = np.where(w, rb, ra), np.where(w, ra, rb)
        null_ap[i] = average_precision_score(y, xa) - average_precision_score(y, xb)
        qa, qb = np.where(w, pb, pa), np.where(w, pa, pb)
        null_f1[i] = f1_score(y, qa) - f1_score(y, qb)
    prow.append(dict(a=a, b=b, protocol="by_recording", split_seed=42, d_pr_auc=d_ap,
                     p_pr_auc=(1 + (np.abs(null_ap) >= abs(d_ap)).sum()) / (NPERM + 1), d_f1=d_f1,
                     p_f1=(1 + (np.abs(null_f1) >= abs(d_f1)).sum()) / (NPERM + 1), n_groups=len(ug), n_perm=NPERM))
    print(prow[-1])
pd.DataFrame(prow).to_csv(f"{R}/permutation_tests.csv", index=False)
print("DONE")
