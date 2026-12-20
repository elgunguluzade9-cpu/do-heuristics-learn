"""Stage 10 - learning curve: do rule features help more when labelled training data is scarce?

Same windows, features, models and threshold rule as stage 05. Outer folds are the stage-05 folds
(P1 by recording, P2 by technique; split seeds 42-44). Inside each outer fold only a fraction of the TRAINING
recordings (OTRF metadata ids, never single windows) is kept: 10/20/40/60/80/100 %. Each fraction < 100 % is drawn
3 times (draw seeds 0-2). Test folds never change, so every point is measured on the same test windows.
Name vocabulary and decision threshold come from the kept training part only.
Writes lc_per_run.csv, lc_results.csv, lc_paired.csv, learning_curve.png, log.txt.
"""
import glob, os, re, time, warnings

import lightgbm as lgb
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError:          # local smoke test without matplotlib; Kaggle has it
    plt = None
import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_recall_curve, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out10"
os.makedirs(OUT, exist_ok=True)
SEED = 42
SMOKE = os.environ.get("SMOKE") == "1"
LOGF = open(f"{OUT}/log.txt", "w")
T0 = time.time()


def log(*a):
    s = " ".join(str(x) for x in a)
    print(f"[{time.time() - T0:7.0f}s] {s}", flush=True)
    LOGF.write(s + "\n"); LOGF.flush()


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./outputs/0*/{name}")
    log(name, "->", c[:1])
    return c[0]


import sklearn
log("versions: sklearn", sklearn.__version__, "lightgbm", lgb.__version__, "pandas", pd.__version__)
W = pd.read_parquet(find("windows.parquet"))
W = W[W.groupby("meta_id").label.transform("max") > 0].reset_index(drop=True)
y = W.label.values
log(f"windows {len(W)} pos {int(y.sum())} metadata ids {W.meta_id.nunique()}")


def base(p):
    return re.split(r"[\\/]", str(p or ""))[-1].lower()


W["img_base"] = W.image.map(base)
W["par_base"] = W.parent_image.map(base)
F_COLS = [c for c in W.columns if c.startswith("F_")]
R_COLS = [c for c in W.columns if c.startswith(("R_", "T_"))] + ["S_n_rules", "S_sum_level", "S_max_level"]
W[F_COLS] = W[F_COLS].astype(float)
W[R_COLS] = W[R_COLS].astype(float)
W["primary_tech"] = W.techniques.fillna("?").str.split(";").str[0]
FV, RV = W[F_COLS].values, W[R_COLS].values


def name_onehots(train_idx, k=40):
    vi = W.img_base.iloc[train_idx].value_counts().index[:k]
    vp = W.par_base.iloc[train_idx].replace("", np.nan).dropna().value_counts().index[:k // 2]
    cols = [(W.img_base.values == v) for v in vi] + [(W.par_base.values == v) for v in vp]
    return np.column_stack(cols).astype(float) if cols else np.zeros((len(W), 0))


def feats(kind, tr):
    if kind == "B":
        return np.hstack([FV, name_onehots(tr)])
    if kind == "R":
        return RV
    if kind == "D1":
        return np.hstack([FV, name_onehots(tr), RV])
    raise ValueError(kind)


def make_model(algo, pos_w):
    if algo == "lr":
        return make_pipeline(StandardScaler(), LogisticRegression(C=0.5, class_weight="balanced", max_iter=3000,
                                                                  random_state=SEED))
    return lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=15, min_child_samples=10,
                              subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0,
                              scale_pos_weight=pos_w, random_state=SEED, n_jobs=1, deterministic=True,
                              force_col_wise=True, verbose=-1)


def best_threshold(yt, p):
    pr, rc, th = precision_recall_curve(yt, p)
    f = 2 * pr * rc / np.maximum(pr + rc, 1e-12)
    return float(th[int(np.nanargmax(f[:-1]))]) if len(th) else 0.5


def fit_predict(kind, algo, tr, te, groups):
    X = feats(kind, tr)
    Xtr, ytr = X[tr], y[tr]
    pos_w = (ytr == 0).sum() / max(1, (ytr == 1).sum())
    inner = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
    oof = np.full(len(tr), np.nan)
    for itr, iva in inner.split(Xtr, ytr, groups[tr]):
        if ytr[itr].sum() == 0:
            continue
        oof[iva] = make_model(algo, pos_w).fit(Xtr[itr], ytr[itr]).predict_proba(Xtr[iva])[:, 1]
    ok = ~np.isnan(oof)
    thr = best_threshold(ytr[ok], oof[ok]) if ok.sum() and ytr[ok].sum() else 0.5
    s = make_model(algo, pos_w).fit(Xtr, ytr).predict_proba(X[te])[:, 1]
    return s, (s >= thr).astype(int)


SYSTEMS = [("B_event_model_LGBM", "B", "lgbm"), ("D1_hybrid_LGBM", "D1", "lgbm"), ("B_event_model_LR", "B", "lr"),
           ("D1_hybrid_LR", "D1", "lr"), ("R_rules_learned_LR", "R", "lr"), ("R_rules_learned_LGBM", "R", "lgbm")]
FRACS = [0.1, 0.2, 0.4, 0.6, 0.8, 1.0]
N_DRAWS = 3
REPEATS = [42] if SMOKE else [42, 43, 44]
PROTOS = [("by_recording", "meta_id"), ("by_technique", "primary_tech")]
if SMOKE:
    FRACS, N_DRAWS, PROTOS = [0.2, 1.0], 1, PROTOS[:1]
meta = W.meta_id.values


def subsample(tr, frac, rep, k, draw):
    """Keep `frac` of the training metadata ids (at least 3, for the inner grouped 3-fold threshold CV)."""
    if frac >= 1.0:
        return tr
    ids = np.unique(meta[tr])
    rng = np.random.default_rng([rep, k, draw, int(frac * 100)])
    keep = rng.choice(ids, max(3, int(round(frac * len(ids)))), replace=False)
    return tr[np.isin(meta[tr], keep)]


jobs = []          # one job = (protocol, repeat, fraction, draw, outer fold)
folds_of = {}
for rep in REPEATS:
    for proto, gcol in PROTOS:
        folds_of[(proto, rep)] = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=rep)
                                      .split(W, y, W[gcol].values))
        for frac in FRACS:
            for draw in (range(N_DRAWS) if frac < 1.0 else [0]):
                for k in range(5):
                    jobs.append((proto, gcol, rep, frac, draw, k))
log(f"jobs: {len(jobs)} (each = {len(SYSTEMS)} systems x 4 fits)")


def run(job):
    proto, gcol, rep, frac, draw, k = job
    tr, te = folds_of[(proto, rep)][k]
    trs = subsample(tr, frac, rep, k, draw)
    groups = W[gcol].values if proto != "by_recording" else meta
    out = dict(n_train=len(trs), n_train_pos=int(y[trs].sum()), n_train_ids=len(np.unique(meta[trs])), te=te)
    for name, kind, algo in SYSTEMS:
        out[name] = fit_predict(kind, algo, trs, te, groups)
    return job, out


res = Parallel(n_jobs=min(4, os.cpu_count() or 1), backend="multiprocessing", verbose=0)(delayed(run)(j) for j in jobs)
log("all jobs done")

# pooled out-of-fold metrics per (protocol, repeat, fraction, draw)
acc = {}
for (proto, gcol, rep, frac, draw, k), out in res:
    a = acc.setdefault((proto, rep, frac, draw), dict(n_train=[], n_train_pos=[], n_train_ids=[],
                                                      **{n: (np.full(len(W), np.nan), np.zeros(len(W), int))
                                                         for n, _, _ in SYSTEMS}))
    for c in ("n_train", "n_train_pos", "n_train_ids"):
        a[c].append(out[c])
    for n, _, _ in SYSTEMS:
        a[n][0][out["te"]], a[n][1][out["te"]] = out[n]
rows = []
A_s, A_p = W.S_sum_level.values, (W.S_max_level.values >= 2).astype(int)
for (proto, rep, frac, draw), a in sorted(acc.items()):
    common = dict(protocol=proto, repeat=rep, frac=frac, draw=draw, mean_train_windows=np.mean(a["n_train"]),
                  mean_train_pos=np.mean(a["n_train_pos"]), mean_train_recordings=np.mean(a["n_train_ids"]))
    for n, _, _ in SYSTEMS + [("A_rules_fixed_severity", None, None)]:
        s, p = (A_s, A_p) if n.startswith("A_") else a[n]
        rows.append(dict(**common, system=n, precision=precision_score(y, p, zero_division=0),
                         recall=recall_score(y, p, zero_division=0), f1=f1_score(y, p, zero_division=0),
                         pr_auc=average_precision_score(y, s)))
R = pd.DataFrame(rows)
R.to_csv(f"{OUT}/lc_per_run.csv", index=False)
g = R.groupby(["protocol", "system", "frac"])
S = g[["f1", "pr_auc", "precision", "recall", "mean_train_windows", "mean_train_pos", "mean_train_recordings"]].mean()
S = S.join(g[["f1", "pr_auc"]].std().add_suffix("_sd")).join(g.size().rename("n_runs")).reset_index()
S.to_csv(f"{OUT}/lc_results.csv", index=False)
log("\n" + S.round(3).to_string())

# paired differences on identical (repeat, draw, fraction) runs
pairs = [("D1_hybrid_LGBM", "B_event_model_LGBM"), ("D1_hybrid_LR", "B_event_model_LR"),
         ("R_rules_learned_LR", "A_rules_fixed_severity"), ("R_rules_learned_LGBM", "A_rules_fixed_severity"),
         ("D1_hybrid_LGBM", "R_rules_learned_LGBM")]
prow = []
for a, b in pairs:
    for (proto, frac), d in R.groupby(["protocol", "frac"]):
        ra = d[d.system == a].set_index(["repeat", "draw"])
        rb = d[d.system == b].set_index(["repeat", "draw"])
        j = ra[["f1", "pr_auc"]].join(rb[["f1", "pr_auc"]], lsuffix="_a", rsuffix="_b", how="inner")
        prow.append(dict(a=a, b=b, protocol=proto, frac=frac, n_runs=len(j),
                         mean_d_f1=(j.f1_a - j.f1_b).mean(), f1_wins=int((j.f1_a > j.f1_b).sum()),
                         mean_d_pr_auc=(j.pr_auc_a - j.pr_auc_b).mean(), pr_auc_wins=int((j.pr_auc_a > j.pr_auc_b).sum())))
P = pd.DataFrame(prow)
P.to_csv(f"{OUT}/lc_paired.csv", index=False)
log("\n" + P.round(3).to_string())

# figure: F1 and PR-AUC vs fraction of training recordings
if plt is None:
    log("DONE (no matplotlib: figure skipped)"); raise SystemExit
fig, axes = plt.subplots(len(PROTOS), 2, figsize=(10, 4.2 * len(PROTOS)), squeeze=False)
style = {"A_rules_fixed_severity": "k--", "B_event_model_LGBM": "C0-o", "D1_hybrid_LGBM": "C3-o",
         "R_rules_learned_LR": "C2-s", "R_rules_learned_LGBM": "C2:s", "B_event_model_LR": "C0:^", "D1_hybrid_LR": "C3:^"}
for i, (proto, _) in enumerate(PROTOS):
    for j, m in enumerate(["f1", "pr_auc"]):
        ax = axes[i][j]
        for n, st in style.items():
            d = S[(S.protocol == proto) & (S.system == n)].sort_values("frac")
            ax.errorbar(d.frac * 100, d[m], yerr=d[f"{m}_sd"], fmt=st, ms=4, lw=1.4, capsize=2, label=n)
        ax.set_xlabel("% of training recordings kept")
        ax.set_ylabel(m.upper().replace("_", "-"))
        ax.set_title(f"{proto.replace('_', ' ')}: {m.upper().replace('_', '-')}")
        ax.grid(alpha=0.3)
axes[0][0].legend(fontsize=7)
plt.tight_layout()
plt.savefig(f"{OUT}/learning_curve.png", dpi=150)
log("DONE")
