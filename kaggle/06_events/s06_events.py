"""Stage 06 - ablation A5: single events instead of process-tree windows.

Every event is scored on its own (no window context): event features (+ the Sigma rules that hit THAT event for
the hybrid variant). Event label = its actor process is in the attack set M (from stage 04).
To compare with the window models on the same footing, a window's score = max score of its events
(own events + creation events of its children, exactly the window definition of stage 04), and evaluation is on
windows with the same StratifiedGroupKFold(5) folds (groups = metadata id, split seeds 42-46) as stage 05.
Thresholds: inner grouped 3-fold on the training part, at window level (max-aggregated), max F1.
Benign training events are subsampled (20%, weight x5) to keep training fast; test events are never subsampled.
"""
import collections, glob, json, math, os, re, warnings

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, f1_score, precision_recall_curve, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold

warnings.filterwarnings("ignore")
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out06"
os.makedirs(OUT, exist_ok=True)
SEED = 42
REPEATS = [42, 43, 44, 45, 46]


def log(*a):
    print(*a, flush=True)


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./out0*/{name}")
    log(name, "->", c)
    return c[0]


ev = pd.read_parquet(find("events.parquet"))
ev["row"] = np.arange(len(ev))
hits = pd.read_parquet(find("hits.parquet"))
W = pd.read_parquet(find("windows.parquet"), columns=["rec", "win", "label", "meta_id"])
mal = pd.read_csv(find("malicious_processes.csv"))
MAL = set(zip(mal.rec, mal.guid))

# evaluation windows = same as stage 05 (metadata ids with >= 1 malicious window)
W = W[W.groupby("meta_id").label.transform("max") > 0].reset_index(drop=True)
if os.environ.get("SMOKE"):                      # local smoke test only
    W = W[W.meta_id.isin(sorted(W.meta_id.unique())[:25])].reset_index(drop=True)
    REPEATS = [42]
W["wid"] = np.arange(len(W))
wid_of = dict(zip(zip(W.rec, W.win), W.wid))
log("eval windows", len(W), "pos", int(W.label.sum()))

ev = ev[ev.guid.notna() & ev.rec.isin(set(W.rec))].reset_index(drop=True)
ev["y"] = [int((r, g) in MAL) for r, g in zip(ev.rec, ev.guid)]
log("events", len(ev), "malicious events", int(ev.y.sum()))

# event -> windows (own window, and parent's window for process creations)
own = pd.DataFrame({"i": np.arange(len(ev)), "wid": [wid_of.get(k, -1) for k in zip(ev.rec, ev.guid)]})
pc = ev.category.eq("process_creation") & ev.parent_guid.notna()
par = pd.DataFrame({"i": np.where(pc)[0], "wid": [wid_of.get(k, -1) for k in zip(ev.rec[pc], ev.parent_guid[pc])]})
EW = pd.concat([own, par]).query("wid >= 0").drop_duplicates().reset_index(drop=True)
log("event-window links", len(EW))


# ------------------------------------------------------------------ event features (vectorised)
def base(s):
    return s.fillna("").str.lower().str.extract(r"([^\\/]*)$")[0].fillna("")


def entropy(x):
    x = str(x or "")
    if not x:
        return 0.0
    c = collections.Counter(x)
    return -sum(v / len(x) * math.log2(v / len(x)) for v in c.values())


CATS = sorted(ev.category.unique())
F = pd.DataFrame({f"E_cat_{c}": (ev.category == c).astype(np.float32) for c in CATS})
cmd = ev.cmdline.fillna("")
F["E_cmd_len"] = cmd.str.len()
F["E_cmd_ent"] = [entropy(x) for x in cmd]
F["E_cmd_ntok"] = cmd.str.split().str.len().fillna(0)
F["E_cmd_maxtok"] = cmd.str.split().map(lambda t: max((len(x) for x in t), default=0))
F["E_cmd_b64"] = cmd.str.count(r"[A-Za-z0-9+/=]{40,}")
F["E_cmd_special"] = cmd.str.count(r"[\^`$%&|<>;]")
F["E_cmd_upper"] = cmd.str.count(r"[A-Z]") / cmd.str.len().clip(lower=1)
img = ev.image.fillna("").str.lower()
F["E_img_system32"] = img.str.contains(r"\\system32\\|\\syswow64\\").astype(float)
F["E_img_users"] = img.str.contains(r"\\users\\").astype(float)
F["E_img_programdata"] = img.str.contains(r"\\programdata\\").astype(float)
F["E_img_temp"] = img.str.contains(r"\\temp\\").astype(float)
tgt = ev.target.fillna("").str.lower()
F["E_tgt_lsass"] = tgt.str.endswith("lsass.exe").astype(float)
F["E_tgt_exec_ext"] = tgt.str.contains(r"\.(?:exe|dll|ps1|bat|vbs|js|hta|sct|scr)$").astype(float)
F["E_tgt_user_dirs"] = tgt.str.contains(r"\\users\\|\\programdata\\|\\temp\\").astype(float)
F["E_tgt_hklm"] = tgt.str.startswith("hklm").astype(float)
F["E_tgt_hku"] = tgt.str.startswith("hku").astype(float)
F["E_tgt_outside_windows"] = (~tgt.str.startswith("c:\\windows") & ev.category.eq("image_load")).astype(float)
F["E_access_full"] = ev.granted_access.fillna("").str.lower().eq("0x1fffff").astype(float)
F["E_dst_port"] = pd.to_numeric(ev.dst_port, errors="coerce").fillna(-1)
F["E_dst_public"] = (ev.dst_ip.notna() & ~ev.dst_ip.fillna("").str.match(
    r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1|fe80|0\.0\.0\.0)")).astype(float)
F["E_unsigned"] = ev.raw.str.contains('"Signed": "false"', regex=False).astype(float)
il = ev.integrity.fillna("").str.lower()
F["E_int_system"], F["E_int_high"], F["E_int_medium"] = (il == "system") * 1.0, (il == "high") * 1.0, (il == "medium") * 1.0
scr = ev.script.fillna("")
F["E_script_len"] = scr.str.len()
F["E_script_ent"] = [entropy(x[:5000]) for x in scr]
ev["img_base"] = base(ev.image)
ev["par_base"] = base(ev.parent_image)
F = F.astype(np.float32)
log("event features", F.shape)

# rule features per event (same rule ids as the window table, i.e. rules that hit anywhere)
rid = sorted(hits.rule_id.unique())
ridx = {r: j for j, r in enumerate(rid)}
row2i = pd.Series(np.arange(len(ev)), index=ev.row.values)
hh = hits[hits.row.isin(row2i.index)]
RM = np.zeros((len(ev), len(rid)), dtype=np.float32)
RM[row2i[hh.row].values, [ridx[r] for r in hh.rule_id]] = 1
RF = pd.DataFrame(RM, columns=[f"R_{r}" for r in rid])
RF["S_n_rules"] = RM.sum(1)
log("rule features", RF.shape, "events with a hit", int((RM.sum(1) > 0).sum()))


def name_oh(train_ev_idx, k=40):
    vi = ev.img_base.iloc[train_ev_idx].value_counts().index[:k]
    vp = ev.par_base.iloc[train_ev_idx].replace("", np.nan).dropna().value_counts().index[:k // 2]
    X = pd.DataFrame({f"N_img_{v}": (ev.img_base == v).astype(np.float32) for v in vi})
    return pd.concat([X, pd.DataFrame({f"N_par_{v}": (ev.par_base == v).astype(np.float32) for v in vp})], axis=1)


def model():
    return lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31, min_child_samples=20,
                              subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0,
                              random_state=SEED, n_jobs=4, deterministic=True, force_col_wise=True, verbose=-1)


EW_w = EW.wid.values
EW_i = EW.i.values
ev_wid_rec = W.meta_id.values  # per window group


def window_scores(ev_scores, wids):
    """max event score per window, for the windows in `wids`."""
    m = np.isin(EW_w, wids)
    s = pd.Series(ev_scores[EW_i[m]]).groupby(EW_w[m]).max()
    return s.reindex(wids).fillna(0).values


def fit(train_wids, X):
    ev_tr = np.unique(EW_i[np.isin(EW_w, train_wids)])
    yt = ev.y.values[ev_tr]
    rng = np.random.default_rng(SEED)
    keep = (yt == 1) | (rng.random(len(ev_tr)) < 0.2)
    idx = ev_tr[keep]
    w = np.where(ev.y.values[idx] == 1, 1.0, 5.0)
    pos_w = (w[ev.y.values[idx] == 0].sum()) / max(1, (ev.y.values[idx] == 1).sum())
    m = model().set_params(scale_pos_weight=pos_w).fit(X.iloc[idx].values, ev.y.values[idx], sample_weight=w)
    return m


def best_thr(yt, p):
    pr, rc, th = precision_recall_curve(yt, p)
    f = 2 * pr * rc / np.maximum(pr + rc, 1e-12)
    return float(th[int(np.nanargmax(f[:-1]))]) if len(th) else 0.5


def metrics(yt, s, p):
    return dict(precision=precision_score(yt, p, zero_division=0), recall=recall_score(yt, p, zero_division=0),
                f1=f1_score(yt, p, zero_division=0), pr_auc=average_precision_score(yt, s),
                tp=int(((p == 1) & (yt == 1)).sum()), fp=int(((p == 1) & (yt == 0)).sum()),
                fn=int(((p == 0) & (yt == 1)).sum()))


yW = W.label.values
groups = W.meta_id.values
rows = []
for rep in REPEATS:
    folds = list(StratifiedGroupKFold(5, shuffle=True, random_state=rep).split(W, yW, groups))
    for name in ["A5_B_single_event_LGBM", "A5_D1_single_event_LGBM"]:
        sc = np.zeros(len(W))
        pr = np.zeros(len(W), dtype=int)
        for tr, te in folds:
            ev_tr = np.unique(EW_i[np.isin(EW_w, tr)])
            X = pd.concat([F, name_oh(ev_tr)] + ([RF] if "D1" in name else []), axis=1)
            # inner threshold at window level
            inner = StratifiedGroupKFold(3, shuffle=True, random_state=SEED)
            oof = np.zeros(len(tr))
            for itr, iva in inner.split(tr, yW[tr], groups[tr]):
                m = fit(tr[itr], X)
                va_ev = np.unique(EW_i[np.isin(EW_w, tr[iva])])
                es = np.zeros(len(ev))
                es[va_ev] = m.predict_proba(X.iloc[va_ev].values)[:, 1]
                oof[iva] = window_scores(es, tr[iva])
            thr = best_thr(yW[tr], oof)
            m = fit(tr, X)
            te_ev = np.unique(EW_i[np.isin(EW_w, te)])
            es = np.zeros(len(ev))
            es[te_ev] = m.predict_proba(X.iloc[te_ev].values)[:, 1]
            sc[te] = window_scores(es, te)
            pr[te] = (sc[te] >= thr).astype(int)
        mm = metrics(yW, sc, pr)
        rows.append(dict(repeat=rep, protocol="by_recording", system=name, **mm))
        log(f"rep{rep} {name} " + " ".join(f"{k}={v:.3f}" if isinstance(v, float) else f"{k}={v}" for k, v in mm.items()))

R = pd.DataFrame(rows)
R.to_csv(os.path.join(OUT, "a5_per_repeat.csv"), index=False)
g = R.groupby(["protocol", "system"])
res = g[["precision", "recall", "f1", "pr_auc", "tp", "fp", "fn"]].mean().join(
    g[["f1", "pr_auc"]].std().rename(columns={"f1": "f1_rep_std", "pr_auc": "pr_auc_rep_std"})).reset_index()
res.to_csv(os.path.join(OUT, "a5_results.csv"), index=False)
log(res.round(3).to_string())
log("DONE")
