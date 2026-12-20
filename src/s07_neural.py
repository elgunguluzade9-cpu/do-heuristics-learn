"""Stage 07 - neural encoder (proposal D2) and context-dependent rule weights (proposal D3).

Each window (stage 04) becomes an ordered sequence of its events (own events + creation events of its children,
time order, at most L=256: the first 64 plus 192 evenly spaced from the rest). Every event is embedded from
categorical tokens (crc32-hashed, so reproducible) + a bag of command-line tokens + numeric features, then a small
Transformer encoder (2 layers, d=64) gives a behaviour embedding h (masked mean pooling).

Systems (all trained from scratch per fold, same folds as stage 05):
  N_neural_only : logit = MLP(h)                                      (neural baseline, no rules)
  D2_neural_rules: logit = MLP(h) + sum_r hit_r * w_r                 (rules with learned static weights)
  D3_context_rules: logit = MLP(h) + sum_r hit_r * (w_r + u_r . h)    (rule weight depends on behaviour context)
Per fold: 15% of the training recordings (grouped) is an inner validation set used for early stopping (PR-AUC)
and for the decision threshold (max F1). The test recordings are never seen.
Explanations (D3): contribution of rule r in window x = hit_r * (w_r + u_r . h(x)).
"""
import glob, json, math, os, re, time, warnings, zlib

os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import average_precision_score, f1_score, precision_recall_curve, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

warnings.filterwarnings("ignore")
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out07"
os.makedirs(OUT, exist_ok=True)
SEED = 42
REPEATS = [42, 43, 44, 45, 46]
DEV = "cuda" if torch.cuda.is_available() else "cpu"
L, D_MODEL = 256, 64
H_CAT, H_NAME, H_TOK = 64, 4096, 8192


def log(*a):
    print(*a, flush=True)


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./out0*/{name}")
    log(name, "->", c)
    return c[0]


def seed_all(s):
    np.random.seed(s)
    torch.manual_seed(s)
    torch.cuda.manual_seed_all(s)
    torch.use_deterministic_algorithms(True, warn_only=True)
    torch.backends.cudnn.benchmark = False


log("device", DEV, torch.__version__)
seed_all(SEED)
ev = pd.read_parquet(find("events.parquet"))
ev["row"] = np.arange(len(ev))
hits = pd.read_parquet(find("hits.parquet"))
W = pd.read_parquet(find("windows.parquet"))
rules = pd.read_csv(find("rules.csv")).set_index("rule_id")

# same evaluation set and order as stage 05
W = W[W.groupby("meta_id").label.transform("max") > 0].reset_index(drop=True)
if os.environ.get("SMOKE"):
    W = W[W.meta_id.isin(sorted(W.meta_id.unique())[:20])].reset_index(drop=True)
    REPEATS = [42]
y = W.label.values.astype(np.float32)
W["primary_tech"] = W.techniques.fillna("?").str.split(";").str[0]
W["rec_start_ts"] = pd.to_datetime(W.rec_start, utc=True)
log("windows", len(W), "pos", int(y.sum()))

# ------------------------------------------------------------------ sequences
h32 = lambda s, m: zlib.crc32(str(s).lower().encode()) % m
base = lambda p: re.split(r"[\\/]", str(p or ""))[-1].lower()


def dirpref(p):
    parts = re.split(r"[\\/]", str(p or "").lower())
    return "\\".join(parts[:3]) if len(parts) > 1 else ""


def ext(p):
    m = re.search(r"\.([a-z0-9]{1,5})$", str(p or "").lower())
    return m.group(1) if m else ""


def ent(s):
    s = str(s or "")
    if not s:
        return 0.0
    from collections import Counter
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


ev = ev[ev.guid.notna() & ev.rec.isin(set(W.rec))].copy()
own = ev.assign(win=ev.guid, rel=0)
ch = ev[(ev.category == "process_creation") & ev.parent_guid.notna()]
ch = ch.assign(win=ch.parent_guid, rel=1)
we = pd.concat([own, ch], ignore_index=True)
wid = {k: i for i, k in enumerate(zip(W.rec, W.win))}
we["wid"] = [wid.get(k, -1) for k in zip(we.rec, we.win)]
we = we[we.wid >= 0].sort_values(["wid", "ts", "row"]).reset_index(drop=True)
log("window-events", len(we))

CAT_FIELDS = ["category", "eidtok", "img", "par", "tgt", "tdir", "text", "acc", "port", "rel", "integ"]
we["eidtok"] = we.category.astype(str) + "_" + we.eid.astype(str)
we["img"] = we.image.map(base)
we["par"] = we.parent_image.map(base)
we["tgt"] = we.target.map(base)
we["tdir"] = we.target.map(dirpref)
we["text"] = we.target.map(ext)
we["acc"] = we.granted_access.fillna("")
we["port"] = we.dst_port.fillna("")
we["integ"] = we.integrity.fillna("")
mods = {"category": H_CAT, "eidtok": 512, "img": H_NAME, "par": H_NAME, "tgt": H_NAME, "tdir": 2048, "text": 512, "acc": 512,
        "port": 1024, "rel": 2, "integ": 16}
CAT = np.stack([we[f].map(lambda s, m=mods[f]: h32(s, m)).values if f != "rel" else we.rel.values
                for f in CAT_FIELDS], 1).astype(np.int64)
NT = 8
toks = we.cmdline.fillna("").str.lower().str.split().map(lambda t: [h32(x, H_TOK - 1) + 1 for x in t[:NT]])
TOK = np.zeros((len(we), NT), np.int64)
for i, t in enumerate(toks):
    TOK[i, :len(t)] = t
t0 = we.groupby("wid").ts.transform("min")
NUM = np.stack([np.log1p(we.cmdline.fillna("").str.len()), we.cmdline.map(ent),
                np.log1p(we.script.fillna("").str.len()),
                np.log1p((we.ts - t0).dt.total_seconds().clip(lower=0).fillna(0))], 1).astype(np.float32)

# index per window: first 64 + 192 evenly spaced from the rest
starts = we.groupby("wid").indices
SEQ_IDX = np.full((len(W), L), -1, np.int64)
for w_, idx in starts.items():
    idx = np.asarray(idx)
    if len(idx) > L:
        rest = idx[64:]
        pick = rest[np.linspace(0, len(rest) - 1, L - 64).round().astype(int)]
        idx = np.concatenate([idx[:64], pick])
    SEQ_IDX[w_, :len(idx)] = idx
log("seq length: mean", float((SEQ_IDX >= 0).sum(1).mean()), "windows at cap", int(((SEQ_IDX >= 0).sum(1) == L).sum()))

# rule hits per window (window-level, same as R_ columns of stage 04)
R_COLS = [c for c in W.columns if c.startswith("R_")]
HITS = W[R_COLS].values.astype(np.float32)
RULE_IDS = [c[2:] for c in R_COLS]
log("rules", len(R_COLS))

CAT_T = torch.tensor(np.vstack([CAT, np.zeros((1, CAT.shape[1]), np.int64)]))      # last row = padding
TOK_T = torch.tensor(np.vstack([TOK, np.zeros((1, NT), np.int64)]))
NUM_T = torch.tensor(np.vstack([NUM, np.zeros((1, NUM.shape[1]), np.float32)]))
PAD = len(CAT)


def batch_tensors(widx):
    si = SEQ_IDX[widx]
    mask = si >= 0
    si = np.where(mask, si, PAD)
    si_t = torch.tensor(si)
    return (CAT_T[si_t].to(DEV), TOK_T[si_t].to(DEV), NUM_T[si_t].to(DEV), torch.tensor(mask).to(DEV),
            torch.tensor(HITS[widx]).to(DEV))


# ------------------------------------------------------------------ model
class Net(nn.Module):
    def __init__(self, n_rules, mode):
        super().__init__()
        self.mode = mode
        self.embs = nn.ModuleList([nn.Embedding(mods[f], D_MODEL) for f in CAT_FIELDS])
        self.tok = nn.EmbeddingBag(H_TOK, D_MODEL, mode="mean", padding_idx=0)
        self.num = nn.Linear(NUM.shape[1], D_MODEL)
        self.norm = nn.LayerNorm(D_MODEL)
        layer = nn.TransformerEncoderLayer(D_MODEL, 4, 128, dropout=0.1, batch_first=True)
        self.enc = nn.TransformerEncoder(layer, 2)
        self.head = nn.Sequential(nn.Linear(D_MODEL, 32), nn.ReLU(), nn.Dropout(0.1), nn.Linear(32, 1))
        if mode in ("D2", "D3"):
            self.w = nn.Parameter(torch.zeros(n_rules))
        if mode == "D3":
            self.u = nn.Parameter(torch.zeros(n_rules, D_MODEL))

    def encode(self, cat, tok, num, mask):
        B, T = mask.shape
        x = sum(e(cat[..., i]) for i, e in enumerate(self.embs))
        x = x + self.tok(tok.reshape(B * T, -1)).reshape(B, T, -1) + self.num(num)
        x = self.enc(self.norm(x), src_key_padding_mask=~mask)
        m = mask.unsqueeze(-1).float()
        return (x * m).sum(1) / m.sum(1).clamp(min=1)

    def forward(self, cat, tok, num, mask, hits, explain=False):
        h = self.encode(cat, tok, num, mask)
        logit = self.head(h).squeeze(-1)
        contrib = None
        if self.mode == "D2":
            contrib = hits * self.w
        elif self.mode == "D3":
            contrib = hits * (self.w + h @ self.u.T)
        if contrib is not None:
            logit = logit + contrib.sum(1)
        return (logit, contrib, h) if explain else logit


def predict(model, widx, bs=128):
    model.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(widx), bs):
            out.append(torch.sigmoid(model(*batch_tensors(widx[i:i + bs]))).cpu().numpy())
    return np.concatenate(out) if out else np.zeros(0)


def best_thr(yt, p):
    pr, rc, th = precision_recall_curve(yt, p)
    f = 2 * pr * rc / np.maximum(pr + rc, 1e-12)
    return float(th[int(np.nanargmax(f[:-1]))]) if len(th) else 0.5


def train(mode, tr, groups, member=0, max_epochs=2 if os.environ.get("SMOKE") else 30, patience=6, bs=64):
    sd = SEED + 1000 * member                        # member 0 = the v1 single model
    seed_all(sd)
    gss = GroupShuffleSplit(1, test_size=0.15, random_state=sd)
    a, b = next(gss.split(tr, y[tr], groups[tr]))
    if y[tr[b]].sum() == 0:                          # make sure the inner val set has positives
        a, b = next(GroupShuffleSplit(1, test_size=0.2, random_state=sd + 1).split(tr, y[tr], groups[tr]))
    itr, iva = tr[a], tr[b]
    model = Net(HITS.shape[1], mode).to(DEV)
    opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
    posw = torch.tensor((y[itr] == 0).sum() / max(1, y[itr].sum()), device=DEV)
    lossf = nn.BCEWithLogitsLoss(pos_weight=posw)
    rng = np.random.default_rng(sd)
    best, best_state, bad = -1, None, 0
    for ep in range(max_epochs):
        model.train()
        perm = rng.permutation(itr)
        for i in range(0, len(perm), bs):
            bi = perm[i:i + bs]
            logit = model(*batch_tensors(bi))
            loss = lossf(logit, torch.tensor(y[bi], device=DEV))
            if mode == "D3":
                loss = loss + 1e-3 * model.u.pow(2).sum()
            opt.zero_grad()
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
        pv = predict(model, iva)
        ap = average_precision_score(y[iva], pv) if y[iva].sum() else 0
        if ap > best + 1e-4:
            best, bad = ap, 0
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
        else:
            bad += 1
            if bad >= patience:
                break
    model.load_state_dict(best_state)
    thr = best_thr(y[iva], predict(model, iva))
    return model, thr, ep + 1


def metrics(yt, s, p):
    return dict(precision=precision_score(yt, p, zero_division=0), recall=recall_score(yt, p, zero_division=0),
                f1=f1_score(yt, p, zero_division=0), pr_auc=average_precision_score(yt, s),
                tp=int(((p == 1) & (yt == 1)).sum()), fp=int(((p == 1) & (yt == 0)).sum()),
                fn=int(((p == 0) & (yt == 1)).sum()))


SYSTEMS = [("N_neural_only", "N"), ("D2_neural_rules", "D2"), ("D3_context_rules", "D3")]
N_MEMBERS = int(os.environ.get("NMEM", 1 if os.environ.get("SMOKE") else 3))
log("ensemble members per fold:", N_MEMBERS)
TIME_CUTS = {"by_time_2020-10": "2020-10-01", "by_time_2021": "2021-01-01"}
PROTOS = [("by_recording", "meta_id"), ("by_technique", "primary_tech")] + [(p, "meta_id") for p in TIME_CUTS]
if os.environ.get("SMOKE"):
    PROTOS = PROTOS[:1]
# work units (repeat, protocol); a shard "i/n" (kernel edr-07s<i>) runs units big-first round-robin, so the
# 5-fold units spread evenly (optional; the reported run used one GPU kernel). "" = run everything in one kernel.
UNITS = [(rep, pg) for rep in REPEATS for pg in PROTOS if pg[0] not in TIME_CUTS] + \
        [(REPEATS[0], pg) for pg in PROTOS if pg[0] in TIME_CUTS]
SHARD = "__VARIANT__"
if "/" in SHARD:
    si, sn = map(int, SHARD.split("/"))
    UNITS = [u for k, u in enumerate(UNITS) if k % sn == si]
log("units:", [(r, p) for r, (p, _) in UNITS])
rows, oof, expl = [], {}, []
T0 = time.time()
for rep, (proto, gcol) in UNITS:
    if True:
        groups = W[gcol].values
        if proto in TIME_CUTS:
            te_m = (W.rec_start_ts >= pd.Timestamp(TIME_CUTS[proto], tz="UTC")).values
            folds = [(np.where(~te_m)[0], np.where(te_m)[0])]
            if y[te_m].sum() == 0 or y[~te_m].sum() == 0:
                log("skip", proto, "(no positives on one side)")
                continue
        else:
            folds = list(StratifiedGroupKFold(5, shuffle=True, random_state=rep).split(W, y, groups))
        tested = np.zeros(len(W), bool)
        for name, mode in SYSTEMS:
            sc = np.full(len(W), np.nan)
            pr = np.zeros(len(W), int)
            sc1, pr1 = np.full(len(W), np.nan), np.zeros(len(W), int)     # member 0 alone (= v1 single model)
            for k, (tr, te) in enumerate(folds):
                # v2: ensemble of N_MEMBERS models with different inner validation splits / seeds; probabilities
                # averaged, threshold = median of the members' thresholds (v1 = member 0 alone)
                members = [train(mode, tr, groups, member=m) for m in range(N_MEMBERS)]
                sc[te] = np.mean([predict(mdl, te) for mdl, _, _ in members], axis=0)
                thr = float(np.median([t for _, t, _ in members]))
                pr[te] = (sc[te] >= thr).astype(int)
                sc1[te] = predict(members[0][0], te)
                pr1[te] = (sc1[te] >= members[0][1]).astype(int)
                tested[te] = True
                if mode == "D3" and rep == REPEATS[0] and proto == "by_recording":
                    for mdl, _, _ in members:
                        mdl.eval()
                    with torch.no_grad():
                        for i in range(0, len(te), 128):
                            bi = te[i:i + 128]
                            bt = batch_tensors(bi)       # contribution = mean over the ensemble members
                            c = np.mean([mdl(*bt, explain=True)[1].cpu().numpy() for mdl, _, _ in members], axis=0)
                            w_static = np.mean([mdl.w.detach().cpu().numpy() for mdl, _, _ in members], axis=0)
                            for j, w_ in enumerate(bi):
                                for r in np.nonzero(HITS[w_])[0]:
                                    expl.append((int(w_), RULE_IDS[r], float(c[j, r]), int(y[w_]), k,
                                                 float(w_static[r])))
            if N_MEMBERS > 1:
                m1 = metrics(y[tested].astype(int), sc1[tested], pr1[tested])
                rows.append(dict(repeat=rep, protocol=proto, system=name + "_single", n_test=int(tested.sum()), **m1))
            mm = metrics(y[tested].astype(int), sc[tested], pr[tested])
            rows.append(dict(repeat=rep, protocol=proto, system=name, n_test=int(tested.sum()), **mm))
            if rep == REPEATS[0]:
                oof[(proto, name)] = (sc, pr)
            log(f"[{time.time()-T0:6.0f}s] rep{rep} {proto:15s} {name:17s} P={mm['precision']:.3f} R={mm['recall']:.3f} "
                f"F1={mm['f1']:.3f} PR-AUC={mm['pr_auc']:.3f} TP={mm['tp']} FP={mm['fp']} FN={mm['fn']}")

R = pd.DataFrame(rows)
R.to_csv(os.path.join(OUT, "neural_per_repeat.csv"), index=False)
g = R.groupby(["protocol", "system"])
res = g[["precision", "recall", "f1", "pr_auc", "tp", "fp", "fn"]].mean().join(
    g[["f1", "pr_auc"]].std().rename(columns={"f1": "f1_rep_std", "pr_auc": "pr_auc_rep_std"})).reset_index()
res.to_csv(os.path.join(OUT, "neural_results.csv"), index=False)
log(res.round(3).to_string())

O = W[["rec", "meta_id", "win", "image", "label"]].copy()
for (proto, name), (sc, pr) in oof.items():
    O[f"{proto}|{name}|score"] = sc
    O[f"{proto}|{name}|pred"] = pr
O.to_parquet(os.path.join(OUT, "neural_oof.parquet"), index=False)

# ------------------------------------------------------------------ D3 explanations: context-dependent rule weights
E = pd.DataFrame(expl, columns=["wid", "rule_id", "contribution", "label", "fold", "static_w"])
if not len(E):
    log("no D3 explanations in this shard")
    log("DONE")
    raise SystemExit(0)
E["title"] = E.rule_id.map(lambda r: rules.title.get(r, r))
E["level"] = E.rule_id.map(lambda r: rules.level.get(r, ""))
E.to_csv(os.path.join(OUT, "d3_rule_contributions.csv"), index=False)
agg = E.groupby(["rule_id", "title", "level"]).agg(
    n=("contribution", "size"), mean=("contribution", "mean"), std=("contribution", "std"),
    mean_in_malicious=("contribution", lambda s: s[E.loc[s.index, "label"] == 1].mean()),
    mean_in_benign=("contribution", lambda s: s[E.loc[s.index, "label"] == 0].mean()),
    n_mal=("label", "sum")).reset_index().sort_values("n", ascending=False)
agg.to_csv(os.path.join(OUT, "d3_rule_context_summary.csv"), index=False)
log("D3 context-dependent rule contributions (rules hit in >= 5 test windows):\n",
    agg[agg.n >= 5].head(30).round(3).to_string())
log("DONE")
