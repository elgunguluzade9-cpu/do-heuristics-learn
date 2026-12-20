"""Stage 03 - run SigmaHQ rules (pinned commit) over the normalised events.

Method: pySigma converts each rule to a SQLite query (`SELECT * FROM logs WHERE ...`).
Events are loaded into one SQLite table per Sigma logsource category, with the ORIGINAL
Sysmon / PowerShell field names (the `raw` column of events.parquet) as columns.
Columns use COLLATE NOCASE because Sigma string matching is case-insensitive.
Each rule runs only against its category table, i.e. process_creation rules see only Sysmon
EID 1, registry_set only EID 13, ps_script only PowerShell 4104, etc.

Outputs: hits.parquet (event row -> rule id), rules.csv (rule metadata + conversion status)
"""
import collections, glob, json, os, re, sqlite3, subprocess, sys, time

import pandas as pd
import yaml

OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out03"
os.makedirs(OUT, exist_ok=True)
SIGMA_COMMIT = "d0fff952172d12515c112bb79c853868ad58e695"   # pinned in stage 01 (2026-12-19)


def log(*a):
    print(*a, flush=True)


subprocess.run(f"{sys.executable} -m pip install -q pysigma pysigma-backend-sqlite", shell=True)
from sigma.backends.sqlite import sqliteBackend  # noqa: E402
from sigma.collection import SigmaCollection  # noqa: E402

# ------------------------------------------------------------------ input
cands = glob.glob("/kaggle/input/**/events.parquet", recursive=True) + glob.glob("./out02/events.parquet")
log("events.parquet candidates:", cands)
ev = pd.read_parquet(cands[0], columns=["category", "raw"])
ev["row"] = range(len(ev))
log("events:", len(ev))
log(ev.category.value_counts().to_string())

# Sigma logsource category -> our event categories (from s02 CATEGORY map)
CAT_MAP = {
    "process_creation": ["process_creation"], "network_connection": ["network_connection"],
    "image_load": ["image_load"], "file_event": ["file_event"], "file_delete": ["file_delete"],
    "file_change": ["file_change"], "registry_event": ["registry_add", "registry_set", "registry_rename"],
    "registry_add": ["registry_add"], "registry_set": ["registry_set"], "registry_delete": ["registry_add"],
    "registry_rename": ["registry_rename"], "process_access": ["process_access"],
    "create_remote_thread": ["create_remote_thread"], "pipe_created": ["pipe_created"],
    "dns_query": ["dns_query"], "driver_load": ["driver_load"], "wmi_event": ["wmi_event"],
    "raw_access_thread": ["raw_access_thread"], "create_stream_hash": ["create_stream_hash"],
    "process_tampering": ["process_tampering"], "ps_script": ["ps_script"], "ps_module": ["ps_module"],
}

# ------------------------------------------------------------------ sqlite tables
con = sqlite3.connect(":memory:")
con.create_function("regexp", 2, lambda p, v: v is not None and re.search(p, str(v)) is not None,
                    deterministic=True)
table_cols = {}
for cat, g in ev.groupby("category"):
    recs = [json.loads(x) for x in g["raw"]]
    # SQLite column names are case-insensitive: merge keys differing only by case (e.g. ProcessId/ProcessID)
    canon = {}
    for r in recs:
        for k in r:
            canon.setdefault(k.lower(), k)
    merged = []
    for r in recs:
        m = {}
        for k, v in r.items():
            c = canon[k.lower()]
            if m.get(c) is None:
                m[c] = v
        merged.append(m)
    recs = merged
    cols = sorted(set(canon.values()))
    tname = "t_" + re.sub(r"\W", "_", cat)
    coldefs = ", ".join(f'"{c}" TEXT COLLATE NOCASE' for c in cols)
    con.execute(f'CREATE TABLE {tname} (_row INTEGER, {coldefs})')
    ph = ", ".join("?" * (len(cols) + 1))
    con.executemany(f"INSERT INTO {tname} VALUES ({ph})",
                    [[row] + [None if r.get(c) is None else str(r.get(c)) for c in cols]
                     for row, r in zip(g["row"], recs)])
    table_cols[tname] = set(cols)
    log(f"table {tname}: {len(g)} rows, {len(cols)} cols")
con.commit()
del ev

# ------------------------------------------------------------------ rules
subprocess.run(f"cd /tmp && rm -rf sigma && git clone -q https://github.com/SigmaHQ/sigma.git sigma && "
               f"cd sigma && git checkout -q {SIGMA_COMMIT}", shell=True, check=True)
backend = sqliteBackend()
paths = sorted(glob.glob("/tmp/sigma/rules/windows/**/*.yml", recursive=True))
log("rule files under rules/windows:", len(paths))

rule_rows, hit_rows = [], []
skip = collections.Counter()
t0 = time.time()
for p in paths:
    try:
        y = yaml.safe_load(open(p))
    except Exception:
        skip["yaml_error"] += 1
        continue
    if not isinstance(y, dict) or "detection" not in y:
        skip["not_a_detection_rule"] += 1
        continue
    ls = y.get("logsource") or {}
    cat = ls.get("category")
    status = str(y.get("status", ""))
    tags = [str(t) for t in (y.get("tags") or [])]
    meta = dict(rule_id=y.get("id"), title=y.get("title"), level=y.get("level"), status=status,
                category=cat, service=ls.get("service"), date=str(y.get("date")),
                modified=str(y.get("modified")), tags=";".join(tags),
                techniques=";".join(sorted({t.split(".", 1)[1].upper() for t in tags
                                            if re.match(r"attack\.t\d{4}", t)})),
                path=p.replace("/tmp/sigma/", ""))
    if status in ("deprecated", "unsupported"):
        meta["conv"] = "skip_status"
    elif cat not in CAT_MAP and not (cat is None and ls.get("service") == "security"):
        meta["conv"] = "skip_category"    # e.g. System/Application 'service' rules: those logs are not parsed
    else:
        try:
            queries = backend.convert(SigmaCollection.from_yaml(open(p).read()))
        except Exception as ex:
            meta["conv"] = "convert_error: " + type(ex).__name__
            queries = []
        cats = ["security"] if cat is None else CAT_MAP[cat]      # service: security -> Security log table
        tables = ["t_" + c for c in cats if "t_" + c in table_cols]
        n_hit, err = set(), None
        for q in queries:
            for t in tables:
                sql = q.replace("SELECT * FROM logs", f"SELECT _row FROM {t}", 1)
                for _ in range(30):          # add columns the rule needs but the data lacks (all NULL)
                    try:
                        n_hit.update(r[0] for r in con.execute(sql))
                        break
                    except sqlite3.OperationalError as ex:
                        m = re.search(r"no such column: (.+)$", str(ex))
                        if not m:
                            err = str(ex)[:80]
                            break
                        col = m.group(1).strip().strip('"')
                        con.execute(f'ALTER TABLE {t} ADD COLUMN "{col}" TEXT COLLATE NOCASE')
        if queries:
            meta["conv"] = "ok" if err is None else "sql_error: " + err
        meta["n_tables"] = len(tables)
        meta["n_hits"] = len(n_hit)
        hit_rows += [(r, meta["rule_id"]) for r in n_hit]
    rule_rows.append(meta)
log(f"rules processed in {time.time()-t0:.0f}s; skipped files: {dict(skip)}")

rules = pd.DataFrame(rule_rows)
rules["sigma_commit"] = SIGMA_COMMIT
rules.to_csv(os.path.join(OUT, "rules.csv"), index=False)
hits = pd.DataFrame(hit_rows, columns=["row", "rule_id"])
hits.to_parquet(os.path.join(OUT, "hits.parquet"), index=False)

log(rules.conv.str.split(":").str[0].value_counts().to_string())
log("event-rule hits:", len(hits), "| distinct rules hit:", hits.rule_id.nunique(),
    "| events with >=1 hit:", hits.row.nunique())
top = rules[rules.n_hits.fillna(0) > 0].sort_values("n_hits", ascending=False)
log(top[["title", "level", "category", "n_hits"]].head(60).to_string())
log("DONE")
