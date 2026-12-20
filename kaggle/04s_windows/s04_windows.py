"""Stage 04 - process-tree windows, window labels, event features and Sigma rule features.

Inputs : events.parquet (stage 02), hits.parquet + rules.csv (stage 03), OTRF metadata (re-cloned, pinned)
Outputs: windows.parquet   one row per window: ids, label, seed info, event features (F_*), rule features (R_*, T_*, S_*)
         malicious_processes.csv   every process labelled malicious + why (for manual checking)
         label_summary.csv         per recording: #windows, #malicious, seed sources

WINDOW  = one process P (Sysmon ProcessGuid) in one recording: all events whose actor is P
          + the process-creation events of P's direct children (P spawning X).
LABEL   = 1 if P or any child spawned in the window belongs to the attack process set M.
M       = seeds (S1 agent table PIDs, S2 'PID:nnnn' in adversary view, S3 command lines typed by the
          operator) + descendants (ParentProcessGuid) + CreateRemoteThread targets of processes in M.
Sigma output is NOT used for labelling.
"""
import collections, glob, json, math, os, re, subprocess

import numpy as np
import pandas as pd
import yaml

OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out04"
os.makedirs(OUT, exist_ok=True)
OTRF_COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
MANUAL_SEEDS_YAML = r"""# S4 manual seeds: attack processes identified by hand for recordings where S1-S3 found nothing.
# Key = OTRF metadata id (applies to every recording file of that id). A seed matches every process
# (ProcessGuid) on `host` whose image basename equals `image` (case-insensitive).
# Each entry was checked against the recording's adversary_view and the list of non-Windows-background
# processes in it (2026-12-19). Children / remote-thread targets are then added by the normal propagation.
# `_global_images`: attacker implant binaries; every process with this image is a seed in EVERY recording
# (they also run, so far unlabelled, inside recordings whose seeds came from S1-S3).
# Not seeded (still unclear, stay excluded): SDWIN-200609225055 MSF Record Mic, SDWIN-201009183000 Covenant
# DCOM Iertutil, SDWIN-210427020247 ADFS export, SDWIN-201219075059 Remote Scheduled Task Modification.

SDWIN-200805020926:   # Covenant DCSync
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
SDWIN-200806012009:   # Covenant SharpSC Query
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
SDWIN-200806015757:   # Covenant Remote File Copy
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
SDWIN-200806022635:   # Covenant SharpSC Create
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
SDWIN-200806030120:   # Covenant SharpSC Start
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
SDWIN-200806031938:   # Covenant SharpSC Stop Service
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
SDWIN-200806035621:   # Covenant SharpWMI Exec
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
  - {host: workstation6, image: grunthttp2.exe, reason: second Grunt started on the remote host via WMI}
SDWIN-200806115603:   # Covenant PowerShell Remoting Command
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
  - {host: workstation6, image: wsmprovhost.exe, reason: remote PowerShell session host running the attacker command}
SDWIN-200806130039:   # Covenant GetDomainGroup Domain Admins
  - {host: workstation5, image: grunthttp.exe, reason: Covenant Grunt implant (C2 agent)}
SDWIN-200724174200:   # Covenant Remote WMI Eventing ActiveScriptEventConsumers
  - {host: workstation5, image: movewmi.exe, reason: attacker tool that creates the remote WMI subscription}
  - {host: workstation6, image: scrcons.exe, reason: WMI ActiveScriptEventConsumer host executing the attacker script}
SDWIN-201018225619:   # Lsass Memory Dump via Syscalls
  - {host: workstation5, image: outflank-dumpert.exe, reason: Dumpert LSASS dumping tool named in the adversary view}
SDWIN-191027055035:   # RDP TaskManager LSASS Dump
  - {host: workstation5, image: taskmgr.exe, reason: Task Manager used over RDP to dump LSASS (adversary view)}
SDWIN-190519005224:   # Empire Remote Get Session (agent PID 5972 not resolvable: events lack ProcessId)
  - {host: workstation5, image: powershell.exe, reason: only powershell on the host = Empire agent of the adversary view}
SDWIN-200807103913:   # Empire Mimikatz Lsadump LSA Patch (no agent table in the view)
  - {host: workstation5, image: powershell.exe, reason: only powershell on the host = Empire agent}
SDWIN-191225045202:   # Empire Invoke InternalMonologue (no agent table in the view)
  - {host: it001, image: powershell.exe, reason: only powershell in the recording = Empire agent}
SDWIN-230720004300:   # Dumping NTDS.dit using NinjaCopy (agent checked in, no PID)
  - {host: dc01, image: powershell.exe, reason: only powershell on the host = Empire agent}
SDWIN-201020013208:   # UI Prompt For Credentials (PS console session)
  - {host: workstation5, image: powershell.exe, reason: only powershell = console in which the attack commands ran}
SDWIN-201028191914:   # Windows Vault Web Credentials (PS console session)
  - {host: workstation5, image: powershell.exe, reason: only powershell = console in which the attack commands ran}
SDWIN-201102041306:   # PowerShell HTTP Listener (PS console session)
  - {host: workstation5, image: powershell.exe, reason: only powershell = console in which the attack commands ran}
SDWIN-201022035214:   # Mshta HTA Execution (PS console spawns mshta -> cmd -> calc)
  - {host: workstation5, image: powershell.exe, reason: only powershell = console that launched mshta}
SDWIN-220703123711:   # Disabling Process Command Line Logging (Metasploit variant)
  - {host: pedro-computer, image: payload.exe, reason: Metasploit payload (meterpreter) process}
SDWIN-220708104215:   # Stopping Event Log Service via Start Up Type
  - {host: pedro01, image: payload.exe, reason: Metasploit payload (meterpreter) process}
SDWIN-220708104300:   # Stopping Event Log Service after Stopping Depending Services
  - {host: pedro01, image: payload.exe, reason: Metasploit payload (meterpreter) process}
SDWIN-220803205800:   # Stopping Event Logging via MiniNt Registry Key
  - {host: pedro01, image: payload.exe, reason: Metasploit payload (meterpreter) process}

_global_images:
  - {image: grunthttp.exe, reason: Covenant Grunt implant}
  - {image: grunthttp2.exe, reason: Covenant Grunt implant}
  - {image: payload.exe, reason: Metasploit payload (meterpreter)}
"""   # replaced by push.sh with src/manual_seeds.yaml
LEVEL_W = {"informational": 0.5, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}


def log(*a):
    print(*a, flush=True)


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./out0*/{name}")
    log(name, "->", c)
    return c[0]


ev = pd.read_parquet(find("events.parquet"))
ev["row"] = np.arange(len(ev))
hits = pd.read_parquet(find("hits.parquet"))
rules = pd.read_csv(find("rules.csv"))
recs = pd.read_csv(find("recordings.csv"))
log("events", len(ev), "hits", len(hits), "rules", len(rules))

# ------------------------------------------------------------------ adversary views (pinned metadata)
subprocess.run("cd /tmp && rm -rf otrf && git clone -q --filter=blob:none --sparse "
               "https://github.com/OTRF/Security-Datasets.git otrf && cd otrf && "
               f"git checkout -q {OTRF_COMMIT} && git sparse-checkout set datasets/atomic/_metadata",
               shell=True, check=True)
advview = {}
for fn in glob.glob("/tmp/otrf/datasets/atomic/_metadata/SDWIN*.yaml"):
    m = yaml.safe_load(open(fn))
    advview[m["id"]] = str((m.get("simulation") or {}).get("adversary_view") or "")
SPLUNK = "adversary_view" in recs.columns
if SPLUNK:     # Splunk attack_data (stage 12): text built from Atomic Red Team test commands
    recs["adversary_view"] = recs.adversary_view.fillna("").astype(str)
    log("adversary_view taken from recordings.csv (non-OTRF source)")
else:
    recs["adversary_view"] = recs.meta_id.map(advview).fillna("")

# ------------------------------------------------------------------ pid <-> guid pairs from raw fields
PAIRS = [("ProcessGuid", "ProcessId"), ("SourceProcessGUID", "SourceProcessId"), ("SourceProcessGuid", "SourceProcessId"),
         ("TargetProcessGUID", "TargetProcessId"), ("TargetProcessGuid", "TargetProcessId"),
         ("ParentProcessGuid", "ParentProcessId")]
pair_rows = []
for rec, host, raw in zip(ev.rec, ev.host, ev.raw):
    r = json.loads(raw)
    for g, p in PAIRS:
        if r.get(g) and r.get(p):
            pair_rows.append((rec, host, str(r[p]), r[g]))
pairs = pd.DataFrame(pair_rows, columns=["rec", "host", "pid", "guid"]).drop_duplicates()
log("pid-guid pairs:", len(pairs))

# process table: image per guid
proc_img = (ev.dropna(subset=["guid", "image"]).groupby(["rec", "guid"])["image"]
            .agg(lambda x: x.value_counts().index[0]))
tgt = ev[ev.target_guid.notna()].groupby(["rec", "target_guid"])["target"].first()
tgt.index.names = ["rec", "guid"]
proc_img = proc_img.combine_first(tgt)
pc = ev[(ev.category == "process_creation") & ev.guid.notna()]
parent_of = dict(zip(zip(pc.rec, pc.guid), pc.parent_guid))
children = collections.defaultdict(set)
for (rec, g), pg in parent_of.items():
    if pg:
        children[(rec, pg)].add(g)


def base(p):
    return re.split(r"[\\/]", str(p or ""))[-1].lower()


# ------------------------------------------------------------------ seeds
AGENT_RE = re.compile(r"^\s*([A-Z0-9]{8})\s+(ps|py)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+\S+\s+"
                      r"(\d{4}-\d{2}-\d{2})", re.M)
PID_RE = re.compile(r"\bPID[:\s]+(\d{2,6})\b", re.I)


def tokens(s):
    return [t for t in re.split(r"[\s\"'`=,;()]+", str(s).lower()) if t]


seed_rows = []
for _, r in recs.iterrows():
    rec, av = r.rec, r.adversary_view
    e = ev[ev.rec == rec]
    if not len(e):
        continue
    rec_date = e.ts.min().date()
    hosts = set(e.host)
    rp = pairs[pairs.rec == rec]
    # S1 Empire agent table
    for m in AGENT_RE.finditer(av):
        name, lang, ip, machine, user, procname, pid, seen = m.groups()
        h = machine.split(".")[0].lower()
        if h not in hosts or abs((pd.Timestamp(seen).date() - rec_date).days) > 1:
            continue
        for g in rp[(rp.host == h) & (rp.pid == pid)].guid.unique():
            if procname.lower() in base(proc_img.get((rec, g))):
                seed_rows.append((rec, g, "S1_agent_table"))
    # S2 explicit PID mentions
    for pid in set(PID_RE.findall(av)):
        for g in rp[rp.pid == pid].guid.unique():
            seed_rows.append((rec, g, "S2_pid_mention"))
    # S3 operator command lines (process creation whose image + arguments appear in adversary view)
    avl = av.lower()
    avtok = set(tokens(av))
    for _, x in e[e.category == "process_creation"].iterrows():
        img = base(x.image)
        stem = img[:-4] if img.endswith(".exe") else img
        if not stem or not re.search(r"(?<![\w.-])" + re.escape(stem) + r"(\.exe)?\b", avl):
            continue
        args = [t for t in tokens(x.cmdline)[1:] if len(t) >= 3]
        if not args:
            continue
        frac = sum(t in avtok or t in avl for t in args) / len(args)
        if frac >= 0.6:
            seed_rows.append((rec, x.guid, "S3_cmdline"))
# S4 manual seeds (src/manual_seeds.yaml, embedded at push time) + global implant images
MANUAL = yaml.safe_load(MANUAL_SEEDS_YAML)
glob_imgs = {d["image"].lower() for d in MANUAL.pop("_global_images", [])}
gi = ev[ev.guid.notna() & ev.image.notna()][["rec", "host", "guid", "image"]].drop_duplicates()
gi["img"] = gi.image.map(base)
for rec, g in gi[gi.img.isin(glob_imgs)][["rec", "guid"]].drop_duplicates().itertuples(index=False):
    seed_rows.append((rec, g, "S4_implant_image"))
rec_meta = dict(zip(recs.rec, recs.meta_id))
for meta_id, items in MANUAL.items():
    for it in items:
        m = gi[(gi.rec.map(rec_meta) == meta_id) & (gi.host == it["host"].lower()) & (gi.img == it["image"].lower())]
        if not len(m):
            log("WARNING manual seed matched nothing:", meta_id, it)
        for rec, g in m[["rec", "guid"]].drop_duplicates().itertuples(index=False):
            seed_rows.append((rec, g, "S4_manual"))
# S5 (Splunk Atomic Red Team recordings only): processes that carry an Atomic Red Team artifact - image or command
# line referencing the ART folder / repository, the AtomicTestHarnesses payload marker `Write-Host <UUID>` (also inside
# a base64 -EncodedCommand), or the Caldera sandcat agent. Checked by hand on the stage-04s labelling output:
# these test processes were run in ways that do not match the published commands (S3).
if SPLUNK:
    import base64
    ART_RE = re.compile(r"atomicredteam|atomic-red-team|externalpayloads", re.I)
    UUID_RE = re.compile(r"write-host\s+[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
    ENC_RE = re.compile(r"[-/]e(?:ncodedcomman\w*|nc\w*|c)?\s+([A-Za-z0-9+/=]{16,})", re.I)

    def s5(img, cmd):
        img, cmd = str(img or ""), str(cmd or "")
        if ART_RE.search(img) or ART_RE.search(cmd):
            return "S5_art_path"
        if base(img) == "sandcat.exe" or re.search(r"\s-contact\s+tcp\b|\s-server\s+http", cmd, re.I):
            return "S5_caldera_agent"
        txt = cmd
        m = ENC_RE.search(cmd)
        if m:
            b64 = m.group(1)[: len(m.group(1)) // 4 * 4]
            try:
                txt += " " + base64.b64decode(b64).decode("utf-16le", "ignore")
            except Exception:
                pass
        return "S5_ath_marker" if UUID_RE.search(txt) else None

    pcs = ev[(ev.category == "process_creation") & ev.guid.notna()]
    n5 = collections.Counter()
    for rec, g, img, cmd in zip(pcs.rec, pcs.guid, pcs.image, pcs.cmdline):
        src = s5(img, cmd)
        if src:
            seed_rows.append((rec, g, src))
            n5[src] += 1
    log("S5 Atomic Red Team artifact seeds:", dict(n5))
seeds = pd.DataFrame(seed_rows, columns=["rec", "guid", "source"]).drop_duplicates()
log("seed processes:", len(seeds), seeds.source.value_counts().to_dict())

# ------------------------------------------------------------------ propagate
crt = ev[(ev.category == "create_remote_thread") & ev.guid.notna() & ev.target_guid.notna()]
injects = collections.defaultdict(set)
for rec, s, t in zip(crt.rec, crt.guid, crt.target_guid):
    injects[(rec, s)].add(t)
why = {(r, g): src for r, g, src in seeds.itertuples(index=False)}
frontier = list(why)
while frontier:
    nxt = []
    for k in frontier:
        rec, g = k
        for c in children.get(k, ()):
            if (rec, c) not in why:
                why[(rec, c)] = "child_of_malicious"
                nxt.append((rec, c))
        for t in injects.get(k, ()):
            if (rec, t) not in why:
                why[(rec, t)] = "remote_thread_target"
                nxt.append((rec, t))
    frontier = nxt
mal = pd.DataFrame([(r, g, w, proc_img.get((r, g))) for (r, g), w in why.items()],
                   columns=["rec", "guid", "why", "image"])
mal.to_csv(os.path.join(OUT, "malicious_processes.csv"), index=False)
log("malicious processes:", len(mal), mal.why.value_counts().to_dict())
MAL = set(why)

# ------------------------------------------------------------------ windows
rec_start = ev.groupby("rec").ts.min().astype(str).to_dict()
_hr = hits.merge(ev[["row", "category", "guid"]], on="row")
log("Sigma hits by attachment: ", _hr.assign(attached=_hr.guid.notna()).groupby(["category", "attached"]).size()
    .unstack(fill_value=0).to_string())
ev = ev[ev.guid.notna()].copy()
own = ev.assign(win=ev.guid, rel="self")
spawn = ev[(ev.category == "process_creation") & ev.parent_guid.notna()]
spawn = spawn.assign(win=spawn.parent_guid, rel="child")
we = pd.concat([own, spawn], ignore_index=True)       # window-event table
log("window-event rows:", len(we), "| windows:", we.groupby(["rec", "win"]).ngroups)


def entropy(s):
    s = str(s or "")
    if not s:
        return 0.0
    c = collections.Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def cmd_stats(s):
    s = str(s or "")
    toks = s.split()
    b64 = [t for t in toks if len(t) >= 40 and re.fullmatch(r"[A-Za-z0-9+/=]+", t)]
    return dict(len=len(s), ent=entropy(s), ntok=len(toks), maxtok=max((len(t) for t in toks), default=0),
                b64=len(b64), upper=sum(ch.isupper() for ch in s) / max(1, len(s)),
                special=sum(ch in "^`$%&|<>;" for ch in s))


CATS = ["process_creation", "process_access", "image_load", "registry_add", "registry_set", "file_event",
        "file_delete", "network_connection", "dns_query", "pipe_created", "create_remote_thread",
        "raw_access_thread", "ps_script", "ps_module", "process_termination", "file_change",
        "create_stream_hash", "security"]
PRIVATE = re.compile(r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1|fe80|0\.0\.0\.0)")

hits_by_row = hits.groupby("row")["rule_id"].apply(list).to_dict()
rmeta = rules.set_index("rule_id")
rule_level = rmeta["level"].to_dict()
rule_tech = rmeta["techniques"].fillna("").to_dict()

rows = []
for (rec, win), g in we.groupby(["rec", "win"], sort=False):
    selfe = g[g.rel == "self"]
    kids = g[g.rel == "child"]
    img = proc_img.get((rec, win)) or (selfe.image.dropna().iloc[0] if selfe.image.notna().any() else "")
    my_pc = selfe[selfe.category == "process_creation"]
    par_img = my_pc.parent_image.dropna().iloc[0] if len(my_pc) and my_pc.parent_image.notna().any() else ""
    cmd = my_pc.cmdline.dropna().iloc[0] if len(my_pc) and my_pc.cmdline.notna().any() else ""
    f = {"rec": rec, "win": win, "host": g.host.iloc[0], "image": img, "parent_image": par_img,
         "cmdline": str(cmd)[:500]}
    kid_guids = set(kids.guid)
    f["label"] = int((rec, win) in MAL or any((rec, k) in MAL for k in kid_guids))
    f["label_self"] = int((rec, win) in MAL)
    f["why"] = why.get((rec, win), "child_spawned" if f["label"] and (rec, win) not in MAL else "")
    # ---- event features (no Sigma) ----
    f["F_n_events"] = len(selfe)
    f["F_log_events"] = math.log1p(len(selfe))
    for c in CATS:
        f[f"F_n_{c}"] = int((selfe.category == c).sum())
    f["F_n_children"] = len(kid_guids)
    f["F_n_child_images"] = kids.image.map(base).nunique()
    f["F_has_creation_event"] = int(len(my_pc) > 0)
    f["F_duration_s"] = (g.ts.max() - g.ts.min()).total_seconds() if len(g) > 1 else 0.0
    il = str(my_pc.integrity.dropna().iloc[0]).lower() if len(my_pc) and my_pc.integrity.notna().any() else ""
    f["F_integrity_system"], f["F_integrity_high"], f["F_integrity_medium"] = (il == "system"), (il == "high"), (il == "medium")
    u = str(my_pc.user.dropna().iloc[0]).lower() if len(my_pc) and my_pc.user.notna().any() else ""
    f["F_user_system"] = int("system" in u or "network service" in u or "local service" in u)
    lp = str(img).lower()
    f["F_path_system32"] = int("\\system32\\" in lp or "\\syswow64\\" in lp)
    f["F_path_users"] = int("\\users\\" in lp)
    f["F_path_programdata"] = int("\\programdata\\" in lp)
    f["F_path_temp"] = int("\\temp\\" in lp)
    f["F_path_windir_root"] = int(bool(re.match(r"^c:\\windows\\[^\\]+$", lp)))
    for k, v in cmd_stats(cmd).items():
        f[f"F_cmd_{k}"] = v
    kc = [cmd_stats(x) for x in kids.cmdline.dropna()]
    for k in ["len", "ent", "maxtok", "b64", "special"]:
        f[f"F_childcmd_max_{k}"] = max((d[k] for d in kc), default=0)
    pa = selfe[selfe.category == "process_access"]
    f["F_pa_distinct_targets"] = pa.target.map(base).nunique()
    f["F_pa_lsass"] = int(pa.target.map(base).eq("lsass.exe").sum())
    f["F_pa_distinct_access"] = pa.granted_access.nunique()
    f["F_pa_full_access"] = int(pa.granted_access.isin(["0x1fffff", "0x1FFFFF"]).sum())
    nc = selfe[selfe.category == "network_connection"]
    f["F_net_distinct_ip"] = nc.dst_ip.nunique()
    f["F_net_distinct_port"] = nc.dst_port.nunique()
    f["F_net_public"] = int((~nc.dst_ip.fillna("").str.match(PRIVATE) & nc.dst_ip.notna()).sum())
    il_ = selfe[selfe.category == "image_load"]
    f["F_img_distinct"] = il_.target.map(base).nunique()
    f["F_img_unsigned"] = int(il_.raw.str.contains('"Signed": "false"', regex=False).sum())
    f["F_img_outside_windows"] = int((~il_.target.fillna("").str.lower().str.startswith("c:\\windows")).sum())
    rg = selfe[selfe.category.isin(["registry_add", "registry_set"])]
    rgt = rg.target.fillna("").str.lower()
    f["F_reg_distinct_keys"] = rgt.nunique()
    f["F_reg_hklm"] = int(rgt.str.startswith("hklm").sum())
    f["F_reg_hku"] = int(rgt.str.startswith("hku").sum())
    fe = selfe[selfe.category == "file_event"]
    fet = fe.target.fillna("").str.lower()
    f["F_file_exec_created"] = int(fet.str.contains(r"\.(?:exe|dll|ps1|bat|vbs|js|hta|sct|scr)$").sum())
    f["F_file_distinct_ext"] = fet.str.extract(r"(\.[a-z0-9]{1,5})$")[0].nunique()
    f["F_file_user_dirs"] = int(fet.str.contains(r"\\users\\|\\programdata\\|\\temp\\").sum())
    ps = selfe[selfe.category.isin(["ps_script", "ps_module"])]
    f["F_ps_script_len"] = int(ps.script.fillna("").str.len().sum())
    f["F_ps_script_maxent"] = max((entropy(x) for x in ps.script.dropna().head(200)), default=0.0)
    f["F_dns_distinct"] = selfe[selfe.category == "dns_query"].target.nunique()
    # ---- Sigma rule features ----
    rh = set()
    for row in g.row:
        rh.update(hits_by_row.get(row, ()))
    f["S_n_rules"] = len(rh)
    lv = [LEVEL_W.get(str(rule_level.get(r)), 0.0) for r in rh]
    f["S_sum_level"] = float(sum(lv))
    f["S_max_level"] = float(max(lv, default=0.0))
    f["S_rules"] = ";".join(sorted(rh))
    rows.append(f)

W = pd.DataFrame(rows)
W = W.merge(recs[["rec", "meta_id", "title", "techniques", "tactics", "creation_date"]], on="rec", how="left")
W["rec_start"] = W.rec.map(rec_start)     # first event time of the recording (for time-ordered splits)

# per-rule and per-technique columns (only rules that hit at least once)
rule_ids = sorted({r for s in W.S_rules for r in s.split(";") if r})
idx = {r: i for i, r in enumerate(rule_ids)}
M = np.zeros((len(W), len(rule_ids)), dtype=np.int8)
for i, s in enumerate(W.S_rules):
    for r in s.split(";"):
        if r:
            M[i, idx[r]] = 1
R = pd.DataFrame(M, columns=[f"R_{r}" for r in rule_ids])
techs = sorted({t for r in rule_ids for t in str(rule_tech.get(r, "")).split(";") if t})
T = pd.DataFrame({f"T_{t}": R[[f"R_{r}" for r in rule_ids if t in str(rule_tech.get(r, "")).split(";")]].sum(axis=1)
                  for t in techs})
W = pd.concat([W.reset_index(drop=True), R, T], axis=1)
W.to_parquet(os.path.join(OUT, "windows.parquet"), compression="zstd", index=False)

# ------------------------------------------------------------------ summaries
summ = W.groupby(["rec", "meta_id", "title"]).agg(n_windows=("label", "size"), n_mal=("label", "sum"),
                                                  n_mal_self=("label_self", "sum")).reset_index()
src = seeds.groupby("rec").source.agg(lambda x: ";".join(sorted(set(x))))
summ["seed_sources"] = summ.rec.map(src).fillna("")
summ.to_csv(os.path.join(OUT, "label_summary.csv"), index=False)
log("windows:", len(W), "malicious:", int(W.label.sum()), "| rule cols:", len(rule_ids), "| technique cols:", len(techs))
log("recordings with >=1 malicious window:", int((summ.n_mal > 0).sum()), "of", len(summ))
log(summ.sort_values("n_mal").to_string(max_colwidth=45))
log("\nmalicious processes by image:\n", mal.image.map(base).value_counts().head(40).to_string())
log("\nlabel vs any-rule-hit crosstab:\n", pd.crosstab(W.label, W.S_n_rules > 0).to_string())
log("DONE")
