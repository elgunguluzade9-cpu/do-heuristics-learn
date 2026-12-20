"""Stage 11 - inspect Splunk attack_data (Atomic Red Team Windows Sysmon logs) before writing any parser.

Read-only: lists the atomic_red_team Sysmon files (sizes from the Git LFS pointers), downloads a fixed sample
(seed 42) and prints real fields, event-ID counts, hosts, time spans and process trees, to check how the attack
process chain could be labelled (e.g. processes started by the Invoke-AtomicTest PowerShell session).
Writes /kaggle/working/splunk_files.csv, splunk_yml.csv, sample_processes.csv, log.txt.
"""
import collections, io, os, random, re, subprocess, sys, urllib.request
import xml.etree.ElementTree as ET

import pandas as pd

OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "/tmp/s11"
os.makedirs(OUT, exist_ok=True)
LOG = open(f"{OUT}/log.txt", "w")


def p(*a):
    s = " ".join(str(x) for x in a)
    print(s); LOG.write(s + "\n"); LOG.flush()


def sh(c):
    p("$", c)
    return subprocess.run(c, shell=True, check=True, capture_output=True, text=True).stdout


COMMIT = "5950536c6392deaf5332da997ce41c48f4ac4e05"   # pinned in stage 01
sh("cd /tmp && rm -rf splunk && git clone -q --filter=blob:none --no-checkout https://github.com/splunk/attack_data.git splunk")
sh(f"cd /tmp/splunk && git sparse-checkout set datasets/attack_techniques && GIT_LFS_SKIP_SMUDGE=1 git checkout -q {COMMIT}")
p("checked out", sh("cd /tmp/splunk && git rev-parse HEAD").strip())

root = "/tmp/splunk/datasets/attack_techniques"
rows, ymls = [], []
for dp, _, fs in os.walk(root):
    for f in fs:
        fp = os.path.join(dp, f)
        rel = os.path.relpath(fp, "/tmp/splunk")
        head = open(fp, "rb").read(200)
        if f.endswith((".yml", ".yaml")):
            ymls.append(rel)
            continue
        lfs = head.startswith(b"version https://git-lfs")
        size = int(re.search(rb"size (\d+)", open(fp, "rb").read()).group(1)) if lfs else os.path.getsize(fp)
        parts = rel.split("/")
        rows.append(dict(path=rel, technique=parts[2], subdir=parts[3] if len(parts) > 4 else "", file=f,
                         lfs=lfs, size=size))
F = pd.DataFrame(rows)
F.to_csv(f"{OUT}/all_files.csv", index=False)
p("files under attack_techniques:", len(F), "| yml:", len(ymls))
p("subdir counts (top 15):\n", F.subdir.value_counts().head(15).to_string())
is_sys = F.file.str.contains("sysmon", case=False)
art = F[is_sys & (F.subdir == "atomic_red_team")]
p("\nSysmon files total:", int(is_sys.sum()), "| in atomic_red_team dirs:", len(art),
  "| techniques:", art.technique.nunique(), "| total MB:", round(art["size"].sum() / 1e6, 1))
p("size quantiles MB:", (art["size"].quantile([0, .25, .5, .75, .9, 1]) / 1e6).round(2).to_dict())
p("files with 'windows' in name:", int(art.file.str.contains("windows").sum()))
art.to_csv(f"{OUT}/splunk_files.csv", index=False)

# ---- yml metadata of atomic_red_team dirs
import yaml
yrows = []
for y in ymls:
    if "/atomic_red_team/" not in y:
        continue
    try:
        d = yaml.safe_load(open("/tmp/splunk/" + y))
    except Exception as e:
        p("yml fail", y, e); continue
    ds = d.get("datasets") or []
    yrows.append(dict(yml=y, date=d.get("date"), technique=";".join(d.get("mitre_technique") or []),
                      environment=d.get("environment"), description=str(d.get("description"))[:200],
                      n_datasets=len(ds), keys=";".join(sorted(d.keys()))))
Y = pd.DataFrame(yrows)
Y.to_csv(f"{OUT}/splunk_yml.csv", index=False)
p("\natomic_red_team yml files:", len(Y), "| environment:", Y.environment.value_counts().to_dict())
p("yml keys seen:", collections.Counter(k for ks in Y["keys"] for k in ks.split(";")).most_common())
p("yml dates:", pd.to_datetime(Y.date.astype(str), errors="coerce").dt.year.value_counts().sort_index().to_dict())
p("example descriptions:\n" + "\n".join("  " + x for x in Y.description.head(12)))

# ---- download a fixed sample
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def get(rel):
    for base in [f"https://media.githubusercontent.com/media/splunk/attack_data/{COMMIT}/",
                 f"https://raw.githubusercontent.com/splunk/attack_data/{COMMIT}/"]:
        try:
            b = urllib.request.urlopen(base + rel, timeout=120).read()
            if not b.startswith(b"version https://git-lfs"):
                return b
        except Exception as e:
            p("  fetch fail", base[:40], e)
    return None


def parse(line):
    try:
        x = ET.fromstring(line)
    except ET.ParseError:
        return None
    s = x.find(f"{NS}System")
    d = {"EventID": s.findtext(f"{NS}EventID"), "Computer": s.findtext(f"{NS}Computer"),
         "SystemTime": (s.find(f"{NS}TimeCreated").attrib.get("SystemTime") if s.find(f"{NS}TimeCreated") is not None else None)}
    ed = x.find(f"{NS}EventData")
    if ed is not None:
        for dd in ed:
            d[dd.attrib.get("Name", "?")] = dd.text
    return d


# ---- per-file summary of EVERY Windows Sysmon file < 60 MB (any subdir): full recording or filtered export?
RX = {k: re.compile(v) for k, v in dict(eid=r"<EventID>(\d+)</EventID>", comp=r"<Computer>([^<]*)</Computer>",
                                         t=r"SystemTime='([^']+)'", img=r"<Data Name='Image'>([^<]*)</Data>",
                                         cmd=r"<Data Name='CommandLine'>([^<]*)</Data>").items()}
allw = F[F.file.str.contains("sysmon", case=False) & ~F.file.str.contains("linux") & (F["size"] < 60e6)]
summ = []
for i, rel in enumerate(sorted(allw.path)):
    b = get(rel)
    if b is None:
        summ.append(dict(path=rel, ok=False)); continue
    eids, comps, imgs = collections.Counter(), collections.Counter(), collections.Counter()
    tmin = tmax = None
    n = n_art = 0
    for line in b.decode("utf-8", "replace").splitlines():
        m = RX["eid"].search(line)
        if not m:
            continue
        n += 1
        e = m.group(1)
        eids[e] += 1
        c = RX["comp"].search(line); comps[c.group(1) if c else "?"] += 1
        t = RX["t"].search(line)
        if t:
            tt = t.group(1)[:19]
            tmin = tt if tmin is None or tt < tmin else tmin
            tmax = tt if tmax is None or tt > tmax else tmax
        g = RX["img"].search(line)
        if g:
            imgs[g.group(1).split("\\")[-1].lower()] += 1
        if e == "1":
            cm = RX["cmd"].search(line)
            if cm and re.search(r"atomic|Invoke-AtomicTest|ExternalPayloads", cm.group(1), re.I):
                n_art += 1
    span_h = ((pd.Timestamp(tmax) - pd.Timestamp(tmin)).total_seconds() / 3600) if tmin else None
    summ.append(dict(path=rel, subdir=rel.split("/")[3] if rel.count("/") > 3 else "", ok=True, n_events=n,
                     n_hosts=len(comps), span_h=span_h, n_proc_create=eids["1"], n_img_load=eids["7"],
                     n_proc_access=eids["10"], n_file=eids["11"], n_reg=eids["12"] + eids["13"] + eids["14"],
                     n_net=eids["3"], n_distinct_images=len(imgs),
                     top_image=(imgs.most_common(1)[0][0] if imgs else ""),
                     top_image_share=(imgs.most_common(1)[0][1] / max(1, sum(imgs.values())) if imgs else None),
                     n_proc_atomic_cmd=n_art, t_min=tmin, t_max=tmax))
    if i % 25 == 0:
        p(f"  summary {i}/{len(allw)} {rel} events={n}")
SU = pd.DataFrame(summ)
SU.to_csv(f"{OUT}/sysmon_file_summary.csv", index=False)
ok = SU[SU.ok == True]
p(f"\nper-file summary: {len(ok)} files ok / {len(SU)}")
for nm, d in [("atomic_red_team", ok[ok.subdir == "atomic_red_team"]), ("other subdirs", ok[ok.subdir != "atomic_red_team"])]:
    p(f"{nm}: files {len(d)}; events median {d.n_events.median():.0f} sum {d.n_events.sum():.0f}; "
      f"proc-creations median {d.n_proc_create.median():.0f} sum {d.n_proc_create.sum():.0f}; "
      f"distinct images median {d.n_distinct_images.median():.0f}; span_h median {d.span_h.median():.2f}; "
      f"files with <50 events {(d.n_events < 50).sum()}; with 0 process creations {(d.n_proc_create == 0).sum()}; "
      f"with >=1 atomic-cmdline process {(d.n_proc_atomic_cmd > 0).sum()}; multi-host files {(d.n_hosts > 1).sum()}")
p("\nquantiles (atomic_red_team):\n" + ok[ok.subdir == "atomic_red_team"][["n_events", "n_proc_create",
  "n_distinct_images", "span_h", "top_image_share"]].describe(percentiles=[.1, .25, .5, .75, .9]).round(2).to_string())

rng = random.Random(42)
small = art[(art["size"] < 8e6) & art.file.str.contains("windows")].sort_values("path")
sample = rng.sample(list(small.path), min(18, len(small)))
proc_rows = []
for rel in sample:
    b = get(rel)
    if b is None:
        p("\n###", rel, "DOWNLOAD FAILED"); continue
    lines = [l for l in b.decode("utf-8", "replace").splitlines() if l.strip()]
    ev = [e for e in (parse(l) for l in lines) if e]
    p(f"\n### {rel} | lines {len(lines)} parsed {len(ev)}")
    if not ev:
        p("  first line:", lines[0][:300] if lines else "(empty)"); continue
    E = pd.DataFrame(ev)
    ts = pd.to_datetime(E.SystemTime, errors="coerce", utc=True)
    p("  EventIDs:", E.EventID.value_counts().to_dict())
    p("  hosts:", E.Computer.value_counts().to_dict(), "| span:", ts.min(), "->", ts.max(), f"({(ts.max()-ts.min())})")
    p("  fields:", sorted(E.columns.tolist()))
    for c in ["CommandLine", "ParentCommandLine", "ParentImage", "Image", "UtcTime", "ProcessGuid",
              "ParentProcessGuid", "User"]:
        if c not in E.columns:
            E[c] = None
    pc = E[E.EventID == "1"]
    for _, r in pc.iterrows():
        proc_rows.append(dict(file=rel, ts=r.get("UtcTime"), host=r.Computer, guid=r.get("ProcessGuid"),
                              pguid=r.get("ParentProcessGuid"), image=r.get("Image"), parent=r.get("ParentImage"),
                              cmd=(r.get("CommandLine") or "")[:400], pcmd=(r.get("ParentCommandLine") or "")[:400],
                              user=r.get("User")))
    p(f"  process creations: {len(pc)}")
    for _, r in pc.head(25).iterrows():
        p(f"   {str(r.get('UtcTime'))[11:23]} {str(r.get('ParentImage')).split(chr(92))[-1]:>22} -> "
          f"{str(r.get('Image')).split(chr(92))[-1]:<22} | {(r.get('CommandLine') or '')[:150]}")
    m = pc[pc.CommandLine.fillna("").str.contains("atomic|Invoke-AtomicTest|ExternalPayloads", case=False) |
           pc.ParentCommandLine.fillna("").str.contains("atomic|Invoke-AtomicTest|ExternalPayloads", case=False)]
    p(f"  processes whose (parent) cmdline mentions atomic/Invoke-AtomicTest/ExternalPayloads: {len(m)}")

P = pd.DataFrame(proc_rows)
P.to_csv(f"{OUT}/sample_processes.csv", index=False)
if len(P):
    p("\nall sampled process creations:", len(P))
    p("top parents:\n", P.parent.fillna("").str.split("\\").str[-1].value_counts().head(20).to_string())
    p("top parent cmdlines (first 160 chars):\n",
      P.pcmd.fillna("").str[:160].value_counts().head(20).to_string())
p("\nDONE")
