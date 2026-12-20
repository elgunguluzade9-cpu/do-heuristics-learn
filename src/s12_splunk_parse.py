"""Stage 12 - Splunk attack_data (Atomic Red Team, Windows Sysmon) -> the same normalised schema as stage 02.

Second public recorded dataset (read-only use of recorded logs). Selection rule, fixed BEFORE looking at any
model result (from the stage-11 inventory): files under datasets/attack_techniques/<T>/atomic_red_team/ whose name
contains 'sysmon' (not linux), < 60 MB, with >= 500 events and >= 20 Sysmon process creations (smaller files are
filtered exports without background activity).

Labelling text: these recordings have no attacker console. Stage 04 seed S3 (process whose image + >= 60 % of its
argument tokens appear in the text) is fed with the commands of the public Atomic Red Team test definitions of the
recording's technique(s) (executor.command + cleanup_command, #{args} replaced by their defaults,
PathToAtomicsFolder -> C:\\AtomicRedTeam\\atomics), pinned commit. Then stage 04 propagates as for OTRF.

Outputs: events.parquet, recordings.csv (incl. adversary_view = ART command text), labelling_report.txt, log.txt
"""
import collections, glob, json, os, re, subprocess, time, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

import pandas as pd
import yaml

OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out12"
os.makedirs(OUT, exist_ok=True)
SPLUNK_COMMIT = "5950536c6392deaf5332da997ce41c48f4ac4e05"     # pinned in stage 01
SYSMON = "Microsoft-Windows-Sysmon/Operational"
CATEGORY = {1: "process_creation", 2: "file_change", 3: "network_connection", 5: "process_termination",
            6: "driver_load", 7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread",
            10: "process_access", 11: "file_event", 12: "registry_add", 13: "registry_set",
            14: "registry_rename", 15: "create_stream_hash", 17: "pipe_created", 18: "pipe_created",
            19: "wmi_event", 20: "wmi_event", 21: "wmi_event", 22: "dns_query", 23: "file_delete",
            24: "clipboard", 25: "process_tampering", 26: "file_delete", 27: "file_block", 28: "file_block"}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LOGF = open(f"{OUT}/log.txt", "w")


def log(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True); LOGF.write(s + "\n"); LOGF.flush()


def sh(c):
    log("$", c)
    return subprocess.run(c, shell=True, check=True, capture_output=True, text=True).stdout


def get(rel, tries=3):
    for i in range(tries):
        for base in [f"https://media.githubusercontent.com/media/splunk/attack_data/{SPLUNK_COMMIT}/",
                     f"https://raw.githubusercontent.com/splunk/attack_data/{SPLUNK_COMMIT}/"]:
            try:
                b = urllib.request.urlopen(base + rel, timeout=180).read()
                if not b.startswith(b"version https://git-lfs"):
                    return b
            except Exception as e:
                log("  retry", i, base[:45], rel, e)
        time.sleep(3)
    return None


# ------------------------------------------------------------------ Atomic Red Team test definitions (pinned)
sh("cd /tmp && rm -rf art && git clone -q --filter=blob:none --no-checkout https://github.com/redcanaryco/atomic-red-team.git art")
sh("cd /tmp/art && git sparse-checkout set --no-cone 'atomics/*/*.yaml' && git checkout -q master")
ART_COMMIT = sh("cd /tmp/art && git rev-parse HEAD").strip()
log("atomic-red-team commit:", ART_COMMIT)


ART_FALLBACK = {}


def art_yaml(tech):
    """Test definition at the pinned commit; if the technique was later removed from the repository, the version
    from the parent of the commit that deleted it (= the last published definition)."""
    fn = f"/tmp/art/atomics/{tech}/{tech}.yaml"
    if os.path.exists(fn):
        return yaml.safe_load(open(fn))
    path = f"atomics/{tech}/{tech}.yaml"
    try:
        c = sh(f"cd /tmp/art && git log -1 --format=%H -- {path}").strip()
        if not c:
            return None
        txt = sh(f"cd /tmp/art && git show {c}^:{path}")
        ART_FALLBACK[tech] = c
        log(f"  {tech}: not at HEAD; using the definition before deletion commit {c[:10]}")
        return yaml.safe_load(txt)
    except Exception as e:
        log(f"  {tech}: no definition found in history ({e})")
        return None


def art_text(tech):
    d = art_yaml(tech)
    if d is None:
        return "", 0
    parts, n = [], 0
    for t in d.get("atomic_tests") or []:
        if "windows" not in [p.lower() for p in t.get("supported_platforms") or []]:
            continue
        args = {k: str((v or {}).get("default", "")) for k, v in (t.get("input_arguments") or {}).items()}
        ex = t.get("executor") or {}
        # Invoke-AtomicTest launches command_prompt tests as `cmd.exe /c <command>` and powershell tests as
        # `powershell.exe -Command <command>`: the launcher name is added so that S3 can match the launcher process.
        launcher = {"command_prompt": "cmd.exe /c ", "powershell": "powershell.exe -Command "}.get(str(ex.get("name")))
        if launcher is None:          # manual / sh / bash executors: not run by the harness on Windows
            continue
        for key in ("command", "cleanup_command"):
            c = str(ex.get(key) or "")
            for k, v in args.items():
                c = c.replace("#{" + k + "}", v)
            c = c.replace("$env:PathToAtomicsFolder", r"C:\AtomicRedTeam\atomics").replace(
                "PathToAtomicsFolder", r"C:\AtomicRedTeam\atomics")
            if c.strip():
                parts.append(launcher + c)
        n += 1
    return "\n".join(parts), n


# ------------------------------------------------------------------ select files
sh("cd /tmp && rm -rf splunk && git clone -q --filter=blob:none --no-checkout https://github.com/splunk/attack_data.git splunk")
sh(f"cd /tmp/splunk && git sparse-checkout set datasets/attack_techniques && GIT_LFS_SKIP_SMUDGE=1 git checkout -q {SPLUNK_COMMIT}")
cand = []
for fp in glob.glob("/tmp/splunk/datasets/attack_techniques/*/atomic_red_team/*"):
    f = os.path.basename(fp)
    if "sysmon" not in f.lower() or "linux" in f.lower() or f.endswith((".yml", ".yaml")):
        continue
    head = open(fp, "rb").read()
    size = int(re.search(rb"size (\d+)", head).group(1)) if head.startswith(b"version https://git-lfs") else len(head)
    if size < 60e6:
        cand.append(os.path.relpath(fp, "/tmp/splunk"))
cand.sort()
log("candidate files (ART, Windows Sysmon, < 60 MB):", len(cand))
ymeta = {}
for y in glob.glob("/tmp/splunk/datasets/attack_techniques/*/atomic_red_team/*.yml"):
    try:
        d = yaml.safe_load(open(y))
    except Exception:
        continue
    ymeta[os.path.dirname(os.path.relpath(y, "/tmp/splunk"))] = d


def to_dict(line):
    try:
        x = ET.fromstring(line)
    except ET.ParseError:
        return None
    s = x.find(f"{NS}System")
    if s is None:
        return None
    tc = s.find(f"{NS}TimeCreated")
    d = {"Channel": s.findtext(f"{NS}Channel"), "EventID": s.findtext(f"{NS}EventID"),
         "Computer": s.findtext(f"{NS}Computer"), "@timestamp": tc.attrib.get("SystemTime") if tc is not None else None}
    ed = x.find(f"{NS}EventData")
    if ed is not None:
        for dd in ed:
            if dd.attrib.get("Name"):
                d[dd.attrib["Name"]] = dd.text
    return d


def s_(x):
    return None if x is None else str(x)


def normalise(e, rec):
    """Same output schema as stage 02 normalise() (Sysmon branch)."""
    if e.get("Channel") != SYSMON:
        return None
    eid = int(e.get("EventID") or -1)
    cat = CATEGORY.get(eid, f"sysmon_{eid}")
    if eid in (8, 10):
        guid, pid, image = (e.get("SourceProcessGUID") or e.get("SourceProcessGuid")), e.get("SourceProcessId"), e.get("SourceImage")
        tguid, timage = (e.get("TargetProcessGUID") or e.get("TargetProcessGuid")), e.get("TargetImage")
    else:
        guid, pid, image = e.get("ProcessGuid"), e.get("ProcessId"), e.get("Image")
        tguid, timage = None, None
    target = (e.get("TargetFilename") or e.get("TargetObject") or e.get("ImageLoaded") or timage
              or e.get("QueryName") or e.get("PipeName")
              or (f"{e.get('DestinationIp')}:{e.get('DestinationPort')}" if eid == 3 else None))
    raw = {k: v for k, v in e.items() if v not in (None, "", "-")}
    return dict(rec=rec, host=str(e.get("Computer") or "?").split(".")[0].lower(), channel=SYSMON, eid=eid,
                category=cat, ts=e.get("UtcTime") or e.get("@timestamp"), guid=s_(guid), pid=s_(pid),
                image=s_(image), cmdline=s_(e.get("CommandLine")), parent_guid=s_(e.get("ParentProcessGuid")),
                parent_image=s_(e.get("ParentImage")), parent_cmdline=s_(e.get("ParentCommandLine")),
                user=s_(e.get("User")), integrity=s_(e.get("IntegrityLevel")), target=s_(target),
                target_guid=s_(tguid), granted_access=s_(e.get("GrantedAccess")), dst_ip=s_(e.get("DestinationIp")),
                dst_port=s_(e.get("DestinationPort")), script=None, raw=json.dumps(raw, default=str))


def process(rel):
    b = get(rel)
    if b is None:
        return rel, None, "DOWNLOAD FAIL"
    parts = rel.split("/")
    rec = "SPL-" + parts[2] + "-" + re.sub(r"\W+", "_", os.path.splitext(parts[4])[0])
    rows, keys = [], collections.defaultdict(set)
    for ln in b.decode("utf-8", "replace").splitlines():
        if not ln.strip():
            continue
        d = to_dict(ln)
        if not d:
            continue
        row = normalise(d, rec)
        if row:
            rows.append(row)
            keys[row["eid"]].update(d.keys())
    return rel, (rec, rows, keys), f"events={len(rows)}"


recs, all_rows, keyset = [], [], collections.defaultdict(set)
with ThreadPoolExecutor(8) as ex:
    for rel, res, msg in ex.map(process, cand):
        if res is None:
            log(rel, msg); continue
        rec, rows, keys = res
        n_pc = sum(r["eid"] == 1 for r in rows)
        keep = len(rows) >= 500 and n_pc >= 20
        log(f"{rel} | {msg} proc_create={n_pc} | {'KEEP' if keep else 'drop (selection rule)'}")
        if not keep:
            continue
        for k, v in keys.items():
            keyset[k] |= v
        tdir = os.path.dirname(rel)
        meta = ymeta.get(tdir, {})
        techs = [str(t) for t in (meta.get("mitre_technique") or [])] or [rel.split("/")[2]]
        texts = [art_text(t) for t in techs]
        av = "\n".join(t for t, _ in texts)
        recs.append(dict(rec=rec, meta_id="SPL-" + rel.split("/")[2], title=str(meta.get("description") or "")[:120],
                         techniques=";".join(techs), tactics="", path=rel, creation_date=str(meta.get("date")),
                         n_art_tests=sum(n for _, n in texts), adversary_view=av, n_events_kept=len(rows),
                         status=msg))
        all_rows += rows
log("kept recordings:", len(recs), "| metadata groups:", len({r['meta_id'] for r in recs}))
log("techniques taken from history (removed from ART after recording):", ART_FALLBACK)
for eid in sorted(keyset):
    log(f"  EID {eid} fields: {sorted(keyset[eid])}")
ev = pd.DataFrame(all_rows)
del all_rows
ev["ts"] = pd.to_datetime(ev["ts"], utc=True, format="mixed", errors="coerce")
log("events:", len(ev), "| bad ts:", int(ev["ts"].isna().sum()))
log(ev.groupby("eid").size().sort_values(ascending=False).to_string())
R = pd.DataFrame(recs)
log("recordings without any ART test text:", int((R.adversary_view.str.len() == 0).sum()),
    R[R.adversary_view.str.len() == 0].rec.tolist())
ev.to_parquet(f"{OUT}/events.parquet", compression="zstd", index=False)
R.to_csv(f"{OUT}/recordings.csv", index=False)

with open(f"{OUT}/labelling_report.txt", "w") as f:
    for r in recs:
        e = ev[ev.rec == r["rec"]]
        f.write("#" * 110 + f"\nREC {r['rec']} | {r['techniques']} | events={len(e)} | ART tests={r['n_art_tests']}\n")
        f.write(f"time: {e.ts.min()} -> {e.ts.max()} | hosts: {e.host.value_counts().to_dict()}\n")
        f.write("--- ART command text (first 1500 chars):\n" + r["adversary_view"][:1500] + "\n")
        pc = e[e.eid.eq(1)].sort_values("ts")
        f.write(f"--- process creations ({len(pc)}):\n")
        for _, x in pc.head(150).iterrows():
            f.write(f"  {x.ts} {x.host} | {str(x.parent_image).split(chr(92))[-1]} -> {str(x.image).split(chr(92))[-1]} | "
                    f"{str(x.cmdline)[:250]}\n")
log("DONE")
