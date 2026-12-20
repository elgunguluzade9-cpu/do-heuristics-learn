"""Stage 02 - download OTRF Security-Datasets (atomic, Windows, host logs) and normalise.

Outputs (in OUT):
  events.parquet      one row per Sysmon / PowerShell(4103,4104) event, normalised schema
                      + `raw` (JSON of original fields, used later by Sigma matching)
  recordings.csv      one row per recording file (metadata id, technique, sizes)
  labelling_report.txt  per-recording dump (adversary_view + process creations) used to
                      design and check window labels
Field names were taken from the stage-01 inspection log (OTRF flat JSON, Sysmon names).
"""
import io, json, os, re, subprocess, sys, tarfile, time, urllib.request, zipfile
from concurrent.futures import ThreadPoolExecutor

import pandas as pd
import yaml

OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out02"
os.makedirs(OUT, exist_ok=True)
OTRF_COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"   # pinned (stage-01)
RAW_BASE = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{OTRF_COMMIT}/"
# metadata links whose file was renamed in the repo (checked against the repo tree at OTRF_COMMIT)
RENAMED = {"datasets/atomic/windows/credential_access/host/cmd_copy_ntds_from_volume_shadow_copy.zip":
           "datasets/atomic/windows/credential_access/host/cmd_dumping_ntds_dit_file_volume_shadow_copy.zip"}

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PSOP = "Microsoft-Windows-PowerShell/Operational"
CATEGORY = {1: "process_creation", 2: "file_change", 3: "network_connection", 5: "process_termination",
            6: "driver_load", 7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread",
            10: "process_access", 11: "file_event", 12: "registry_add", 13: "registry_set",
            14: "registry_rename", 15: "create_stream_hash", 17: "pipe_created", 18: "pipe_created",
            19: "wmi_event", 20: "wmi_event", 21: "wmi_event", 22: "dns_query", 23: "file_delete",
            24: "clipboard", 25: "process_tampering", 26: "file_delete", 27: "file_block", 28: "file_block"}
DROP = {"Message", "tags", "Keywords", "@version", "port", "host", "SourceModuleType", "SourceModuleName",
        "EventReceivedTime", "RecordNumber", "ThreadID", "OpcodeValue", "SeverityValue", "Severity",
        "Opcode", "Task", "Version", "ProviderGuid", "SourceName", "EventTypeOrignal", "AccountType",
        "ERROR_EVT_UNRESOLVED", "EventTime"}


def log(*a):
    print(*a, flush=True)


def get(url, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=180) as r:
                return r.read()
        except Exception as e:
            log("  retry", i, url, e)
            time.sleep(3)
    raise RuntimeError("download failed " + url)


def archive_lines(blob, name):
    if name.endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(blob))
        for n in z.namelist():
            if not n.endswith("/"):
                yield from z.read(n).decode("utf-8", "replace").splitlines()
    elif name.endswith((".tar.gz", ".tgz")):
        t = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
        for m in t.getmembers():
            if m.isfile():
                yield from t.extractfile(m).read().decode("utf-8", "replace").splitlines()
    else:
        yield from blob.decode("utf-8", "replace").splitlines()


def short_host(h):
    return str(h or "?").split(".")[0].lower()


def s(x):
    return None if x is None else str(x)


def normalise(e, rec):
    ch, eid = e.get("Channel"), int(e.get("EventID") or -1)
    if ch == SYSMON:
        cat = CATEGORY.get(eid, f"sysmon_{eid}")
    elif ch == PSOP and eid in (4103, 4104):
        cat = "ps_module" if eid == 4103 else "ps_script"
    elif str(ch).lower() == "security":
        return normalise_security(e, rec, eid)
    else:
        return None
    if eid in (8, 10) and ch == SYSMON:
        # Sysmon spells the field SourceProcessGUID in EID 10 but SourceProcessGuid in EID 8 (checked on raw events)
        guid, pid, image = (e.get("SourceProcessGUID") or e.get("SourceProcessGuid")), e.get("SourceProcessId"), e.get("SourceImage")
        tguid, timage = (e.get("TargetProcessGUID") or e.get("TargetProcessGuid")), e.get("TargetImage")
    else:
        guid, pid, image = e.get("ProcessGuid"), e.get("ProcessId"), e.get("Image")
        tguid, timage = None, None
    if ch == PSOP:   # PowerShell: the Execution ProcessID is the powershell process
        pid = e.get("ExecutionProcessID")
    target = (e.get("TargetFilename") or e.get("TargetObject") or e.get("ImageLoaded") or timage
              or e.get("QueryName") or e.get("PipeName")
              or (f"{e.get('DestinationIp')}:{e.get('DestinationPort')}" if eid == 3 else None))
    raw = {k: v for k, v in e.items() if k not in DROP and v not in (None, "", "-")}
    return dict(
        rec=rec, host=short_host(e.get("Hostname") or e.get("Computer")), channel=ch, eid=eid, category=cat,
        ts=e.get("UtcTime") or e.get("@timestamp"),
        guid=s(guid), pid=s(pid), image=s(image), cmdline=s(e.get("CommandLine")),
        parent_guid=s(e.get("ParentProcessGuid")), parent_image=s(e.get("ParentImage")),
        parent_cmdline=s(e.get("ParentCommandLine")), user=s(e.get("User")),
        integrity=s(e.get("IntegrityLevel")), target=s(target), target_guid=s(tguid),
        granted_access=s(e.get("GrantedAccess")), dst_ip=s(e.get("DestinationIp")),
        dst_port=s(e.get("DestinationPort")), script=s(e.get("ScriptBlockText") or e.get("Payload")),
        raw=json.dumps(raw, default=str),
    )


def dec_pid(v):
    """Security log PIDs are hex ('0x5f4') except WFP events (decimal). Return decimal string or None."""
    v = str(v or "").strip()
    try:
        n = int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return None
    return str(n) if n > 0 else None


def normalise_security(e, rec, eid):
    """Windows Security log (field names checked on raw OTRF events, see outputs/01_inspect). The actor process is
    ProcessId/ProcessName (4688: the CREATOR; 5156-5158: decimal ProcessId + Application; 4798/4799: Caller*).
    Events without a process (4624, 4662, 4697, 5140, 5145, 4769 ...) keep pid=None and stay unattached."""
    pid = dec_pid(e.get("ProcessId") or e.get("CallerProcessId"))
    image = (e.get("ParentProcessName") if eid == 4688 else None) or e.get("ProcessName") or e.get("Application") \
        or e.get("CallerProcessName")
    target = (e.get("NewProcessName") or e.get("ObjectName") or e.get("ServiceFileName") or e.get("RelativeTargetName")
              or e.get("ShareName") or (f"{e.get('DestAddress')}:{e.get('DestPort')}" if e.get("DestAddress") else None))
    raw = {k: v for k, v in e.items() if k not in DROP and v not in (None, "", "-")}
    return dict(
        rec=rec, host=short_host(e.get("Hostname") or e.get("Computer")), channel="Security", eid=eid,
        category="security", ts=e.get("@timestamp"), guid=None, pid=pid, image=s(image),
        cmdline=s(e.get("CommandLine")), parent_guid=None, parent_image=None, parent_cmdline=None,
        user=s(e.get("SubjectUserName")), integrity=None, target=s(target), target_guid=None,
        granted_access=s(e.get("AccessMask")), dst_ip=s(e.get("DestAddress")), dst_port=s(e.get("DestPort")),
        script=None, raw=json.dumps(raw, default=str),
    )


# --------------------------------------------------------------------------- metadata
log("cloning metadata @", OTRF_COMMIT)
subprocess.run("cd /tmp && rm -rf otrf && git clone -q --filter=blob:none --sparse "
               "https://github.com/OTRF/Security-Datasets.git otrf && cd otrf && "
               f"git checkout -q {OTRF_COMMIT} && git sparse-checkout set datasets/atomic/_metadata",
               shell=True, check=True)
mdir = "/tmp/otrf/datasets/atomic/_metadata"
recs = []
for fn in sorted(os.listdir(mdir)):
    if not fn.startswith("SDWIN"):
        continue
    m = yaml.safe_load(open(os.path.join(mdir, fn)))
    links = [f["link"] for f in (m.get("files") or []) if "/host/" in f.get("link", "")]
    techs = [a.get("technique", "") + ("." + str(a["sub-technique"]) if a.get("sub-technique") else "")
             for a in (m.get("attack_mappings") or [])]
    tactics = sorted({t for a in (m.get("attack_mappings") or []) for t in (a.get("tactics") or [])})
    sim = m.get("simulation") or {}
    for i, link in enumerate(links):
        path = link.split("/master/", 1)[-1]
        path = RENAMED.get(path, path)
        recs.append(dict(rec=f"{m['id']}_{i}", meta_id=m["id"], title=m.get("title"),
                         techniques=";".join(techs), tactics=";".join(tactics), path=path,
                         adversary_view=str(sim.get("adversary_view") or ""), creation_date=str(m.get("creation_date"))))
log("recording files:", len(recs))


# --------------------------------------------------------------------------- download + parse
def process(r):
    t0 = time.time()
    try:
        blob = get(RAW_BASE + r["path"])
    except Exception as ex:
        return r, [], f"DOWNLOAD FAIL {ex}"
    rows, n_lines, n_bad = [], 0, 0
    for ln in archive_lines(blob, r["path"]):
        ln = ln.strip()
        if not ln:
            continue
        n_lines += 1
        try:
            e = json.loads(ln)
        except Exception:
            n_bad += 1
            continue
        if not isinstance(e, dict):
            n_bad += 1
            continue
        row = normalise(e, r["rec"])
        if row:
            rows.append(row)
    return r, rows, f"bytes={len(blob)} lines={n_lines} bad={n_bad} kept={len(rows)} {time.time()-t0:.1f}s"


all_rows = []
with ThreadPoolExecutor(8) as ex:
    for r, rows, msg in ex.map(process, recs):
        log(r["rec"], r["title"][:50], "|", msg)
        r["n_events_kept"] = len(rows)
        r["status"] = msg
        all_rows += rows

ev = pd.DataFrame(all_rows)
del all_rows
ev["ts"] = pd.to_datetime(ev["ts"], utc=True, format="mixed", errors="coerce")
log("events:", len(ev), "| bad ts:", int(ev["ts"].isna().sum()))
# Some recordings store Security events with only TimeCreated, which is the host's LOCAL time (checked: Sysmon
# events there carry UtcTime 06:17:17.851 and TimeCreated 02:17:17.852). Offset per recording = median
# (UtcTime - TimeCreated) over its Sysmon events, rounded to 15 min.
need = ev["ts"].isna()
if need.any():
    tc_of = lambda m: pd.to_datetime(ev.loc[m, "raw"].map(lambda x: json.loads(x).get("TimeCreated")),
                                     utc=True, format="mixed", errors="coerce")
    bad_recs = set(ev.loc[need, "rec"])
    ref = (ev.channel == SYSMON) & ev.rec.isin(bad_recs) & ev["ts"].notna()
    off = (ev.loc[ref, "ts"] - tc_of(ref)).groupby(ev.loc[ref, "rec"]).median().dt.round("15min")
    log("TimeCreated -> UTC offset per recording:", off.to_dict())
    ev.loc[need, "ts"] = tc_of(need) + ev.loc[need, "rec"].map(off)
    log("bad ts after TimeCreated fix:", int(ev["ts"].isna().sum()))
log(ev.groupby(["channel", "eid"]).size().sort_values(ascending=False).head(40).to_string())

# PowerShell and Security events carry no ProcessGuid: map (rec, host, pid) -> guid using every (GUID, PID) pair
# present in the raw Sysmon events (Process/Source/Target/Parent fields; many 2020-09 events lack ProcessId)
PAIRS = [("ProcessGuid", "ProcessId"), ("SourceProcessGUID", "SourceProcessId"), ("SourceProcessGuid", "SourceProcessId"),
         ("TargetProcessGUID", "TargetProcessId"), ("TargetProcessGuid", "TargetProcessId"),
         ("ParentProcessGuid", "ParentProcessId")]
pair_rows = []
sy = ev.channel == SYSMON
for rec, host, raw in zip(ev.rec[sy], ev.host[sy], ev.raw[sy]):
    r = json.loads(raw)
    for g, p in PAIRS:
        if r.get(g) and r.get(p):
            pair_rows.append((rec, host, str(r[p]), r[g]))
pairs = pd.DataFrame(pair_rows, columns=["rec", "host", "pid", "guid"])
pidmap = pairs.groupby(["rec", "host", "pid"])["guid"].agg(lambda x: x.value_counts().index[0])
sysm = ev[sy & ev.guid.notna()]
img = sysm.dropna(subset=["image"]).groupby(["rec", "guid"])["image"].first()
for chan in [PSOP, "Security"]:
    m = (ev.channel == chan) & ev.pid.notna()
    ev.loc[m, "guid"] = [pidmap.get(k) for k in zip(ev.loc[m, "rec"], ev.loc[m, "host"], ev.loc[m, "pid"])]
    log(f"{chan} events: {int((ev.channel == chan).sum())}, with pid: {int(m.sum())}, "
        f"mapped to a process guid: {int(ev.loc[ev.channel == chan, 'guid'].notna().sum())}")
need = (ev.channel == PSOP) & ev.guid.notna()     # PS events: image of the mapped process
ev.loc[need, "image"] = [img.get(k) for k in zip(ev.loc[need, "rec"], ev.loc[need, "guid"])]
sec = ev.channel == "Security"
log("Security EventIDs (all / attached to a process):")
log(pd.DataFrame({"all": ev[sec].eid.value_counts(), "attached": ev[sec & ev.guid.notna()].eid.value_counts()})
    .fillna(0).astype(int).sort_values("all", ascending=False).head(30).to_string())

ev.to_parquet(os.path.join(OUT, "events.parquet"), compression="zstd", index=False)
rec_df = pd.DataFrame(recs)
rec_df.drop(columns=["adversary_view"]).to_csv(os.path.join(OUT, "recordings.csv"), index=False)
log("saved events.parquet", os.path.getsize(os.path.join(OUT, "events.parquet")) / 1e6, "MB")

# --------------------------------------------------------------------------- labelling report
with open(os.path.join(OUT, "labelling_report.txt"), "w") as f:
    for r in recs:
        e = ev[ev.rec == r["rec"]]
        f.write("#" * 110 + f"\nREC {r['rec']} | {r['title']} | {r['techniques']} | events={len(e)}\n")
        f.write(f"path: {r['path']}\n")
        if len(e):
            f.write(f"time: {e.ts.min()} -> {e.ts.max()}\n")
            f.write("hosts: " + e.host.value_counts().to_string().replace("\n", ", ") + "\n")
        av = r["adversary_view"]
        f.write("--- adversary_view (first 2500 chars):\n" + av[:2500] + "\n")
        pc = e[e.eid.eq(1) & e.channel.eq(SYSMON)].sort_values("ts")
        f.write(f"--- process creations ({len(pc)}):\n")
        for _, x in pc.head(120).iterrows():
            f.write(f"  {x.ts} {x.host} pid={x.pid} guid={x.guid} | {x.parent_image} -> {x.image} | "
                    f"{str(x.cmdline)[:300]}\n")
        # pids named in the adversary view that exist in the data
        pids = set(re.findall(r"\b(\d{3,5})\b", av))
        hit = e[e.pid.isin(pids)].groupby(["host", "pid", "image"]).size().reset_index(name="n")
        if len(hit):
            f.write("--- processes whose PID appears in adversary_view:\n" + hit.head(30).to_string() + "\n")
        f.write("\n")
log("report written")
log("DONE")
