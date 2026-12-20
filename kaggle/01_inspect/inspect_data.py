"""Stage 01 - inspect raw data and tooling (no parsing decisions yet).

Prints raw events / keys from a few OTRF Security-Datasets recordings and a few
Splunk attack_data Sysmon logs, pins a SigmaHQ commit, and checks that pySigma can
convert Sigma rules to SQLite queries. Writes a small JSON summary to /kaggle/working.
"""
import collections, io, json, os, subprocess, sys, tarfile, time, urllib.request, zipfile

OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out"
os.makedirs(OUT, exist_ok=True)
summary = {}


def sh(cmd, check=True):
    print("$", cmd, flush=True)
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    print(r.stdout[-3000:], r.stderr[-3000:], flush=True)
    if check and r.returncode != 0:
        raise RuntimeError(cmd)
    return r.stdout


def get(url, timeout=120):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read()


def section(t):
    print("\n" + "=" * 100 + "\n" + t + "\n" + "=" * 100, flush=True)


# ---------------------------------------------------------------- environment
section("ENVIRONMENT")
print(sys.version)
sh("nproc; free -g; df -h /kaggle/working /tmp 2>/dev/null | cat", check=False)
sh(f"{sys.executable} -m pip install -q pysigma pysigma-backend-sqlite pyyaml", check=False)
sh(f"{sys.executable} -m pip list 2>/dev/null | grep -i -E 'sigma|lightgbm|xgboost|pyarrow|pandas|scikit|yaml'", check=False)
import yaml  # noqa: E402

# ---------------------------------------------------------------- OTRF metadata
section("OTRF Security-Datasets: metadata")
t0 = time.time()
sh("cd /tmp && rm -rf otrf && git clone -q --depth 1 --filter=blob:none --sparse "
   "https://github.com/OTRF/Security-Datasets.git otrf && cd otrf && "
   "git sparse-checkout set datasets/atomic/_metadata && git rev-parse HEAD")
otrf_commit = sh("cd /tmp/otrf && git rev-parse HEAD").strip()
summary["otrf_commit"] = otrf_commit
meta_dir = "/tmp/otrf/datasets/atomic/_metadata"
metas = []
for fn in sorted(os.listdir(meta_dir)):
    if not fn.startswith("SDWIN"):
        continue
    m = yaml.safe_load(open(os.path.join(meta_dir, fn)))
    host_links = [f["link"] for f in (m.get("files") or []) if "/host/" in f.get("link", "")]
    techs = [a.get("technique", "") + ("." + str(a["sub-technique"]) if a.get("sub-technique") else "")
             for a in (m.get("attack_mappings") or [])]
    tools = [t.get("name") for t in ((m.get("simulation") or {}).get("tools") or []) if isinstance(t, dict)]
    metas.append(dict(id=m["id"], title=m.get("title"), techniques=techs, host_links=host_links,
                      tools=tools, has_adv_view=bool((m.get("simulation") or {}).get("adversary_view"))))
print("SDWIN metadata files:", len(metas), "| with host links:", sum(bool(m["host_links"]) for m in metas))
for m in metas[:100]:
    print(m["id"], "|", m["title"], "|", m["techniques"], "|", m["tools"], "| n_host_files=", len(m["host_links"]),
          "| adv_view=", m["has_adv_view"])
summary["otrf_metadata"] = metas
print("metadata time %.1fs" % (time.time() - t0))


# ---------------------------------------------------------------- OTRF raw events
def read_archive(blob, name):
    """Return list of text lines from a .zip or .tar.gz holding one JSON-lines file."""
    lines = []
    if name.endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(blob))
        for n in z.namelist():
            print("   member:", n, z.getinfo(n).file_size)
            if n.endswith("/"):
                continue
            lines += z.read(n).decode("utf-8", "replace").splitlines()
    else:
        t = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
        for mem in t.getmembers():
            print("   member:", mem.name, mem.size)
            if mem.isfile():
                lines += t.extractfile(mem).read().decode("utf-8", "replace").splitlines()
    return lines


section("OTRF Security-Datasets: raw events of a few recordings")
picks = [m for m in metas if m["host_links"]]
picks = [picks[0], picks[len(picks) // 3], picks[2 * len(picks) // 3], picks[-1]]
otrf_inspect = {}
for m in picks:
    link = m["host_links"][0]
    print("\n---", m["id"], m["title"], link)
    try:
        blob = get(link)
    except Exception as e:
        print("   DOWNLOAD FAILED", e)
        continue
    print("   bytes:", len(blob))
    lines = read_archive(blob, link)
    evs = []
    for ln in lines:
        ln = ln.strip()
        if ln:
            try:
                evs.append(json.loads(ln))
            except Exception:
                pass
    print("   lines:", len(lines), "json events:", len(evs))
    key_counter = collections.Counter(k for e in evs for k in e.keys())
    print("   top keys:", key_counter.most_common(80))
    chan = collections.Counter((e.get("Channel") or e.get("channel") or e.get("log_name") or "?",
                                e.get("EventID") or e.get("event_id") or "?") for e in evs)
    print("   (channel, eventid) counts:", chan.most_common(40))
    hosts = collections.Counter(e.get("Hostname") or e.get("host_name") or e.get("Computer") or "?" for e in evs)
    print("   hosts:", hosts.most_common(10))
    sysmon1 = [e for e in evs if str(e.get("EventID")) == "1" and "Sysmon" in str(e.get("Channel", ""))]
    for e in sysmon1[:2]:
        print("   SAMPLE Sysmon EID1:", json.dumps(e, default=str)[:4000])
    other = [e for e in evs if "Sysmon" in str(e.get("Channel", "")) and str(e.get("EventID")) in ("3", "11", "13", "7", "10")]
    seen = set()
    for e in other:
        if e.get("EventID") in seen:
            continue
        seen.add(e.get("EventID"))
        print("   SAMPLE Sysmon EID%s:" % e.get("EventID"), json.dumps(e, default=str)[:2500])
    if not sysmon1 and evs:
        print("   SAMPLE first event:", json.dumps(evs[0], default=str)[:3000])
    ts = sorted(str(e.get("@timestamp") or e.get("TimeCreated") or e.get("EventTime") or "") for e in evs)
    print("   time range:", ts[:1], ts[-1:])
    otrf_inspect[m["id"]] = dict(n_events=len(evs), keys=key_counter.most_common(150),
                                 channels=[[str(k), v] for k, v in chan.most_common(60)])
summary["otrf_inspect"] = otrf_inspect

# ---------------------------------------------------------------- Splunk attack_data
section("Splunk attack_data: layout + raw lines")
sh("cd /tmp && rm -rf splunk && GIT_LFS_SKIP_SMUDGE=1 git clone -q --depth 1 --filter=blob:none --no-checkout "
   "https://github.com/splunk/attack_data.git splunk")
splunk_commit = sh("cd /tmp/splunk && git rev-parse HEAD").strip()
summary["splunk_commit"] = splunk_commit
files = sh("cd /tmp/splunk && git ls-tree -r --name-only HEAD").split("\n")
sysmon_files = [f for f in files if f.startswith("datasets/attack_techniques/") and f.endswith(".log") and "sysmon" in f.lower()]
print("sysmon logs under attack_techniques:", len(sysmon_files))
summary["splunk_sysmon_files"] = sysmon_files
for f in [x for x in sysmon_files if "T1059.001/atomic_red_team/windows-sysmon.log" in x][:1] + sysmon_files[:1]:
    for base in ["https://media.githubusercontent.com/media/splunk/attack_data/master/",
                 "https://raw.githubusercontent.com/splunk/attack_data/master/"]:
        try:
            blob = get(base + f)
        except Exception as e:
            print("  fail", base, e)
            continue
        txt = blob.decode("utf-8", "replace")
        print("\n---", base + f, "bytes:", len(blob))
        print(txt[:3000])
        print("   n lines:", txt.count("\n"))
        break
ymls = [f for f in files if "T1059.001/atomic_red_team/" in f and f.endswith(".yml")]
for y in ymls[:1]:
    print("\n--- yml", y)
    print(get("https://raw.githubusercontent.com/splunk/attack_data/master/" + y).decode()[:2500])

# ---------------------------------------------------------------- SigmaHQ + pySigma
section("SigmaHQ + pySigma sqlite conversion test")
sh("cd /tmp && rm -rf sigma && git clone -q --depth 1 https://github.com/SigmaHQ/sigma.git sigma")
sigma_commit = sh("cd /tmp/sigma && git rev-parse HEAD && git log -1 --format=%cd").split()[0]
summary["sigma_commit"] = sigma_commit
sh("ls /tmp/sigma/rules/windows | cat; for d in /tmp/sigma/rules/windows/*; do echo $d $(find $d -name '*.yml' | wc -l); done")
try:
    from sigma.collection import SigmaCollection
    from sigma.backends.sqlite import sqliteBackend
    import glob
    backend = sqliteBackend()
    ok = fail = 0
    errs = collections.Counter()
    examples = []
    for p in sorted(glob.glob("/tmp/sigma/rules/windows/process_creation/*.yml"))[:400]:
        try:
            q = backend.convert(SigmaCollection.from_yaml(open(p).read()))
            ok += 1
            if len(examples) < 3:
                examples.append((p, q))
        except Exception as e:
            fail += 1
            errs[type(e).__name__ + ": " + str(e)[:80]] += 1
    print("process_creation (first 400): ok", ok, "fail", fail)
    print("top errors:", errs.most_common(8))
    for p, q in examples:
        print(p, "\n  ", q)
    summary["pysigma_test"] = dict(ok=ok, fail=fail, errors=errs.most_common(8))
except Exception as e:
    print("pySigma test failed:", repr(e))
    summary["pysigma_test"] = repr(e)

json.dump(summary, open(os.path.join(OUT, "inspect_summary.json"), "w"), indent=1, default=str)
print("\nDONE. commits:", otrf_commit, splunk_commit, sigma_commit)
