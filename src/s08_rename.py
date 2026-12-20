"""Stage 08 - rename perturbation of the RECORDED telemetry (robustness test, approved by the authors 2026-12-19).

No attack code is written or run: we only rewrite binary file names inside already-recorded log events, to measure
how detectors react when an attacker runs the same tool under another file name (the classic rule evasion that
motivates the proposal).

For every attack process in M (stage 04) that the attacker launched (not injected targets, not conhost.exe or
system service hosts), its image file name `name.exe` -> `<8 hex chars>.exe` (deterministic, crc32 of the name),
same folder. The new name replaces the old one, as a whole word (case-insensitive, also without '.exe'), in every
string field of every event that refers to that process: its own events (Image, SourceImage, PowerShell
ContextInfo host application, Security ProcessName ...), its creation event (Image, CommandLine, Security
NewProcessName), its children's creation events (ParentImage, ParentCommandLine) and process-access / remote-thread
events that target it (TargetImage). PE-header fields stay unchanged, as in a real rename:
OriginalFileName, Hashes, Description, Product, Company, FileVersion, IMPHASH.
Variant "pe" (kernel edr-08p-rename-pe) also sets OriginalFileName of the renamed process creation events to the
new name, as for a recompiled / re-branded tool; Description, Product, Company and Hashes still stay unchanged.

Output: events.parquet (renamed, same rows/order as stage 02), recordings.csv (copy), rename_map.csv.
Stage 03/04 code is then re-run on this file (kernels edr-03r-sigma, edr-04r-windows).
"""
import glob, json, os, re, shutil, zlib

import pandas as pd

VARIANT = "__VARIANT__"     # "" = file name only; "pe" = also the PE-header OriginalFileName (as a recompiled tool)
PE_TOO = VARIANT == "pe" or os.environ.get("RENAME_PE") == "1"
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else "./out08"
os.makedirs(OUT, exist_ok=True)
NOT_RENAMED = {"conhost.exe", "svchost.exe", "wmiprvse.exe", "scrcons.exe", "wsmprovhost.exe", "dllhost.exe",
               "taskmgr.exe", "services.exe", "lsass.exe", "explorer.exe", "winlogon.exe"}


def log(*a):
    print(*a, flush=True)


def find(name):
    c = glob.glob(f"/kaggle/input/**/{name}", recursive=True) + glob.glob(f"./out0*/{name}")
    log(name, "->", c)
    return c[0]


base = lambda p: re.split(r"[\\/]", str(p or ""))[-1]
ev = pd.read_parquet(find("events.parquet"))
mal = pd.read_csv(find("malicious_processes.csv"))
shutil.copy(find("recordings.csv"), os.path.join(OUT, "recordings.csv"))

mal["img"] = mal.image.map(lambda p: base(p).lower())
ren = mal[(mal.why != "remote_thread_target") & ~mal.img.isin(NOT_RENAMED) & mal.img.str.endswith(".exe")].copy()
ren["new"] = ren.img.map(lambda n: format(zlib.crc32(n.encode()), "08x") + ".exe")
ren[["rec", "guid", "why", "image", "img", "new"]].to_csv(os.path.join(OUT, "rename_map.csv"), index=False)
log("attack processes:", len(mal), "| renamed:", len(ren), "| not renamed:", len(mal) - len(ren))
log(ren.img.value_counts().head(25).to_string())
RMAP = {(r, g): (o, n) for r, g, o, n in zip(ren.rec, ren.guid, ren.img, ren.new)}


def pattern(old):
    stem = re.escape(old[:-4])
    return re.compile(r"(?<![\w.-])" + stem + r"(\.exe)?(?![\w-])", re.I)


PAT = {o: pattern(o) for o in set(ren.img)}


def rewrite(text, olds):   # PE-header fields (OriginalFileName, Hashes, ...) are never passed in here
    for o, n in olds:
        text = PAT[o].sub(n, text)
    return text


# Field-specific rewriting: which raw fields describe the process an event refers to, by role.
ACTOR_FIELDS = {"Image", "SourceImage", "CommandLine", "ContextInfo", "ProcessName", "Application", "CallerProcessName"}
ACTOR_FIELDS_4688 = {"ParentProcessName"}          # Security 4688 is attached to the CREATOR process
PARENT_FIELDS = {"ParentImage", "ParentCommandLine"}
TARGET_FIELDS = {"TargetImage"}
COLS = {"actor": ["image", "cmdline", "target"], "parent": ["parent_image", "parent_cmdline"], "target": ["target"]}

refs = {}       # event index -> list of (role, old, new)
for role, col in [("actor", "guid"), ("parent", "parent_guid"), ("target", "target_guid")]:
    for i, (r, g) in enumerate(zip(ev.rec, ev[col])):
        if g is not None and (r, g) in RMAP:
            refs.setdefault(i, []).append((role,) + RMAP[(r, g)])
log("events touched:", len(refs))

# work on plain lists (setting DataFrame cells one by one is far too slow), write columns back once
L = {c: ev[c].tolist() for c in ["raw", "image", "cmdline", "target", "parent_image", "parent_cmdline"]}
cat_l, eid_l = ev.category.tolist(), ev.eid.tolist()
changed = 0
for i, items in refs.items():
    raw = json.loads(L["raw"][i])
    is4688 = cat_l[i] == "security" and int(eid_l[i]) == 4688
    new_raw = dict(raw)
    for role, o, n in items:
        fields = (ACTOR_FIELDS_4688 if is4688 else ACTOR_FIELDS) if role == "actor" else \
            PARENT_FIELDS if role == "parent" else TARGET_FIELDS
        for k in fields:
            if isinstance(new_raw.get(k), str):
                new_raw[k] = rewrite(new_raw[k], [(o, n)])
        if PE_TOO and role == "actor" and cat_l[i] == "process_creation" and new_raw.get("OriginalFileName"):
            new_raw["OriginalFileName"] = n            # Description/Product/Company/Hashes stay unchanged
        cols = ["image"] if (role == "actor" and is4688) else COLS[role]
        if role == "actor" and cat_l[i] in ("process_access", "create_remote_thread"):
            cols = ["image"]                       # their `target` column is the TARGET process
        for c in cols:
            if isinstance(L[c][i], str):
                L[c][i] = rewrite(L[c][i], [(o, n)])
    if new_raw != raw:
        changed += 1
        L["raw"][i] = json.dumps(new_raw, default=str)
for c, v in L.items():
    ev[c] = v
log("variant:", VARIANT or "name-only", "| PE OriginalFileName changed too:", PE_TOO)
log("events whose raw fields changed:", changed)

# show a few before/after examples (creation events of renamed processes)
ex = [i for i, o in refs.items() if ev.at[i, "category"] == "process_creation"][:8]
for i in ex:
    log("  ", ev.at[i, "image"], "|", str(ev.at[i, "cmdline"])[:140])
ev.to_parquet(os.path.join(OUT, "events.parquet"), compression="zstd", index=False)
log("DONE")
