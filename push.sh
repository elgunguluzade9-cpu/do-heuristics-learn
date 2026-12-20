#!/usr/bin/env bash
# usage: ./push.sh 02_parse s02_parse.py   -> copies src/<file> into kaggle/<dir>/ and pushes
# The placeholder __MANUAL_SEEDS_YAML__ is replaced by the content of src/manual_seeds.yaml.
set -euo pipefail
cd "$(dirname "$0")"
python3 - "$1" "$2" <<'PY'
import sys
d, f = sys.argv[1], sys.argv[2]
s = open(f"src/{f}").read()
if "__MANUAL_SEEDS_YAML__" in s:
    y = open("src/manual_seeds.yaml").read()
    assert '"""' not in y
    s = s.replace("__MANUAL_SEEDS_YAML__", y)
import os
v = open(f"kaggle/{d}/variant.txt").read().strip() if os.path.exists(f"kaggle/{d}/variant.txt") else ""
s = s.replace("__VARIANT__", v)          # e.g. 08p_rename_pe uses s08_rename.py with variant 'pe'
open(f"kaggle/{d}/{f}", "w").write(s)
PY
python3 -m py_compile "kaggle/$1/$2"
.venv/bin/kaggle kernels push -p "kaggle/$1"
