#!/usr/bin/env bash
# usage: ./run_chain.sh 02 03 04 05   -> push each stage, wait until done, download outputs
set -uo pipefail
cd "$(dirname "$0")"
declare -A DIR=( [02]=02_parse [03]=03_sigma [04]=04_windows [05]=05_models [06]=06_events [08]=08_rename [03r]=03r_sigma [04r]=04r_windows [09]=09_rename_eval [08p]=08p_rename_pe [03p]=03p_sigma [04p]=04p_windows [07g]=07g_neural_gpu [10]=10_learning_curve )
declare -A SRC=( [02]=s02_parse.py [03]=s03_sigma.py [04]=s04_windows.py [05]=s05_models.py [06]=s06_events.py [08]=s08_rename.py [03r]=s03_sigma.py [04r]=s04_windows.py [09]=s09_rename_eval.py [08p]=s08_rename.py [03p]=s03_sigma.py [04p]=s04_windows.py [07g]=s07_neural.py [10]=s10_learning_curve.py )
declare -A SLUG=( [02]=edr-02-parse [03]=edr-03-sigma [04]=edr-04-windows [05]=edr-05-models [06]=edr-06-events [08]=edr-08-rename [03r]=edr-03r-sigma [04r]=edr-04r-windows [09]=edr-09-rename-eval [08p]=edr-08p-rename-pe [03p]=edr-03p-sigma [04p]=edr-04p-windows [07g]=edr-07g-neural-gpu [10]=edr-10-learning-curve )
# A stage written as "attach:03" does not push; it waits for the already-running kernel. A push that is refused
# (e.g. too many concurrent sessions) stops the chain instead of silently downloading an older version.
for st in "$@"; do
  if [[ $st == attach:* ]]; then
    st=${st#attach:}
  else
    for try in 1 2 3 4 5 6 7 8 9 10 11 12; do
      out=$(./push.sh "${DIR[$st]}" "${SRC[$st]}" 2>&1 | tail -1); echo "$out"
      echo "$out" | grep -q "successfully pushed" && break
      echo "push refused, retry in 5 min"; sleep 300
    done
    echo "$out" | grep -q "successfully pushed" || { echo "STAGE $st FAILED (push)"; exit 1; }
  fi
  sleep 30
  while true; do
    s=$(.venv/bin/kaggle kernels status "altuntarverdiyev/${SLUG[$st]}" 2>&1)
    echo "$(date +%T) $s"
    echo "$s" | grep -qE 'COMPLETE' && break
    echo "$s" | grep -qE 'ERROR|CANCEL' && { echo "STAGE $st FAILED"; exit 1; }
    sleep 20
  done
  mkdir -p "outputs/${DIR[$st]}"
  .venv/bin/kaggle kernels output "altuntarverdiyev/${SLUG[$st]}" -p "outputs/${DIR[$st]}" -o >/dev/null 2>&1
  python3 -c "
import json,sys
d=json.load(open('outputs/${DIR[$st]}/${SLUG[$st]}.log'))
open('outputs/${DIR[$st]}/log.txt','w').write(''.join(x.get('data','') for x in d))"
  echo "stage $st done"
done
