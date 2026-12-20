#!/usr/bin/env bash
# Full pipeline on Kaggle in dependency order: 02 03 04 -> in parallel
# 05 06 | 07g (GPU) | 10 | 08 03r 04r | 08p 03p 04p -> 09.  Logs in logs_full/.
cd "$(dirname "$0")"
L=logs_full; mkdir -p $L
./run_chain.sh 02 03 04 > $L/a.txt 2>&1 || { echo "02-04 failed"; tail -5 $L/a.txt; exit 1; }
echo "02 03 04 done $(date +%T)"
./run_chain.sh 05 06 > $L/b.txt 2>&1 &
./run_chain.sh 07g > $L/g.txt 2>&1 &
./run_chain.sh 10 > $L/l.txt 2>&1 &
( ./run_chain.sh 08 03r 04r > $L/r.txt 2>&1 ) & P1=$!
sleep 20
( ./run_chain.sh 08p 03p 04p > $L/p.txt 2>&1 ) & P2=$!
wait $P1 $P2
./run_chain.sh 09 > $L/e.txt 2>&1
wait
echo "ALL DONE $(date +%T)"; grep -h "FAILED\|done" $L/*.txt
