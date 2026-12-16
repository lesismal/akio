#!/bin/bash
# M15-T41 outer loop (detached): opens quiet.sh windows until ALLDONE or STOP, so a killed
# driver/window resumes from the rows already in <out>/rows.tsv.
O=$1
W=${W:-/root/m15t41}
n=0
while [ ! -f "$O/ALLDONE" ] && [ ! -f "$O/STOP" ]; do
    n=$((n + 1))
    if [ "$n" -gt 15 ]; then echo "[$(date +%T)] 15 windows, giving up" >> "$O/run.log"; break; fi
    echo "[$(date +%T)] window $n" >> "$O/run.log"
    /root/akio-bench/quiet.sh run bash -c "cd $W && bash tools/window.sh $O" >> "$O/run.log" 2>&1 || true
    sleep 2
done
echo "[$(date +%T)] GO-DONE" >> "$O/run.log"
