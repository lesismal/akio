#!/bin/bash
O=$1; W=${W:-/root/m15t43}; n=0
while [ ! -f "$O/ALLDONE" ] && [ ! -f "$O/STOP" ]; do
    n=$((n + 1)); [ "$n" -gt 15 ] && break
    echo "[$(date +%T)] window $n" >> "$O/run.log"
    /root/akio-bench/quiet.sh run bash -c "cd $W && bash tools/window.sh $O" >> "$O/run.log" 2>&1 || true
    sleep 2
done
echo "[$(date +%T)] GO-DONE" >> "$O/run.log"
