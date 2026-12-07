#!/bin/bash
# t15b.sh: M13-T15, dense IBS samples of HttpArena `baseline` (akio-t15 against viltrum). Under quiet.sh run.
O=/root/arena/perf/t15b; rm -rf $O; mkdir -p $O
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
{ date -Is; uname -a; uptime; } > $O/env.txt
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 RUNS=1 DURATION=20s
C=0-3,8-11
running() { docker ps --format "{{.Image}}" | grep -qE "gcannon|wrk|zrk"; }
for R in 1 2; do
  if [ $R = 1 ]; then FWS="akio-t15 viltrum"; else FWS="viltrum akio-t15"; fi
  for FW in $FWS; do
    P=$O/$FW.r$R
    echo "$(date +%T) r$R $FW" >> $O/progress
    ./scripts/benchmark.sh $FW baseline > $P.log 2>&1 &
    B=$!
    for i in $(seq 1 600); do running && break; sleep 0.5; done
    sleep 3
    perf record -q -C $C -e ibs_op// -c 100003 -d -o $P.ibsop.data -- sleep 5 2>/dev/null
    perf record -q -C $C -e ibs_fetch// -c 50003 -R -o $P.ibsfetch.data -- sleep 4 2>/dev/null
    running && echo still-loaded > $P.ok || echo LOAD-ENDED-EARLY > $P.ok
    wait $B
  done
done
echo done > $O/done
