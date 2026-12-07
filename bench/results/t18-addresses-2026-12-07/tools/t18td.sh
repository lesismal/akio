#!/bin/bash
# t18td.sh: M13-T18, Zen 4 pipeline breakdown (PipelineL1/L2) of HttpArena `baseline`, akio (main)
# against viltrum, user space only and all. Under quiet.sh run.
O=/root/arena/perf/t18td; rm -rf $O; mkdir -p $O
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
{ date -Is; uname -a; uptime; } > $O/env.txt
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 RUNS=1 DURATION=20s
C=0-3,8-11
running() { docker ps --format "{{.Image}}" | grep -qE "gcannon|wrk|zrk"; }
for R in 1 2; do
  if [ $R = 1 ]; then FWS="akio-t18a viltrum"; else FWS="viltrum akio-t18a"; fi
  for FW in $FWS; do
    P=$O/$FW.r$R
    echo "$(date +%T) r$R $FW" >> $O/progress
    ./scripts/benchmark.sh $FW baseline > $P.log 2>&1 &
    B=$!
    for j in $(seq 1 600); do running && break; sleep 0.5; done
    sleep 3
    perf stat -C $C --all-user -M PipelineL1,PipelineL2 -- sleep 6 2> $P.user
    perf stat -C $C -M PipelineL1,PipelineL2 -- sleep 6 2> $P.all
    running && echo still-loaded > $P.ok || echo LOAD-ENDED-EARLY > $P.ok
    wait $B
  done
done
echo done > $O/done
