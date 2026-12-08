#!/bin/bash
# ab.sh: M13-T23 same-run A/B: plain, pgo-base, pgo-mix and pgo-mixeq on every profile of
# /root/arena/t23/measure, three rounds; within a round each profile runs all four builds back to
# back, in an order rotated by round and profile. Under quiet.sh run.
T=/root/arena/t23; O=$T/ab; rm -rf $O; mkdir -p $O
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
{ date -Is; uname -a; uptime; ps -eo pcpu,args --sort=-pcpu | head -5; } > $O/env.txt
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 RUNS=1 DURATION=10s
V=(plain pgo-base pgo-mix pgo-mixeq)
k=0
for R in 1 2 3; do
  for p in $(cat $T/measure); do
    for i in 0 1 2 3; do
      v=${V[$(( (i + k) % 4 ))]}
      P=$O/$p.$v.r$R
      echo "$(date +%T) r$R $p $v" >> $O/progress
      timeout 900 ./scripts/benchmark.sh akio-t23-$v $p > $P.log 2>&1
      { uptime; ps -eo pcpu,psr,args --sort=-pcpu | head -6; } > $P.host
    done
    k=$((k + 1))
  done
done
echo done > $O/done
