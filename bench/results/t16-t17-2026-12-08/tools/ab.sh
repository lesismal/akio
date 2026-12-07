#!/bin/bash
# ab.sh: M13-T16/T17 same-run A/B of HttpArena `baseline`: the four akio builds and viltrum, three rounds
# in rotated order, with the per-request counters of M13-T15 on the server's CPUs. Under quiet.sh run.
O=/root/arena/t20/ab; rm -rf $O; mkdir -p $O
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
{ date -Is; uname -a; uptime; ps -eo pcpu,args --sort=-pcpu | head -5; } > $O/env.txt
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 RUNS=1 DURATION=20s
C=0-3,8-11
running() { docker ps --format "{{.Image}}" | grep -qE "gcannon|wrk|zrk"; }
V=(akio-t20-old-plain akio-t20-new-plain akio-t20-old-pgo akio-t20-new-pgo viltrum)
for R in 1 2 3; do
  for i in 0 1 2 3 4; do
    FW=${V[$(( (i + 2*R - 2) % 5 ))]}
    P=$O/$FW.r$R
    echo "$(date +%T) r$R $FW" >> $O/progress
    ./scripts/benchmark.sh $FW baseline > $P.log 2>&1 &
    B=$!
    for j in $(seq 1 600); do running && break; sleep 0.5; done
    sleep 3
    perf stat -C $C -x, -e cycles:u,instructions:u,cycles:k,instructions:k,l2_cache_req_stat.ic_dc_miss_in_l2:u,l2_cache_req_stat.ic_dc_miss_in_l2:k -- sleep 4 2> $P.stat1
    perf stat -C $C -x, -e l2_cache_req_stat.ic_fill_miss:u,l2_cache_req_stat.ls_rd_blk_c:u,l2_cache_req_stat.ic_fill_miss:k,l2_cache_req_stat.ls_rd_blk_c:k,ic_tag_hit_miss.instruction_cache_miss:u,l2_request_g1.l2_hw_pf:u -- sleep 4 2> $P.stat2
    running && echo still-loaded > $P.ok || echo LOAD-ENDED-EARLY > $P.ok
    { uptime; ps -eo pcpu,psr,args --sort=-pcpu | head -6; } > $P.host
    wait $B
  done
done
echo done > $O/done
