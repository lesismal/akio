#!/bin/bash
# t18ab.sh: M13-T18 same-run A/B of HttpArena `baseline`: a (main be4786f4), b (addresses not read,
# a bound), c (addresses kept in the Session). Under quiet.sh run. Per run perf stat on the server's
# CPUs as in M13-T15 (bench/results/l2-misses-2026-12-07/tools/t15.sh).
O=/root/arena/perf/t18; rm -rf $O; mkdir -p $O
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
{ date -Is; uname -a; uptime; } > $O/env.txt
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 RUNS=1 DURATION=20s
C=0-3,8-11
running() { docker ps --format "{{.Image}}" | grep -qE "gcannon|wrk|zrk"; }
V=(akio-t18a akio-t18b akio-t18c)
for R in 1 2 3 4; do
  for i in 0 1 2; do
    FW=${V[$(( (i + R - 1) % 3 ))]}
    P=$O/$FW.r$R
    echo "$(date +%T) r$R $FW" >> $O/progress
    ./scripts/benchmark.sh $FW baseline > $P.log 2>&1 &
    B=$!
    for j in $(seq 1 600); do running && break; sleep 0.5; done
    sleep 3
    perf stat -C $C -x, -e cycles:u,instructions:u,cycles:k,instructions:k,l2_cache_req_stat.ic_dc_miss_in_l2:u,l2_cache_req_stat.ic_dc_miss_in_l2:k -- sleep 4 2> $P.stat1
    perf stat -C $C -x, -e l2_cache_req_stat.ic_fill_miss:u,l2_cache_req_stat.ls_rd_blk_c:u,l2_cache_req_stat.ic_fill_miss:k,l2_cache_req_stat.ls_rd_blk_c:k,ic_tag_hit_miss.instruction_cache_miss:u,l2_request_g1.l2_hw_pf:u -- sleep 4 2> $P.stat2
    running && echo still-loaded > $P.ok || echo LOAD-ENDED-EARLY > $P.ok
    wait $B
  done
done
echo done > $O/done
