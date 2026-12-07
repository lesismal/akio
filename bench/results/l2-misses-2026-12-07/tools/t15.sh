#!/bin/bash
# t15.sh: M13-T15, where the L2 misses are in HttpArena `baseline` (akio-t15 against viltrum).
# Run under quiet.sh run. Per framework and round, one `baseline` run (4096 connections, 30 s) with,
# on the server's CPUs while the load runs: two perf stat passes (cycles, instructions and the L2
# misses split into instruction fills and data reads, user and kernel), perf record on the two L2
# miss events (user), and on round 1 IBS op (data addresses, data source) and IBS fetch samples.
O=/root/arena/perf/t15; rm -rf $O; mkdir -p $O
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
{ date -Is; uname -a; uptime; } > $O/env.txt
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 RUNS=1 DURATION=30s
C=0-3,8-11
running() { docker ps --format "{{.Image}}" | grep -qE "gcannon|wrk|zrk"; }
for R in 1 2 3; do
  if [ $((R % 2)) = 1 ]; then FWS="akio-t15 viltrum"; else FWS="viltrum akio-t15"; fi
  for FW in $FWS; do
    P=$O/$FW.r$R
    echo "$(date +%T) r$R $FW" >> $O/progress
    ./scripts/benchmark.sh $FW baseline > $P.log 2>&1 &
    B=$!
    for i in $(seq 1 600); do running && break; sleep 0.5; done
    sleep 3
    perf stat -C $C -x, -e cycles:u,instructions:u,cycles:k,instructions:k,l2_cache_req_stat.ic_dc_miss_in_l2:u,l2_cache_req_stat.ic_dc_miss_in_l2:k -- sleep 4 2> $P.stat1
    perf stat -C $C -x, -e l2_cache_req_stat.ic_fill_miss:u,l2_cache_req_stat.ls_rd_blk_c:u,l2_cache_req_stat.ic_fill_miss:k,l2_cache_req_stat.ls_rd_blk_c:k,ic_tag_hit_miss.instruction_cache_miss:u,l2_request_g1.l2_hw_pf:u -- sleep 4 2> $P.stat2
    perf record -q -C $C -e l2_cache_req_stat.ic_fill_miss:u -e l2_cache_req_stat.ls_rd_blk_c:u -c 2003 -o $P.l2.data -- sleep 4 2>/dev/null
    if [ $R = 1 ]; then
      perf record -q -C $C -e ibs_op// -c 1000003 -d -R -o $P.ibsop.data -- sleep 3 2>/dev/null
      perf record -q -C $C -e ibs_fetch// -c 200003 -R -o $P.ibsfetch.data -- sleep 3 2>/dev/null
    fi
    running && echo still-loaded > $P.ok || echo LOAD-ENDED-EARLY > $P.ok
    wait $B
  done
done
echo done > $O/done
