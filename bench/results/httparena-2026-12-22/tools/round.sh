#!/bin/bash
# round.sh R: one round of the 2026-12-22 HttpArena rerun (run under quiet.sh run).
# Framework order rotated by R; each framework runs the profiles it subscribes to
# under the official gpu51 host profile (HOST_PROFILE=gpu51 -> results-hosts/gpu51/).
R=$1
FWS=(akio-steal akio-evloop akio-uring aegon viltrum ntex dusty actix fib)
L=/root/arena/logs/ha1222-r$R; rm -rf $L; mkdir -p $L
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock
flock -x 8; flock -x 7
{ date -Is; uname -a; echo "governor(cpu0..15): $(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | sort | uniq -c | tr "\n" " ")"
  ip link show lo | head -n 1
  sysctl net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_mem net.core.somaxconn
  free -h
  uptime; } > $L/env.txt
export HOST_PROFILE=gpu51
export SKIP_BUILD=true
export COOLDOWN_TEST=10
export COOLDOWN_RUN=5
n=${#FWS[@]}
for i in $(seq 0 $((n-1))); do
  fw=${FWS[$(( (i + R - 1) % n ))]}
  echo "$(date +%T) round $R $fw start" >> $L/progress
  ./scripts/benchmark.sh $fw > $L/r${R}_$fw.log 2>&1
  echo "$(date +%T) round $R $fw rc=$?" >> $L/progress
done
echo done > $L/done
