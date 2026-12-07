#!/bin/bash
# M15-T52 same-run A/B: b (main) against n (sends from loop timers left to the ring), alternating
# order each round, a fresh server per run. Server: http-bench, 4 io_uring event loops on CPUs 0-3.
# Load: h2load on CPUs 4-11. Scenarios:
#   async   GET /delay/10, 16,384 connections (HttpArena's `async`): every answer sent from a timer
#   plain   GET /plaintext, 4,096 connections: answers sent inside the callback (control)
# First, per build: system calls over 3 s of `async` (write, io_uring_enter).
# Output: scenario build round req/s server-CPU-us-per-request succeeded loadavg
W=/root/m15t52; O=$W/ab; rm -rf $O; mkdir -p $O
ROUNDS=${ROUNDS:-6} SECS=${SECS:-10}
exec 9>/root/bench.lock; flock 9
ulimit -n 200000
{ date -Is; uname -a; uptime; ps -eo pcpu,args --sort=-pcpu | head -6; } > $O/env.txt
HZ=$(getconf CLK_TCK)
cpu() { awk '{print $14+$15}' /proc/$1/stat; }
PORT=7800
start() { PORT=$((PORT+1)); U=http://127.0.0.1:$PORT
  taskset -c 0-3 $W/t$1/release/examples/http-bench 127.0.0.1:$PORT 4 uring > /dev/null 2>&1 & P=$!
  sleep 1
  taskset -c 4-11 h2load -D 1 -t 4 -c 64 --h1 $U/plaintext > /dev/null 2>&1; }
for b in b n; do
  start $b
  taskset -c 4-11 h2load -D 10 -t 8 -c 16384 --h1 $U/delay/10 > $O/sys-$b.h2load 2>&1 & L=$!
  sleep 4
  perf stat -e 'syscalls:sys_enter_write,syscalls:sys_enter_io_uring_enter,syscalls:sys_enter_sendto' -p $P -o $O/sys-$b.txt -- sleep 3 > /dev/null 2>&1
  wait $L; kill $P; wait $P 2>/dev/null
done
one() { # build scenario round
  local b=$1 sc=$2 r=$3 c path
  start $b
  case $sc in
    plain) c=4096; path=/plaintext;;
    async) c=16384; path=/delay/10;;
  esac
  local c0=$(cpu $P)
  local out=$(taskset -c 4-11 h2load -D $SECS -t 8 -c $c --h1 $U$path 2>&1)
  local c1=$(cpu $P)
  kill $P; wait $P 2>/dev/null
  local v=$(echo "$out" | awk '/^finished in/{for(i=1;i<=NF;i++) if($i=="req/s,") print int($(i-1))}' | head -1)
  local ok=$(echo "$out" | awk '/^requests:/{print $8}')
  local us=$(awk -v a=$c0 -v b=$c1 -v v=${v:-0} -v s=$SECS -v hz=$HZ 'BEGIN{ if (v>0) printf "%.4f", (b-a)*1e6/hz/(v*s); else print "NA"}')
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$sc" "$b" "$r" "${v:-FAILED}" "$us" "$ok" "$(cut -d' ' -f1 /proc/loadavg)" | tee -a $O/ab.tsv
  echo "$out" | tail -12 > $O/$sc-$b-$r.h2load
}
for r in $(seq $ROUNDS); do
  for sc in async plain; do
    if [ $((r % 2)) = 1 ]; then one b $sc $r; one n $sc $r; else one n $sc $r; one b $sc $r; fi
  done
done
echo done > $O/done
