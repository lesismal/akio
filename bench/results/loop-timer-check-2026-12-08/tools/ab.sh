#!/bin/bash
# M15-T51 same-run A/B: b (main) against n (in-batch timer check off), alternating order each
# round, a fresh server per run. Server: http-bench, 4 event loops on CPUs 0-3. Load: h2load on
# CPUs 4-11. Scenarios (backend in the name):
#   plain   GET /plaintext, 4,096 connections: large poll batches, no loop timers (the check is
#           a thread-local test)
#   pend    as plain, plus 512 connections parked on GET /delay/600000 (h2load on CPUs 12-13):
#           512 loop timers pending, none due, so every check reads the clock and advances the wheel
#   async   GET /delay/10, 16,384 connections (HttpArena's `async`): timers due within batches
# Output: scenario build round req/s server-CPU-us-per-request succeeded loadavg
W=/root/m15t51; O=$W/${OUT:-ab}; rm -rf $O; mkdir -p $O
ROUNDS=${ROUNDS:-6} SECS=${SECS:-10}
exec 9>/root/bench.lock; flock 9
ulimit -n 200000
{ date -Is; uname -a; uptime; ps -eo pcpu,args --sort=-pcpu | head -6; } > $O/env.txt
HZ=$(getconf CLK_TCK)
cpu() { awk '{print $14+$15}' /proc/$1/stat; }
PORT=7700
one() { # build scenario round
  local b=$1 sc=$2 r=$3 be=${2#*-} kind=${2%-*} c path PK=
  # The host's ephemeral ports span 1024-65535: a leftover client socket can hold the port, so
  # a server that did not come up is started again on the next one.
  local P
  while :; do
    PORT=$((PORT+1))
    taskset -c 0-3 $W/t$b/release/examples/http-bench 127.0.0.1:$PORT 4 $be > /dev/null 2>&1 & P=$!
    sleep 1
    kill -0 $P 2>/dev/null && ss -ltn "sport = :$PORT" | grep -q LISTEN && break
    kill $P 2>/dev/null; wait $P 2>/dev/null
  done
  local U=http://127.0.0.1:$PORT
  taskset -c 4-11 h2load -D 1 -t 4 -c 64 --h1 $U/plaintext > /dev/null 2>&1
  case $kind in
    plain) c=4096; path=/plaintext;;
    pend)  c=4096; path=/plaintext
           taskset -c 12-13 h2load -t 1 -c 512 -n 512 --h1 $U/delay/600000 > /dev/null 2>&1 & PK=$!
           sleep 1;;
    async) c=16384; path=/delay/10;;
  esac
  local c0=$(cpu $P)
  local out=$(taskset -c 4-11 h2load -D $SECS -t 8 -c $c --h1 $U$path 2>&1)
  local c1=$(cpu $P)
  [ -n "$PK" ] && { kill $PK; wait $PK 2>/dev/null; }
  kill $P; wait $P 2>/dev/null
  sleep 2
  local v=$(echo "$out" | awk '/^finished in/{for(i=1;i<=NF;i++) if($i=="req/s,") print int($(i-1))}' | head -1)
  local ok=$(echo "$out" | awk '/^requests:/{print $8}')
  local us=$(awk -v a=$c0 -v b=$c1 -v v=${v:-0} -v s=$SECS -v hz=$HZ 'BEGIN{ if (v>0) printf "%.4f", (b-a)*1e6/hz/(v*s); else print "NA"}')
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$sc" "$b" "$r" "${v:-FAILED}" "$us" "$ok" "$(cut -d' ' -f1 /proc/loadavg)" | tee -a $O/ab.tsv
  echo "$out" | tail -12 > $O/$sc-$b-$r.h2load
}
FIRST=${FIRST:-1}
for r in $(seq $FIRST $((FIRST + ROUNDS - 1))); do
  for sc in ${SCENARIOS:-plain-epoll pend-epoll async-epoll pend-uring async-uring}; do
    if [ $((r % 2)) = 1 ]; then one b $sc $r; one n $sc $r; else one n $sc $r; one b $sc $r; fi
  done
done
echo done > $O/done
