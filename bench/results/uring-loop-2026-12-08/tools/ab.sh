#!/bin/bash
# M15-T01 same-run A/B of the io_uring loop: base (main) against new, alternating order each
# round. Server on CPUs 0-3 (4 io_uring loops), load on 4-11. req/s and server CPU-µs/request.
O=/root/m15t01/ab; rm -rf $O; mkdir -p $O
ROUNDS=${ROUNDS:-6} SECS=${SECS:-10}
exec 9>/root/bench.lock; flock 9
{ date -Is; uname -a; uptime; ps -eo pcpu,args --sort=-pcpu | head -6; } > $O/env.txt
HZ=$(getconf CLK_TCK)
cpu() { awk '{print $14+$15}' /proc/$1/stat; }
PORT=7600
one() { # build scenario round
  local b=$1 sc=$2 r=$3 s l
  local D=/root/m15t01/t$b/release
  PORT=$((PORT+1))
  case $sc in
    echo64x64)  s="$D/examples/bench-server tcp 127.0.0.1:$PORT 4 uring echo"; l="$D/echo-bench 127.0.0.1:$PORT 64 64 $SECS 8 tcp";;
    echo64x256) s="$D/examples/bench-server tcp 127.0.0.1:$PORT 4 uring echo"; l="$D/echo-bench 127.0.0.1:$PORT 256 64 $SECS 8 tcp";;
    plain)      s="$D/examples/http-bench 127.0.0.1:$PORT 4 uring"; l="h2load -D $SECS -t 8 --h1 -c 256 http://127.0.0.1:$PORT/plaintext";;
    pipe)       s="$D/examples/http-bench 127.0.0.1:$PORT 4 uring"; l="h2load -D $SECS -t 8 --h1 -c 256 -m 16 http://127.0.0.1:$PORT/plaintext";;
  esac
  taskset -c 0-3 $s > /dev/null 2>&1 & local P=$!
  sleep 1
  case $sc in echo*) taskset -c 4-11 $D/echo-bench 127.0.0.1:$PORT 16 64 1 4 tcp >/dev/null 2>&1;; *) taskset -c 4-11 h2load -D 1 -t 2 -c 16 --h1 http://127.0.0.1:$PORT/plaintext >/dev/null 2>&1;; esac
  local c0=$(cpu $P)
  local out=$(taskset -c 4-11 $l 2>&1)
  local c1=$(cpu $P)
  kill $P; wait $P 2>/dev/null
  local v=$(echo "$out" | awk '/req\/s/ && /mode=/{for(i=1;i<=NF;i++) if($i=="req/s") print int($(i-1))} /^finished in/{for(i=1;i<=NF;i++) if($i=="req/s,") print int($(i-1))}' | head -1)
  local us=$(awk -v a=$c0 -v b=$c1 -v v=${v:-0} -v s=$SECS -v hz=$HZ 'BEGIN{ if (v>0) printf "%.4f", (b-a)*1e6/hz/(v*s); else print "NA"}')
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$sc" "$b" "$r" "${v:-FAILED}" "$us" "$(cut -d' ' -f1 /proc/loadavg)" | tee -a $O/ab.tsv
}
for r in $(seq $ROUNDS); do
  for sc in echo64x64 echo64x256 plain pipe; do
    if [ $((r % 2)) = 1 ]; then one b $sc $r; one n $sc $r; else one n $sc $r; one b $sc $r; fi
  done
done
echo done > $O/done
