#!/bin/bash
# M15-T01 profile of the io_uring loop: echo and HTTP/1, perf record on the server's CPUs.
B=${B:-/root/m15t01/tb/release}
O=${O:-/root/m15t01/prof}; rm -rf $O; mkdir -p $O
exec 9>/root/bench.lock; flock 9
{ date -Is; uname -a; uptime; } > $O/env.txt
run() { # name servercmd loadcmd
  local n=$1 s=$2 l=$3
  taskset -c 0-3 $s >/dev/null 2>&1 & local P=$!
  sleep 1
  taskset -c 4-11 bash -c "$l" > $O/$n.load 2>&1 & local L=$!
  sleep 3
  perf record -F 2999 -g -C 0-3 -o $O/$n.data -- sleep 6 2> /dev/null
  perf stat -C 0-3 -x, -e cycles:u,instructions:u,cycles:k,instructions:k -- sleep 3 2> $O/$n.stat
  wait $L; kill $P; wait $P 2>/dev/null
  perf report -i $O/$n.data --no-children --percent-limit 0.4 --stdio -g none --sort sym 2>/dev/null | grep -v '^#' | grep -v '^$' | head -70 > $O/$n.top
  perf report -i $O/$n.data --no-children --percent-limit 1 --stdio -g none --sort dso 2>/dev/null | grep -v '^#' | grep -v '^$' | head > $O/$n.dso
}
run echo64 "$B/examples/bench-server tcp 127.0.0.1:7501 4 uring echo" "$B/echo-bench 127.0.0.1:7501 256 64 15 8 tcp"
run plain "$B/examples/http-bench 127.0.0.1:7502 4 uring" "h2load -D 15 -t 8 --h1 -c 256 http://127.0.0.1:7502/plaintext"
run pipe "$B/examples/http-bench 127.0.0.1:7503 4 uring" "h2load -D 15 -t 8 --h1 -c 256 -m 16 http://127.0.0.1:7503/plaintext"
echo done > $O/done
