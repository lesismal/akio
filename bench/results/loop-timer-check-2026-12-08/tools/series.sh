#!/bin/bash
# M15-T51: `async` on epoll over time. b, n, b, n: 30 s runs of GET /delay/10 with 16,384
# connections (as ab.sh), the host's TCP segments out sampled every second (about 3 per request)
# and the server's CPU-seconds per second (4.0 = its 4 CPUs saturated).
W=/root/m15t51; O=$W/series; rm -rf $O; mkdir -p $O
exec 9>/root/bench.lock; flock 9
ulimit -n 200000
HZ=$(getconf CLK_TCK)
cpu() { awk '{print $14+$15}' /proc/$1/stat; }
PORT=8100
for b in b n b n; do
  while :; do
    PORT=$((PORT+1))
    taskset -c 0-3 $W/t$b/release/examples/http-bench 127.0.0.1:$PORT 4 epoll > /dev/null 2>&1 & P=$!
    sleep 1
    kill -0 $P 2>/dev/null && ss -ltn "sport = :$PORT" | grep -q LISTEN && break
    kill $P 2>/dev/null; wait $P 2>/dev/null
  done
  taskset -c 4-11 h2load -D 30 -t 8 -c 16384 --h1 http://127.0.0.1:$PORT/delay/10 > $O/$b-$PORT.h2load 2>&1 & L=$!
  nstat -n > /dev/null
  c0=$(cpu $P)
  for s in $(seq 32); do
    sleep 1
    c1=$(cpu $P)
    seg=$(nstat Tcp* | awk '/TcpOutSegs/{print $2}')
    echo "$b $PORT $s ${seg:-0} $(awk -v a=$c0 -v b=$c1 -v hz=$HZ 'BEGIN{printf "%.2f", (b-a)/hz}')" >> $O/series.txt
    c0=$c1
  done
  wait $L
  kill $P; wait $P 2>/dev/null
  echo "$b $PORT $(grep 'finished in' $O/$b-$PORT.h2load)" >> $O/runs.txt
  sleep 3
done
echo done > $O/done
