#!/bin/bash
# M15-T51: why `async` differs between b (main) and n (in-batch timer check off). For each build
# and backend: a 15 s `async` run (GET /delay/10, 16,384 connections, see ab.sh); from second 4,
# `perf stat` on the server for 4 s (cycles, instructions, epoll_wait, io_uring_enter, every
# system call), the host's TCP segments out (nstat) over the same 4 s, then (epoll) `perf record`
# of the server CPUs for 4 s, self time by symbol.
W=/root/m15t51; O=$W/prof; rm -rf $O; mkdir -p $O
exec 9>/root/bench.lock; flock 9
ulimit -n 200000
PORT=7900
for be in epoll uring; do
for b in b n b n; do
  PORT=$((PORT+1)); U=http://127.0.0.1:$PORT; k=$be-$b-$PORT
  taskset -c 0-3 $W/t$b/release/examples/http-bench 127.0.0.1:$PORT 4 $be > /dev/null 2>&1 & P=$!
  sleep 1
  taskset -c 4-11 h2load -D 15 -t 8 -c 16384 --h1 $U/delay/10 > $O/$k.h2load 2>&1 & L=$!
  sleep 4
  nstat -n > /dev/null
  perf stat -x, -e cycles,instructions,syscalls:sys_enter_epoll_wait,syscalls:sys_enter_io_uring_enter,raw_syscalls:sys_enter \
    -p $P -o $O/$k.stat -- sleep 4 > /dev/null 2>&1
  nstat -z Tcp* | grep -E 'TcpOutSegs|TcpInSegs' > $O/$k.nstat
  if [ $be = epoll ] && [ ! -f $O/$be-$b.top ]; then
    perf record -q -C 0-3 -o $O/$k.data -- sleep 4 > /dev/null 2>&1
    perf report -i $O/$k.data --no-children --sort symbol --stdio 2>/dev/null | grep -v '^#' | grep '%' | head -60 > $O/$be-$b.top
    rm -f $O/$k.data
  fi
  wait $L
  kill $P; wait $P 2>/dev/null
  sleep 2
done
done
echo done > $O/done
