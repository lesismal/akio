#!/bin/bash
B=${B:-/root/m15t01/tb/release}
O=/root/m15t01/sys; rm -rf $O; mkdir -p $O
exec 9>/root/bench.lock; flock 9
run() {
  local n=$1 s=$2 l=$3
  taskset -c 0-3 $s >/dev/null 2>&1 & local P=$!
  sleep 1
  taskset -c 4-11 bash -c "$l" > $O/$n.load 2>&1 & local L=$!
  sleep 3
  perf stat -p $P -x, -e 'raw_syscalls:sys_enter,syscalls:sys_enter_io_uring_enter,syscalls:sys_enter_write,syscalls:sys_enter_writev,syscalls:sys_enter_sendto,syscalls:sys_enter_futex,syscalls:sys_enter_clock_gettime,syscalls:sys_enter_read,io_uring:io_uring_submit_req,io_uring:io_uring_complete,io_uring:io_uring_task_add,io_uring:io_uring_poll_arm,context-switches' -- sleep 5 2> $O/$n.stat
  wait $L; kill $P; wait $P 2>/dev/null
}
run echo64 "$B/examples/bench-server tcp 127.0.0.1:7511 4 uring echo" "$B/echo-bench 127.0.0.1:7511 256 64 10 8 tcp"
run plain "$B/examples/http-bench 127.0.0.1:7512 4 uring" "h2load -D 10 -t 8 --h1 -c 256 http://127.0.0.1:7512/plaintext"
run pipe "$B/examples/http-bench 127.0.0.1:7513 4 uring" "h2load -D 10 -t 8 --h1 -c 256 -m 16 http://127.0.0.1:7513/plaintext"
echo done > $O/done
