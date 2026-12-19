#!/usr/bin/env bash
# Measures the kernel's per-program run_cnt/run_time_ns (bpf_stats_enabled=1) for the
# steering, relay and XDP programs of base vs cur. It is separate from driver.sh because
# bpf_stats_enabled adds per-run accounting overhead to end-to-end throughput.
set -uo pipefail
: "${DIR:=/root/m15-t19}"
: "${RAW:=$DIR/raw}"
BIN=$DIR/bin
TSV=$RAW/progstats.tsv
mkdir -p "$RAW"
printf 'round\tprogram\ttree\trun_cnt\trun_time_ns\n' >"$TSV"
OLD_STATS=$(cat /proc/sys/kernel/bpf_stats_enabled 2>/dev/null || echo 0)

cleanup() {
  echo "$OLD_STATS" >/proc/sys/kernel/bpf_stats_enabled 2>/dev/null || true
  ip netns del xbench-a 2>/dev/null || true
  ip netns del xbench-b 2>/dev/null || true
}
trap cleanup EXIT
echo 1 >/proc/sys/kernel/bpf_stats_enabled

stat() { python3 "$DIR/tools/progstat.py" "$1"; }
add() { # round program tree
  local cnt ns
  read -r cnt ns <<<"$(stat "$2")"
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${cnt:-0}" "${ns:-0}" >>"$TSV"
}

xdp_setup() {
  ip netns del xbench-a 2>/dev/null || true
  ip netns del xbench-b 2>/dev/null || true
  ip netns add xbench-a
  ip netns add xbench-b
  ip link add va netns xbench-a type veth peer name vb netns xbench-b
  ip -n xbench-a addr add 10.77.0.1/24 dev va
  ip -n xbench-b addr add 10.77.0.2/24 dev vb
  for n in xbench-a xbench-b; do ip -n "$n" link set lo up; done
  ip -n xbench-a link set va up
  ip -n xbench-b link set vb up
}
xdp_setup

port=24000
for r in 1 2; do
  if [ $((r % 2)) -eq 0 ]; then order=(cur base); else order=(base cur); fi
  for tree in "${order[@]}"; do
    # Steering: UDP datagrams (a connectionless listener selects a socket for every datagram,
    # so the program's per-call cost is exercised without ephemeral TCP ports or hash-driven
    # connection-placement noise).
    for mode in cpu hash; do
      port=$((port + 1))
      AKIO_ACCEL=$mode taskset -c 0-3 "$BIN/bench-server-$tree" udp-dgram "127.0.0.1:$port" 4 epoll >/dev/null 2>&1 &
      local_pid=$!
      sleep 0.4
      taskset -c 4-11 "$BIN/echo-bench" "127.0.0.1:$port" 64 64 1 8 udp >/dev/null 2>&1 || true
      add "$r" "akio_steer_$mode" "$tree"
      kill "$local_pid" 2>/dev/null || true
      wait "$local_pid" 2>/dev/null || true
    done
    # Sockmap relay: the 4 s SOCKS upload, sampled at 2 s while the program is still loaded.
    "$BIN/ebpf-bench-$tree" socks sockmap 4 8 epoll >/dev/null 2>&1 &
    local_pid=$!
    sleep 2
    add "$r" akio_relay "$tree"
    wait "$local_pid" 2>/dev/null || true
    # XDP (generic): a 2 s flood under a 4 s limiter, sampled after the flood.
    ip netns exec xbench-b "$BIN/ebpf-bench-$tree" xdp vb 4 generic >/dev/null 2>&1 &
    local_pid=$!
    sleep 0.3
    ip netns exec xbench-a taskset -c 4-15 "$BIN/ebpf-bench-$tree" flood 10.77.0.2:9000 2 12 >/dev/null 2>&1 || true
    add "$r" akio_xdp_limit "$tree"
    wait "$local_pid" 2>/dev/null || true
    echo "progstats round $r $tree done"
  done
done
date -Is >"$RAW/PROGSTATS_DONE"
