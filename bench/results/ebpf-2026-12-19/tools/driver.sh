#!/usr/bin/env bash
# Runs the M15-T19 base/cur eBPF acceleration comparison on gpu51. Called under quiet.sh.
set -uo pipefail
: "${DIR:=/root/m15-t19}"
: "${RAW:=$DIR/raw}"
: "${ROUNDS:=5}"
: "${SECS:=2}"
: "${SRV_CPUS:=0-3}"
: "${CLI_CPUS:=4-7,12-15}"
: "${XDP_CLI_CPUS:=4-15}"
: "${XDP_THREADS:=12}"
: "${CONN_WORKERS:=16}"
: "${WARM:=1}"
BIN=$DIR/bin
ROWS=$RAW/rows.tsv
mkdir -p "$RAW"
printf 'round\ttree\tcase\ta\tb\tc\n' >"$ROWS"
port=${PORT:-21000}
fail=0
server_pid=

cleanup() {
  [ -n "${server_pid:-}" ] && kill "$server_pid" 2>/dev/null || true
  ip netns del xbench-a 2>/dev/null || true
  ip netns del xbench-b 2>/dev/null || true
}
trap cleanup EXIT

row() { # round tree case a b c
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6" >>"$ROWS"
}

fail_row() {
  fail=$((fail + 1))
  row "$1" "$2" "$3" FAIL FAIL FAIL
}

positive() {
  case "${1:-}" in '' | *[!0-9.]*) return 1 ;; esac
  awk -v x="$1" 'BEGIN { exit !(x > 0) }'
}

run_steer_echo() { # round tree mode
  local r=$1 tree=$2 mode=$3
  port=$((port + 1))
  AKIO_ACCEL=$mode taskset -c "$SRV_CPUS" "$BIN/bench-server-$tree" tcp "127.0.0.1:$port" 4 epoll >/dev/null 2>&1 &
  server_pid=$!
  sleep 0.8
  taskset -c "$CLI_CPUS" "$BIN/echo-bench" "127.0.0.1:$port" 256 64 "$WARM" 8 tcp >/dev/null 2>&1 || true
  local out rate
  out=$(taskset -c "$CLI_CPUS" "$BIN/echo-bench" "127.0.0.1:$port" 256 64 "$SECS" 8 tcp 2>/dev/null | tail -1)
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=
  rate=$(printf '%s\n' "$out" | awk '{for(i=1;i<=NF;i++) if($i=="req/s"){print $(i-1); exit}}')
  if positive "$rate"; then row "$r" "$tree" "steer-echo-$mode" "$rate" - -; else fail_row "$r" "$tree" "steer-echo-$mode"; fi
}

run_steer_connect() { # round tree mode
  local r=$1 tree=$2 mode=$3
  port=$((port + 1))
  AKIO_ACCEL=$mode taskset -c "$SRV_CPUS" "$BIN/bench-server-$tree" tcp "127.0.0.1:$port" 4 epoll >/dev/null 2>&1 &
  server_pid=$!
  sleep 0.8
  taskset -c "$CLI_CPUS" "$BIN/echo-bench" "127.0.0.1:$port" "$CONN_WORKERS" 64 "$WARM" 8 connect >/dev/null 2>&1 || true
  local out rate
  out=$(taskset -c "$CLI_CPUS" "$BIN/echo-bench" "127.0.0.1:$port" "$CONN_WORKERS" 64 "$SECS" 8 connect 2>/dev/null | tail -1)
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=
  rate=$(printf '%s\n' "$out" | awk '{for(i=1;i<=NF;i++) if($i=="connections/s"){print $(i-1); exit}}')
  if positive "$rate"; then row "$r" "$tree" "steer-connect-$mode" "$rate" - -; else fail_row "$r" "$tree" "steer-connect-$mode"; fi
}

run_steer_udp() { # round tree mode
  local r=$1 tree=$2 mode=$3
  port=$((port + 1))
  AKIO_ACCEL=$mode taskset -c "$SRV_CPUS" "$BIN/bench-server-$tree" udp-dgram "127.0.0.1:$port" 4 epoll >/dev/null 2>&1 &
  server_pid=$!
  sleep 0.8
  taskset -c "$CLI_CPUS" "$BIN/echo-bench" "127.0.0.1:$port" 64 64 "$WARM" 8 udp >/dev/null 2>&1 || true
  local out rate
  out=$(taskset -c "$CLI_CPUS" "$BIN/echo-bench" "127.0.0.1:$port" 64 64 "$SECS" 8 udp 2>/dev/null | tail -1)
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=
  rate=$(printf '%s\n' "$out" | awk '{for(i=1;i<=NF;i++) if($i=="req/s"){print $(i-1); exit}}')
  if positive "$rate"; then row "$r" "$tree" "steer-udp-$mode" "$rate" - -; else fail_row "$r" "$tree" "steer-udp-$mode"; fi
}

run_socks() { # round tree mode
  local r=$1 tree=$2 mode=$3
  local out gbps cpu cpus
  out=$("$BIN/ebpf-bench-$tree" socks "$mode" "$SECS" 8 epoll 2>&1 | tail -1)
  gbps=$(printf '%s\n' "$out" | sed -nE 's/.*: ([0-9.]+) Gbit\/s.*/\1/p')
  cpu=$(printf '%s\n' "$out" | sed -nE 's/.*, ([0-9.]+) CPU-s per GB.*/\1/p')
  cpus=$(printf '%s\n' "$out" | sed -nE 's/.*\(([0-9.]+) of [0-9]+ CPUs busy\).*/\1/p')
  if [ -n "$gbps" ] && [ -n "$cpu" ] && [ -n "$cpus" ]; then
    row "$r" "$tree" "socks-$mode" "$gbps" "$cpu" "$cpus"
  else
    fail_row "$r" "$tree" "socks-$mode"
  fi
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

run_xdp() { # round tree mode
  local r=$1 tree=$2 mode=$3
  local rx=$RAW/.xdp-rx
  local tx sent drop pass
  if [ "$mode" = none ]; then
    ip netns exec xbench-b taskset -c 2 "$BIN/ebpf-bench-$tree" sink 10.77.0.2:9000 "$SECS" >"$rx" 2>&1 &
  else
    ip netns exec xbench-b "$BIN/ebpf-bench-$tree" xdp vb "$SECS" "$mode" >"$rx" 2>/dev/null &
  fi
  local pid=$!
  sleep 0.5
  tx=$(ip netns exec xbench-a taskset -c "$XDP_CLI_CPUS" "$BIN/ebpf-bench-$tree" flood 10.77.0.2:9000 "$SECS" "$XDP_THREADS" 2>/dev/null | tail -1)
  wait "$pid" 2>/dev/null || true
  sent=$(printf '%s\n' "$tx" | sed -nE 's/^flood: ([0-9.]+) Mpps sent$/\1/p')
  if [ "$mode" = none ]; then
    drop=0
    pass=$(sed -nE 's/^sink: ([0-9.]+) Mpps received$/\1/p' "$rx")
  else
    drop=$(sed -nE 's/^xdp [a-z]+: ([0-9.]+) Mpps dropped.*$/\1/p' "$rx")
    pass=$(sed -nE 's/.* ([0-9.]+) Mpps passed$/\1/p' "$rx")
  fi
  if [ -n "$sent" ] && [ -n "$drop" ] && [ -n "$pass" ]; then
    row "$r" "$tree" "xdp-$mode" "$sent" "$drop" "$pass"
  else
    fail_row "$r" "$tree" "xdp-$mode"
  fi
}

{
  echo "date=$(date -Is)"
  echo "kernel=$(uname -sr)"
  echo "cpus=$(nproc)"
  echo "rounds=$ROUNDS secs=$SECS srv_cpus=$SRV_CPUS cli_cpus=$CLI_CPUS xdp_cli_cpus=$XDP_CLI_CPUS xdp_threads=$XDP_THREADS conn_workers=$CONN_WORKERS"
  echo "base=$(cat "$RAW/base.sha" 2>/dev/null || echo '?') cur=$(cat "$RAW/cur.sha" 2>/dev/null || echo '?')"
} >"$RAW/meta.txt"

xdp_setup
# The connection-churn mode is deliberately not part of the end-to-end rows: tens of thousands
# of short connections per second fill the 64k loopback ephemeral ports with TIME_WAIT entries
# and the later rows then fail. Per-SYN program cost is measured through bpf_stats instead
# (progstats.sh).
for r in $(seq 1 "$ROUNDS"); do
  if [ $((r % 2)) -eq 0 ]; then order=(cur base); else order=(base cur); fi
  for tree in "${order[@]}"; do
    run_steer_echo "$r" "$tree" cpu
    run_steer_echo "$r" "$tree" hash
    run_steer_udp "$r" "$tree" hash
    run_socks "$r" "$tree" userspace
    run_socks "$r" "$tree" sockmap
    for mode in none native generic; do run_xdp "$r" "$tree" "$mode"; done
  done
  echo "round $r done, rows $(($(wc -l <"$ROWS") - 1)), failed $fail"
done

echo "failed=$fail rows=$(($(wc -l <"$ROWS") - 1))" >"$RAW/status.txt"
date -Is >"$RAW/ALLDONE"
