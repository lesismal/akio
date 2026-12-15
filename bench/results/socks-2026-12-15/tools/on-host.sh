#!/usr/bin/env bash
# Runs the M15-T18 `socks-bench` A/B suite inside one `/root/akio-bench/quiet.sh run` window
# with SMT-safe CPU pinning:
#   - proxy on CPUs 0-3 (SMT siblings 8-11 stay idle)
#   - upstream + client driver on CPUs 4-7,12-15
# Alternates `before` and `after` each round. Writes TSV rows to `$DIR/rows.tsv` in
# `tools/bench/summarize.py` format (`suite<TAB>case<TAB>variant<TAB>round<TAB>value`).
set -euo pipefail
DIR=${DIR:-/root/t18}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-3}
BASE_COMMIT=${BASE_COMMIT:-unknown}
HEAD_COMMIT=${HEAD_COMMIT:-unknown}
SRV_CPUS=${SRV_CPUS:-0-3}
CLI_CPUS=${CLI_CPUS:-4-7,12-15}
export AKIO_BENCH_CLK_TCK=$(getconf CLK_TCK)

ulimit -n 65536 || true

# Stop fit-llm if it is crash-looping.
systemctl stop fit-llm.service 2>/dev/null || true

BIN_BEFORE=$DIR/bin/socks-bench-before
BIN_AFTER=$DIR/bin/socks-bench-after
OUT=$DIR/rows.tsv
: >"$OUT"

loadavg() { cut -d' ' -f1-3 /proc/loadavg; }

UP_PID=""
PROXY_PID=""
cleanup() {
  if [ -n "$PROXY_PID" ]; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
    PROXY_PID=""
  fi
  if [ -n "$UP_PID" ]; then
    kill "$UP_PID" 2>/dev/null || true
    wait "$UP_PID" 2>/dev/null || true
    UP_PID=""
  fi
}
trap cleanup EXIT

wait_ready() {
  local file=$1 pid=$2
  for _ in $(seq 1 100); do
    if grep -q '^READY ' "$file" 2>/dev/null; then
      grep -m1 '^READY ' "$file"
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "ERROR: process $pid exited before READY" >&2
      cat "$file" >&2 || true
      return 1
    fi
    sleep 0.05
  done
  echo "ERROR: timed out waiting for READY from $pid" >&2
  return 1
}

cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, srv_cpus=$SRV_CPUS cli_cpus=$CLI_CPUS, load $(loadavg), base=$BASE_COMMIT head=$HEAD_COMMIT, rounds=$ROUNDS secs=$SECS; fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true)"
sha256sum "$BIN_BEFORE" "$BIN_AFTER"

# Start shared upstream (TCP sink, TCP echo, UDP echo) pinned to CLI_CPUS.
UP_READY=$DIR/upstream.ready
: >"$UP_READY"
taskset -c "$CLI_CPUS" "$BIN_AFTER" upstream 127.0.0.1:0 127.0.0.1:0 127.0.0.1:0 4 >"$UP_READY" 2>&1 &
UP_PID=$!
read -r _ SINK_ADDR ECHO_ADDR UDP_ECHO_ADDR < <(wait_ready "$UP_READY" "$UP_PID")
echo "# upstream ready: sink=$SINK_ADDR echo=$ECHO_ADDR udp_echo=$UDP_ECHO_ADDR"

start_proxy() {
  local variant=$1 backend=$2 tcp_t=$3 udp_t=$4
  local bin=$BIN_BEFORE
  [ "$variant" = "after" ] && bin=$BIN_AFTER
  local rfile=$DIR/proxy.ready
  : >"$rfile"
  taskset -c "$SRV_CPUS" "$bin" proxy 127.0.0.1:0 "$backend" "$tcp_t" "$udp_t" >"$rfile" 2>&1 &
  PROXY_PID=$!
  read -r _ PROXY_ADDR < <(wait_ready "$rfile" "$PROXY_PID")
}

stop_proxy() {
  if [ -n "$PROXY_PID" ]; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
    PROXY_PID=""
  fi
}

record() {
  local suite=$1 case=$2 variant=$3 round=$4 val=$5
  if [ -z "$val" ]; then val="FAILED"; fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$suite" "$case" "$variant" "$round" "$val" >>"$OUT"
}

run_tcp_bulk() {
  local round=$1 variant=$2 case=$3 backend=$4 conns=$5 chunk=$6
  start_proxy "$variant" "$backend" 4 0
  local out mib_s cpu_us
  out=$(taskset -c "$CLI_CPUS" "$BIN_AFTER" tcp-bulk "$PROXY_ADDR" "$SINK_ADDR" "$SECS" "$conns" "$chunk" "$PROXY_PID" 2>&1 || true)
  stop_proxy
  echo "  [$variant] $case: $out"
  mib_s=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "result" && $2 == "tcp_bulk" { print $3 }')
  cpu_us=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "result" && $2 == "tcp_bulk" { print $4 }')
  record "socks tcp-bulk (MiB/s)" "$case" "$variant" "$round" "$mib_s"
  record "socks tcp-bulk proxy CPU (us/MiB)" "$case" "$variant" "$round" "$cpu_us"
}

run_tcp_echo() {
  local round=$1 variant=$2 case=$3 backend=$4 conns=$5 bytes=$6 pipe=$7
  start_proxy "$variant" "$backend" 4 0
  local out msgs_s cpu_us
  out=$(taskset -c "$CLI_CPUS" "$BIN_AFTER" tcp-echo "$PROXY_ADDR" "$ECHO_ADDR" "$SECS" "$conns" "$bytes" "$pipe" "$PROXY_PID" 2>&1 || true)
  stop_proxy
  echo "  [$variant] $case: $out"
  msgs_s=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "result" && $2 == "tcp_echo" { print $3 }')
  cpu_us=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "result" && $2 == "tcp_echo" { print $5 }')
  record "socks tcp-echo (msgs/s)" "$case" "$variant" "$round" "$msgs_s"
  record "socks tcp-echo proxy CPU (us/msg)" "$case" "$variant" "$round" "$cpu_us"
}

run_udp_echo() {
  local round=$1 variant=$2 case=$3 assocs=$4 bytes=$5 pipe=$6 mode=$7
  start_proxy "$variant" epoll 1 4
  local out rt_s cpu_us
  out=$(taskset -c "$CLI_CPUS" "$BIN_AFTER" udp-echo "$PROXY_ADDR" "$UDP_ECHO_ADDR" "$SECS" "$assocs" "$bytes" "$pipe" "$mode" "$PROXY_PID" 2>&1 || true)
  stop_proxy
  echo "  [$variant] $case: $out"
  rt_s=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "result" && $2 == "udp_echo" { print $3 }')
  cpu_us=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "result" && $2 == "udp_echo" { print $5 }')
  record "socks udp-echo (rt/s)" "$case" "$variant" "$round" "$rt_s"
  record "socks udp-echo proxy CPU (us/rt)" "$case" "$variant" "$round" "$cpu_us"
}

for r in $(seq 1 "$ROUNDS"); do
  echo "=== round $r / $ROUNDS (load $(loadavg)) ==="
  if (( r % 2 == 1 )); then
    order=(before after)
  else
    order=(after before)
  fi
  for v in "${order[@]}"; do
    echo "--- round $r $v (load $(loadavg)) ---"
    run_tcp_bulk "$r" "$v" tcp_bulk_64k_epoll     epoll 8  65536
    run_tcp_bulk "$r" "$v" tcp_bulk_64k_uring     uring 8  65536
    run_tcp_echo "$r" "$v" tcp_echo_64b_p1_epoll  epoll 32 64   1
    run_tcp_echo "$r" "$v" tcp_echo_64b_p16_epoll epoll 32 64   16
    run_tcp_echo "$r" "$v" tcp_echo_1k_p8_epoll   epoll 32 1024 8
    run_tcp_echo "$r" "$v" tcp_echo_64b_p16_uring uring 32 64   16
    run_udp_echo "$r" "$v" udp_echo_64b_ip        16 64   1 ip
    run_udp_echo "$r" "$v" udp_echo_1k_ip         16 1024 4 ip
    run_udp_echo "$r" "$v" udp_echo_64b_domain    16 64   1 domain
  done
done

echo "# window done $(date -u +%FT%TZ): load $(loadavg)"
