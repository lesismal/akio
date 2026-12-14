#!/usr/bin/env bash
# Runs on gpu51 inside `/root/akio-bench/quiet.sh run`:
#   Part A: 5 alternating rounds of `ws-frame-bench micro` pinned to CPU 2
#   Part B: 5 alternating rounds of end-to-end WebSocket echo sanity (server CPUs 0-3, client CPUs 4-7,12-15)
set -euo pipefail
DIR=${DIR:-/root/t14}
ROUNDS=${ROUNDS:-5}
ECHO_SECS=${ECHO_SECS:-4}
MIN_MS=${MIN_MS:-150}
BASE_COMMIT=${BASE_COMMIT:-unknown}
AFTER_COMMIT=${AFTER_COMMIT:-unknown}
BIN=$DIR/bin
SRV_CPUS=0-3
CLI_CPUS=4-7,12-15
MICRO_CPU=2
CLK_TCK=$(getconf CLK_TCK)

ulimit -n 65536 || true

MICRO_TSV=$DIR/raw-micro-ab.tsv
ECHO_TSV=$DIR/raw-echo-ab.tsv
DETAIL_LOG=$DIR/run-detail.log
: >"$DETAIL_LOG"

if [ "${SKIP_MICRO:-0}" != 1 ]; then
  printf "round\tvariant\tgroup\tcase\tpayload_bytes\tops\tns_per_op\tmib_s\n" >"$MICRO_TSV"
fi
printf "round\tvariant\tcase\tbackend\tkind\tmsg_bytes\tconns\tpipeline\tmsgs_s\tmib_s\tsrv_cpu_us_msg\n" >"$ECHO_TSV"

echo "# window start $(date -u +%FT%TZ): before=$BASE_COMMIT after=$AFTER_COMMIT rounds=$ROUNDS echo_secs=$ECHO_SECS min_ms=$MIN_MS load=$(cut -d' ' -f1-3 /proc/loadavg)"
sha256sum "$BIN/ws-frame-bench-before" "$BIN/ws-frame-bench-after"
sleep 3

# -----------------------------------------------------------------------------
# Part A: Micro-benchmark A/B (frame parsing, masking, UTF-8), alternating rounds
# -----------------------------------------------------------------------------
if [ "${SKIP_MICRO:-0}" != 1 ]; then
echo "# Part A: micro-bench ($ROUNDS alternating rounds, CPU $MICRO_CPU, min_ms=$MIN_MS)"
for r in $(seq 1 "$ROUNDS"); do
  if (( r % 2 == 1 )); then
    order=(before after)
  else
    order=(after before)
  fi
  for v in "${order[@]}"; do
    echo "# micro round=$r variant=$v load=$(cut -d' ' -f1-3 /proc/loadavg)" >>"$DETAIL_LOG"
    taskset -c "$MICRO_CPU" "$BIN/ws-frame-bench-$v" micro --min-ms "$MIN_MS" \
      | awk -F'\t' -v r="$r" -v v="$v" 'NR > 1 && $1 == "micro" { printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r, v, $2, $3, $4, $5, $6, $7 }' \
      >>"$MICRO_TSV"
  done
  echo "# micro round $r/$ROUNDS done ($(date -u +%FT%TZ))"
done
fi

# -----------------------------------------------------------------------------
# Part B: End-to-end WebSocket echo sanity A/B
# -----------------------------------------------------------------------------
SPID=""
cleanup_srv() {
  if [ -n "$SPID" ]; then
    kill "$SPID" 2>/dev/null || true
    wait "$SPID" 2>/dev/null || true
    SPID=""
  fi
}
trap cleanup_srv EXIT

proc_ticks() {
  # utime (field 14) + stime (field 15) from /proc/<pid>/stat (after comm in parens)
  awk '{ sub(/.*\) /, ""); print $12 + $13 }' "/proc/$1/stat"
}

run_echo_case() {
  local round=$1 variant=$2 cname=$3 backend=$4 kind=$5 msg_bytes=$6 conns=$7 pipe=$8 port=$9
  echo "# echo round=$round variant=$variant case=$cname backend=$backend load=$(cut -d' ' -f1-3 /proc/loadavg)" >>"$DETAIL_LOG"
  taskset -c "$SRV_CPUS" "$BIN/ws-frame-bench-$variant" echo-server "127.0.0.1:$port" 4 "$backend" >>"$DETAIL_LOG" 2>&1 &
  SPID=$!
  sleep 0.3
  if ! kill -0 "$SPID" 2>/dev/null; then
    echo "ERROR: echo-server failed to start for $cname $variant" >&2
    exit 1
  fi

  local t0 t1 out msgs_s mib_s dticks cpu_us_msg
  t0=$(proc_ticks "$SPID")
  out=$(taskset -c "$CLI_CPUS" "$BIN/ws-frame-bench-$variant" echo-client "127.0.0.1:$port" "$conns" "$pipe" "$kind" "$msg_bytes" "$ECHO_SECS" 4)
  t1=$(proc_ticks "$SPID")
  cleanup_srv

  echo "$out" >>"$DETAIL_LOG"
  msgs_s=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "echo" { print $6 }')
  mib_s=$(printf '%s\n' "$out" | awk -F'\t' '$1 == "echo" { print $7 }')
  dticks=$((t1 - t0))
  # Total messages during warmup (0.5s) + measurement (ECHO_SECS): approximate CPU us/msg over (ECHO_SECS + 0.5)
  cpu_us_msg=$(awk -v dt="$dticks" -v hz="$CLK_TCK" -v m="$msgs_s" -v s="$ECHO_SECS" 'BEGIN {
    total_msgs = m * (s + 0.5);
    if (total_msgs > 0) printf "%.4f", (dt / hz * 1e6) / total_msgs; else print "0";
  }')
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" \
    "$round" "$variant" "$cname" "$backend" "$kind" "$msg_bytes" "$conns" "$pipe" "$msgs_s" "$mib_s" "$cpu_us_msg" \
    >>"$ECHO_TSV"
}

echo "# Part B: end-to-end echo sanity ($ROUNDS alternating rounds, ${ECHO_SECS}s each)"
PORT_BASE=$((21000 + ($$ % 15000)))
for r in $(seq 1 "$ROUNDS"); do
  if (( r % 2 == 1 )); then
    order=(before after)
  else
    order=(after before)
  fi
  for v in "${order[@]}"; do
    if [ "$v" = after ]; then voff=5; else voff=0; fi
    p=$((PORT_BASE + r * 10 + voff))
    run_echo_case "$r" "$v" echo_text_64b_p16_epoll epoll text   64    64 16 $((p + 0))
    run_echo_case "$r" "$v" echo_text_64b_p16_uring uring text   64    64 16 $((p + 1))
    run_echo_case "$r" "$v" echo_text_4k_p4_epoll   epoll text   4096  64 4  $((p + 2))
    run_echo_case "$r" "$v" echo_utf8_4k_p4_epoll   epoll utf8   4096  64 4  $((p + 3))
    run_echo_case "$r" "$v" echo_bin_16k_p4_epoll   epoll binary 16384 64 4  $((p + 4))
  done
  echo "# echo round $r/$ROUNDS done ($(date -u +%FT%TZ))"
done

echo "# window end $(date -u +%FT%TZ): load=$(cut -d' ' -f1-3 /proc/loadavg)"
