#!/usr/bin/env bash
# Runs the M15-T16 Protobuf runtime A/B suite inside one `quiet.sh run` window on gpu51:
#   1. `pb-bench --tsv` on CPU 2: 5 alternating rounds of `before` vs `after` (and `prost 0.13`
#      reference in the same process) across all 7 message shapes.
#   2. `grpc-bench` protobuf path A/B (epoll, 4 server threads on CPUs 0-3, 8 client threads on
#      CPUs 4-7,12-15, CPUs 8-11 idle, 16 conns x 64 streams, fresh server per run, 5 alternating
#      rounds) on `pb 64B`, `pb 4096B`, and `raw 64B` (control).
#
# Writes TSV rows to `$DIR/rows.tsv` in `tools/bench/summarize.py` format:
#   suite<TAB>case<TAB>variant<TAB>round<TAB>value
set -euo pipefail
DIR=${DIR:-/root/t16}
ROUNDS=${ROUNDS:-5}
GRPC_SECS=${GRPC_SECS:-3}
THREADS=${THREADS:-4}
CLI_THREADS=${CLI_THREADS:-8}
CONNS=${CONNS:-16}
DEPTH=${DEPTH:-64}
PB_CPU=${PB_CPU:-2}
SRV_CPUS=${SRV_CPUS:-0-3}
CLI_CPUS=${CLI_CPUS:-4-7,12-15}
BASE_COMMIT=${BASE_COMMIT:-unknown}
HEAD_COMMIT=${HEAD_COMMIT:-unknown}
CLK_TCK=$(getconf CLK_TCK 2>/dev/null || echo 100)

# Stop fit-llm if it is crash-looping.
systemctl stop fit-llm.service 2>/dev/null || true

PB_BEFORE=$DIR/bin/pb-bench-before
PB_AFTER=$DIR/bin/pb-bench-after
GRPC_BEFORE=$DIR/bin/grpc-bench-before
GRPC_AFTER=$DIR/bin/grpc-bench-after
OUT=$DIR/rows.tsv
: >"$OUT"

loadavg() { cut -d' ' -f1-3 /proc/loadavg; }

cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(loadavg), base=$BASE_COMMIT head=$HEAD_COMMIT, rounds=$ROUNDS grpc_secs=$GRPC_SECS pb_cpu=$PB_CPU srv_cpus=$SRV_CPUS cli_cpus=$CLI_CPUS"
sha256sum "$PB_BEFORE" "$PB_AFTER" "$GRPC_BEFORE" "$GRPC_AFTER"

# ---- Suite 1: pb-bench micro-benchmark (CPU 2, alternating before/after) ---------------------

run_pb_variant() {
  local variant="$1" round="$2"
  local bin=$PB_BEFORE
  [ "$variant" = "after" ] && bin=$PB_AFTER

  echo "--- pb-bench round $round $variant (load $(loadavg)) ---"
  local out
  out=$(taskset -c "$PB_CPU" "$bin" --tsv)
  printf '%s\n' "$out"
  while IFS=$'\t' read -r slug size enc_akio enc_prost dec_akio dec_prost; do
    [ -z "$slug" ] && continue
    local label="${slug} (${size} B)"
    printf 'pb encode (ns)\t%s\t%s\t%s\t%s\n' "$label" "$variant" "$round" "$enc_akio" >>"$OUT"
    printf 'pb decode (ns)\t%s\t%s\t%s\t%s\n' "$label" "$variant" "$round" "$dec_akio" >>"$OUT"
    if [ "$variant" = "after" ]; then
      printf 'pb encode (ns)\t%s\tprost\t%s\t%s\n' "$label" "$round" "$enc_prost" >>"$OUT"
      printf 'pb decode (ns)\t%s\tprost\t%s\t%s\n' "$label" "$round" "$dec_prost" >>"$OUT"
    fi
  done <<<"$out"
}

for r in $(seq 1 "$ROUNDS"); do
  echo "=== pb-bench round $r / $ROUNDS (load $(loadavg)) ==="
  if (( r % 2 == 1 )); then
    order=(before after)
  else
    order=(after before)
  fi
  for v in "${order[@]}"; do
    run_pb_variant "$v" "$r"
  done
done

# ---- Suite 2: grpc-bench protobuf path A/B (epoll, 4 srv / 8 cli threads, fresh server) ------

PORT=19600
SPID=""

stop_server() {
  if [ -n "$SPID" ]; then
    kill "$SPID" 2>/dev/null || true
    wait "$SPID" 2>/dev/null || true
    SPID=""
  fi
}
trap stop_server EXIT

wait_port() {
  local port=$1
  for _ in $(seq 1 50); do
    if ss -Htl "sport = :$port" 2>/dev/null | grep -q ":$port"; then
      return 0
    fi
    sleep 0.05
  done
  return 1
}

field() {
  awk -v k="$1" '{for (i=2; i<=NF; i++) if ($i==k) {print $(i-1); exit}}'
}

start_grpc() {
  local bin="$1" try
  for try in 1 2 3; do
    PORT=$((PORT + 1))
    while [ -n "$(ss -Htuan "sport = :$PORT" 2>/dev/null | head -1)" ]; do PORT=$((PORT + 1)); done
    taskset -c "$SRV_CPUS" "$bin" server "127.0.0.1:$PORT" "$THREADS" epoll >/dev/null 2>&1 &
    SPID=$!
    if wait_port "$PORT" && kill -0 "$SPID" 2>/dev/null; then
      return 0
    fi
    echo "grpc server failed to start on port $PORT (attempt $try)" >&2
    stop_server
  done
  return 1
}

GRPC_CASES=${GRPC_CASES:-"pb:64 pb:4096 raw:64"}

for r in $(seq 1 "$ROUNDS"); do
  echo "=== grpc-bench round $r / $ROUNDS (load $(loadavg)) ==="
  if (( r % 2 == 1 )); then
    order=(before after)
  else
    order=(after before)
  fi
  for spec in $GRPC_CASES; do
    mode=${spec%%:*}
    bytes=${spec##*:}
    label="${mode} ${bytes}B"
    for v in "${order[@]}"; do
      bin=$GRPC_BEFORE
      [ "$v" = "after" ] && bin=$GRPC_AFTER
      if ! start_grpc "$bin"; then
        printf 'gRPC unary (calls/s)\t%s\t%s\t%s\tFAILED\n' "$label" "$v" "$r" >>"$OUT"
        printf 'gRPC server CPU (ns/call)\t%s\t%s\t%s\tFAILED\n' "$label" "$v" "$r" >>"$OUT"
        continue
      fi
      # Constant client driver binary (`GRPC_AFTER`) isolates server-side protobuf delta.
      set +e
      line=$(taskset -c "$CLI_CPUS" "$GRPC_AFTER" client "127.0.0.1:$PORT" "$mode" "$CONNS" "$DEPTH" "$GRPC_SECS" "$bytes" "$CLI_THREADS" "$SPID" "$CLK_TCK" 2>&1)
      rc=$?
      set -e
      stop_server
      clean=$(printf '%s' "$line" | tr '(),' '   ')
      rate=$(printf '%s\n' "$clean" | field calls/s)
      ns=$(printf '%s\n' "$clean" | field ns/call)
      fails=$(printf '%s\n' "$clean" | field failed)
      if [ "$rc" -ne 0 ] || [ -z "$rate" ] || { [ -n "$fails" ] && [ "$fails" != 0 ]; }; then
        rate=FAILED
        ns=FAILED
      fi
      printf 'gRPC unary (calls/s)\t%s\t%s\t%s\t%s\n' "$label" "$v" "$r" "${rate:-FAILED}" >>"$OUT"
      printf 'gRPC server CPU (ns/call)\t%s\t%s\t%s\t%s\n' "$label" "$v" "$r" "${ns:-FAILED}" >>"$OUT"
      printf '# grpc round %s %s %s (load %s): %s\n' "$r" "$label" "$v" "$(loadavg)" "$line"
    done
  done
done

echo "# window done $(date -u +%FT%TZ): load $(loadavg)"
