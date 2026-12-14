#!/usr/bin/env bash
# gRPC server reference comparison (M15-T15): akio-grpc (epoll & io_uring) against tonic (prost)
# and grpc-go (google.golang.org/protobuf) on the exact same `bench.EchoMessage` protobuf wire
# format, plus raw-bytes echo to isolate protobuf encode/decode cost on the gRPC path.
#
#   tools/bench/grpc-ref.sh [seconds] [conns] [depth]
#
# Each round runs every server against a freshly started server process pinned to $SRV_CPUS
# ($THREADS workers / GOMAXPROCS), driven by `grpc-bench client` pinned to $CLI_CPUS
# ($CLI_THREADS threads) with $CONNS HTTP/2 connections x $DEPTH concurrent streams. Server order
# is rotated by round so transient noise does not bias one server. Server CPU (ns/call) is sampled
# from `/proc/$SPID/stat` over the exact measured window after a 1 s warm-up.
#
# Rows are `suite<TAB>case<TAB>server<TAB>round<TAB>value`: calls/s under "gRPC unary (calls/s)"
# and nanoseconds of server CPU per call under "gRPC server CPU (ns/call)". Summarise with
# tools/bench/summarize.py.
#
# The numbers go into docs/BENCHMARKS.md only from the quiet Linux benchmark host (docs/rules.md
# rule 17). Record the host, commit and load average beside them.
set -u
CLI_CPUS=${CLI_CPUS:-4-7,12-15}
. "$(dirname "$0")/lib.sh"
OUT=${OUT:-/tmp/bench-grpc-ref.tsv}
: >"$OUT"
SECS=${1:-$SECS}
CONNS=${2:-${CONNS:-16}}
DEPTH=${3:-${DEPTH:-64}}
KINDS=${KINDS:-"akio-epoll akio-uring tonic grpc-go"}
CASES=${CASES:-"pb:64 raw:64 pb:4096 raw:4096"}
GRPC_BENCH=${GRPC_BENCH:-$T/release/examples/grpc-bench}
GRPC_TONIC_REF=${GRPC_TONIC_REF:-$T/ref/release/grpc-tonic-ref}
GRPC_GO_REF=${GRPC_GO_REF:-$T/grpc-go-ref}
CLK_TCK=$(getconf CLK_TCK 2>/dev/null || echo 100)

grpc_server_cmd() {
  local kind=$1 mode=$2 addr=$3
  case $kind in
    akio-epoll) echo "$GRPC_BENCH server $addr $THREADS epoll" ;;
    akio-uring) echo "$GRPC_BENCH server $addr $THREADS uring" ;;
    akio-ws) echo "$GRPC_BENCH server $addr $THREADS work-stealing" ;;
    tonic) echo "$GRPC_TONIC_REF $addr $THREADS" ;;
    grpc-go)
      if [ "$mode" = raw ]; then
        echo "$GRPC_GO_REF $addr $THREADS --raw"
      else
        echo "$GRPC_GO_REF $addr $THREADS"
      fi
      ;;
    *)
      echo "unknown gRPC server kind: $kind" >&2
      return 2
      ;;
  esac
}

start_grpc_server() {
  local kind=$1 mode=$2 cmd try
  [ "${QUIET:-1}" = 1 ] && wait_quiet
  for try in 1 2 3; do
    PORT=$((PORT + 1))
    while [ -n "$(ss -Htuan "sport = :$PORT" 2>/dev/null | head -1)" ]; do PORT=$((PORT + 1)); done
    cmd=$(grpc_server_cmd "$kind" "$mode" "127.0.0.1:$PORT") || return 2
    # shellcheck disable=SC2086
    taskset -c "$SRV_CPUS" $cmd >/dev/null 2>&1 &
    SPID=$!
    wait_port "$PORT" && kill -0 "$SPID" 2>/dev/null && return 0
    echo "server $kind ($mode) did not start on port $PORT (attempt $try)" >&2
    stop_server
  done
  return 1
}

commit=${COMMIT:-$(git -C "$(dirname "$0")/../.." rev-parse --short HEAD 2>/dev/null || echo '?')}
echo "# $(uname -sr), $(nproc) CPUs; server on $SRV_CPUS ($THREADS threads), client on $CLI_CPUS ($CLI_THREADS threads); ${CONNS} conns x ${DEPTH} streams; ${SECS}s x $RUNS rounds; $commit" >&2

for r in $(seq "$RUNS"); do
  order=$(for k in $KINDS; do echo "$k"; done | awk -v r="$r" '{a[NR] = $0} END {n = NR; for (i = 0; i < n; i++) printf "%s ", a[(i + r - 1) % n + 1]}')
  for spec in $CASES; do
    mode=${spec%%:*}
    bytes=${spec##*:}
    label="${mode} ${bytes}B"
    for k in $order; do
      if ! start_grpc_server "$k" "$mode"; then
        record "gRPC unary (calls/s)" "$label" "$k" "$r" "FAILED"
        record "gRPC server CPU (ns/call)" "$label" "$k" "$r" "FAILED"
        continue
      fi
      echo "# round $r $label $k: load $(cut -d' ' -f1 /proc/loadavg), port $PORT, pid $SPID" >&2
      line=$(cli "$GRPC_BENCH" client "127.0.0.1:$PORT" "$mode" "$CONNS" "$DEPTH" "$SECS" "$bytes" "$CLI_THREADS" "$SPID" "$CLK_TCK" 2>&1)
      rc=$?
      stop_server
      clean=$(printf '%s' "$line" | tr '(),' '   ')
      rate=$(printf '%s\n' "$clean" | field calls/s)
      ns=$(printf '%s\n' "$clean" | field ns/call)
      fails=$(printf '%s\n' "$clean" | field failed)
      if [ "$rc" -ne 0 ] || [ -z "$rate" ] || { [ -n "$fails" ] && [ "$fails" != 0 ]; }; then
        rate=FAILED
        ns=FAILED
      fi
      record "gRPC unary (calls/s)" "$label" "$k" "$r" "${rate:-FAILED}"
      record "gRPC server CPU (ns/call)" "$label" "$k" "$r" "${ns:-FAILED}"
      printf '# round %s %s %s: %s\n' "$r" "$label" "$k" "$line" >&2
    done
  done
done
