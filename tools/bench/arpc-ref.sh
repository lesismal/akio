#!/usr/bin/env bash
# arpc server reference comparison (M15-T17): akio-arpc (epoll & io_uring) against Go arpc
# (github.com/lesismal/arpc) on the exact same arpc wire format and `/echo` handler.
#
#   tools/bench/arpc-ref.sh [seconds] [conns]
#
# Each round runs every server against a freshly started server process pinned to $SRV_CPUS
# ($THREADS workers / GOMAXPROCS), driven by `arpc-bench client` pinned to $CLI_CPUS
# ($CLI_THREADS threads) over $CONNS TCP connections. Server order is rotated by round so
# transient noise does not bias one server. Server CPU (ns/call) is sampled from
# `/proc/$SPID/stat` over the exact measured window after a 1 s warm-up.
#
# Cases are `<bytes>:<depth>` pairs (default `"64:64 4096:64 64:1"`). Server kinds are:
#   - `akio-epoll`:      `arpc-bench server <addr> $THREADS epoll`
#   - `akio-uring`:      `arpc-bench server <addr> $THREADS uring`
#   - `arpc-go`:         `arpc-go-ref <addr> $THREADS --writev` (inline handler, pool, AsyncWritev, TCP_NODELAY)
#   - `arpc-go-default`: `arpc-go-ref <addr> $THREADS --default` (stock `arpc.NewServer()` defaults)
#   - `arpc-go-inline`:  `arpc-go-ref <addr> $THREADS --inline` (inline handler, pool, 64 KiB batch send, TCP_NODELAY)
#
# Rows are `suite<TAB>case<TAB>server<TAB>round<TAB>value`: calls/s under "arpc echo (calls/s)"
# and nanoseconds of server CPU per call under "arpc server CPU (ns/call)". Summarise with
# tools/bench/summarize.py.
#
# The numbers go into docs/BENCHMARKS.md only from the quiet Linux benchmark host (docs/rules.md
# rule 17). Record the host, commit and load average beside them.
set -u
CLI_CPUS=${CLI_CPUS:-4-7,12-15}
. "$(dirname "$0")/lib.sh"
OUT=${OUT:-/tmp/bench-arpc-ref.tsv}
: >"$OUT"
SECS=${1:-$SECS}
CONNS=${2:-${CONNS:-16}}
KINDS=${KINDS:-"akio-epoll akio-uring arpc-go arpc-go-default"}
CASES=${CASES:-"64:64 4096:64 64:1"}
ARPC_BENCH=${ARPC_BENCH:-$T/release/examples/arpc-bench}
ARPC_GO_REF=${ARPC_GO_REF:-$T/arpc-go-ref}
CLK_TCK=$(getconf CLK_TCK 2>/dev/null || echo 100)

arpc_server_cmd() {
  local kind=$1 addr=$2
  case $kind in
    akio-epoll) echo "$ARPC_BENCH server $addr $THREADS epoll" ;;
    akio-uring) echo "$ARPC_BENCH server $addr $THREADS uring" ;;
    akio-ws) echo "$ARPC_BENCH server $addr $THREADS work-stealing" ;;
    arpc-go) echo "$ARPC_GO_REF $addr $THREADS --writev" ;;
    arpc-go-inline) echo "$ARPC_GO_REF $addr $THREADS --inline" ;;
    arpc-go-default) echo "$ARPC_GO_REF $addr $THREADS --default" ;;
    arpc-go-writev) echo "$ARPC_GO_REF $addr $THREADS --writev" ;;
    arpc-go-sync) echo "$ARPC_GO_REF $addr $THREADS --sync-write" ;;
    *)
      echo "unknown arpc server kind: $kind" >&2
      return 2
      ;;
  esac
}

start_arpc_server() {
  local kind=$1 cmd try
  [ "${QUIET:-1}" = 1 ] && wait_quiet
  for try in 1 2 3; do
    PORT=$((PORT + 1))
    while [ -n "$(ss -Htuan "sport = :$PORT" 2>/dev/null | head -1)" ]; do PORT=$((PORT + 1)); done
    cmd=$(arpc_server_cmd "$kind" "127.0.0.1:$PORT") || return 2
    # shellcheck disable=SC2086
    taskset -c "$SRV_CPUS" $cmd >/dev/null 2>&1 &
    SPID=$!
    wait_port "$PORT" && kill -0 "$SPID" 2>/dev/null && return 0
    echo "server $kind did not start on port $PORT (attempt $try)" >&2
    stop_server
  done
  return 1
}

commit=${COMMIT:-$(git -C "$(dirname "$0")/../.." rev-parse --short HEAD 2>/dev/null || echo '?')}
echo "# $(uname -sr), $(nproc) CPUs; server on $SRV_CPUS ($THREADS threads), client on $CLI_CPUS ($CLI_THREADS threads); ${CONNS} conns; ${SECS}s x $RUNS rounds; $commit" >&2

for r in $(seq "$RUNS"); do
  order=$(for k in $KINDS; do echo "$k"; done | awk -v r="$r" '{a[NR] = $0} END {n = NR; for (i = 0; i < n; i++) printf "%s ", a[(i + r - 1) % n + 1]}')
  for spec in $CASES; do
    bytes=${spec%%:*}
    depth=${spec##*:}
    label="${bytes}B d=${depth}"
    for k in $order; do
      if ! start_arpc_server "$k"; then
        record "arpc echo (calls/s)" "$label" "$k" "$r" "FAILED"
        record "arpc server CPU (ns/call)" "$label" "$k" "$r" "FAILED"
        continue
      fi
      echo "# round $r $label $k: load $(cut -d' ' -f1 /proc/loadavg), port $PORT, pid $SPID" >&2
      line=$(cli "$ARPC_BENCH" client "127.0.0.1:$PORT" "$CONNS" "$depth" "$SECS" "$bytes" "$CLI_THREADS" "$SPID" "$CLK_TCK" 2>&1)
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
      record "arpc echo (calls/s)" "$label" "$k" "$r" "${rate:-FAILED}"
      record "arpc server CPU (ns/call)" "$label" "$k" "$r" "${ns:-FAILED}"
      printf '# round %s %s %s: %s\n' "$r" "$label" "$k" "$line" >&2
    done
  done
done
