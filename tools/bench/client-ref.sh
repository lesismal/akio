#!/usr/bin/env bash
# HTTP/1 client reference comparison (M15-T12): akio's `Client` against hyper's pooled client
# and reqwest's, with the same request loops against the same server, alternating rounds.
#
#   tools/bench/client-ref.sh [seconds] [concurrency] [client threads]
#
# Each round runs every client against a freshly started `http-bench` server (`akio-epoll`,
# $THREADS I/O threads): `CONC` request loops per client, each sending its next request once
# the previous response's body has been read (one request in flight per loop), for `seconds`.
# The akio side is `client-bench` (its `Client`); hyper and reqwest are `http-client-ref` in
# `tools/bench-ref/http-client-ref`. Every client prints its requests/s and the process's
# user + system CPU per request; the client order is rotated by round.
#
# Rows are `suite<TAB>case<TAB>client<TAB>round<TAB>value`: requests/s under "HTTP/1 client"
# and nanoseconds of client CPU per request under "HTTP/1 client CPU". Summarise with
# tools/bench/summarize.py. Built by tools/bench/build.sh; see lib.sh for the knobs (CPUs,
# threads, seconds, rounds).
#
# The numbers go into docs/BENCHMARKS.md only from the quiet Linux benchmark host: macOS,
# Docker Desktop and a loaded host are not measured (docs/rules.md rule 17). Record the host,
# the commit and the load average beside them.
set -u
. "$(dirname "$0")/lib.sh"
OUT=${OUT:-/tmp/bench-client-ref.tsv}
: >"$OUT" # fresh rows per invocation, not appended to an earlier run
CONC=${CONC:-64}
SECS=${1:-$SECS}
CONC=${2:-$CONC}
CTHREADS=${3:-${CTHREADS:-2}}
CLIENTS=${CLIENTS:-akio hyper reqwest}
URL_PATH=${URL_PATH:-/plaintext}
CLIENT_BENCH=${CLIENT_BENCH:-$T/release/examples/client-bench}
HTTP_CLIENT_REF=${HTTP_CLIENT_REF:-$T/ref/release/http-client-ref}

# run_client <client> <port>: one client against the server listening on <port>.
run_client() {
  local url="http://127.0.0.1:$2$URL_PATH"
  case $1 in
    akio) cli "$CLIENT_BENCH" "$SECS" "$CONC" "$CTHREADS" epoll h1 0 "$url" ;;
    hyper | reqwest) cli "$HTTP_CLIENT_REF" "$1" "$url" "$SECS" "$CONC" "$CTHREADS" ;;
    *)
      echo "unknown client $1" >&2
      return 2
      ;;
  esac
}

commit=${COMMIT:-$(git -C "$(dirname "$0")/../.." rev-parse --short HEAD 2>/dev/null || echo '?')}
echo "# $(uname -sr), $(nproc) CPUs; server on $SRV_CPUS ($THREADS threads), client on $CLI_CPUS ($CTHREADS threads); ${SECS}s x $RUNS rounds; $commit" >&2
for r in $(seq "$RUNS"); do
  # Rotate the client order every round so a burst of noise does not land on one client only.
  order=$(for c in $CLIENTS; do echo "$c"; done | awk -v r="$r" '{a[NR] = $0} END {n = NR; for (i = 0; i < n; i++) printf "%s ", a[(i + r - 1) % n + 1]}')
  for c in $order; do
    start_server akio-epoll http
    echo "# round $r $c: load $(cut -d' ' -f1 /proc/loadavg), port $PORT" >&2
    line=$(run_client "$c" "$PORT")
    stop_server
    # The clients print their figures in parentheses with commas: plain tokens for `field`.
    clean=$(printf '%s' "$line" | tr '(),' '   ')
    rate=$(printf '%s\n' "$clean" | field req/s)
    ns=$(printf '%s\n' "$clean" | field ns/req)
    fails=$(printf '%s\n' "$clean" | field failed)
    if [ -z "$rate" ] || { [ -n "$fails" ] && [ "$fails" != 0 ]; }; then
      rate=FAILED
      ns=FAILED
    fi
    record "HTTP/1 client" "GET $URL_PATH x $CONC" "$c" "$r" "${rate:-FAILED}"
    record "HTTP/1 client CPU" "GET $URL_PATH x $CONC" "$c" "$r" "${ns:-FAILED}"
    printf '# round %s %s: %s\n' "$r" "$c" "$line" >&2
  done
done
