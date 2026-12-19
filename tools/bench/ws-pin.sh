#!/usr/bin/env bash
# Work-stealing workers unpinned against pinned one CPU each (AKIO_PIN_IO_THREADS=1,
# `EngineBuilder::pin_io_threads`), rounds interleaved, a fresh server per run.
#
#   tools/bench/ws-pin.sh                    # SCENARIOS="alone over noisy"
#
# Scenarios: `alone` ($THREADS workers on $SRV_CPUS), `over` (twice as many workers as CPUs),
# `noisy` ($THREADS workers, a busy loop on each of the first two CPUs of $SRV_CPUS throughout).
# Cases: HTTP/1.1 /plaintext (256 connections), h2c 64 x 16 with handlers inline and on the
# logical pool (AKIO_BENCH_H2_POOL=1), TCP echo 64 B x 256 (echo-bench), and skew-bench (64
# connections at 20 us of CPU per request, 4 of them at 500 us): requests/s and the light
# connections' p99. Needs http-bench, bench-server, skew-bench and echo-bench built into
# $CARGO_TARGET_DIR (`cargo build --release -p akio-http --example http-bench -p akio-rs --example
# bench-server --example skew-bench`, `cargo build --release` in tools/echo-bench).
set -u
. "$(dirname "$0")/lib.sh"
OUT=${OUT:-/tmp/bench-ws-pin.tsv}
SCENARIOS=${SCENARIOS:-"alone over noisy"}
SKEW=$T/release/examples/skew-bench
BASE_THREADS=$THREADS
HOGS=
hogs() {
  local c
  for c in $(echo "$SRV_CPUS" | tr ',-' '  ' | awk '{print $1; print $1+1}'); do
    taskset -c "$c" sh -c 'while :; do :; done' &
    HOGS="$HOGS $!"
  done
}
unhogs() {
  [ -n "$HOGS" ] || return 0
  # shellcheck disable=SC2086
  kill $HOGS 2>/dev/null
  # shellcheck disable=SC2086
  wait $HOGS 2>/dev/null
  HOGS=
}
trap 'unhogs; stop_server' EXIT
srv() { # <cmd...> on a fresh port ($PORT, already in the arguments)
  [ "${QUIET:-1}" = 1 ] && wait_quiet
  taskset -c "$SRV_CPUS" "$@" >/dev/null 2>&1 &
  SPID=$!
  wait_port "$PORT" || echo "server did not start: $*" >&2
}
next_port() {
  PORT=$((PORT + 1))
  while [ -n "$(ss -Htuan "sport = :$PORT" 2>/dev/null | head -1)" ]; do PORT=$((PORT + 1)); done
}
h2rps() { # <path> [h2load args...]
  local p=$1
  shift
  cli h2load -D "$SECS" -t "$CLI_THREADS" "$@" "http://127.0.0.1:$PORT$p" 2>/dev/null |
    awk '/^finished in/{for(i=1;i<=NF;i++) if($i=="req/s,") print int($(i-1))}'
}

echo "# $(uname -sr), $(nproc) CPUs; server on $SRV_CPUS, client on $CLI_CPUS; ${SECS}s x $RUNS rounds; scenarios: $SCENARIOS" >&2
for r in $(seq "$RUNS"); do
  for scen in $SCENARIOS; do
    for pin in 0 1; do
      m=$scen-$([ "$pin" = 1 ] && echo pinned || echo unpinned)
      THREADS=$BASE_THREADS
      [ "$scen" = over ] && THREADS=$((BASE_THREADS * 2))
      [ "$scen" = noisy ] && hogs
      export AKIO_PIN_IO_THREADS=$pin
      next_port
      srv "$HTTP_BENCH" "0.0.0.0:$PORT" "$THREADS" work-stealing
      cli h2load -D 1 -c 16 -t 2 --h1 "http://127.0.0.1:$PORT/plaintext" >/dev/null 2>&1 # warm-up
      record ws-pin "h1 plaintext x 256" "$m" "$r" "$(h2rps /plaintext --h1 -c 256)"
      record ws-pin "h2c 64 x 16 inline" "$m" "$r" "$(h2rps /plaintext -c 64 -m 16)"
      stop_server
      next_port
      AKIO_BENCH_H2_POOL=1 srv "$HTTP_BENCH" "0.0.0.0:$PORT" "$THREADS" work-stealing
      cli h2load -D 1 -c 16 -t 2 "http://127.0.0.1:$PORT/plaintext" >/dev/null 2>&1
      record ws-pin "h2c 64 x 16 pool" "$m" "$r" "$(h2rps /plaintext -c 64 -m 16)"
      stop_server
      next_port
      srv "$BENCH_SERVER" tcp "0.0.0.0:$PORT" "$THREADS" epoll echo
      v=$(cli "$ECHO_BENCH" "127.0.0.1:$PORT" 256 64 "$SECS" "$CLI_THREADS" tcp 2>/dev/null | field req/s)
      record ws-pin "tcp echo 64B x 256" "$m" "$r" "${v:-FAILED}"
      stop_server
      next_port
      srv "$SKEW" server "0.0.0.0:$PORT" work-stealing "$THREADS"
      line=$(cli "$SKEW" client "127.0.0.1:$PORT" 64 1 20 4 500 "$SECS" 2>/dev/null | head -1)
      record ws-pin "skew rps" "$m" "$r" "$(echo "$line" | sed -n 's/.*rps=\([0-9]*\).*/\1/p')"
      record ws-pin "skew light p99 us" "$m" "$r" "$(echo "$line" | sed -n 's/.*light_p99=\([0-9]*\)us.*/\1/p')"
      stop_server
      unhogs
    done
  done
done
unset AKIO_PIN_IO_THREADS
