#!/usr/bin/env bash
# WebDAV throughput: akio-webdav (`webdav-serve` example, LocalFs, in-memory locks) against Go's
# golang.org/x/net/webdav (webdav.Dir, NewMemLS) on the same local directory, same-run rounds
# with the server order swapped each round. Load from tools/bench-ref/webdav-go/load.
#
#   tools/bench/webdav.sh [ROUNDS] [OUT]
#
# Env: SERVER_CPUS (default 0-3,8-11), CLIENT_CPUS (4-7,12-15), DATA (/tmp/webdav-bench),
# AKIO_BIN / GO_SERVER / GO_LOAD to use prebuilt binaries, OPS to run a subset
# ("put:4096 get:1048576 ..."), CLIENTS ("1 16 128"). Run it under quiet.sh on a shared host.
set -euo pipefail
ROUNDS=${1:-2}
OUT=${2:-webdav-bench.tsv}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SERVER_CPUS=${SERVER_CPUS:-0-3,8-11}
CLIENT_CPUS=${CLIENT_CPUS:-4-7,12-15}
DATA=${DATA:-/tmp/webdav-bench}
CLIENTS=${CLIENTS:-"1 16 128"}
OPS=${OPS:-"put:4096 put:1048576 put:104857600 get:4096 get:1048576 get:104857600 propfind:0 copy:4096 move:4096 lock:0"}
PORT=18080

if [ -z "${AKIO_BIN:-}" ]; then
  (cd "$ROOT" && cargo build -q --release -p akio-webdav --example webdav-serve)
  AKIO_BIN=${CARGO_TARGET_DIR:-$ROOT/target}/release/examples/webdav-serve
fi
if [ -z "${GO_SERVER:-}" ] || [ -z "${GO_LOAD:-}" ]; then
  (cd "$ROOT/tools/bench-ref/webdav-go" && go build -o "$DATA.bin/server" ./server && go build -o "$DATA.bin/load" ./load)
  GO_SERVER=${GO_SERVER:-$DATA.bin/server}
  GO_LOAD=${GO_LOAD:-$DATA.bin/load}
fi

start() { # name -> sets SPID
  rm -rf "$DATA"; mkdir -p "$DATA"
  case $1 in
    akio) taskset -c "$SERVER_CPUS" "$AKIO_BIN" "$DATA" "127.0.0.1:$PORT" >/dev/null 2>&1 & ;;
    go) taskset -c "$SERVER_CPUS" "$GO_SERVER" "$DATA" "127.0.0.1:$PORT" >/dev/null 2>&1 & ;;
  esac
  SPID=$!
  for _ in $(seq 100); do
    curl -s -o /dev/null -X OPTIONS "http://127.0.0.1:$PORT/" && return
    sleep 0.1
  done
  echo "server $1 did not start" >&2; exit 1
}

stop() { kill "$SPID"; wait "$SPID" 2>/dev/null || true; }

: > "$OUT"
for r in $(seq "$ROUNDS"); do
  if [ $((r % 2)) = 1 ]; then order="akio go"; else order="go akio"; fi
  for s in $order; do
    start "$s"
    for o in $OPS; do
      op=${o%%:*}; size=${o##*:}
      d=8s
      [ "$size" = 104857600 ] && d=15s
      for c in $CLIENTS; do
        taskset -c "$CLIENT_CPUS" "$GO_LOAD" -url "http://127.0.0.1:$PORT" -op "$op" -size "$size" \
          -c "$c" -d "$d" -pid "$SPID" -dir "/r$r-$op-$size-$c" -label "$s r$r" | tee -a "$OUT"
        # Large uploads leave the page cache dirty: let it drain before the next cell.
        [ "$size" = 104857600 ] && sync
      done
    done
    stop
  done
done
rm -rf "$DATA"
