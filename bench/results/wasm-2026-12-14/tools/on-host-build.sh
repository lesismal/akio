#!/usr/bin/env bash
# Builds both `before` (main's akio-wasm) and `after` (HEAD's akio-wasm) `wasm-bench` release
# binaries on the benchmark host in isolated target dirs ($DIR/target-before and $DIR/target-after)
# under `/root/bench.lock` shared so a queued `quiet.sh run` goes first.
set -eu
DIR=${DIR:-/root/t11}
source /root/.cargo/env
mkdir -p "$DIR/bin"
flock -s /root/bench.lock bash -c '
  set -eu
  cd "$1/src-before"
  CARGO_TARGET_DIR="$1/target-before" cargo build --release -p akio-wasm --example wasm-bench
  cp "$1/target-before/release/examples/wasm-bench" "$1/bin/wasm-bench-before"
  cd "$1/src-after"
  CARGO_TARGET_DIR="$1/target-after" cargo build --release -p akio-wasm --example wasm-bench
  cp "$1/target-after/release/examples/wasm-bench" "$1/bin/wasm-bench-after"
' _ "$DIR"
ls -l "$DIR/bin/wasm-bench-before" "$DIR/bin/wasm-bench-after"
sha256sum "$DIR/bin/wasm-bench-before" "$DIR/bin/wasm-bench-after"
if cmp -s "$DIR/bin/wasm-bench-before" "$DIR/bin/wasm-bench-after"; then
  echo "ERROR: wasm-bench-before and wasm-bench-after are byte-identical!" >&2
  exit 1
fi
