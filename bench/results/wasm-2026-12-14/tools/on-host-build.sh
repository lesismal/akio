#!/usr/bin/env bash
# Builds both `before` (main's akio-wasm) and `after` (HEAD's akio-wasm) `wasm-bench` release
# binaries on the benchmark host into one shared target dir ($DIR/target) under `/root/bench.lock`
# shared so a queued `quiet.sh run` goes first.
set -eu
DIR=${DIR:-/root/t11}
source /root/.cargo/env
export CARGO_TARGET_DIR=$DIR/target
mkdir -p "$DIR/bin"
flock -s /root/bench.lock bash -c '
  set -eu
  cd "$1/src-before"
  cargo build --release -p akio-wasm --example wasm-bench
  cp "$1/target/release/examples/wasm-bench" "$1/bin/wasm-bench-before"
  cd "$1/src-after"
  cargo build --release -p akio-wasm --example wasm-bench
  cp "$1/target/release/examples/wasm-bench" "$1/bin/wasm-bench-after"
' _ "$DIR"
ls -l "$DIR/bin/wasm-bench-before" "$DIR/bin/wasm-bench-after"
sha256sum "$DIR/bin/wasm-bench-before" "$DIR/bin/wasm-bench-after"
