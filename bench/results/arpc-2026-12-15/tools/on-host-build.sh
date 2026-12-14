#!/usr/bin/env bash
# Builds the M15-T17 arpc comparison binaries on the benchmark host into one target dir
# ($DIR/target): `arpc-bench` from the workspace and `arpc-go-ref` from
# `tools/bench-ref/arpc-go-ref`.
# Holds the bench lock shared, so a queued `quiet.sh run` goes first. Called by `tools/run.sh`.
set -euo pipefail
DIR=${DIR:-/root/t17}
source /root/.cargo/env
export PATH="/usr/local/go/bin:/root/go/bin:$PATH"
cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
flock -s /root/bench.lock bash -c '
  set -euo pipefail
  export PATH="/usr/local/go/bin:/root/go/bin:$PATH"
  cargo build --release -p akio-arpc --example arpc-bench
  (cd tools/bench-ref/arpc-go-ref && go build -o "$CARGO_TARGET_DIR/arpc-go-ref" .)
'
ls -l "$DIR/target/release/examples/arpc-bench" \
  "$DIR/target/arpc-go-ref"
