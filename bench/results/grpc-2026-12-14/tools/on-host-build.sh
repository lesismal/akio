#!/usr/bin/env bash
# Builds the M15-T15 gRPC comparison binaries on the benchmark host into one target dir
# ($DIR/target): `grpc-bench` from the workspace, `grpc-tonic-ref` from
# `tools/bench-ref/grpc-tonic-ref`, and `grpc-go-ref` from `tools/bench-ref/grpc-go-ref`.
# Holds the bench lock shared, so a queued `quiet.sh run` goes first. Called by `tools/run.sh`.
set -euo pipefail
DIR=${DIR:-/root/t15}
source /root/.cargo/env
export PATH="/usr/local/go/bin:/root/go/bin:$PATH"
cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
flock -s /root/bench.lock bash -c '
  set -euo pipefail
  export PATH="/usr/local/go/bin:/root/go/bin:$PATH"
  cargo build --release -p akio-grpc --example grpc-bench
  (cd tools/bench-ref/grpc-tonic-ref && CARGO_TARGET_DIR="$CARGO_TARGET_DIR/ref" cargo build --release)
  (cd tools/bench-ref/grpc-go-ref && go build -o "$CARGO_TARGET_DIR/grpc-go-ref" .)
'
ls -l "$DIR/target/release/examples/grpc-bench" \
  "$DIR/target/ref/release/grpc-tonic-ref" \
  "$DIR/target/grpc-go-ref"
