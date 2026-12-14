#!/usr/bin/env bash
# Builds both `before` (main's akio-protobuf / akio-protobuf-build / akio-grpc) and `after` (HEAD)
# release binaries (`pb-bench` and `grpc-bench`) on gpu51 in isolated target dirs
# ($DIR/target-before and $DIR/target-after) under `flock -s /root/bench.lock` so a queued
# `quiet.sh run` goes first. Verifies with `sha256sum` and `! cmp -s` that both binary pairs differ.
set -euo pipefail
DIR=${DIR:-/root/t16}
source /root/.cargo/env
mkdir -p "$DIR/bin"
flock -s /root/bench.lock bash -c '
  set -euo pipefail
  cd "$1/src-before"
  CARGO_TARGET_DIR="$1/target-before" cargo build --release -p protobuf-test --example pb-bench
  CARGO_TARGET_DIR="$1/target-before" cargo build --release -p akio-grpc --example grpc-bench
  cp "$1/target-before/release/examples/pb-bench" "$1/bin/pb-bench-before"
  cp "$1/target-before/release/examples/grpc-bench" "$1/bin/grpc-bench-before"

  cd "$1/src-after"
  CARGO_TARGET_DIR="$1/target-after" cargo build --release -p protobuf-test --example pb-bench
  CARGO_TARGET_DIR="$1/target-after" cargo build --release -p akio-grpc --example grpc-bench
  cp "$1/target-after/release/examples/pb-bench" "$1/bin/pb-bench-after"
  cp "$1/target-after/release/examples/grpc-bench" "$1/bin/grpc-bench-after"
' _ "$DIR"

ls -l "$DIR/bin/pb-bench-before" "$DIR/bin/pb-bench-after" \
      "$DIR/bin/grpc-bench-before" "$DIR/bin/grpc-bench-after"
sha256sum "$DIR/bin/pb-bench-before" "$DIR/bin/pb-bench-after" \
          "$DIR/bin/grpc-bench-before" "$DIR/bin/grpc-bench-after"

if cmp -s "$DIR/bin/pb-bench-before" "$DIR/bin/pb-bench-after"; then
  echo "ERROR: pb-bench-before and pb-bench-after are byte-identical!" >&2
  exit 1
fi
if cmp -s "$DIR/bin/grpc-bench-before" "$DIR/bin/grpc-bench-after"; then
  echo "ERROR: grpc-bench-before and grpc-bench-after are byte-identical!" >&2
  exit 1
fi
