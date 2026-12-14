#!/usr/bin/env bash
# Runs on gpu51 under shared /root/bench.lock: verifies x86_64 SIMD tests & clippy, then builds
# release `ws-frame-bench` for both `before` and `after` using one shared target dir.
set -euo pipefail
source /root/.cargo/env
DIR=${DIR:-/root/t14}
mkdir -p "$DIR/bin"

flock -s /root/bench.lock bash -c '
  set -euo pipefail
  echo "=== df before build ==="
  df -h /

  echo "=== x86_64 native tests & clippy (after) ==="
  cd "'"$DIR"'/after"
  CARGO_TARGET_DIR="'"$DIR"'/target-after" cargo test -p akio-buf -p akio-ws 2>&1 | tee "'"$DIR"'/run-x86-test.log"
  CARGO_TARGET_DIR="'"$DIR"'/target-after" cargo clippy -p akio-buf -p akio-ws --all-targets -- -D warnings

  echo "=== build before ==="
  cd "'"$DIR"'/before"
  CARGO_TARGET_DIR="'"$DIR"'/target-before" cargo build --release -p akio-ws --example ws-frame-bench
  cp "'"$DIR"'/target-before/release/examples/ws-frame-bench" "'"$DIR"'/bin/ws-frame-bench-before"

  echo "=== build after ==="
  cd "'"$DIR"'/after"
  CARGO_TARGET_DIR="'"$DIR"'/target-after" cargo build --release -p akio-ws --example ws-frame-bench
  cp "'"$DIR"'/target-after/release/examples/ws-frame-bench" "'"$DIR"'/bin/ws-frame-bench-after"

  echo "=== binaries ==="
  sha256sum "'"$DIR"'/bin/ws-frame-bench-before" "'"$DIR"'/bin/ws-frame-bench-after"
  b_sha=$(sha256sum "'"$DIR"'/bin/ws-frame-bench-before" | awk "{print \$1}")
  a_sha=$(sha256sum "'"$DIR"'/bin/ws-frame-bench-after" | awk "{print \$1}")
  if [ "$b_sha" = "$a_sha" ]; then
    echo "ERROR: before and after binaries have identical SHA-256!" >&2
    exit 1
  fi
  df -h /
'
