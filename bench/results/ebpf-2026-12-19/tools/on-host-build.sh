#!/usr/bin/env bash
# Builds the base and cur benchmark binaries on gpu51 with one shared target directory.
set -euo pipefail
: "${DIR:=/root/m15-t19}"
export PATH=/root/.cargo/bin:$PATH
export CARGO_TARGET_DIR=$DIR/target
mkdir -p "$DIR/bin"

for tree in base cur; do
  cd "$DIR/src-$tree"
  flock -s /root/bench.lock cargo build -q --release \
    -p akio --example bench-server \
    -p akio-socks --example ebpf-bench
  cp "$CARGO_TARGET_DIR/release/examples/bench-server" "$DIR/bin/bench-server-$tree"
  cp "$CARGO_TARGET_DIR/release/examples/ebpf-bench" "$DIR/bin/ebpf-bench-$tree"
done

cd "$DIR/src-base"
flock -s /root/bench.lock cargo build -q --release -p echo-bench
cp "$CARGO_TARGET_DIR/release/echo-bench" "$DIR/bin/echo-bench"
echo "# built base and cur in $DIR/bin"
