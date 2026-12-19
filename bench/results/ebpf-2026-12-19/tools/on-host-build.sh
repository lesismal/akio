#!/usr/bin/env bash
# Builds the base and cur benchmark binaries on gpu51 with one shared target directory.
set -euo pipefail
: "${DIR:=/root/m15-t19}"
export PATH=/root/.cargo/bin:$PATH
export CARGO_TARGET_DIR=$DIR/target
mkdir -p "$DIR/bin"

for tree in base cur; do
  cd "$DIR/src-$tree"
  # Both trees share one target directory. The base build leaves artifacts newer than the
  # cur source files (rsync preserves their older mtimes), so cargo would reuse the base
  # objects for cur; touch the sources after the base build to force the cur rebuild.
  find . -type f -exec touch {} +
  flock -s /root/bench.lock cargo build -q --release \
    -p akio --example bench-server \
    -p akio-socks --example ebpf-bench
  cp "$CARGO_TARGET_DIR/release/examples/bench-server" "$DIR/bin/bench-server-$tree"
  cp "$CARGO_TARGET_DIR/release/examples/ebpf-bench" "$DIR/bin/ebpf-bench-$tree"
done
sha256sum "$DIR/bin/bench-server-base" "$DIR/bin/bench-server-cur" \
  "$DIR/bin/ebpf-bench-base" "$DIR/bin/ebpf-bench-cur"
if cmp -s "$DIR/bin/bench-server-base" "$DIR/bin/bench-server-cur"; then
  echo "ERROR: base and cur bench-server are identical after the build" >&2
  exit 1
fi

cd "$DIR/src-base"
flock -s /root/bench.lock cargo build -q --release -p echo-bench
cp "$CARGO_TARGET_DIR/release/echo-bench" "$DIR/bin/echo-bench"
echo "# built base and cur in $DIR/bin"
