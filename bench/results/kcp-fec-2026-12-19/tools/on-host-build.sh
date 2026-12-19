#!/usr/bin/env bash
# Build both akio trees with the same kcp-bench example, and kcp-go v5's bench.
set -eu
DIR=${DIR:-/root/m15-t56}
source /root/.cargo/env
mkdir -p "$DIR/bin" "$DIR/raw"
cp "$DIR/src-cur/crates/akio-kcp/examples/kcp-bench.rs" "$DIR/src-base/crates/akio-kcp/examples/kcp-bench.rs"
for side in base cur; do
  echo "# build kcp-bench-$side $(date -u +%FT%TZ)"
  # Separate target dirs: a shared one can consider the identically named example fresh
  # after the other tree built it (cargo identifies it by name/version, not source path).
  (cd "$DIR/src-$side" && flock -s /root/bench.lock env CARGO_TARGET_DIR="$DIR/target-$side" \
    cargo build --release -p akio-kcp --example kcp-bench)
  cp "$DIR/target-$side/release/examples/kcp-bench" "$DIR/bin/kcp-bench-$side"
done
echo "# build kcp-go-bench $(date -u +%FT%TZ)"
(cd "$DIR/src-cur/tools/interop/kcp" && flock -s /root/bench.lock \
  env GOFLAGS=-mod=mod go build -o "$DIR/bin/kcp-go-bench" .)
sha256sum "$DIR/bin/kcp-bench-base" "$DIR/bin/kcp-bench-cur" "$DIR/bin/kcp-go-bench" | tee "$DIR/raw/build.log"
if cmp -s "$DIR/bin/kcp-bench-base" "$DIR/bin/kcp-bench-cur"; then
  echo "base and cur binaries are identical" >&2
  exit 1
fi
