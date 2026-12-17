#!/usr/bin/env bash
# Builds the M15-T54 benchmark harness for base and cur in $DIR.
# Uses the identical encode-sendq-bench.rs from cur copied into base.
set -eu
DIR=${DIR:-/root/m15-t54}
source /root/.cargo/env
mkdir -p "$DIR/bin"
for t in base cur; do
  if [ "$t" != cur ]; then
    cp "$DIR/src-cur/crates/akio-http/examples/encode-sendq-bench.rs" \
      "$DIR/src-$t/crates/akio-http/examples/encode-sendq-bench.rs"
  fi
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-http --example encode-sendq-bench)
  cp "$DIR/target-$t/release/examples/encode-sendq-bench" "$DIR/bin/encode-sendq-bench-$t"
done
ls -l "$DIR/bin"
