#!/usr/bin/env bash
# Builds the M15-T50 harnesses for the three trees in $DIR: base = 2d7698620 (the parent of the
# ADR-218 implementation), feat = fabefd7a9 (the ADR-218 batch tip), cur = the branch tree.
# The base-compatible harness (wasm_pool_common + wasm-pool-bench) is the branch's source
# copied into base and feat; the new-API harness (wasm-pool-job-bench) is copied into feat
# (cur has it); base does not get it, because JobHandle / JobError::Interrupted /
# PoolStats::withdrawn do not exist there.
set -eu
DIR=${DIR:-/root/t50}
source /root/.cargo/env
EX=$DIR/src-cur/crates/akio-wasm/examples
for t in base feat; do
  mkdir -p "$DIR/src-$t/crates/akio-wasm/examples/wasm_pool_common"
  cp "$EX/wasm_pool_common/mod.rs" "$DIR/src-$t/crates/akio-wasm/examples/wasm_pool_common/mod.rs"
  cp "$EX/wasm-pool-bench.rs" "$DIR/src-$t/crates/akio-wasm/examples/"
done
cp "$EX/wasm-pool-job-bench.rs" "$DIR/src-feat/crates/akio-wasm/examples/"
mkdir -p "$DIR/bin"
for t in base feat cur; do
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-wasm --example wasm-pool-bench)
  cp "$DIR/target-$t/release/examples/wasm-pool-bench" "$DIR/bin/wasm-pool-bench-$t"
  if [ "$t" != base ]; then
    (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
      cargo build --release -p akio-wasm --example wasm-pool-job-bench)
    cp "$DIR/target-$t/release/examples/wasm-pool-job-bench" "$DIR/bin/wasm-pool-job-bench-$t"
  fi
done
ls -l "$DIR/bin"
