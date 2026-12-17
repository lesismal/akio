#!/usr/bin/env bash
# Builds the M15-T49 harnesses for base (54b9c44ff), feat (6c62a3566), and cur (branch tree).
# expect-continue-bench (base-compatible) builds in all three trees; expect-continue-feat-bench
# (new expect_continue_timeout + streaming/detached 100 Continue) builds in feat and cur only.
set -eu
DIR=${DIR:-/root/t49}
source /root/.cargo/env
EX=$DIR/src-cur/crates/akio-http/examples
for t in base feat; do
  cp "$EX/expect-continue-bench.rs" "$DIR/src-$t/crates/akio-http/examples/"
done
cp "$EX/expect-continue-feat-bench.rs" "$DIR/src-feat/crates/akio-http/examples/"
mkdir -p "$DIR/bin"
for t in base feat cur; do
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-http --example expect-continue-bench)
  cp "$DIR/target-$t/release/examples/expect-continue-bench" "$DIR/bin/expect-continue-bench-$t"
  if [ "$t" != base ]; then
    (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
      cargo build --release -p akio-http --example expect-continue-feat-bench)
    cp "$DIR/target-$t/release/examples/expect-continue-feat-bench" "$DIR/bin/expect-continue-feat-bench-$t"
  fi
done
ls -l "$DIR/bin"
