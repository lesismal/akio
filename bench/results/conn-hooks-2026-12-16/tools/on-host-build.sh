#!/usr/bin/env bash
# Builds the M15-T40 harnesses for the three trees in $DIR: base = the tree before A232
# (f1f7aa619), feat = the A232 commit (7fc1db893), cur = the branch tree (main + this harness).
# conn-plain-bench (bench/results/conn-hooks-2026-12-16/tools/conn-plain-bench.rs) is copied
# into base, feat and cur unchanged and built on all three: it uses no A232 API, so the no-hooks
# A/B runs the same source on every tree. conn-hook-bench (the branch's
# crates/akio-http/examples/conn-hook-bench.rs, copied into feat) is built on feat and cur only:
# it needs the A232 API. The two are the same server and client code, the hook one with the
# hooks and deadline modes added.
set -eu
DIR=${DIR:-/root/t40}
source /root/.cargo/env
mkdir -p "$DIR/bin"
for t in base feat cur; do
  cp "$DIR/src-cur/bench/results/conn-hooks-2026-12-16/tools/conn-plain-bench.rs" \
    "$DIR/src-$t/crates/akio-http/examples/conn-plain-bench.rs"
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-http --example conn-plain-bench)
  cp "$DIR/target-$t/release/examples/conn-plain-bench" "$DIR/bin/conn-plain-bench-$t"
done
for t in feat cur; do
  # cur has the example in its tree and in the branch; feat gets the same file from cur.
  if [ "$t" != cur ]; then
    cp "$DIR/src-cur/crates/akio-http/examples/conn-hook-bench.rs" \
      "$DIR/src-$t/crates/akio-http/examples/conn-hook-bench.rs"
  fi
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-http --example conn-hook-bench)
  cp "$DIR/target-$t/release/examples/conn-hook-bench" "$DIR/bin/conn-hook-bench-$t"
done
ls -l "$DIR/bin"
