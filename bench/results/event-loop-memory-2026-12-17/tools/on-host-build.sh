#!/usr/bin/env bash
# Builds event-loop-mem-bench in base (c2e27e561) and opt (branch tree) on gpu51 with identical
# harness source, and verifies Linux-only akio-uring clippy + unit tests on opt.
set -eu
DIR=${DIR:-/root/t55}
source /root/.cargo/env
EX=$DIR/src-opt/crates/akio-http/examples/event-loop-mem-bench.rs
cp "$EX" "$DIR/src-base/crates/akio-http/examples/"
mkdir -p "$DIR/bin"
for t in base opt; do
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-http --example event-loop-mem-bench)
  cp "$DIR/target-$t/release/examples/event-loop-mem-bench" "$DIR/bin/event-loop-mem-bench-$t"
done
# Verify Linux-only akio-uring (80 B LoopConn/Slot assert + BufGroup LIVE_MIN_INC=16 tests) and epoll on opt:
(cd "$DIR/src-opt" && CARGO_TARGET_DIR="$DIR/target-opt" flock -s /root/bench.lock \
  cargo clippy -p akio-uring -p akio-epoll --all-targets -- -D warnings)
(cd "$DIR/src-opt" && CARGO_TARGET_DIR="$DIR/target-opt" flock -s /root/bench.lock \
  cargo test -p akio-uring)
ls -l "$DIR/bin"
