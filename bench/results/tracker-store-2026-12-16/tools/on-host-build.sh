#!/usr/bin/env bash
# Builds both sides of the M15-T36 comparison into $DIR/bin: the tree before A285
# ($DIR/src-base, extracted from the commit d6240cd62~1 by tools/run.sh) and the tree with it
# ($DIR/src-new, the branch). The SAME tracker-bench.rs source is copied into the base tree
# (it uses only the API both trees have); tracker-store-bench.rs (the bound, settings-in-place
# and hooks variants) is built for the new tree only. Holds the bench lock shared around the
# builds. Called by tools/run.sh.
set -eu
DIR=${DIR:-/root/t36}
source /root/.cargo/env
mkdir -p "$DIR/bin"
bench_src=$DIR/src-new/crates/akio-bittorrent/examples/tracker-bench.rs
cp "$bench_src" "$DIR/src-base/crates/akio-bittorrent/examples/tracker-bench.rs"
cd "$DIR/src-base"
CARGO_TARGET_DIR="$DIR/target-base" flock -s /root/bench.lock \
  cargo build --release -p akio-bittorrent --example tracker-bench
cp "$DIR/target-base/release/examples/tracker-bench" "$DIR/bin/tracker-bench-base"
cd "$DIR/src-new"
CARGO_TARGET_DIR="$DIR/target-new" flock -s /root/bench.lock \
  cargo build --release -p akio-bittorrent --example tracker-bench --example tracker-store-bench
cp "$DIR/target-new/release/examples/tracker-bench" "$DIR/bin/tracker-bench-new"
cp "$DIR/target-new/release/examples/tracker-store-bench" "$DIR/bin/tracker-store-bench-new"
ls -l "$DIR/bin"
