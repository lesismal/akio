#!/usr/bin/env bash
# Builds the M15-T47 harnesses for base (575ab8fe0), feat (ddeac74cd), and cur (branch tree).
# Both socks-halfclose-bench and socks-halfclose-mem use only API present before ddeac74cd, so
# the exact same source files are copied into base and feat (zero harness source difference).
set -eu
DIR=${DIR:-/root/t47}
source /root/.cargo/env
EX=$DIR/src-cur/crates/akio-socks/examples
for t in base feat; do
  cp "$EX/socks-halfclose-bench.rs" "$DIR/src-$t/crates/akio-socks/examples/"
  cp "$EX/socks-halfclose-mem.rs" "$DIR/src-$t/crates/akio-socks/examples/"
done
mkdir -p "$DIR/bin"
for t in base feat cur; do
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-socks --example socks-halfclose-bench --example socks-halfclose-mem)
  cp "$DIR/target-$t/release/examples/socks-halfclose-bench" "$DIR/bin/socks-halfclose-bench-$t"
  cp "$DIR/target-$t/release/examples/socks-halfclose-mem" "$DIR/bin/socks-halfclose-mem-$t"
done
ls -l "$DIR/bin"
