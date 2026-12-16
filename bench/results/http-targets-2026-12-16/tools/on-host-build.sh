#!/usr/bin/env bash
# Builds the M15-T42 harnesses for the three trees in $DIR: base = the tree before A200
# (fdd95418c), feat = the A200 commit (59800be97), cur = the branch tree (main + this harness).
# The same source for every tree: http-target-server.rs and abs-form-bench.rs are the branch
# tree's new examples, copied into base and feat; quic-bench.rs is the base tree's version
# (identical in base and feat), copied into cur. http-bench is not used: the base tree's version
# (RoundsConfig) no longer builds on cur and the current version's newer API does not exist at
# base.
set -eu
DIR=${DIR:-/root/t42}
source /root/.cargo/env
mkdir -p "$DIR/bin"
for t in base feat cur; do
  if [ "$t" != base ]; then
    cp "$DIR/src-base/crates/akio-h3/examples/quic-bench.rs" \
      "$DIR/src-$t/crates/akio-h3/examples/quic-bench.rs"
  fi
  if [ "$t" != cur ]; then
    cp "$DIR/src-cur/crates/akio-http/examples/abs-form-bench.rs" \
      "$DIR/src-$t/crates/akio-http/examples/abs-form-bench.rs"
    cp "$DIR/src-cur/crates/akio-http/examples/http-target-server.rs" \
      "$DIR/src-$t/crates/akio-http/examples/http-target-server.rs"
  fi
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-http --example abs-form-bench --example http-target-server)
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-h3 --example quic-bench)
  cp "$DIR/target-$t/release/examples/abs-form-bench" "$DIR/bin/abs-form-bench-$t"
  cp "$DIR/target-$t/release/examples/http-target-server" "$DIR/bin/http-target-server-$t"
  cp "$DIR/target-$t/release/examples/quic-bench" "$DIR/bin/quic-bench-$t"
done
ls -l "$DIR/bin"
