#!/usr/bin/env bash
# Builds the M15-T38 harness for the three trees in $DIR: base = the tree before A236
# (c32f75b0e~1), feat = the A236 commit, cur = the branch tree (main + this harness).
# wsq-bench (crates/akio-h3/examples) is the branch's file copied into base and feat (it is
# newer than both); it uses only API that exists on all three. wsq-bench-onmsg is
# tools/wsq-bench-onmsg.rs copied into all three as a separate example: wsq-bench with an
# on_message-only client handler, the like-for-like h1 control (works on all three trees).
# ws-relay-bench (akio-http examples, the hold_reads / on_drain relay) is built for cur only
# (it needs the A236 API).
set -eu
DIR=${DIR:-/root/t38}
source /root/.cargo/env
mkdir -p "$DIR/bin"
mkdir -p "$DIR/src-cur/crates/akio-h3/examples"
cp "$DIR/src-cur/bench/results/websocket-pacing-2026-12-16/tools/wsq-bench-onmsg.rs" "$DIR/src-cur/crates/akio-h3/examples/wsq-bench-onmsg.rs"
for t in base feat; do
  cp "$DIR/src-cur/crates/akio-h3/examples/wsq-bench.rs" "$DIR/src-$t/crates/akio-h3/examples/wsq-bench.rs"
  cp "$DIR/src-cur/crates/akio-h3/examples/wsq-bench-onmsg.rs" "$DIR/src-$t/crates/akio-h3/examples/wsq-bench-onmsg.rs"
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-h3 --example wsq-bench --example wsq-bench-onmsg)
  cp "$DIR/target-$t/release/examples/wsq-bench" "$DIR/bin/wsq-bench-$t"
  cp "$DIR/target-$t/release/examples/wsq-bench-onmsg" "$DIR/bin/wsq-bench-onmsg-$t"
done
(cd "$DIR/src-cur" && CARGO_TARGET_DIR="$DIR/target-cur" flock -s /root/bench.lock \
  cargo build --release -p akio-h3 --example wsq-bench --example wsq-bench-onmsg -p akio-http --example ws-relay-bench)
cp "$DIR/target-cur/release/examples/wsq-bench" "$DIR/bin/wsq-bench-cur"
cp "$DIR/target-cur/release/examples/wsq-bench-onmsg" "$DIR/bin/wsq-bench-onmsg-cur"
cp "$DIR/target-cur/release/examples/ws-relay-bench" "$DIR/bin/ws-relay-bench-cur"
ls -l "$DIR/bin"
