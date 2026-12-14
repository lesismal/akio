#!/usr/bin/env bash
# Builds the M15-T09 (ADR-108) benchmark binaries on the benchmark host into one target dir
# ($DIR/target): client-bench, adr108-bench (akio-http), and quic-bench (akio-h3).
# Holds /root/bench.lock shared so a queued quiet.sh run goes first.
set -eu
DIR=${DIR:-/root/t09}
source /root/.cargo/env
cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
flock -s /root/bench.lock bash -c '
  set -eu
  cargo build --release -p akio-http --example client-bench --example adr108-bench
  cargo build --release -p akio-h3 --example quic-bench
'
ls -l \
  "$DIR/target/release/examples/client-bench" \
  "$DIR/target/release/examples/adr108-bench" \
  "$DIR/target/release/examples/quic-bench"
