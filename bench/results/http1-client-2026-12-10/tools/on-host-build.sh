#!/usr/bin/env bash
# Builds the HTTP/1 client comparison on the benchmark host into one target dir ($DIR/target):
# client-bench and http-bench from the workspace, and http-client-ref from
# tools/bench-ref/http-client-ref. Holds the bench lock shared, so a queued quiet.sh run goes
# first. Called by tools/run.sh; not run by hand during another session's window.
set -eu
DIR=${DIR:-/root/t12}
source /root/.cargo/env
cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
flock -s /root/bench.lock bash -c '
  set -eu
  cargo build --release -p akio-http --example client-bench
  cargo build --release -p akio-http --example http-bench
  cd tools/bench-ref/http-client-ref
  cargo build --release
'
ls -l "$DIR/target/release/examples/client-bench" "$DIR/target/release/examples/http-bench" \
  "$DIR/target/release/http-client-ref"
