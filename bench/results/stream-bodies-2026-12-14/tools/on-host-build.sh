#!/usr/bin/env bash
# Builds binaries on the benchmark host under /root/bench.lock shared:
# - base (60547435e^) and adr101 (60547435e): client-bench + http-bench
# - HEAD ($DIR/src): stream-relay-bench
set -eu
DIR=${DIR:-/root/t08}
source /root/.cargo/env

flock -s /root/bench.lock bash -c "
  set -eu
  mkdir -p $DIR/bin

  if [ ! -x $DIR/bin/client-bench-base ] || [ ! -x $DIR/bin/http-bench-base ]; then
    cd $DIR/base
    CARGO_TARGET_DIR=$DIR/target-base cargo build --release -p akio-http --example client-bench --example http-bench
    cp $DIR/target-base/release/examples/client-bench $DIR/bin/client-bench-base
    cp $DIR/target-base/release/examples/http-bench   $DIR/bin/http-bench-base
    rm -rf $DIR/target-base
  fi

  if [ ! -x $DIR/bin/client-bench-adr101 ] || [ ! -x $DIR/bin/http-bench-adr101 ]; then
    cd $DIR/adr101
    CARGO_TARGET_DIR=$DIR/target-adr101 cargo build --release -p akio-http --example client-bench --example http-bench
    cp $DIR/target-adr101/release/examples/client-bench $DIR/bin/client-bench-adr101
    cp $DIR/target-adr101/release/examples/http-bench   $DIR/bin/http-bench-adr101
    rm -rf $DIR/target-adr101
  fi

  cd $DIR/src
  CARGO_TARGET_DIR=$DIR/target-head cargo build --release -p akio-http --example stream-relay-bench
  cp $DIR/target-head/release/examples/stream-relay-bench $DIR/bin/stream-relay-bench
"

ls -lh "$DIR/bin/"
sha256sum "$DIR/bin/"*
df -h / | tail -1
