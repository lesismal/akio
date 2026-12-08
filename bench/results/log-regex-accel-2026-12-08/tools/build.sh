#!/bin/sh
. /root/.cargo/env
for v in base new; do
  (cd /root/m15t13/$v/tools/codec-bench && cargo build --release -q) || exit 1
  cp /root/m15t13/$v/tools/codec-bench/target/release/codec-bench /root/m15t13/cb-$v
done
