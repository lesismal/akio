#!/bin/sh
. /root/.cargo/env
(cd /root/m15t13/new/tools/codec-bench && cargo build --release -q) || exit 1
cp /root/m15t13/new/tools/codec-bench/target/release/codec-bench /root/m15t13/cb-new
